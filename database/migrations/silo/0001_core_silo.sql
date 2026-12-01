-- SiloKit Core: Silo database (spec 3.2). Every row carries silo_id, and row-level security limits
-- every query to the Silo set for the current transaction (SET LOCAL silokit.silo_id), even for the
-- table owner. The application role must not have BYPASSRLS.
-- Migrations only add (spec 3.6). UNTESTED until PostgreSQL integration tests run.

-- Unset context = no Silo: NULLIF turns '' into NULL, and NULL matches no row.
CREATE FUNCTION silokit_current_silo() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('silokit.silo_id', true), '') $$;

-- Audit: append-only, hash-chained per stream (spec 2.6, 9).
CREATE TABLE silokit_audit_records (
    silo_id      text        NOT NULL,
    stream_key   text        NOT NULL,              -- 'silo:<silo_id>'
    sequence     numeric(20) NOT NULL CHECK (sequence >= 1),
    audit_id     text        NOT NULL UNIQUE,
    record       jsonb       NOT NULL,              -- the full contract record, including hash
    hash         text        NOT NULL CHECK (hash ~ '^sha256:[0-9a-f]{64}$'),
    previous_hash text       NULL,
    recorded_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (stream_key, sequence),
    CHECK (stream_key = 'silo:' || silo_id)
);

CREATE FUNCTION silokit_audit_is_append_only() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'silokit_audit_records is append-only'; END $$;
CREATE TRIGGER silokit_audit_no_update BEFORE UPDATE OR DELETE ON silokit_audit_records
    FOR EACH ROW EXECUTE FUNCTION silokit_audit_is_append_only();
CREATE TRIGGER silokit_audit_no_truncate BEFORE TRUNCATE ON silokit_audit_records
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_audit_is_append_only();

-- Idempotency (contracts idempotency/record): unique on (scope, principal, operation, key_hash).
CREATE TABLE silokit_idempotency_records (
    silo_id         text        NOT NULL,
    scope_key       text        NOT NULL,           -- 'silo:<silo_id>'
    principal_id    text        NOT NULL,
    operation       text        NOT NULL,
    key_hash        text        NOT NULL CHECK (key_hash ~ '^sha256:[0-9a-f]{64}$'),
    request_hash    text        NOT NULL CHECK (request_hash ~ '^sha256:[0-9a-f]{64}$'),
    status          text        NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed_final', 'needs_reconciliation')),
    result          jsonb       NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz NULL,
    retain_until    timestamptz NULL,               -- never set while unresolved: unresolved records never expire
    PRIMARY KEY (scope_key, principal_id, operation, key_hash),
    CHECK (scope_key = 'silo:' || silo_id),
    CHECK (retain_until IS NULL OR (completed_at IS NOT NULL AND retain_until >= completed_at + interval '90 days'))
);

-- Transactional outbox (spec 7.1, contracts event/outbox-message).
CREATE TABLE silokit_outbox_messages (
    silo_id          text        NOT NULL,
    event_id         text        PRIMARY KEY CHECK (event_id ~ '^evt_[0-9A-HJKMNP-TV-Z]{26}$'),
    event            jsonb       NOT NULL,          -- the full contract envelope
    status           text        NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'publishing', 'published', 'dead_lettered')),
    attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  timestamptz NULL DEFAULT now(),
    lease_until      timestamptz NULL,
    lease_token      text        NULL,              -- only the worker holding the lease may settle
    published_at     timestamptz NULL,
    last_error_code  text        NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX silokit_outbox_due_idx ON silokit_outbox_messages (next_attempt_at) WHERE status = 'pending';

-- Row-level security on every Silo table, forced so the owner obeys it too.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['silokit_audit_records', 'silokit_idempotency_records', 'silokit_outbox_messages'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY silokit_silo_isolation ON %I USING (silo_id = silokit_current_silo()) '
                       'WITH CHECK (silo_id = silokit_current_silo())', t);
    END LOOP;
END $$;
