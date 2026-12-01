-- Silo lifecycle in the Hub (spec 3.6, 9.2, 9.3; F4 principle, F5). Control entries and tombstones
-- live outside the Silo data they govern and are append-only. Migrations only add.
-- UNTESTED until PostgreSQL integration tests run.

CREATE TABLE silokit_control_entries (
    control_entry_id text        PRIMARY KEY CHECK (control_entry_id ~ '^ctl_[0-9A-HJKMNP-TV-Z]{26}$'),
    silo_id          text        NOT NULL REFERENCES silokit_silos (silo_id),
    action           text        NOT NULL,      -- SUSPEND, REACTIVATE, DELETE
    from_status      text        NOT NULL,
    to_status        text        NOT NULL,
    reason           text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    actor_ref        text        NOT NULL,
    recorded_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE silokit_tombstones (
    tombstone_id       text        PRIMARY KEY CHECK (tombstone_id ~ '^tmb_[0-9A-HJKMNP-TV-Z]{26}$'),
    silo_id            text        NOT NULL REFERENCES silokit_silos (silo_id),
    subject_type       text        NOT NULL CHECK (subject_type IN ('silo', 'person_data', 'record_set')),
    subject_ref        text        NOT NULL,
    instruction        text        NOT NULL CHECK (instruction IN ('erase', 'de_identify', 'retain_restricted')),
    retention_plan_ref text        NOT NULL CHECK (retention_plan_ref <> ''),
    recorded_at        timestamptz NOT NULL,
    applied_at         timestamptz NULL,
    audit_id           text        NOT NULL
);

-- Append-only: control entries never change; a tombstone may only gain its applied_at, once.
CREATE FUNCTION silokit_hub_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'silokit_tombstones'
       AND OLD.applied_at IS NULL AND NEW.applied_at IS NOT NULL
       AND (to_jsonb(NEW) - 'applied_at') = (to_jsonb(OLD) - 'applied_at') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;
CREATE TRIGGER silokit_control_entries_append_only BEFORE UPDATE OR DELETE ON silokit_control_entries
    FOR EACH ROW EXECUTE FUNCTION silokit_hub_append_only();
CREATE TRIGGER silokit_tombstones_append_only BEFORE UPDATE OR DELETE ON silokit_tombstones
    FOR EACH ROW EXECUTE FUNCTION silokit_hub_append_only();
CREATE TRIGGER silokit_control_entries_no_truncate BEFORE TRUNCATE ON silokit_control_entries
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_hub_append_only();
CREATE TRIGGER silokit_tombstones_no_truncate BEFORE TRUNCATE ON silokit_tombstones
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_hub_append_only();

CREATE TABLE silokit_workflows (
    operation_id   text        PRIMARY KEY CHECK (operation_id ~ '^opr_[0-9A-HJKMNP-TV-Z]{26}$'),
    type           text        NOT NULL CHECK (type IN ('provision', 'suspend', 'reactivate', 'migrate', 'delete', 'restore', 'registry_change')),
    silo_id        text        NOT NULL,
    status         text        NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'compensating', 'compensated', 'needs_attention')),
    steps          jsonb       NOT NULL,
    correlation_id text        NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX silokit_workflows_attention_idx ON silokit_workflows (updated_at) WHERE status = 'needs_attention';

CREATE TABLE silokit_legal_holds (
    silo_id     text        NOT NULL REFERENCES silokit_silos (silo_id),
    hold_ref    text        NOT NULL,
    placed_at   timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz NULL,
    PRIMARY KEY (silo_id, hold_ref)
);

-- Hub-scoped events (lifecycle), committed with the registry change. Same lifecycle as the Silo outbox.
CREATE TABLE silokit_hub_outbox (
    event_id        text        PRIMARY KEY CHECK (event_id ~ '^evt_[0-9A-HJKMNP-TV-Z]{26}$'),
    event           jsonb       NOT NULL,
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'publishing', 'published', 'dead_lettered')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NULL DEFAULT now(),
    lease_until     timestamptz NULL,
    lease_token     text        NULL,
    published_at    timestamptz NULL,
    last_error_code text        NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
