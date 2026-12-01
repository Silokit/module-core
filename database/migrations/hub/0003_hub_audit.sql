-- Hub audit stream (spec 9.1): Hub-level and Silo lifecycle actions. Append-only, hash-chained.
-- Migrations only add. UNTESTED until PostgreSQL integration tests run.
CREATE TABLE silokit_hub_audit_records (
    sequence      numeric(20) PRIMARY KEY CHECK (sequence >= 1),
    audit_id      text        NOT NULL UNIQUE,
    silo_id       text        NULL,          -- the Silo the record is about, if any
    record        jsonb       NOT NULL,      -- the full contract record, including hash
    hash          text        NOT NULL CHECK (hash ~ '^sha256:[0-9a-f]{64}$'),
    previous_hash text        NULL,
    recorded_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX silokit_hub_audit_silo_idx ON silokit_hub_audit_records (silo_id);
CREATE TRIGGER silokit_hub_audit_append_only BEFORE UPDATE OR DELETE ON silokit_hub_audit_records
    FOR EACH ROW EXECUTE FUNCTION silokit_hub_append_only();
CREATE TRIGGER silokit_hub_audit_no_truncate BEFORE TRUNCATE ON silokit_hub_audit_records
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_hub_append_only();
