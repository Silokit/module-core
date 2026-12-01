-- Recovery reports (spec 12.2.2; contracts security/recovery-report). Records when each service
-- resumed and when money operations were re-enabled. Migrations only add. UNTESTED until PostgreSQL runs.
CREATE TABLE silokit_recovery_reports (
    recovery_id text        PRIMARY KEY CHECK (recovery_id ~ '^rcv_[0-9A-HJKMNP-TV-Z]{26}$'),
    silo_id     text        NULL,       -- NULL for a full-platform recovery
    report      jsonb       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
