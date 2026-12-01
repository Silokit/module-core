-- Silo Policy documents (spec 3.2, 8; contracts policy/document). At most one active document per
-- Silo; a Silo with none denies everything. Migrations only add. UNTESTED until PostgreSQL runs.
CREATE TABLE silokit_policy_documents (
    silo_id     text        NOT NULL,
    policy_id   text        PRIMARY KEY CHECK (policy_id ~ '^pol_[0-9A-HJKMNP-TV-Z]{26}$'),
    version     text        NOT NULL,
    document    jsonb       NOT NULL,   -- the full contract policy document
    active      boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (document ->> 'silo_id' = silo_id AND document ->> 'policy_id' = policy_id AND document ->> 'version' = version)
);
CREATE UNIQUE INDEX silokit_policy_one_active ON silokit_policy_documents (silo_id) WHERE active;

ALTER TABLE silokit_policy_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE silokit_policy_documents FORCE ROW LEVEL SECURITY;
CREATE POLICY silokit_silo_isolation ON silokit_policy_documents
    USING (silo_id = silokit_current_silo()) WITH CHECK (silo_id = silokit_current_silo());
