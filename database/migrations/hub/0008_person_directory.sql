-- PERSON directory for applications and framework integrations (adoption track D38 T1.2; contracts
-- identity 1.0.0-rc.2, rules identity.auth-ref-unique, identity.lookup; docs/framework-integration.md).
-- Migrations only add.

ALTER TABLE silokit_persons
    ADD COLUMN display_name text NULL CHECK (display_name IS NULL OR char_length(display_name) BETWEEN 1 AND 200);

-- An authentication reference belongs to at most one PERSON in the Hub: the primary key is the rule.
-- Matched exactly; never an email address or phone number (the integration's subject is opaque).
CREATE TABLE silokit_auth_refs (
    provider   text        NOT NULL CHECK (provider ~ '^((app|app-guest):[a-z0-9][a-z0-9._-]{0,99}|[a-z][a-z0-9._-]{0,99})$'),
    subject    text        NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 200 AND subject !~ '[[:space:][:cntrl:]]'),
    person_id  text        NOT NULL REFERENCES silokit_persons (person_id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject)
);
CREATE INDEX silokit_auth_refs_person_idx ON silokit_auth_refs (person_id);

ALTER TABLE silokit_personas
    ADD COLUMN attributes jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(attributes) = 'object');

-- Hub-scoped idempotency (contracts idempotency/record, scope "hub"). Rule idempotency.atomic-completion:
-- a record is written in the same Hub transaction as the effect, so it is never visible without it,
-- and a concurrent request with the same key waits on the primary key and then replays the result.
CREATE TABLE silokit_hub_idempotency_records (
    principal_id text        NOT NULL,
    operation    text        NOT NULL,
    key_hash     text        NOT NULL CHECK (key_hash ~ '^sha256:[0-9a-f]{64}$'),
    request_hash text        NOT NULL CHECK (request_hash ~ '^sha256:[0-9a-f]{64}$'),
    status       text        NOT NULL CHECK (status IN ('completed', 'failed_final')),
    result       jsonb       NOT NULL,
    completed_at timestamptz NOT NULL DEFAULT now(),
    retain_until timestamptz NOT NULL DEFAULT now() + interval '90 days',
    PRIMARY KEY (principal_id, operation, key_hash),
    CHECK (retain_until >= completed_at + interval '90 days')
);
