-- SiloKit Core: Hub database (spec 2.4, 3.1). Identity and control plane only. Never money.
-- Migrations only add (spec 3.6). UNTESTED until PostgreSQL integration tests run.

CREATE TABLE silokit_silos (
    silo_id          text        PRIMARY KEY
                                 CHECK (silo_id ~ '^SILO-[A-Z0-9]+(-[A-Z0-9]+)*$' AND length(silo_id) <= 64),
    kind             text        NOT NULL CHECK (kind IN ('tenant', 'platform')),
    status           text        NOT NULL CHECK (status IN ('provisioning', 'active', 'suspended', 'migrating',
                                                            'deleting', 'deleted', 'provisioning_failed')),
    country          text        NOT NULL CHECK (country ~ '^[A-Z]{2}$'),
    timezone         text        NOT NULL,
    placement_ref    text        NOT NULL, -- opaque; never a connection string
    registry_version bigint      NOT NULL DEFAULT 1 CHECK (registry_version >= 1),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE silokit_persons (
    person_id  text        PRIMARY KEY CHECK (person_id ~ '^per_[0-9A-HJKMNP-TV-Z]{26}$'),
    status     text        NOT NULL CHECK (status IN ('active', 'suspended', 'deactivated', 'erased')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE silokit_personas (
    persona_id         text        PRIMARY KEY CHECK (persona_id ~ '^psn_[0-9A-HJKMNP-TV-Z]{26}$'),
    person_id          text        NOT NULL REFERENCES silokit_persons (person_id),
    silo_id            text        NOT NULL REFERENCES silokit_silos (silo_id),
    role               text        NOT NULL CHECK (role <> ''),
    status             text        NOT NULL CHECK (status IN ('invited', 'active', 'suspended', 'revoked')),
    membership_version bigint      NOT NULL DEFAULT 1 CHECK (membership_version >= 1),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX silokit_personas_person_idx ON silokit_personas (person_id);

CREATE TABLE silokit_service_principals (
    service_principal_id text        PRIMARY KEY CHECK (service_principal_id ~ '^spn_[0-9A-HJKMNP-TV-Z]{26}$'),
    name                 text        NOT NULL,
    owner                text        NOT NULL,
    purpose              text        NOT NULL,
    permitted_actions    text[]      NOT NULL DEFAULT '{}',
    silo_id              text        NULL REFERENCES silokit_silos (silo_id), -- NULL = Hub scope; no wildcard exists
    credential_ref       text        NOT NULL CHECK (credential_ref ~ '^vault://[A-Za-z0-9/_.-]+$'),
    expires_at           timestamptz NULL,
    rotation_days        integer     NULL CHECK (rotation_days BETWEEN 1 AND 365),
    status               text        NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
    created_at           timestamptz NOT NULL DEFAULT now()
);
