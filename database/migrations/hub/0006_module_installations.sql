-- Module registry records (spec 5.5; contracts module/installation, module-installation lifecycle).
-- The database enforces the lifecycle too: rows start as requested, move only along contract
-- transitions, never change identity, and are never deleted. Migrations only add.
CREATE TABLE silokit_module_installations (
    installation_id           text        PRIMARY KEY CHECK (installation_id ~ '^mdi_[0-9A-HJKMNP-TV-Z]{26}$'),
    scope                     jsonb       NOT NULL CHECK (scope = '{"type":"hub"}'::jsonb
                                  OR (scope ->> 'type' = 'silo' AND scope ->> 'silo_id' ~ '^SILO-[A-Z0-9]+(-[A-Z0-9]+)*$' AND scope - 'type' - 'silo_id' = '{}'::jsonb)),
    name                      text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{1,63}$'),
    pinned_version            text        NOT NULL CHECK (pinned_version ~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'),
    artifact_digest           text        NOT NULL CHECK (artifact_digest ~ '^sha256:[0-9a-f]{64}$'),
    status                    text        NOT NULL CHECK (status IN ('requested', 'validating', 'rejected', 'installed', 'enabled', 'disabled')),
    authorization_decision_id text        NOT NULL CHECK (authorization_decision_id ~ '^dec_[0-9A-HJKMNP-TV-Z]{26}$'),
    rejection_code            text        NULL,
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'rejected') = (rejection_code IS NOT NULL))
);
CREATE INDEX silokit_module_installations_name_idx ON silokit_module_installations (name, status);

CREATE FUNCTION silokit_module_installation_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'module installations are never deleted' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'requested' THEN
            RAISE EXCEPTION 'a module installation starts as requested' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.installation_id, NEW.scope, NEW.name, NEW.pinned_version, NEW.authorization_decision_id, NEW.created_at)
        IS DISTINCT FROM (OLD.installation_id, OLD.scope, OLD.name, OLD.pinned_version, OLD.authorization_decision_id, OLD.created_at) THEN
        RAISE EXCEPTION 'a module installation keeps its identity' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.artifact_digest IS DISTINCT FROM OLD.artifact_digest AND OLD.status <> 'validating' THEN
        RAISE EXCEPTION 'the artifact digest is set only by validation' USING ERRCODE = 'check_violation';
    END IF;
    IF (OLD.status, NEW.status) NOT IN (('requested', 'validating'), ('validating', 'rejected'), ('validating', 'installed'),
        ('installed', 'enabled'), ('disabled', 'enabled'), ('enabled', 'disabled')) THEN
        RAISE EXCEPTION 'module installation % -> % is not a contract transition', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;
CREATE TRIGGER silokit_module_installations_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON silokit_module_installations
    FOR EACH ROW EXECUTE FUNCTION silokit_module_installation_lifecycle();
CREATE TRIGGER silokit_module_installations_no_truncate BEFORE TRUNCATE ON silokit_module_installations
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_hub_append_only();
