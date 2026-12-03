-- Sensitive changes (v12.1.1 §11.3–11.4; contracts deployment/change, sensitive-change machine,
-- rule change.digest): production deployments, DNS, database migrations, payment configuration and
-- security policy, approved for exactly the proposal they were approved on. In the Hub, so approvals
-- survive a Silo restore. Never deleted. Migrations only add.
CREATE TABLE silokit_changes (
    change_id            text        PRIMARY KEY CHECK (change_id ~ '^chg_[0-9A-HJKMNP-TV-Z]{26}$'),
    silo_id              text        NULL CHECK (silo_id ~ '^SILO-[A-Z0-9]+(-[A-Z0-9]+)*$'),
    type                 text        NOT NULL CHECK (type IN ('production_deployment', 'dns', 'database_migration', 'payment_configuration', 'security_policy')),
    stage                text        NOT NULL CHECK (stage IN ('detected', 'explained', 'proposed', 'authorized', 'rejected', 'executing', 'verifying', 'audited', 'failed', 'rolled_back')),
    proposed_by          text        NOT NULL CHECK (btrim(proposed_by) <> ''),
    before_state         jsonb       NOT NULL CHECK (jsonb_typeof(before_state) = 'object'),
    proposed_after_state jsonb       NOT NULL CHECK (jsonb_typeof(proposed_after_state) = 'object'),
    proposal_digest      text        NOT NULL CHECK (proposal_digest ~ '^sha256:[0-9a-f]{64}$'),
    rollback_strategy    text        NOT NULL CHECK (btrim(rollback_strategy) <> '' AND char_length(rollback_strategy) <= 2000),
    validation           jsonb       NULL,
    approval             jsonb       NULL,
    execution_result     text        NULL,
    audit_ids            jsonb       NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(audit_ids) = 'array'),
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT silokit_changes_approved_means_validated CHECK (stage NOT IN ('authorized', 'executing', 'verifying', 'audited')
        OR (approval IS NOT NULL AND COALESCE(validation ->> 'passed', 'false') = 'true')),
    -- NULL-safe throughout: a CHECK passes when its expression is NULL.
    CONSTRAINT silokit_changes_approval_bound CHECK (approval IS NULL
        OR (approval ->> 'proposal_digest' IS NOT DISTINCT FROM proposal_digest AND approval ->> 'approver' IS NOT NULL
            AND approval ->> 'approver' IS DISTINCT FROM proposed_by))
);
CREATE INDEX silokit_changes_silo ON silokit_changes (silo_id, type, stage);

CREATE FUNCTION silokit_changes_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'sensitive changes are never deleted' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.stage NOT IN ('detected', 'explained', 'proposed') OR NEW.approval IS NOT NULL THEN
            RAISE EXCEPTION 'a change starts unapproved, at most proposed' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.change_id, NEW.silo_id, NEW.type, NEW.proposed_by, NEW.before_state, NEW.proposed_after_state, NEW.proposal_digest, NEW.rollback_strategy, NEW.created_at)
        IS DISTINCT FROM (OLD.change_id, OLD.silo_id, OLD.type, OLD.proposed_by, OLD.before_state, OLD.proposed_after_state, OLD.proposal_digest, OLD.rollback_strategy, OLD.created_at) THEN
        RAISE EXCEPTION 'a change keeps its proposal: changing it voids the approval, so propose a new change' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.approval IS NOT NULL AND NEW.approval IS DISTINCT FROM OLD.approval THEN
        RAISE EXCEPTION 'an approval is never edited' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.approval IS NULL AND NEW.approval IS NOT NULL AND NOT (OLD.stage = 'proposed' AND NEW.stage = 'authorized') THEN
        RAISE EXCEPTION 'a change is approved only when it moves from proposed to authorized' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.stage NOT IN ('detected', 'explained', 'proposed') AND NEW.validation IS DISTINCT FROM OLD.validation THEN
        RAISE EXCEPTION 'validation is fixed once a change is decided' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.stage <> OLD.stage AND (OLD.stage, NEW.stage) NOT IN (
        ('detected', 'explained'), ('explained', 'proposed'), ('proposed', 'authorized'), ('proposed', 'rejected'), ('authorized', 'executing'),
        ('executing', 'verifying'), ('verifying', 'audited'), ('executing', 'failed'), ('verifying', 'failed'), ('failed', 'rolled_back'),
        ('rolled_back', 'audited')) THEN
        RAISE EXCEPTION 'change % -> % is not a contract transition', OLD.stage, NEW.stage USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;
CREATE TRIGGER silokit_changes_guard BEFORE INSERT OR UPDATE OR DELETE ON silokit_changes
    FOR EACH ROW EXECUTE FUNCTION silokit_changes_guard();
CREATE FUNCTION silokit_changes_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'sensitive changes are never truncated' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER silokit_changes_no_truncate BEFORE TRUNCATE ON silokit_changes FOR EACH STATEMENT EXECUTE FUNCTION silokit_changes_no_truncate();
