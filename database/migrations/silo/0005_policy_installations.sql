-- Policy installation through a sensitive change (adoption track D38 T1.2; contracts policy/installation,
-- lifecycle policy-document, rule policy.install). Migrations only add.
--
-- `active` stays the switch Policy evaluation reads (one active document per Silo, unique index in
-- 0002). `status` is NULL only on documents seeded before this migration, which read as active or
-- superseded from `active`; every document installed through a change carries its full record.
ALTER TABLE silokit_policy_documents
    ADD COLUMN status               text        NULL CHECK (status IN ('proposed', 'active', 'superseded', 'rejected')),
    ADD COLUMN document_digest      text        NULL CHECK (document_digest ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN change_id            text        NULL CHECK (change_id ~ '^chg_[0-9A-HJKMNP-TV-Z]{26}$'),
    ADD COLUMN supersedes_policy_id text        NULL CHECK (supersedes_policy_id ~ '^pol_[0-9A-HJKMNP-TV-Z]{26}$'),
    ADD COLUMN proposed_by          text        NULL CHECK (btrim(proposed_by) <> ''),
    ADD COLUMN reason               text        NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    ADD COLUMN proposed_at          timestamptz NULL,
    ADD COLUMN activated_at         timestamptz NULL,
    ADD COLUMN closed_at            timestamptz NULL,
    ADD CONSTRAINT silokit_policy_status_matches_active CHECK (status IS NULL OR (status = 'active') = active),
    -- Only a seeded document, superseded, has a status without a change.
    ADD CONSTRAINT silokit_policy_installed_through_change CHECK (status IS NULL
        OR (status = 'superseded' AND change_id IS NULL)
        OR (document_digest IS NOT NULL AND change_id IS NOT NULL AND proposed_by IS NOT NULL AND reason IS NOT NULL AND proposed_at IS NOT NULL)),
    ADD CONSTRAINT silokit_policy_status_times CHECK (status IS NULL
        OR (status = 'proposed' AND activated_at IS NULL AND closed_at IS NULL)
        OR (status = 'active' AND activated_at IS NOT NULL AND closed_at IS NULL)
        OR (status = 'superseded' AND activated_at IS NOT NULL AND closed_at IS NOT NULL)
        OR (status = 'rejected' AND activated_at IS NULL AND closed_at IS NOT NULL));

-- A document never changes after it is proposed; only its lifecycle moves, and only forward. Rows are
-- deleted only when the whole Silo is erased (PgSiloStorage::ERASABLE).
CREATE FUNCTION silokit_policy_documents_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.silo_id, NEW.policy_id, NEW.version, NEW.document, NEW.document_digest, NEW.change_id, NEW.proposed_by, NEW.reason, NEW.proposed_at)
        IS DISTINCT FROM (OLD.silo_id, OLD.policy_id, OLD.version, OLD.document, OLD.document_digest, OLD.change_id, OLD.proposed_by, OLD.reason, OLD.proposed_at) THEN
        RAISE EXCEPTION 'a policy document is never edited: propose a new version' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status IS NOT NULL AND NEW.status IS DISTINCT FROM OLD.status AND (OLD.status, NEW.status) NOT IN (
        ('proposed', 'active'), ('proposed', 'rejected'), ('active', 'superseded')) THEN
        RAISE EXCEPTION 'policy document % -> % is not a contract transition', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status IS NULL AND NEW.active IS DISTINCT FROM OLD.active AND NOT (OLD.active AND NEW.status = 'superseded') THEN
        RAISE EXCEPTION 'a seeded document only leaves the active state by being superseded' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER silokit_policy_documents_guard BEFORE UPDATE ON silokit_policy_documents
    FOR EACH ROW EXECUTE FUNCTION silokit_policy_documents_guard();
