-- PERSON erasure (D68, rule identity.erasure). One erasure per PERSON. Its Silo tombstones go in
-- silokit_tombstones (subject_type person_data, subject_ref the person id); its Hub tombstone has no Silo, so
-- it goes here: silokit_tombstones.silo_id is NOT NULL and the Migrator refuses the DROP that would relax it.
CREATE TABLE silokit_person_erasures (
    person_id          text        PRIMARY KEY REFERENCES silokit_persons (person_id),
    retention_plan_ref text        NOT NULL CHECK (btrim(retention_plan_ref) <> '' AND char_length(retention_plan_ref) <= 200),
    ordered_at         timestamptz NOT NULL,
    applied_at         timestamptz NULL,
    overdue_signalled_at timestamptz NULL
);
CREATE INDEX silokit_person_erasures_open_idx ON silokit_person_erasures (ordered_at) WHERE applied_at IS NULL;

CREATE TABLE silokit_person_tombstones (
    tombstone_id       text        PRIMARY KEY CHECK (tombstone_id ~ '^tmb_[0-9A-HJKMNP-TV-Z]{26}$'),
    person_id          text        NOT NULL UNIQUE REFERENCES silokit_person_erasures (person_id),
    retention_plan_ref text        NOT NULL CHECK (retention_plan_ref <> ''),
    recorded_at        timestamptz NOT NULL,
    applied_at         timestamptz NULL,
    audit_id           text        NOT NULL
);
CREATE INDEX silokit_tombstones_person_idx ON silokit_tombstones (subject_ref) WHERE subject_type = 'person_data';

-- Tombstones are protected against removal (spec 9.3): append-only, except that applied_at may be set once (a
-- re-application after a restore leaves it). An erasure may only gain applied_at and its overdue signal time.
CREATE FUNCTION silokit_person_erasure_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'silokit_person_tombstones'
       AND OLD.applied_at IS NULL AND NEW.applied_at IS NOT NULL AND (to_jsonb(NEW) - 'applied_at') = (to_jsonb(OLD) - 'applied_at') THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'silokit_person_erasures'
       AND (OLD.applied_at IS NULL OR NEW.applied_at = OLD.applied_at)
       AND (OLD.overdue_signalled_at IS NULL OR NEW.overdue_signalled_at = OLD.overdue_signalled_at)
       AND (to_jsonb(NEW) - 'applied_at' - 'overdue_signalled_at') = (to_jsonb(OLD) - 'applied_at' - 'overdue_signalled_at') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;
CREATE TRIGGER silokit_person_tombstones_guard BEFORE UPDATE OR DELETE ON silokit_person_tombstones
    FOR EACH ROW EXECUTE FUNCTION silokit_person_erasure_guard();
CREATE TRIGGER silokit_person_tombstones_no_truncate BEFORE TRUNCATE ON silokit_person_tombstones
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_person_erasure_guard();
CREATE TRIGGER silokit_person_erasures_guard BEFORE UPDATE OR DELETE ON silokit_person_erasures
    FOR EACH ROW EXECUTE FUNCTION silokit_person_erasure_guard();
CREATE TRIGGER silokit_person_erasures_no_truncate BEFORE TRUNCATE ON silokit_person_erasures
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_person_erasure_guard();

-- A legal hold on one PERSON (D68 E4): while unreleased, erasure is refused. Released, never deleted.
CREATE TABLE silokit_person_legal_holds (
    person_id   text        NOT NULL REFERENCES silokit_persons (person_id),
    hold_ref    text        NOT NULL CHECK (btrim(hold_ref) <> '' AND char_length(hold_ref) <= 200),
    placed_at   timestamptz NOT NULL,
    released_at timestamptz NULL,
    PRIMARY KEY (person_id, hold_ref)
);
