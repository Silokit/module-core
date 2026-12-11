-- Append-only tables (D53, rule application.append-only). A module or application migration calls
--     SELECT silokit_append_only('rankini_order_events');
-- and the table refuses UPDATE, DELETE and TRUNCATE whatever the grants, as silokit_audit_records does.
CREATE FUNCTION silokit_append_only_guard() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege'; END $$;

CREATE FUNCTION silokit_append_only(t regclass) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format('CREATE TRIGGER silokit_append_only_rows BEFORE UPDATE OR DELETE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION silokit_append_only_guard()', t);
    EXECUTE format('CREATE TRIGGER silokit_append_only_truncate BEFORE TRUNCATE ON %s '
                   'FOR EACH STATEMENT EXECUTE FUNCTION silokit_append_only_guard()', t);
END $$;
