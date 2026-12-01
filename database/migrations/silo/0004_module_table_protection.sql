-- Row-level security for module tables, through Core (spec 3.3.4; Never Raw forbids modules from
-- touching row-level security themselves). A module migration calls
--     SELECT silokit_protect_table('ecommerce_journals');
-- and gets exactly Core's isolation: enabled, FORCED (the owner obeys it too), and the standard
-- policy on silo_id. silokit_unprotected_tables() lists any table with a silo_id column that lacks
-- that protection; the migrator refuses to finish while it returns anything. Migrations only add.
CREATE FUNCTION silokit_protect_table(t regclass) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = t AND attname = 'silo_id' AND NOT attisdropped) THEN
        RAISE EXCEPTION 'table % has no silo_id column', t USING ERRCODE = 'check_violation';
    END IF;
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY silokit_silo_isolation ON %s USING (silo_id = silokit_current_silo()) '
                   'WITH CHECK (silo_id = silokit_current_silo())', t);
END $$;

CREATE FUNCTION silokit_unprotected_tables() RETURNS SETOF text LANGUAGE sql STABLE AS $$
    SELECT c.oid::regclass::text
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'silo_id' AND NOT a.attisdropped
    WHERE c.relkind IN ('r', 'p')
      AND NOT (c.relrowsecurity AND c.relforcerowsecurity
               AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'silokit_silo_isolation'))
    ORDER BY 1
$$;
