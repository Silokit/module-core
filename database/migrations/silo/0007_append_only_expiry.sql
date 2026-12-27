-- Append-only tables whose old rows expire (D70, amendment v12.1.35; rule application.append-only). An application's
-- migration marks one of its own append-only tables:
--     SELECT silokit_append_only_expires('rankini_api_audit_logs', 'at', interval '90 days');
-- and from then on the append-only guard lets a DELETE through only for a row older than `keep`, in a transaction where
-- Core's AppendOnlyExpiry has set `silokit.expiring` to that table. UPDATE and TRUNCATE are still refused. `keep` is
-- at least 7 days and can be lengthened, never shortened. SiloKit's own tables can't be marked.
CREATE TABLE silokit_append_only_expiry (
    table_name  text        PRIMARY KEY,
    at_column   text        NOT NULL,
    keep        interval    NOT NULL CHECK (keep >= interval '7 days'),
    marked_at   timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION silokit_append_only_expires(t regclass, at_column text, keep interval) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
DECLARE
    tname text := (SELECT c.relname FROM pg_class c WHERE c.oid = t);
    old  interval;
BEGIN
    IF tname LIKE 'silokit\_%' THEN
        RAISE EXCEPTION 'SiloKit''s own table % can''t expire', tname USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = t AND tgname = 'silokit_append_only_rows') THEN
        RAISE EXCEPTION '% is not append-only: call silokit_append_only() first', tname USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = t AND attname = at_column AND NOT attisdropped AND attnotnull
                   AND atttypid = 'timestamptz'::regtype) THEN
        RAISE EXCEPTION '%.% must be a timestamptz NOT NULL column', tname, at_column USING ERRCODE = 'check_violation';
    END IF;
    IF keep < interval '7 days' THEN
        RAISE EXCEPTION 'an append-only table keeps its rows at least 7 days' USING ERRCODE = 'check_violation';
    END IF;
    SELECT e.keep INTO old FROM silokit_append_only_expiry e WHERE e.table_name = tname;
    IF old IS NOT NULL AND keep < old THEN
        RAISE EXCEPTION '% keeps rows %; a shorter period needs a new decision', tname, old USING ERRCODE = 'check_violation';
    END IF;
    INSERT INTO silokit_append_only_expiry (table_name, at_column, keep) VALUES (tname, at_column, keep)
    ON CONFLICT (table_name) DO UPDATE SET at_column = EXCLUDED.at_column, keep = EXCLUDED.keep, marked_at = now();
END $$;

-- What the guard reads, whatever the caller's grants.
CREATE FUNCTION silokit_append_only_expiry_of(t_name text) RETURNS TABLE (at_column text, keep interval)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path FROM CURRENT AS $$
    SELECT e.at_column, e.keep FROM silokit_append_only_expiry e WHERE e.table_name = t_name
$$;

CREATE OR REPLACE FUNCTION silokit_append_only_guard() RETURNS trigger LANGUAGE plpgsql AS
$$
DECLARE
    rule record;
BEGIN
    IF TG_OP = 'DELETE' AND TG_LEVEL = 'ROW' AND current_setting('silokit.expiring', true) = TG_TABLE_NAME THEN
        SELECT * INTO rule FROM silokit_append_only_expiry_of(TG_TABLE_NAME);
        IF FOUND AND (to_jsonb(OLD) ->> rule.at_column)::timestamptz < now() - rule.keep THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
