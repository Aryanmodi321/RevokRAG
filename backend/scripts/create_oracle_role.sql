-- Read-only login for RevokRAG's independent permission oracle.
-- Run once as a PostgreSQL superuser (or a role with CREATEROLE), connected to
-- the RevokRAG database, after `alembic upgrade head`:
--
--   psql -h 127.0.0.1 -U postgres -d revokrag -v oracle_password="'<random>'" -f scripts/create_oracle_role.sql
--
-- Then set ORACLE_POSTGRES_USER=revokrag_oracle and ORACLE_POSTGRES_PASSWORD=<random>
-- in backend/.env. /health then reports "oracle_login": "separate".
-- The role can read only the two tables the oracle needs and can write nothing.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'revokrag_oracle') THEN
    CREATE ROLE revokrag_oracle LOGIN NOINHERIT NOCREATEDB NOCREATEROLE;
  END IF;
END
$$;

ALTER ROLE revokrag_oracle PASSWORD :oracle_password;
ALTER ROLE revokrag_oracle SET default_transaction_read_only = on;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM revokrag_oracle;
GRANT USAGE ON SCHEMA public TO revokrag_oracle;
GRANT SELECT ON public.permissions, public.documents TO revokrag_oracle;
