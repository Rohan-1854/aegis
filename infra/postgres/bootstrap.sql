-- Idempotently provision roles on fresh and existing dedicated clusters.
BEGIN;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_owner') THEN
        EXECUTE 'CREATE ROLE aegis_owner';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_gate') THEN
        EXECUTE 'CREATE ROLE aegis_gate';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_recovery_owner') THEN
        EXECUTE 'CREATE ROLE aegis_recovery_owner';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_api') THEN
        EXECUTE 'CREATE ROLE aegis_api';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_worker') THEN
        EXECUTE 'CREATE ROLE aegis_worker';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_migrator') THEN
        EXECUTE 'CREATE ROLE aegis_migrator';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_api_login') THEN
        EXECUTE 'CREATE ROLE aegis_api_login';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_worker_login') THEN
        EXECUTE 'CREATE ROLE aegis_worker_login';
    END IF;
END
$$;
ALTER ROLE aegis_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_gate NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_recovery_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_api NOLOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_worker NOLOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_migrator NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_api_login NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE aegis_worker_login NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
-- The schema owner also maintains functions owned by the non-login definer.
-- No runtime identity belongs to either group.
GRANT aegis_gate TO aegis_owner WITH INHERIT TRUE, SET TRUE;
GRANT aegis_recovery_owner TO aegis_owner WITH INHERIT TRUE, SET TRUE;
REVOKE aegis_recovery_owner FROM aegis_api_login, aegis_worker_login, aegis_api, aegis_worker, aegis_gate;
GRANT aegis_owner TO aegis_migrator WITH INHERIT FALSE, SET TRUE;
REVOKE aegis_owner, aegis_gate, aegis_worker FROM aegis_api_login;
REVOKE aegis_owner, aegis_gate, aegis_api FROM aegis_worker_login;
GRANT aegis_api TO aegis_api_login WITH INHERIT TRUE, SET FALSE;
GRANT aegis_worker TO aegis_worker_login WITH INHERIT TRUE, SET FALSE;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO aegis_owner WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE aegis_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE aegis_gate REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE aegis_recovery_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
COMMIT;
