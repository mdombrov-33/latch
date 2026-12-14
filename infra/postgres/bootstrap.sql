\set VERBOSITY terse
\getenv app_password LATCH_APP_PASSWORD
\getenv migration_password LATCH_MIGRATION_PASSWORD
\getenv dbos_password LATCH_DBOS_PASSWORD
\getenv keycloak_password LATCH_KEYCLOAK_PASSWORD
\getenv expiry_password LATCH_EXPIRY_PASSWORD
\getenv workflow_password LATCH_WORKFLOW_PASSWORD

-- Password-bearing role statements must stay out of server logs.
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SET password_encryption = 'scram-sha-256';
SELECT pg_advisory_lock(120271, 2);

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', name, password)
FROM (VALUES
    ('latch_app', :'app_password'),
    ('latch_expiry', :'expiry_password'),
    ('latch_workflow', :'workflow_password'),
    ('latch_migration', :'migration_password'),
    ('latch_dbos', :'dbos_password'),
    ('latch_keycloak', :'keycloak_password')
) AS roles(name, password)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name)
\gexec

SELECT format('CREATE ROLE %I NOLOGIN', name)
FROM (VALUES ('latch_audit_append'), ('latch_audit_reader')) AS roles(name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name)
\gexec

GRANT latch_audit_append, latch_audit_reader TO latch_migration WITH INHERIT FALSE, SET TRUE;

SELECT format('CREATE DATABASE %I OWNER %I ALLOW_CONNECTIONS false', name, owner)
FROM (VALUES
    ('latch_app_test', 'latch_migration'),
    ('latch_dbos_test', 'latch_dbos'),
    ('latch_keycloak_test', 'latch_keycloak')
) AS databases(name, owner)
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = name)
\gexec

BEGIN;
REVOKE ALL ON DATABASE postgres, template1, latch_app_test, latch_dbos_test, latch_keycloak_test FROM PUBLIC;
GRANT CONNECT ON DATABASE latch_app_test TO latch_app, latch_expiry, latch_workflow;
ALTER DATABASE latch_app_test ALLOW_CONNECTIONS true;
ALTER DATABASE latch_dbos_test ALLOW_CONNECTIONS true;
ALTER DATABASE latch_keycloak_test ALLOW_CONNECTIONS true;
COMMIT;

-- Reconnecting releases the session advisory lock. Schema setup is independently idempotent.
\connect latch_app_test
BEGIN;
SELECT pg_advisory_xact_lock(120271, 2);
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS access_agent AUTHORIZATION latch_migration;
GRANT USAGE ON SCHEMA access_agent TO latch_app, latch_expiry, latch_workflow;
COMMIT;
