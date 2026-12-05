\set ON_ERROR_STOP on
SELECT format('CREATE ROLE nova_migrator LOGIN PASSWORD %L', :'migration_password') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_migrator') \gexec
SELECT format('ALTER ROLE nova_migrator PASSWORD %L', :'migration_password') \gexec
SELECT format('CREATE ROLE nova_runtime LOGIN PASSWORD %L', :'runtime_password') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_runtime') \gexec
SELECT format('ALTER ROLE nova_runtime PASSWORD %L', :'runtime_password') \gexec
SELECT 'CREATE DATABASE nova OWNER nova_migrator' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'nova') \gexec
ALTER DATABASE nova OWNER TO nova_migrator;
\connect nova
ALTER SCHEMA public OWNER TO nova_migrator;
GRANT CONNECT ON DATABASE nova TO nova_runtime;
GRANT USAGE ON SCHEMA public TO nova_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO nova_runtime;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO nova_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE nova_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO nova_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE nova_migrator IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO nova_runtime;
