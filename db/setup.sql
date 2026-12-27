-- Run once as the PostgreSQL superuser:  psql -U postgres -f db/setup.sql
-- Asks you to choose a password for the "monitor" user (use it as MONITOR_DB_PASSWORD).
\set ON_ERROR_STOP on
CREATE ROLE monitor LOGIN;
\password monitor
CREATE DATABASE monitor OWNER monitor;
REVOKE ALL ON DATABASE monitor FROM PUBLIC;
