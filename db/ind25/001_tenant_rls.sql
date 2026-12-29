-- IND25: synthetic disposable PostgreSQL cluster ONLY. Never run against
-- existing databases, operational data, SQLite migrations or a cloud instance.
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'qualityrpa_ind25'
       OR session_user <> 'qrp_bootstrap'
       OR inet_server_addr() IS NOT NULL
       OR current_setting('listen_addresses') <> ''
       OR current_setting('qualityrpa.ind25_disposable', true) IS DISTINCT FROM 'yes'
    THEN RAISE EXCEPTION 'IND25 disposable-cluster guard refused migration';
    END IF;
END
$guard$;

CREATE ROLE qrp_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE qrp_runtime NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON DATABASE qualityrpa_ind25 FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE qualityrpa_ind25 TO qrp_runtime;
CREATE SCHEMA qrp_private AUTHORIZATION qrp_owner;
CREATE SCHEMA qrp_pilot AUTHORIZATION qrp_owner;
REVOKE ALL ON SCHEMA qrp_private, qrp_pilot FROM PUBLIC;

SET LOCAL ROLE qrp_owner;

-- Offline trusted provisioning only. Runtime users cannot read or edit the
-- mapping, create identities or change status. Names are actual SQL login
-- principals, not HTTP headers or application-provided tenant identifiers.
CREATE TABLE qrp_private.tenant_registry (
    tenant_id text PRIMARY KEY CHECK (tenant_id ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
    db_login name NOT NULL UNIQUE,
    active boolean NOT NULL DEFAULT true
);

-- A caller-controlled GUC alone is NOT authentication. Require BOTH the
-- original authenticated PostgreSQL role and matching transaction context.
-- SESSION_USER remains the login identity when SET ROLE/SECURITY DEFINER runs.
CREATE FUNCTION qrp_private.authorized_tenant()
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
    SELECT r.tenant_id
    FROM qrp_private.tenant_registry AS r
    WHERE r.db_login = SESSION_USER
      AND r.active
      AND r.tenant_id = NULLIF(pg_catalog.current_setting('qualityrpa.tenant', true), '')
$fn$;
REVOKE ALL ON FUNCTION qrp_private.authorized_tenant() FROM PUBLIC;
GRANT USAGE ON SCHEMA qrp_private, qrp_pilot TO qrp_runtime;
GRANT EXECUTE ON FUNCTION qrp_private.authorized_tenant() TO qrp_runtime;

-- Three demonstrative module identifiers; no real business tables or text.
-- Tenant is included in every primary and foreign key of the scoped data.
CREATE TABLE qrp_pilot.records (
    tenant_id text NOT NULL REFERENCES qrp_private.tenant_registry(tenant_id),
    module text NOT NULL CHECK (module IN ('estoque','pcp','nao-conformidades')),
    record_id text NOT NULL CHECK (record_id ~ '^DEMO-R-[a-f0-9]{32}$'),
    owner_demo text NOT NULL CHECK (owner_demo ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
    reviewer_demo text CHECK (reviewer_demo ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
    state text NOT NULL DEFAULT 'rascunho'
      CHECK (state IN ('rascunho','enviado','validado_demo','rejeitado_demo')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, module, record_id),
    CHECK (reviewer_demo IS NULL OR reviewer_demo <> owner_demo),
    CHECK ((state IN ('validado_demo','rejeitado_demo')) = (reviewer_demo IS NOT NULL))
);
CREATE TABLE qrp_pilot.record_events (
    tenant_id text NOT NULL,
    module text NOT NULL,
    record_id text NOT NULL,
    event_id text NOT NULL CHECK (event_id ~ '^DEMO-E-[a-f0-9]{32}$'),
    event_code text NOT NULL CHECK (event_code IN ('created','submitted','reviewed')),
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, module, record_id, event_id),
    FOREIGN KEY (tenant_id, module, record_id)
        REFERENCES qrp_pilot.records(tenant_id, module, record_id)
);

ALTER TABLE qrp_pilot.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_pilot.records FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_pilot.record_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_pilot.record_events FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_records ON qrp_pilot.records
    FOR ALL TO qrp_runtime
    USING (tenant_id = (SELECT qrp_private.authorized_tenant()))
    WITH CHECK (tenant_id = (SELECT qrp_private.authorized_tenant()));
CREATE POLICY tenant_record_events ON qrp_pilot.record_events
    FOR ALL TO qrp_runtime
    USING (tenant_id = (SELECT qrp_private.authorized_tenant()))
    WITH CHECK (tenant_id = (SELECT qrp_private.authorized_tenant()));

REVOKE ALL ON ALL TABLES IN SCHEMA qrp_private, qrp_pilot FROM PUBLIC;
GRANT SELECT, INSERT ON qrp_pilot.records TO qrp_runtime;
GRANT UPDATE (state, reviewer_demo, updated_at) ON qrp_pilot.records TO qrp_runtime;
GRANT SELECT, INSERT ON qrp_pilot.record_events TO qrp_runtime;
-- No DELETE, TRUNCATE, DDL, role grant, registry or event modification access.
COMMIT;
