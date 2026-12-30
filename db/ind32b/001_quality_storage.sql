-- IND32-B: disposable IND25 local lab only. No deployment or legacy import.
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'qualityrpa_ind25'
       OR session_user <> 'qrp_bootstrap'
       OR inet_server_addr() IS NOT NULL
       OR current_setting('listen_addresses') <> ''
       OR current_setting('qualityrpa.ind32b_disposable', true) IS DISTINCT FROM 'yes'
       OR to_regprocedure('qrp_private.authorized_tenant()') IS NULL
    THEN RAISE EXCEPTION 'IND32B disposable-cluster guard refused migration';
    END IF;
END
$guard$;

CREATE SCHEMA qrp_quality AUTHORIZATION qrp_owner;
REVOKE ALL ON SCHEMA qrp_quality FROM PUBLIC;
SET LOCAL ROLE qrp_owner;

-- Synthetic identifiers only. This is the initial storage boundary, not the
-- complete NC/SGQ state machine: there is deliberately no update permission.
CREATE TABLE qrp_quality.records (
    tenant_id text NOT NULL REFERENCES qrp_private.tenant_registry(tenant_id),
    kind text NOT NULL CHECK (kind IN ('nc','document','audit')),
    record_id text NOT NULL CHECK (record_id ~ '^DEMO-R-[a-f0-9]{32}$'),
    operation_id text NOT NULL CHECK (operation_id ~ '^DEMO-E-[a-f0-9]{32}$'),
    initial_state text GENERATED ALWAYS AS (CASE kind WHEN 'nc' THEN 'aberta'
        WHEN 'document' THEN 'rascunho' WHEN 'audit' THEN 'planejada' END) STORED,
    version integer NOT NULL DEFAULT 1 CHECK (version = 1),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id,kind,record_id)
);

CREATE TABLE qrp_quality.audit_links (
    tenant_id text NOT NULL,
    audit_kind text GENERATED ALWAYS AS ('audit'::text) STORED,
    audit_id text NOT NULL,
    target_kind text NOT NULL CHECK (target_kind IN ('nc','document')),
    target_id text NOT NULL,
    operation_id text NOT NULL CHECK (operation_id ~ '^DEMO-E-[a-f0-9]{32}$'),
    PRIMARY KEY (tenant_id,audit_id,target_kind,target_id),
    FOREIGN KEY (tenant_id,audit_kind,audit_id) REFERENCES qrp_quality.records(tenant_id,kind,record_id),
    FOREIGN KEY (tenant_id,target_kind,target_id) REFERENCES qrp_quality.records(tenant_id,kind,record_id)
);

-- One immutable receipt per tenant/operation across both insertion paths.
-- No direct event write grant to runtime. The row and event commit together.
CREATE TABLE qrp_quality.events (
    tenant_id text NOT NULL,
    operation_id text NOT NULL CHECK (operation_id ~ '^DEMO-E-[a-f0-9]{32}$'),
    record_kind text NOT NULL,
    record_id text NOT NULL,
    event_code text NOT NULL CHECK (event_code IN ('created','linked')),
    target_kind text,
    target_id text,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id,operation_id),
    FOREIGN KEY (tenant_id,record_kind,record_id) REFERENCES qrp_quality.records(tenant_id,kind,record_id),
    FOREIGN KEY (tenant_id,target_kind,target_id) REFERENCES qrp_quality.records(tenant_id,kind,record_id),
    CHECK ((event_code='created' AND target_kind IS NULL AND target_id IS NULL) OR
           (event_code='linked' AND record_kind='audit' AND target_kind IS NOT NULL AND
            target_kind IN ('nc','document') AND target_id IS NOT NULL))
);

ALTER TABLE qrp_quality.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_quality.records FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_quality.audit_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_quality.audit_links FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_quality.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_quality.events FORCE ROW LEVEL SECURITY;

CREATE POLICY records_read ON qrp_quality.records FOR SELECT TO qrp_runtime
    USING (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY records_create ON qrp_quality.records FOR INSERT TO qrp_runtime
    WITH CHECK (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY links_read ON qrp_quality.audit_links FOR SELECT TO qrp_runtime
    USING (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY links_create ON qrp_quality.audit_links FOR INSERT TO qrp_runtime
    WITH CHECK (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY events_read ON qrp_quality.events FOR SELECT TO qrp_runtime
    USING (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY events_trigger_insert ON qrp_quality.events FOR INSERT TO qrp_owner
    WITH CHECK (tenant_id=(SELECT qrp_private.authorized_tenant()));

CREATE FUNCTION qrp_quality.log_record() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
BEGIN
    INSERT INTO qrp_quality.events(tenant_id,operation_id,record_kind,record_id,event_code)
    VALUES (NEW.tenant_id,NEW.operation_id,NEW.kind,NEW.record_id,'created');
    RETURN NEW;
END
$fn$;
CREATE FUNCTION qrp_quality.log_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
BEGIN
    INSERT INTO qrp_quality.events(tenant_id,operation_id,record_kind,record_id,event_code,target_kind,target_id)
    VALUES (NEW.tenant_id,NEW.operation_id,'audit',NEW.audit_id,'linked',NEW.target_kind,NEW.target_id);
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION qrp_quality.log_record(), qrp_quality.log_link() FROM PUBLIC;
CREATE TRIGGER record_event AFTER INSERT ON qrp_quality.records FOR EACH ROW EXECUTE FUNCTION qrp_quality.log_record();
CREATE TRIGGER link_event AFTER INSERT ON qrp_quality.audit_links FOR EACH ROW EXECUTE FUNCTION qrp_quality.log_link();

REVOKE ALL ON ALL TABLES IN SCHEMA qrp_quality FROM PUBLIC;
GRANT USAGE ON SCHEMA qrp_quality TO qrp_runtime;
GRANT SELECT ON qrp_quality.records,qrp_quality.audit_links,qrp_quality.events TO qrp_runtime;
GRANT INSERT (tenant_id,kind,record_id,operation_id) ON qrp_quality.records TO qrp_runtime;
GRANT INSERT (tenant_id,audit_id,target_kind,target_id,operation_id) ON qrp_quality.audit_links TO qrp_runtime;
-- No runtime UPDATE, DELETE, TRUNCATE, DDL, raw event insertion or function execution.
COMMIT;
