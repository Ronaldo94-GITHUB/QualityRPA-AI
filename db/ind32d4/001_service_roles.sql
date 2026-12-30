-- D4: fresh synthetic cluster only; no changes to deployed roles.
BEGIN;
DO $guard$
BEGIN
    IF current_database()<>'qualityrpa_ind25' OR session_user<>'qrp_bootstrap'
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
       OR current_setting('qualityrpa.ind32d4_disposable',true) IS DISTINCT FROM 'yes'
       OR to_regclass('qrp_private.approval_key_versions') IS NULL
    THEN RAISE EXCEPTION 'IND32D4 disposable-cluster guard refused migration'; END IF;
END
$guard$;
CREATE ROLE qrp_receipt_a NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE qrp_receipt_b NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- Existing fixed writer logins retain their D3 direct execute grant, but
-- lose inherited legacy CRUD, receipt access and role-switching capability.
REVOKE qrp_runtime FROM qrp_demo_a,qrp_demo_b,qrp_unmapped;
GRANT CONNECT ON DATABASE qualityrpa_ind25 TO qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
SET LOCAL ROLE qrp_owner;
CREATE TABLE qrp_private.receipt_reader_registry (
    tenant_id text PRIMARY KEY REFERENCES qrp_private.tenant_registry(tenant_id),
    db_login name NOT NULL UNIQUE,
    active boolean NOT NULL DEFAULT true,
    CHECK ((tenant_id='DEMO-A' AND db_login='qrp_receipt_a') OR (tenant_id='DEMO-B' AND db_login='qrp_receipt_b'))
);
REVOKE ALL ON qrp_private.receipt_reader_registry FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
-- Writer's existing authorized_tenant() remains unchanged. The receipt
-- reader has its own mapping and cannot satisfy the D3 write gate.
CREATE FUNCTION qrp_private.authorized_receipt_tenant()
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
AS $fn$
    SELECT r.tenant_id FROM qrp_private.receipt_reader_registry r
    JOIN qrp_private.tenant_registry t ON t.tenant_id=r.tenant_id
    WHERE r.active AND t.active AND r.db_login=SESSION_USER
      AND r.tenant_id=NULLIF(pg_catalog.current_setting('qualityrpa.tenant',true),'')
$fn$;
REVOKE ALL ON FUNCTION qrp_private.authorized_receipt_tenant() FROM PUBLIC;
-- Owner-only select policy extends receipt visibility to the dedicated
-- read function. No insert policy recognizes a read login.
CREATE POLICY approval_owner_receipt_read ON qrp_transition.approvals FOR SELECT TO qrp_owner
    USING (tenant_id=(SELECT qrp_private.authorized_receipt_tenant()));
CREATE FUNCTION qrp_transition.read_exact_receipt(p_intent text)
RETURNS TABLE(tenant_id text,record_id text,intent_id text,identity_instance text,
              acceptance_tag text,author_id text,reviewer_id text,from_version integer,to_version integer,to_state text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
AS $fn$
    SELECT a.tenant_id,a.record_id,a.intent_id,a.identity_instance,a.acceptance_tag,
        a.author_id,a.reviewer_id,a.from_version,a.to_version,a.to_state
    FROM qrp_transition.approvals a
    WHERE p_intent ~ '^[a-f0-9]{32}$' AND a.intent_id=p_intent
      AND a.tenant_id=(SELECT qrp_private.authorized_receipt_tenant())
$fn$;
REVOKE ALL ON FUNCTION qrp_transition.read_exact_receipt(text) FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;
GRANT USAGE ON SCHEMA qrp_transition TO qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
GRANT USAGE ON SCHEMA qrp_private TO qrp_receipt_a,qrp_receipt_b;
GRANT EXECUTE ON FUNCTION qrp_private.authorized_receipt_tenant(),qrp_transition.read_exact_receipt(text)
    TO qrp_receipt_a,qrp_receipt_b;
COMMIT;
