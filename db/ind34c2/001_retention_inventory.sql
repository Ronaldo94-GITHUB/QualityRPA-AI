-- IND34-C2-A: disposable retention inventory only; no disposal or human grants.
BEGIN;
DO $guard$
BEGIN
 IF current_database()<>'qualityrpa_ind25' OR session_user<>'qrp_bootstrap'
    OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
    OR current_setting('qualityrpa.ind34c2_disposable',true) IS DISTINCT FROM 'yes'
    OR to_regclass('qrp_doc33.signed_receipts') IS NULL
 THEN RAISE EXCEPTION 'IND34C2 disposable-cluster guard refused migration'; END IF;
END
$guard$;
CREATE ROLE qrp_retention_a NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE qrp_retention_b NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE qualityrpa_ind25 TO qrp_retention_a,qrp_retention_b;
SET LOCAL ROLE qrp_owner;
CREATE TABLE qrp_private.retention_reader_registry (
 tenant_id text PRIMARY KEY REFERENCES qrp_private.tenant_registry,
 db_login name NOT NULL UNIQUE,
 active boolean NOT NULL DEFAULT true,
 CHECK ((tenant_id='DEMO-A' AND db_login='qrp_retention_a') OR
        (tenant_id='DEMO-B' AND db_login='qrp_retention_b'))
);
CREATE FUNCTION qrp_private.authorized_retention_tenant() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT r.tenant_id FROM qrp_private.retention_reader_registry r
 JOIN qrp_private.tenant_registry t ON t.tenant_id=r.tenant_id
 WHERE r.active AND t.active AND r.db_login=SESSION_USER
 AND r.tenant_id=NULLIF(current_setting('qualityrpa.tenant',true),'')
$fn$;
REVOKE ALL ON FUNCTION qrp_private.authorized_retention_tenant() FROM PUBLIC;
CREATE TABLE qrp_doc33.retention_policies (
 tenant_id text NOT NULL REFERENCES qrp_private.tenant_registry,
 version integer NOT NULL CHECK(version BETWEEN 1 AND 999999999),
 rejected_days integer NOT NULL CHECK(rejected_days BETWEEN 1 AND 36500),
 superseded_days integer NOT NULL CHECK(superseded_days BETWEEN 1 AND 36500),
 obsolete_days integer NOT NULL CHECK(obsolete_days BETWEEN 1 AND 36500),
 PRIMARY KEY(tenant_id,version)
);
CREATE TABLE qrp_doc33.retention_holds (
 tenant_id text NOT NULL,
 record_id text NOT NULL,
 version integer NOT NULL CHECK(version BETWEEN 1 AND 999999999),
 hold_state text NOT NULL CHECK(hold_state IN ('active','clear','unknown')),
 PRIMARY KEY(tenant_id,record_id,version),
 FOREIGN KEY(tenant_id,record_id) REFERENCES qrp_doc33.revisions(tenant_id,record_id)
);
ALTER TABLE qrp_doc33.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.retention_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.retention_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.retention_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_policy_read ON qrp_doc33.retention_policies FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_doc33.fixture_tenant()) OR tenant_id=(SELECT qrp_private.authorized_retention_tenant()));
CREATE POLICY retention_policy_append ON qrp_doc33.retention_policies FOR INSERT TO qrp_owner
 WITH CHECK(tenant_id=(SELECT qrp_doc33.fixture_tenant()));
CREATE POLICY retention_hold_read ON qrp_doc33.retention_holds FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_doc33.fixture_tenant()) OR tenant_id=(SELECT qrp_private.authorized_retention_tenant()));
CREATE POLICY retention_hold_append ON qrp_doc33.retention_holds FOR INSERT TO qrp_owner
 WITH CHECK(tenant_id=(SELECT qrp_doc33.fixture_tenant()));
CREATE POLICY retention_revision_read ON qrp_doc33.revisions FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_private.authorized_retention_tenant()));
-- Bootstrap-only test fixtures: serialize per tenant and reject stale appends.
CREATE FUNCTION qrp_doc33.append_fixture_policy(p_expected integer,p_rejected integer,p_superseded integer,p_obsolete integer)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; v integer;
BEGIN
 t:=qrp_doc33.fixture_tenant();
 IF t IS NULL OR p_expected IS NULL OR p_expected NOT BETWEEN 0 AND 999999998
 OR p_rejected IS NULL OR p_rejected NOT BETWEEN 1 AND 36500
 OR p_superseded IS NULL OR p_superseded NOT BETWEEN 1 AND 36500
 OR p_obsolete IS NULL OR p_obsolete NOT BETWEEN 1 AND 36500 THEN RETURN 'denied'; END IF;
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active FOR UPDATE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 SELECT coalesce(max(version),0) INTO v FROM qrp_doc33.retention_policies WHERE tenant_id=t;
 IF v<>p_expected THEN RETURN 'denied'; END IF;
 INSERT INTO qrp_doc33.retention_policies VALUES(t,v+1,p_rejected,p_superseded,p_obsolete);
 RETURN 'appended';
END
$fn$;
CREATE FUNCTION qrp_doc33.append_fixture_hold(p_record text,p_expected integer,p_state text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; v integer;
BEGIN
 t:=qrp_doc33.fixture_tenant();
 IF t IS NULL OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
 OR p_expected IS NULL OR p_expected NOT BETWEEN 0 AND 999999998
 OR p_state IS NULL OR p_state NOT IN ('active','clear','unknown') THEN RETURN 'denied'; END IF;
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active FOR UPDATE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 IF NOT EXISTS(SELECT 1 FROM qrp_doc33.revisions WHERE tenant_id=t AND record_id=p_record) THEN RETURN 'denied'; END IF;
 SELECT coalesce(max(version),0) INTO v FROM qrp_doc33.retention_holds WHERE tenant_id=t AND record_id=p_record;
 IF v<>p_expected THEN RETURN 'denied'; END IF;
 INSERT INTO qrp_doc33.retention_holds VALUES(t,p_record,v+1,p_state);
 RETURN 'appended';
END
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.append_fixture_policy(integer,integer,integer,integer),
 qrp_doc33.append_fixture_hold(text,integer,text) FROM PUBLIC;
RESET ROLE;
GRANT EXECUTE ON FUNCTION qrp_doc33.append_fixture_policy(integer,integer,integer,integer),
 qrp_doc33.append_fixture_hold(text,integer,text) TO qrp_bootstrap;
SET LOCAL ROLE qrp_owner;
-- One MVCC statement snapshot: no paging, no caller-selected tenant/record.
-- Empty, over-limit, missing policy or unauthorized contexts produce no row.
CREATE FUNCTION qrp_doc33.read_retention_inventory() RETURNS SETOF jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 WITH scope AS (SELECT qrp_private.authorized_retention_tenant() AS tenant),
 p AS (
  SELECT p.* FROM qrp_doc33.retention_policies p,scope s WHERE p.tenant_id=s.tenant
  ORDER BY version DESC LIMIT 1
 ), r AS (
  SELECT d.tenant_id AS tenant,d.family_id AS family,d.revision,d.record_id AS record,
   d.author_id AS author,d.content_ref,d.created_date,d.last_date,d.state,d.version,
   coalesce(h.hold_state,'unknown') AS hold
  FROM qrp_doc33.revisions d JOIN scope s ON d.tenant_id=s.tenant
  LEFT JOIN LATERAL (
   SELECT hold_state FROM qrp_doc33.retention_holds h
   WHERE h.tenant_id=d.tenant_id AND h.record_id=d.record_id ORDER BY version DESC LIMIT 1
  ) h ON true ORDER BY d.record_id LIMIT 4097
 ), agg AS (SELECT count(*) AS n,jsonb_agg(to_jsonb(r) ORDER BY r.record) AS rows FROM r)
 SELECT jsonb_build_object('tenant',p.tenant_id,'policy',to_jsonb(p)-'tenant_id',
 'inventory',a.rows,'snapshot_complete',true,'review_authorized',false)
 FROM p,agg a WHERE a.n BETWEEN 1 AND 4096
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.read_retention_inventory() FROM PUBLIC;
GRANT USAGE ON SCHEMA qrp_doc33 TO qrp_retention_a,qrp_retention_b;
GRANT EXECUTE ON FUNCTION qrp_doc33.read_retention_inventory() TO qrp_retention_a,qrp_retention_b;
REVOKE ALL ON qrp_private.retention_reader_registry FROM PUBLIC,qrp_retention_a,qrp_retention_b,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
REVOKE ALL ON qrp_doc33.retention_policies,qrp_doc33.retention_holds FROM PUBLIC,qrp_retention_a,qrp_retention_b,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
COMMIT;
