-- IND34-C2-B2 guarded extension. The C2-A read contract remains unchanged.
BEGIN;
DO $guard$
BEGIN
 IF current_database()<>'qualityrpa_ind25' OR session_user<>'qrp_bootstrap'
    OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
    OR current_setting('qualityrpa.ind34c2b2_disposable',true) IS DISTINCT FROM 'yes'
    OR to_regprocedure('qrp_doc33.read_retention_inventory()') IS NULL
    OR to_regclass('qrp_doc33.retention_holds') IS NULL
 THEN RAISE EXCEPTION 'IND34C2B2 disposable-cluster guard refused migration'; END IF;
END
$guard$;
SET LOCAL ROLE qrp_owner;
-- Capture state and event version from the SAME row in the SAME statement.
CREATE FUNCTION qrp_doc33.read_versioned_retention_inventory() RETURNS SETOF jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 WITH scope AS (SELECT qrp_private.authorized_retention_tenant() AS tenant),
 p AS (
  SELECT p.* FROM qrp_doc33.retention_policies p,scope s WHERE p.tenant_id=s.tenant
  ORDER BY version DESC LIMIT 1
 ), r AS (
  SELECT d.tenant_id AS tenant,d.family_id AS family,d.revision,d.record_id AS record,
   d.author_id AS author,d.content_ref,d.created_date,d.last_date,d.state,d.version,
   coalesce(h.hold_state,'unknown') AS hold,coalesce(h.version,0) AS hold_version
  FROM qrp_doc33.revisions d JOIN scope s ON d.tenant_id=s.tenant
  LEFT JOIN LATERAL (
   SELECT hold_state,version FROM qrp_doc33.retention_holds h
   WHERE h.tenant_id=d.tenant_id AND h.record_id=d.record_id ORDER BY version DESC LIMIT 1
  ) h ON true ORDER BY d.record_id LIMIT 4097
 ), agg AS (SELECT count(*) AS n,jsonb_agg(to_jsonb(r) ORDER BY r.record) AS rows FROM r)
 SELECT jsonb_build_object('tenant',p.tenant_id,'policy',to_jsonb(p)-'tenant_id',
 'inventory',a.rows,'snapshot_complete',true,'review_authorized',false)
 FROM p,agg a WHERE a.n BETWEEN 1 AND 4096
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.read_versioned_retention_inventory() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qrp_doc33.read_versioned_retention_inventory() TO qrp_retention_a,qrp_retention_b;
COMMIT;
