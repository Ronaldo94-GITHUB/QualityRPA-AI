-- IND33-C2: read-only signed document receipt lookup in disposable lab.
BEGIN;
DO $guard$
BEGIN
 IF current_database()<>'qualityrpa_ind25' OR session_user<>'qrp_bootstrap'
    OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
    OR current_setting('qualityrpa.ind33c2_disposable',true) IS DISTINCT FROM 'yes'
    OR to_regclass('qrp_doc33.signed_receipts') IS NULL
    OR to_regclass('qrp_private.receipt_reader_registry') IS NULL
 THEN RAISE EXCEPTION 'IND33C2 disposable-cluster guard refused migration'; END IF;
END
$guard$;
SET LOCAL ROLE qrp_owner;
CREATE POLICY document_receipt_reader ON qrp_doc33.receipts FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_private.authorized_receipt_tenant()));
CREATE POLICY document_binding_reader ON qrp_doc33.signed_receipts FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_private.authorized_receipt_tenant()));
CREATE FUNCTION qrp_doc33.read_signed_receipt(p_intent text)
RETURNS TABLE(tenant_id text,record_id text,command text,from_version integer,intent_id text,
 identity_instance text,acceptance_tag text,author_id text,reviewer_id text,
 family_id text,revision integer,to_state text,to_version integer,replaced_record text,
 decision_date date,key_version integer,payload_digest text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT e.tenant_id,e.record_id,e.command,e.from_version,e.intent_id,
 b.identity_instance,b.acceptance_tag,e.author_id,e.reviewer_id,e.family_id,e.revision,
 e.to_state,e.to_version,e.replaced_record,e.decision_date,b.key_version,encode(b.payload_digest,'hex')
 FROM qrp_doc33.receipts e JOIN qrp_doc33.signed_receipts b
 ON b.tenant_id=e.tenant_id AND b.intent_id=e.intent_id
 WHERE p_intent ~ '^[a-f0-9]{32}$' AND e.intent_id=p_intent
 AND e.tenant_id=(SELECT qrp_private.authorized_receipt_tenant())
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.read_signed_receipt(text) FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;
GRANT EXECUTE ON FUNCTION qrp_doc33.read_signed_receipt(text) TO qrp_receipt_a,qrp_receipt_b;
REVOKE ALL ON ALL TABLES IN SCHEMA qrp_doc33 FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
COMMIT;
