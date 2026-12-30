-- Disposable C4/D1 guard. Existing C3 is left intact in its own lab.
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'qualityrpa_ind25' OR session_user <> 'qrp_bootstrap'
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses') <> ''
       OR current_setting('qualityrpa.ind32d1_disposable',true) IS DISTINCT FROM 'yes'
       OR to_regprocedure('qrp_transition.approve_document(text,text,text,text,text,text,integer)') IS NULL
    THEN RAISE EXCEPTION 'IND32D1 disposable-cluster guard refused migration'; END IF;
END
$guard$;
CREATE SCHEMA qrp_crypto AUTHORIZATION qrp_owner;
REVOKE ALL ON SCHEMA qrp_crypto FROM PUBLIC;
CREATE EXTENSION pgcrypto WITH SCHEMA qrp_crypto;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA qrp_crypto FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qrp_crypto.hmac(bytea,bytea,text) TO qrp_owner;
SET LOCAL ROLE qrp_owner;
CREATE TABLE qrp_private.approval_keys (
    tenant_id text PRIMARY KEY REFERENCES qrp_private.tenant_registry(tenant_id),
    secret_key bytea NOT NULL UNIQUE CHECK (octet_length(secret_key)=32),
    enabled boolean NOT NULL DEFAULT true
);
REVOKE ALL ON qrp_private.approval_keys FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;
-- Remove the unsigned write path for the bridge logins. The owner-only
-- internal function is called after the independently checked proof.
REVOKE EXECUTE ON FUNCTION qrp_transition.approve_document(text,text,text,text,text,text,integer)
    FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;

CREATE FUNCTION qrp_transition.approve_signed_document(
    p_record text,p_intent text,p_instance text,p_tag text,p_author text,
    p_reviewer text,p_version integer,p_expires bigint,p_mac text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; k bytea; payload text; expected bytea; supplied bytea;
        now_epoch bigint; diff integer := 0; i integer;
BEGIN
    t := qrp_private.authorized_tenant();
    IF t IS NULL OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
       OR p_intent IS NULL OR p_intent !~ '^[a-f0-9]{32}$'
       OR p_instance IS NULL OR p_instance !~ '^[a-f0-9]{32}$'
       OR p_tag IS NULL OR p_tag !~ '^[a-f0-9]{64}$'
       OR p_author IS NULL OR p_author !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
       OR p_reviewer IS NULL OR p_reviewer !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
       OR p_author=p_reviewer OR p_version IS DISTINCT FROM 1
       OR p_expires IS NULL OR p_expires NOT BETWEEN 1 AND 9999999999
       OR p_mac IS NULL OR p_mac !~ '^[a-f0-9]{64}$'
    THEN RETURN 'denied'; END IF;
    -- Serialize with suspension and key disabling before checking freshness.
    PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active
        AND db_login=SESSION_USER FOR SHARE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    SELECT secret_key INTO k FROM qrp_private.approval_keys WHERE tenant_id=t AND enabled FOR SHARE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    now_epoch := floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF p_expires <= now_epoch OR p_expires > now_epoch+20 THEN RETURN 'denied'; END IF;
    payload := concat_ws('|','QualityRPA/IND32-D1/document-approve/v1',t,p_record,p_intent,
        p_instance,p_tag,p_author,p_reviewer,p_version::text,p_expires::text);
    expected := qrp_crypto.hmac(convert_to(payload,'UTF8'),k,'sha256');
    supplied := decode(p_mac,'hex');
    -- Fixed number of byte comparisons; no early exit on mismatch.
    FOR i IN 0..31 LOOP
        diff := diff | (get_byte(expected,i) # get_byte(supplied,i));
    END LOOP;
    IF diff <> 0 THEN RETURN 'denied'; END IF;
    RETURN qrp_transition.approve_document(p_record,p_intent,p_instance,p_tag,p_author,p_reviewer,p_version);
END
$fn$;
REVOKE ALL ON FUNCTION qrp_transition.approve_signed_document(text,text,text,text,text,text,integer,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qrp_transition.approve_signed_document(text,text,text,text,text,text,integer,bigint,text)
    TO qrp_demo_a,qrp_demo_b;
COMMIT;
