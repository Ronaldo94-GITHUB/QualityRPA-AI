-- Synthetic lab only; does NOT migrate existing credentials.
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'qualityrpa_ind25' OR session_user <> 'qrp_bootstrap'
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses') <> ''
       OR current_setting('qualityrpa.ind32d3_disposable',true) IS DISTINCT FROM 'yes'
       OR to_regclass('qrp_private.approval_keys') IS NULL
    THEN RAISE EXCEPTION 'IND32D3 disposable-cluster guard refused migration'; END IF;
    IF EXISTS(SELECT 1 FROM qrp_private.approval_keys)
    THEN RAISE EXCEPTION 'IND32D3 requires unprovisioned disposable D1'; END IF;
END
$guard$;
GRANT EXECUTE ON FUNCTION qrp_crypto.digest(bytea,text) TO qrp_owner;
SET LOCAL ROLE qrp_owner;
CREATE TABLE qrp_private.approval_key_versions (
    tenant_id text NOT NULL REFERENCES qrp_private.tenant_registry(tenant_id),
    key_version integer NOT NULL CHECK (key_version BETWEEN 1 AND 999999999),
    fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(fingerprint)=32),
    key_state text NOT NULL CHECK (key_state IN ('active','retired','revoked')),
    secret_key bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ended_at timestamptz,
    PRIMARY KEY (tenant_id,key_version),
    CHECK ((key_state='active' AND secret_key IS NOT NULL AND octet_length(secret_key)=32 AND ended_at IS NULL)
        OR (key_state IN ('retired','revoked') AND secret_key IS NULL AND ended_at IS NOT NULL))
);
CREATE UNIQUE INDEX approval_one_active ON qrp_private.approval_key_versions(tenant_id) WHERE key_state='active';
REVOKE ALL ON qrp_private.approval_key_versions FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;
-- Compare-and-swap provisioning/rotation serialized with execution via registry
-- row lock. Fingerprint uniqueness prevents historical or cross-tenant reuse.
CREATE FUNCTION qrp_private.rotate_approval_key(p_tenant text,p_expected integer,p_key bytea)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE latest integer;
BEGIN
    IF SESSION_USER<>'qrp_bootstrap' OR p_expected IS NULL OR p_expected NOT BETWEEN 0 AND 999999998
       OR p_key IS NULL OR octet_length(p_key)<>32 THEN RETURN NULL; END IF;
    PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=p_tenant AND active FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT coalesce(max(key_version),0) INTO latest FROM qrp_private.approval_key_versions WHERE tenant_id=p_tenant;
    IF latest<>p_expected THEN RETURN NULL; END IF;
    IF EXISTS(SELECT 1 FROM qrp_private.approval_key_versions WHERE fingerprint=qrp_crypto.digest(p_key,'sha256'))
    THEN RETURN NULL; END IF;
    UPDATE qrp_private.approval_key_versions SET key_state='retired',secret_key=NULL,ended_at=clock_timestamp()
      WHERE tenant_id=p_tenant AND key_state='active';
    INSERT INTO qrp_private.approval_key_versions(tenant_id,key_version,fingerprint,key_state,secret_key)
      VALUES(p_tenant,latest+1,qrp_crypto.digest(p_key,'sha256'),'active',p_key);
    RETURN latest+1;
END
$fn$;
CREATE FUNCTION qrp_private.revoke_approval_key(p_tenant text,p_expected integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
BEGIN
    IF SESSION_USER<>'qrp_bootstrap' OR p_expected IS NULL THEN RETURN false; END IF;
    PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=p_tenant FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE qrp_private.approval_key_versions SET key_state='revoked',secret_key=NULL,ended_at=clock_timestamp()
      WHERE tenant_id=p_tenant AND key_version=p_expected AND key_state='active';
    RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION qrp_private.rotate_approval_key(text,integer,bytea),qrp_private.revoke_approval_key(text,integer)
 FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;
GRANT EXECUTE ON FUNCTION qrp_private.rotate_approval_key(text,integer,bytea),qrp_private.revoke_approval_key(text,integer) TO qrp_bootstrap;
-- Prevent fallback/downgrade to D1's versionless proof verifier.
REVOKE EXECUTE ON FUNCTION qrp_transition.approve_signed_document(text,text,text,text,text,text,integer,bigint,text)
 FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b;
CREATE FUNCTION qrp_transition.approve_versioned_document(
    p_record text,p_intent text,p_instance text,p_tag text,p_author text,
    p_reviewer text,p_version integer,p_expires bigint,p_key_version integer,p_mac text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; k bytea; payload text; expected bytea; supplied bytea;
        epoch_now bigint; diff integer := 0; i integer;
BEGIN
    t:=qrp_private.authorized_tenant();
    IF t IS NULL OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
       OR p_intent IS NULL OR p_intent !~ '^[a-f0-9]{32}$'
       OR p_instance IS NULL OR p_instance !~ '^[a-f0-9]{32}$'
       OR p_tag IS NULL OR p_tag !~ '^[a-f0-9]{64}$'
       OR p_author IS NULL OR p_author !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
       OR p_reviewer IS NULL OR p_reviewer !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
       OR p_author=p_reviewer OR p_version IS DISTINCT FROM 1
       OR p_expires IS NULL OR p_expires NOT BETWEEN 1 AND 9999999999
       OR p_key_version IS NULL OR p_key_version NOT BETWEEN 1 AND 999999999
       OR p_mac IS NULL OR p_mac !~ '^[a-f0-9]{64}$'
    THEN RETURN 'denied'; END IF;
    PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active AND db_login=SESSION_USER FOR SHARE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    SELECT secret_key INTO k FROM qrp_private.approval_key_versions
      WHERE tenant_id=t AND key_version=p_key_version AND key_state='active' FOR SHARE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    epoch_now:=floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF p_expires<=epoch_now OR p_expires>epoch_now+20 THEN RETURN 'denied'; END IF;
    payload:=concat_ws('|','QualityRPA/IND32-D3/document-approve/v1',t,p_record,p_intent,
         p_instance,p_tag,p_author,p_reviewer,p_version::text,p_expires::text,p_key_version::text);
    expected:=qrp_crypto.hmac(convert_to(payload,'UTF8'),k,'sha256');
    supplied:=decode(p_mac,'hex');
    FOR i IN 0..31 LOOP
        diff:=diff | (get_byte(expected,i) # get_byte(supplied,i));
    END LOOP;
    IF diff<>0 THEN RETURN 'denied'; END IF;
    RETURN qrp_transition.approve_document(p_record,p_intent,p_instance,p_tag,p_author,p_reviewer,p_version);
END
$fn$;
REVOKE ALL ON FUNCTION qrp_transition.approve_versioned_document(text,text,text,text,text,text,integer,bigint,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qrp_transition.approve_versioned_document(text,text,text,text,text,text,integer,bigint,integer,text) TO qrp_demo_a,qrp_demo_b;
COMMIT;
