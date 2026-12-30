-- IND33-B2B: private disposable cluster only, no deployment credential.
BEGIN;
DO $guard$
BEGIN
 IF current_database()<>'qualityrpa_ind25' OR session_user<>'qrp_bootstrap'
    OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
    OR current_setting('qualityrpa.ind33b2b_disposable',true) IS DISTINCT FROM 'yes'
    OR to_regclass('qrp_doc33.receipts') IS NULL
    OR to_regclass('qrp_private.approval_key_versions') IS NULL
 THEN RAISE EXCEPTION 'IND33B2B disposable-cluster guard refused migration'; END IF;
END
$guard$;
SET LOCAL ROLE qrp_owner;
CREATE TABLE qrp_doc33.signing_keys (
 tenant_id text NOT NULL REFERENCES qrp_private.tenant_registry,
 key_version integer NOT NULL CHECK(key_version BETWEEN 1 AND 999999999),
 fingerprint bytea NOT NULL UNIQUE CHECK(octet_length(fingerprint)=32),
 key_state text NOT NULL CHECK(key_state IN ('active','retired','revoked')),
 secret_key bytea,
 PRIMARY KEY(tenant_id,key_version),
 CHECK((key_state='active' AND secret_key IS NOT NULL AND octet_length(secret_key)=32)
 OR (key_state IN ('retired','revoked') AND secret_key IS NULL))
);
CREATE UNIQUE INDEX document_one_key ON qrp_doc33.signing_keys(tenant_id) WHERE key_state='active';
CREATE FUNCTION qrp_doc33.rotate_key(p_tenant text,p_expected integer,p_key bytea)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE latest integer;
BEGIN
 IF SESSION_USER<>'qrp_bootstrap' OR p_expected IS NULL OR p_expected NOT BETWEEN 0 AND 999999998
 OR p_key IS NULL OR octet_length(p_key)<>32 THEN RETURN NULL; END IF;
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=p_tenant AND active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT coalesce(max(key_version),0) INTO latest FROM qrp_doc33.signing_keys WHERE tenant_id=p_tenant;
 IF latest<>p_expected OR EXISTS(SELECT 1 FROM qrp_doc33.signing_keys WHERE fingerprint=qrp_crypto.digest(p_key,'sha256'))
 OR EXISTS(SELECT 1 FROM qrp_private.approval_key_versions WHERE fingerprint=qrp_crypto.digest(p_key,'sha256'))
 THEN RETURN NULL; END IF;
 UPDATE qrp_doc33.signing_keys SET key_state='retired',secret_key=NULL WHERE tenant_id=p_tenant AND key_state='active';
 INSERT INTO qrp_doc33.signing_keys VALUES(p_tenant,latest+1,qrp_crypto.digest(p_key,'sha256'),'active',p_key);
 RETURN latest+1;
END
$fn$;
CREATE FUNCTION qrp_doc33.revoke_key(p_tenant text,p_expected integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
BEGIN
 IF SESSION_USER<>'qrp_bootstrap' OR p_expected IS NULL THEN RETURN false; END IF;
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=p_tenant FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 UPDATE qrp_doc33.signing_keys SET key_state='revoked',secret_key=NULL
 WHERE tenant_id=p_tenant AND key_version=p_expected AND key_state='active';
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.rotate_key(text,integer,bytea),qrp_doc33.revoke_key(text,integer) FROM PUBLIC;
CREATE TABLE qrp_doc33.signed_receipts (
 tenant_id text NOT NULL,
 intent_id text NOT NULL,
 identity_instance text NOT NULL CHECK(identity_instance ~ '^[a-f0-9]{32}$'),
 acceptance_tag text NOT NULL CHECK(acceptance_tag ~ '^[a-f0-9]{64}$'),
 key_version integer NOT NULL,
 payload_digest bytea NOT NULL CHECK(octet_length(payload_digest)=32),
 PRIMARY KEY(tenant_id,intent_id),
 FOREIGN KEY(tenant_id,intent_id) REFERENCES qrp_doc33.receipts,
 FOREIGN KEY(tenant_id,key_version) REFERENCES qrp_doc33.signing_keys(tenant_id,key_version)
);
ALTER TABLE qrp_doc33.signed_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.signed_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY signed_family_scope ON qrp_doc33.families FOR ALL TO qrp_owner
 USING(tenant_id=(SELECT qrp_private.authorized_tenant())) WITH CHECK(tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY signed_revision_scope ON qrp_doc33.revisions FOR ALL TO qrp_owner
 USING(tenant_id=(SELECT qrp_private.authorized_tenant())) WITH CHECK(tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY signed_receipt_read ON qrp_doc33.receipts FOR SELECT TO qrp_owner USING(tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY signed_receipt_insert ON qrp_doc33.receipts FOR INSERT TO qrp_owner WITH CHECK(tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY signed_binding_read ON qrp_doc33.signed_receipts FOR SELECT TO qrp_owner USING(tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY signed_binding_insert ON qrp_doc33.signed_receipts FOR INSERT TO qrp_owner WITH CHECK(tenant_id=(SELECT qrp_private.authorized_tenant()));
-- Values must be validated before canonicalization; every signed string has a
-- closed ASCII alphabet and cannot introduce JSON syntax or escapes.
CREATE FUNCTION qrp_doc33.canonical_candidate(t text,r text,op text,v integer,i text,inst text,
 tag text,a text,rev text,kv integer,issued bigint,expires bigint)
RETURNS text LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT format('{"domain":"QualityRPA/IND33-B2A/document-proof-candidate/v1","expires":%s,"issued":%s,"review":{"acceptance_tag":"%s","expected_version":%s,"human_decision":"accepted","instance":"%s","intent":"%s","operation":"%s","record":"%s","requester":"%s","reviewer":"%s","tenant":"%s"},"version":%s}',
 expires,issued,tag,v,inst,i,op,r,a,rev,t,kv)
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.canonical_candidate(text,text,text,integer,text,text,text,text,text,integer,bigint,bigint) FROM PUBLIC;
CREATE FUNCTION qrp_doc33.apply_signed_candidate(p_tenant text,p_record text,p_command text,p_expected integer,
 p_intent text,p_instance text,p_tag text,p_author text,p_reviewer text,p_key_version integer,
 p_issued bigint,p_expires bigint,p_mac text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; k bytea; data text; expected bytea; supplied bytea; diff integer:=0; idx integer;
 clock_now timestamptz; epoch_now bigint; decision_day date; r qrp_doc33.revisions%ROWTYPE;
 f qrp_doc33.families%ROWTYPE; e qrp_doc33.receipts%ROWTYPE; b qrp_doc33.signed_receipts%ROWTYPE;
 dest text; next_version integer; replaced text;
BEGIN
 t:=qrp_private.authorized_tenant();
 IF t IS NULL OR p_tenant IS DISTINCT FROM t
 OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
 OR p_command IS NULL OR p_command NOT IN ('doc-approve','doc-reject','doc-obsolete')
 OR p_expected IS DISTINCT FROM (CASE WHEN p_command='doc-obsolete' THEN 2 ELSE 1 END)
 OR p_intent IS NULL OR p_intent !~ '^[a-f0-9]{32}$'
 OR p_instance IS NULL OR p_instance !~ '^[a-f0-9]{32}$'
 OR p_tag IS NULL OR p_tag !~ '^[a-f0-9]{64}$'
 OR p_author IS NULL OR p_author !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
 OR p_reviewer IS NULL OR p_reviewer !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$' OR p_author=p_reviewer
 OR p_key_version IS NULL OR p_key_version NOT BETWEEN 1 AND 999999999
 OR p_issued IS NULL OR p_issued NOT BETWEEN 1 AND 9999999999
 OR p_expires IS NULL OR p_expires NOT BETWEEN 1 AND 9999999999
 OR p_mac IS NULL OR p_mac !~ '^[a-f0-9]{64}$'
 THEN RETURN 'denied'; END IF;
 IF p_expires<=p_issued OR p_expires-p_issued>20 THEN RETURN 'denied'; END IF;
 -- Exclusive tenant lock also serializes intent collisions and key revocation.
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active AND db_login=SESSION_USER FOR UPDATE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 SELECT secret_key INTO k FROM qrp_doc33.signing_keys WHERE tenant_id=t AND key_version=p_key_version AND key_state='active' FOR SHARE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 data:=qrp_doc33.canonical_candidate(t,p_record,p_command,p_expected,p_intent,p_instance,p_tag,p_author,p_reviewer,p_key_version,p_issued,p_expires);
 expected:=qrp_crypto.hmac(convert_to(data,'UTF8'),k,'sha256'); supplied:=decode(p_mac,'hex');
 FOR idx IN 0..31 LOOP diff:=diff | (get_byte(expected,idx) # get_byte(supplied,idx)); END LOOP;
 IF diff<>0 THEN RETURN 'denied'; END IF;
 SELECT * INTO r FROM qrp_doc33.revisions WHERE tenant_id=t AND record_id=p_record;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 SELECT * INTO f FROM qrp_doc33.families WHERE tenant_id=t AND family_id=r.family_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 clock_now:=clock_timestamp(); epoch_now:=floor(extract(epoch FROM clock_now))::bigint;
 IF epoch_now<p_issued OR epoch_now>=p_expires THEN RETURN 'denied'; END IF;
 decision_day:=(clock_now AT TIME ZONE 'UTC')::date;
 SELECT * INTO e FROM qrp_doc33.receipts WHERE tenant_id=t AND intent_id=p_intent;
 IF FOUND THEN
  SELECT * INTO b FROM qrp_doc33.signed_receipts WHERE tenant_id=t AND intent_id=p_intent;
  IF FOUND AND (e.record_id,e.command,e.from_version,e.author_id,e.reviewer_id,b.identity_instance,b.acceptance_tag)=
    (p_record,p_command,p_expected,p_author,p_reviewer,p_instance,p_tag)
  THEN RETURN 'replay'; END IF;
  RETURN 'denied';
 END IF;
 SELECT * INTO r FROM qrp_doc33.revisions WHERE tenant_id=t AND record_id=p_record;
 IF NOT FOUND OR r.version<>p_expected OR r.author_id<>p_author OR decision_day<f.last_date THEN RETURN 'denied'; END IF;
 IF p_command='doc-approve' AND r.state='rascunho' THEN
  dest:='vigente'; next_version:=2;
  UPDATE qrp_doc33.revisions SET state='substituida',version=3,last_date=decision_day
   WHERE tenant_id=t AND family_id=r.family_id AND state='vigente' RETURNING record_id INTO replaced;
 ELSIF p_command='doc-reject' AND r.state='rascunho' THEN dest:='rejeitada'; next_version:=2;
 ELSIF p_command='doc-obsolete' AND r.state='vigente' THEN dest:='obsoleta'; next_version:=3;
 ELSE RETURN 'denied'; END IF;
 UPDATE qrp_doc33.revisions SET state=dest,version=next_version,last_date=decision_day WHERE tenant_id=t AND record_id=p_record;
 UPDATE qrp_doc33.families SET last_date=decision_day WHERE tenant_id=t AND family_id=r.family_id;
 INSERT INTO qrp_doc33.receipts VALUES(t,r.family_id,p_record,r.revision,p_intent,p_command,p_author,p_reviewer,
 decision_day,p_expected,next_version,dest,replaced);
 INSERT INTO qrp_doc33.signed_receipts VALUES(t,p_intent,p_instance,p_tag,p_key_version,qrp_crypto.digest(convert_to(data,'UTF8'),'sha256'));
 RETURN 'committed';
END
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.apply_signed_candidate(text,text,text,integer,text,text,text,text,text,integer,bigint,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA qrp_doc33 TO qrp_demo_a,qrp_demo_b;
GRANT EXECUTE ON FUNCTION qrp_doc33.apply_signed_candidate(text,text,text,integer,text,text,text,text,text,integer,bigint,bigint,text) TO qrp_demo_a,qrp_demo_b;
REVOKE ALL ON ALL TABLES IN SCHEMA qrp_doc33 FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
COMMIT;
