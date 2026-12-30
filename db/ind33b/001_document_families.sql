-- IND33-B1: disposable family lifecycle transaction lab only.
BEGIN;
DO $guard$
BEGIN
 IF current_database()<>'qualityrpa_ind25' OR session_user<>'qrp_bootstrap'
    OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
    OR current_setting('qualityrpa.ind33b_disposable',true) IS DISTINCT FROM 'yes'
    OR to_regclass('qrp_private.receipt_reader_registry') IS NULL
 THEN RAISE EXCEPTION 'IND33B disposable-cluster guard refused migration'; END IF;
END
$guard$;
CREATE SCHEMA qrp_doc33 AUTHORIZATION qrp_owner;
REVOKE ALL ON SCHEMA qrp_doc33 FROM PUBLIC;
SET LOCAL ROLE qrp_owner;
CREATE FUNCTION qrp_doc33.fixture_tenant() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT tenant_id FROM qrp_private.tenant_registry
 WHERE SESSION_USER='qrp_bootstrap' AND active
 AND tenant_id=NULLIF(current_setting('qualityrpa.tenant',true),'')
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.fixture_tenant() FROM PUBLIC;
CREATE TABLE qrp_doc33.families (
 tenant_id text NOT NULL REFERENCES qrp_private.tenant_registry,
 family_id text NOT NULL CHECK(family_id ~ '^DEMO-D-[a-f0-9]{32}$'),
 document_type text NOT NULL CHECK(document_type IN ('procedimento','instrucao')),
 sector text NOT NULL CHECK(sector ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
 last_date date NOT NULL,
 PRIMARY KEY(tenant_id,family_id)
);
CREATE TABLE qrp_doc33.revisions (
 tenant_id text NOT NULL,
 family_id text NOT NULL,
 revision integer NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 record_id text NOT NULL CHECK(record_id ~ '^DEMO-R-[a-f0-9]{32}$'),
 author_id text NOT NULL CHECK(author_id ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
 content_ref text NOT NULL CHECK(content_ref ~ '^DEMO-C-[a-f0-9]{32}$'),
 created_date date NOT NULL,
 last_date date NOT NULL CHECK(last_date>=created_date),
 state text NOT NULL DEFAULT 'rascunho',
 version integer NOT NULL DEFAULT 1,
 PRIMARY KEY(tenant_id,family_id,revision),
 UNIQUE(tenant_id,record_id),
 UNIQUE(tenant_id,family_id,record_id),
 UNIQUE(tenant_id,family_id,revision,record_id),
 FOREIGN KEY(tenant_id,family_id) REFERENCES qrp_doc33.families,
 CHECK((state='rascunho' AND version=1) OR (state IN ('vigente','rejeitada') AND version=2)
   OR (state IN ('substituida','obsoleta') AND version=3))
);
CREATE UNIQUE INDEX one_current ON qrp_doc33.revisions(tenant_id,family_id) WHERE state='vigente';
CREATE UNIQUE INDEX one_draft ON qrp_doc33.revisions(tenant_id,family_id) WHERE state='rascunho';
CREATE TABLE qrp_doc33.receipts (
 tenant_id text NOT NULL,
 family_id text NOT NULL,
 record_id text NOT NULL,
 revision integer NOT NULL,
 intent_id text NOT NULL CHECK(intent_id ~ '^[a-f0-9]{32}$'),
 command text NOT NULL CHECK(command IN ('doc-approve','doc-reject','doc-obsolete')),
 author_id text NOT NULL,
 reviewer_id text NOT NULL CHECK(reviewer_id ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
 decision_date date NOT NULL,
 from_version integer NOT NULL,
 to_version integer NOT NULL,
 to_state text NOT NULL,
 replaced_record text,
 PRIMARY KEY(tenant_id,intent_id),
 UNIQUE(tenant_id,record_id,from_version),
 FOREIGN KEY(tenant_id,family_id,revision,record_id) REFERENCES qrp_doc33.revisions(tenant_id,family_id,revision,record_id),
 FOREIGN KEY(tenant_id,family_id,replaced_record) REFERENCES qrp_doc33.revisions(tenant_id,family_id,record_id),
 CHECK(author_id<>reviewer_id),
 CHECK((command='doc-approve' AND from_version=1 AND to_version=2 AND to_state='vigente')
    OR (command='doc-reject' AND from_version=1 AND to_version=2 AND to_state='rejeitada' AND replaced_record IS NULL)
    OR (command='doc-obsolete' AND from_version=2 AND to_version=3 AND to_state='obsoleta' AND replaced_record IS NULL))
);
ALTER TABLE qrp_doc33.families ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.families FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_doc33.receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY fixture_families ON qrp_doc33.families FOR ALL TO qrp_owner
 USING(tenant_id=(SELECT qrp_doc33.fixture_tenant())) WITH CHECK(tenant_id=(SELECT qrp_doc33.fixture_tenant()));
CREATE POLICY fixture_revisions ON qrp_doc33.revisions FOR ALL TO qrp_owner
 USING(tenant_id=(SELECT qrp_doc33.fixture_tenant())) WITH CHECK(tenant_id=(SELECT qrp_doc33.fixture_tenant()));
CREATE POLICY fixture_receipts_read ON qrp_doc33.receipts FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_doc33.fixture_tenant()));
CREATE POLICY fixture_receipts_insert ON qrp_doc33.receipts FOR INSERT TO qrp_owner
 WITH CHECK(tenant_id=(SELECT qrp_doc33.fixture_tenant()));
CREATE POLICY reader_revisions ON qrp_doc33.revisions FOR SELECT TO qrp_owner
 USING(tenant_id=(SELECT qrp_private.authorized_receipt_tenant()));
-- Privileged synthetic fixture only, not an authenticated human command.
CREATE FUNCTION qrp_doc33.create_fixture_revision(p_family text,p_revision integer,p_record text,
 p_type text,p_sector text,p_author text,p_content text,p_date date)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; f qrp_doc33.families%ROWTYPE; old qrp_doc33.revisions%ROWTYPE;
BEGIN
 t:=qrp_doc33.fixture_tenant();
 IF t IS NULL OR p_family IS NULL OR p_family !~ '^DEMO-D-[a-f0-9]{32}$'
  OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
  OR p_revision IS NULL OR p_revision NOT BETWEEN 1 AND 10000
  OR p_type IS NULL OR p_type NOT IN ('procedimento','instrucao')
  OR p_sector IS NULL OR p_sector !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
  OR p_author IS NULL OR p_author !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
  OR p_content IS NULL OR p_content !~ '^DEMO-C-[a-f0-9]{32}$'
  OR p_date IS NULL OR p_date NOT BETWEEN DATE '2000-01-01' AND DATE '2100-12-31'
 THEN RETURN 'denied'; END IF;
 -- Tenant lock coordinates suspension, family row serializes its revisions.
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active FOR SHARE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 IF p_revision=1 THEN
  INSERT INTO qrp_doc33.families VALUES(t,p_family,p_type,p_sector,p_date) ON CONFLICT DO NOTHING;
 END IF;
 SELECT * INTO f FROM qrp_doc33.families WHERE tenant_id=t AND family_id=p_family FOR UPDATE;
 IF NOT FOUND OR f.document_type<>p_type OR f.sector<>p_sector THEN RETURN 'denied'; END IF;
 SELECT * INTO old FROM qrp_doc33.revisions WHERE tenant_id=t AND family_id=p_family AND revision=p_revision;
 IF FOUND THEN
  IF (old.record_id,old.author_id,old.content_ref,old.created_date)=(p_record,p_author,p_content,p_date)
  THEN RETURN 'replay'; END IF;
  RETURN 'denied';
 END IF;
 SELECT * INTO old FROM qrp_doc33.revisions WHERE tenant_id=t AND family_id=p_family ORDER BY revision DESC LIMIT 1;
 IF FOUND THEN
  IF p_revision<>old.revision+1 OR old.state='rascunho' OR p_date<f.last_date THEN RETURN 'denied'; END IF;
 ELSIF p_revision<>1 THEN RETURN 'denied'; END IF;
 INSERT INTO qrp_doc33.revisions(tenant_id,family_id,revision,record_id,author_id,content_ref,created_date,last_date)
 VALUES(t,p_family,p_revision,p_record,p_author,p_content,p_date,p_date);
 UPDATE qrp_doc33.families SET last_date=p_date WHERE tenant_id=t AND family_id=p_family;
 RETURN 'created';
END
$fn$;
CREATE FUNCTION qrp_doc33.decide_fixture_revision(p_family text,p_revision integer,p_record text,
 p_intent text,p_command text,p_expected integer,p_author text,p_reviewer text,p_date date)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; f qrp_doc33.families%ROWTYPE; r qrp_doc33.revisions%ROWTYPE;
        e qrp_doc33.receipts%ROWTYPE; dest text; next_version integer; replaced text;
BEGIN
 t:=qrp_doc33.fixture_tenant();
 IF t IS NULL OR p_family IS NULL OR p_family !~ '^DEMO-D-[a-f0-9]{32}$'
  OR p_revision IS NULL OR p_revision NOT BETWEEN 1 AND 10000
  OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
  OR p_intent IS NULL OR p_intent !~ '^[a-f0-9]{32}$'
  OR p_command IS NULL OR p_command NOT IN ('doc-approve','doc-reject','doc-obsolete')
  OR p_expected IS NULL OR p_expected NOT IN (1,2)
  OR p_author IS NULL OR p_author !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
  OR p_reviewer IS NULL OR p_reviewer !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
  OR p_author=p_reviewer OR p_date IS NULL OR p_date NOT BETWEEN DATE '2000-01-01' AND DATE '2100-12-31'
 THEN RETURN 'denied'; END IF;
 PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active FOR SHARE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 SELECT * INTO f FROM qrp_doc33.families WHERE tenant_id=t AND family_id=p_family FOR UPDATE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 SELECT * INTO e FROM qrp_doc33.receipts WHERE tenant_id=t AND intent_id=p_intent;
 IF FOUND THEN
  IF (e.family_id,e.revision,e.record_id,e.command,e.from_version,e.author_id,e.reviewer_id,e.decision_date)=
     (p_family,p_revision,p_record,p_command,p_expected,p_author,p_reviewer,p_date)
  THEN RETURN 'replay'; END IF;
  RETURN 'denied';
 END IF;
 SELECT * INTO r FROM qrp_doc33.revisions WHERE tenant_id=t AND family_id=p_family AND revision=p_revision;
 IF NOT FOUND OR r.record_id<>p_record OR r.version<>p_expected OR r.author_id<>p_author OR p_date<f.last_date
 THEN RETURN 'denied'; END IF;
 IF p_command='doc-approve' AND r.state='rascunho' AND r.version=1 THEN
  dest:='vigente'; next_version:=2;
  UPDATE qrp_doc33.revisions SET state='substituida',version=3,last_date=p_date
    WHERE tenant_id=t AND family_id=p_family AND state='vigente' RETURNING record_id INTO replaced;
 ELSIF p_command='doc-reject' AND r.state='rascunho' AND r.version=1 THEN
  dest:='rejeitada'; next_version:=2;
 ELSIF p_command='doc-obsolete' AND r.state='vigente' AND r.version=2 THEN
  dest:='obsoleta'; next_version:=3;
 ELSE RETURN 'denied'; END IF;
 UPDATE qrp_doc33.revisions SET state=dest,version=next_version,last_date=p_date
  WHERE tenant_id=t AND family_id=p_family AND revision=p_revision;
 UPDATE qrp_doc33.families SET last_date=p_date WHERE tenant_id=t AND family_id=p_family;
 INSERT INTO qrp_doc33.receipts VALUES(t,p_family,p_record,p_revision,p_intent,p_command,p_author,p_reviewer,p_date,
    p_expected,next_version,dest,replaced);
 RETURN 'committed';
END
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.create_fixture_revision(text,integer,text,text,text,text,text,date),
 qrp_doc33.decide_fixture_revision(text,integer,text,text,text,integer,text,text,date)
 FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
-- Reader receives only revision state/version, not author, contents or intent tag.
CREATE FUNCTION qrp_doc33.read_family(p_family text)
RETURNS TABLE(revision integer,record_id text,state text,version integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT r.revision,r.record_id,r.state,r.version FROM qrp_doc33.revisions r
 WHERE p_family ~ '^DEMO-D-[a-f0-9]{32}$' AND r.family_id=p_family
 AND r.tenant_id=(SELECT qrp_private.authorized_receipt_tenant()) ORDER BY r.revision
$fn$;
REVOKE ALL ON FUNCTION qrp_doc33.read_family(text) FROM PUBLIC;
GRANT USAGE ON SCHEMA qrp_doc33 TO qrp_receipt_a,qrp_receipt_b;
GRANT EXECUTE ON FUNCTION qrp_doc33.read_family(text) TO qrp_receipt_a,qrp_receipt_b;
REVOKE ALL ON ALL TABLES IN SCHEMA qrp_doc33 FROM PUBLIC,qrp_runtime,qrp_demo_a,qrp_demo_b,qrp_receipt_a,qrp_receipt_b;
COMMIT;
