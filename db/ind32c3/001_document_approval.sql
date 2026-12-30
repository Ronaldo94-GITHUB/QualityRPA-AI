-- Disposable C3 lab only. The original C2 tables and grants are unchanged.
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'qualityrpa_ind25' OR session_user <> 'qrp_bootstrap'
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses') <> ''
       OR current_setting('qualityrpa.ind32c3_disposable', true) IS DISTINCT FROM 'yes'
       OR to_regclass('qrp_quality.records') IS NULL
    THEN RAISE EXCEPTION 'IND32C3 disposable-cluster guard refused migration'; END IF;
END
$guard$;
CREATE SCHEMA qrp_transition AUTHORIZATION qrp_owner;
REVOKE ALL ON SCHEMA qrp_transition FROM PUBLIC;
SET LOCAL ROLE qrp_owner;
-- A privileged fixture provisioner binds a synthetic document to its author.
CREATE TABLE qrp_transition.document_authors (
    tenant_id text NOT NULL,
    kind text GENERATED ALWAYS AS ('document'::text) STORED,
    record_id text NOT NULL,
    author_id text NOT NULL CHECK (author_id ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
    PRIMARY KEY (tenant_id,record_id),
    UNIQUE (tenant_id,record_id,author_id),
    FOREIGN KEY (tenant_id,kind,record_id) REFERENCES qrp_quality.records(tenant_id,kind,record_id)
);
-- One immutable event is both the state transition and its receipt. The
-- effective state is derived, so it cannot commit without its receipt.
CREATE TABLE qrp_transition.approvals (
    tenant_id text NOT NULL,
    record_id text NOT NULL,
    intent_id text NOT NULL CHECK (intent_id ~ '^[a-f0-9]{32}$'),
    identity_instance text NOT NULL CHECK (identity_instance ~ '^[a-f0-9]{32}$'),
    acceptance_tag text NOT NULL CHECK (acceptance_tag ~ '^[a-f0-9]{64}$'),
    author_id text NOT NULL,
    reviewer_id text NOT NULL CHECK (reviewer_id ~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'),
    from_version integer NOT NULL CHECK (from_version=1),
    to_version integer GENERATED ALWAYS AS (2) STORED,
    to_state text GENERATED ALWAYS AS ('vigente'::text) STORED,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id,intent_id),
    UNIQUE (tenant_id,record_id),
    FOREIGN KEY (tenant_id,record_id,author_id) REFERENCES qrp_transition.document_authors(tenant_id,record_id,author_id),
    CHECK (author_id<>reviewer_id)
);
ALTER TABLE qrp_transition.document_authors ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_transition.document_authors FORCE ROW LEVEL SECURITY;
ALTER TABLE qrp_transition.approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE qrp_transition.approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY authors_owner ON qrp_transition.document_authors FOR SELECT TO qrp_owner
    USING (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY approval_owner_read ON qrp_transition.approvals FOR SELECT TO qrp_owner
    USING (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY approval_owner_insert ON qrp_transition.approvals FOR INSERT TO qrp_owner
    WITH CHECK (tenant_id=(SELECT qrp_private.authorized_tenant()));
CREATE POLICY approval_runtime_read ON qrp_transition.approvals FOR SELECT TO qrp_runtime
    USING (tenant_id=(SELECT qrp_private.authorized_tenant()));
-- RLS also applies inside the definer function; the original session login
-- determines tenant. This function trusts the private synthetic bridge to
-- verify human authentication/signatures; SQL itself does not verify HMAC.
CREATE FUNCTION qrp_transition.approve_document(p_record text, p_intent text,
    p_instance text, p_tag text, p_author text, p_reviewer text, p_version integer)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE t text; n integer; existing qrp_transition.approvals%ROWTYPE;
BEGIN
    t := qrp_private.authorized_tenant();
    IF t IS NULL OR p_record IS NULL OR p_record !~ '^DEMO-R-[a-f0-9]{32}$'
       OR p_intent IS NULL OR p_intent !~ '^[a-f0-9]{32}$'
       OR p_instance IS NULL OR p_instance !~ '^[a-f0-9]{32}$'
       OR p_tag IS NULL OR p_tag !~ '^[a-f0-9]{64}$'
       OR p_author IS NULL OR p_author !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
       OR p_reviewer IS NULL OR p_reviewer !~ '^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$'
       OR p_author=p_reviewer OR p_version IS DISTINCT FROM 1
    THEN RETURN 'denied'; END IF;
    -- Serialize against registry suspension until this transaction commits.
    PERFORM 1 FROM qrp_private.tenant_registry WHERE tenant_id=t AND active
        AND db_login=SESSION_USER FOR SHARE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    PERFORM 1 FROM qrp_transition.document_authors
        WHERE tenant_id=t AND record_id=p_record AND author_id=p_author;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    INSERT INTO qrp_transition.approvals(tenant_id,record_id,intent_id,identity_instance,
        acceptance_tag,author_id,reviewer_id,from_version)
    VALUES(t,p_record,p_intent,p_instance,p_tag,p_author,p_reviewer,p_version)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n=1 THEN RETURN 'committed'; END IF;
    SELECT * INTO existing FROM qrp_transition.approvals WHERE tenant_id=t AND intent_id=p_intent;
    IF FOUND AND (existing.record_id,existing.identity_instance,existing.acceptance_tag,
        existing.author_id,existing.reviewer_id,existing.from_version)
        = (p_record,p_instance,p_tag,p_author,p_reviewer,p_version)
    THEN RETURN 'replay'; END IF;
    RETURN 'denied';
END
$fn$;
REVOKE ALL ON FUNCTION qrp_transition.approve_document(text,text,text,text,text,text,integer) FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA qrp_transition FROM PUBLIC;
GRANT USAGE ON SCHEMA qrp_transition TO qrp_runtime;
GRANT SELECT ON qrp_transition.approvals TO qrp_runtime;
-- Invoker RLS on both relations; never expose the signed tag in the state view.
CREATE VIEW qrp_transition.document_state WITH (security_invoker=true) AS
    SELECT r.tenant_id,r.record_id,
           coalesce(a.to_version,r.version) AS version,
           coalesce(a.to_state,r.initial_state) AS state
    FROM qrp_quality.records r LEFT JOIN qrp_transition.approvals a
      ON a.tenant_id=r.tenant_id AND a.record_id=r.record_id
    WHERE r.kind='document';
GRANT SELECT ON qrp_transition.document_state TO qrp_runtime;
-- Only fixed private laboratory bridge logins, not the shared runtime role.
GRANT EXECUTE ON FUNCTION qrp_transition.approve_document(text,text,text,text,text,text,integer)
    TO qrp_demo_a,qrp_demo_b;
COMMIT;
