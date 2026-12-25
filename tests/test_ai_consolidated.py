import pytest
from fastapi.testclient import TestClient
import app.main as main
from app.ai_memory import SessionMemory
from app.ai_limits import RequestLimiter

@pytest.fixture
def runtime(monkeypatch,tmp_path):
    now=[0]
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY","x"*48)
    monkeypatch.setenv("QUALITYRPA_AI_AUDIT_PATH",str(tmp_path/"audit.sqlite"))
    monkeypatch.setattr(main,"ai_sessions",SessionMemory(clock=lambda:now[0]))
    monkeypatch.setattr(main,"ai_limiter",RequestLimiter(clock=lambda:now[0]))
    return TestClient(main.app),{"X-API-Key":"x"*48},now

def session(c,h):
    r=c.post("/api/v2/ia/sessoes",headers=h)
    assert r.status_code==201
    return {**h,"X-AI-Session":r.json()["sessao"]}

def test_isolation_and_revocation(runtime):
    c,h,_=runtime
    a,b=session(c,h),session(c,h)
    assert c.post("/api/v2/ia/consultar",headers=a,json={"consulta":"Como calcular OEE?"}).status_code==200
    assert c.get("/api/v2/ia/sessoes",headers=a).json()["referencias"]==[["KB-002"]]
    assert c.get("/api/v2/ia/sessoes",headers=b).json()["referencias"]==[]
    assert c.delete("/api/v2/ia/sessoes",headers=a).status_code==200
    assert c.get("/api/v2/ia/sessoes",headers=a).status_code==404
    assert c.post("/api/v2/ia/consultar",headers=a,json={"consulta":"OEE"}).status_code==404
    assert c.get("/api/v2/ia/sessoes",headers=b).status_code==200

def test_expiration(runtime):
    c,h,now=runtime
    a=session(c,h)
    now[0]=899
    assert c.get("/api/v2/ia/sessoes",headers=a).status_code==200
    now[0]=900
    assert c.get("/api/v2/ia/sessoes",headers=a).status_code==404
    assert c.post("/api/v2/ia/consultar",headers=a,json={"consulta":"OEE"}).status_code==404

def test_audit_failure_and_recovery(runtime,monkeypatch,tmp_path):
    c,h,_=runtime
    monkeypatch.setenv("QUALITYRPA_AI_AUDIT_PATH",str(tmp_path/"missing"/"audit.sqlite"))
    assert c.post("/api/v2/ia/consultar",headers=h,json={"consulta":"OEE"}).status_code==503
    assert c.get("/api/v2/ia/auditoria",headers=h).status_code==503
    monkeypatch.setenv("QUALITYRPA_AI_AUDIT_PATH",str(tmp_path/"recovered.sqlite"))
    assert c.post("/api/v2/ia/consultar",headers=h,json={"consulta":"OEE"}).status_code==200
    assert c.get("/api/v2/ia/auditoria",headers=h).json()["eventos"]=={"query_completed":1}

def test_masking_and_audit(runtime):
    c,h,_=runtime
    a=session(c,h)
    r=c.post("/api/v2/ia/consultar",headers=a,json={"consulta":"OEE demo@example.invalid"})
    assert r.status_code==200
    assert r.json()["dados_mascarados"] is True
    assert "demo@example.invalid" not in r.text
    assert r.headers["cache-control"]=="no-store"
    assert c.get("/api/v2/ia/sessoes",headers=a).json()["referencias"]==[["KB-002"]]
    assert c.get("/api/v2/ia/auditoria",headers=h).json()["eventos"]=={"input_masked":1,"query_completed":1}

def test_no_evidence_no_autonomous_action(runtime):
    c,h,_=runtime
    r=c.post("/api/v2/ia/consultar",headers=h,json={"consulta":"xyzzyplugh"})
    assert r.status_code==200
    data=r.json()
    assert data["fontes"]==[]
    for flag in ("execucao_autonoma","acao_autorizada","conexao_externa","geracao_llm","verificado"):
        assert data[flag] is False
    assert data["revisao_humana"] is True
