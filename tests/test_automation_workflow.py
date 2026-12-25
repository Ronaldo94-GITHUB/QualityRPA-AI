import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.automation_workflow import WorkflowStore, WorkflowStart

PAYLOAD={"ocorrencia":{"setor":"Producao","tipo_ocorrencia":"Defeito","descricao":"Defeito sintetico"},"request_id":"demo-1"}
URL="/api/v2/automacao/processos"

@pytest.fixture
def runtime(monkeypatch,tmp_path):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY","x"*48)
    monkeypatch.setenv("QUALITYRPA_AUTOMATION_PATH",str(tmp_path/"workflow.sqlite"))
    return TestClient(app),{"X-API-Key":"x"*48}

@pytest.mark.parametrize("decision",["approved","rejected","cancelled"])
def test_lifecycle(runtime,decision):
    c,h=runtime
    r=c.post(URL,json=PAYLOAD,headers=h)
    assert r.status_code==201
    identifier=r.json()["id"]
    assert r.json()["status"]=="pending"
    assert c.post(URL,json=PAYLOAD,headers=h).json()["id"]==identifier
    target=URL+"/"+identifier+"/decisao"
    r=c.post(target,json={"decisao":decision},headers=h)
    assert r.status_code==200
    assert r.json()["status"]==decision
    assert r.json()["acao_autorizada"] is False
    assert c.post(target,json={"decisao":"approved"},headers=h).status_code==409
    assert c.get("/api/v2/automacao/indicadores",headers=h).json()["estados"]=={decision:1}

def test_expiration(tmp_path):
    now=[0]
    store=WorkflowStore(tmp_path/"db.sqlite",clock=lambda:now[0])
    identifier=store.start(WorkflowStart(**PAYLOAD,ttl_seconds=1))
    now[0]=1
    assert store.read(identifier)["status"]=="expired"
    assert not store.decide(identifier,"approved")
    assert store.metrics()["estados"]=={"expired":1}

def test_auth_and_validation(runtime):
    c,h=runtime
    assert c.post(URL,json=PAYLOAD).status_code==401
    assert c.post(URL,json={},headers=h).status_code==422
    assert c.get(URL+"/missing",headers=h).status_code==404

def test_conflict(runtime):
    c,h=runtime
    assert c.post(URL,json=PAYLOAD,headers=h).status_code==201
    assert c.post(URL,json={**PAYLOAD,"ttl_seconds":5},headers=h).status_code==409

def test_unconfigured(runtime,monkeypatch):
    c,h=runtime
    monkeypatch.delenv("QUALITYRPA_AUTOMATION_PATH")
    assert c.post(URL,json=PAYLOAD,headers=h).status_code==503
