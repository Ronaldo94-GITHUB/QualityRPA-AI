import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.automation_workflow import WorkflowStore, WorkflowStart

URL="/api/v2/automacao/historico"
KEY={"X-API-Key":"x"*48}
PAYLOAD={"setor":"Producao","tipo_ocorrencia":"Defeito","descricao":"Defeito sintetico"}

@pytest.fixture
def client(monkeypatch,tmp_path):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY","x"*48)
    path=tmp_path/"workflow.sqlite"
    monkeypatch.setenv("QUALITYRPA_AUTOMATION_PATH",str(path))
    store=WorkflowStore(path)
    for i,status in enumerate(["approved","rejected","cancelled","pending"]):
        identifier=store.start(WorkflowStart(ocorrencia=PAYLOAD,request_id=str(i)))
        if status!="pending":
            assert store.decide(identifier,status)
    return TestClient(app)

@pytest.mark.parametrize("status,count",[("approved",1),("rejected",1),("cancelled",1),("pending",1),("expired",0)])
def test_status(client,status,count):
    r=client.get(URL,params={"status":status},headers=KEY)
    assert r.status_code==200
    assert len(r.json()["processos"])==count
    assert all(x["status"]==status for x in r.json()["processos"])

@pytest.mark.parametrize("priority,count",[("alta",4),("critica",0),("revisao",0)])
def test_priority(client,priority,count):
    r=client.get(URL,params={"prioridade":priority},headers=KEY)
    assert r.status_code==200
    assert len(r.json()["processos"])==count

@pytest.mark.parametrize("params",[{"status":"bad"},{"prioridade":"bad"},{"limite":0},{"limite":501}])
def test_invalid(client,params):
    assert client.get(URL,params=params,headers=KEY).status_code==422

def test_auth(client):
    assert client.get(URL).status_code==401

def test_limit(client):
    assert len(client.get(URL,params={"limite":1},headers=KEY).json()["processos"])==1

def test_combined(client):
    assert len(client.get(URL,params={"status":"approved","prioridade":"alta"},headers=KEY).json()["processos"])==1

def test_metadata(client):
    r=client.get(URL,headers=KEY)
    assert r.headers["cache-control"]=="no-store"
    assert r.json()["escopo"]=="local_global"
    for row in r.json()["processos"]:
        assert set(row)=={"id","prioridade","status","criado_em","expira_em","decidido_em"}
        assert row["expira_em"]>row["criado_em"]

def test_expired(tmp_path):
    now=[0]
    store=WorkflowStore(tmp_path/"db.sqlite",clock=lambda:now[0])
    store.start(WorkflowStart(ocorrencia=PAYLOAD,request_id="expiry",ttl_seconds=1))
    now[0]=1
    assert len(store.history(status="expired"))==1
    assert store.history(status="pending")==[]

@pytest.mark.parametrize("marker",["historyStatus","historyPriority","historyRows","Exportar CSV","automation-history.csv"])
def test_ui(marker):
    assert marker in TestClient(app).get("/automacao").text
