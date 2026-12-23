import pytest
from app.approval import ApprovalStore

@pytest.fixture
def store(tmp_path):
    return ApprovalStore(tmp_path / "approval.db")

@pytest.mark.parametrize("decision", ["approved", "rejected"])
def test_decision(store, decision):
    identifier = store.create()
    assert store.status(identifier) == "pending"
    assert store.decide(identifier, "synthetic-reviewer", decision)
    assert store.status(identifier) == decision
    assert not store.decide(identifier, "another-reviewer", "approved")

def test_expiry(store, monkeypatch):
    monkeypatch.setattr("app.approval.time", lambda: 100)
    identifier = store.create(1)
    monkeypatch.setattr("app.approval.time", lambda: 101)
    assert store.status(identifier) == "expired"
    assert not store.decide(identifier, "reviewer", "approved")

def test_unknown(store):
    assert store.status("unknown") is None
    assert not store.decide("unknown", "reviewer", "approved")

def test_invalid_decision(store):
    with pytest.raises(ValueError):
        store.decide(store.create(), "reviewer", "execute")

def test_invalid_reviewer(store):
    with pytest.raises(ValueError):
        store.decide(store.create(), " ", "approved")

def test_persistence(store):
    identifier = store.create()
    assert store.decide(identifier, "reviewer", "approved")
    assert ApprovalStore(store.path).status(identifier) == "approved"

def test_invalid_expiry(store):
    with pytest.raises(ValueError):
        store.create(0)
