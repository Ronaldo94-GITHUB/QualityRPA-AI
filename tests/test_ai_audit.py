import sqlite3
import pytest
from app.ai_audit import AuditStore

def test_persistence(tmp_path):
    path = tmp_path / "audit.sqlite"
    AuditStore(path).record("query_completed")
    AuditStore(path).record("input_masked")
    assert AuditStore(path).counts() == {"query_completed":1,"input_masked":1}

def test_reject_raw_content(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite")
    with pytest.raises(ValueError):
        store.record("senha=synthetic")
    assert store.counts() == {}

def test_retention(tmp_path):
    path = tmp_path / "audit.sqlite"
    store = AuditStore(path)
    store.record("query_completed")
    with sqlite3.connect(path) as db:
        db.execute("UPDATE ai_audit SET created=0")
    assert store.counts() == {}
