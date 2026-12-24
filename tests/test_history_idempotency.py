from concurrent.futures import ThreadPoolExecutor
import pytest
from app.industrial_history import HistoryStore, HistoryConflict

def test_retry_after_reopen(tmp_path):
    path = tmp_path / "history.sqlite"
    args = ("production", "Demo", "M1", {"oee_pct": 80})
    first = HistoryStore(path).save(*args, capture_id="token1")
    store = HistoryStore(path)
    assert store.save(*args, capture_id="token1") == first
    assert len(store.list()) == 1
    assert store.save(*args, capture_id="token2") != first
    assert len(store.list()) == 2

def test_conflicting_token(tmp_path):
    store = HistoryStore(tmp_path / "history.sqlite")
    store.save("quality", "Demo", "M1", {"npr": 10}, "token")
    with pytest.raises(HistoryConflict):
        store.save("quality", "Demo", "M1", {"npr": 20}, "token")
    assert len(store.list()) == 1

def test_concurrent_retry(tmp_path):
    store = HistoryStore(tmp_path / "history.sqlite")
    def save(_):
        return store.save("maintenance", "Demo", "M1", {"mtbf_hours": 25}, "same")
    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(save, range(8)))
    assert len(set(ids)) == 1
    assert len(store.list()) == 1
