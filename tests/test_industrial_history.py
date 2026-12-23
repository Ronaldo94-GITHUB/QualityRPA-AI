import pytest
from datetime import datetime, timezone
from app.industrial_history import HistoryStore

def test_persistence(tmp_path):
    path = tmp_path / "history.sqlite"
    identifier = HistoryStore(path).save("production","A","M1",{"oee":79})
    rows = HistoryStore(path).list()
    assert rows[0]["id"] == identifier
    assert rows[0]["result"] == {"oee":79}

def test_filters(tmp_path):
    store = HistoryStore(tmp_path / "history.sqlite")
    store.save("production","A","M1",{})
    store.save("maintenance","B","M2",{})
    assert len(store.list(kind="production",sector="A",equipment="M1")) == 1
    assert store.list(sector="' OR 1=1 --") == []
    assert store.list(start=datetime(2100,1,1,tzinfo=timezone.utc)) == []

@pytest.mark.parametrize("kind,sector,equipment", [("bad","A","M"),("quality","","M"),("quality","A"," ")])
def test_invalid_metadata(tmp_path,kind,sector,equipment):
    with pytest.raises(ValueError):
        HistoryStore(tmp_path / "history.sqlite").save(kind,sector,equipment,{})

def test_invalid_limit(tmp_path):
    with pytest.raises(ValueError):
        HistoryStore(tmp_path / "history.sqlite").list(limit=501)

def test_nonfinite(tmp_path):
    with pytest.raises(ValueError):
        HistoryStore(tmp_path / "history.sqlite").save("quality","A","M",{"x":float("nan")})
