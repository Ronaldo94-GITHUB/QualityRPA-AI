import pytest
from app.ai_memory import SessionMemory

def test_isolation():
    memory = SessionMemory()
    a,b = memory.create(),memory.create()
    memory.append(a,["KB-001"])
    assert memory.read(a) == [("KB-001",)]
    assert memory.read(b) == []
    with pytest.raises(KeyError):
        memory.read("x"*43)

def test_expiry():
    now = [0]
    memory = SessionMemory(ttl=10,clock=lambda:now[0])
    a = memory.create()
    now[0] = 10
    with pytest.raises(KeyError):
        memory.read(a)

def test_delete():
    memory = SessionMemory()
    a = memory.create()
    assert memory.delete(a)
    with pytest.raises(KeyError):
        memory.read(a)

def test_bounds():
    memory = SessionMemory(capacity=1)
    a = memory.create()
    with pytest.raises(OverflowError):
        memory.create()
    for _ in range(12):
        memory.append(a,["KB-001"])
    assert len(memory.read(a)) == 10
    with pytest.raises(ValueError):
        memory.append(a,["raw personal data"])
