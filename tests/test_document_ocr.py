import struct
import subprocess
from types import SimpleNamespace
import pytest
from app.document_ocr import recognize_png, OCRUnavailable

def sample(width=10, height=10):
    return b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" + struct.pack(">II", width, height) + bytes(9)

def test_invalid_image():
    with pytest.raises(ValueError):
        recognize_png(b"invalid")

def test_dimensions():
    with pytest.raises(ValueError):
        recognize_png(sample(100000, 100000))

def test_language():
    with pytest.raises(ValueError):
        recognize_png(sample(), "invalid")

def test_missing_engine(monkeypatch):
    monkeypatch.delenv("QUALITYRPA_TESSERACT_PATH", raising=False)
    monkeypatch.setattr("app.document_ocr.shutil.which", lambda _: None)
    with pytest.raises(OCRUnavailable):
        recognize_png(sample())

def test_adapter(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_TESSERACT_PATH", "tesseract")
    def run(args, **kwargs):
        assert args[-2:] == ["-l", "por+eng"]
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 20
        return SimpleNamespace(stdout=b"ORDEM 123")
    monkeypatch.setattr("app.document_ocr.subprocess.run", run)
    result = recognize_png(sample())
    assert result["text"] == "ORDEM 123"
    assert result["review_required"] and not result["automatic_action"]

def test_timeout(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_TESSERACT_PATH", "tesseract")
    def run(*args, **kwargs):
        raise subprocess.TimeoutExpired("tesseract", 20)
    monkeypatch.setattr("app.document_ocr.subprocess.run", run)
    with pytest.raises(OCRUnavailable):
        recognize_png(sample())
