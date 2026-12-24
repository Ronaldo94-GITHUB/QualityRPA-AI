"""Local OCR adapter for synthetic PNG demonstrations; not an upload endpoint."""
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 10_000_000

class OCRUnavailable(RuntimeError):
    pass

def recognize_png(data: bytes, language: str = "por+eng") -> dict:
    if language not in ("por", "eng", "por+eng"):
        raise ValueError("Unsupported language")
    if not isinstance(data, bytes) or not 33 <= len(data) <= MAX_BYTES:
        raise ValueError("Invalid image size")
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[8:16] != b"\x00\x00\x00\x0dIHDR":
        raise ValueError("Only PNG images supported")
    width, height = struct.unpack(">II", data[16:24])
    if not width or not height or width * height > MAX_PIXELS:
        raise ValueError("Invalid image dimensions")
    executable = os.environ.get("QUALITYRPA_TESSERACT_PATH") or shutil.which("tesseract")
    if not executable:
        raise OCRUnavailable("Tesseract not installed")
    try:
        with tempfile.TemporaryDirectory(prefix="qualityrpa-ocr-") as directory:
            source = Path(directory) / "input.png"
            source.write_bytes(data)
            result = subprocess.run(
                [executable, str(source), "stdout", "-l", language],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=20, check=True,
                shell=False,
            )
    except (OSError, subprocess.SubprocessError):
        raise OCRUnavailable("Local OCR failed") from None
    if len(result.stdout) > 200_000:
        raise OCRUnavailable("OCR output exceeds limit")
    return {"text": result.stdout.decode("utf-8", errors="replace").strip(),
            "language": language, "review_required": True,
            "verified": False, "automatic_action": False}
