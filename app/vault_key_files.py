"""POSIX-only candidate custody: explicit private directory outside the checkout.

Windows file custody is deliberately unavailable until ACL validation exists.
No environment-variable key, CLI plaintext, wildcard discovery or fallback.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import stat

from app.identity import Unavailable
from app.secret_vault import key_id, KeyRing

_ID = re.compile(r"[0-9a-f]{32}")
_REPO = Path(__file__).resolve().parents[1]


@contextmanager
def _directory(directory):
    if os.name != "posix":
        raise Unavailable()
    fd = None
    try:
        path = Path(directory)
        if not path.is_absolute() or path.resolve(strict=True) != path or path == _REPO or _REPO in path.parents:
            raise Unavailable()
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise Unavailable()
        yield fd
    except (OSError, ValueError, RuntimeError, TypeError):
        raise Unavailable() from None
    finally:
        if fd is not None:
            os.close(fd)


def generate_key_file(directory):
    """Generate key in the private directory; only public identifier returned."""
    with _directory(directory) as fd:
        material = secrets.token_bytes(32)
        identifier = key_id(material)
        name = identifier + ".bin"
        kfd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=fd)
        try:
            with os.fdopen(kfd, "wb") as stream:
                stream.write(material)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(fd)
        except BaseException:
            os.unlink(name, dir_fd=fd)
            raise
        return identifier


def load_key_ring(directory, identifiers):
    if not isinstance(identifiers, (tuple, list)) or not 1 <= len(identifiers) <= 64:
        raise Unavailable()
    material = []
    with _directory(directory) as fd:
        for identifier in identifiers:
            if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
                raise Unavailable()
            kfd = os.open(identifier + ".bin", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=fd)
            with os.fdopen(kfd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                        or info.st_size != 32):
                    raise Unavailable()
                key = stream.read(33)
                if key_id(key) != identifier:
                    raise Unavailable()
                material.append(key)
    return KeyRing(material)
