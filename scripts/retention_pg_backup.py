"""IND34-C3-B3 private cold PostgreSQL archive for disposable recovery labs.

A bounded flat manifest plus file bytes avoids tar extraction and links.
No database process is started by this module.
"""
from dataclasses import asdict,dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.identity import Unavailable
from app.quality_retention_recovery import _hex,_key
from app.quality_retention_joint_recovery import JointEvidence
from app.recovery_drill import _private_directory,_read_bounded,_write_exclusive,_sync_directory
from scripts.ci_quality_document_recovery import tree_manifest,verify_tree,MAX_BYTES,MAX_ENTRIES

DOMAIN=b"QualityRPA/IND34-C3-B3/pg-backup/v1"
FORMAT=1
MAX_MANIFEST=4*1024*1024
MAX_ARCHIVE=MAX_BYTES+MAX_MANIFEST+4
SEGMENT=re.compile(r"[A-Za-z0-9_.-]{1,255}")


@dataclass(frozen=True)
class PGReceipt:
    version:int
    snapshot_id:str
    manifest_digest:str
    plaintext_bytes:int
    ciphertext_sha256:str


def _receipt(r):
    if (type(r) is not PGReceipt or type(r.version) is not int or r.version!=FORMAT
            or not _hex(r.snapshot_id,32) or not _hex(r.manifest_digest,64)
            or not _hex(r.ciphertext_sha256,64) or type(r.plaintext_bytes) is not int
            or not 5<=r.plaintext_bytes<=MAX_ARCHIVE):
        raise Unavailable()


def _manifest_bytes(manifest):
    if type(manifest) is not dict or not 1<=len(manifest)<=MAX_ENTRIES:
        raise Unavailable()
    total=0
    for name,entry in manifest.items():
        if (type(name) is not str or len(name)>1024 or not name
                or any(not SEGMENT.fullmatch(part) or part in (".","..") for part in name.split("/"))
                or name=="postmaster.pid" or type(entry) is not tuple or len(entry)!=3):
            raise Unavailable()
        kind,size,digest=entry
        if (type(size) is not int or not 0<=size<=MAX_BYTES
                or (kind=="dir" and (size!=0 or digest!=""))
                or (kind=="file" and not _hex(digest,64)) or kind not in ("dir","file")):
            raise Unavailable()
        parts=name.split("/")
        if any(manifest.get("/".join(parts[:i]))!=("dir",0,"") for i in range(1,len(parts))):
            raise Unavailable()
        total+=size
        if total>MAX_BYTES:
            raise Unavailable()
    if manifest.get("PG_VERSION",("",0,""))[0]!="file":
        raise Unavailable()
    raw=json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    if len(raw)>MAX_MANIFEST:
        raise Unavailable()
    return raw


def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise Unavailable()
        result[k]=v
    return result


def _read_file(path,size,digest):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size!=size:
            raise Unavailable()
        data=f.read(size+1)
    if len(data)!=size or not hmac.compare_digest(hashlib.sha256(data).hexdigest(),digest):
        raise Unavailable()
    return data


def _pack(source):
    source=_private_directory(source)
    if (source/"postmaster.pid").exists() or (source/"postmaster.pid").is_symlink():
        raise Unavailable()
    manifest=tree_manifest(source)
    raw=_manifest_bytes(manifest)
    archive=bytearray(len(raw).to_bytes(4,"big"))
    archive.extend(raw)
    for name,(kind,size,digest) in sorted(manifest.items()):
        if kind=="file":
            archive.extend(_read_file(source/name,size,digest))
    verify_tree(source,manifest)
    if len(archive)>MAX_ARCHIVE:
        raise Unavailable()
    return bytes(archive),hashlib.sha256(raw).hexdigest()


def _unpack(archive,expected_digest):
    if type(archive) is not bytes or not 5<=len(archive)<=MAX_ARCHIVE:
        raise Unavailable()
    n=int.from_bytes(archive[:4],"big")
    if not 1<=n<=MAX_MANIFEST or n>len(archive)-4:
        raise Unavailable()
    raw=archive[4:4+n]
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_digest):
        raise Unavailable()
    decoded=json.loads(raw,object_pairs_hook=_unique)
    if type(decoded) is not dict or any(type(v) is not list for v in decoded.values()):
        raise Unavailable()
    manifest={k:tuple(v) for k,v in decoded.items()}
    if _manifest_bytes(manifest)!=raw:
        raise Unavailable()
    offset=4+n
    data=memoryview(archive)
    for name,(kind,size,digest) in sorted(manifest.items()):
        if kind=="file":
            if offset+size>len(archive) or not hmac.compare_digest(hashlib.sha256(data[offset:offset+size]).hexdigest(),digest):
                raise Unavailable()
            offset+=size
    if offset!=len(archive):
        raise Unavailable()
    return manifest,4+n


def _cipher(key,sid):
    return AESGCM(hmac.digest(key,DOMAIN+b"/key/"+bytes.fromhex(sid),"sha256"))


def _aad(sid,digest,size):
    return DOMAIN+b"\0"+json.dumps([FORMAT,sid,digest,size],separators=(",",":")).encode("ascii")


def _verify_blob(blob,r):
    _receipt(r)
    if (type(blob) is not bytes or len(blob)!=r.plaintext_bytes+28
            or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(),r.ciphertext_sha256)):
        raise Unavailable()


def create_pg_backup(source,key):
    _key(key)
    try:
        archive,digest=_pack(source)
        sid=secrets.token_hex(16)
        nonce=secrets.token_bytes(12)
        blob=nonce+_cipher(key,sid).encrypt(nonce,archive,_aad(sid,digest,len(archive)))
        r=PGReceipt(FORMAT,sid,digest,len(archive),hashlib.sha256(blob).hexdigest())
        _verify_blob(blob,r)
        return blob,r
    except Exception:
        raise Unavailable() from None


def receipt_json(r):
    _receipt(r)
    return json.dumps(asdict(r),sort_keys=True,separators=(",",":"))


def parse_receipt(raw):
    if type(raw) is not str or not 1<=len(raw)<=4096 or not raw.isascii():
        raise Unavailable()
    try:
        d=json.loads(raw,object_pairs_hook=_unique)
        if type(d) is not dict or set(d)!={"version","snapshot_id","manifest_digest","plaintext_bytes","ciphertext_sha256"}:
            raise Unavailable()
        r=PGReceipt(**d)
        _receipt(r)
        return r
    except Exception:
        raise Unavailable() from None


def write_bundle(root,blob,r):
    _verify_blob(blob,r)
    try:
        root=_private_directory(root)
        target=root/r.snapshot_id
        target.mkdir(mode=0o700)
        _write_exclusive(target/"postgres.bin",blob)
        _write_exclusive(target/"receipt.json",receipt_json(r).encode("ascii"))
        _sync_directory(target)
        _sync_directory(root)
        if read_bundle(root,r.snapshot_id)!=(blob,r):
            raise Unavailable()
    except Exception:
        raise Unavailable() from None


def read_bundle(root,sid):
    if not _hex(sid,32):
        raise Unavailable()
    try:
        target=_private_directory(_private_directory(root)/sid)
        if {p.name for p in target.iterdir()}!={"postgres.bin","receipt.json"}:
            raise Unavailable()
        r=parse_receipt(_read_bounded(target/"receipt.json",4096).decode("ascii"))
        if r.snapshot_id!=sid:
            raise Unavailable()
        blob=_read_bounded(target/"postgres.bin",MAX_ARCHIVE+28)
        _verify_blob(blob,r)
        return blob,r
    except Exception:
        raise Unavailable() from None


def package_tag(joint,r,key):
    """Bind exact ciphertext receipt to the independently authenticated joint evidence."""
    _key(key)
    _receipt(r)
    if type(joint) is not JointEvidence or not _hex(joint.tag,64) or joint.pg_manifest_digest!=r.manifest_digest:
        raise Unavailable()
    data=json.dumps([joint.tag,asdict(r)],sort_keys=True,separators=(",",":")).encode("ascii")
    return hmac.new(key,DOMAIN+b"/pair/"+data,hashlib.sha256).hexdigest()


def restore_pg(root,destination,expected,joint,expected_package_tag,pg_key,pair_key):
    """Restore into a new private quarantine directory; never starts PostgreSQL."""
    _key(pg_key)
    _key(pair_key)
    _receipt(expected)
    if hmac.compare_digest(pg_key,pair_key) or not _hex(expected_package_tag,64):
        raise Unavailable()
    if not hmac.compare_digest(package_tag(joint,expected,pair_key),expected_package_tag):
        raise Unavailable()
    created=False
    try:
        dest=Path(destination)
        _private_directory(dest.parent)
        if dest.exists() or dest.is_symlink() or dest.name in ("",".",".."):
            raise Unavailable()
        blob,r=read_bundle(root,expected.snapshot_id)
        if r!=expected:
            raise Unavailable()
        archive=_cipher(pg_key,r.snapshot_id).decrypt(blob[:12],blob[12:],_aad(r.snapshot_id,r.manifest_digest,r.plaintext_bytes))
        if len(archive)!=r.plaintext_bytes:
            raise Unavailable()
        manifest,offset=_unpack(archive,r.manifest_digest)
        dest.mkdir(mode=0o700)
        created=True
        data=memoryview(archive)
        for name,(kind,size,digest) in sorted(manifest.items()):
            p=dest/name
            if kind=="dir":
                p.mkdir(mode=0o700)
            else:
                _write_exclusive(p,data[offset:offset+size])
                offset+=size
        verify_tree(dest,manifest)
        return r.manifest_digest
    except Exception:
        if created:
            shutil.rmtree(dest)
        raise Unavailable() from None
