import base64, hashlib, json, os, stat
from pathlib import Path
root = Path(os.environ["WAIT4_OUTPUT"])
def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
for name in ("report.json", "subject.o", "native"):
    path = root / name
    if not path.exists():
        print("HEPTAKERNEL_READBACK_MISSING " + json.dumps({"component": os.environ["WAIT4_COMPONENT"], "name": name}, sort_keys=True))
        continue
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or before.st_nlink != 1 or before.st_size > 8 * 1024 * 1024:
        raise SystemExit("ordinary bounded saved output required: " + name)
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise SystemExit("saved output changed during read: " + name)
    ident = identity(raw)
    chunks = (len(raw) + 12287) // 12288
    print("HEPTAKERNEL_READBACK_BEGIN " + json.dumps({"component": os.environ["WAIT4_COMPONENT"], "name": name, "identity": ident, "chunks": chunks}, sort_keys=True))
    for index, start in enumerate(range(0, len(raw), 12288)):
        part = raw[start:start + 12288]
        print("HEPTAKERNEL_READBACK_PART " + json.dumps({"component": os.environ["WAIT4_COMPONENT"], "name": name, "index": index, "offset": start, "sha256": hashlib.sha256(part).hexdigest(), "base64": base64.b64encode(part).decode("ascii")}, sort_keys=True))
    print("HEPTAKERNEL_READBACK_END " + json.dumps({"component": os.environ["WAIT4_COMPONENT"], "name": name, "identity": ident, "chunks": chunks}, sort_keys=True))
