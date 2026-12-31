#!/usr/bin/python3
"""Restore the exact poll-zero R2 capsule bytes; no compiler or target execution."""
import hashlib, io, json, os, stat, tarfile
from pathlib import Path, PurePosixPath
INPUT = Path("/tmp/heptakernel-0095-poll0-desktop-native-r2-delivery-r1")
OUTPUT = Path("/tmp/heptakernel-0095-poll0-desktop-native-r2-delivery-restored-r2")
CAPSULE_SHA256 = "37502c250861c8df681fe0f5998546c8fcfe2723c294541b7be94ecaaa9ac774"
MEMBERS_SHA256 = "72e2870ce8f93a0a78edf2d20a28067240722ca5a469bca426816bcbc77b17cd"
ARCHIVE_SHA256 = "141c10b9a6194e09e0ed07f175d7fdd60a9aeeac22bce4a76ffe9a11c446210e"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read(path):
    for parent in list(path.parents)[:-1]:
        if not stat.S_ISDIR(os.lstat(parent).st_mode):
            raise ValueError("non-directory parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("nonregular file")
        chunks = []
        while True:
            b = os.read(fd, 1048576)
            if not b:
                break
            chunks.append(b)
        after = os.fstat(fd)
        attrs = lambda x: (x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if attrs(st) != attrs(after):
            raise ValueError("changed input")
        return b"".join(chunks), stat.S_IMODE(st.st_mode)
    finally:
        os.close(fd)

def create(path, b, mode):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
    finally:
        os.close(fd)

def main():
    capsule_b, _ = read(INPUT / "capsule.json")
    members_b, _ = read(INPUT / "members.json")
    if sha(capsule_b) != CAPSULE_SHA256 or sha(members_b) != MEMBERS_SHA256:
        raise ValueError("metadata identity")
    capsule, manifest = json.loads(capsule_b), json.loads(members_b)
    chunks, at = [], 0
    for part in capsule["parts"]:
        if PurePosixPath(part["path"]).name != part["path"] or part["offset"] != at:
            raise ValueError("part path or sequence")
        b, _ = read(INPUT / part["path"])
        if len(b) != part["bytes"] or sha(b) != part["sha256"]:
            raise ValueError("part digest")
        chunks.append(b)
        at += len(b)
    raw = b"".join(chunks)
    if len(raw) != capsule["archive"]["bytes"] or sha(raw) != ARCHIVE_SHA256:
        raise ValueError("whole archive digest")
    expected = {}
    for row in manifest["members"]:
        name = row["path"]
        parts = PurePosixPath(name).parts
        if name in expected or PurePosixPath(name).is_absolute() or ".." in parts or any(p.startswith(".") for p in parts):
            raise ValueError("member path")
        if not (name.startswith("campaign/") or name.startswith("qualified-tools/")) or row["mode"] not in (0o600,0o644,0o700,0o755):
            raise ValueError("member prefix or mode")
        expected[name] = row
    if len(expected) != 654 or sum(r["bytes"] for r in expected.values()) != 27493806:
        raise ValueError("frozen inventory")
    OUTPUT.mkdir(mode=0o755)
    seen, restored = set(), []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as tar:
        for info in tar:
            if not info.isfile() or info.name in seen or info.name not in expected:
                raise ValueError("unexpected tar member")
            row = expected[info.name]
            b = tar.extractfile(info).read()
            if len(b) != row["bytes"] or sha(b) != row["sha256"] or info.mode != row["mode"]:
                raise ValueError("tar member digest or mode")
            dest = OUTPUT / info.name
            create(dest, b, row["mode"])
            actual, mode = read(dest)
            if len(actual) != row["bytes"] or sha(actual) != row["sha256"] or mode != row["mode"]:
                raise ValueError("restored file mismatch")
            seen.add(info.name)
            restored.append({"path":info.name, "bytes":len(actual), "sha256":sha(actual), "mode":mode})
    if seen != set(expected):
        raise ValueError("missing member")
    index = (json.dumps({"schema":"heptakernel.poll-zero-native-r2-byte-restore-index.v1","files":sorted(restored,key=lambda x:x["path"])},indent=2,sort_keys=True) + "\n").encode()
    create(OUTPUT / "restored-index.json", index, 0o644)
    report = {"schema":"heptakernel.poll-zero-native-r2-byte-restore.v1","status":"PASS",
              "output":str(OUTPUT),"files":len(restored),"logical_bytes":sum(r["bytes"] for r in restored),
              "archive_sha256":sha(raw),"members_sha256":sha(members_b),
              "restored_index":{"path":"restored-index.json","bytes":len(index),"sha256":sha(index)},
              "all_original_bytes_and_modes_preserved":True,
              "new_compilers":0,"new_target_calls":0,"new_library_loads":0,"new_guests":0,
              "absolute_paths_in_original_reports":"preserved verbatim; this is byte restoration, not relocated native replay"}
    out = (json.dumps(report,indent=2,sort_keys=True) + "\n").encode()
    create(OUTPUT / "restore-report.json", out, 0o644)
    print(json.dumps({"status":"PASS","files":len(restored),"logical_bytes":report["logical_bytes"]}))
if __name__ == "__main__":
    main()
