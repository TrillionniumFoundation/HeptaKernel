#!/usr/bin/python3
"""Package only the completed first standalone ppoll native bytes. Never execute inputs."""
import hashlib, io, json, os, stat, sys, tarfile
from pathlib import Path, PurePosixPath

def sha(data):
    return hashlib.sha256(data).hexdigest()

def regular_bytes(path, expected=None):
    p = Path(path)
    if not p.is_absolute():
        raise ValueError("absolute input required")
    for parent in list(p.parents)[:-1]:
        if not stat.S_ISDIR(os.lstat(parent).st_mode):
            raise ValueError("non-directory parent")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("nonregular input")
        pieces = []
        while True:
            b = os.read(fd, 1024 * 1024)
            if not b:
                break
            pieces.append(b)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if key(before) != key(after) or key(before) != key(os.lstat(p)):
        raise ValueError("input changed while reading")
    data = b"".join(pieces)
    mode = stat.S_IMODE(before.st_mode)
    if expected:
        if len(data) != expected["bytes"] or sha(data) != expected["sha256"]:
            raise ValueError("input digest mismatch: " + str(p))
        if expected.get("mode") is not None and mode != expected["mode"]:
            raise ValueError("input mode mismatch: " + str(p))
    return data, mode

def create(path, data, mode=0o644):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    finally:
        os.close(fd)

def main():
    raw = sys.stdin.buffer.read(1048577)
    if len(raw) > 1048576:
        raise ValueError("input bound exceeded")
    spec = json.loads(raw)
    out = Path(spec["output"])
    out.mkdir(mode=0o755)
    create(out / "input-spec.json", raw)
    roots = tuple(spec["expected_host_roots"])
    names = set()
    data = []
    index = []
    for row in spec["members"]:
        name = row["archive_path"]
        parts = PurePosixPath(name).parts
        if name in names or not parts or PurePosixPath(name).is_absolute() or ".." in parts or any(p.startswith(".") for p in parts):
            raise ValueError("invalid archive member")
        if not (name.startswith("campaign/") or name.startswith("qualified-tools/")):
            raise ValueError("archive prefix")
        path = row["path"]
        if not any(path.startswith(root + "/") for root in roots):
            raise ValueError("input outside frozen roots")
        if any(p.startswith(".") for p in PurePosixPath(path).parts):
            raise ValueError("hidden input prohibited")
        b, mode = regular_bytes(path, row)
        names.add(name)
        data.append((name, b, mode))
        index.append({"path":name, "source_path":path, "bytes":len(b), "sha256":sha(b), "mode":mode,
                      "git_blob":hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()})
    index.sort(key=lambda r: r["path"])
    manifest = {"schema":"heptakernel.ppoll-zero-native-r1-byte-members.v1", "members":index,
                "files":len(index), "logical_bytes":sum(r["bytes"] for r in index),
                "source_evidence_commit":spec["source_evidence_commit"],
                "subject_build_status":spec["subject_build_status"],
                "subject_campaign_status":spec["subject_campaign_status"],
                "saved_replay_status":spec["saved_replay_status"],
                "input_spec_sha256":sha(raw), "external_host_tools":spec["external_host_tools"],
                "new_compiler_calls":0, "new_target_calls":0, "new_library_loads":0, "new_guests":0}
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    create(out / "members.json", manifest_bytes)
    archive = out / "evidence.tar.xz"
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb", closefd=False) as f:
            with tarfile.open(fileobj=f, mode="w:xz", format=tarfile.PAX_FORMAT, preset=6) as tar:
                for name, b, mode in sorted(data):
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.uid, info.gid, info.mtime = len(b), mode, 0, 0, 0
                    info.uname, info.gname = "", ""
                    tar.addfile(info, io.BytesIO(b))
            f.flush()
            os.fsync(f.fileno())
    finally:
        os.close(fd)
    artifact, mode = regular_bytes(archive)
    expected = {r["path"]:r for r in index}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(artifact), mode="r:xz") as tar:
        for info in tar:
            if not info.isfile() or info.name in seen or info.name not in expected:
                raise ValueError("archive member type or identity")
            r = expected[info.name]
            b = tar.extractfile(info).read()
            if len(b) != r["bytes"] or sha(b) != r["sha256"] or info.mode != r["mode"]:
                raise ValueError("archive readback mismatch")
            seen.add(info.name)
    if seen != set(expected):
        raise ValueError("incomplete archive")
    parts = []
    for offset in range(0, len(artifact), spec["part_bytes"]):
        b = artifact[offset:offset + spec["part_bytes"]]
        name = "evidence.part-%04d.bin" % len(parts)
        create(out / name, b)
        parts.append({"path":name, "offset":offset, "bytes":len(b), "sha256":sha(b),
                      "git_blob":hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()})
    report = {"schema":"heptakernel.ppoll-zero-native-r1-byte-capsule.v1", "status":"PASS",
              "output":str(out), "files":len(index), "logical_bytes":manifest["logical_bytes"],
              "subject_build_status":spec["subject_build_status"],
                "subject_campaign_status":spec["subject_campaign_status"],
                "saved_replay_status":spec["saved_replay_status"],
              "source_evidence_commit":spec["source_evidence_commit"],
              "input_spec":{"bytes":len(raw), "sha256":sha(raw)},
              "members":{"path":"members.json", "bytes":len(manifest_bytes), "sha256":sha(manifest_bytes)},
              "archive":{"path":"evidence.tar.xz", "bytes":len(artifact), "sha256":sha(artifact), "mode":mode},
              "parts":parts, "archive_full_readback":True, "new_compiler_calls":0, "new_target_calls":0,
              "new_library_loads":0, "new_guests":0}
    create(out / "capsule.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps({"status":"PASS","files":len(index),"logical_bytes":manifest["logical_bytes"],
                      "compressed_bytes":len(artifact),"parts":len(parts)}))
if __name__ == "__main__":
    main()
