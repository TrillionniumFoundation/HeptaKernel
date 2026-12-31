#!/usr/bin/python3
"""Restore frozen standalone legacy-dirent bytes; no qualification or target execution."""
import hashlib, io, json, os, stat, sys, tarfile
from pathlib import Path, PurePosixPath
INPUT = Path("/tmp/heptakernel-0095-legacy-dirent-desktop-native-r1-byte-delivery-r1")
OUTPUT = Path("/tmp/heptakernel-0095-legacy-dirent-desktop-native-r1-byte-restored-r1")
if len(sys.argv) != 6:
    raise ValueError("expected capsule/member/archive SHA256 and exact file/byte counts")
CAPSULE_SHA256, MEMBERS_SHA256, ARCHIVE_SHA256 = sys.argv[1:4]
if any(len(value) != 64 or any(c not in "0123456789abcdef" for c in value)
       for value in (CAPSULE_SHA256, MEMBERS_SHA256, ARCHIVE_SHA256)):
    raise ValueError("exact lowercase SHA256 arguments required")
if any(not value.isascii() or not value.isdecimal() or value.startswith("0") for value in sys.argv[4:6]):
    raise ValueError("positive canonical count arguments required")
EXPECTED_FILES, EXPECTED_BYTES = map(int, sys.argv[4:6])


def strict(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    def reject(value):
        raise ValueError("noninteger JSON number: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_float=reject, parse_constant=reject)

def check_metadata(capsule, manifest):
    if (type(capsule) is not dict or type(manifest) is not dict or
        capsule.get("schema") != "heptakernel.legacy-dirent-native-r1-byte-capsule.v1" or
        manifest.get("schema") != "heptakernel.legacy-dirent-native-r1-byte-members.v1" or
        capsule.get("status") != "PASS" or capsule.get("archive_full_readback") is not True):
        raise ValueError("byte-custody schema or status differs")
    for obj in (capsule,manifest):
        if (type(obj.get("files")) is not int or obj["files"] != EXPECTED_FILES or
            type(obj.get("logical_bytes")) is not int or obj["logical_bytes"] != EXPECTED_BYTES):
            raise ValueError("typed metadata counts differ")
    if (capsule["archive"]["sha256"] != ARCHIVE_SHA256 or
        capsule["members"]["sha256"] != MEMBERS_SHA256 or
        capsule["input_spec"]["sha256"] != manifest["input_spec_sha256"]):
        raise ValueError("metadata identity cross-links differ")
    for key in ("source_evidence_commit","subject_build_status","subject_campaign_status",
                "saved_replay_status","terminal_reports","declared_scope"):
        if capsule[key] != manifest[key]:
            raise ValueError("metadata provenance differs: " + key)
    if type(capsule["parts"]) is not list or not capsule["parts"]:
        raise ValueError("ordered nonempty parts required")
    for index,part in enumerate(capsule["parts"]):
        if (type(part) is not dict or part.get("path") != "evidence.part-%04d.bin" % index or
            type(part.get("offset")) is not int or part["offset"] < 0 or
            type(part.get("bytes")) is not int or not 0 < part["bytes"] <= 8388480 or
            type(part.get("mode")) is not int or part["mode"] != 0o644):
            raise ValueError("typed part identity differs")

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
        attrs = lambda x: (x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if attrs(st) != attrs(after) or attrs(st) != attrs(os.lstat(path)):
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
    capsule, manifest = strict(capsule_b), strict(members_b)
    check_metadata(capsule,manifest)
    chunks, at = [], 0
    for part in capsule["parts"]:
        if PurePosixPath(part["path"]).name != part["path"] or part["offset"] != at:
            raise ValueError("part path or sequence")
        b, mode = read(INPUT / part["path"])
        actual_git = hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()
        if len(b) != part["bytes"] or sha(b) != part["sha256"] or mode != part["mode"] or actual_git != part["git_blob"]:
            raise ValueError("part bytes, mode or Git identity")
        chunks.append(b)
        at += len(b)
    raw = b"".join(chunks)
    if len(raw) != capsule["archive"]["bytes"] or sha(raw) != ARCHIVE_SHA256:
        raise ValueError("whole archive digest")
    expected = {}
    for row in manifest["members"]:
        name = row["path"]
        if (type(name) is not str or str(PurePosixPath(name)) != name or
            type(row["bytes"]) is not int or row["bytes"] < 0 or type(row["mode"]) is not int):
            raise ValueError("member identity types")
        parts = PurePosixPath(name).parts
        if name in expected or PurePosixPath(name).is_absolute() or ".." in parts or any(p.startswith(".") for p in parts):
            raise ValueError("member path")
        if not (name.startswith("campaign/") or name.startswith("qualified-tools/")) or row["mode"] not in (0o600,0o644,0o660,0o700,0o755):
            raise ValueError("member prefix or mode")
        expected[name] = row
    if len(expected) != EXPECTED_FILES or sum(r["bytes"] for r in expected.values()) != EXPECTED_BYTES:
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
            actual_git = hashlib.sha1(b"blob " + str(len(actual)).encode() + b"\0" + actual).hexdigest()
            if len(actual) != row["bytes"] or sha(actual) != row["sha256"] or mode != row["mode"] or actual_git != row["git_blob"]:
                raise ValueError("restored file bytes, mode or Git mismatch")
            seen.add(info.name)
            restored.append({"path":info.name, "bytes":len(actual), "sha256":sha(actual), "mode":mode, "git_blob":actual_git})
    if seen != set(expected):
        raise ValueError("missing member")
    index = (json.dumps({"schema":"heptakernel.legacy-dirent-native-r1-byte-restore-index.v1","files":sorted(restored,key=lambda x:x["path"])},indent=2,sort_keys=True) + "\n").encode()
    create(OUTPUT / "restored-index.json", index, 0o644)
    report = {"schema":"heptakernel.legacy-dirent-native-r1-byte-restore.v1","status":"PASS",
              "output":str(OUTPUT),"files":len(restored),"logical_bytes":sum(r["bytes"] for r in restored),
              "archive_sha256":sha(raw),"members_sha256":sha(members_b),
              "restored_index":{"path":"restored-index.json","bytes":len(index),"sha256":sha(index)},
              "all_original_bytes_and_modes_preserved":True,
              "subject_build_status":capsule["subject_build_status"],
              "subject_campaign_status":capsule["subject_campaign_status"], "saved_replay_status":capsule["saved_replay_status"],
              "terminal_reports":capsule["terminal_reports"], "declared_scope":capsule["declared_scope"],
              "new_compilers":0,"new_decoders":0,"new_target_calls":0,"new_subject_library_loads":0,"new_guests":0,
              "absolute_paths_in_original_reports":"preserved verbatim; this is byte restoration, not relocated native replay"}
    out = (json.dumps(report,indent=2,sort_keys=True) + "\n").encode()
    create(OUTPUT / "restore-report.json", out, 0o644)
    print(json.dumps({"status":"PASS","files":len(restored),"logical_bytes":report["logical_bytes"]}))
if __name__ == "__main__":
    main()
