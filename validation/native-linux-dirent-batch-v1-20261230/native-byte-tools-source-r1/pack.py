#!/usr/bin/python3
"""Preserve the frozen standalone legacy-dirent bytes; never execute candidate inputs."""
import hashlib, io, json, os, stat, sys, tarfile
from pathlib import Path, PurePosixPath

ROOT = Path("/tmp/heptakernel-0095-legacy-dirent-desktop-native-r1")
QUALIFIED = Path("/tmp/heptakernel-0095-poll0-desktop-tools-restored-r1/qualified-tools")
OUTPUT = Path("/tmp/heptakernel-0095-legacy-dirent-desktop-native-r1-byte-delivery-r1")
INPUT_MANIFEST_SHA256 = "4131da5f36c877fd000500c770ae1ae3578af55b0520558a4f32b7d2fa61a35d"
REPORT_PATHS = {
    "hia_build": "hia-build-r1/report.json",
    "native_run": "native-r1/report.json",
    "ordinary": "native-r1/ordinary/report.json",
    "protected": "native-r1/protected/observed/report.json",
    "protected_process": "native-r1/protected/process.json",
    "saved_replay": "saved-replay-r1/report.json",
}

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

def digest_text(value, length):
    return (type(value) is str and len(value) == length and
            all(c in "0123456789abcdef" for c in value))

def check_spec(spec):
    keys = {"schema", "output", "expected_host_roots", "members", "part_bytes",
            "source_evidence_commit", "subject_build_status", "subject_campaign_status",
            "saved_replay_status", "external_host_tools", "terminal_reports"}
    if type(spec) is not dict or set(spec) != keys:
        raise ValueError("exact byte-preservation spec required")
    if (spec["schema"] != "heptakernel.legacy-dirent-native-byte-inputs.v1" or
        spec["output"] != str(OUTPUT) or
        spec["expected_host_roots"] != [str(ROOT), str(QUALIFIED)] or
        type(spec["part_bytes"]) is not int or spec["part_bytes"] != 8388480 or
        not digest_text(spec["source_evidence_commit"], 40)):
        raise ValueError("fixed roots, part limit, or source commit differ")
    if type(spec["members"]) is not list or not spec["members"]:
        raise ValueError("nonempty explicit file allowlist required")
    paths = set()
    for row in spec["members"]:
        if type(row) is not dict or set(row) not in (
            {"archive_path", "path", "bytes", "sha256", "mode"},
            {"archive_path", "path", "bytes", "sha256", "mode", "git_blob"}):
            raise ValueError("exact member identity row required")
        if (type(row["path"]) is not str or str(Path(row["path"])) != row["path"] or
            not Path(row["path"]).is_absolute() or row["path"] in paths or
            type(row["archive_path"]) is not str or
            str(PurePosixPath(row["archive_path"])) != row["archive_path"] or
            type(row["bytes"]) is not int or row["bytes"] < 0 or
            type(row["mode"]) is not int or row["mode"] not in (0o600,0o644,0o660,0o700,0o755) or
            not digest_text(row["sha256"], 64) or
            ("git_blob" in row and not digest_text(row["git_blob"], 40))):
            raise ValueError("member path/type/mode/digest differs")
        if row["path"].startswith(str(ROOT) + "/"):
            expected = "campaign/" + str(Path(row["path"]).relative_to(ROOT))
        elif row["path"].startswith(str(QUALIFIED) + "/"):
            expected = "qualified-tools/" + str(Path(row["path"]).relative_to(QUALIFIED))
        else:
            raise ValueError("member outside the two fixed ordinary roots")
        if row["archive_path"] != expected:
            raise ValueError("archive/source mapping differs")
        paths.add(row["path"])
    if type(spec["terminal_reports"]) is not list:
        raise ValueError("terminal report pins required")
    if any(type(row) is not dict for row in spec["terminal_reports"]):
        raise ValueError("terminal pins must be objects")
    if [row.get("role") for row in spec["terminal_reports"]] != list(REPORT_PATHS):
        raise ValueError("exact six terminal roles and order required")
    for row in spec["terminal_reports"]:
        if set(row) != {"role","path","bytes","sha256","mode"}:
            raise ValueError("exact terminal pin shape required")
        if (row["path"] != str(ROOT/REPORT_PATHS[row["role"]]) or
            type(row["bytes"]) is not int or row["bytes"] <= 0 or
            type(row["mode"]) is not int or row["mode"] not in (0o600,0o644,0o660) or
            not digest_text(row["sha256"],64)):
            raise ValueError("terminal report pin differs")

def check_declared_scope(spec, data):
    by_name = {name:(raw,mode) for name,raw,mode in data}
    by_path = {row["path"]:row for row in spec["members"]}
    manifest_raw, _ = by_name["campaign/input-manifest.json"]
    if sha(manifest_raw) != INPUT_MANIFEST_SHA256:
        raise ValueError("actual input manifest differs")
    inputs = strict(manifest_raw)
    if (len(inputs["source_files"]) != 74 or
        sum(row["bytes"] for row in inputs["source_files"]) != 1167297 or
        len(inputs["qualified_files"]) != 43 or
        sum(row["bytes"] for row in inputs["qualified_files"]) != 10241934 or
        inputs["external_tools"] != spec["external_host_tools"]):
        raise ValueError("source/qualified/external inventory differs")
    def member_identity(path, expected):
        if path not in by_path:
            raise ValueError("declared file omitted from allowlist: " + path)
        row = by_path[path]
        for key in ("bytes","sha256","mode","git_blob"):
            if key in expected and key in row:
                if type(row[key]) is not type(expected[key]) or row[key] != expected[key]:
                    raise ValueError("declared identity differs: " + path + ":" + key)
        raw,mode = by_name[row["archive_path"]]
        if "git_blob" in expected:
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            if actual != expected["git_blob"]:
                raise ValueError("declared Git identity differs")
        return raw,mode
    source_paths = set()
    for row in inputs["source_files"]:
        path = str(ROOT/"worktree"/row["path"])
        member_identity(path,row)
        source_paths.add(path)
    tool_paths = set()
    for row in inputs["qualified_files"]:
        member_identity(row["path"],row)
        tool_paths.add(row["path"])
    if ({path for path in by_path if path.startswith(str(ROOT/"worktree")+"/")} != source_paths or
        {path for path in by_path if path.startswith(str(QUALIFIED)+"/")} != tool_paths):
        raise ValueError("extra or missing frozen source/tool")
    reports = {}
    declared_inventories = []
    for pin in spec["terminal_reports"]:
        raw,_ = member_identity(pin["path"],pin)
        report = strict(raw)
        if type(report) is not dict or type(report.get("status")) is not str:
            raise ValueError("terminal report has no exact status")
        if report["status"] not in ("COMPILED","PASS","FAIL"):
            raise ValueError("running or unknown report cannot be sealed as terminal")
        reports[pin["role"]] = report
        inventory = report.get("output_files")
        if inventory is not None:
            if type(inventory) is not dict:
                raise ValueError("declared output inventory must be a mapping")
            report_root = Path(pin["path"]).parent
            for relative, identity in inventory.items():
                if (type(relative) is not str or str(PurePosixPath(relative)) != relative or
                    PurePosixPath(relative).is_absolute() or
                    any(part.startswith(".") for part in PurePosixPath(relative).parts) or
                    type(identity) is not dict):
                    raise ValueError("unsafe declared output")
                path = str(report_root/relative)
                if identity.get("path") != path:
                    raise ValueError("declared output path differs")
                member_identity(path,identity)
            declared_inventories.append({"role":pin["role"],"files":len(inventory)})
        elif pin["role"] in ("hia_build","native_run","ordinary","protected") and report["status"] != "FAIL":
            raise ValueError("successful report omitted its complete output inventory")
        for key in ("build_report","ordinary_report","protected_report","protected_process",
                    "observations","events","execution_audit_journal","original_report","stdout","stderr"):
            reference = report.get(key)
            if type(reference) is dict and "path" in reference:
                member_identity(reference["path"],reference)

    for role,key in (("hia_build","subject_build_status"),("native_run","subject_campaign_status"),
                     ("saved_replay","saved_replay_status")):
        if reports[role]["status"] != spec[key]:
            raise ValueError("report/declared status differs")
    for phase in ("preflight","contracts","plan","build","run","replay"):
        for name in ("report.json","stdout","stderr"):
            member_identity(str(ROOT/"operations"/(phase+"-r1")/name),{})
        if phase in ("preflight","contracts","plan"):
            for name in ("report.json","execution-audit.jsonl"):
                member_identity(str(ROOT/"operations"/(phase+"-r1")/"worker"/name),{})
    for name in ("phase-outer.py","materialization-report.json",
                 "preparation/native-source-manifest.json","preparation/materialization-payload.json"):
        member_identity(str(ROOT/name),{})
    return {"source_files":74,"qualified_files":43,"external_tools":4,
            "terminal_roles":list(REPORT_PATHS),"declared_output_inventories":declared_inventories,
            "scope":"Only identities/inventories/status fields; no semantic qualification was repeated."}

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
        if "git_blob" in expected and hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != expected["git_blob"]:
            raise ValueError("input Git identity mismatch: " + str(p))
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
    spec = strict(raw)
    check_spec(spec)
    out = OUTPUT
    if not stat.S_ISDIR(os.lstat(out.parent).st_mode):
        raise ValueError("output parent must be a real directory")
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
    declared_scope = check_declared_scope(spec, data)
    manifest = {"schema":"heptakernel.legacy-dirent-native-r1-byte-members.v1", "members":index,
                "files":len(index), "logical_bytes":sum(r["bytes"] for r in index),
                "source_evidence_commit":spec["source_evidence_commit"],
                "subject_build_status":spec["subject_build_status"],
                "subject_campaign_status":spec["subject_campaign_status"],
                "saved_replay_status":spec["saved_replay_status"],
                "input_spec_sha256":sha(raw), "external_host_tools":spec["external_host_tools"],
                "terminal_reports":spec["terminal_reports"], "declared_scope":declared_scope,
                "new_compiler_calls":0, "new_decoder_calls":0, "new_target_calls":0, "new_subject_library_loads":0, "new_guests":0}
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
        parts.append({"path":name, "offset":offset, "bytes":len(b), "sha256":sha(b), "mode":0o644,
                      "git_blob":hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()})
    report = {"schema":"heptakernel.legacy-dirent-native-r1-byte-capsule.v1", "status":"PASS",
              "output":str(out), "files":len(index), "logical_bytes":manifest["logical_bytes"],
              "subject_build_status":spec["subject_build_status"],
                "subject_campaign_status":spec["subject_campaign_status"],
                "saved_replay_status":spec["saved_replay_status"],
              "source_evidence_commit":spec["source_evidence_commit"],
              "input_spec":{"bytes":len(raw), "sha256":sha(raw)},
              "terminal_reports":spec["terminal_reports"], "declared_scope":declared_scope,
              "members":{"path":"members.json", "bytes":len(manifest_bytes), "sha256":sha(manifest_bytes)},
              "archive":{"path":"evidence.tar.xz", "bytes":len(artifact), "sha256":sha(artifact), "mode":mode},
              "parts":parts, "archive_full_readback":True, "new_compiler_calls":0, "new_decoder_calls":0, "new_target_calls":0,
              "new_subject_library_loads":0, "new_guests":0}
    create(out / "capsule.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps({"status":"PASS","files":len(index),"logical_bytes":manifest["logical_bytes"],
                      "compressed_bytes":len(artifact),"parts":len(parts)}))
if __name__ == "__main__":
    main()
