# SPDX-License-Identifier: MIT
"""New fixed-data archive writer. Reads members only as bytes; never imports them."""
import base64, gzip, hashlib, io, json, os, pathlib, resource, stat, sys, tarfile
BASE = pathlib.Path("/tmp/heptakernel-8180-f11-pre-atomic-actual-r-01")
PLAN = BASE / "archive-plan.json"
OUT = BASE / "custody"
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
created = False
stage = "entry"
def need(value, message):
    if not value:
        raise ValueError(message)
def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}
def stamp(s):
    return [s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_nlink, s.st_mtime_ns, s.st_ctime_ns]
def no_links(p):
    need(p.is_absolute() and str(p) == os.path.normpath(str(p)), "absolute normalized path")
    for part in [*reversed(p.parents), p]:
        need(not stat.S_ISLNK(part.lstat().st_mode), "no symlinks")
def read_whole(filename, expected=None):
    p = pathlib.Path(filename)
    no_links(p)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= MAX_FILE, "bounded regular single-link data")
        need(before.st_mode & 0o111 == 0, "non-executable data")
        chunks = []
        total = 0
        while True:
            piece = os.read(fd, 65536)
            if not piece:
                break
            total += len(piece)
            need(total <= MAX_FILE, "bounded full read")
            chunks.append(piece)
        after = os.fstat(fd)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    need(stamp(before) == stamp(after) == stamp(p.lstat()), "input stable during whole read")
    need(len(data) == before.st_size, "complete length")
    got = identity(data)
    if expected is not None:
        need(all(got[k] == expected[k] for k in got), "whole identity: " + str(p))
    return {"path": str(p), **got, "stat": stamp(after), "original_mode": format(stat.S_IMODE(after.st_mode), "04o")}, data
def write_new(filename, data):
    p = pathlib.Path(filename)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            need(count > 0, "complete output write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    record, back = read_whole(p, identity(data))
    need(back == data and record["original_mode"] == "0600", "whole output readback")
    return record
def json_data(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")
try:
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (12582912, 12582912))
    need(sys.implementation.name == "cpython" and sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize, "isolated CPython Linux")
    need(sys.argv == [str(BASE / "archive-originals.py")], "fixed archive invocation")
    need(dict(os.environ) == {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"}, "cleared environment")
    no_links(BASE)
    need(not OUT.exists() and not OUT.is_symlink(), "fresh archive output")
    OUT.mkdir(mode=0o700)
    created = True
    plan_receipt, plan_bytes = read_whole(PLAN)
    plan = json.loads(plan_bytes)
    need(plan["schema"] == "heptakernel.f11-pre-atomic-actual-archive-plan.v1" and plan["status"] == "FROZEN_NEW_DATA_ARCHIVE_NOT_INVOKED", "archive plan")
    self_receipt, self_bytes = read_whole(__file__, plan["method"])
    rows = plan["files"]
    need(len(rows) == 20 and sum(row["bytes"] for row in rows) == 5978449, "complete twenty original files")
    names = set()
    originals = []
    stage = "complete-input-preverification"
    for row in rows:
        member = row["archive_member"]
        need(isinstance(member, str) and not member.startswith("/") and all(x not in ("", ".", "..") for x in member.split("/")) and len(member.encode("ascii")) < 100 and member not in names, "exact safe unique tar name")
        names.add(member)
        receipt, data = read_whole(row["path"], row)
        originals.append((row, receipt, data))
    need(sum(len(data) for _, _, data in originals) <= MAX_TOTAL, "total input bound")
    stage = "new-archive"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for row, receipt, data in originals:
            info = tarfile.TarInfo(row["archive_member"])
            info.size = len(data)
            info.mode = 0o600
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    tar_bytes = buffer.getvalue()
    need(len(tar_bytes) <= 12582912, "whole tar bound")
    packed = gzip.compress(tar_bytes, compresslevel=9, mtime=0)
    need(len(packed) <= 4194304, "whole compressed bound")
    gzip_receipt = write_new(OUT / "original-proof-data.tar.gz", packed)
    stage = "full-tar-member-readback"
    recovered = gzip.decompress(packed)
    need(recovered == tar_bytes, "complete gzip round trip")
    verified = []
    with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:") as archive:
        members = archive.getmembers()
        need(len(members) == len(originals), "whole member inventory")
        for member, (row, receipt, data) in zip(members, originals):
            need(member.name == row["archive_member"] and member.isfile() and member.mode == 0o600 and not member.pax_headers and member.size == len(data), "exact regular archive member")
            raw = archive.extractfile(member).read()
            need(raw == data, "complete member bytes")
            verified.append({"archive_member": member.name, **identity(raw), "original_mode": receipt["original_mode"], "archive_mode": "0600"})
    stage = "base64-custody-parts"
    text = base64.b64encode(packed).decode("ascii")
    parts = []
    for index, offset in enumerate(range(0, len(text), 65536), 1):
        name = "original-proof-data.tar.gz.part-%04d.b64" % index
        data = (text[offset:offset + 65536] + "\n").encode("ascii")
        parts.append({"name": name, **write_new(OUT / name, data)})
    joined = b"".join(pathlib.Path(row["path"]).read_bytes()[:-1] for row in parts)
    need(base64.b64decode(joined, validate=True) == packed, "all complete custody parts recover whole gzip")
    stage = "whole-original-postreads"
    postreads = []
    for row, receipt, data in originals:
        after, raw = read_whole(row["path"], receipt)
        need(after["stat"] == receipt["stat"] and raw == data, "all original full postreads")
        postreads.append(after)
    for filename, receipt, data in [(PLAN, plan_receipt, plan_bytes), (pathlib.Path(__file__), self_receipt, self_bytes)]:
        after, raw = read_whole(filename, receipt)
        need(after["stat"] == receipt["stat"] and raw == data, "plan/source whole postread")
    manifest = {"schema": "heptakernel.f11-pre-atomic-original-data-custody.v1", "status": "COMPLETE_NEW_DATA_ARCHIVE_VERIFIED", "method": self_receipt, "plan": plan_receipt, "files": len(rows), "original_bytes": 5978449, "members": verified, "gzip": gzip_receipt, "tar": identity(tar_bytes), "parts": parts, "all_members_verified_before_first_archive_write": True, "all_original_postreads_equal": True, "original_postreads": postreads, "full_gzip_tar_member_and_part_roundtrips_equal": True, "scope": {"proof_calls": 0, "flags_calls": 0, "old_archiver_calls": 0, "old_methods": 0, "target_or_compiler_calls": 0, "refs_written": 0}, "requires_original_successful_terminal": True}
    result = write_new(OUT / "archive-manifest.json", json_data(manifest))
    need(not (OUT / "failure.json").exists(), "no archive failure marker")
    print(json.dumps({"status": manifest["status"], "manifest": result, "files": 20, "original_bytes": 5978449, "gzip": identity(packed), "parts": len(parts), "proof_calls": 0, "flags_calls": 0}, sort_keys=True))
except BaseException as error:
    failure = {"schema": "heptakernel.f11-pre-atomic-original-data-custody-failure.v1", "status": "NEW_DATA_ARCHIVE_FAILED", "stage": stage, "error": repr(error), "proof_calls": 0, "flags_calls": 0}
    if created:
        try:
            write_new(OUT / "failure.json", json_data(failure))
        except BaseException as retention:
            failure["retention_error"] = repr(retention)
    sys.stderr.write(json.dumps(failure, sort_keys=True) + "\n")
    sys.exit(1)
