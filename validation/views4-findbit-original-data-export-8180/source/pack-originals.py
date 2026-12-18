#!/usr/bin/env python3
"""Read two terminated original output trees and preserve complete bytes; no subject execution."""
from pathlib import Path
import gzip, hashlib, io, json, os, resource, stat, sys, tarfile, traceback
ROOTS = {
    "views4": Path("/var/tmp/heptakernel-8180-views4-stack-01"),
    "findbit02": Path("/var/tmp/heptakernel-8180-findbit-resumed-02"),
}
OUT = {"views4": ROOTS["views4"] / "output", "findbit02": ROOTS["findbit02"] / "native"}
DEST = Path("/var/tmp/heptakernel-8180-views4-findbit-saved-originals-01")
PINS = {
    "views4": {"bytes": 23094, "sha256": "c2416852e56c9f5cfd2d0b6e6df0676a51129c22a5312b32da920c8c372f322f", "git_blob": "cb143df231579c261e5e6a6ffe496667a3b260fa"},
    "findbit02": {"bytes": 38635, "sha256": "4b1e47cf191578d79f99fc88587d65cdb2122550365cf82eff70420dba31f827", "git_blob": "76fb2b350f17244b25c81ac41be8422c0752acca"},
}
MAX_FILE = 64 * 1024 * 1024
MAX_ALL = 128 * 1024 * 1024
MAX_MEMBERS = 96
EXTERNAL = {}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serial(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")

def stamp(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_nlink)

def read(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= MAX_FILE,
         "bounded single ordinary file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stamp(opened) == stamp(before), "open identity")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_FILE + 1)
        need(stamp(os.fstat(fd)) == stamp(before), "stable descriptor")
    finally:
        os.close(fd)
    need(stamp(path.lstat()) == stamp(before) and len(raw) == before.st_size, "stable whole file")
    return raw, {**identity(raw), "mode": stat.S_IMODE(before.st_mode)}

def paths(root):
    need(root.resolve(strict=True) == root and stat.S_ISDIR(root.lstat().st_mode), "ordinary root")
    result = {}
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            p = Path(current) / name
            need(stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink(), "ordinary directory")
        for name in files:
            p = Path(current) / name
            st = p.lstat()
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not p.is_symlink(), "regular member")
            need(st.st_size <= MAX_FILE, "64MiB member cap")
            result[str(p)] = {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode)}
    return result

def budget(pending=0):
    need(type(pending) is int and pending >= 0, "pending bytes")
    inventory = {}
    for root in (*ROOTS.values(), DEST):
        if root.exists():
            for name, row in paths(root).items():
                need(name not in inventory or inventory[name] == row, "same physical path")
                inventory[name] = row
    for name in EXTERNAL:
        p = Path(name)
        st = p.lstat()
        need(stat.S_ISREG(st.st_mode) and not p.is_symlink() and st.st_nlink == 1
             and st.st_size <= MAX_FILE, "external ordinary")
        row = {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode)}
        need(name not in inventory or inventory[name] == row, "external identity")
        inventory[name] = row
    size = sum(row["bytes"] for row in inventory.values())
    need(size + pending <= MAX_ALL, "whole two original tasks plus export128MiB")
    return {"physical_files": len(inventory), "physical_bytes": size, "pending_bytes": pending,
            "total_with_pending": size + pending, "maximum_total_bytes": MAX_ALL,
            "inventory": inventory}

def save(name, raw):
    need(len(raw) <= MAX_FILE and "/" not in name, "single bounded export name")
    budget(len(raw))
    p = DEST / name
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    need(read(p)[0] == raw, "complete saved export")
    return {"path": str(p), **identity(raw), "mode": 0o600}

def expected_outputs(kind, report):
    if kind == "findbit02":
        need(report["status"] == "ORIGINAL_HIA_DOUBLE_COMPILE_AND_FINITE_NATIVE_ABI_PASS"
             and report["actual_HIA_compiler_calls"] == 2 and report["actual_native_runs"] == 2
             and report["actual_native_entries"] == 33240 and report["all_fixed_inputs_and_43_toolchain_files_reread"] is True,
             "exact original findbit outcome")
        expected = dict(report["artifacts_before_report"])
        need(len(expected) == 31, "original31 plus report")
    else:
        need(report["status"] == "FAIL" and report["actual_HIA_compiler_calls"] == 3
             and report["actual_native_entries"] == 0 and report["actual_Analyzer_calls"] == 0,
             "preserve original failed campaign")
        commands = report["commands"]
        need([c["label"] for c in commands] == ["original04-compile-1", "original04-compile-2", "original15-compile-1"]
             and [c["exit_code"] for c in commands] == [0, 0, 2]
             and all(c["started"] is True for c in commands)
             and set(report["objects"]) == {"original04"}, "exact actual started commands")
        sources = {"inputs/observer.py": report["observer"],
                   "inputs/original-frame-helper.py": report["original_helper"],
                   "inputs/ordinary-qualification.json": report["inputs"][str(ROOTS[kind] / "restored/original-views-report.json")],
                   "inputs/original-compiler": report["original_compiler"],
                   "inputs/original04.hepta": commands[0]["stdin"],
                   "inputs/original15.hepta": commands[2]["stdin"],
                   "original04/candidate.o": report["objects"]["original04"]["object"]}
        expected = {name: {**{k: row[k] for k in ("bytes", "sha256", "git_blob")},
                           "mode": 0o500 if name == "inputs/original-compiler" else 0o600}
                    for name, row in sources.items()}
        for command in commands:
            directory = Path(command["cwd"])
            need(directory.parent == OUT[kind] and directory.name in ("original04", "original15"),
                 "fixed child output directory")
            for stream in ("stdout", "stderr"):
                name = directory.name + "/" + command["label"] + "." + stream
                need(name not in expected, "distinct original stream")
                expected[name] = {**command[stream], "mode": 0o600}
        need(len(expected) == 13, "failed original13 plus report")
    expected["report.json"] = {**PINS[kind], "mode": 0o600}
    need(len(expected) <= MAX_MEMBERS, "96 archive members")
    for name, row in expected.items():
        need(not name.startswith("/") and all(p not in ("", ".", "..") for p in name.split("/"))
             and "\\" not in name and len(name.encode("utf-8")) <= 100, "safe exact USTAR member")
        need(set(row) == {"bytes", "sha256", "git_blob", "mode"}, "exact member identity")
    return expected

def pack(kind, report):
    root = OUT[kind]
    expected = expected_outputs(kind, report)
    actual = paths(root)
    need(set(actual) == {str(root / name) for name in expected}, "complete original output file set")
    member_rows = []
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, wanted in sorted(expected.items()):
            raw, row = read(root / name)
            need(row == wanted, "original whole member " + name)
            header = tarfile.TarInfo(name)
            header.size = len(raw)
            header.mode = row["mode"]
            header.uid = header.gid = 0
            header.uname = header.gname = ""
            header.mtime = 0
            archive.addfile(header, io.BytesIO(raw))
            member_rows.append({"path": name, "original_path": str(root / name), **row})
    tar_raw = buffer.getvalue()
    need(len(tar_raw) <= MAX_FILE, "bounded uncompressed tar")
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=packed, mtime=0, compresslevel=9) as compressor:
        compressor.write(tar_raw)
    gz = packed.getvalue()
    budget(len(gz))
    archive_row = save(kind + "-original-output.tar.gz", gz)
    reread = read(Path(archive_row["path"]))[0]
    unpacked = gzip.decompress(reread)
    need(unpacked == tar_raw, "complete original gzip readback")
    with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as archive:
        members = archive.getmembers()
        need([m.name for m in members] == sorted(expected) and len(members) == len(expected),
             "exact full original member list")
        for member in members:
            need(member.isfile() and not member.pax_headers and member.linkname == "", "ordinary USTAR member")
            raw = archive.extractfile(member).read(MAX_FILE + 1)
            need({**identity(raw), "mode": member.mode} == expected[member.name], "full archive identity")
    for name, wanted in expected.items():
        need(read(root / name)[1] == wanted, "original unchanged after packing")
    need(set(paths(root)) == set(actual), "unchanged original membership")
    manifest = {"schema": "heptakernel.original-terminal-output-data-archive.v1",
                "original_report": PINS[kind], "original_status": report["status"],
                "original_root": str(root), "archive": archive_row, "uncompressed_tar": identity(tar_raw),
                "member_count": len(member_rows), "member_bytes": sum(r["bytes"] for r in member_rows),
                "members": member_rows, "complete_original_members_read_and_preserved": True,
                "candidate_compilations": 0, "native_subject_entries": 0, "Analyzer_calls": 0}
    manifest_row = save(kind + "-archive-manifest.json", serial(manifest))
    return {"archive": archive_row, "manifest": manifest_row, "member_count": len(member_rows),
            "member_bytes": manifest["member_bytes"], "original_status": report["status"]}

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,
         "Python -I -S -B without optimization")
    need(os.geteuid() == 1000 and not DEST.exists(), "fresh unprivileged data export")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    own = sys.stdin.buffer.read(1024 * 1024 + 1)
    need(len(own) <= 1024 * 1024 and identity(own) == {
        "bytes": int(os.environ["HEPTAKERNEL_PACKER_BYTES"]),
        "sha256": os.environ["HEPTAKERNEL_PACKER_SHA256"],
        "git_blob": os.environ["HEPTAKERNEL_PACKER_GIT_BLOB"]}, "whole frozen packer stdin")
    reports = {}
    for kind in ROOTS:
        raw, row = read(OUT[kind] / "report.json")
        need({key: row[key] for key in PINS[kind]} == PINS[kind], "exact terminated original report")
        reports[kind] = json.loads(raw)
        for name, wanted in reports[kind]["inputs"].items():
            p = Path(name)
            need(p.is_absolute() and read(p)[1] == wanted, "whole original input before packaging")
            if not any(p.is_relative_to(root) for root in ROOTS.values()):
                EXTERNAL[name] = wanted
    before = budget(len(own))
    DEST.mkdir(mode=0o700)
    save("pack-originals.py", own)
    packages = {kind: pack(kind, report) for kind, report in reports.items()}
    for report in reports.values():
        for name, wanted in report["inputs"].items():
            need(read(Path(name))[1] == wanted, "whole original input final readback")
    receipt = {"schema": "heptakernel.views4-findbit-terminal-data-export.v1",
               "status": "COMPLETE_ORIGINAL_DATA_PACKAGING_PASS",
               "source": identity(own), "original_reports": PINS,
               "packages": packages, "budget_before": before, "budget_before_receipt": budget(),
               "original_subject_replays": 0, "candidate_compilations": 0, "native_subject_entries": 0,
               "failure_campaign_status_unchanged": True,
               "findbit_attempt01_outcome": "UNKNOWN_UNCHANGED"}
    record = save("receipt.json", serial(receipt))
    final = budget()
    print(json.dumps({"status": receipt["status"], "receipt": record, "packages": packages,
                      "physical_files": final["physical_files"], "physical_bytes": final["physical_bytes"],
                      "maximum_total_bytes": MAX_ALL, "original_subject_replays": 0}, sort_keys=True))

try:
    main()
except BaseException as error:
    failure = {"status": "DATA_PACKAGING_FAIL", "error": {"type": type(error).__name__,
               "message": str(error), "traceback": traceback.format_exc()},
               "original_subject_replays": 0, "all_original_outputs_left_in_place": True}
    if DEST.is_dir() and not (DEST / "failure.json").exists():
        try:
            save("failure.json", serial(failure))
        except BaseException as failure_write_error:
            failure["failure_record_write_error"] = str(failure_write_error)
    print(json.dumps(failure, sort_keys=True))
    raise SystemExit(1)
