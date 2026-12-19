#!/usr/bin/env python3
"""Prepare new rolling-clock static inputs as data only.
Copies thirteen pinned files, records four host files, and checks future fresh
paths. No subprocess, import of project code, Node --check, or checker call.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import sys
import traceback

CONTROL = Path("/tmp/heptakernel-8180-tcp6-rolling-clock-preparation-r-01")
SOURCE = CONTROL / "source-data"
DEST = Path("/tmp/heptakernel-8180-tcp6-rolling-clock-static-r-01")
OUTPUT = CONTROL / "data-01"
METHOD = CONTROL / "prepare-static-inputs.py"
PLAN = CONTROL / "frozen-preparation-plan.json"
DATA_LIMIT = 2097152
HOST_LIMIT = 268435456
REPORT_LIMIT = 2097152
HOST_PATHS = [
    ("bash", "/bin/bash"),
    ("timeout", "/usr/bin/timeout"),
    ("env", "/usr/bin/env"),
    ("node", "/opt/codex/runtimes/codex-primary-runtime/dependencies/node/bin/node"),
]
ROWS = json.loads("[{\"role\":\"candidate\",\"relative_path\":\"inputs/candidate.data\",\"identity\":{\"bytes\":64868,\"sha256\":\"7d88d828f8fe84f45c91a4ecaf47b171357b5854bc30ae01aa364813b27dbd54\",\"git_blob\":\"fd62a29499723da488ab0cb7093c48f5b6021810\"}},{\"role\":\"parent\",\"relative_path\":\"inputs/parent.data\",\"identity\":{\"bytes\":63424,\"sha256\":\"12d4bf09c353c3b34b02be69f93d07a9fdab337c43be63383a2a09462378da3e\",\"git_blob\":\"159cbf64b48c27cefb5fa7c35f1388cea6c756b0\"}},{\"role\":\"original_provider\",\"relative_path\":\"inputs/original_provider.data\",\"identity\":{\"bytes\":60774,\"sha256\":\"859c8ab0f619abae341924e0b427f56cc792bd20f6b225ee7cffc4d825beb64f\",\"git_blob\":\"f7753eeab44fffaecd266a9755c780490ff71a3c\"}},{\"role\":\"abi\",\"relative_path\":\"inputs/abi.data\",\"identity\":{\"bytes\":10761,\"sha256\":\"08daa624e777b0cd2271333b0a9f3a3834bfd2d1130dbac9dbea1445324f7945\",\"git_blob\":\"29262e9cdc13040ab755b70ef0e549ede55c3de5\"}},{\"role\":\"derivation\",\"relative_path\":\"inputs/derivation.data\",\"identity\":{\"bytes\":124479,\"sha256\":\"7c671a659f0cef64299c5fb77d9067040bfa04283f6f0219ed5083996144e301\",\"git_blob\":\"5fef79f2d10c0bcba114e3c3d0f621756c0ae3ea\"}},{\"role\":\"invariants\",\"relative_path\":\"inputs/invariants.data\",\"identity\":{\"bytes\":9221,\"sha256\":\"0b0266b2dff1220f235ec6a3a40d81c107340d4b1c94658f54120a48c383b8e2\",\"git_blob\":\"4b3fdb2bf6bb90f1f0cde85fa64f5bde681814b2\"}},{\"role\":\"consumers\",\"relative_path\":\"inputs/consumers.data\",\"identity\":{\"bytes\":8779,\"sha256\":\"6b89412af55cc5bb65ac273a1803859d437a88e9718ef2214d637b5493d7ab2f\",\"git_blob\":\"7cdbbe5938efe405859500c3b23423518073d5ce\"}},{\"role\":\"source_inputs\",\"relative_path\":\"inputs/source_inputs.data\",\"identity\":{\"bytes\":10611,\"sha256\":\"1fb66db006451b50339771b5d88218034ffbf0f6d3838ae8f1448ff9b72ffaa8\",\"git_blob\":\"99369ad2c700844704ff6dcfccb24e294dd4d813\"}},{\"role\":\"original_timer\",\"relative_path\":\"inputs/original_timer.data\",\"identity\":{\"bytes\":59630,\"sha256\":\"f5f985764f5d02e15def851758d61984b0572ca6a8f60d9ae0dee2f0d765bcb1\",\"git_blob\":\"2a160dcc870cb3fcc5f96ab127408d31d6c0bc4e\"}},{\"role\":\"elapsed_view\",\"relative_path\":\"inputs/elapsed_view.data\",\"identity\":{\"bytes\":2414,\"sha256\":\"30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb\",\"git_blob\":\"1a98880b51f4113e8b719c85857a0e7aba2820b9\"}},{\"role\":\"checker\",\"relative_path\":\"check_net_tcp6_rolling_clock_source.mjs\",\"identity\":{\"bytes\":46348,\"sha256\":\"c2d009759b41deb9c800bf3c2748c2d35418806f26a8e5cdc0b292cf48ea2921\",\"git_blob\":\"d73adbc8b6239d205ca932b560ebe4fe77cfc086\"}},{\"role\":\"manifest\",\"relative_path\":\"static-inputs.json\",\"identity\":{\"bytes\":3646,\"sha256\":\"3ebb528ed45643e830452652d320e1240746b5be483ae3198fb13a2b0c4a0ae2\",\"git_blob\":\"dc570021bc9a5f9629d3c9f0782ca260ac632033\"}},{\"role\":\"recipe\",\"relative_path\":\"frozen-static-recipe.json\",\"identity\":{\"bytes\":5745,\"sha256\":\"633bea2249255e4ac8355468c6affa2eefc48224c53164b353bda8603a932ac1\",\"git_blob\":\"292a02d33e24abeaf3befdd9efec78ecacc6c2b4\"}}]")

def need(ok, message):
    if not ok:
        raise ValueError(message)

def pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def stable(st):
    return {name: str(getattr(st, attr)) for name, attr in [
        ("dev", "st_dev"), ("ino", "st_ino"), ("nlink", "st_nlink"),
        ("mode", "st_mode"), ("size", "st_size"),
        ("mtime_ns", "st_mtime_ns"), ("ctime_ns", "st_ctime_ns")]}

def no_symlinks(path):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "ordinary absolute path")
    for part in [path, *path.parents]:
        st = os.lstat(part)
        need(not stat.S_ISLNK(st.st_mode), "symlink in private/canonical path: " + str(part))

def absent(path):
    need(not os.path.lexists(path), "fresh path already exists: " + str(path))

def read_data(path, pin=None):
    path = Path(path)
    no_symlinks(path)
    initial = os.lstat(path)
    need(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and
         stat.S_IMODE(initial.st_mode) == 0o600 and 0 <= initial.st_size <= DATA_LIMIT,
         "ordinary bounded data before open")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stable(initial) == stable(before), "data descriptor matches pre-open inode")
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             stat.S_IMODE(before.st_mode) == 0o600 and 0 <= before.st_size <= DATA_LIMIT,
             "bounded private single-link 0600 input: " + str(path))
        chunks = []
        count = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            count += len(block)
            need(count <= DATA_LIMIT, "data read bound")
            chunks.append(block)
        raw = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    final = os.lstat(path)
    need(stable(before) == stable(after) == stable(final) and len(raw) == before.st_size,
         "stable complete data read: " + str(path))
    got = identity(raw)
    if pin is not None:
        need(got == pin, "whole data identity: " + str(path))
    return raw, {"path": str(path), "identity": got, "stat": stable(final), "mode": "0600"}

def read_host(role, invocation_path):
    # Invocation aliases may exist in a runtime installation. Record and pin the
    # resolved ordinary file; private inputs themselves never allow aliases.
    declared = Path(invocation_path)
    canonical = declared.resolve(strict=True)
    no_symlinks(canonical)
    initial = os.lstat(canonical)
    need(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and
         0 < initial.st_size <= HOST_LIMIT, "ordinary bounded host file before open")
    fd = os.open(canonical, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stable(initial) == stable(before), "host descriptor matches pre-open inode")
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             0 < before.st_size <= HOST_LIMIT and stat.S_IMODE(before.st_mode) & 0o111,
             "bounded ordinary host executable metadata")
        sha = hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        count = 0
        while True:
            block = os.read(fd, 1048576)
            if not block:
                break
            count += len(block)
            need(count <= HOST_LIMIT, "host stream bound")
            sha.update(block)
            git.update(block)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    final = os.lstat(canonical)
    need(declared.resolve(strict=True) == canonical and
         stable(before) == stable(after) == stable(final) and count == before.st_size,
         "stable full host-file metadata: " + role)
    return {"role": role, "invocation_path": invocation_path, "resolved_path": str(canonical),
            "identity": {"bytes": count, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()},
            "stat": stable(final), "invoked": False,
            "invocation_alias_observed": str(canonical) != invocation_path}

def write_data(path, raw):
    need(type(raw) is bytes and len(raw) <= DATA_LIMIT, "bounded output bytes")
    no_symlinks(Path(path).parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    copied, receipt = read_data(path, identity(raw))
    need(copied == raw, "complete copied data readback")
    return receipt

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    need(len(raw) <= REPORT_LIMIT, "preparation report bound")
    return write_data(path, raw)

def inventory(root):
    no_symlinks(root)
    out = []
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            child = Path(parent) / name
            st = os.lstat(child)
            need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), "ordinary input directory")
        for name in files:
            child = Path(parent) / name
            out.append(str(child.relative_to(root)))
    return sorted(out)

def fresh_checker_paths():
    paths = [DEST / "data-01", DEST / "static.stdout", DEST / "static.stderr"]
    for path in paths:
        absent(path)
    return [{"path": str(p), "absent": True} for p in paths]

def reread_data(rows):
    out = []
    for path, original in rows:
        try:
            _, after = read_data(path, original["identity"])
            out.append({"path": str(path), "before": original, "after": after,
                        "equal": original == after})
        except BaseException as exc:
            out.append({"path": str(path), "before": original, "equal": False,
                        "error": str(exc)})
    return out

READS = []
COPIES = []
HOST_BEFORE = []
OUTPUT_CREATED = False

def main():
    global OUTPUT_CREATED
    need(sys.implementation.name == "cpython" and sys.platform == "linux",
         "fixed CPython/Linux data-only preparation")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "isolated no-site no-bytecode interpreter")
    need(os.environ.get("PATH") == "" and os.environ.get("LC_ALL") == "C" and
         os.environ.get("TZ") == "UTC", "clear-environment preparation recipe")
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4194304, 4194304))
    resource.setrlimit(resource.RLIMIT_CPU, (50, 55))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-sha256", required=True)
    args = parser.parse_args()
    need(Path(__file__) == METHOD, "fixed preparation source path")
    raw_method, source_receipt = read_data(METHOD)
    need(source_receipt["identity"]["sha256"] == args.self_sha256,
         "preparation source SHA from frozen outer recipe")
    READS.append((METHOD, source_receipt))
    raw_plan, plan_receipt = read_data(PLAN)
    READS.append((PLAN, plan_receipt))
    plan = json.loads(raw_plan.decode("ascii"), object_pairs_hook=pairs)
    need(plan["schema"] == "heptakernel.tcp6-rolling-clock-static-preparation-plan.v1",
         "new preparation plan schema")
    need(plan["method"]["identity"] == identity(raw_method), "full preparer identity")
    need(plan["copy_files"] == ROWS and plan["source_root"] == str(SOURCE) and
         plan["destination_root"] == str(DEST) and plan["report_root"] == str(OUTPUT),
         "exact fixed source/copy roots and all pins")
    need(plan["host_paths"] == [{"role": r, "invocation_path": p} for r, p in HOST_PATHS],
         "exact four host metadata paths")
    need(plan["no_checker_or_syntax_call"] is True and len(ROWS) == 13 and
         sum(r["identity"]["bytes"] for r in ROWS) == 470700, "thirteen fixed data-only copies")
    expected_paths = sorted(row["relative_path"] for row in ROWS)
    need(len(set(expected_paths)) == 13 and inventory(SOURCE) == expected_paths,
         "complete source staging inventory")
    for row in ROWS:
        rel = Path(row["relative_path"])
        need(not rel.is_absolute() and ".." not in rel.parts and
             str(rel) == row["relative_path"], "ordinary fixed relative file")
    absent(DEST)
    no_symlinks(DEST.parent)
    no_symlinks(CONTROL)
    absent(OUTPUT)
    before_fresh = fresh_checker_paths()
    os.mkdir(OUTPUT, 0o700)
    OUTPUT_CREATED = True

    snapshots = []
    for row in ROWS:
        path = SOURCE / row["relative_path"]
        raw, receipt = read_data(path, row["identity"])
        READS.append((path, receipt))
        snapshots.append((row, raw, receipt))
    for role, path in HOST_PATHS:
        HOST_BEFORE.append(read_host(role, path))
    # No destination-root write occurs until every original is fully verified.
    need(len(snapshots) == 13 and len(HOST_BEFORE) == 4, "all originals before first copy write")
    os.mkdir(DEST, 0o700)
    os.mkdir(DEST / "inputs", 0o700)
    for row, raw, original in snapshots:
        target = DEST / row["relative_path"]
        copied = write_data(target, raw)
        need(copied["identity"] == original["identity"], "copy equals whole original")
        COPIES.append((target, copied))
    need(inventory(DEST) == expected_paths, "complete destination inventory")
    after_fresh = fresh_checker_paths()
    source_and_control_after = reread_data(READS)
    destination_after = reread_data(COPIES)
    host_after = [read_host(role, path) for role, path in HOST_PATHS]
    need(len(source_and_control_after) == 15 and all(r["equal"] for r in source_and_control_after),
         "thirteen source plus two control complete stable afterreads")
    need(len(destination_after) == 13 and all(r["equal"] for r in destination_after),
         "thirteen copied complete stable afterreads")
    need(host_after == HOST_BEFORE, "four complete host identities and stable metadata unchanged")
    need(inventory(DEST) == expected_paths, "final destination still contains only thirteen input files")
    final_fresh = fresh_checker_paths()
    report = {
        "schema": "heptakernel.tcp6-rolling-clock-static-preparation-result.v1",
        "status": "THIRTEEN_FIXED_INPUTS_PREPARED_NO_CHECKER_OR_SYNTAX_CALL",
        "method": source_receipt, "plan": plan_receipt,
        "source_root": str(SOURCE), "destination_root": str(DEST),
        "copy_files": ROWS, "copied_file_count": 13, "copied_file_bytes": 470700,
        "all_originals_verified_before_first_destination_write": True,
        "all_input_mode": "0600", "data_paths_have_no_symlinks": True,
        "data_files_single_link": True,
        "source_initial": [r for _, _, r in snapshots],
        "destination_initial": [r for _, r in COPIES],
        "source_and_control_complete_afterreads": source_and_control_after,
        "destination_complete_afterreads": destination_after,
        "four_hosts_before": HOST_BEFORE, "four_hosts_after": host_after,
        "host_invocation_aliases": "Only resolved host-runtime aliases are recorded; no alias is allowed in private data paths.",
        "future_checker_paths_before_copy": before_fresh,
        "future_checker_paths_after_copy": after_fresh,
        "future_checker_paths_final": final_fresh,
        "all_afterreads_equal": True,
        "invocations": {"Node_check": 0, "new_checker": 0, "old_project_method": 0,
                        "HIA": 0, "compiler": 0, "native": 0, "device": 0, "guest": 0},
        "first_checker_call_requires_separate_ROOT_gate": True,
        "requires_successful_external_terminal_and_complete_streams": True,
    }
    receipt = write_json(OUTPUT / "preparation.json", report)
    print(json.dumps({"schema": report["schema"], "status": report["status"],
          "copy_files": 13, "copy_bytes": 470700, "host_files": 4,
          "all_afterreads_equal": True, "new_checker_calls": 0,
          "report": receipt["identity"]}, sort_keys=True))

if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        failure = {
            "schema": "heptakernel.tcp6-rolling-clock-static-preparation-failure.v1",
            "status": "FAILED_NO_RETRY",
            "error": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
            "available_original_and_control_afterreads": reread_data(READS),
            "available_copied_afterreads": reread_data(COPIES),
            "hosts_observed_before": HOST_BEFORE,
            "partial_destination_preserved": os.path.lexists(DEST),
            "new_checker_calls": 0, "syntax_calls": 0, "project_method_calls": 0,
        }
        if OUTPUT_CREATED:
            try:
                write_json(OUTPUT / "failure.json", failure)
            except BaseException as retention:
                sys.stderr.write("Failure retention also failed: " + str(retention) + "\n")
        sys.stderr.write(json.dumps(failure, sort_keys=True) + "\n")
        sys.exit(1)
