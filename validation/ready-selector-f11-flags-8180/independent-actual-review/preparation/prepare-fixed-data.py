# SPDX-License-Identifier: GPL-2.0-only
"""New finite copy and AST preparation. No prepared or archived code is executed."""
import ast
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
import traceback

STAGE = Path("/tmp/heptakernel-8180-f11-flags-peer-l-preparation-01")
PLAN = STAGE / "copy-plan.json"
ROOT = Path("/tmp/heptakernel-8180-f11-flags-peer-l-01")
SELF = STAGE / "prepare-fixed-data.py"
PIN = {"bytes":17163,"sha256":"6168fc6dfabc6158c3a5d3a6b7eb09e2682fecd8b2280c63bbeb02efabbe88e8","git_blob":"b3c44846fd4b40cb751df28fd327c5aa001ca068"}
LIMIT = 2097152
START = time.monotonic_ns()

def need(ok, text):
    if not ok:
        raise ValueError(text)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def trio(x):
    return {k: x[k] for k in ("bytes", "sha256", "git_blob")}

def stamp(s):
    return {k: str(getattr(s, k)) for k in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}

def ancestors(p):
    need(p.is_absolute() and os.path.normpath(str(p)) == str(p), "canonical absolute path")
    for parent in reversed(p.parents):
        s = os.lstat(parent)
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode), "real parent directory")

def whole(p, expected=None, private=False):
    ancestors(p)
    before = os.lstat(p)
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= LIMIT,
         "bounded single-link regular input")
    if private:
        need(stat.S_IMODE(before.st_mode) == 0o600, "private regular data")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stamp(opened) == stamp(before), "named descriptor identity")
        parts, count = [], 0
        while True:
            b = os.read(fd, min(65536, LIMIT + 1 - count))
            if not b:
                break
            parts.append(b)
            count += len(b)
            need(count <= LIMIT, "whole length bound")
        raw = b"".join(parts)
        need(len(raw) == opened.st_size and stamp(os.fstat(fd)) == stamp(opened)
             and stamp(os.lstat(p)) == stamp(opened), "complete stable read")
    finally:
        os.close(fd)
    got = identity(raw)
    if expected is not None:
        need(got == trio(expected), "whole fixed identity: " + str(p))
    return raw, {"path": str(p), **got, "stat": stamp(before)}

def write_data(p, raw):
    ancestors(p)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            need(n > 0, "complete write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    back, record = whole(p, identity(raw), private=True)
    need(back == raw, "full output readback")
    return record

def json_bytes(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")

def main():
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (536870912, 536870912))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4194304, 4194304))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, lambda *_: os._exit(124))
    signal.setitimer(signal.ITIMER_REAL, 45)
    os.umask(0o077)
    phase = "entry"
    try:
        need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode,
             "isolated preparation")
        need(len(sys.argv) == 1 and Path(sys.argv[0]) == SELF and Path(__file__) == SELF,
             "fixed preparation argv")
        own, own_before = whole(SELF, private=True)
        plan_raw, plan_before = whole(PLAN, PIN, private=True)
        plan = json.loads(plan_raw)
        need(plan["schema"] == "heptakernel.f11-flags-peer-new-copy-plan.v1"
             and plan["root"] == str(ROOT), "fixed new preparation plan")
        need(not os.path.lexists(ROOT), "exclusive new review root")
        need(not os.path.lexists(STAGE / "preparation-report.json")
             and not os.path.lexists(STAGE / "preparation-failure.json"), "fresh preparation records")
        recipe_raw, recipe_before = whole(Path(plan["recipe"]["path"]), plan["recipe"], private=True)
        recipe = json.loads(recipe_raw)
        rows = plan["files"] + [plan["reader"]]
        need(len(rows) == 32 and len({x["role"] for x in rows}) == 32
             and sum(x["bytes"] for x in rows) == 2039030, "complete bounded copy set")
        phase = "all fixed source reads"
        captured, originals = {}, {}
        for row in rows:
            payload, rec = whole(Path(row["source_path"]), row)
            captured[row["role"]], originals[row["role"]] = payload, rec
            dest = Path(row["destination"])
            need(dest.parent == (ROOT if row["role"] == "reader" else ROOT / "inputs")
                 and dest.name == row["file"] and dest.name not in (".", ".."), "bounded destination")
        need(recipe["method"]["git_blob"] == plan["reader"]["git_blob"]
             and [{k: x[k] for k in ("role", "file", "bytes", "sha256", "git_blob")} for x in recipe["fixed_inputs"]]
                 == [{k: x[k] for k in ("role", "file", "bytes", "sha256", "git_blob")} for x in plan["files"]],
             "whole recipe and copy plan agree")
        phase = "AST only"
        tree = ast.parse(captured["reader"], filename=str(ROOT / "review-flags-saved-data.py"), mode="exec")
        syntax = {"parser": "ast.parse only", "module_body_nodes": len(tree.body),
                  "function_definitions": [x.name for x in tree.body if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))],
                  "module_import_or_execution": False}
        phase = "exclusive data copies"
        os.mkdir(ROOT, 0o700)
        os.mkdir(ROOT / "inputs", 0o700)
        for row in rows:
            write_data(Path(row["destination"]), captured[row["role"]])
        phase = "all complete source and destination postreads"
        source_after, destination_after = [], []
        for row in rows:
            a, ar = whole(Path(row["source_path"]), row)
            b, br = whole(Path(row["destination"]), row, private=True)
            need(a == b == captured[row["role"]] and ar == originals[row["role"]],
                 "all complete input/output bytes preserved")
            source_after.append({"role": row["role"], **ar})
            destination_after.append({"role": row["role"], **br})
        for p, original, before in ((SELF, own, own_before), (PLAN, plan_raw, plan_before),
                                   (Path(plan["recipe"]["path"]), recipe_raw, recipe_before)):
            after, rec = whole(p, trio(before), private=True)
            need(after == original and rec == before, "preparation metadata complete afterread")
        need(sorted(x.name for x in ROOT.iterdir()) == ["inputs", "review-flags-saved-data.py"]
             and sorted(x.name for x in (ROOT / "inputs").iterdir()) == sorted(x["file"] for x in plan["files"]),
             "complete new scene inventory")
        for p in (ROOT, ROOT / "inputs"):
            need(stat.S_IMODE(os.lstat(p).st_mode) == 0o700, "private directory mode")
        need(all(not os.path.lexists(p) for p in plan["absent_paths"]), "all original review outputs remain absent")
        report = {"schema": "heptakernel.f11-flags-peer-new-copy-preparation.v1",
                  "status": "FIXED_DATA_AND_AST_PREPARED_READER_NOT_INVOKED",
                  "source": trio(own_before), "plan": trio(plan_before), "recipe": trio(recipe_before),
                  "reader": trio(plan["reader"]), "AST_only": syntax,
                  "source_before": originals, "all_source_afterreads": source_after,
                  "all_destination_afterreads": destination_after,
                  "files": 32, "bytes": 2039030, "all_complete_before_after_equal": True,
                  "fresh_absent_paths": plan["absent_paths"], "fresh_absent": True,
                  "scope": {"new_reader_calls": 0, "author_calls": 0, "decoder_calls": 0,
                            "compiler_or_target_or_guest_calls": 0, "archive_member_execution": 0,
                            "refs_written": 0},
                  "runtime": {"python": sys.executable, "version": sys.version},
                  "elapsed_ns": str(time.monotonic_ns() - START)}
        raw = json_bytes(report)
        rec = write_data(STAGE / "preparation-report.json", raw)
        print(json.dumps({"status": report["status"], "report": trio(rec),
                          "files": 32, "bytes": 2039030, "AST_parse_only": True,
                          "fresh_absent": True, "reader_calls": 0}, sort_keys=True))
        return 0
    except BaseException as e:
        failure = {"schema": "heptakernel.f11-flags-peer-copy-failure.v1", "status": "FAIL",
                   "phase": phase, "message": str(e), "traceback": traceback.format_exc(),
                   "reader_calls": 0, "author_or_target_calls": 0}
        try:
            write_data(STAGE / "preparation-failure.json", json_bytes(failure))
        except BaseException:
            pass
        sys.stderr.write(failure["traceback"])
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
