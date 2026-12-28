#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind every recorded host tool around the unchanged bitmap guest runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RUNNER = "tests/test_disk_init_bitmap_memory_guest_v2.py"
CATALOG = "tests/disk_init_bitmap_memory_guest_v2_sources.json"
SCHEMA = "heptakernel.disk-init-bitmap-memory-guest.v2-recorded-tools-guard"
BUILD_SCHEMA = "heptakernel.disk-init-bitmap-memory-guest.v2"
TOOLS = frozenset(("cc", "ld", "nm", "objcopy", "objdump"))
COMPILERS = frozenset(("core", "views", "disjoint"))
TOTALS = dict(guest_boots=26, detected_controls=8, call_records=52,
              written_pages=72, verified_pages=72)
CONTROLS = frozenset((
    "truncated-trace", "trailing-trace", "wrong-trace-magic", "status",
    "initial-counters", "state-continuity", "readonly-request", "state-guard",
    "physical-count", "physical-alias", "physical-stage", "physical-content",
    "physical-write-count", "empty-source-inventory", "empty-artifact-inventory",
    "default-adoption-claim", "build-guest-credit"))
ZERO = dict(new_guest_boots=0, new_subject_compiles=0, new_subject_calls=0)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def same(actual, expected, message):
    require(canonical(actual) == canonical(expected), message)


def pairs(rows):
    value = {}
    for key, item in rows:
        require(key not in value, ("duplicate JSON field", key))
        value[key] = item
    return value


def load(path):
    def invalid(value):
        raise AssertionError(("nonfinite JSON value", value))
    return json.loads(Path(path).read_text(), object_pairs_hook=pairs,
                      parse_constant=invalid)


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True),
            ("noncanonical path", str(path)))
    require(path.is_file(), ("not a regular file", str(path)))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def checked(row, label):
    require(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
            (label, "identity fields"))
    require(type(row["path"]) is str and type(row["bytes"]) is int
            and row["bytes"] >= 0 and type(row["sha256"]) is str
            and re.fullmatch("[0-9a-f]{64}", row["sha256"]), (label, "identity types"))
    same(identity(row["path"]), row, (label, "path/size/SHA changed"))
    return row


def inventory(rows, names, label):
    require(type(rows) is dict and set(rows) == names, (label, "complete inventory"))
    return {name: checked(rows[name], label + "/" + name) for name in sorted(names)}


def scope(row):
    require(row["default_runtime_installed"] is False
            and row["full_linux_acceptance"] == "HOLD", "unchanged acceptance scope")


def snapshot(build_path, qemu):
    before = identity(build_path)
    built = load(build_path)
    require(built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT", "build status")
    scope(built)
    require(str(Path(built["output"]) / "report.json") == str(build_path),
            "canonical build report path")
    same(built["guest_executions"], 0, "build execution credit")
    runner = checked(built["source_inputs"][RUNNER], "runner")
    same({k: runner[k] for k in ("bytes", "sha256")},
         {k: identity(ROOT / RUNNER)[k] for k in ("bytes", "sha256")},
         "current and producer runner differ")
    producer = Path(runner["path"]).parents[1]
    catalog = load(ROOT / CATALOG)
    require(type(catalog) is list and all(type(name) is str for name in catalog)
            and len(catalog) == len(set(catalog)), "fixed source catalog")
    require(set(built["source_inputs"]) == set(catalog), "complete source inventory")
    for name, row in built["source_inputs"].items():
        require(not Path(name).is_absolute() and ".." not in Path(name).parts,
                "relative source name")
        require(row["path"] == str(producer / name), ("producer source path", name))
        checked(row, "source/" + name)
        current = identity(ROOT / name)
        same([row["bytes"], row["sha256"]], [current["bytes"], current["sha256"]],
             ("current and producer source differ", name))
    same(load(producer / CATALOG), catalog, "producer source catalog")
    result = dict(
        build_report=before, producer_root=str(producer), runner=runner,
        source_closure=dict(count=len(catalog), sha256=hashlib.sha256(
            canonical(built["source_inputs"]).encode()).hexdigest()),
        tools=inventory(built["tools"], TOOLS, "host tools"),
        compilers=inventory(built["compilers"], COMPILERS, "compilers"),
        python=identity(Path(sys.executable).resolve()),
        qemu=checked(qemu, "QEMU"))
    same(identity(build_path), before, "build report changed during preflight")
    return result


def prepare(mode, input_path):
    input_id = identity(input_path)
    row = load(input_path)
    if mode == "execute":
        build_path = input_path
        executable = shutil.which("qemu-system-x86_64")
        require(executable is not None, "QEMU executable required")
        qemu = identity(Path(executable).resolve())
    else:
        require(row["schema"] == BUILD_SCHEMA + "-execution"
                and row["status"] == "PASS", "saved execution status")
        scope(row)
        same(row["totals"], TOTALS, "saved execution fixed coverage")
        build_path = checked(row["build"], "saved build report")["path"]
        qemu = row["qemu"]
    before = snapshot(build_path, qemu)
    same(identity(input_path), input_id, "input report changed during preflight")
    return input_id, before


def argv_for(mode, before, input_path, output):
    argv = [before["python"]["path"], "-I", "-S", "-B", before["runner"]["path"],
            "--" + mode, str(input_path), "--output", str(output)]
    if mode == "replay":
        argv.append("--controls")
    return argv


def result_path(mode, output):
    return output / "report.json" if mode == "execute" else output


def result_summary(mode, path):
    row = load(path)
    require(row["status"] == "PASS", "original runner result")
    same(row["totals"], TOTALS, "original fixed coverage")
    result = dict(status="PASS", totals=TOTALS)
    if mode == "execute":
        require(row["schema"] == BUILD_SCHEMA + "-execution", "execution schema")
        scope(row)
    else:
        same({key: row[key] for key in ZERO}, ZERO, "replay must execute no subjects")
        controls = row["refusal_controls"]
        require(controls["status"] == "PASS" and set(controls["controls"]) == CONTROLS,
                "complete original replay control inventory")
        same(controls["controls"], {key: "REJECTED" for key in CONTROLS},
             "original replay controls")
        same(controls["detected"], 17, "original replay control count")
        same({key: controls[key] for key in ZERO}, ZERO, "controls must execute no subjects")
        result.update(ZERO, replay_controls=17)
    return result


def save(path, row):
    temporary = path.with_name(path.name + ".new")
    with temporary.open("x") as stream:
        json.dump(row, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    temporary.replace(path)


def verify(receipt):
    original = identity(receipt)
    row = load(receipt)
    require(row["schema"] == SCHEMA and row["status"] == "PASS", "guard receipt status")
    require(row["mode"] in ("execute", "replay"), "guard mode")
    scope(row)
    same(row["errors"], [], "guard recorded errors")
    checked(row["guard"], "recorded guard")
    current_guard = identity(Path(__file__).resolve())
    same([current_guard["bytes"], current_guard["sha256"]],
         [row["guard"]["bytes"], row["guard"]["sha256"]], "current guard differs")
    checked(row["input"], "original input report")
    _, current = prepare(row["mode"], row["input"]["path"])
    same(current, row["before"], "guard before readback")
    same(current, row["after"], "guard after readback")
    require(row["child_started"] is True, "missing original runner")
    command = row["command"]
    same(command["returncode"], 0, "runner exit")
    same(command["argv"], argv_for(row["mode"], current, row["input"]["path"],
                                   row["output"]), "runner invocation")
    require(command["cwd"] == current["producer_root"], "runner working directory")
    for stream in ("stdout", "stderr"):
        checked(command[stream], "runner " + stream)
    checked(row["result"], "original result")
    require(row["result"]["path"] == str(result_path(row["mode"], Path(row["output"]))),
            "result output binding")
    same(result_summary(row["mode"], row["result"]["path"]), row["summary"],
         "original result summary")
    if row["mode"] == "execute":
        executed = load(row["result"]["path"])
        same(executed["build"], current["build_report"], "executed build binding")
        same(executed["qemu"], current["qemu"], "executed QEMU binding")
    same(identity(receipt), original, "guard receipt changed during readback")
    return dict(status="GUARD_READBACK_PASS", mode=row["mode"], receipt=original, **ZERO)


def run(mode, input_path, output, receipt):
    require(mode in ("execute", "replay"), "mode")
    input_path = Path(input_path).resolve(strict=True)
    output, receipt = Path(output).resolve(), Path(receipt).resolve()
    logs = {name: receipt.with_name(receipt.name + "." + name)
            for name in ("stdout", "stderr")}
    for path in (output, receipt, *logs.values()):
        require(not path.exists(), ("fresh output required", str(path)))
    require(receipt != output and output not in receipt.parents, "guard outside original output")
    receipt.parent.mkdir(parents=True, exist_ok=True)
    row = dict(schema=SCHEMA, status="RUNNING", mode=mode,
               default_runtime_installed=False, full_linux_acceptance="HOLD",
               guard=identity(Path(__file__).resolve()), input=None, before=None, after=None,
               output=str(output), child_started=False, command=None, errors=[])
    save(receipt, row)
    failure = None
    try:
        row["input"], row["before"] = prepare(mode, input_path)
        command = dict(argv=argv_for(mode, row["before"], input_path, output),
                       cwd=row["before"]["producer_root"], returncode=None,
                       environment={key: os.environ.get(key) for key in ("PATH", "TMPDIR")})
        row["command"] = command
        # Re-read the complete inventories immediately before launching the original process.
        _, ready = prepare(mode, input_path)
        same(ready, row["before"], "prelaunch tool/source drift")
        same(identity(input_path), row["input"], "prelaunch report drift")
        with logs["stdout"].open("xb") as out, logs["stderr"].open("xb") as err:
            row["child_started"] = True
            save(receipt, row)
            completed = subprocess.run(command["argv"], cwd=command["cwd"],
                                       stdout=out, stderr=err, check=False)
        command["returncode"] = completed.returncode
        same(completed.returncode, 0, "original runner failed")
        path = result_path(mode, output)
        row["result"] = identity(path)
        row["summary"] = result_summary(mode, path)
        if mode == "execute":
            result = load(path)
            same(result["build"], row["before"]["build_report"], "executed build binding")
            same(result["qemu"], row["before"]["qemu"], "executed QEMU binding")
    except BaseException as error:
        failure = error
        row["errors"].append(repr(error))
    finally:
        if row["before"] is not None:
            try:
                row["after"] = snapshot(row["before"]["build_report"]["path"],
                                        row["before"]["qemu"])
                same(row["after"], row["before"], "post-run tool/source drift")
                same(identity(input_path), row["input"], "post-run input report drift")
                same(identity(Path(__file__).resolve()), row["guard"], "post-run guard drift")
            except BaseException as error:
                failure = failure or error
                row["errors"].append(repr(error))
        if row["command"] is not None:
            for name, path in logs.items():
                if path.exists():
                    row["command"][name] = identity(path)
        row["status"] = "FAIL" if failure else "PASS"
        save(receipt, row)
    if failure:
        raise failure
    try:
        return verify(receipt)
    except BaseException as error:
        row["status"] = "FAIL"
        row["errors"].append("final receipt readback: " + repr(error))
        save(receipt, row)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--execute", type=Path, help="original build report")
    modes.add_argument("--replay", type=Path, help="original saved execution report")
    modes.add_argument("--verify", type=Path, help="read back an existing guard receipt")
    parser.add_argument("--output", type=Path, help="fresh original runner output")
    parser.add_argument("--receipt", type=Path, help="fresh independent guard receipt")
    args = parser.parse_args()
    if args.verify:
        require(args.output is None and args.receipt is None, "verify takes only a receipt")
        result = verify(args.verify.resolve(strict=True))
    else:
        require(args.output is not None and args.receipt is not None, "output and receipt required")
        mode = "execute" if args.execute else "replay"
        result = run(mode, args.execute or args.replay, args.output, args.receipt)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
