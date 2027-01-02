#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute whole native handoff brackets; supplied timestamps are host fixtures."""
from __future__ import annotations
import argparse, ctypes, json, os, subprocess, sys, traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Handoff native checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_task_hpet_handoff_bracket_v1 as build
import task_hpet_handoff_bracket_v1_oracle as oracle
SCHEMA = "heptakernel.task-hpet-handoff-bracket-native.v1"
GUARD = b"\xa5" * 64

def plans():
    ordinary = [dict(row, control="normal", retained=False) for row in oracle.cases()]
    retained = [dict(label="history-" + label, entry=entry, roots=roots,
                     declared=oracle.SIZES[entry], control="normal", retained=True)
                for label, entry, roots in oracle.history()]
    conf, seed, blank, domain, packet, owner = oracle.base()
    controlled = [dict(label="controlled-" + name + "-" + entry, entry=entry, roots=roots,
                       declared=oracle.SIZES[entry], control=name, retained=False)
                  for name, entry, roots in (
                      ("first-high-zero", "init", (conf, seed, blank)),
                      ("first-high-zero", "pair", (domain, packet, owner)),
                      ("second-high-zero", "pair", (domain, packet, owner)))]
    assert len(ordinary) == 75 and len(retained) == 12 and len(controlled) == 3
    return ordinary + retained + controlled

def load_graph(row):
    path = Path(row["library"]["path"])
    assert build.identity(path) == row["library"]
    parsed = build.base.object_elf(path.read_bytes())
    assert not any(n and r["section"] == 0 for n, r in parsed["symbols"].items())
    library = ctypes.CDLL(str(path))
    functions = {}
    for entry, name in oracle.EXPORTS.items():
        function = getattr(library, name)
        function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        function.restype = ctypes.c_uint64
        functions[entry] = function
    name = oracle.EXPORTS["init"]
    address = ctypes.cast(functions["init"], ctypes.c_void_p).value
    base = address - parsed["symbols"][name]["value"]
    section = parsed["sections"][".text"]
    observed = ctypes.string_at(base + section["address"], section["size"])
    assert observed == section["data"]
    return library, functions, base + section["address"], observed

def backing(raw):
    return ctypes.create_string_buffer(GUARD + raw + GUARD, len(raw) + 128)

def execute(function, plan, retained_owner=None):
    roots = plan["roots"]
    buffers = [backing(roots[0]), backing(roots[1]),
               backing(roots[2]) if retained_owner is None else retained_owner]
    assert bytes(buffers[2])[64:-64] == roots[2]
    pointers = [ctypes.addressof(value) + 64 for value in buffers]
    arguments = [word for p, n in zip(pointers, plan["declared"], strict=True) for word in (p, n)]
    status = int(function(*arguments))
    after = [bytes(value)[64:-64] for value in buffers]
    record = dict(label=plan["label"], entry=plan["entry"], controlled=plan["control"],
                  retained=plan["retained"], roots=pointers, declared=list(plan["declared"]),
                  before=[v.hex() for v in roots], after=[v.hex() for v in after], status=status,
                  guards_intact=all(bytes(v)[:64] == bytes(v)[-64:] == GUARD for v in buffers))
    return record, buffers[2]

def check(record, plan):
    assert record["label"] == plan["label"] and record["entry"] == plan["entry"]
    assert record["controlled"] == plan["control"] and record["retained"] == plan["retained"]
    assert record["declared"] == list(plan["declared"])
    assert record["before"] == [v.hex() for v in plan["roots"]]
    assert record["guards_intact"]
    for i, a in enumerate(record["roots"]):
        for j, b in enumerate(record["roots"]):
            if i != j:
                assert a + len(plan["roots"][i]) <= b or b + len(plan["roots"][j]) <= a
    expected, after = oracle.predict(plan["entry"], plan["roots"], plan["declared"], controlled=plan["control"])
    assert record["status"] == expected, (plan["label"], record["status"], expected)
    assert record["after"] == [v.hex() for v in after], plan["label"]
    if expected:
        assert after[2][:128] == plan["roots"][2][:128]
    return expected

def verify(path):
    path = Path(path).resolve()
    saved = json.loads(path.read_bytes())
    assert saved["schema"] == SCHEMA and saved["status"] == "NATIVE_HANDOFF_BRACKET_PASS"
    assert build.identity(saved["build_report"]["path"]) == saved["build_report"]
    build.verify(saved["build_report"]["path"])
    for row in saved["consumers"] + saved["artifacts"]:
        assert build.identity(row["path"]) == row
    observed = [json.loads(line) for line in (path.parent / "calls.jsonl").read_text().splitlines()]
    requested = plans()
    assert len(observed) == len(requested) == saved["native_calls"] == 90
    last, address = None, None
    for row, plan in zip(observed, requested, strict=True):
        check(row, plan)
        if plan["retained"]:
            if last is not None:
                assert row["before"][2] == last["after"][2]
                assert row["roots"][2] == address
            last, address = row, row["roots"][2]
    assert saved["guests"] == saved["privileged_host_calls"] == saved["actual_hardware_samples"] == 0
    assert saved["strict_hardware_cpl3_residence"] is False
    assert saved["legacy_cpu_owner_modified"] is False
    return dict(status="SAVED_HANDOFF_BRACKET_REPLAY_PASS", recorded_native_calls=90,
                fresh_native_calls=0, guest_executions=0, subprocess_calls=0,
                retained_real_owner_calls=12, controlled_fullwidth_refusals=3)

def noexec_replay(path):
    calls = []
    def forbidden(*args, **kwargs):
        calls.append("unexpected process or target execution")
        raise AssertionError(calls[-1])
    replaced = [(subprocess, "run"), (subprocess, "Popen"),
                (ctypes, "CDLL"), (ctypes, "PyDLL"), (os, "system")]
    originals = [(module, key, getattr(module, key)) for module, key in replaced]
    try:
        for module, key in replaced:
            setattr(module, key, forbidden)
        result = verify(path)
        assert not calls
        return result
    finally:
        for module, key, value in originals:
            setattr(module, key, value)

def campaign(build_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    built = build.verify(build_report)
    report = dict(schema=SCHEMA, status="RUNNING", build_report=build.identity(build_report),
                  native_calls=0, guests=0, privileged_host_calls=0, actual_hardware_samples=0,
                  strict_hardware_cpl3_residence=False, legacy_cpu_owner_modified=False,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD",
                  consumers=[build.identity(Path(__file__).resolve()),
                             build.identity(Path(oracle.__file__).resolve())])
    build.write(output / "report.json", report)
    graphs, retained = {}, None
    try:
        for name in build.CONTROLS:
            graphs[name] = load_graph(built["graphs"][name])
        with (output / "calls.jsonl").open("w") as journal:
            for plan in plans():
                function = graphs[plan["control"]][1][plan["entry"]]
                record, owner = execute(function, plan, retained if plan["retained"] else None)
                report["native_calls"] += 1
                journal.write(json.dumps(record, sort_keys=True) + "\n")
                journal.flush()
                check(record, plan)
                if plan["retained"]:
                    retained = owner
        assert report["native_calls"] == 90
        for library, functions, address, raw in graphs.values():
            assert ctypes.string_at(address, len(raw)) == raw
        report["loaded_text"] = {name: dict(bytes=len(row[3]), sha256=build.sha(row[3]))
                                 for name, row in graphs.items()}
        report["status"] = "NATIVE_HANDOFF_BRACKET_PASS"
        report["artifacts"] = [build.identity(output / "calls.jsonl")]
        build.write(output / "report.json", report)
        build.write(output / "saved-replay.json", noexec_replay(output / "report.json"))
    except BaseException:
        report.update(status="FAILED", failure=traceback.format_exc())
        build.write(output / "report.json", report)
        raise
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    result = noexec_replay(args.replay) if args.replay else campaign(args.build_report, args.output)
    print(json.dumps({k: v for k, v in result.items() if k in
        ("status", "native_calls", "recorded_native_calls", "fresh_native_calls", "guests",
         "guest_executions", "subprocess_calls", "privileged_host_calls")}, sort_keys=True))

if __name__ == "__main__":
    main()
