#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the complete ordinary hook graph with owned roots and full statuses."""
from __future__ import annotations
import argparse, ctypes, json, struct, sys, traceback
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native hook checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hpet_cpu_account_hook_v1 as build
import hpet_cpu_account_hook_v1_oracle as oracle

SCHEMA = "heptakernel.task-hpet-cpu-account-hook-native.v1"
EXPORT = "native_task_hpet_cpu_account_hook_v1"
GUARD = b"\xa5" * 64

def changed(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, offset, value)
    return bytes(result)

def cases():
    domain, packet, work = oracle.transaction.base()
    state, sample = domain + work + bytes(120), packet[:64]
    result = []
    def add(name, target=0, version=1, owner=state, supplied=sample, lengths=(64, 16, 2064)):
        result.append(dict(name=name, roots=(supplied, oracle.pack([version, target]), owner), lengths=lengths))
    for phase in (0, 1, 2, 3, 4, 5, 6, 1 << 32, (1 << 64) - 1):
        add(f"full-phase-{phase}", phase)
    for version in (0, 2, (1 << 32) + 1, (1 << 64) - 1):
        add(f"full-version-{version}", version=version)
    for slot, size in enumerate((64, 16, 2064)):
        for wrong in (0, 1, size - 1, size + 1, (1 << 32) + size, (1 << 64) - 1):
            sizes = [64, 16, 2064]
            sizes[slot] = wrong
            add(f"declared-shape-{slot}-{wrong}", lengths=tuple(sizes))
    for name, offset, value in (
        ("cpu-revision-derived-full", 64 + 32, (1 << 32) + 29),
        ("accounting-revision-derived-full", 192 + 32, (1 << 40) + 7),
        ("cpu-revision-exhaustion", 64 + 32, (1 << 64) - 1),
        ("accounting-revision-exhaustion", 192 + 32, (1 << 64) - 1),
        ("accounting-identity-mismatch", 192 + 16, 38),
        ("cpu-invalid-TID-high-word", 64 + 16, (1 << 32) + 37),
        ("invalid-clock-domain", 0, 0),
        ("accounting-noncanonical", 192, 0),
    ):
        add(name, owner=changed(state, offset, value))
    for tid, incarnation in ((1, 1), (2147483647, (1 << 64) - 1), (417, (1 << 32) + 3)):
        owner = state
        for base in (64, 192):
            owner = changed(changed(owner, base + 16, tid), base + 24, incarnation)
        add(f"same-owned-identity-{tid}-{incarnation}", owner=owner)
    assert len({row["name"] for row in result}) == len(result)
    return result

def load_graph(path):
    raw = Path(path).read_bytes()
    parsed = build.object_elf(raw)
    assert not any(name and row["section"] == 0 for name, row in parsed["symbols"].items())
    assert ".rela.dyn" not in parsed["sections"] and ".rela.plt" not in parsed["sections"]
    library = ctypes.CDLL(str(path))
    function = getattr(library, EXPORT)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    function.restype = ctypes.c_uint64
    address = ctypes.cast(function, ctypes.c_void_p).value
    base = address - parsed["symbols"][EXPORT]["value"]
    text = parsed["sections"][".text"]
    observed = ctypes.string_at(base + text["address"], text["size"])
    assert observed == text["data"]
    return library, function, base + text["address"], observed

def execute(function, case, controlled):
    buffers, pointers, roots = [], [], case["roots"]
    for raw in roots:
        backing = ctypes.create_string_buffer(GUARD + raw + GUARD, 128 + len(raw))
        buffers.append(backing)
        pointers.append(ctypes.addressof(backing) + 64)
    arguments = [word for pointer, length in zip(pointers, case["lengths"], strict=True) for word in (pointer, length)]
    actual = int(function(*arguments))
    after = tuple(bytes(backing)[64:64 + len(raw)] for backing, raw in zip(buffers, roots, strict=True))
    guards = all(bytes(backing)[:64] == bytes(backing)[-64:] == GUARD for backing in buffers)
    return dict(name=case["name"], controlled_provider=controlled, root_addresses=pointers,
                declared_lengths=list(case["lengths"]), before=[raw.hex() for raw in roots],
                after=[raw.hex() for raw in after], status=actual, guards_intact=guards)

def check_record(record, case, controlled):
    assert record["name"] == case["name"] and record["controlled_provider"] == controlled
    assert record["before"] == [raw.hex() for raw in case["roots"]]
    assert record["declared_lengths"] == list(case["lengths"])
    assert record["guards_intact"]
    assert len(set(record["root_addresses"])) == 3
    for i, pointer in enumerate(record["root_addresses"]):
        for j, other in enumerate(record["root_addresses"]):
            if i != j:
                assert pointer + len(case["roots"][i]) <= other or other + len(case["roots"][j]) <= pointer
    expected, state = oracle.predict(*case["roots"], case["lengths"], controlled=controlled)
    assert record["status"] == expected, (case["name"], record["status"], expected)
    assert record["after"] == [case["roots"][0].hex(), case["roots"][1].hex(), state.hex()], case["name"]
    if expected:
        assert state[:520] == case["roots"][2][:520]
    return expected

def verify(path):
    saved = json.loads(Path(path).read_bytes())
    assert saved["schema"] == SCHEMA and saved["status"] == "NATIVE_HOOK_PASS"
    assert build.identity(saved["build_report"]["path"]) == saved["build_report"]
    build.verify(saved["build_report"]["path"])
    for row in saved["consumers"]:
        assert build.identity(row["path"]) == row
    for row in saved["artifacts"]:
        assert build.identity(row["path"]) == row
    plans = [(False, case) for case in cases()] + [(True, case) for case in cases()[:3]]
    observations = [json.loads(line) for line in (Path(path).parent / "calls.jsonl").read_text().splitlines()]
    assert len(observations) == len(plans) == saved["native_calls"]
    for row, (controlled, case) in zip(observations, plans, strict=True):
        check_record(row, case, controlled)
    return dict(status="SAVED_HOOK_REPLAY_PASS", recorded_native_calls=len(plans), fresh_native_calls=0, guests=0)

def campaign(build_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    built = build.verify(build_report)
    report = dict(schema=SCHEMA, status="RUNNING", build_report=build.identity(build_report), native_calls=0,
                  guests=0, privileged_host_calls=0, actual_hardware_samples=0,
                  consumers=[build.identity(Path(__file__).resolve()), build.identity(Path(oracle.__file__).resolve())])
    plans = [(False, case) for case in cases()] + [(True, case) for case in cases()[:3]]
    graphs = {}
    try:
        for controlled, key in ((False, "ordinary_admission"), (True, "controlled_admission")):
            graphs[controlled] = load_graph(built[key]["linked"]["path"])
        with (output / "calls.jsonl").open("w") as journal:
            for controlled, case in plans:
                record = execute(graphs[controlled][1], case, controlled)
                report["native_calls"] += 1
                journal.write(json.dumps(record, sort_keys=True) + "\n")
                journal.flush()
                check_record(record, case, controlled)
        for controlled, (library, function, address, raw) in graphs.items():
            assert ctypes.string_at(address, len(raw)) == raw
        report["loaded_text"] = {str(key): dict(bytes=len(value[3]), sha256=build.sha(value[3])) for key, value in graphs.items()}
        report["status"] = "NATIVE_HOOK_PASS"
        report["artifacts"] = [build.identity(output / "calls.jsonl")]
        build.write_json(output / "report.json", report)
        build.write_json(output / "saved-replay.json", verify(output / "report.json"))
        return report
    except BaseException:
        report.update(status="FAILED", failure=traceback.format_exc())
        build.write_json(output / "report.json", report)
        raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    result = verify(args.verify_only) if args.verify_only else campaign(args.build_report, args.output)
    print(json.dumps({key: value for key, value in result.items() if key in
                     ("status", "native_calls", "recorded_native_calls", "fresh_native_calls", "guests", "privileged_host_calls")}, sort_keys=True))

if __name__ == "__main__":
    main()
