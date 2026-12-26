#!/usr/bin/env python3
"""Independent finite ordinary SOURCE supplement for aggregate-owner boundaries.

This candidate consumes34 complete immutable cases and plans exactly68 calls
to the two original HIA exports through the original pinned Python VM.
It neither alters nor reruns the frozen260-case R1 campaign or its667-row plan.
All expected data stays in this driver; the VM receives only input byte views.
This file has not been run. No HIA compiler, native code, guest, H tool,
dispatcher, allocation/reclamation or owner-installation operation is invoked.

The ten original utility/observer function bodies below are preserved byte for
byte from41d3555ba82bd848fee3fb1619169993a2e2bfb7. The full observer is retained:
complete roots/guards, exact ordered logical stores, memory-event byte replay,
actual block accounting, loan balance and global per-call counter deltas.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import traceback
import unittest

MATERIAL = {
    "subject": {
        "basename": "task-aggregate-source-r1-subject-61e004b33c91a8a4e34abd02273dd14a0f01aa49.hepta",
        "bytes": 116990,
        "sha256": "b5e25b8a5ef971d43bed6ab24ad3c7921190ade08d1292508ffab7a66e655600",
        "git_blob": "61e004b33c91a8a4e34abd02273dd14a0f01aa49"
    },
    "vm": {
        "basename": "task-aggregate-source-r1-vm-7704818d957f205892305e6d6560899382b31ce8.py",
        "bytes": 41198,
        "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6",
        "git_blob": "7704818d957f205892305e6d6560899382b31ce8"
    },
    "fixture": {
        "basename": "task-aggregate-boundary-supplement-r1-fixture-d9bcc3e899a61cb6a6130a0bd331d22e092a31aa.json",
        "bytes": 484786,
        "sha256": "79838ce9e5f1e7f0cd6430f2e4fc21b33c4c1f4ce1752b0ceb3665a6a687ddec",
        "git_blob": "d9bcc3e899a61cb6a6130a0bd331d22e092a31aa"
    }
}
HELPER_SHA256 = {
    "tr_rearm_check": "9878bf3125b7514325213b18fa2b8bd8407c5cdfc5466d2321ba421d81ab5f7c",
    "tw_ledger_valid": "c57a3a2fa688f20fc2107d47ed2c642cc3726a9c33d78716fa0a85e18ad41829",
    "tw_zero": "99742c6d1d8da36aecdb89427326985917271a59b643c09087e8d2403743b75d",
    "tw_read": "73eee33468c25193f239a6c6ec95cbf2aa03185e48de897e5c220ca3d203649d",
    "tw_write": "72142663d964f590fcdc4bcf59d89ba2c7cc646818d7b860fbb6051a6eb33e21"
}
SUBJECT_COST = {
    "native_task_aggregate_owner_check_v1": {
        "blocks": 884,
        "instructions": 22948,
        "loads": 2912,
        "stores": 0
    },
    "native_task_aggregate_rearm_plan_v1": {
        "blocks": 2817,
        "instructions": 37631,
        "loads": 5952,
        "stores": 3096
    }
}
EXPORTS = ("native_task_aggregate_owner_check_v1", "native_task_aggregate_rearm_plan_v1")
ROOT_NAMES = ("authority", "request", "output")
BASE_NAME = "task-aggregate-owner-boundary-supplement-v1-source-r1"
DRIVER_BASENAME = "task-aggregate-owner-boundary-supplement-source-r1.py"
INPUT_SCHEMA = "heptakernel.task-aggregate-owner-boundary-source.selection.v1"
FIXTURE_SCHEMA = "heptakernel.task-aggregate-owner-boundary-supplement.v1"
EXPECTED_COUNTS = {"fixture_cases": 34, "subject_calls": 68, "owner_check_accept": 28,
                   "owner_check_refuse": 6, "rearm_plan_accept": 13, "rearm_plan_refuse": 21}
EXPECTED_OUTCOMES = {
    EXPORTS[0]: {"0": 28, "18446744073709551611": 6},
    EXPORTS[1]: {"0": 13, "18446744073709551605": 8,
                "18446744073709551541": 1, "18446744073709551594": 4,
                "18446744073709551611": 6, "18446744073709551502": 2}}
FIXTURE_COUNTS = {
    "cases": 34,
    "planned_subject_calls": 68,
    "owner_check_calls": 34,
    "owner_check_accept": 28,
    "owner_check_refuse": 6,
    "rearm_plan_calls": 34,
    "rearm_plan_accept": 13,
    "rearm_plan_refuse": 21,
    "aggregate_boundary_gap_probe": 22,
    "supporting_boundary_probe": 12
}
CASE_IDS = [
    "stale-high32-only/request-8",
    "stale-high32-only/request-24",
    "stale-high32-only/request-40",
    "stale-high32-only/request-64",
    "stale-high32-only/request-72",
    "stale-high32-only/request-80",
    "stale-high32-only/request-88",
    "stale-high32-only/request-96",
    "last-safe-registry",
    "registry-one-past-safe",
    "revision-last-increment",
    "child-incarnation-last-increment",
    "child-owner-last-increment",
    "child-tls-MAX-reset-under-new-identities",
    "new-PID-max",
    "new-PID-one-past",
    "fresh-RIP-in-range-but-mismatched",
    "new-RSP-top",
    "new-RSP-bottom",
    "new-RSP-one-above",
    "new-RSP-one-below",
    "context-exact-adjacency",
    "context-page-overlap",
    "context-upper-exclusive-end",
    "stack-top-wrap-rejected",
    "fresh-child-owner-empty-receipts",
    "fresh-child-last-receipt-byte-poison",
    "all-eight-rusage-modular-additions-wrap",
    "maxrss-equal-tie",
    "maxrss-one-bit-wrong",
    "waiting-parent/pointer-0/valid",
    "waiting-parent/pointer-0/binding-mismatch",
    "waiting-parent/pointer-1073758464/valid",
    "waiting-parent/pointer-1073758464/binding-mismatch"
]
# These are the exact destination constants of original subject blocks w0..w46.
WORD_WRITE_OFFSETS = [16,24,32,40,48,56,96,104,120,152,256,264,272,280,288,296,304,312,688,696,704,712,720,728,736,744,752,760,656,1360,1368,1376,1384,1392,1400,1408,1416,1424,1432,1440,1448,1456,1464,1472,1480,1488,1496]


def require(ok, message):
    if not ok:
        raise ValueError(message)



def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))



def unique_json(text):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON input key")
            value[key] = item
        return value
    return json.loads(text, object_pairs_hook=unique)



def identity(data):
    require(type(data) is bytes, "identity uses exact bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}



def stat_fields(value):
    return {"device": value.st_dev, "inode": value.st_ino, "bytes": value.st_size,
            "mtime_ns": value.st_mtime_ns, "ctime_ns": value.st_ctime_ns,
            "mode": stat.S_IMODE(value.st_mode), "st_mode": value.st_mode,
            "nlink": value.st_nlink}



def exact_read(path, expected):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            stat.S_IMODE(before.st_mode) == 0o600, "ordinary single-link 0600 input")
    with path.open("rb") as handle:
        descriptor_before = os.fstat(handle.fileno())
        require(stat_fields(before) == stat_fields(descriptor_before), "path/descriptor before identity")
        raw = handle.read()
        descriptor_after = os.fstat(handle.fileno())
    after = path.lstat()
    require(stat_fields(before) == stat_fields(descriptor_after) == stat_fields(after),
            "input unchanged across complete read")
    got = identity(raw)
    require(got == {key: expected[key] for key in ("bytes", "sha256", "git_blob")},
            "complete pinned input bytes")
    return raw, {"path": str(path), "identity": got, "before": stat_fields(before),
                 "after": stat_fields(after), "complete": True}



def counter_delta(after, before):
    require(set(after) == set(before), "complete counter keys")
    return {name: after[name] - before[name] for name in after}



def append_record(handle, value):
    handle.write(canonical(value) + "\n")



def snapshot_backings(values):
    return [bytes(value).hex() for value in values]



def validate_observation(program, case, record):
    """Full roots, recorded bytes, frozen stores, source sites and loan balances."""
    require(type(record) is dict and set(record) ==
            {"ordinal", "id", "entry", "result", "after", "guards", "counter_delta"} and
            record["ordinal"] == case["ordinal"] and record["id"] == case["id"] and
            record["entry"] in EXPORTS, "complete original case/entry identity")
    entry = record["entry"]
    root_names = ("authority",) if entry == EXPORTS[0] else ROOT_NAMES
    expected = case["expected"][entry]
    result = record["result"]
    require(type(result) is dict and set(result) ==
            {"return", "active_loans_final", "instructions", "blocks", "loads", "stores",
             "memory_events", "loan_events", "block_visits", "active_frames_max",
             "loans_started", "loans_ended", "instruction_fuel", "block_fuel", "root_lengths"},
            "exact ordinary result fields")
    require(all(type(result[x]) is int and result[x] >= 0 for x in
                ("active_loans_final", "instructions", "blocks", "active_frames_max",
                 "loans_started", "loans_ended", "instruction_fuel", "block_fuel")),
            "exact nonnegative result counters")
    require(type(result["root_lengths"]) is dict and
            all(type(v) is int and v >= 0 for v in result["root_lengths"].values()) and
            type(record["guards"]) is list and len(record["guards"]) == len(root_names) and
            all(type(x) is dict and set(x) == {"offset", "before_hex", "after_hex"}
                and type(x["offset"]) is int and x["offset"] >= 0 for x in record["guards"]),
            "exact complete roots and guards")
    require(type(result["loads"]) is list and type(result["stores"]) is list and
            all(type(x) in (tuple, list) and len(x) == 3 and
                all(type(v) is int for v in x) for x in result["stores"]) and
            all(type(x) in (tuple, list) and len(x) == 4 and type(x[0]) is str and
                all(type(v) is int for v in x[1:]) for x in result["loads"]),
            "exact byte projection types")
    require(type(result["return"]) is int and str(result["return"]) == expected["status_u64"],
            "full-u64 authority/planning result")
    before = [bytearray.fromhex(case["input"][name + "_hex"]) for name in root_names]
    expected_after = {name + "_hex": case["input"][name + "_hex"] for name in root_names}
    if entry == EXPORTS[1]:
        expected_after["output_hex"] = expected["output_hex"]
    require(record["after"] == expected_after, "all expected complete roots")
    after = [bytes.fromhex(record["after"][name + "_hex"]) for name in root_names]
    expected_stores = []
    for segment in expected["ordered_store_segments"]:
        require(set(segment) == {"root", "offset", "hex"} and segment["root"] == "output" and
                type(segment["offset"]) is int and entry == EXPORTS[1],
                "fixed output-only expected segment")
        raw = bytes.fromhex(segment["hex"])
        require(0 <= segment["offset"] <= len(before[2]) and
                len(raw) <= len(before[2]) - segment["offset"], "complete expected segment bound")
        expected_stores.extend((2, segment["offset"] + i, value) for i, value in enumerate(raw))
    require(result["stores"] == expected_stores, "exact independent ordered per-root stores")
    require(result["root_lengths"] == {str(i): len(raw) for i, raw in enumerate(before)},
            "complete logical root lengths")
    bound = SUBJECT_COST[entry]
    require(1 <= result["active_frames_max"] <= 4 and
            0 < result["instructions"] <= bound["instructions"] and
            0 < result["blocks"] <= bound["blocks"] and
            len(result["loads"]) <= bound["loads"] and len(result["stores"]) <= bound["stores"],
            "fixed conservative transitive subject bounds")
    require(result["instruction_fuel"] == 65536 and result["block_fuel"] == 8192,
            "unchanged ordinary source budgets")
    expected_ir = expected_blocks = expected_loads = expected_writes = expected_calls = 0
    expected_borrows = expected_ends = 0
    load_functions, borrow_sites, end_blocks = set(), {}, set()
    require(type(result["block_visits"]) is dict, "complete block visit map")
    for key, visits in result["block_visits"].items():
        require(type(visits) is int and visits > 0 and key.count(":") == 1, "exact block visits")
        function, block = key.split(":")
        require(function in program.functions and block in program.functions[function]["blocks"],
                "known actual block")
        instructions = program.functions[function]["blocks"][block]["instructions"]
        expected_ir += len(instructions) * visits
        expected_blocks += visits
        constants = {}
        for instruction in instructions:
            kind = instruction[0]
            if kind == "assign":
                _, target, typ, op, args, literal = instruction
                if op == "const":
                    constants[target] = (typ, literal)
                expected_loads += visits * (op == "buffer.load")
                expected_calls += visits * (op == "call")
                expected_borrows += visits * (op in ("borrow.read", "borrow.read_range"))
                if op == "buffer.load":
                    load_functions.add(function)
                if op in ("borrow.read", "borrow.read_range"):
                    # The frozen core has exactly three static ledger-range
                    # sites, all rooted at authority argument 0, never a new root.
                    require(op == "borrow.read_range" and
                            all(n in constants and constants[n][0] == "usize" for n in args[1:]) and
                            (constants[args[1]][1], constants[args[2]][1]) == (640, 128),
                            "actual canonical ledger range constants")
                    borrow_sites.setdefault(key, set()).add((op, 0, 640, 128))
            elif kind == "store":
                expected_writes += visits
            elif kind in ("copy_range", "fill_range"):
                args = instruction[1]
                count_name = args[4] if kind == "copy_range" else args[2]
                require(count_name in constants and constants[count_name][0] == "usize" and
                        type(constants[count_name][1]) is int and 0 <= constants[count_name][1] <= 1960,
                        "actual canonical bulk count constant")
                count = constants[count_name][1] * visits
                expected_writes += count
                if kind == "copy_range":
                    expected_loads += count
                    load_functions.add(function)
            elif kind == "loan_end":
                expected_ends += visits
                end_blocks.add(key)
    require((expected_ir, expected_blocks) == (result["instructions"], result["blocks"]),
            "all charged instructions and terminals from visited actual blocks")
    require((expected_loads, expected_writes, expected_borrows, expected_ends) ==
            (len(result["loads"]), len(result["stores"]), result["loans_started"],
             result["loans_ended"]), "canonical byte and loan counts including complete ranges")
    replay = [bytearray(x) for x in before]
    seen_loads, seen_stores = [], []
    require(type(result["memory_events"]) is list, "complete ordered byte-event list")
    for event in result["memory_events"]:
        require(type(event) in (tuple, list) and len(event) == 4, "complete root-tagged byte event")
        op, root, offset, value = event
        require(op in ("load", "store") and type(root) is int and 0 <= root < len(root_names) and
                type(offset) is int and 0 <= offset < len(replay[root]) and
                type(value) is int and 0 <= value <= 255, "bounded typed byte event")
        if op == "load":
            require(value == replay[root][offset], "recorded live load value")
            seen_loads.append((root, offset, value))
        else:
            require(entry == EXPORTS[1] and root == 2, "both authority and request remain readonly")
            replay[root][offset] = value
            seen_stores.append((root, offset, value))
    require([bytes(x) for x in replay] == after, "recorded events reconstruct every complete root")
    require(seen_stores == result["stores"] and
            seen_loads == [(x[1], x[2], x[3]) for x in result["loads"]] and
            all(x[0] in load_functions for x in result["loads"]),
            "byte projections agree and each load function has a visited load/copy opcode")
    active = {}
    started = ended = 0
    require(type(result["loan_events"]) is list, "complete loan-event list")
    for event in result["loan_events"]:
        require(type(event) in (tuple, list) and event, "complete ordered loan event")
        if event[0] in ("borrow.read", "borrow.read_range"):
            require(len(event) == 7, "complete readonly loan event")
            op, loan_id, parent, root, offset, length, block = event
            started += 1
            require(type(loan_id) is int and loan_id == started and loan_id not in active and
                    (parent is None or type(parent) is int and parent in active),
                    "fresh loan with live optional parent")
            require(type(root) is int and type(offset) is int and type(length) is int and
                    0 <= root < len(before) and 0 <= offset <= len(before[root]) and
                    0 <= length <= len(before[root]) - offset and
                    (op, root, offset, length) in borrow_sites.get(block, set()),
                    "exact root-relative range at a visited matching borrow opcode site")
            if parent is not None:
                old = active[parent]
                require(root == old["root"] and old["offset"] <= offset and
                        offset + length <= old["offset"] + old["length"],
                        "nested loan stays inside its live parent")
            active[loan_id] = {"parent": parent, "root": root, "offset": offset, "length": length}
        else:
            require(event[0] == "loan.end" and len(event) == 3 and
                    type(event[1]) is int and event[1] in active and event[2] in end_blocks,
                    "end one live loan in a visited loan.end opcode block")
            require(not any(x["parent"] == event[1] for x in active.values()),
                    "end children before parent")
            del active[event[1]]
            ended += 1
    require(not active and started == ended == result["loans_started"] == result["loans_ended"]
            and result["active_loans_final"] == 0, "ordinary-return loan closure")
    for i, guard in enumerate(record["guards"]):
        full_before, full_after = bytes.fromhex(guard["before_hex"]), bytes.fromhex(guard["after_hex"])
        offset = guard["offset"]
        require(len(full_before) == len(full_after) and
                full_before[:offset] == full_after[:offset] and
                full_before[offset + len(before[i]):] == full_after[offset + len(before[i]):] and
                full_before[offset:offset + len(before[i])] == before[i] and
                full_after[offset:offset + len(before[i])] == after[i], "full prefix/suffix guards")
    delta = record["counter_delta"]
    require(type(delta) is dict and all(type(v) is int and v >= 0 for v in delta.values()),
            "exact nonnegative counter delta")
    require(delta == {"parses": 0, "calls": 1, "returns": 1, "instructions": expected_ir,
                      "blocks": expected_blocks, "internal_calls": expected_calls,
                      "loads": expected_loads, "stores": expected_writes,
                      "loans_started": expected_borrows, "loans_ended": expected_ends},
            "complete transitive counter delta")
    if entry == EXPORTS[0] or result["return"]:
        require(not result["stores"] and
                all(record["after"][name + "_hex"] == case["input"][name + "_hex"] for name in root_names),
                "authority check and all task-refusal paths are zero-write")
    return True




def new_text(path, text):
    """Every output path is create-only; never replace or truncate a prior file."""
    with path.open("x", encoding="utf-8", newline="") as handle:
        handle.write(text)


def new_json(path, value):
    new_text(path, canonical(value) + "\n")


def decode_hex(value, length, label):
    require(type(value) is str and len(value) == length * 2 and
            re.fullmatch("[0-9a-f]*", value) is not None, "complete " + label)
    return bytes.fromhex(value)


def fixture_cases(fixture):
    require(type(fixture) is dict and fixture["schema"] == FIXTURE_SCHEMA and
            fixture["status"] == "PURE_JS_EXPECTATIONS_ONLY_SUBJECT_UNEXECUTED" and
            fixture["expected_counts"] == FIXTURE_COUNTS,
            "pinned independent34-case fixture contract")
    require(fixture["original_r1_policy"] == {
        "frozen_cases": 260, "frozen_planned_calls": 520, "frozen_expected_rows": 667,
        "modifies_original_case_plan": False, "modifies_original_driver": False,
        "modifies_original_selection": False, "modifies_original_observations": False},
        "original R1 is not part of this run")
    require(fixture["scope"]["subject_exports"] == list(EXPORTS) and
            fixture["scope"]["original_performance_contract"] ==
            {"instruction_fuel": 65536, "block_fuel": 8192}, "original profile remains fixed")
    require({key: fixture["dependencies"]["subject"][key] for key in
             ("bytes", "sha256", "git_blob")} ==
            {key: MATERIAL["subject"][key] for key in ("bytes", "sha256", "git_blob")},
            "fixture is bound to the exact original subject")
    original = fixture["cases"]
    require(type(original) is list and len(original) == 34 and
            [row["id"] for row in original] == CASE_IDS and
            [row["ordinal"] for row in original] == list(range(34)), "exact finite ordered cases")
    seed = bytes((73 * i + 29) & 255 for i in range(1960))
    result = []
    for row in original:
        require(row["execution"] == {"hia_executed": False, "source_observation": None},
                "fixture expectations are not actual observations")
        authority = decode_hex(row["input"]["authority_hex"], 1960, "authority bytes")
        request = decode_hex(row["input"]["request_hex"], 304, "request bytes")
        initial = decode_hex(row["input"]["initial_output_hex"], 1960, "initial output bytes")
        require(initial == seed, "complete fixed output seed")
        checked = row["expected_reference"]["owner_check"]
        planned = row["expected_reference"]["rearm_plan"]
        for value in (checked["status"], planned["status"]):
            require(type(value) is str and re.fullmatch("0|[1-9][0-9]*", value) is not None and
                    0 <= int(value) < 1 << 64, "exact full-u64 expected status")
        final = decode_hex(planned["output_hex"], 1960, "expected full output bytes")
        accepted = planned["status"] == "0"
        require(planned["physical_reclamation_proved"] is False and
                planned["writes"] == (3096 if accepted else 0), "logical-only store expectation")
        segments = []
        if accepted:
            def segment(offset, raw):
                require(type(raw) is bytes and 0 <= offset <= 1960 and
                        len(raw) <= 1960 - offset, "complete expected output segment")
                segments.append({"root": "output", "offset": offset, "hex": raw.hex()})
            segment(0, bytes(8))
            segment(8, authority[8:])
            segment(856, bytes(120))
            segment(1360, bytes(384))
            segment(480, request[144:304])
            segment(1872, authority[768:856])
            for offset in WORD_WRITE_OFFSETS:
                segment(offset, final[offset:offset + 8])
            segment(0, final[:8])
            replay = bytearray(initial)
            for part in segments:
                raw = bytes.fromhex(part["hex"])
                replay[part["offset"]:part["offset"] + len(raw)] = raw
            require(len(segments) == 54 and sum(len(x["hex"]) // 2 for x in segments) == 3096 and
                    bytes(replay) == final, "complete independent expected store schedule")
        else:
            require(final == initial and not segments, "refusal keeps every output byte")
        result.append({
            "ordinal": row["ordinal"], "id": row["id"],
            "input": {"authority_hex": authority.hex(), "request_hex": request.hex(),
                      "output_hex": initial.hex()},
            "expected": {
                EXPORTS[0]: {"status_u64": checked["status"], "ordered_store_segments": []},
                EXPORTS[1]: {"status_u64": planned["status"], "output_hex": final.hex(),
                             "ordered_store_segments": segments}}})
    return result


def main():
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "ordinary isolated Python invocation requires -I -B")
    require(len(sys.argv) == 2, "one independent absolute output-base argument")
    base = Path(sys.argv[1])
    require(base.is_absolute() and base.name == BASE_NAME and base.resolve() == base,
            "fixed independent supplement base")
    inputs_root, output = base.parent, base / "source-controls-r1"
    selection_raw = sys.stdin.buffer.read()
    require(0 < len(selection_raw) <= 65536, "complete small explicit supplement stdin")
    selection = unique_json(selection_raw.decode("utf-8"))
    require(type(selection) is dict and set(selection) ==
            {"schema", "input_files", "expected_counts"} and
            selection["schema"] == INPUT_SCHEMA and
            selection["expected_counts"] == EXPECTED_COUNTS, "separate exact supplement selection")
    require(type(selection["input_files"]) is dict and
            set(selection["input_files"]) == set(MATERIAL) | {"driver"}, "exact four-file read set")
    raw_by_role, input_records = {}, {}
    for role, pin in MATERIAL.items():
        require(selection["input_files"][role] == pin, "exact input pin " + role)
        raw_by_role[role], input_records[role] = exact_read(inputs_root / pin["basename"], pin)
    driver_pin = selection["input_files"]["driver"]
    require(type(driver_pin) is dict and set(driver_pin) ==
            {"basename", "bytes", "sha256", "git_blob"} and
            driver_pin["basename"] == DRIVER_BASENAME and
            type(driver_pin["bytes"]) is int and driver_pin["bytes"] > 0 and
            type(driver_pin["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", driver_pin["sha256"]) and
            type(driver_pin["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}", driver_pin["git_blob"]) and
            Path(__file__).resolve() == (inputs_root / DRIVER_BASENAME).resolve(),
            "unique explicitly pinned supplement driver")
    _, input_records["driver"] = exact_read(inputs_root / DRIVER_BASENAME, driver_pin)
    source = raw_by_role["subject"].decode("ascii")
    fixture = unique_json(raw_by_role["fixture"].decode("ascii"))
    cases = fixture_cases(fixture)
    require(not os.path.lexists(base), "fresh supplement directory; never overwrite an attempt")
    os.umask(0o077)
    base.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    new_json(output / "inputs.json", {
        "schema": "heptakernel.task-aggregate-owner-boundary-source.actual-inputs.v1",
        "root": str(inputs_root), "files": input_records, "selection": identity(selection_raw),
        "fixture_identity": identity(raw_by_role["fixture"]),
        "original_r1_is_not_modified_or_rerun": True})

    stage = "load-original-vm"
    vm = None
    initial_counters = None
    outcome = None
    fatal = None
    attempts = []
    observed = {entry: {} for entry in EXPORTS}
    handles = {}
    test_log, inner_stdout, inner_stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        vm_path = inputs_root / MATERIAL["vm"]["basename"]
        spec = importlib.util.spec_from_file_location("_isolated_task_aggregate_boundary_source_vm", vm_path)
        require(spec is not None and spec.loader is not None, "ordinary pinned source module")
        vm = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = vm
        # Only the already read, completely hash-verified Python VM bytes are
        # loaded. This is the original driver's Python-module load mechanism;
        # no HIA compiler or backend is imported or invoked.
        exec(compile(raw_by_role["vm"], str(vm_path), "exec", dont_inherit=True), vm.__dict__)
        require(vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192 and
                vm.SOURCE_BOUNDS["active_frames"] == 4 and
                vm.SOURCE_BOUNDS["instructions_per_block"] == 64 and
                vm.SOURCE_BOUNDS["physical_parameters"] == 16 and
                vm.SOURCE_BOUNDS["public_physical_parameters"] == 6, "unchanged budgets and ABI")
        require({key: vm.SOURCE_BOUNDS[key] for key in
                 ("bytes", "lines", "functions", "blocks_per_function")} ==
                {"bytes": 131072, "lines": 4096, "functions": 32, "blocks_per_function": 96},
                "unchanged original component inventory bounds")
        initial_counters = dict(vm.COUNTERS)
        stage = "parse-original-subject"
        program = vm.parse(source)
        stage = "open-create-only-raw-records"
        for name in ("boundary-cases", "boundary-checks"):
            handles[name] = (output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\n")

        class AggregateOwnerBoundarySourceControls(unittest.TestCase):
            def test_00_exact_original_interface(self):
                self.assertEqual(tuple(program.functions), tuple(vm.SIGNATURES))
                self.assertEqual(len(program.functions), 24)
                self.assertEqual(program.exports, EXPORTS)
                for name, expected_sha in HELPER_SHA256.items():
                    start = source.index("fn " + name + "(")
                    end = source.index("\nend\n", start) + len("\nend\n")
                    self.assertEqual(hashlib.sha256(source[start:end].encode("ascii")).hexdigest(),
                                     expected_sha)
                self.assertEqual(tuple(t for _, t in program.functions[EXPORTS[0]]["parameters"]),
                                 ("readbuf",))
                self.assertEqual(tuple(t for _, t in program.functions[EXPORTS[1]]["parameters"]),
                                 ("readbuf", "readbuf", "mutbuf"))
                self.assertEqual(program.functions["tw_ledger_valid"]["result"], "bool")
                self.assertEqual(program.functions["tw_write"]["result"], "u32")

            def test_01_complete34_cases_both_original_entries(self):
                for case in cases:
                    for entry_index, entry in enumerate(EXPORTS):
                        with self.subTest(id=case["id"], entry=entry):
                            root_names = ("authority",) if entry_index == 0 else ROOT_NAMES
                            backing, roots, guards = [], [], []
                            for i, name in enumerate(root_names):
                                payload = bytes.fromhex(case["input"][name + "_hex"])
                                prefix = bytes([0xA0 + i]) * (16 + (case["ordinal"] + i + entry_index) % 8)
                                suffix = bytes([0xD0 + i]) * 17
                                full = bytearray(prefix + payload + suffix)
                                backing.append(full)
                                roots.append(vm.RootView(full, len(prefix), len(payload),
                                                         readonly=(entry_index == 0 or i < 2)))
                                guards.append({"offset": len(prefix), "before_hex": bytes(full).hex()})
                            before_counts = dict(vm.COUNTERS)
                            result, error, error_trace = None, None, None
                            try:
                                result = vm.run(program, entry, *roots)
                            except Exception as caught:
                                error, error_trace = caught, traceback.format_exc()
                            delta = counter_delta(vm.COUNTERS, before_counts)
                            after = {name + "_hex": bytes(backing[i][root.offset:root.offset + root.length]).hex()
                                     for i, (name, root) in enumerate(zip(root_names, roots))}
                            for guard, full in zip(guards, backing):
                                guard["after_hex"] = bytes(full).hex()
                            record = {"ordinal": case["ordinal"], "id": case["id"], "entry": entry,
                                      "after": after, "guards": guards, "counter_delta": delta}
                            if error is None:
                                record["result"] = result
                            else:
                                record["exception"] = {
                                    "type": type(error).__name__, "module": type(error).__module__,
                                    "message": str(error), "traceback": error_trace}
                                record["failure_context_returned"] = False
                            call_ordinal = case["ordinal"] * 2 + entry_index
                            envelope = {
                                "schema": "heptakernel.task-aggregate-owner-boundary-source.actual-call.v1",
                                "call_ordinal": call_ordinal, "returned": error is None, "record": record}
                            # Preserve the full actual result or actual exception,
                            # counters and backings BEFORE checking its meaning.
                            append_record(handles["boundary-cases"], envelope)
                            handles["boundary-cases"].flush()
                            attempts.append({"call_ordinal": call_ordinal, "id": case["id"], "entry": entry,
                                             "returned": error is None, "counter_delta": delta,
                                             "observer_passed": False})
                            if error is not None:
                                append_record(handles["boundary-checks"], {
                                    "call_ordinal": call_ordinal, "status": "FAIL", "stage": "vm.run",
                                    "actual_exception": record["exception"],
                                    "failure_context_returned": False})
                                handles["boundary-checks"].flush()
                                raise error
                            try:
                                validate_observation(program, case, record)
                            except Exception as caught:
                                append_record(handles["boundary-checks"], {
                                    "call_ordinal": call_ordinal, "status": "FAIL", "stage": "observer",
                                    "actual_exception": {"type": type(caught).__name__,
                                                        "module": type(caught).__module__,
                                                        "message": str(caught),
                                                        "traceback": traceback.format_exc()}})
                                handles["boundary-checks"].flush()
                                raise
                            status = str(result["return"])
                            observed[entry][status] = observed[entry].get(status, 0) + 1
                            attempts[-1]["observer_passed"] = True
                            attempts[-1]["status_u64"] = status
                            append_record(handles["boundary-checks"], {
                                "call_ordinal": call_ordinal, "status": "PASS",
                                "return_u64": status, "byte_stores": len(result["stores"]),
                                "complete_expected_roots": True, "full_prefix_suffix_guards": True,
                                "exact_ordered_stores": True, "ordinary_result_and_counters": True})
                            handles["boundary-checks"].flush()
                self.assertEqual(len(attempts), 68)
                self.assertEqual([x["call_ordinal"] for x in attempts], list(range(68)))
                self.assertTrue(all(x["returned"] and x["observer_passed"] for x in attempts))
                self.assertEqual(observed, EXPECTED_OUTCOMES)

            def test_02_complete_counter_closure(self):
                complete = counter_delta(vm.COUNTERS, initial_counters)
                summed = {key: 0 for key in vm.COUNTERS}
                for row in attempts:
                    for key, value in row["counter_delta"].items():
                        summed[key] += value
                summed["parses"] += 1
                self.assertEqual(complete, summed)
                self.assertEqual({key: complete[key] for key in ("parses", "calls", "returns", "stores")},
                                 {"parses": 1, "calls": 68, "returns": 68, "stores": 40248})
                self.assertEqual(complete["loans_started"], complete["loans_ended"])
                self.assertEqual(len(attempts), 68)

        stage = "source-boundary-tests"
        with contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr):
            outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(AggregateOwnerBoundarySourceControls))
        stage = "source-tests-completed"
    except Exception as caught:
        fatal = {"stage": stage, "type": type(caught).__name__, "module": type(caught).__module__,
                 "message": str(caught), "traceback": traceback.format_exc()}
        traceback.print_exc()
    finally:
        for handle in handles.values():
            handle.close()

    for name, text in (("unittest.stdout.txt", inner_stdout.getvalue()),
                       ("unittest.stderr.txt", inner_stderr.getvalue()),
                       ("unittest.log", test_log.getvalue())):
        new_text(output / name, text)
    output_records = {}
    for path in sorted(output.iterdir()):
        raw = path.read_bytes()
        output_records[path.name] = {"path": str(path), "identity": identity(raw),
                                     "mode": stat.S_IMODE(path.stat().st_mode)}
    passed = (fatal is None and outcome is not None and outcome.wasSuccessful() and
              outcome.testsRun == 3 and len(attempts) == 68 and
              all(x["returned"] and x["observer_passed"] for x in attempts))
    report = {
        "schema": "heptakernel.task-aggregate-owner-boundary-source.actual-report.v1",
        "status": "PASS" if passed else "FAIL", "last_stage": stage, "fatal_error": fatal,
        "tests_run": outcome.testsRun if outcome is not None else 0,
        "errors": len(outcome.errors) if outcome is not None else 0,
        "failures": len(outcome.failures) if outcome is not None else 0,
        "error_details": [(str(test), text) for test, text in outcome.errors] if outcome is not None else [],
        "failure_details": [(str(test), text) for test, text in outcome.failures] if outcome is not None else [],
        "source_identity": identity(raw_by_role["subject"]),
        "consumer_identity": identity(raw_by_role["vm"]),
        "fixture_identity": identity(raw_by_role["fixture"]),
        "driver_identity": input_records["driver"]["identity"],
        "selection_identity": identity(selection_raw),
        "expected_counts": EXPECTED_COUNTS, "actual_attempts": len(attempts),
        "actual_returns": sum(x["returned"] for x in attempts),
        "observer_passes": sum(x["observer_passed"] for x in attempts),
        "observed_outcomes": observed, "attempt_summaries": attempts,
        "counters": counter_delta(vm.COUNTERS, initial_counters)
                    if vm is not None and initial_counters is not None else None,
        "bounds": {"instruction_fuel": 65536, "block_fuel": 8192, "active_frames": 4,
                   "physical_parameters": 16, "public_physical_parameters": 6,
                   "instructions_per_block": 64},
        "source_inventory_bounds": {"bytes": 131072, "lines": 4096, "functions": 32,
                                    "blocks_per_function": 96},
        "files": output_records,
        "scope": "One independent ordinary Python SOURCE supplement:34 original-boundary fixture rows,68 planned calls to the unchanged aggregate subject through the unchanged VM. The frozen260-case R1 driver, selection and667-row plan are neither read as executable code, modified nor rerun.",
        "observer_scope": "Complete-root/guard comparison, exact independent store schedule, recorded byte-event replay, actual visited-block cost/counts, loan balance. No independent proof of source-load ordering or ordering between the separate memory and loan lists.",
        "failure_scope": "Ordinary rejected results must make zero stores and preserve complete roots. Unexpected VM exceptions retain actual backings, counters and traceback without inventing a missing returned context or event trace. Partial output after a trap is not treated as an ordinary rejected result.",
        "physical_reclamation_proved": False, "native_or_privileged_qualification": False}
    new_json(output / "report.json", report)
    print(canonical({"status": report["status"], "tests": report["tests_run"],
                     "attempts": report["actual_attempts"], "returns": report["actual_returns"],
                     "observer_passes": report["observer_passes"], "report": str(output / "report.json")}))
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
