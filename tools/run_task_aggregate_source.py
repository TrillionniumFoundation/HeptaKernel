#!/usr/bin/env python3
"""One isolated ordinary Python SOURCE run for aggregate-owner logical planning.

The frozen HIA, 260 complete original inputs and both-entry expected records are
external immutable files. Only this driver consumes expectations. The VM module
executes exactly its verified raw bytes, preserving the task-slot R2 load fix.
No kernel, compiler, native, guest, allocator or selected-return path is used.
"""
import contextlib
import copy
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
    "conformance": {
        "basename": "task-aggregate-source-r1-conformance-f14660bf354ee73bd591db92236df2d6a1bbd722.json",
        "bytes": 297463,
        "sha256": "a4c6d9d5478e5e8e4b1fa4b570c27f1d4a5afc4cc5142bbc5fc2d6906c321875",
        "git_blob": "f14660bf354ee73bd591db92236df2d6a1bbd722"
    },
    "complete260_part0": {
        "basename": "task-aggregate-source-r1-complete260.part-000-ca85846d7b552c562787ec37679ab62a26c2d571.jsonpart",
        "bytes": 900000,
        "sha256": "e563e3f68382bfaa4b248ce6c902cb3c22bea3bcd980abedfff6cb178023b7eb",
        "git_blob": "ca85846d7b552c562787ec37679ab62a26c2d571"
    },
    "complete260_part1": {
        "basename": "task-aggregate-source-r1-complete260.part-001-ce5578cfb0e3e9a709048ad1c45ba15ac7db555a.jsonpart",
        "bytes": 900000,
        "sha256": "53b5c1b0ea41ab49fb711ff5f2a9159d9cb46d9b2c37b7504c4522b0fbc73758",
        "git_blob": "ce5578cfb0e3e9a709048ad1c45ba15ac7db555a"
    },
    "complete260_part2": {
        "basename": "task-aggregate-source-r1-complete260.part-002-778d17cb02ef9bf7aeb83b931ca92514475d0e3f.jsonpart",
        "bytes": 900000,
        "sha256": "0719be785620ed23590bd2db0f835cd566239f2e61827e9e4ade3dbf965dc167",
        "git_blob": "778d17cb02ef9bf7aeb83b931ca92514475d0e3f"
    },
    "complete260_part3": {
        "basename": "task-aggregate-source-r1-complete260.part-003-ef532bfc240504b9dbc712d786cdf4144a24183f.jsonpart",
        "bytes": 900000,
        "sha256": "49032566bb11fe1497e4f562ab898ec172331aa6f5f2e4ce7692da1fccc8d0af",
        "git_blob": "ef532bfc240504b9dbc712d786cdf4144a24183f"
    },
    "complete260_part4": {
        "basename": "task-aggregate-source-r1-complete260.part-004-bb5796b544ac145869ba1e72f539b6de1e572a93.jsonpart",
        "bytes": 531162,
        "sha256": "8d22becda96a16eee9635c56148834fa3d2fd2ec4da5e31a77c518ab620e1cef",
        "git_blob": "bb5796b544ac145869ba1e72f539b6de1e572a93"
    }
}
HELPER_SHA256 = {
    "tr_rearm_check": "9878bf3125b7514325213b18fa2b8bd8407c5cdfc5466d2321ba421d81ab5f7c",
    "tw_ledger_valid": "c57a3a2fa688f20fc2107d47ed2c642cc3726a9c33d78716fa0a85e18ad41829",
    "tw_zero": "99742c6d1d8da36aecdb89427326985917271a59b643c09087e8d2403743b75d",
    "tw_read": "73eee33468c25193f239a6c6ec95cbf2aa03185e48de897e5c220ca3d203649d",
    "tw_write": "72142663d964f590fcdc4bcf59d89ba2c7cc646818d7b860fbb6051a6eb33e21"
}
CASE_IDENTITY = {
    "bytes": 4131162,
    "sha256": "383958431cfb020decc9b6ca1e0c787344720da34e0a98a37938485abac10628",
    "git_blob": "2f028c467af0fdb50ca55a5dc65d3a332f0bd864"
}
EXPORTS = ("native_task_aggregate_owner_check_v1", "native_task_aggregate_rearm_plan_v1")
ROOT_NAMES = ("authority", "request", "output")
INPUT_SCHEMA = "heptakernel.task-aggregate-source-validation.selection.v1"
EXPECTED_INPUT_SCHEMA = "heptakernel.task-aggregate-owner-source-fixed260.v1"
CONFORMANCE_SCHEMA = "heptakernel.task-aggregate-source-conformance.v1"
EXPECTED_COUNTS = {
    "original_inputs": 260,
    "subject_calls": 520,
    "authority_valid": 103,
    "rearm_plans": 55,
    "runtime_conformance": 71,
    "parse_refusals": 63,
    "observer_refusals": 13
}
EXPECTED_OUTCOMES = {
    "native_task_aggregate_owner_check_v1": {
        "0": 103,
        "18446744073709551611": 155,
        "18446744073709551594": 2
    },
    "native_task_aggregate_rearm_plan_v1": {
        "0": 55,
        "18446744073709551502": 11,
        "18446744073709551541": 4,
        "18446744073709551611": 155,
        "18446744073709551594": 17,
        "18446744073709551605": 18
    }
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


def main():
    require(len(sys.argv) == 2, "one isolated base argument")
    base = Path(sys.argv[1])
    require(base.is_absolute() and base.name == "task-aggregate-owner-plan-v1-source-r1" and
            base.resolve() == base, "fixed ordinary aggregate source base")
    inputs_root, output = base.parent, base / "source-controls-r1"
    selection_raw = sys.stdin.buffer.read()
    require(0 < len(selection_raw) <= 65536, "complete small explicit selection stdin")
    selection = unique_json(selection_raw.decode("utf-8"))
    require(type(selection) is dict and set(selection) ==
            {"schema", "input_files", "case_identity", "subject_candidate", "expected_counts"},
            "exact source selection fields")
    require(selection["schema"] == INPUT_SCHEMA and selection["case_identity"] == CASE_IDENTITY and
            selection["subject_candidate"] == "a561bf595fc90192b1a856e6e66d35d3fb2f0df9" and
            selection["expected_counts"] == EXPECTED_COUNTS,
            "frozen subject, both public entries and complete independent data")
    require(set(selection["input_files"]) == set(MATERIAL) | {"driver"}, "exact functional read set")
    raw_by_role, input_records = {}, {}
    for role, pin in MATERIAL.items():
        require(selection["input_files"][role] == pin, "exact material pin")
        raw_by_role[role], input_records[role] = exact_read(inputs_root / pin["basename"], pin)
    driver_pin = selection["input_files"]["driver"]
    require(set(driver_pin) == {"basename", "bytes", "sha256", "git_blob"} and
            driver_pin["basename"] == "task-aggregate-owner-source-r1.py" and
            Path(__file__).resolve() == (inputs_root / driver_pin["basename"]).resolve(),
            "unique staged ordinary source driver")
    _, input_records["driver"] = exact_read(inputs_root / driver_pin["basename"], driver_pin)
    source = raw_by_role["subject"].decode("ascii")
    case_raw = b"".join(raw_by_role["complete260_part" + str(i)] for i in range(5))
    require(identity(case_raw) == CASE_IDENTITY, "five original case parts concatenate exactly")
    cases = unique_json(case_raw.decode("ascii"))
    conformance = unique_json(raw_by_role["conformance"].decode("ascii"))
    require(cases["schema"] == EXPECTED_INPUT_SCHEMA and cases["case_count"] == 260 and
            cases["planned_subject_calls"] == 520 and cases["entries"] == list(EXPORTS) and
            cases["root_order"] == list(ROOT_NAMES) and len(cases["cases"]) == 260 and
            cases["expected_outcomes"] == EXPECTED_OUTCOMES,
            "complete 260-input/two-entry contract")
    require([x["ordinal"] for x in cases["cases"]] == list(range(260)) and
            len({x["id"] for x in cases["cases"]}) == 260, "complete ordered unique authority cases")
    require(conformance["schema"] == CONFORMANCE_SCHEMA and
            conformance["counts"] == {"runtime_cases": 71, "parse_refusals": 63, "total": 134} and
            len(conformance["runtime_cases"]) == 71 and len(conformance["parse_refusals"]) == 63,
            "retained and independent range-conformance fixtures")
    require(not base.exists(), "fresh source base; never overwrite an earlier attempt")
    os.umask(0o077)
    base.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    (output / "inputs.json").write_text(canonical({
        "schema": "heptakernel.task-aggregate-source-validation.actual-inputs.v1",
        "root": str(inputs_root), "files": input_records, "selection": identity(selection_raw),
        "case_identity": identity(case_raw)} ) + "\n", encoding="utf-8")
    vm_path = inputs_root / MATERIAL["vm"]["basename"]
    spec = importlib.util.spec_from_file_location("_isolated_task_aggregate_source_vm", vm_path)
    require(spec is not None and spec.loader is not None, "ordinary pinned source module")
    vm = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = vm
    exec(compile(raw_by_role["vm"], str(vm_path), "exec", dont_inherit=True), vm.__dict__)
    require(vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192 and
            vm.SOURCE_BOUNDS["active_frames"] == 4 and
            vm.SOURCE_BOUNDS["instructions_per_block"] == 64 and
            vm.SOURCE_BOUNDS["physical_parameters"] == 16 and
            vm.SOURCE_BOUNDS["public_physical_parameters"] == 6, "unchanged budgets and ABI")
    require({key: vm.SOURCE_BOUNDS[key] for key in ("bytes", "lines", "functions", "blocks_per_function")}
            == {"bytes": 131072, "lines": 4096, "functions": 32, "blocks_per_function": 96},
            "new component text inventory, not increased execution fuel")
    initial_counters = dict(vm.COUNTERS)
    program = vm.parse(source)
    task_rows, language_rows, observer_rows = [], [], []
    observed = {entry: {} for entry in EXPORTS}
    files = {name: (output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\n")
             for name in ("task-cases", "language-conformance", "observer-refusals")}

    class AggregateOwnerSourceControls(unittest.TestCase):
        def test_00_frozen_helpers_and_interface(self):
            self.assertEqual(tuple(program.functions), tuple(vm.SIGNATURES))
            self.assertEqual(len(program.functions), 24)
            self.assertEqual(program.exports, EXPORTS)
            for name, expected_sha in HELPER_SHA256.items():
                start = source.index("fn " + name + "(")
                end = source.index("\nend\n", start) + len("\nend\n")
                self.assertEqual(hashlib.sha256(source[start:end].encode("ascii")).hexdigest(), expected_sha)
            self.assertEqual(tuple(t for _, t in program.functions[EXPORTS[0]]["parameters"]), ("readbuf",))
            self.assertEqual(tuple(t for _, t in program.functions[EXPORTS[1]]["parameters"]),
                             ("readbuf", "readbuf", "mutbuf"))
            self.assertEqual(program.functions["tw_ledger_valid"]["result"], "bool")
            self.assertEqual(program.functions["tw_write"]["result"], "u32")

        def test_01_complete_260_inputs_both_public_entries(self):
            for case in cases["cases"]:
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
                        result = vm.run(program, entry, *roots)
                        delta = counter_delta(vm.COUNTERS, before_counts)
                        after = {name + "_hex": bytes(backing[i][root.offset:root.offset + root.length]).hex()
                                 for i, (name, root) in enumerate(zip(root_names, roots))}
                        for guard, full in zip(guards, backing):
                            guard["after_hex"] = bytes(full).hex()
                        record = {"ordinal": case["ordinal"], "id": case["id"], "entry": entry,
                                  "result": result, "after": after, "guards": guards, "counter_delta": delta}
                        validate_observation(program, case, record)
                        status = str(result["return"])
                        observed[entry][status] = observed[entry].get(status, 0) + 1
                        task_rows.append(record)
                        append_record(files["task-cases"], record)
            self.assertEqual(len(task_rows), 520)
            self.assertEqual(observed, EXPECTED_OUTCOMES)
            self.assertEqual(max(x["result"]["active_frames_max"] for x in task_rows), 4)

        def test_02_independent_language_runtime_cases(self):
            for case in conformance["runtime_cases"]:
                with self.subTest(id=case["id"]):
                    contract = case["contract"]
                    signatures = {x["name"]: (tuple(x["parameters"]), x["result"], tuple(x["effects"]))
                                  for x in contract["functions"]}
                    probe = vm.parse(case["source"], signatures=signatures, exports=tuple(contract["exports"]))
                    backings = [bytearray.fromhex(x["hex"]) if x["mutable"] else bytes.fromhex(x["hex"])
                                for x in case["backings"]]
                    initial = snapshot_backings(backings)
                    regions = [vm.RootView(backings[x["backing"]], x["offset"], x["length"], x["readonly"])
                               for x in case["regions"]]
                    args = [regions[x["region"]] if "region" in x else
                            (x["value"] if x["type"] == "bool" else int(x["value"]))
                            for x in case["arguments"]]
                    options = {key: case[key] for key in ("fuel", "block_fuel") if key in case}
                    before_counts = dict(vm.COUNTERS)
                    expected = case["expected"]
                    record = {"id": case["id"], "source_identity": identity(case["source"].encode("ascii"))}
                    if "error" in expected:
                        with self.assertRaisesRegex(ValueError, re.escape(expected["error"])) as caught:
                            vm.run(probe, "probe", *args, **options)
                        delta = counter_delta(vm.COUNTERS, before_counts)
                        self.assertEqual(delta, {"parses": 0, **expected["delta"]})
                        record.update({"exception": str(caught.exception), "counter_delta": delta,
                                       "failure_context_returned": False,
                                       "after_backings": snapshot_backings(backings)})
                    else:
                        result = vm.run(probe, "probe", *args, **options)
                        value = expected["return"]
                        self.assertIs(type(result["return"]), bool if value["type"] == "bool" else int)
                        self.assertEqual(result["return"], value["value"] if value["type"] == "bool" else int(value["value"]))
                        self.assertEqual((result["instructions"], result["blocks"], result["active_frames_max"]),
                                         (expected["instructions"], expected["blocks"], expected["frames"]))
                        self.assertEqual(result["memory_events"], [tuple(x) for x in expected["memory_events"]])
                        self.assertEqual(result["stores"], [tuple(x) for x in expected["stores"]])
                        self.assertEqual(result["loans_started"], expected["loans"])
                        self.assertEqual(result["loans_ended"], expected["loans"])
                        self.assertEqual(result["active_loans_final"], 0)
                        loans = [x for x in result["loan_events"] if x[0] in ("borrow.read", "borrow.read_range")]
                        if "loan_parent_ids" in expected:
                            self.assertEqual([x[2] for x in loans], expected["loan_parent_ids"])
                        if "loan_intervals" in expected:
                            self.assertEqual([list(x[3:6]) for x in loans], expected["loan_intervals"])
                        calls = sum(visits * sum(x[0] == "assign" and x[3] == "call"
                                                 for x in probe.functions[key.split(":")[0]]["blocks"]
                                                 [key.split(":")[1]]["instructions"])
                                    for key, visits in result["block_visits"].items())
                        delta = counter_delta(vm.COUNTERS, before_counts)
                        self.assertEqual(delta, {"parses": 0, "calls": 1, "returns": 1,
                            "instructions": expected["instructions"], "blocks": expected["blocks"],
                            "internal_calls": calls, "loads": sum(x[0] == "load" for x in expected["memory_events"]),
                            "stores": len(expected["stores"]), "loans_started": expected["loans"],
                            "loans_ended": expected["loans"]})
                        record.update({"result": result, "counter_delta": delta,
                                       "after_backings": snapshot_backings(backings)})
                    self.assertEqual(snapshot_backings(backings), case.get("expected_backings", initial))
                    language_rows.append(record)
                    append_record(files["language-conformance"], record)
            self.assertEqual(len(language_rows), 71)

        def test_03_independent_parser_refusals(self):
            for case in conformance["parse_refusals"]:
                with self.subTest(id=case["id"]):
                    signatures = {x["name"]: (tuple(x["parameters"]), x["result"], tuple(x["effects"]))
                                  for x in case["contract"]["functions"]}
                    before_counts = dict(vm.COUNTERS)
                    with self.assertRaisesRegex(ValueError, re.escape(case["expected_error"])) as caught:
                        vm.parse(case["source"], signatures=signatures, exports=tuple(case["contract"]["exports"]))
                    delta = counter_delta(vm.COUNTERS, before_counts)
                    self.assertEqual(delta, {key: int(key == "parses") for key in vm.COUNTERS})
                    record = {"id": case["id"], "source_identity": identity(case["source"].encode("ascii")),
                              "exception": str(caught.exception), "counter_delta": delta,
                              "subject_run": False}
                    language_rows.append(record)
                    append_record(files["language-conformance"], record)
            self.assertEqual(len(language_rows), 134)

        def test_04_strict_observer_refusals_and_counter_closure(self):
            admitted = next(x for x in task_rows if x["entry"] == EXPORTS[1] and x["result"]["return"] == 0)
            case = cases["cases"][admitted["ordinal"]]
            mutations = []
            extra_store = copy.deepcopy(admitted)
            last = extra_store["result"]["stores"][-1]
            extra_store["result"]["stores"].append(last)
            extra_store["result"]["memory_events"].append(("store", *last))
            mutations.append(("paired-idempotent-extra-store", extra_store))
            absent_load = copy.deepcopy(admitted)
            dropped = absent_load["result"]["loads"].pop()
            absent_load["result"]["memory_events"].remove(("load", dropped[1], dropped[2], dropped[3]))
            mutations.append(("paired-missing-load", absent_load))
            wrong_load = copy.deepcopy(admitted)
            for i, event in enumerate(wrong_load["result"]["memory_events"]):
                if event[0] == "load":
                    wrong_load["result"]["memory_events"][i] = (*event[:3], event[3] ^ 1)
                    break
            mutations.append(("wrong-live-load", wrong_load))
            wrong_end = copy.deepcopy(admitted)
            for i, event in enumerate(wrong_end["result"]["loan_events"]):
                if event[0] == "loan.end":
                    wrong_end["result"]["loan_events"][i] = ("loan.end", 99999, event[2])
                    break
            mutations.append(("end-nonexistent-loan", wrong_end))
            wrong_cost = copy.deepcopy(admitted)
            wrong_cost["result"]["instructions"] += 1
            mutations.append(("instruction-count-drift", wrong_cost))
            missing_end = copy.deepcopy(admitted)
            missing_end["result"]["loan_events"] = [x for x in missing_end["result"]["loan_events"]
                                                    if not (x[0] == "loan.end" and x[1] == 1)]
            mutations.append(("open-loan-at-ordinary-return", missing_end))
            root_change = copy.deepcopy(admitted)
            payload = bytearray.fromhex(root_change["after"]["authority_hex"])
            payload[0] ^= 1
            root_change["after"]["authority_hex"] = bytes(payload).hex()
            mutations.append(("readonly-root-changed", root_change))
            guard_change = copy.deepcopy(admitted)
            payload = bytearray.fromhex(guard_change["guards"][2]["after_hex"])
            payload[-1] ^= 1
            guard_change["guards"][2]["after_hex"] = bytes(payload).hex()
            mutations.append(("suffix-guard-changed", guard_change))
            wrong_load_source = copy.deepcopy(admitted)
            load = wrong_load_source["result"]["loads"][0]
            wrong_load_source["result"]["loads"][0] = ("gao_header", *load[1:])
            mutations.append(("load-function-without-load-opcode", wrong_load_source))
            wrong_loan_source = copy.deepcopy(admitted)
            wrong_loan_source["result"]["loan_events"] = [
                (*event[:-1], EXPORTS[1] + ":start") for event in wrong_loan_source["result"]["loan_events"]]
            mutations.append(("loan-block-without-loan-opcode", wrong_loan_source))
            for field, label in ((4, "wrong-root-relative-range-offset"), (5, "wrong-range-extent")):
                corrupted = copy.deepcopy(admitted)
                for i, event in enumerate(corrupted["result"]["loan_events"]):
                    if event[0] == "borrow.read_range":
                        values = list(event)
                        values[field] += 1
                        corrupted["result"]["loan_events"][i] = tuple(values)
                        break
                mutations.append((label, corrupted))
            wrong_type = copy.deepcopy(admitted)
            wrong_type["result"]["return"] = str(wrong_type["result"]["return"])
            mutations.append(("return-is-not-an-integer", wrong_type))
            for label, record in mutations:
                with self.subTest(id=label):
                    with self.assertRaises(ValueError) as caught:
                        validate_observation(program, case, record)
                    row = {"id": label, "exception": str(caught.exception), "subject_rerun": False}
                    observer_rows.append(row)
                    append_record(files["observer-refusals"], row)
            self.assertEqual(len(observer_rows), 13)
            complete_delta = counter_delta(vm.COUNTERS, initial_counters)
            summed = {key: 0 for key in vm.COUNTERS}
            for row in task_rows + language_rows:
                for key, value in row["counter_delta"].items():
                    summed[key] += value
            # Successful subject parse + each runtime fixture parse are outside
            # per-run deltas. Parser-refusal rows already include their parse.
            summed["parses"] += 1 + len(conformance["runtime_cases"])
            self.assertEqual(complete_delta, summed)
            self.assertEqual({key: complete_delta[key] for key in ("parses", "calls", "returns", "stores")},
                             {"parses": 135, "calls": 578, "returns": 554, "stores": 170308})

    test_log, inner_stdout, inner_stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr):
            outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(AggregateOwnerSourceControls))
    finally:
        for handle in files.values():
            handle.close()
    text_outputs = {"unittest.stdout.txt": inner_stdout.getvalue(),
                    "unittest.stderr.txt": inner_stderr.getvalue(), "unittest.log": test_log.getvalue()}
    for name, text in text_outputs.items():
        (output / name).write_text(text, encoding="utf-8", newline="")
    output_records = {}
    for path in sorted(output.iterdir()):
        raw = path.read_bytes()
        output_records[path.name] = {"path": str(path), "identity": identity(raw),
                                     "mode": stat.S_IMODE(path.stat().st_mode)}
    report = {
        "schema": "heptakernel.task-aggregate-source-validation.actual-report.v1",
        "status": "PASS" if outcome.wasSuccessful() else "FAIL",
        "tests_run": outcome.testsRun, "errors": len(outcome.errors), "failures": len(outcome.failures),
        "error_details": [(str(test), text) for test, text in outcome.errors],
        "failure_details": [(str(test), text) for test, text in outcome.failures],
        "source_identity": identity(raw_by_role["subject"]),
        "consumer_identity": identity(raw_by_role["vm"]),
        "selection_identity": identity(selection_raw), "complete_cases_identity": identity(case_raw),
        "original_inputs": 260, "entries": list(EXPORTS), "task_cases_returned": len(task_rows),
        "task_outcomes": observed, "language_records": len(language_rows),
        "observer_refusals": len(observer_rows),
        "counters": counter_delta(vm.COUNTERS, initial_counters),
        "bounds": {"instruction_fuel": 65536, "block_fuel": 8192, "active_frames": 4,
                   "physical_parameters": 16, "public_physical_parameters": 6,
                   "instructions_per_block": 64},
        "source_inventory_bounds": {key: vm.SOURCE_BOUNDS[key]
                                   for key in ("bytes", "lines", "functions", "blocks_per_function")},
        "files": output_records,
        "scope": "Pure SOURCE interpretation of both frozen aggregate-owner logical entries and independent language fixtures. No scheduler, selected-return installation, native code, compiler, guest, resource allocator or privileged execution.",
        "observer_scope": "Complete-root byte comparison; recorded byte-event replay; exact independent store sequence; opcode-source eligibility and constant range-site checks; loan ID/parent-child balance and count consistency. Source load order and execution order across memory and loan lists are not independently proved.",
        "failure_scope": "Aborted runs expose actual full backing bytes and global counter deltas. No returned failure context or fabricated event trace is reconstructed.",
        "physical_reclamation": "Real serialized ownership, quiescence, teardown/allocation and atomic installation remain external prerequisites, not established by the logical record or this SOURCE run.",
        "native_or_privileged_qualification": False,
    }
    (output / "report.json").write_text(canonical(report) + "\n", encoding="utf-8")
    print(canonical({"status": report["status"], "tests": report["tests_run"],
                     "task_cases": report["task_cases_returned"], "outcomes": report["task_outcomes"],
                     "report": str(output / "report.json")}))
    return 0 if outcome.wasSuccessful() else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
