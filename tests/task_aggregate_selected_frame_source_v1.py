#!/usr/bin/env python3
"""Ordinary SOURCE candidate for the versioned aggregate selected-frame gate.

This new isolated file has not been executed. It loads the original frozen
aggregate SOURCE VM with an explicit 26-function contract, within its unchanged
text, opcode, 65536-instruction, 8192-block and four-frame limits. Only the new
readonly gate is called. No original260 or supplemental34 campaign is rerun.
No compiler, native/guest code, hardware switching, TLS installation or owner
publication is invoked. All output paths are create-only.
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

ENTRY = "native_task_aggregate_selected_frame_v1"
BASE_NAME = "task-aggregate-selected-frame-v1-source-r1"
ROOT_NAMES = ("authority", "request")
EXPECTED_COUNTS = {"cases": 462, "frame_addresses": 45, "refusals": 417}
GATE_BOUND = {"instructions": 27106, "blocks": 1267, "loads": 3536, "stores": 0}
MATERIAL = {
    "subject": {
        "basename": "task-aggregate-selected-frame-v1.hepta",
        "bytes": 129264,
        "sha256": "52b14dd89b08039fe4eb58f2ac1d7a911c6ae33e2bfd42f6f50ade68bdc53673",
        "git_blob": "fa219016c21c981d020a7c20e587512825ff8759"
    },
    "vm": {
        "basename": "aggregate-owner-source-vm.py",
        "bytes": 41198,
        "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6",
        "git_blob": "7704818d957f205892305e6d6560899382b31ce8"
    },
    "fixture": {
        "basename": "task-aggregate-selected-frame-v1-cases.json",
        "bytes": 551314,
        "sha256": "7bb2ce059eb0dc359cb96035ec0a9294bb75872e1ee787ed6c7e73c441a6f0bf",
        "git_blob": "8a579b8bc31262e71c8b894aba477f1ec07b4b22"
    },
    "abi": {
        "basename": "task-aggregate-selected-frame-v1-abi.json",
        "bytes": 11812,
        "sha256": "56c510ec20c9605d43a874fa04551cd48d5e0d4bde0b8964222941cbdcf19230",
        "git_blob": "897bf3579184f9bf4f312b6ef6e2a84242b2263c"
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


def materialize_fixture(fixture):
    require(type(fixture) is dict and fixture["schema"] ==
            "heptakernel.task-aggregate-selected-frame-cases.v1", "exact fixture schema")
    require(fixture["counts"] == {"cases": 462, "planned_gate_calls": 462,
            "frame_addresses": 45, "refusals": 417, "logical_stores": 0},
            "frozen finite case count")
    rows, ids = [], set()
    for ordinal, row in enumerate(fixture["cases"]):
        require(type(row) is dict and row["ordinal"] == ordinal and
                type(row["id"]) is str and row["id"] not in ids, "complete ordered unique case")
        ids.add(row["id"])
        roots, original = {}, {}
        for name in ROOT_NAMES:
            initial = fixture["templates"][row["template"]][name + "_hex"]
            original[name] = decode_hex(initial, len(initial) // 2, name + " template")
            size = row["lengths"][name]
            require(type(size) is int and 0 <= size <= 1961, "bounded complete fixture root")
            roots[name] = bytearray(size)
            roots[name][:min(size, len(original[name]))] = original[name][:size]
        for edit in row["edits"]:
            require(set(edit) == {"root", "offset", "before_hex", "after_hex"} and
                    edit["root"] in ROOT_NAMES and type(edit["offset"]) is int,
                    "literal root edit")
            root, offset = edit["root"], edit["offset"]
            before = decode_hex(edit["before_hex"], len(edit["before_hex"]) // 2, "before edit")
            after = decode_hex(edit["after_hex"], len(edit["after_hex"]) // 2, "after edit")
            require(0 <= offset <= len(roots[root]) and len(after) <= len(roots[root]) - offset and
                    original[root][offset:offset + len(before)] == before, "whole before literal")
            roots[root][offset:offset + len(after)] = after
        for name in ROOT_NAMES:
            require(identity(bytes(roots[name])) ==
                    {key: row["input_identity"][name][key] for key in ("bytes", "sha256", "git_blob")},
                    "entire materialized input identity")
        expected = row["expected"]
        require(type(expected) is dict and set(expected) ==
                {"return_u64", "kind", "reason", "stores", "roots_unchanged"} and
                type(expected["return_u64"]) is str and
                re.fullmatch("[0-9]+", expected["return_u64"]) is not None and
                0 <= int(expected["return_u64"]) < (1 << 64) and
                expected["kind"] in ("FRAME_ADDRESS", "REFUSE") and
                type(expected["stores"]) is int and expected["stores"] == 0 and
                expected["roots_unchanged"] is True, "complete independent expected result")
        if "shared_backing" in row:
            require(set(row["shared_backing"]) == {"request_authority_offset"} and
                    type(row["shared_backing"]["request_authority_offset"]) is int,
                    "explicit readonly alias layout")
            offset = row["shared_backing"]["request_authority_offset"]
            require(0 <= offset <= len(roots["authority"]) and
                    bytes(roots["authority"][offset:offset + len(roots["request"])]) ==
                    bytes(roots["request"]), "complete aliased bytes")
        rows.append({"row": row, "input": {key: bytes(value) for key, value in roots.items()}})
    require(len(rows) == 462, "all frozen rows present")
    require(sum(x["row"]["expected"]["kind"] == "FRAME_ADDRESS" for x in rows) == 45 and
            sum(x["row"]["expected"]["kind"] == "REFUSE" for x in rows) == 417,
            "complete finite outcome census")
    return rows


def readonly_closure(program):
    reachable, pending = set(), [ENTRY]
    while pending:
        name = pending.pop()
        if name in reachable:
            continue
        reachable.add(name)
        fn = program.functions[name]
        require(fn["effects"] == ("read", "trap") and
                all(typ != "mutbuf" for _, typ in fn["parameters"]), "readonly reachable function")
        for block in fn["blocks"].values():
            for instruction in block["instructions"]:
                require(instruction[0] not in ("store", "copy_range", "fill_range"),
                        "no reachable memory writes")
                if instruction[0] == "assign" and instruction[3] == "call":
                    pending.append(instruction[5])
    return reachable


def observe(program, reachable, case, record):
    """Exact bytes, guards, returned context and actual-block charge accounting."""
    row, inputs = case["row"], case["input"]
    require(set(record) == {"ordinal", "id", "entry", "result", "guards", "counter_delta"} and
            record["ordinal"] == row["ordinal"] and record["id"] == row["id"] and
            record["entry"] == ENTRY, "complete actual case binding")
    result = record["result"]
    fields = {"return", "active_loans_final", "instructions", "blocks", "loads", "stores",
              "memory_events", "loan_events", "block_visits", "active_frames_max",
              "loans_started", "loans_ended", "instruction_fuel", "block_fuel", "root_lengths"}
    require(type(result) is dict and set(result) == fields, "complete ordinary VM result")
    require(all(type(result[key]) is int and result[key] >= 0 for key in
                ("return", "active_loans_final", "instructions", "blocks", "active_frames_max",
                 "loans_started", "loans_ended", "instruction_fuel", "block_fuel")),
            "exact ordinary numeric fields")
    require(str(result["return"]) == row["expected"]["return_u64"] and
            result["return"] < (1 << 64), "full u64 gate return")
    require(result["stores"] == [] and result["root_lengths"] ==
            {"0": len(inputs["authority"]), "1": len(inputs["request"])},
            "zero stores and exact root lengths")
    require(result["instruction_fuel"] == 65536 and result["block_fuel"] == 8192 and
            1 <= result["active_frames_max"] <= 4 and
            0 < result["instructions"] <= GATE_BOUND["instructions"] and
            0 < result["blocks"] <= GATE_BOUND["blocks"] and
            len(result["loads"]) <= GATE_BOUND["loads"], "unchanged fuel and proved gate bounds")
    require(type(record["guards"]) is list and len(record["guards"]) == 2,
            "complete two-root guards")
    for index, guard in enumerate(record["guards"]):
        require(type(guard) is dict and set(guard) == {"offset", "before_hex", "after_hex"} and
                type(guard["offset"]) is int and guard["offset"] >= 0, "complete guard fields")
        before = bytes.fromhex(guard["before_hex"])
        after = bytes.fromhex(guard["after_hex"])
        offset = guard["offset"]
        require(before == after and before[offset:offset + len(inputs[ROOT_NAMES[index]])] ==
                inputs[ROOT_NAMES[index]] and offset >= 16 and
                len(before) - offset - len(inputs[ROOT_NAMES[index]]) >= 17,
                "every byte of complete shared or separate backing unchanged")
    require(type(result["loads"]) is list and type(result["memory_events"]) is list and
            len(result["loads"]) == len(result["memory_events"]), "all recorded accesses are loads")
    for load, event in zip(result["loads"], result["memory_events"]):
        require(type(load) in (tuple, list) and len(load) == 4 and type(load[0]) is str and
                load[0] in reachable and all(type(v) is int for v in load[1:]),
                "typed visited load source")
        fn, root, offset, byte = load
        require(root in (0, 1) and 0 <= offset < len(inputs[ROOT_NAMES[root]]) and
                0 <= byte <= 255 and byte == inputs[ROOT_NAMES[root]][offset] and
                tuple(event) == ("load", root, offset, byte),
                "complete ordered readonly byte observation")

    expected_ir = expected_blocks = expected_calls = expected_loads = 0
    expected_borrows = expected_ends = 0
    load_functions = set()
    require(type(result["block_visits"]) is dict and result["block_visits"],
            "complete actual block visits")
    for key, visits in result["block_visits"].items():
        require(type(key) is str and key.count(":") == 1 and type(visits) is int and visits > 0,
                "exact positive actual block visits")
        fn, block = key.split(":")
        require(fn in reachable and block in program.functions[fn]["blocks"], "known readonly block")
        instructions = program.functions[fn]["blocks"][block]["instructions"]
        expected_ir += visits * len(instructions)
        expected_blocks += visits
        for instruction in instructions:
            kind = instruction[0]
            require(kind not in ("store", "copy_range", "fill_range"), "visited readonly opcode")
            if kind == "assign":
                op = instruction[3]
                expected_calls += visits * (op == "call")
                expected_loads += visits * (op == "buffer.load")
                expected_borrows += visits * (op == "borrow.read_range")
                if op == "buffer.load":
                    load_functions.add(fn)
                if op == "borrow.read_range":
                    require(fn == ENTRY and block == "ledger", "one canonical ledger loan site")
            elif kind == "loan_end":
                expected_ends += visits
                require(fn == ENTRY and block == "ledger", "same canonical loan end site")
    require(expected_ir == result["instructions"] and expected_blocks == result["blocks"] and
            expected_loads == len(result["loads"]) and
            all(x[0] in load_functions for x in result["loads"]),
            "every actual instruction, terminal and byte load charged")
    require(expected_borrows in (0, 1) and expected_ends == expected_borrows and
            result["loans_started"] == result["loans_ended"] == expected_borrows and
            result["active_loans_final"] == 0, "complete ordinary loan closure")
    wanted_loans = [] if expected_borrows == 0 else [
        ("borrow.read_range", 1, None, 0, 640, 128, ENTRY + ":ledger"),
        ("loan.end", 1, ENTRY + ":ledger")]
    require(type(result["loan_events"]) is list and
            [tuple(x) for x in result["loan_events"]] == wanted_loans,
            "exact ledger range and ordered loan events")
    frame_loads = [tuple(x) for x in result["loads"] if x[0] == "asr_frame_equal"]
    reason = row["expected"]["reason"]
    count = 160 if row["expected"]["kind"] == "FRAME_ADDRESS" else (
        int(reason.rsplit("-", 1)[1]) + 1 if reason.startswith("stale-frame-byte-") else 0)
    frame_offset = 320 if int.from_bytes(inputs["authority"][24:32], "little") == 0 else 480
    wanted_frame = []
    for offset in range(count):
        wanted_frame.extend([
            ("asr_frame_equal", 0, frame_offset + offset, inputs["authority"][frame_offset + offset]),
            ("asr_frame_equal", 1, 144 + offset, inputs["request"][144 + offset])])
    require(frame_loads == wanted_frame, "exact complete frame comparison prefix")
    delta = record["counter_delta"]
    require(type(delta) is dict and all(type(v) is int and v >= 0 for v in delta.values()) and
            delta == {"parses": 0, "calls": 1, "returns": 1, "instructions": expected_ir,
                      "blocks": expected_blocks, "internal_calls": expected_calls,
                      "loads": expected_loads, "stores": 0,
                      "loans_started": expected_borrows, "loans_ended": expected_ends},
            "all original global counter deltas")
    return {"ordinal": row["ordinal"], "id": row["id"], "return_u64": str(result["return"]),
            "kind": row["expected"]["kind"], "complete_roots_unchanged": True,
            "stores": 0, "ordered_load_bytes": expected_loads,
            "instructions": expected_ir, "blocks": expected_blocks,
            "observer_passed": True}


def self_record(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            stat.S_IMODE(before.st_mode) == 0o600, "ordinary single-link 0600 driver")
    with path.open("rb") as handle:
        require(stat_fields(before) == stat_fields(os.fstat(handle.fileno())), "driver descriptor before")
        raw = handle.read()
        descriptor_after = os.fstat(handle.fileno())
    after = path.lstat()
    require(stat_fields(before) == stat_fields(descriptor_after) == stat_fields(after),
            "whole driver unchanged during capture")
    return {"path": str(path), "identity": identity(raw), "before": stat_fields(before),
            "after": stat_fields(after), "complete": True,
            "identity_source": "actual self-read; root dispatch must bind the frozen full driver"}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    require(len(argv) == 2, "usage: driver.py INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY")
    input_dir, output = Path(argv[0]), Path(argv[1])
    require(input_dir.is_absolute() and input_dir.is_dir() and not input_dir.is_symlink(),
            "existing absolute source directory")
    require(output.is_absolute() and output.name == BASE_NAME and
            output.parent.is_dir() and not output.parent.is_symlink() and
            not output.exists() and not output.is_symlink(), "new fixed-name output directory")
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    stage, fatal, outcome = "read-pinned-inputs", None, None
    vm, initial, program, cases, first_success = None, None, None, None, None
    attempts, negative_checks, records, handles = [], [], {}, {}
    test_log, inner_stdout, inner_stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        raw = {}
        for role, expected in MATERIAL.items():
            raw[role], records[role] = exact_read(input_dir / expected["basename"], expected)
        records["driver"] = self_record(Path(__file__))
        new_json(output / "inputs.json", {"schema":
                 "heptakernel.task-aggregate-selected-frame-source.inputs.v1", "inputs": records})
        fixture = unique_json(raw["fixture"].decode("utf-8"))
        abi = unique_json(raw["abi"].decode("utf-8"))
        cases = materialize_fixture(fixture)
        require(abi["source"]["identity"]["git_blob"] == MATERIAL["subject"]["git_blob"] and
                abi["ordinary_source"]["fixture"]["git_blob"] == MATERIAL["fixture"]["git_blob"] and
                abi["ordinary_source"]["planned_calls"] == 462 and
                abi["bounds"]["new_gate_static_upper_bound"] ==
                {**GATE_BOUND, "active_frames": 4}, "complete frozen ABI consumers")
        source = raw["subject"].decode("ascii")
        stage = "load-pinned-source-interpreter"
        module_spec = importlib.util.spec_from_loader("aggregate_selected_frame_source_vm", loader=None)
        vm = importlib.util.module_from_spec(module_spec)
        # Executes only the pinned ordinary Python SOURCE interpreter when root
        # later authorizes this new campaign. No compiler/backend is imported.
        exec(compile(raw["vm"], str(input_dir / MATERIAL["vm"]["basename"]), "exec",
                     dont_inherit=True), vm.__dict__)
        require(vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192 and
                vm.SOURCE_BOUNDS == {"bytes": 131072, "lines": 4096, "functions": 32,
                    "blocks_per_function": 96, "instructions_per_block": 64,
                    "typed_parameters": 16, "physical_parameters": 16,
                    "public_physical_parameters": 6, "active_frames": 4},
                "all original SOURCE capacities unchanged")
        signatures = dict(vm.SIGNATURES)
        signatures[ENTRY] = (("readbuf", "readbuf"), "u64", ("read", "trap"))
        signatures["asr_frame_equal"] = (("readbuf", "readbuf", "u64"), "bool", ("read", "trap"))
        exports = tuple(vm.EXPORTS) + (ENTRY,)
        initial = dict(vm.COUNTERS)
        stage = "parse-new-pinned-subject"
        program = vm.parse(source, signatures=signatures, exports=exports)
        reachable = readonly_closure(program)
        stage = "finite-ordinary-source-calls"
        for name in ("observations", "checks"):
            handles[name] = (output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\n")

        class SelectedFrameSourceControls(unittest.TestCase):
            def test_00_exact_component(self):
                self.assertEqual(tuple(program.functions), tuple(signatures))
                self.assertEqual(len(program.functions), 26)
                self.assertEqual(tuple(program.exports), exports)
                self.assertEqual(tuple(typ for _, typ in program.functions[ENTRY]["parameters"]),
                                 ("readbuf", "readbuf"))
                self.assertEqual(program.functions[ENTRY]["effects"], ("read", "trap"))
                self.assertEqual(set(vm.SIGNATURES), set(signatures) - {ENTRY, "asr_frame_equal"})
                self.assertEqual(len(vm.SIGNATURES), 24)

            def test_01_complete_frozen_cases(self):
                nonlocal first_success
                for case in cases:
                    row, payloads = case["row"], case["input"]
                    with self.subTest(id=row["id"]):
                        backing, roots, guards = [], [], []
                        if "shared_backing" in row:
                            prefix = bytes([0xA5]) * (16 + row["ordinal"] % 8)
                            shared = bytearray(prefix + payloads["authority"] + bytes([0xD5]) * 17)
                            offsets = [len(prefix), len(prefix) +
                                       row["shared_backing"]["request_authority_offset"]]
                            for index, name in enumerate(ROOT_NAMES):
                                backing.append(shared)
                                roots.append(vm.RootView(shared, offsets[index], len(payloads[name]),
                                                         readonly=True))
                        else:
                            for index, name in enumerate(ROOT_NAMES):
                                prefix = bytes([0xA0 + index]) * (16 + (row["ordinal"] + index) % 8)
                                full = bytearray(prefix + payloads[name] + bytes([0xD0 + index]) * 17)
                                backing.append(full)
                                roots.append(vm.RootView(full, len(prefix), len(payloads[name]),
                                                         readonly=True))
                        for index, full in enumerate(backing):
                            guards.append({"offset": roots[index].offset, "before_hex": bytes(full).hex()})
                        before_counts = dict(vm.COUNTERS)
                        result, error = None, None
                        try:
                            result = vm.run(program, ENTRY, *roots)
                        except Exception as caught:
                            error = {"type": type(caught).__name__, "module": type(caught).__module__,
                                     "message": str(caught), "traceback": traceback.format_exc()}
                        delta = counter_delta(vm.COUNTERS, before_counts)
                        for guard, full in zip(guards, backing):
                            guard["after_hex"] = bytes(full).hex()
                        record = {"ordinal": row["ordinal"], "id": row["id"], "entry": ENTRY,
                                  "guards": guards, "counter_delta": delta}
                        if error is None:
                            record["result"] = result
                        else:
                            record["exception"] = error
                            record["failure_context_returned"] = False
                        envelope = {"schema":
                                    "heptakernel.task-aggregate-selected-frame-source.actual-call.v1",
                                    "call_ordinal": row["ordinal"], "returned": error is None,
                                    "record": record}
                        append_record(handles["observations"], envelope)
                        summary = {"ordinal": row["ordinal"], "id": row["id"],
                                   "returned": error is None, "observer_passed": False}
                        attempts.append(summary)
                        try:
                            require(error is None, "unexpected interpreter exception retained")
                            check = observe(program, reachable, case, record)
                            summary.update(check)
                            if first_success is None and row["expected"]["kind"] == "FRAME_ADDRESS":
                                first_success = (case, copy.deepcopy(record))
                        except Exception as caught:
                            check = {"ordinal": row["ordinal"], "id": row["id"],
                                     "observer_passed": False, "error": {
                                         "type": type(caught).__name__, "message": str(caught),
                                         "traceback": traceback.format_exc()}}
                            append_record(handles["checks"], check)
                            self.fail(canonical(check["error"]))
                        else:
                            append_record(handles["checks"], check)

            def test_02_observer_rejections_and_census(self):
                self.assertIsNotNone(first_success)
                case, original = first_success
                for kind in ("return", "store", "load-byte", "guard", "instruction-charge",
                             "loan-end", "root-length", "block-charge"):
                    altered = copy.deepcopy(original)
                    result = altered["result"]
                    if kind == "return":
                        result["return"] ^= 1
                    elif kind == "store":
                        result["stores"].append((0, 0, 0))
                    elif kind == "load-byte":
                        changed = list(result["memory_events"][0])
                        changed[3] ^= 1
                        result["memory_events"][0] = tuple(changed)
                    elif kind == "guard":
                        value = bytearray.fromhex(altered["guards"][0]["after_hex"])
                        value[0] ^= 1
                        altered["guards"][0]["after_hex"] = bytes(value).hex()
                    elif kind == "instruction-charge":
                        result["instructions"] += 1
                    elif kind == "loan-end":
                        result["loan_events"].pop()
                    elif kind == "root-length":
                        result["root_lengths"]["1"] -= 1
                    elif kind == "block-charge":
                        first = next(iter(result["block_visits"]))
                        result["block_visits"][first] += 1
                    with self.subTest(observer_negative=kind):
                        with self.assertRaises(ValueError):
                            observe(program, reachable, case, altered)
                        negative_checks.append({"id": kind, "rejected": True,
                                                "scope": "synthetic observer mutation only"})
                self.assertEqual(len(attempts), 462)
                self.assertTrue(all(x["returned"] and x["observer_passed"] for x in attempts))
                self.assertEqual(sum(x["kind"] == "FRAME_ADDRESS" for x in attempts), 45)
                self.assertEqual(sum(x["kind"] == "REFUSE" for x in attempts), 417)
                total = counter_delta(vm.COUNTERS, initial)
                self.assertEqual({key: total[key] for key in ("parses", "calls", "returns", "stores")},
                                 {"parses": 1, "calls": 462, "returns": 462, "stores": 0})
                self.assertEqual(total["instructions"], sum(x["instructions"] for x in attempts))
                self.assertEqual(total["blocks"], sum(x["blocks"] for x in attempts))
                self.assertEqual(total["loads"], sum(x["ordered_load_bytes"] for x in attempts))

        with contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr):
            outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(SelectedFrameSourceControls))
        stage = "ordinary-source-completed"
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
    files = {}
    for path in sorted(output.iterdir()):
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                stat.S_IMODE(before.st_mode) == 0o600, "complete single-link 0600 output")
        raw = path.read_bytes()
        after = path.lstat()
        require(stat_fields(before) == stat_fields(after), "complete output unchanged during digest")
        files[path.name] = {"path": str(path), "identity": identity(raw), "mode": 384,
                            "before": stat_fields(before), "after": stat_fields(after),
                            "rows": raw.count(b"\n") if path.suffix == ".jsonl" else None}
    passed = (fatal is None and outcome is not None and outcome.wasSuccessful() and
              outcome.testsRun == 3 and len(attempts) == 462 and
              all(x["returned"] and x["observer_passed"] for x in attempts) and
              len(negative_checks) == 8)
    report = {
        "schema": "heptakernel.task-aggregate-selected-frame-source.actual-report.v1",
        "status": "PASS" if passed else "FAIL", "last_stage": stage, "fatal_error": fatal,
        "tests_run": outcome.testsRun if outcome is not None else 0,
        "errors": len(outcome.errors) if outcome is not None else 0,
        "failures": len(outcome.failures) if outcome is not None else 0,
        "error_details": [(str(test), value) for test, value in outcome.errors] if outcome is not None else [],
        "failure_details": [(str(test), value) for test, value in outcome.failures] if outcome else [],
        "inputs": records, "expected_counts": EXPECTED_COUNTS,
        "actual_attempts": len(attempts),
        "actual_returns": sum(x["returned"] for x in attempts),
        "observer_passes": sum(x["observer_passed"] for x in attempts),
        "attempt_summaries": attempts, "synthetic_observer_rejections": negative_checks,
        "counters": counter_delta(vm.COUNTERS, initial) if vm is not None and initial is not None else None,
        "bounds": {"instructions": 65536, "blocks": 8192, "active_frames": 4,
                   "component_bytes": 131072, "component_lines": 4096,
                   "component_functions": 32, "blocks_per_function": 96,
                   "instructions_per_block": 64, "physical_parameters": 16,
                   "public_physical_parameters": 6},
        "static_gate_bound": GATE_BOUND, "files": files,
        "scope": "462 fixed cases through the one new readonly selected-frame gate. All old HIA functions are parsed as immutable dependencies; the old260 and supplemental34 campaigns are unchanged and not rerun.",
        "observer_scope": "Complete roots and external guards, exact full-u64 result, zero writes, every recorded load byte, complete selected-frame comparison prefix, actual-block instruction/load/call counts, one fixed ledger loan and balanced ordinary return. Ordering across separate memory/loan lists and complete preflight source-load order are not independently reconstructed.",
        "failure_scope": "Unexpected exceptions retain real backings/counters/traceback without fabricating a returned context. A partial or failed run remains FAIL; no retry or output overwrite.",
        "physical_origin_attested": False, "hardware_tls_installed": False,
        "native_or_guest_qualification": False, "default_runtime_integrated": False}
    new_json(output / "report.json", report)
    print(canonical({"status": report["status"], "tests": report["tests_run"],
                     "attempts": report["actual_attempts"], "returns": report["actual_returns"],
                     "observer_passes": report["observer_passes"],
                     "report": str(output / "report.json")}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
