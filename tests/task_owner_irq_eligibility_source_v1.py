#!/usr/bin/env python3
"""Ordinary SOURCE candidate for readonly owner IRQ eligibility.

This isolated driver is unexecuted. It preserves the frozen SOURCE VM and the
original65536/8192 fuels,4 active frames and16 physical-parameter limit. Only the
new7-function IRQ data component is parsed. All782 frozen cases are called once:
162 data-eligible statuses and620 ordinary refusals, with zero stores or loans.
The three readonly roots may alias. A u32 status is never an IRQ frame pointer.
No same-plan/gate, real capture, owner transaction or live IRQ proof is produced.
No compiler, backend, native/guest/default-runtime or process is invoked here.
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

ENTRY = "native_task_owner_irq_eligibility_v1"
BASE_NAME = "task-owner-irq-eligibility-v1-source-r1"
ROOT_NAMES = ("binding", "request", "raw")
EXPECTED_COUNTS = {
    "cases": 782,
    "ordinary_returns": 782,
    "data_eligible": 162,
    "ordinary_refusals": 620,
    "VM_calls": 782,
    "VM_returns": 782,
    "stores": 0,
    "loans_started": 0,
    "loans_ended": 0,
    "by_status": {
        "0": 162,
        "1": 13,
        "2": 5,
        "3": 7,
        "4": 46,
        "5": 5,
        "6": 305,
        "7": 161,
        "8": 4,
        "9": 4,
        "10": 16,
        "11": 54
    }
}
IRQ_BOUND = {"instructions": 8160, "blocks": 1020, "loads": 1304, "stores": 0, "active_frames": 3}
MATERIAL = {
    "subject": {
        "basename": "task-owner-irq-eligibility-v1.hepta",
        "bytes": 19773,
        "sha256": "020f59f95880142b5439a9d756b16c81af2a7f5b86247636162c998c504a83fb",
        "git_blob": "1355fe8e4ce8daeb8a868452f459ee4cbcfa2799"
    },
    "vm": {
        "basename": "aggregate-owner-source-vm.py",
        "bytes": 41198,
        "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6",
        "git_blob": "7704818d957f205892305e6d6560899382b31ce8"
    },
    "fixture": {
        "basename": "task-owner-irq-eligibility-v1-cases.json",
        "bytes": 1694725,
        "sha256": "0390106b172f895d0fc9b6565d9d2386855c50641c336f3187a4449eb78ea1cd",
        "git_blob": "310f65d3c0f751e471224b1440feeddb324141e2"
    },
    "abi": {
        "basename": "task-owner-irq-eligibility-v1-abi.json",
        "bytes": 17734,
        "sha256": "1a605cad1bd7bf0d896c4a6db1028f36c942ee20451020751ec8068c97c69a02",
        "git_blob": "53973c3f81b8c61092c85332a93b22db11d782b8"
    }
}

COMPONENT_SIGNATURES = {
    "gao_read": (("readbuf", "u64"), "u64", ("read", "trap")),
    "asr_frame_equal": (("readbuf", "readbuf", "u64"), "bool", ("read", "trap")),
    "osp_window": (("u64", "u64"), "bool", ("trap",)),
    "osp_geometry": (("readbuf",), "bool", ("read", "trap")),
    "irq_saved_words_admit": (("u64", "u64", "u64", "u64", "u64"), "u32", ("trap",)),
    "oir_request_equal": (("readbuf", "readbuf"), "bool", ("read", "trap")),
    "native_task_owner_irq_eligibility_v1": (("readbuf", "readbuf", "readbuf"), "u32", ("read", "trap")),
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


def materialize_fixture(fixture, abi):
    require(type(fixture) is dict and fixture["schema"] ==
            "heptakernel.owner-irq-eligibility-cases.v1" and
            fixture["status"] == "FINITE_REFERENCE_DATA_ONLY_SUBJECT_UNEXECUTED",
            "exact frozen IRQ data fixture")
    require(fixture["counts"] == {"cases": 782, "images": 1082, "planned_stores": 0,
            "by_status": {"0": 162, "1": 13, "2": 5, "3": 7, "4": 46, "5": 5,
                          "6": 305, "7": 161, "8": 4, "9": 4, "10": 16, "11": 54}},
            "complete frozen782 census")
    require(fixture["retained_plan_successes"] == 71 and
            fixture["retained_irq_alignment_refusals"] == 3 and
            fixture["limits"] == {"instruction_fuel": 65536, "block_fuel": 8192,
                "frames": 4, "physical_arguments": 16, "source_bytes": 131072},
            "unchanged fixture limits and original data cases")
    require(type(fixture["images"]) is dict and len(fixture["images"]) == 1082,
            "complete factored input dictionary")
    images = {}
    for key, image in fixture["images"].items():
        require(type(key) is str and type(image) is dict and
                set(image) == {"hex", "hex_text_identity", "raw_bytes"} and
                type(image["raw_bytes"]) is int and 0 <= image["raw_bytes"] <= 512,
                "bounded exact input image")
        value = decode_hex(image["hex"], image["raw_bytes"], "frozen root image")
        pinned = image["hex_text_identity"]
        require(type(pinned) is dict and set(pinned) == {"bytes", "sha256", "git_blob", "mode"} and
                pinned["mode"] == 420 and pinned["git_blob"] == key and
                identity(image["hex"].encode("ascii")) ==
                {name: pinned[name] for name in ("bytes", "sha256", "git_blob")},
                "identity of complete original ASCII hex")
        images[key] = value
    rows, seen, referenced = [], set(), set()
    census = {}
    alias_count = retained_count = 0
    for ordinal, source in enumerate(fixture["cases"]):
        require(type(source) is dict and set(source) == {"id", "input", "expected", "origin"} and
                type(source["id"]) is str and source["id"] not in seen, "unique complete fixture row")
        seen.add(source["id"])
        inputs, expected = source["input"], source["expected"]
        require(type(inputs) is dict and set(inputs) ==
                {"binding_image", "request_image", "raw_image", "layout"}, "three exact readonly inputs")
        payloads = {}
        for name in ROOT_NAMES:
            key = inputs[name + "_image"]
            require(key in images, "actual input image reference")
            referenced.add(key)
            payloads[name] = images[key]
        common = {"status_u32", "reason", "stores", "all_roots_unchanged",
                  "physical_origin_proved", "real_irq_return_ready"}
        require(type(expected) is dict and type(expected["status_u32"]) is int and
                0 <= expected["status_u32"] <= 11 and
                set(expected) == (common | ({"derived"} if expected["status_u32"] == 0 else set())) and
                type(expected["reason"]) is str and expected["stores"] == 0 and
                expected["all_roots_unchanged"] is True and
                expected["physical_origin_proved"] is False and
                expected["real_irq_return_ready"] is False, "strict expected data result")
        if expected["status_u32"] == 0:
            derived = expected["derived"]
            decimal = {"old_generation", "next_generation", "binding_epoch",
                       "target_logical_slot", "slot_cell_u64", "physical_frame_u64",
                       "physical_stack_top_u64"}
            require(type(derived) is dict and set(derived) == decimal | {"target_physical_slot"} and
                    type(derived["target_physical_slot"]) is int and
                    derived["target_physical_slot"] in (0, 1), "complete derived owner tuple")
            for name in decimal:
                require(type(derived[name]) is str and
                        re.fullmatch("0|[1-9][0-9]*", derived[name]) is not None and
                        int(derived[name]) < (1 << 64), "full native u64 decimal expectation")
            require(tuple(map(len, (payloads[name] for name in ROOT_NAMES))) == (464, 304, 160),
                    "eligible roots complete")
        layout, shared = inputs["layout"], None
        if layout is not None:
            alias_count += 1
            require(type(layout) is dict and set(layout) ==
                    {"kind", "backing_image", "views", "guards_preserved", "physical_pointer_origin"} and
                    layout["kind"] == "one-backing-readonly-subviews" and
                    layout["guards_preserved"] is True and layout["physical_pointer_origin"] is False,
                    "exact readonly-alias layout")
            key = layout["backing_image"]
            require(key in images and set(layout["views"]) == set(ROOT_NAMES),
                    "complete shared backing and three views")
            referenced.add(key)
            shared = images[key]
            for name in ROOT_NAMES:
                view = layout["views"][name]
                require(type(view) is dict and set(view) == {"offset", "length"} and
                        all(type(view[n]) is int and view[n] >= 0 for n in view) and
                        view["offset"] + view["length"] <= len(shared) and
                        view["length"] == len(payloads[name]) and
                        shared[view["offset"]:view["offset"] + view["length"]] == payloads[name],
                        "coherent complete readonly subview")
        if source["origin"].get("kind") == "frozen-owner-plan-success":
            retained_count += 1
        census[str(expected["status_u32"])] = census.get(str(expected["status_u32"]), 0) + 1
        row = dict(source)
        row["ordinal"] = ordinal
        rows.append({"row": row, "input": payloads, "layout": layout, "shared_backing": shared})
    require(len(rows) == 782 and alias_count == 7 and retained_count == 71 and
            census == fixture["counts"]["by_status"] and referenced == set(images),
            "whole fixture count, aliases, retained rows and all images")
    return rows


def readonly_closure(program):
    reachable, pending = set(), [ENTRY]
    while pending:
        name = pending.pop()
        if name in reachable:
            continue
        reachable.add(name)
        fn = program.functions[name]
        require(set(fn["effects"]).issubset({"read", "trap"}) and
                all(typ != "mutbuf" for _, typ in fn["parameters"]), "readonly reachable function")
        for block in fn["blocks"].values():
            for instruction in block["instructions"]:
                require(instruction[0] not in ("store", "copy_range", "fill_range"),
                        "no reachable memory writes")
                if instruction[0] == "assign" and instruction[3] == "call":
                    pending.append(instruction[5])
    return reachable


def observe(program, reachable, case, record):
    """Whole readonly backings, byte replay, actual-site counts and two exact comparisons."""
    row, inputs = case["row"], case["input"]
    require(type(record) is dict and set(record) ==
            {"ordinal", "id", "entry", "views", "result", "guards", "counter_delta"} and
            record["ordinal"] == row["ordinal"] and record["id"] == row["id"] and
            record["entry"] == ENTRY, "complete actual case binding")
    result = record["result"]
    fields = {"return", "active_loans_final", "instructions", "blocks", "loads", "stores",
              "memory_events", "loan_events", "block_visits", "active_frames_max",
              "loans_started", "loans_ended", "instruction_fuel", "block_fuel", "root_lengths"}
    require(type(result) is dict and set(result) == fields, "complete actual VM context")
    require(all(type(result[key]) is int and result[key] >= 0 for key in
                ("return", "active_loans_final", "instructions", "blocks", "active_frames_max",
                 "loans_started", "loans_ended", "instruction_fuel", "block_fuel")),
            "strict integer context")
    require(result["return"] == row["expected"]["status_u32"] and result["return"] < (1 << 32),
            "exact u32 data status, not a physical pointer")
    require(result["stores"] == [] and result["loan_events"] == [] and
            result["active_loans_final"] == result["loans_started"] == result["loans_ended"] == 0,
            "zero stores and no loan operations")
    require(result["root_lengths"] ==
            {str(i): len(inputs[name]) for i, name in enumerate(ROOT_NAMES)},
            "all three actual root lengths")
    require(result["instruction_fuel"] == 65536 and result["block_fuel"] == 8192 and
            1 <= result["active_frames_max"] <= IRQ_BOUND["active_frames"] and
            0 < result["instructions"] <= IRQ_BOUND["instructions"] and
            0 < result["blocks"] <= IRQ_BOUND["blocks"] and
            len(result["loads"]) <= IRQ_BOUND["loads"], "fixed fuel and independent source bounds")
    require(type(record["guards"]) is list and len(record["guards"]) == 3 and
            type(record["views"]) is list and len(record["views"]) == 3, "all complete roots and views")
    shared = case["shared_backing"] is not None
    for index, name in enumerate(ROOT_NAMES):
        guard, view = record["guards"][index], record["views"][index]
        require(type(guard) is dict and set(guard) == {"offset", "before_hex", "after_hex"} and
                type(guard["offset"]) is int and guard["offset"] >= 16, "exact complete guard")
        require(type(view) is dict and set(view) ==
                {"root", "backing_index", "offset", "length", "readonly"} and
                all(type(view[key]) is int for key in ("root", "backing_index", "offset", "length")) and
                view["root"] == index and view["readonly"] is True and
                view["length"] == len(inputs[name]) and view["offset"] == guard["offset"] and
                view["backing_index"] == (0 if shared else index), "actual readonly view provenance")
        if shared:
            prefix = bytes([0xA5]) * (16 + row["ordinal"] % 8)
            wanted = prefix + case["shared_backing"] + bytes([0xD5]) * 17
            at = len(prefix) + case["layout"]["views"][name]["offset"]
        else:
            prefix = bytes([0xA0 + index]) * (16 + (row["ordinal"] + index) % 8)
            wanted = prefix + inputs[name] + bytes([0xD0 + index]) * 17
            at = len(prefix)
        require(guard["offset"] == at and
                guard["before_hex"] == guard["after_hex"] == wanted.hex() and
                wanted[at:at + len(inputs[name])] == inputs[name],
                "whole actual backing, outside-view guards and readonly root unchanged")
    require(type(result["loads"]) is list and type(result["memory_events"]) is list and
            len(result["loads"]) == len(result["memory_events"]), "every memory event is a load")
    for load, event in zip(result["loads"], result["memory_events"]):
        require(type(load) in (tuple, list) and len(load) == 4 and
                type(load[0]) is str and load[0] in reachable and
                all(type(v) is int for v in load[1:]), "exact load tuple")
        fn, root, offset, value = load
        require(root in (0, 1, 2) and 0 <= offset < len(inputs[ROOT_NAMES[root]]) and
                value == inputs[ROOT_NAMES[root]][offset] and
                tuple(event) == ("load", root, offset, value),
                "ordered recorded byte event replay")
    expected_ir = expected_blocks = expected_calls = expected_loads = 0
    load_functions = set()
    require(type(result["block_visits"]) is dict and result["block_visits"],
            "complete actual source block visits")
    for key, visits in result["block_visits"].items():
        require(type(key) is str and key.count(":") == 1 and type(visits) is int and visits > 0,
                "exact visited block counter")
        fn, block = key.split(":")
        require(fn in reachable and block in program.functions[fn]["blocks"], "real source block")
        instructions = program.functions[fn]["blocks"][block]["instructions"]
        expected_ir += visits * len(instructions)
        expected_blocks += visits
        for instruction in instructions:
            kind = instruction[0]
            require(kind not in ("store", "copy_range", "fill_range", "loan_end"),
                    "no source writes or loan ends")
            if kind == "assign":
                op = instruction[3]
                require(op not in ("borrow.read", "borrow.read_range"), "no source loans")
                expected_calls += visits * (op == "call")
                expected_loads += visits * (op == "buffer.load")
                if op == "buffer.load":
                    load_functions.add(fn)
    require(expected_ir == result["instructions"] and expected_blocks == result["blocks"] and
            expected_loads == len(result["loads"]) and
            all(load[0] in load_functions for load in result["loads"]),
            "every visited IR, block, actual load site and byte count charged")
    status = row["expected"]["status_u32"]
    request_started = status in (0, 6, 7, 8, 9, 10, 11)
    frame_started = status in (0, 7, 8, 9, 10, 11)
    require(("oir_request_equal:start" in result["block_visits"]) == request_started and
            ("asr_frame_equal:start" in result["block_visits"]) == frame_started,
            "two comparison stages consistent with frozen refusal order")
    def comparison_prefix(left, left_at, right, right_at, length):
        for offset in range(length):
            if left[left_at + offset] != right[right_at + offset]:
                return offset + 1
        return length
    request_count = comparison_prefix(inputs["binding"], 160, inputs["request"], 0, 304) if request_started else 0
    frame_count = comparison_prefix(inputs["raw"], 0, inputs["request"], 144, 160) if frame_started else 0
    wanted_request, wanted_frame = [], []
    for offset in range(request_count):
        wanted_request.extend([
            ("oir_request_equal", 0, 160 + offset, inputs["binding"][160 + offset]),
            ("oir_request_equal", 1, offset, inputs["request"][offset])])
    for offset in range(frame_count):
        wanted_frame.extend([
            ("asr_frame_equal", 2, offset, inputs["raw"][offset]),
            ("asr_frame_equal", 1, 144 + offset, inputs["request"][144 + offset])])
    require([tuple(x) for x in result["loads"] if x[0] == "oir_request_equal"] == wanted_request and
            [tuple(x) for x in result["loads"] if x[0] == "asr_frame_equal"] == wanted_frame,
            "exact304 and160 comparison-prefix load sequences")
    delta = record["counter_delta"]
    require(type(delta) is dict and all(type(v) is int and v >= 0 for v in delta.values()) and
            delta == {"parses": 0, "calls": 1, "returns": 1, "instructions": expected_ir,
                      "blocks": expected_blocks, "internal_calls": expected_calls,
                      "loads": expected_loads, "stores": 0, "loans_started": 0, "loans_ended": 0},
            "all original global counter deltas")
    return {"ordinal": row["ordinal"], "id": row["id"], "status_u32": result["return"],
            "complete_roots_unchanged": True, "stores": 0, "ordered_load_bytes": expected_loads,
            "instructions": expected_ir, "blocks": expected_blocks, "internal_calls": expected_calls,
            "request_compare_bytes": request_count, "raw_compare_bytes": frame_count,
            "observer_passed": True, "physical_origin_attested": False,
            "real_irq_return_ready": False}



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
    vm, initial, program, cases = None, None, None, None
    first_eligible, first_shape_refusal = None, None
    attempts, negative_checks, records, handles = [], [], {}, {}
    test_log, inner_stdout, inner_stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        raw = {}
        for role, expected in MATERIAL.items():
            raw[role], records[role] = exact_read(input_dir / expected["basename"], expected)
        records["driver"] = self_record(Path(__file__))
        new_json(output / "inputs.json", {"schema":
                 "heptakernel.task-owner-irq-eligibility-source.inputs.v1", "inputs": records})
        fixture = unique_json(raw["fixture"].decode("utf-8"))
        abi = unique_json(raw["abi"].decode("utf-8"))
        cases = materialize_fixture(fixture, abi)
        require(abi["source_identity"]["git_blob"] == MATERIAL["subject"]["git_blob"] and
                abi["finite_data"]["cases"]["git_blob"] == MATERIAL["fixture"]["git_blob"] and
                abi["finite_data"]["counts"] == fixture["counts"] and
                abi["export"]["name"] == ENTRY and abi["export"]["physical_words"] == 6 and
                abi["export"]["result_type"] == "u32" and
                abi["export"]["parameters"] == [
                    {"name": "sb", "type": "readbuf", "bytes": 464},
                    {"name": "sq", "type": "readbuf", "bytes": 304},
                    {"name": "sr", "type": "readbuf", "bytes": 160}] and
                abi["export"]["effect_mask"] == 10 and
                abi["export"]["returns_frame_pointer"] is False and
                {key: abi["bounds"]["conservative_per_call"][key] for key in IRQ_BOUND} == IRQ_BOUND and
                abi["bounds"]["depths"] == {ENTRY: 3} and
                abi["source_consumer_plan"]["frozen_parent_vm"] == MATERIAL["vm"]["git_blob"],
                "complete frozen readonly IRQ ABI")
        source = raw["subject"].decode("ascii")
        stage = "load-pinned-source-interpreter"
        module_spec = importlib.util.spec_from_loader("owner_irq_eligibility_source_vm", loader=None)
        vm = importlib.util.module_from_spec(module_spec)
        exec(compile(raw["vm"], str(input_dir / MATERIAL["vm"]["basename"]), "exec",
                     dont_inherit=True), vm.__dict__)
        require(vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192 and
                vm.SOURCE_BOUNDS == {"bytes": 131072, "lines": 4096, "functions": 32,
                    "blocks_per_function": 96, "instructions_per_block": 64,
                    "typed_parameters": 16, "physical_parameters": 16,
                    "public_physical_parameters": 6, "active_frames": 4},
                "all original SOURCE capacities unchanged")
        signatures, exports = dict(COMPONENT_SIGNATURES), (ENTRY,)
        initial = dict(vm.COUNTERS)
        stage = "parse-new-pinned-subject"
        program = vm.parse(source, signatures=signatures, exports=exports)
        reachable = readonly_closure(program)
        stage = "finite-ordinary-source-calls"
        for name in ("observations", "checks"):
            handles[name] = (output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\n")

        class OwnerIrqEligibilitySourceControls(unittest.TestCase):
            def test_00_exact_component(self):
                self.assertEqual(tuple(program.functions), tuple(signatures))
                self.assertEqual(len(program.functions), 7)
                self.assertEqual(tuple(program.exports), exports)
                self.assertEqual(reachable, set(signatures))
                for name, (parameters, result, effects) in signatures.items():
                    fn = program.functions[name]
                    self.assertEqual(tuple(typ for _, typ in fn["parameters"]), parameters)
                    self.assertEqual(fn["result"], result)
                    self.assertEqual(fn["effects"], effects)
                self.assertEqual(signatures["gao_read"], vm.SIGNATURES["gao_read"])
                self.assertEqual(len(vm.SIGNATURES), 24)
                self.assertEqual(tuple(vm.EXPORTS),
                                 ("native_task_aggregate_owner_check_v1",
                                  "native_task_aggregate_rearm_plan_v1"))

            def test_01_complete_frozen_cases(self):
                nonlocal first_eligible, first_shape_refusal
                for case in cases:
                    row, payloads = case["row"], case["input"]
                    with self.subTest(id=row["id"]):
                        backing, roots, guards, views = [], [], [], []
                        shared = case["shared_backing"] is not None
                        if shared:
                            prefix = bytes([0xA5]) * (16 + row["ordinal"] % 8)
                            full = bytearray(prefix + case["shared_backing"] + bytes([0xD5]) * 17)
                            for name in ROOT_NAMES:
                                backing.append(full)
                                roots.append(vm.RootView(full,
                                    len(prefix) + case["layout"]["views"][name]["offset"],
                                    len(payloads[name]), readonly=True))
                        else:
                            for index, name in enumerate(ROOT_NAMES):
                                prefix = bytes([0xA0 + index]) * (16 + (row["ordinal"] + index) % 8)
                                full = bytearray(prefix + payloads[name] + bytes([0xD0 + index]) * 17)
                                backing.append(full)
                                roots.append(vm.RootView(full, len(prefix), len(payloads[name]), readonly=True))
                        for index, (full, root) in enumerate(zip(backing, roots)):
                            guards.append({"offset": root.offset, "before_hex": bytes(full).hex()})
                            views.append({"root": index, "backing_index": 0 if shared else index,
                                          "offset": root.offset, "length": root.length, "readonly": root.readonly})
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
                                  "views": views, "guards": guards, "counter_delta": delta}
                        if error is None:
                            record["result"] = result
                        else:
                            record["exception"] = error
                            record["failure_context_returned"] = False
                        call_ordinal = len(attempts)
                        append_record(handles["observations"], {"schema":
                            "heptakernel.task-owner-irq-eligibility-source.actual-call.v1",
                            "call_ordinal": call_ordinal, "returned": error is None, "record": record})
                        summary = {"call_ordinal": call_ordinal, "ordinal": row["ordinal"], "id": row["id"],
                                   "returned": error is None, "observer_passed": False}
                        attempts.append(summary)
                        try:
                            require(error is None, "unexpected actual exception preserved before observer")
                            check = observe(program, reachable, case, record)
                            check["call_ordinal"] = call_ordinal
                            summary.update(check)
                            append_record(handles["checks"], check)
                        except Exception as caught:
                            append_record(handles["checks"], {"call_ordinal": call_ordinal,
                                "ordinal": row["ordinal"], "id": row["id"], "observer_passed": False,
                                "type": type(caught).__name__, "message": str(caught),
                                "traceback": traceback.format_exc()})
                            raise
                        if row["expected"]["status_u32"] == 0 and first_eligible is None:
                            first_eligible = (case, copy.deepcopy(record))
                        if row["expected"]["status_u32"] == 1 and first_shape_refusal is None:
                            first_shape_refusal = (case, copy.deepcopy(record))

            def test_02_strict_observer(self):
                self.assertIsNotNone(first_eligible)
                self.assertIsNotNone(first_shape_refusal)
                case, original = first_eligible
                kinds = ("return-status", "return-pointer", "guard-byte", "readonly-view",
                         "shared-provenance", "root-length", "load-byte", "load-source",
                         "load-offset", "request-order", "raw-order", "write-event",
                         "loan-event", "fuel", "active-frames", "block-count",
                         "counter-call", "counter-bool", "extra-field", "boolean-return")
                for kind in kinds:
                    altered = copy.deepcopy(original)
                    result = altered["result"]
                    if kind == "return-status":
                        result["return"] = 1
                    elif kind == "return-pointer":
                        result["return"] = int(case["row"]["expected"]["derived"]["physical_frame_u64"])
                    elif kind == "guard-byte":
                        guard = altered["guards"][0]
                        value = bytearray.fromhex(guard["after_hex"])
                        value[0] ^= 1
                        guard["after_hex"] = value.hex()
                    elif kind == "readonly-view":
                        altered["views"][0]["readonly"] = False
                    elif kind == "shared-provenance":
                        altered["views"][0]["backing_index"] = 1
                    elif kind == "root-length":
                        result["root_lengths"]["2"] -= 1
                    elif kind == "load-byte":
                        load, event = list(result["loads"][0]), list(result["memory_events"][0])
                        load[3] ^= 1
                        event[3] ^= 1
                        result["loads"][0], result["memory_events"][0] = tuple(load), tuple(event)
                    elif kind == "load-source":
                        load = list(result["loads"][0])
                        load[0] = ENTRY
                        result["loads"][0] = tuple(load)
                    elif kind == "load-offset":
                        load, event = list(result["loads"][0]), list(result["memory_events"][0])
                        load[2] = len(case["input"][ROOT_NAMES[load[1]]])
                        event[2] = load[2]
                        result["loads"][0], result["memory_events"][0] = tuple(load), tuple(event)
                    elif kind in ("request-order", "raw-order"):
                        fn = "oir_request_equal" if kind == "request-order" else "asr_frame_equal"
                        indexes = [i for i, load in enumerate(result["loads"]) if load[0] == fn]
                        require(len(indexes) >= 2, "real complete comparison load prefix")
                        a, b = indexes[:2]
                        result["loads"][a], result["loads"][b] = result["loads"][b], result["loads"][a]
                        result["memory_events"][a], result["memory_events"][b] = (
                            result["memory_events"][b], result["memory_events"][a])
                    elif kind == "write-event":
                        result["stores"].append((0, 0, case["input"]["binding"][0]))
                        result["memory_events"].append(("store", 0, 0, case["input"]["binding"][0]))
                    elif kind == "loan-event":
                        result["loan_events"].append(("loan.end", 1, ENTRY + ":start"))
                    elif kind == "fuel":
                        result["instruction_fuel"] -= 1
                    elif kind == "active-frames":
                        result["active_frames_max"] = 4
                    elif kind == "block-count":
                        key = next(iter(result["block_visits"]))
                        result["block_visits"][key] += 1
                    elif kind == "counter-call":
                        altered["counter_delta"]["calls"] += 1
                    elif kind == "counter-bool":
                        altered["counter_delta"]["calls"] = True
                    elif kind == "extra-field":
                        result["physical_ready"] = True
                    elif kind == "boolean-return":
                        result["return"] = False
                    with self.subTest(observer_negative=kind):
                        with self.assertRaises(ValueError):
                            observe(program, reachable, case, altered)
                        negative_checks.append({"id": kind, "rejected": True,
                                                "scope": "synthetic observer mutation only"})
                case, original = first_shape_refusal
                for kind in ("shape-refusal/guard-byte", "shape-refusal/fabricated-load"):
                    altered = copy.deepcopy(original)
                    if kind.endswith("guard-byte"):
                        guard = altered["guards"][0]
                        value = bytearray.fromhex(guard["after_hex"])
                        value[0] ^= 1
                        guard["after_hex"] = value.hex()
                    else:
                        value = case["input"]["request"][0]
                        altered["result"]["loads"].append(("gao_read", 1, 0, value))
                        altered["result"]["memory_events"].append(("load", 1, 0, value))
                    with self.subTest(observer_negative=kind):
                        with self.assertRaises(ValueError):
                            observe(program, reachable, case, altered)
                        negative_checks.append({"id": kind, "rejected": True,
                                                "scope": "synthetic observer mutation only"})
                self.assertEqual(len(attempts), 782)
                self.assertTrue(all(x["returned"] and x["observer_passed"] for x in attempts))
                self.assertEqual(len(negative_checks), 22)
                actual_statuses = {}
                for item in attempts:
                    key = str(item["status_u32"])
                    actual_statuses[key] = actual_statuses.get(key, 0) + 1
                self.assertEqual(actual_statuses, fixture["counts"]["by_status"])
                total = counter_delta(vm.COUNTERS, initial)
                self.assertEqual({key: total[key] for key in
                                  ("parses", "calls", "returns", "stores", "loans_started", "loans_ended")},
                                 {"parses": 1, "calls": 782, "returns": 782, "stores": 0,
                                  "loans_started": 0, "loans_ended": 0})
                self.assertEqual(total["instructions"], sum(x["instructions"] for x in attempts))
                self.assertEqual(total["blocks"], sum(x["blocks"] for x in attempts))
                self.assertEqual(total["internal_calls"], sum(x["internal_calls"] for x in attempts))
                self.assertEqual(total["loads"], sum(x["ordered_load_bytes"] for x in attempts))

        with contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr):
            outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(OwnerIrqEligibilitySourceControls))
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
    actual_statuses = {}
    for item in attempts:
        if type(item.get("status_u32")) is int:
            key = str(item["status_u32"])
            actual_statuses[key] = actual_statuses.get(key, 0) + 1
    passed = (fatal is None and outcome is not None and outcome.wasSuccessful() and
              outcome.testsRun == 3 and len(attempts) == 782 and
              all(x["returned"] and x["observer_passed"] for x in attempts) and
              actual_statuses == EXPECTED_COUNTS["by_status"] and len(negative_checks) == 22)
    report = {
        "schema": "heptakernel.task-owner-irq-eligibility-source.actual-report.v1",
        "status": "PASS" if passed else "FAIL", "last_stage": stage, "fatal_error": fatal,
        "tests_run": outcome.testsRun if outcome is not None else 0,
        "errors": len(outcome.errors) if outcome is not None else 0,
        "failures": len(outcome.failures) if outcome is not None else 0,
        "error_details": [(str(test), value) for test, value in outcome.errors] if outcome is not None else [],
        "failure_details": [(str(test), value) for test, value in outcome.failures] if outcome else [],
        "inputs": records, "expected_counts": EXPECTED_COUNTS,
        "actual_attempts": len(attempts), "actual_returns": sum(x["returned"] for x in attempts),
        "observer_passes": sum(x["observer_passed"] for x in attempts),
        "actual_by_status": actual_statuses,
        "attempt_summaries": attempts, "synthetic_observer_rejections": negative_checks,
        "counters": counter_delta(vm.COUNTERS, initial) if vm is not None and initial is not None else None,
        "bounds": {"instructions": 65536, "blocks": 8192, "active_frames": 4,
                   "component_bytes": 131072, "component_lines": 4096,
                   "component_functions": 32, "blocks_per_function": 96,
                   "instructions_per_block": 64, "physical_parameters": 16,
                   "public_physical_parameters": 6},
        "static_IRQ_bound": IRQ_BOUND, "files": files,
        "scope": "782 frozen three-readonly-root IRQ eligibility data calls. Zero stores and loans throughout. The u32 return is data status only. This campaign does not call the separate owner plan, gate, any physical owner or IRQ terminal.",
        "observer_scope": "Complete physical backings and views, outside-view guards, all recorded readonly byte events, actual source-site aggregate counts, full-u32 status, exact304 B/Q and160 raw/Q comparison-prefix sequences. The complete preflight source-load order is not independently reconstructed.",
        "failure_scope": "Every actual invocation is recorded before observation. Any exception retains original type/module/message/traceback, backings and counters without a fabricated context. All782 cases require ordinary returns. Any actual exception or observer failure makes the campaign FAIL; no retry or output overwrite.",
        "same_plan_gate_precondition_proved": False, "physical_origin_attested": False,
        "owner_transaction_proved": False, "IRQ_live_state_proved": False,
        "real_irq_return_ready": False, "native_or_guest_qualification": False,
        "default_runtime_integrated": False}
    new_json(output / "report.json", report)
    print(canonical({"status": report["status"], "tests": report["tests_run"],
                     "attempts": report["actual_attempts"], "returns": report["actual_returns"],
                     "observer_passes": report["observer_passes"],
                     "report": str(output / "report.json")}))
    return 0 if passed else 1



if __name__ == "__main__":
    raise SystemExit(main())
