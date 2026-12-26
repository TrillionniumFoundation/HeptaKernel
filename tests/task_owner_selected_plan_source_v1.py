#!/usr/bin/env python3
"""Ordinary SOURCE candidate for the versioned owner-selected data plan.

This isolated candidate has not been executed. The frozen26-function subject and
unchanged aggregate SOURCE VM retain65536 instructions,8192 blocks and4 frames.
All338 frozen cases are retained:333 ordinary plan returns and5 actual pre-entry
argument refusals. Each of71 successes receives a separate gate entry call.
The plan return is a numeric physical-frame candidate; the gate return is the
logical aggregate-frame address. Neither result proves any physical transition.
No compiler, native/guest code, default runtime or owner publication is invoked.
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
CONSTRUCTOR = "native_task_aggregate_selected_request_v1"
PLAN = "native_task_owner_selected_plan_v1"
BASE_NAME = "task-owner-selected-plan-v1-source-r1"
ROOT_NAMES = ("authority", "request")
PLAN_ROOT_NAMES = ("authority", "binding", "output")
EXPECTED_COUNTS = {"cases": 338, "plan_returns": 333, "argument_refusals": 5,
                   "plans_ready": 71, "ordinary_refusals": 262,
                   "gate_postcondition_calls": 71, "VM_calls": 404, "VM_returns": 404,
                   "actual_attempts": 409, "stores": 21584}
GATE_BOUND = {"instructions": 27106, "blocks": 1267, "loads": 3536, "stores": 0}
PLAN_BOUND = {"instructions": 32917, "blocks": 1728, "loads": 4200, "stores": 304}
REMOVED_SIGNATURES = ("native_task_aggregate_owner_check_v1",
                     "native_task_aggregate_rearm_plan_v1", "gao_new_frame",
                     "gao_request_tail", "tr_rearm_check")
MATERIAL = {
    "subject": {
        "basename": "task-owner-selected-plan-v1.hepta",
        "bytes": 129820,
        "sha256": "79e76a22eed19a51afc67d8ee67410c0f78aad9a910a8296151df681d2c3bf7d",
        "git_blob": "6f56daa113db592d98b91c9c7f231cd2f74d6fdb"
    },
    "vm": {
        "basename": "aggregate-owner-source-vm.py",
        "bytes": 41198,
        "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6",
        "git_blob": "7704818d957f205892305e6d6560899382b31ce8"
    },
    "fixture": {
        "basename": "task-owner-selected-plan-v1-cases.json",
        "bytes": 1375202,
        "sha256": "28e27ff6c2d278d8b0efb0d3b319dacba5f7d34443b9b1ebf23100580a042e47",
        "git_blob": "ce01b45adefa8fa152535238cdde83d8309fc822"
    },
    "abi": {
        "basename": "task-owner-selected-plan-v1-abi.json",
        "bytes": 16191,
        "sha256": "0d09ad3a93dbc91e50a920508ed1326a9ac65512319e2d026037a2eeceb28cc6",
        "git_blob": "777e2ebde728dbf5ac8c202004c4c65090555d00"
    }
}

COMPONENT_SIGNATURES = {
    "gao_header": (("readbuf",), "bool", ("read", "trap")),
    "gao_config": (("readbuf",), "bool", ("read", "trap")),
    "gao_parent_frame": (("readbuf",), "bool", ("read", "trap")),
    "gao_child_frame": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_normal": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_child_exit": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_parent_exit": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_published": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_halt": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase": (("readbuf",), "bool", ("read", "trap")),
    "gao_resources": (("readbuf",), "bool", ("read", "trap")),
    "gao_parent_owner": (("readbuf",), "bool", ("read", "trap")),
    "gao_child_owner": (("readbuf",), "bool", ("read", "trap")),
    "gao_accounting": (("readbuf",), "bool", ("read", "trap")),
    "gao_read": (("readbuf", "u64"), "u64", ("read", "trap")),
    "tw_ledger_valid": (("readbuf",), "bool", ("read", "trap")),
    "tw_zero": (("readbuf", "u64", "u64"), "bool", ("read", "trap")),
    "tw_read": (("readbuf", "u64"), "u64", ("read", "trap")),
    "tw_write": (("mutbuf", "u64", "u64"), "u32", ("write", "trap")),
    "native_task_aggregate_selected_frame_v1": (("readbuf", "readbuf"), "u64", ("read", "trap")),
    "asr_frame_equal": (("readbuf", "readbuf", "u64"), "bool", ("read", "trap")),
    "native_task_aggregate_selected_request_v1": (("readbuf", "mutbuf"), "u64", ("read", "write", "trap")),
    "osp_window": (("u64", "u64"), "bool", ("trap",)),
    "osp_geometry": (("readbuf",), "bool", ("read", "trap")),
    "osp_request_match": (("readbuf", "readbuf"), "bool", ("read", "trap")),
    "native_task_owner_selected_plan_v1": (("readbuf", "readbuf", "mutbuf"), "u64", ("read", "write", "trap")),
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


def expected_request(authority, abi):
    require(len(authority) == 1960, "complete aggregate for request expectation")
    slot = int.from_bytes(authority[24:32], "little")
    require(slot in (0, 1), "settled logical selected slot")
    selected = "parent" if slot == 0 else "child"
    frame = 320 if slot == 0 else 480
    base = int.from_bytes(authority[1744:1752], "little")
    address = base + frame
    result = bytearray(304)
    fields = abi["exact_request_identity"]["source_map"]
    require(len(fields) == 18, "all18 fixed request words")
    for index, field in enumerate(fields):
        require(field["q"] == 8 * index, "ascending complete request words")
        if "value" in field:
            value = int(field["value"])
        elif "a" in field:
            offset = field["a"]
            value = int.from_bytes(authority[offset:offset + 8], "little")
        elif "parent" in field:
            offset = field[selected]
            value = int.from_bytes(authority[offset:offset + 8], "little")
        else:
            require(field == {"q": 80, "address": True}, "logical frame-address word")
            value = address
        require(0 <= value < (1 << 64), "full u64 expected word")
        result[8 * index:8 * index + 8] = value.to_bytes(8, "little")
    result[144:304] = authority[frame:frame + 160]
    return bytes(result), address


def materialize_fixture(fixture, abi):
    require(type(fixture) is dict and fixture["schema"] ==
            "heptakernel.task-owner-selected-plan-cases.v1" and
            fixture["status"] == "PLANNED_SOURCE_NOT_EXECUTED" and
            fixture["subject_executed"] is False, "exact frozen plan fixture")
    require(fixture["counts"] == {"cases": 338, "ready": 71, "ordinary_refusals": 262,
            "argument_refusals": 5, "planned_returned_calls": 333,
            "planned_store_bytes": 21584, "raw_images": 465}, "frozen plan census")
    require(type(fixture["images"]) is dict and len(fixture["images"]) == 465,
            "complete factored image dictionary")
    images = {}
    for key, image in fixture["images"].items():
        require(type(key) is str and type(image) is dict and
                set(image) == {"hex", "hex_text_identity", "raw_bytes"} and
                type(image["raw_bytes"]) is int and 0 <= image["raw_bytes"] <= 2800,
                "bounded exact image record")
        value = decode_hex(image["hex"], image["raw_bytes"], "complete frozen image")
        pinned = image["hex_text_identity"]
        require(type(pinned) is dict and set(pinned) == {"bytes", "sha256", "git_blob", "mode"} and
                pinned["mode"] == 420 and pinned["git_blob"] == key and
                identity(image["hex"].encode("ascii")) ==
                {name: pinned[name] for name in ("bytes", "sha256", "git_blob")},
                "image identity hashes original ASCII hex text")
        images[key] = value
    rows, ids, referenced = [], set(), set()
    common = {"kind", "return_u64", "reason", "output_hex", "authority_unchanged",
              "binding_unchanged", "stores", "physical_transition_proved"}
    success_fields = {"logical_frame_u64", "slot_cell_u64", "active_physical_slot",
                      "target_physical_slot", "selected_logical_slot", "prior_generation",
                      "next_generation", "binding_epoch"}
    for ordinal, original in enumerate(fixture["cases"]):
        require(type(original) is dict and set(original) == {"id", "input", "expected", "origin"} and
                type(original["id"]) is str and original["id"] not in ids,
                "complete frozen ordered case without invented source ordinal")
        ids.add(original["id"])
        # Only this derived record gains an enumeration ordinal. The pinned
        # fixture bytes and every original expectation remain unchanged.
        row = {**original, "ordinal": ordinal}
        supplied = row["input"]
        require(type(supplied) is dict and set(supplied) ==
                {"authority_image", "binding_image", "output_image", "layout"},
                "three complete original image references")
        inputs = {}
        for name, cap in zip(PLAN_ROOT_NAMES, (1961, 465, 305)):
            key = supplied[name + "_image"]
            require(type(key) is str and key in images, "exact image reference")
            referenced.add(key)
            inputs[name] = images[key]
            require(len(inputs[name]) <= cap, "full bounded root including malformed extent")
        layout = supplied["layout"]
        require(layout is None or type(layout) is dict, "explicit argument layout")
        shared, overlap = None, False
        readonly_output = bool(layout and layout.get("output_readonly", False))
        if layout and "backing_image" in layout:
            require(set(layout) == {"authority", "binding", "output", "backing_image"},
                    "complete three-view shared layout")
            key = layout["backing_image"]
            require(type(key) is str and key in images, "full shared physical image")
            referenced.add(key)
            shared = images[key]
            for name in PLAN_ROOT_NAMES:
                view = layout[name]
                require(type(view) is dict and set(view) == {"backing", "offset", "length"} and
                        view["backing"] == "shared" and type(view["offset"]) is int and
                        type(view["length"]) is int and view["offset"] >= 0 and
                        view["length"] == len(inputs[name]) and view["offset"] <= len(shared) and
                        view["length"] <= len(shared) - view["offset"] and
                        shared[view["offset"]:view["offset"] + view["length"]] == inputs[name],
                        "coherent full shared root bytes")
            out = layout["output"]
            for name in ("authority", "binding"):
                view = layout[name]
                overlap |= (out["length"] > 0 and view["length"] > 0 and
                            out["offset"] < view["offset"] + view["length"] and
                            view["offset"] < out["offset"] + out["length"])
        elif layout is not None:
            require(set(layout) == {"authority", "binding", "output", "output_readonly"} and
                    type(layout["output_readonly"]) is bool and layout["output_readonly"],
                    "exact separate readonly-output layout")
            for name, backing in zip(PLAN_ROOT_NAMES, ("A", "B", "O")):
                require(layout[name] == {"backing": backing, "offset": 0,
                        "length": len(inputs[name])}, "separate view geometry")
        expected = row["expected"]
        ready = expected["kind"] == "OWNER_HANDOFF_PLAN"
        require(type(expected) is dict and set(expected) ==
                (common | success_fields if ready else common) and
                expected["authority_unchanged"] is True and expected["binding_unchanged"] is True and
                expected["physical_transition_proved"] is False and
                type(expected["stores"]) is int and type(expected["reason"]) is str,
                "complete frozen expected plan result")
        denied = readonly_output or overlap
        require((expected["kind"] == "ARGUMENT_REFUSAL") == denied,
                "independent output permission and both-root alias classification")
        if ready:
            wanted, logical = expected_request(inputs["authority"], abi)
            binding = inputs["binding"]
            require(len(binding) == 464 and expected["stores"] == 304 and
                    expected["output_hex"] == wanted.hex() and binding[160:464] == wanted,
                    "complete304 request equality in B, expectation and output")
            word = lambda offset: int.from_bytes(binding[offset:offset + 8], "little")
            prior, epoch = word(16), word(32)
            active, target = prior & 1, 1 - (prior & 1)
            physical, cell = word(88 + 8 * target), word(56 + 8 * target)
            selected = int.from_bytes(inputs["authority"][24:32], "little")
            require(prior == word(24) and prior <= (1 << 64) - 3 and
                    epoch == word(40) and epoch > 0 and word(136) == prior + 1 and
                    word(72 + 8 * target) == selected and 0 < physical < (1 << 30) and
                    expected["return_u64"] == str(physical) and
                    expected["logical_frame_u64"] == str(logical) and
                    expected["slot_cell_u64"] == str(cell) and
                    type(expected["active_physical_slot"]) is int and
                    expected["active_physical_slot"] == active and
                    type(expected["target_physical_slot"]) is int and
                    expected["target_physical_slot"] == target and
                    expected["selected_logical_slot"] == str(selected) and
                    expected["prior_generation"] == str(prior) and
                    expected["next_generation"] == str(prior + 1) and
                    expected["binding_epoch"] == str(epoch),
                    "separate full-u64 logical image, physical frame, cell and owner generations")
        else:
            require(expected["kind"] in ("REFUSE", "ARGUMENT_REFUSAL") and
                    expected["stores"] == 0 and expected["output_hex"] == inputs["output"].hex(),
                    "complete unchanged refused output")
            if denied:
                require(expected["return_u64"] is None, "admission refusal is not an errno return")
            else:
                require(expected["return_u64"] in ("18446744073709551594",
                        "18446744073709551500", "18446744073709551541",
                        "18446744073709551611", "18446744073709551605"),
                        "all five ordinary refusal codes retained")
        rows.append({"row": row, "input": inputs, "layout": layout,
                     "shared_backing": shared})
    require(referenced == set(images) and len(rows) == 338 and
            sum(x["row"]["expected"]["kind"] == "OWNER_HANDOFF_PLAN" for x in rows) == 71 and
            sum(x["row"]["expected"]["kind"] == "REFUSE" for x in rows) == 262 and
            sum(x["row"]["expected"]["kind"] == "ARGUMENT_REFUSAL" for x in rows) == 5,
            "complete338 rows and465 original images")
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


def plan_backings(case, record):
    """Verify all physical backing bytes, allowing only the declared output span."""
    inputs, row = case["input"], case["row"]
    views, guards = record["views"], record["guards"]
    require(type(views) is list and len(views) == 3 and
            type(guards) is list and len(guards) == 3, "complete actual owner plan views")
    layout = case["layout"]
    shared = case["shared_backing"] is not None
    readonly_output = bool(layout and layout.get("output_readonly", False))
    physical_before, physical_after = {}, {}
    for index, (name, view, guard) in enumerate(zip(PLAN_ROOT_NAMES, views, guards)):
        require(type(view) is dict and set(view) ==
                {"root", "backing_index", "offset", "length", "readonly"} and
                type(view["root"]) is int and view["root"] == index and
                type(view["backing_index"]) is int and
                view["backing_index"] == (0 if shared else index) and
                type(view["offset"]) is int and view["offset"] >= 16 and
                type(view["length"]) is int and view["length"] == len(inputs[name]) and
                type(view["readonly"]) is bool and
                view["readonly"] == (True if index < 2 else readonly_output),
                "exact supplied capability and shared-backing binding")
        require(type(guard) is dict and set(guard) ==
                {"offset", "before_hex", "after_hex"} and type(guard["offset"]) is int and
                guard["offset"] == view["offset"],
                "complete actual guarded backing")
        before = decode_hex(guard["before_hex"], len(guard["before_hex"]) // 2, "backing before")
        after = decode_hex(guard["after_hex"], len(guard["after_hex"]) // 2, "backing after")
        at, size, backing = view["offset"], view["length"], view["backing_index"]
        require(len(before) == len(after) and at + size + 17 <= len(before) and
                before[at:at + size] == inputs[name], "full root bytes and outer guards")
        if backing in physical_before:
            require(physical_before[backing] == before and physical_after[backing] == after,
                    "same physical backing has identical complete captures")
        physical_before[backing], physical_after[backing] = before, after
    if shared:
        require(len({views[index]["offset"] - layout[name]["offset"]
                     for index, name in enumerate(PLAN_ROOT_NAMES)}) == 1,
                "one actual shared view displacement")
    expected_after = {key: bytearray(value) for key, value in physical_before.items()}
    if row["expected"]["kind"] == "OWNER_HANDOFF_PLAN":
        output = views[2]
        value = bytes.fromhex(row["expected"]["output_hex"])
        expected_after[output["backing_index"]][output["offset"]:
            output["offset"] + output["length"]] = value
    require(all(bytes(expected_after[key]) == physical_after[key] for key in physical_before),
            "every backing byte unchanged except the exact successful output")
    for index, name in enumerate(("authority", "binding")):
        view = views[index]
        require(physical_after[view["backing_index"]][view["offset"]:
                view["offset"] + view["length"]] == inputs[name],
                "entire readonly view remains unchanged: " + name)


def observe_admission(case, record):
    row = case["row"]
    require(set(record) == {"ordinal", "id", "entry", "views", "guards", "counter_delta",
                           "exception", "failure_context_returned"} and
            record["ordinal"] == row["ordinal"] and record["id"] == row["id"] and
            record["entry"] == PLAN and row["expected"]["kind"] == "ARGUMENT_REFUSAL",
            "actual pre-entry refusal record")
    require(record["failure_context_returned"] is False, "no fabricated failed context")
    error = record["exception"]
    wanted = ("mutable public backing permission" if case["layout"].get("output_readonly", False)
              else "runtime exclusive roots overlap")
    require(type(error) is dict and set(error) == {"type", "module", "message", "traceback"} and
            error["type"] == "ValueError" and error["module"] == "builtins" and
            error["message"] == wanted and type(error["traceback"]) is str and
            ("ValueError: " + wanted) in error["traceback"], "exact original SOURCE admission error")
    zero = {"parses": 0, "calls": 0, "returns": 0, "instructions": 0, "blocks": 0,
            "internal_calls": 0, "loads": 0, "stores": 0, "loans_started": 0, "loans_ended": 0}
    require(type(record["counter_delta"]) is dict and
            all(type(v) is int for v in record["counter_delta"].values()) and
            record["counter_delta"] == zero, "refusal precedes call admission and every logical access")
    plan_backings(case, record)
    return {"ordinal": row["ordinal"], "id": row["id"], "entry": PLAN,
            "kind": "ARGUMENT_REFUSAL", "return_u64": None, "context_returned": False,
            "stores": 0, "instructions": 0, "blocks": 0, "ordered_load_bytes": 0,
            "observer_passed": True}


def observe_plan(program, case, record, abi):
    row, inputs = case["row"], case["input"]
    require(set(record) == {"ordinal", "id", "entry", "views", "guards", "counter_delta", "result"} and
            record["ordinal"] == row["ordinal"] and record["id"] == row["id"] and
            record["entry"] == PLAN and row["expected"]["kind"] != "ARGUMENT_REFUSAL",
            "complete actual owner-plan binding")
    result = record["result"]
    require(type(result) is dict and set(result) ==
            {"return", "active_loans_final", "instructions", "blocks", "loads", "stores",
             "memory_events", "loan_events", "block_visits", "active_frames_max",
             "loans_started", "loans_ended", "instruction_fuel", "block_fuel", "root_lengths"},
            "complete actual ordinary owner-plan result")
    require(all(type(result[key]) is int and result[key] >= 0 for key in
                ("return", "active_loans_final", "instructions", "blocks", "active_frames_max",
                 "loans_started", "loans_ended", "instruction_fuel", "block_fuel")),
            "exact owner-plan counters")
    require(str(result["return"]) == row["expected"]["return_u64"] and result["return"] < (1 << 64),
            "full owner-plan return")
    require(result["root_lengths"] == {"0": len(inputs["authority"]), "1": len(inputs["binding"]),
                                       "2": len(inputs["output"])} and
            result["instruction_fuel"] == 65536 and result["block_fuel"] == 8192 and
            1 <= result["active_frames_max"] <= 4 and
            0 < result["instructions"] <= PLAN_BOUND["instructions"] and
            0 < result["blocks"] <= PLAN_BOUND["blocks"], "unchanged limits and proved owner-plan bounds")
    plan_backings(case, record)

    reachable, pending = set(), [PLAN]
    while pending:
        name = pending.pop()
        if name in reachable:
            continue
        reachable.add(name)
        for block in program.functions[name]["blocks"].values():
            for instruction in block["instructions"]:
                if instruction[0] == "assign" and instruction[3] == "call":
                    pending.append(instruction[5])
    require(ENTRY not in reachable, "planner never nests the four-frame gate")
    require(type(result["loads"]) is list and type(result["stores"]) is list and
            type(result["memory_events"]) is list, "complete actual byte observation lists")
    wanted_output = bytes.fromhex(row["expected"]["output_hex"])
    ready = row["expected"]["kind"] == "OWNER_HANDOFF_PLAN"
    wanted_stores = [(2, offset, byte) for offset, byte in enumerate(wanted_output)] if ready else []
    require(all(type(x) in (tuple, list) and len(x) == 3 and
                all(type(v) is int for v in x) for x in result["stores"]) and
            [tuple(x) for x in result["stores"]] == wanted_stores,
            "exact304 ascending output stores or ordinary refusal zero stores")
    observed_loads, observed_stores = [], []
    replay_output = bytearray(inputs["output"])
    for event in result["memory_events"]:
        require(type(event) in (tuple, list) and len(event) == 4 and
                event[0] in ("load", "store") and
                all(type(v) is int for v in event[1:]), "typed actual memory event")
        op, root, offset, byte = event
        require(0 <= byte <= 255, "logical byte value")
        if op == "load":
            name = "authority" if root == 0 else "binding"
            require(root in (0, 1) and 0 <= offset < len(inputs[name]) and
                    byte == inputs[name][offset], "load exact immutable authority or binding")
            observed_loads.append((root, offset, byte))
        else:
            require(root == 2 and 0 <= offset < len(replay_output), "store only within output view")
            replay_output[offset] = byte
            observed_stores.append((root, offset, byte))
    require(observed_stores == wanted_stores and bytes(replay_output) == wanted_output,
            "every ordered byte event reconstructs the entire output")
    require(len(result["loads"]) == len(observed_loads) <= PLAN_BOUND["loads"],
            "complete charged load list")
    for load, projected in zip(result["loads"], observed_loads):
        require(type(load) in (tuple, list) and len(load) == 4 and
                type(load[0]) is str and load[0] in reachable and
                all(type(v) is int for v in load[1:]) and tuple(load[1:]) == projected,
                "complete function-labelled loads and ordered memory projection")

    expected_ir = expected_blocks = expected_calls = expected_loads = expected_stores = 0
    expected_borrows = expected_ends = 0
    load_functions = set()
    visits_by_block = result["block_visits"]
    require(type(visits_by_block) is dict and visits_by_block, "actual owner-plan block visits")
    for key, visits in visits_by_block.items():
        require(type(key) is str and key.count(":") == 1 and
                type(visits) is int and visits > 0, "positive exact block count")
        fn, block = key.split(":")
        require(fn in reachable and block in program.functions[fn]["blocks"],
                "known owner-plan-closure block")
        instructions = program.functions[fn]["blocks"][block]["instructions"]
        expected_ir += visits * len(instructions)
        expected_blocks += visits
        for instruction in instructions:
            kind = instruction[0]
            if kind == "assign":
                op = instruction[3]
                expected_calls += visits * (op == "call")
                expected_loads += visits * (op == "buffer.load")
                expected_borrows += visits * (op == "borrow.read_range")
                if op == "buffer.load":
                    load_functions.add(fn)
                if op == "borrow.read_range":
                    require((fn, block) in ((PLAN, "request"), (CONSTRUCTOR, "ledger")),
                            "only complete binding-request and constructor-ledger loans")
            elif kind == "loan_end":
                expected_ends += visits
                require((fn, block) in ((PLAN, "request"), (CONSTRUCTOR, "ledger")),
                        "loan ends at its exact owning source block")
            elif kind == "store":
                require(fn == "tw_write" and block == "byte", "preserved scalar byte writer")
                expected_stores += visits
            elif kind == "copy_range":
                require(fn == CONSTRUCTOR and block == "frame", "one complete160-byte frame copy")
                expected_loads += visits * 160
                expected_stores += visits * 160
                load_functions.add(fn)
            else:
                require(kind != "fill_range", "no unrelated bulk mutation")
    require(expected_ir == result["instructions"] and expected_blocks == result["blocks"] and
            expected_loads == len(result["loads"]) and expected_stores == len(result["stores"]) and
            all(x[0] in load_functions for x in result["loads"]),
            "actual terminals/calls/copy bytes and all logical stores charged")
    wanted_loans = []
    loan_id = 0
    for owner, block, root, offset, length in (
            (PLAN, "request", 1, 160, 304), (CONSTRUCTOR, "ledger", 0, 640, 128)):
        count = visits_by_block.get(owner + ":" + block, 0)
        require(count in (0, 1), "acyclic exact loan source")
        if count:
            loan_id += 1
            wanted_loans.extend([("borrow.read_range", loan_id, None, root, offset, length,
                                  owner + ":" + block), ("loan.end", loan_id, owner + ":" + block)])
    require(expected_borrows == loan_id <= 2 and expected_ends == expected_borrows and
            result["loans_started"] == result["loans_ended"] == expected_borrows and
            result["active_loans_final"] == 0, "both complete readonly loans end before writes")
    require(type(result["loan_events"]) is list and
            [tuple(x) for x in result["loan_events"]] == wanted_loans,
            "complete original request and ledger loan events")

    if ready:
        require(all(visits_by_block.get(PLAN + ":" + block) == 1
                    for block in ("start", "header", "epoch", "room", "next", "geometry",
                                  "mapping", "request", "construct")) and
                all(PLAN + ":" + block not in visits_by_block
                    for block in ("shape", "stale", "exhausted")),
                "all planner preflights precede its sole constructor call")
        required_blocks = (["start"] + ["c" + str(i) for i in range(9)] +
                           ["ledger", "selected", "address"] +
                           ["word" + str(i) for i in range(18)] + ["frame"])
        require(all(visits_by_block.get(CONSTRUCTOR + ":" + block) == 1
                    for block in required_blocks) and
                all(CONSTRUCTOR + ":" + block not in visits_by_block
                    for block in ("shape", "invalid", "pending")),
                "all admission blocks and exact successful suffix present")
        slot = int.from_bytes(inputs["authority"][24:32], "little")
        selected = "parent" if slot == 0 else "child"
        frame = 320 if slot == 0 else 480
        suffix, suffix_loads = [], []
        for field in abi["exact_request_identity"]["source_map"]:
            if "a" in field or "parent" in field:
                offset = field["a"] if "a" in field else field[selected]
                for index in range(8):
                    byte = inputs["authority"][offset + index]
                    suffix.append(("load", 0, offset + index, byte))
                    suffix_loads.append(("gao_read", 0, offset + index, byte))
            for index in range(8):
                at = field["q"] + index
                suffix.append(("store", 2, at, wanted_output[at]))
        for index in range(160):
            byte = inputs["authority"][frame + index]
            suffix.append(("load", 0, frame + index, byte))
            suffix_loads.append((CONSTRUCTOR, 0, frame + index, byte))
            suffix.append(("store", 2, 144 + index, byte))
        first_store = next(i for i, event in enumerate(result["memory_events"]) if event[0] == "store")
        require(len(suffix) == 568 and len(suffix_loads) == 264 and
                all(event[0] == "load" for event in result["memory_events"][:first_store]) and
                [tuple(x) for x in result["memory_events"][first_store:]] == suffix and
                [tuple(x) for x in result["loads"][-264:]] == suffix_loads,
                "full304-byte write prefix and interleaved authority reads after every preflight")
    else:
        require(not any(key.startswith("tw_write:") or
                        key.startswith(CONSTRUCTOR + ":word") or key == CONSTRUCTOR + ":frame"
                        for key in visits_by_block), "ordinary rejection never reaches any write")
        if visits_by_block.get(PLAN + ":construct", 0):
            terminal = {"18446744073709551594": "shape", "18446744073709551611": "invalid",
                        "18446744073709551605": "pending"}[row["expected"]["return_u64"]]
            require(visits_by_block.get(CONSTRUCTOR + ":" + terminal) == 1,
                    "propagated original constructor refusal")
        else:
            terminal = {"18446744073709551594": "shape", "18446744073709551500": "stale",
                        "18446744073709551541": "exhausted"}[row["expected"]["return_u64"]]
            require(visits_by_block.get(PLAN + ":" + terminal) == 1,
                    "planner refuses before construction at its exact source exit")
    delta = record["counter_delta"]
    require(type(delta) is dict and all(type(v) is int and v >= 0 for v in delta.values()) and
            delta == {"parses": 0, "calls": 1, "returns": 1, "instructions": expected_ir,
                      "blocks": expected_blocks, "internal_calls": expected_calls,
                      "loads": expected_loads, "stores": expected_stores,
                      "loans_started": expected_borrows, "loans_ended": expected_ends},
            "all original owner-plan counter deltas")
    return {"ordinal": row["ordinal"], "id": row["id"], "entry": PLAN,
            "kind": row["expected"]["kind"], "return_u64": str(result["return"]),
            "context_returned": True, "complete_output": True, "authority_unchanged": True,
            "binding_unchanged": True, "physical_transition_proved": False,
            "logical_frame_u64": row["expected"].get("logical_frame_u64"),
            "stores": expected_stores, "instructions": expected_ir, "blocks": expected_blocks,
            "ordered_load_bytes": expected_loads, "complete_write_prefix": ready,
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
    vm, initial, program, cases = None, None, None, None
    first_plan, first_gate, first_refusal, first_admission = None, None, None, None
    attempts, negative_checks, records, handles = [], [], {}, {}
    test_log, inner_stdout, inner_stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        raw = {}
        for role, expected in MATERIAL.items():
            raw[role], records[role] = exact_read(input_dir / expected["basename"], expected)
        records["driver"] = self_record(Path(__file__))
        new_json(output / "inputs.json", {"schema":
                 "heptakernel.task-owner-selected-plan-source.inputs.v1", "inputs": records})
        fixture = unique_json(raw["fixture"].decode("utf-8"))
        abi = unique_json(raw["abi"].decode("utf-8"))
        cases = materialize_fixture(fixture, abi)
        require(abi["source_identity"]["git_blob"] == MATERIAL["subject"]["git_blob"] and
                abi["finite_data"]["cases"]["git_blob"] == MATERIAL["fixture"]["git_blob"] and
                abi["finite_data"]["counts"] == fixture["counts"] and
                abi["export"]["name"] == PLAN and abi["export"]["physical_words"] == 6 and
                abi["export"]["parameter_type_ids"] == [6, 6, 7] and
                abi["export"]["effect_mask"] == 14 and
                {key: abi["bounds"]["static_upper"][key] for key in PLAN_BOUND} == PLAN_BOUND and
                abi["bounds"]["depths"] == {ENTRY: 4, CONSTRUCTOR: 3, PLAN: 4} and
                abi["consumer_boundary"]["frozen_parent_vm"] == MATERIAL["vm"]["git_blob"],
                "complete frozen plan ABI and unchanged consumer boundary")
        source = raw["subject"].decode("ascii")
        stage = "load-pinned-source-interpreter"
        module_spec = importlib.util.spec_from_loader("owner_selected_plan_source_vm", loader=None)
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
        signatures = dict(COMPONENT_SIGNATURES)
        exports = (ENTRY, CONSTRUCTOR, PLAN)
        initial = dict(vm.COUNTERS)
        stage = "parse-new-pinned-subject"
        program = vm.parse(source, signatures=signatures, exports=exports)
        reachable = readonly_closure(program)
        stage = "finite-ordinary-source-calls"
        for name in ("observations", "checks"):
            handles[name] = (output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\n")

        class OwnerSelectedPlanSourceControls(unittest.TestCase):
            def test_00_exact_component(self):
                self.assertEqual(tuple(program.functions), tuple(signatures))
                self.assertEqual(len(program.functions), 26)
                self.assertEqual(tuple(program.exports), exports)
                for name, (parameters, result, effects) in signatures.items():
                    fn = program.functions[name]
                    self.assertEqual(tuple(typ for _, typ in fn["parameters"]), parameters)
                    self.assertEqual(fn["result"], result)
                    self.assertEqual(fn["effects"], effects)
                original = {name: signature for name, signature in vm.SIGNATURES.items()
                            if name not in REMOVED_SIGNATURES}
                retained = {name: signature for name, signature in signatures.items()
                            if name not in (ENTRY, CONSTRUCTOR, "asr_frame_equal", PLAN,
                                            "osp_window", "osp_geometry", "osp_request_match")}
                self.assertEqual(original, retained)
                self.assertEqual(len(original), 19)
                self.assertEqual(len(vm.SIGNATURES), 24)
                self.assertEqual(tuple(vm.EXPORTS),
                                 ("native_task_aggregate_owner_check_v1",
                                  "native_task_aggregate_rearm_plan_v1"))

            def test_01_complete_frozen_cases(self):
                nonlocal first_plan, first_gate, first_refusal, first_admission
                for case in cases:
                    row, payloads = case["row"], case["input"]
                    with self.subTest(id=row["id"]):
                        backing, roots, guards, views = [], [], [], []
                        layout = case["layout"]
                        shared = case["shared_backing"] is not None
                        readonly_output = bool(layout and layout.get("output_readonly", False))
                        if shared:
                            prefix = bytes([0xA5]) * (16 + row["ordinal"] % 8)
                            full = bytearray(prefix + case["shared_backing"] + bytes([0xD5]) * 17)
                            for index, name in enumerate(PLAN_ROOT_NAMES):
                                backing.append(full)
                                roots.append(vm.RootView(full, len(prefix) + layout[name]["offset"],
                                    len(payloads[name]), readonly=(index < 2 or readonly_output)))
                        else:
                            for index, name in enumerate(PLAN_ROOT_NAMES):
                                prefix = bytes([0xA0 + index]) * (16 + (row["ordinal"] + index) % 8)
                                full = bytearray(prefix + payloads[name] + bytes([0xD0 + index]) * 17)
                                backing.append(full)
                                roots.append(vm.RootView(full, len(prefix), len(payloads[name]),
                                    readonly=(index < 2 or readonly_output)))
                        for index, (full, root) in enumerate(zip(backing, roots)):
                            guards.append({"offset": root.offset, "before_hex": bytes(full).hex()})
                            views.append({"root": index, "backing_index": 0 if shared else index,
                                          "offset": root.offset, "length": root.length,
                                          "readonly": root.readonly})
                        before_counts = dict(vm.COUNTERS)
                        result, error = None, None
                        try:
                            result = vm.run(program, PLAN, *roots)
                        except Exception as caught:
                            error = {"type": type(caught).__name__, "module": type(caught).__module__,
                                     "message": str(caught), "traceback": traceback.format_exc()}
                        delta = counter_delta(vm.COUNTERS, before_counts)
                        for guard, full in zip(guards, backing):
                            guard["after_hex"] = bytes(full).hex()
                        record = {"ordinal": row["ordinal"], "id": row["id"], "entry": PLAN,
                                  "views": views, "guards": guards, "counter_delta": delta}
                        if error is None:
                            record["result"] = result
                        else:
                            record["exception"] = error
                            record["failure_context_returned"] = False
                        call_ordinal = len(attempts)
                        append_record(handles["observations"], {"schema":
                            "heptakernel.task-owner-selected-plan-source.actual-call.v1",
                            "phase": "plan", "call_ordinal": call_ordinal,
                            "returned": error is None, "record": record})
                        summary = {"call_ordinal": call_ordinal, "phase": "plan",
                                   "ordinal": row["ordinal"], "id": row["id"],
                                   "returned": error is None, "observer_passed": False}
                        attempts.append(summary)
                        try:
                            if row["expected"]["kind"] == "ARGUMENT_REFUSAL":
                                check = observe_admission(case, record)
                            else:
                                require(error is None, "unexpected owner-plan exception retained")
                                check = observe_plan(program, case, record, abi)
                            check.update({"call_ordinal": call_ordinal, "phase": "plan"})
                            summary.update(check)
                            if row["expected"]["kind"] == "OWNER_HANDOFF_PLAN" and first_plan is None:
                                first_plan = (case, copy.deepcopy(record))
                            if row["expected"]["kind"] == "REFUSE" and first_refusal is None:
                                first_refusal = (case, copy.deepcopy(record))
                            if row["expected"]["kind"] == "ARGUMENT_REFUSAL" and first_admission is None:
                                first_admission = (case, copy.deepcopy(record))
                        except Exception as caught:
                            check = {"call_ordinal": call_ordinal, "phase": "plan",
                                     "ordinal": row["ordinal"], "id": row["id"],
                                     "observer_passed": False, "error": {
                                         "type": type(caught).__name__, "message": str(caught),
                                         "traceback": traceback.format_exc()}}
                            append_record(handles["checks"], check)
                            self.fail(canonical(check["error"]))
                        else:
                            append_record(handles["checks"], check)
                        if row["expected"]["kind"] != "OWNER_HANDOFF_PLAN":
                            continue
                        # A separate entry invocation, never a fifth nested HIA frame.
                        gate_inputs = {"authority": bytes(backing[0][roots[0].offset:
                                                roots[0].offset + roots[0].length]),
                                       "request": bytes(backing[2][roots[2].offset:
                                                roots[2].offset + roots[2].length])}
                        gate_case = {"row": {"ordinal": row["ordinal"], "id": row["id"] + "/gate",
                                     "expected": {"kind": "FRAME_ADDRESS",
                                         "reason": "complete-constructed-request",
                                         "return_u64": row["expected"]["logical_frame_u64"]}},
                                     "input": gate_inputs}
                        gate_roots = [vm.RootView(roots[index].backing, roots[index].offset,
                                                 roots[index].length, readonly=True)
                                      for index in (0, 2)]
                        gate_backing = [backing[index] for index in (0, 2)]
                        gate_guards = [{"offset": root.offset, "before_hex": bytes(full).hex()}
                                       for root, full in zip(gate_roots, gate_backing)]
                        before_counts = dict(vm.COUNTERS)
                        gate_result, gate_error = None, None
                        try:
                            gate_result = vm.run(program, ENTRY, *gate_roots)
                        except Exception as caught:
                            gate_error = {"type": type(caught).__name__, "module": type(caught).__module__,
                                          "message": str(caught), "traceback": traceback.format_exc()}
                        gate_delta = counter_delta(vm.COUNTERS, before_counts)
                        for guard, full in zip(gate_guards, gate_backing):
                            guard["after_hex"] = bytes(full).hex()
                        gate_record = {"ordinal": row["ordinal"], "id": gate_case["row"]["id"],
                                       "entry": ENTRY, "guards": gate_guards, "counter_delta": gate_delta}
                        if gate_error is None:
                            gate_record["result"] = gate_result
                        else:
                            gate_record["exception"] = gate_error
                            gate_record["failure_context_returned"] = False
                        call_ordinal = len(attempts)
                        append_record(handles["observations"], {"schema":
                            "heptakernel.task-owner-selected-plan-source.actual-call.v1",
                            "phase": "gate", "call_ordinal": call_ordinal,
                            "returned": gate_error is None, "record": gate_record})
                        summary = {"call_ordinal": call_ordinal, "phase": "gate",
                                   "ordinal": row["ordinal"], "id": gate_case["row"]["id"],
                                   "returned": gate_error is None, "observer_passed": False}
                        attempts.append(summary)
                        try:
                            require(gate_error is None, "unexpected postcondition exception retained")
                            check = observe(program, reachable, gate_case, gate_record)
                            require(str(gate_result["return"]) == row["expected"]["logical_frame_u64"] and
                                    str(result["return"]) == row["expected"]["return_u64"] and
                                    gate_inputs["request"] == payloads["binding"][160:464] and
                                    gate_inputs["request"].hex() == row["expected"]["output_hex"],
                                    "separate logical gate return, numeric physical plan return and304 bytes")
                            check.update({"call_ordinal": call_ordinal, "phase": "gate"})
                            summary.update(check)
                            if first_gate is None:
                                first_gate = (gate_case, copy.deepcopy(gate_record))
                        except Exception as caught:
                            check = {"call_ordinal": call_ordinal, "phase": "gate",
                                     "ordinal": row["ordinal"], "id": gate_case["row"]["id"],
                                     "observer_passed": False, "error": {
                                         "type": type(caught).__name__, "message": str(caught),
                                         "traceback": traceback.format_exc()}}
                            append_record(handles["checks"], check)
                            self.fail(canonical(check["error"]))
                        else:
                            append_record(handles["checks"], check)

            def test_02_observer_rejections_and_census(self):
                self.assertIsNotNone(first_plan)
                self.assertIsNotNone(first_gate)
                self.assertIsNotNone(first_refusal)
                self.assertIsNotNone(first_admission)
                for phase, stored in (("plan", first_plan), ("gate", first_gate)):
                    case, original = stored
                    kinds = ("return", "store", "load-byte", "guard", "instruction-charge",
                             "loan-end", "root-length", "block-charge")
                    if phase == "plan":
                        kinds += ("write-suffix-order", "binding-byte", "binding-guard",
                                  "logical-return", "binding-store", "loan-root")
                    for kind in kinds:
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
                        elif kind == "write-suffix-order":
                            first = next(i for i, e in enumerate(result["memory_events"]) if e[0] == "store")
                            at = next(i for i in range(first + 1, len(result["memory_events"]))
                                      if result["memory_events"][i][0] == "load")
                            require(result["memory_events"][at + 1][0] == "load",
                                    "real metadata read has at least two byte observations")
                            index = sum(e[0] == "load" for e in result["memory_events"][:at])
                            result["memory_events"][at], result["memory_events"][at + 1] = (
                                result["memory_events"][at + 1], result["memory_events"][at])
                            result["loads"][index], result["loads"][index + 1] = (
                                result["loads"][index + 1], result["loads"][index])
                        elif kind == "binding-byte":
                            at = next(i for i, event in enumerate(result["memory_events"])
                                      if event[0] == "load" and event[1] == 1)
                            event = list(result["memory_events"][at])
                            event[3] ^= 1
                            result["memory_events"][at] = tuple(event)
                        elif kind == "binding-guard":
                            guard = altered["guards"][1]
                            value = bytearray.fromhex(guard["after_hex"])
                            value[guard["offset"]] ^= 1
                            guard["after_hex"] = bytes(value).hex()
                        elif kind == "logical-return":
                            require(result["return"] != int(case["row"]["expected"]["logical_frame_u64"]),
                                    "fixture distinguishes logical and physical addresses")
                            result["return"] = int(case["row"]["expected"]["logical_frame_u64"])
                        elif kind == "binding-store":
                            at = next(i for i, event in enumerate(result["memory_events"])
                                      if event[0] == "store")
                            event = list(result["memory_events"][at])
                            event[1] = 1
                            result["memory_events"][at] = tuple(event)
                            store = list(result["stores"][0])
                            store[0] = 1
                            result["stores"][0] = tuple(store)
                        elif kind == "loan-root":
                            event = list(result["loan_events"][0])
                            require(event[0] == "borrow.read_range" and event[3] == 1,
                                    "actual first loan is the binding request")
                            event[3] = 0
                            result["loan_events"][0] = tuple(event)
                        with self.subTest(observer_negative=phase + "/" + kind):
                            with self.assertRaises(ValueError):
                                if phase == "plan":
                                    observe_plan(program, case, altered, abi)
                                else:
                                    observe(program, reachable, case, altered)
                            negative_checks.append({"id": phase + "/" + kind, "rejected": True,
                                                    "scope": "synthetic observer mutation only"})
                case, original = first_refusal
                altered = copy.deepcopy(original)
                guard = altered["guards"][2]
                value = bytearray.fromhex(guard["after_hex"])
                value[guard["offset"]] ^= 1
                guard["after_hex"] = bytes(value).hex()
                with self.assertRaises(ValueError):
                    observe_plan(program, case, altered, abi)
                negative_checks.append({"id": "ordinary-refusal/output-mutation", "rejected": True,
                                        "scope": "synthetic observer mutation only"})
                case, original = first_admission
                for kind in ("fabricated-context", "charged-call"):
                    altered = copy.deepcopy(original)
                    if kind == "fabricated-context":
                        altered["result"] = {}
                    else:
                        altered["counter_delta"]["calls"] = 1
                    with self.subTest(observer_negative="admission/" + kind):
                        with self.assertRaises(ValueError):
                            observe_admission(case, altered)
                        negative_checks.append({"id": "admission/" + kind, "rejected": True,
                                                "scope": "synthetic observer mutation only"})
                plans = [x for x in attempts if x["phase"] == "plan"]
                gates = [x for x in attempts if x["phase"] == "gate"]
                self.assertEqual(len(plans), 338)
                self.assertEqual(len(gates), 71)
                self.assertEqual(len(attempts), 409)
                self.assertTrue(all(x["observer_passed"] for x in attempts))
                self.assertEqual(sum(x["returned"] for x in plans), 333)
                self.assertTrue(all(x["returned"] for x in gates))
                self.assertEqual(sum(x["kind"] == "OWNER_HANDOFF_PLAN" for x in plans), 71)
                self.assertEqual(sum(x["kind"] == "REFUSE" for x in plans), 262)
                self.assertEqual(sum(x["kind"] == "ARGUMENT_REFUSAL" for x in plans), 5)
                self.assertEqual(len(negative_checks), 25)
                total = counter_delta(vm.COUNTERS, initial)
                self.assertEqual({key: total[key] for key in ("parses", "calls", "returns", "stores")},
                                 {"parses": 1, "calls": 404, "returns": 404, "stores": 21584})
                self.assertEqual(total["instructions"], sum(x["instructions"] for x in attempts))
                self.assertEqual(total["blocks"], sum(x["blocks"] for x in attempts))
                self.assertEqual(total["loads"], sum(x["ordered_load_bytes"] for x in attempts))

        with contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr):
            outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(OwnerSelectedPlanSourceControls))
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
    plans = [x for x in attempts if x["phase"] == "plan"]
    gates = [x for x in attempts if x["phase"] == "gate"]
    passed = (fatal is None and outcome is not None and outcome.wasSuccessful() and
              outcome.testsRun == 3 and len(plans) == 338 and len(gates) == 71 and
              sum(x["returned"] for x in plans) == 333 and
              all(x["returned"] for x in gates) and
              all(x["observer_passed"] for x in attempts) and len(negative_checks) == 25)
    report = {
        "schema": "heptakernel.task-owner-selected-plan-source.actual-report.v1",
        "status": "PASS" if passed else "FAIL", "last_stage": stage, "fatal_error": fatal,
        "tests_run": outcome.testsRun if outcome is not None else 0,
        "errors": len(outcome.errors) if outcome is not None else 0,
        "failures": len(outcome.failures) if outcome is not None else 0,
        "error_details": [(str(test), value) for test, value in outcome.errors] if outcome is not None else [],
        "failure_details": [(str(test), value) for test, value in outcome.failures] if outcome else [],
        "inputs": records, "expected_counts": EXPECTED_COUNTS,
        "actual_attempts": len(attempts),
        "actual_plan_attempts": len(plans),
        "actual_plan_returns": sum(x["returned"] for x in plans),
        "actual_gate_attempts": len(gates),
        "actual_gate_returns": sum(x["returned"] for x in gates),
        "observed_admission_refusals": sum(x.get("kind") == "ARGUMENT_REFUSAL" and
                                         x["observer_passed"] for x in plans),
        "actual_returns": sum(x["returned"] for x in attempts),
        "observer_passes": sum(x["observer_passed"] for x in attempts),
        "attempt_summaries": attempts, "synthetic_observer_rejections": negative_checks,
        "counters": counter_delta(vm.COUNTERS, initial) if vm is not None and initial is not None else None,
        "bounds": {"instructions": 65536, "blocks": 8192, "active_frames": 4,
                   "component_bytes": 131072, "component_lines": 4096,
                   "component_functions": 32, "blocks_per_function": 96,
                   "instructions_per_block": 64, "physical_parameters": 16,
                   "public_physical_parameters": 6},
        "static_plan_bound": PLAN_BOUND, "static_gate_bound": GATE_BOUND, "files": files,
        "scope": "338 frozen owner-plan attempts:333 ordinary returns and5 SOURCE pre-entry argument refusals. Each of71 observed successes receives one separate frozen-gate postcondition call. The plan returns a numeric physical-frame candidate and the gate returns its logical aggregate-image address. No physical handoff is performed and no older campaign is rerun.",
        "observer_scope": "Complete A/B/O physical backings and views, unchanged A/B views, full304-byte output and full-u64 physical candidate,304 ascending output stores or zero refused writes, exact568-event successful constructor suffix, actual-block charge accounting and exact binding-request/ledger loans. The separate gate uses the unchanged original readonly observer and its logical address. Ordering across memory/loan lists and complete preflight source-load order are not independently reconstructed.",
        "failure_scope": "Every attempted invocation is recorded before observation. Real exceptions preserve full backings/counters/type/message/traceback without fabricated contexts. The5 fixed argument refusals must match their actual pre-entry error and zero counters. Any other failure remains FAIL; a failed construction is not followed by a gate call. No retry or output overwrite.",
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
