#!/usr/bin/env python3
"""One isolated ordinary Python SOURCE validation; no compiler or machine path.

The subject and complete 535 expected records are fixed external files. The
interpreter does not consume expected outputs. Only this driver compares them.
This driver imports only the pinned new SOURCE VM from its frozen input root.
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
        "basename": "task-slot-source-r1-subject-b710ef155b78fb49896c8d5e44ca79bf86ff9516.hepta",
        "bytes": 17782,
        "sha256": "c12baaf532f0477ae660249ccef9cdfeafebf775cefceada289031e00fe6af1f",
        "git_blob": "b710ef155b78fb49896c8d5e44ca79bf86ff9516"
    },
    "vm": {
        "basename": "task-slot-source-r1-vm-7043aba5c975f71358606a86874d9ad7aaaf2265.py",
        "bytes": 34500,
        "sha256": "42d5e16e17283231a5c56360f9a8a489409aafcb3e3a2b1a5b1da2464b536b94",
        "git_blob": "7043aba5c975f71358606a86874d9ad7aaaf2265"
    },
    "conformance": {
        "basename": "task-slot-source-r1-conformance-dee08cb32554eed9d893c75ab79cb6b0619ee212.json",
        "bytes": 150331,
        "sha256": "b3bbe5756f62d1294f2eef7b4c5c5797102644cebe64eeaa2ad0e29f752b0fe9",
        "git_blob": "dee08cb32554eed9d893c75ab79cb6b0619ee212"
    },
    "complete535_part0": {
        "basename": "task-slot-source-r1-complete535.part-000-58614083cbafb303c23ceb14d33eaf096fb01717.jsonpart",
        "bytes": 900000,
        "sha256": "ea98257ad83082800bfc4244767baa6367a712f50cfc4de58ca10421d5aab1d0",
        "git_blob": "58614083cbafb303c23ceb14d33eaf096fb01717"
    },
    "complete535_part1": {
        "basename": "task-slot-source-r1-complete535.part-001-606297a851e9166dd0d2419ee6603b800cd4f678.jsonpart",
        "bytes": 900000,
        "sha256": "edb6c0e2b644c2e5ce0a37e59502b1e8e561240cf06b9400cbec45eb754cd252",
        "git_blob": "606297a851e9166dd0d2419ee6603b800cd4f678"
    },
    "complete535_part2": {
        "basename": "task-slot-source-r1-complete535.part-002-42d4f4d5b40408fa9b6ce936e67a896e36beea3c.jsonpart",
        "bytes": 712854,
        "sha256": "f4d34f60455c512f5eddb68f81bca5734c62dc16188a777a3edabef5e222e72f",
        "git_blob": "42d4f4d5b40408fa9b6ce936e67a896e36beea3c"
    }
}
HELPER_SHA256 = {
    "tw_ledger_valid": "c57a3a2fa688f20fc2107d47ed2c642cc3726a9c33d78716fa0a85e18ad41829",
    "tw_zero": "99742c6d1d8da36aecdb89427326985917271a59b643c09087e8d2403743b75d",
    "tw_read": "73eee33468c25193f239a6c6ec95cbf2aa03185e48de897e5c220ca3d203649d",
    "tw_mut_word": "8d3d28b6584db60e04a974b51f2fccc81d6cb08f8d4407297e0ea6fb3ad8bbf4",
    "tw_write": "72142663d964f590fcdc4bcf59d89ba2c7cc646818d7b860fbb6051a6eb33e21"
}
CASE_IDENTITY = {
    "bytes": 2512854,
    "sha256": "d93b3dcafc1fda2b1d5f2f117d9b6f8a18d080aa8eeccc1c378823f4f25ba547",
    "git_blob": "a7945187377abb2121a1cba28db3cdfa4e37ef8a"
}
ROOT_NAMES = ("request", "ledger", "reply")
INPUT_SCHEMA = "heptakernel.task-slot-source-validation.selection.v1"
EXPECTED_INPUT_SCHEMA = "heptakernel.task-rearm-source-plan.complete-535-inputs.v1"
CONFORMANCE_SCHEMA = "heptakernel.task-slot-source-vm.independent-conformance.v1"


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
    """Compare full roots, replay byte records, frozen stores and loan balances."""
    require(type(record) is dict and set(record) ==
            {"ordinal", "id", "result", "after", "guards", "counter_delta"} and
            record["ordinal"] == case["ordinal"] and record["id"] == case["id"],
            "complete original case record identity")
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
    require(all(type(v) is int and v >= 0 for v in result["root_lengths"].values()) and
            type(record["guards"]) is list and len(record["guards"]) == 3 and
            all(type(x) is dict and set(x) == {"offset", "before_hex", "after_hex"}
                and type(x["offset"]) is int for x in record["guards"]),
            "exact complete roots and guards")
    require(all(type(x) in (tuple, list) and len(x) == 3 and
                all(type(v) is int for v in x) for x in result["stores"]) and
            all(type(x) in (tuple, list) and len(x) == 4 and type(x[0]) is str and
                all(type(v) is int for v in x[1:]) for x in result["loads"]),
            "exact byte projection types")
    require(type(result["return"]) is int and str(result["return"]) == case["expected"]["status_u64"],
            "full-u64 task result")
    before = [bytearray.fromhex(case["input"][name + "_hex"]) for name in ROOT_NAMES]
    after = [bytes.fromhex(record["after"][name + "_hex"]) for name in ROOT_NAMES]
    require(record["after"] == case["expected"]["after"], "all expected complete roots")
    expected_stores = [(ROOT_NAMES.index(x["root"]), x["offset"], x["value"])
                       for x in case["expected"]["ordered_byte_stores"]]
    require(result["stores"] == expected_stores, "exact original ordered per-root stores")
    require(result["root_lengths"] == {str(i): len(raw) for i, raw in enumerate(before)},
            "complete logical root lengths")
    require(type(result["active_frames_max"]) is int and 1 <= result["active_frames_max"] <= 4,
            "four-frame maximum")
    require(type(result["instructions"]) is int and 0 < result["instructions"] <= 13260 and
            type(result["blocks"]) is int and 0 < result["blocks"] <= 3110,
            "fixed subject conservative transitive bound")
    require(result["instruction_fuel"] == 65536 and result["block_fuel"] == 8192,
            "unchanged ordinary source budgets")
    expected_ir = expected_blocks = expected_loads = expected_writes = expected_calls = 0
    expected_borrows = expected_ends = 0
    load_functions, borrow_blocks, end_blocks = set(), set(), set()
    for key, visits in result["block_visits"].items():
        require(type(visits) is int and visits > 0 and key.count(":") == 1, "exact block visits")
        function, block = key.split(":")
        require(function in program.functions and block in program.functions[function]["blocks"],
                "known actual block")
        instructions = program.functions[function]["blocks"][block]["instructions"]
        expected_ir += len(instructions) * visits
        expected_blocks += visits
        for instruction in instructions:
            if instruction[0] == "assign":
                expected_loads += visits * (instruction[3] == "buffer.load")
                expected_calls += visits * (instruction[3] == "call")
                expected_borrows += visits * (instruction[3] == "borrow.read")
                if instruction[3] == "buffer.load":
                    load_functions.add(function)
                if instruction[3] == "borrow.read":
                    borrow_blocks.add(key)
            elif instruction[0] == "store":
                expected_writes += visits
            elif instruction[0] == "loan_end":
                expected_ends += visits
                end_blocks.add(key)
    require((expected_ir, expected_blocks) == (result["instructions"], result["blocks"]),
            "all charged instructions and terminals from actual visited blocks")
    require((expected_loads, expected_writes, expected_borrows, expected_ends) ==
            (len(result["loads"]), len(result["stores"]), result["loans_started"],
             result["loans_ended"]), "canonical memory and loan operation counts")
    replay = [bytearray(x) for x in before]
    seen_loads, seen_stores = [], []
    for event in result["memory_events"]:
        require(type(event) in (tuple, list) and len(event) == 4, "complete root-tagged event")
        op, root, offset, value = event
        require(op in ("load", "store") and type(root) is int and 0 <= root < 3 and
                type(offset) is int and 0 <= offset < len(replay[root]) and
                type(value) is int and 0 <= value <= 255, "bounded typed byte event")
        if op == "load":
            require(value == replay[root][offset], "ordered live load value")
            seen_loads.append((root, offset, value))
        else:
            require(root in (1, 2), "request root remains readonly")
            replay[root][offset] = value
            seen_stores.append((root, offset, value))
    require([bytes(x) for x in replay] == after, "ordered events reconstruct every full root")
    require(seen_stores == result["stores"] and
            seen_loads == [(x[1], x[2], x[3]) for x in result["loads"]] and
            all(x[0] in load_functions for x in result["loads"]),
            "both event projections agree and each load function has a visited load opcode")
    active = {}
    started = ended = 0
    for event in result["loan_events"]:
        require(type(event) in (tuple, list) and event, "complete ordered loan event")
        if event[0] == "borrow.read":
            require(len(event) == 7, "whole readonly borrow event")
            _, loan_id, parent, root, offset, length, block = event
            started += 1
            require(type(loan_id) is int and loan_id == started and loan_id not in active and
                    (parent is None or type(parent) is int and parent in active),
                    "fresh loan with live optional parent")
            require(type(root) is int and 0 <= root < 3 and
                    offset == record["guards"][root]["offset"] and length == len(before[root]) and
                    block in borrow_blocks, "whole original root borrow in a visited borrow opcode block")
            active[loan_id] = parent
        else:
            require(event[0] == "loan.end" and len(event) == 3 and
                    type(event[1]) is int and event[1] in active and event[2] in end_blocks,
                    "end one live loan in a visited loan.end opcode block")
            require(event[1] not in active.values(), "end children before parent")
            del active[event[1]]
            ended += 1
    require(not active and started == ended == result["loans_started"] == result["loans_ended"]
            and result["active_loans_final"] == 0, "ordinary-return loan closure")
    for i, guard in enumerate(record["guards"]):
        full_before, full_after = bytes.fromhex(guard["before_hex"]), bytes.fromhex(guard["after_hex"])
        offset = guard["offset"]
        require(full_before[:offset] == full_after[:offset] and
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
    if result["return"]:
        require(not result["stores"] and record["after"] == case["input"],
                "all original task-refusal paths are zero-write")
    return True


def main():
    require(len(sys.argv) == 2, "one isolated base argument")
    base = Path(sys.argv[1])
    require(base.is_absolute() and base.name == "task-terminal-slot-rearm-v1-source-r2" and
            base.resolve() == base, "fixed ordinary source base")
    inputs_root, output = base.parent, base / "source-controls-r1"
    selection_raw = sys.stdin.buffer.read()
    require(0 < len(selection_raw) <= 65536, "complete small explicit selection stdin")
    selection = unique_json(selection_raw.decode("utf-8"))
    require(type(selection) is dict and set(selection) ==
            {"schema", "input_files", "case_identity", "subject_candidate", "expected_counts"},
            "exact source selection fields")
    require(selection["schema"] == INPUT_SCHEMA and selection["case_identity"] == CASE_IDENTITY and
            selection["subject_candidate"] == "7656a766035b0c8624f8c4e4084bfc3319e17be1" and
            selection["expected_counts"] == {"task_cases": 535, "admitted": 144, "refused": 391,
                                             "runtime_conformance": 37, "parse_refusals": 42},
            "frozen subject, complete data and planned test counts")
    require(set(selection["input_files"]) == set(MATERIAL) | {"driver"}, "exact functional read set")
    raw_by_role, input_records = {}, {}
    for role, pin in MATERIAL.items():
        require(selection["input_files"][role] == pin, "exact material pin")
        raw_by_role[role], input_records[role] = exact_read(inputs_root / pin["basename"], pin)
    driver_pin = selection["input_files"]["driver"]
    require(set(driver_pin) == {"basename", "bytes", "sha256", "git_blob"} and
            driver_pin["basename"] == "task-slot-rearm-source-r2.py" and
            Path(__file__).resolve() == (inputs_root / driver_pin["basename"]).resolve(),
            "unique staged ordinary source driver")
    _, input_records["driver"] = exact_read(inputs_root / driver_pin["basename"], driver_pin)
    source = raw_by_role["subject"].decode("ascii")
    case_raw = b"".join(raw_by_role["complete535_part" + str(i)] for i in range(3))
    require(identity(case_raw) == CASE_IDENTITY, "all three original case parts concatenate exactly")
    cases = unique_json(case_raw.decode("ascii"))
    conformance = unique_json(raw_by_role["conformance"].decode("ascii"))
    require(cases["schema"] == EXPECTED_INPUT_SCHEMA and cases["case_count"] == 535 and
            cases["expected_accepts"] == 144 and cases["expected_refusals"] == 391 and
            cases["root_order"] == list(ROOT_NAMES) and len(cases["cases"]) == 535,
            "complete original 535-case contract")
    require([x["ordinal"] for x in cases["cases"]] == list(range(535)) and
            len({x["id"] for x in cases["cases"]}) == 535, "complete ordered unique task cases")
    require(conformance["schema"] == CONFORMANCE_SCHEMA and
            conformance["counts"] == {"runtime_cases": 37, "parse_refusals": 42, "total": 79} and
            len(conformance["runtime_cases"]) == 37 and len(conformance["parse_refusals"]) == 42,
            "complete independent conformance fixtures")
    require(not base.exists(), "fresh source base; never overwrite an earlier attempt")
    os.umask(0o077)
    base.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    (output / "inputs.json").write_text(canonical({
        "schema": "heptakernel.task-slot-source-validation.actual-inputs.v1",
        "root": str(inputs_root), "files": input_records, "selection": identity(selection_raw),
        "case_identity": identity(case_raw)} ) + "\n", encoding="utf-8")
    vm_path = inputs_root / MATERIAL["vm"]["basename"]
    spec = importlib.util.spec_from_file_location("_isolated_task_slot_source_vm", vm_path)
    require(spec is not None and spec.loader is not None, "ordinary pinned source module")
    vm = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = vm
    exec(compile(raw_by_role["vm"], str(vm_path), "exec", dont_inherit=True), vm.__dict__)
    require(vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192 and
            vm.SOURCE_BOUNDS["active_frames"] == 4 and
            vm.SOURCE_BOUNDS["instructions_per_block"] == 64 and
            vm.SOURCE_BOUNDS["physical_parameters"] == 16 and
            vm.SOURCE_BOUNDS["public_physical_parameters"] == 6, "unchanged consumer budgets and ABI")
    initial_counters = dict(vm.COUNTERS)
    program = vm.parse(source)
    task_rows, language_rows, observer_rows = [], [], []
    observed = {"admitted": 0, "refused": 0}
    files = {name: (output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\n")
             for name in ("task-cases", "language-conformance", "observer-refusals")}

    class TaskSlotSourceControls(unittest.TestCase):
        def test_00_frozen_helpers_and_interface(self):
            self.assertEqual(tuple(program.functions), tuple(vm.SIGNATURES))
            for name, expected_sha in HELPER_SHA256.items():
                start = source.index("fn " + name + "(")
                end = source.index("\nend\n", start) + len("\nend\n")
                self.assertEqual(hashlib.sha256(source[start:end].encode("ascii")).hexdigest(), expected_sha)
            self.assertEqual(tuple(t for _, t in program.functions[vm.EXPORTS[0]]["parameters"]),
                             ("readbuf", "mutbuf", "mutbuf"))
            self.assertEqual(program.functions["tw_ledger_valid"]["result"], "bool")
            self.assertEqual(program.functions["tw_write"]["result"], "u32")

        def test_01_complete_535_original_task_cases(self):
            for case in cases["cases"]:
                with self.subTest(id=case["id"]):
                    backing, roots, guards = [], [], []
                    for i, name in enumerate(ROOT_NAMES):
                        payload = bytes.fromhex(case["input"][name + "_hex"])
                        prefix = bytes([0xA0 + i]) * (16 + (case["ordinal"] + i) % 8)
                        suffix = bytes([0xD0 + i]) * 17
                        full = bytearray(prefix + payload + suffix)
                        backing.append(full)
                        roots.append(vm.RootView(full, len(prefix), len(payload), readonly=(i == 0)))
                        guards.append({"offset": len(prefix), "before_hex": bytes(full).hex()})
                    before_counts = dict(vm.COUNTERS)
                    result = vm.run(program, vm.EXPORTS[0], *roots)
                    delta = counter_delta(vm.COUNTERS, before_counts)
                    after = {name + "_hex": bytes(backing[i][root.offset:root.offset + root.length]).hex()
                             for i, (name, root) in enumerate(zip(ROOT_NAMES, roots))}
                    for guard, full in zip(guards, backing):
                        guard["after_hex"] = bytes(full).hex()
                    record = {"ordinal": case["ordinal"], "id": case["id"], "result": result,
                              "after": after, "guards": guards, "counter_delta": delta}
                    validate_observation(program, case, record)
                    observed["admitted" if result["return"] == 0 else "refused"] += 1
                    task_rows.append(record)
                    append_record(files["task-cases"], record)
            self.assertEqual(len(task_rows), 535)
            self.assertEqual(observed, {"admitted": 144, "refused": 391})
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
                        if "loan_parent_ids" in expected:
                            self.assertEqual([x[2] for x in result["loan_events"] if x[0] == "borrow.read"],
                                             expected["loan_parent_ids"])
                        record.update({"result": result, "counter_delta": counter_delta(vm.COUNTERS, before_counts),
                                       "after_backings": snapshot_backings(backings)})
                    self.assertEqual(snapshot_backings(backings), case.get("expected_backings", initial))
                    language_rows.append(record)
                    append_record(files["language-conformance"], record)
            self.assertEqual(len(language_rows), 37)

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
            self.assertEqual(len(language_rows), 79)

        def test_04_strict_observer_refusals(self):
            admitted = next(x for x in task_rows if x["result"]["return"] == 0)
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
            payload = bytearray.fromhex(root_change["after"]["request_hex"])
            payload[0] ^= 1
            root_change["after"]["request_hex"] = bytes(payload).hex()
            mutations.append(("readonly-root-changed", root_change))
            guard_change = copy.deepcopy(admitted)
            payload = bytearray.fromhex(guard_change["guards"][2]["after_hex"])
            payload[-1] ^= 1
            guard_change["guards"][2]["after_hex"] = bytes(payload).hex()
            mutations.append(("suffix-guard-changed", guard_change))
            wrong_load_source = copy.deepcopy(admitted)
            load = wrong_load_source["result"]["loads"][0]
            wrong_load_source["result"]["loads"][0] = ("native_task_consumed_slot_rearm_v1", *load[1:])
            mutations.append(("load-function-without-load-opcode", wrong_load_source))
            wrong_loan_source = copy.deepcopy(admitted)
            wrong_loan_source["result"]["loan_events"] = [
                (*event[:-1], "native_task_consumed_slot_rearm_v1:start")
                for event in wrong_loan_source["result"]["loan_events"]]
            mutations.append(("loan-block-without-loan-opcode", wrong_loan_source))
            for label, record in mutations:
                with self.subTest(id=label):
                    with self.assertRaises(ValueError) as caught:
                        validate_observation(program, case, record)
                    row = {"id": label, "exception": str(caught.exception), "subject_rerun": False}
                    observer_rows.append(row)
                    append_record(files["observer-refusals"], row)
            self.assertEqual(len(observer_rows), 10)
            complete_delta = counter_delta(vm.COUNTERS, initial_counters)
            self.assertEqual({key: complete_delta[key] for key in ("parses", "calls", "returns", "stores")},
                             {"parses": 80, "calls": 562, "returns": 555, "stores": 17284})

    test_log, inner_stdout, inner_stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr):
            outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(TaskSlotSourceControls))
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
        "schema": "heptakernel.task-slot-source-validation.actual-report.v1",
        "status": "PASS" if outcome.wasSuccessful() else "FAIL",
        "tests_run": outcome.testsRun, "errors": len(outcome.errors), "failures": len(outcome.failures),
        "error_details": [(str(test), text) for test, text in outcome.errors],
        "failure_details": [(str(test), text) for test, text in outcome.failures],
        "source_identity": identity(raw_by_role["subject"]),
        "consumer_identity": identity(raw_by_role["vm"]),
        "selection_identity": identity(selection_raw), "complete_cases_identity": identity(case_raw),
        "task_cases_returned": len(task_rows), "task_outcomes": observed,
        "language_records": len(language_rows), "observer_refusals": len(observer_rows),
        "counters": counter_delta(vm.COUNTERS, initial_counters),
        "bounds": {"instruction_fuel": 65536, "block_fuel": 8192, "active_frames": 4,
                   "physical_parameters": 16, "public_physical_parameters": 6,
                   "instructions_per_block": 64},
        "files": output_records,
        "scope": "Pure SOURCE interpretation of the frozen task-slot transition and independent language fixtures. No kernel scheduler, native code, compiler, guest, resource allocator or privileged execution.",
        "observer_scope": "Complete-root byte comparison; recorded byte-event replay; exact frozen store sequence; opcode-source eligibility; loan ID/parent-child balance and count consistency. Source load order and execution order across memory and loan lists are not independently proved.",
        "physical_reclamation": "Caller-owned quiescence and reclamation prerequisite remains untested and unchanged.",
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
