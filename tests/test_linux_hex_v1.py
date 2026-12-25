#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Twenty source-only controls for the bounded three-function Linux hex candidate.
These controls are unexecuted authoring material until a separate source job runs.
"""
import copy
import hashlib
import json
from pathlib import Path
import unittest

import linux_hex_v1_cases as cases
import linux_hex_v1_reference as reference
import linux_hex_v1_typed_vm as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_hex_v1.hepta"
FIXTURE = ROOT / "tests/fixtures/linux_hex_v1"
ABI = ROOT / "compatibility/native-linux-hex-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-hex-v1-linux-source-lock.json"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_REFUSALS = []
REFUSAL_OBSERVATIONS = []
ENTRIES = tuple(cases.ENTRIES)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def exact_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(exact_equal(left[k], right[k]) for k in left)
    if type(left) in (list, tuple):
        return len(left) == len(right) and all(exact_equal(x, y) for x, y in zip(left, right))
    return left == right


def hex_bytes(value):
    require(type(value) is str and len(value) % 2 == 0 and
            all(c in "0123456789abcdef" for c in value), "canonical complete hex")
    return bytes.fromhex(value)


def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}


def apply_function_edit(source, edit):
    start = source.index("fn " + edit["function"] + "(")
    stop = source.index("\nend", start) + 4
    body = source[start:stop]
    require(body.count(edit["old"]) == 1, "one exact edit in complete function")
    return source[:start] + body.replace(edit["old"], edit["new"], 1) + source[stop:]


def arguments_from_row(row):
    require(type(row) is dict and set(row) >= {"label", "entry", "arena_hex", "raw_words"}, "complete case fields")
    require(type(row["raw_words"]) is list and all(type(x) is str and
            (x == "0" or x.isascii() and x.isdecimal() and not x.startswith("0"))
            for x in row["raw_words"]), "canonical raw word strings")
    return bytes(hex_bytes(row["arena_hex"])), tuple(int(x) for x in row["raw_words"])


def validate_record(record, program, check_semantics=True):
    require(type(check_semantics) is bool, "explicit semantic observer mode")
    require(type(record) is dict and set(record) ==
            {"label", "entry", "alignment", "raw_words", "before", "after",
             "guarded_before", "guarded_after", "expected", "result"}, "exact observation fields")
    require(type(record["label"]) is str and bool(record["label"]), "nonempty exact label")
    entry = record["entry"]
    require(type(entry) is str and entry in ENTRIES, "exact declared entry")
    alignment = record["alignment"]
    require(type(alignment) is int and 0 <= alignment < 8, "exact alignment")
    words = record["raw_words"]
    arity = 1 if entry == ENTRIES[0] else 3
    require(type(words) is list and len(words) == arity and
            all(type(v) is int and 0 <= v <= reference.MASK64 for v in words), "complete raw-u64 words")
    before, after = hex_bytes(record["before"]), hex_bytes(record["after"])
    require(len(before) == len(after) and (entry != ENTRIES[0] or not before), "complete scalar/arena shape")
    guarded_before, guarded_after = hex_bytes(record["guarded_before"]), hex_bytes(record["guarded_after"])
    prefix = 32 + alignment
    require(guarded_before == b"\xd3" * prefix + before + b"\x6b" * 32, "original complete guarded allocation")
    require(guarded_after == b"\xd3" * prefix + after + b"\x6b" * 32, "both guards and complete arena")
    expected = reference.hex_reference(entry, before, *words)
    require(exact_equal(record["expected"], expected), "independent full reference fields")
    result = record["result"]
    fields = {"return", "instructions", "blocks", "loads", "stores", "memory_events",
              "block_visits", "active_frames_max"}
    require(type(result) is dict and set(result) in (fields, fields | {"block_states"}), "exact interpreter fields")
    require(type(result["return"]) is int and 0 <= result["return"] <= reference.MASK64, "exact return word")
    for key, bound in (("instructions", 65536), ("blocks", 8192), ("active_frames_max", 1)):
        require(type(result[key]) is int and 0 < result[key] <= bound, "bounded exact counter " + key)
    visits = result["block_visits"]
    require(type(visits) is dict and all(type(k) is str and type(v) is int and v > 0
                                       for k, v in visits.items()), "exact visit map")
    require(sum(visits.values()) == result["blocks"], "all actual block visits")
    instruction_total = 0
    for key, count in visits.items():
        require(key.count(":") == 1, "complete attributed block key")
        function, block = key.split(":")
        require(function in program and block in program[function]["blocks"], "known visited block")
        instruction_total += count * len(program[function]["blocks"][block]["instructions"])
    require(instruction_total == result["instructions"], "instruction count from full block trace")
    require(all(type(result[k]) is list for k in ("loads", "stores", "memory_events")), "original event lists")
    replay = bytearray(before)
    loads, stores = [], []
    for event in result["memory_events"]:
        require(type(event) is tuple and len(event) == 3, "exact memory event tuple")
        kind, offset, value = event
        require(type(kind) is str and kind in ("load", "store") and type(offset) is int and
                0 <= offset < len(replay) and type(value) is int and 0 <= value <= 255,
                "typed bounded memory event")
        if kind == "load":
            require(replay[offset] == value, "load observes every preceding overlapping store")
            loads.append((offset, value))
        else:
            replay[offset] = value
            stores.append((offset, value))
    require(bytes(replay) == after and exact_equal(stores, result["stores"]), "ordered stores reproduce whole arena")
    actual_loads = []
    for item in result["loads"]:
        require(type(item) is tuple and len(item) == 3 and type(item[0]) is str and
                item[0] in program and type(item[1]) is int and type(item[2]) is int,
                "exact attributed load")
        actual_loads.append((item[1], item[2]))
    require(exact_equal(actual_loads, loads), "ordered complete loads")
    if "block_states" in result:
        states = result["block_states"]
        require(type(states) is list and len(states) == result["blocks"], "complete scalar block trace")
        for state in states:
            require(type(state) is dict and set(state) == {"block", "scalars"} and
                    type(state["block"]) is str and state["block"].count(":") == 1, "exact scalar block state")
            function, block = state["block"].split(":")
            require(function in program and block in program[function]["blocks"], "known scalar trace block")
            expected_types = {name: typ for name, typ in program[function]["blocks"][block]["parameters"]
                              if typ not in ("readbuf", "mutbuf")}
            require(type(state["scalars"]) is dict and set(state["scalars"]) == set(expected_types),
                    "all scalar block arguments")
            require(all(type(value) is int and 0 <= value <= vm.LIMITS[expected_types[name]]
                        for name, value in state["scalars"].items()), "exact typed trace values")
    if check_semantics:
        require(result["return"] == expected["return"] and after.hex() == expected["after_hex"],
                "independent complete return and arena")
        require(exact_equal(result["memory_events"], expected["memory_events"]), "exact Linux ordered short-circuit memory events")
        if not expected["admitted"] or expected["path"] in ("scalar", "zero-count"):
            require(after == before and not result["memory_events"], "no-access path preserves complete arena")
        if entry != ENTRIES[0] and expected["admitted"] and expected["completed"]:
            dst = words[0]
            length = expected["completed"] if entry == ENTRIES[1] else 2 * expected["completed"]
            require(after[:dst] == before[:dst] and after[dst + length:] == before[dst + length:],
                    "only completed output bytes may change, including partial failure")
    return record


def observe(program, item, sink, alignment=0, trace=False, fuel=None, check_semantics=True):
    before, words = arguments_from_row(item)
    prefix = 32 + alignment
    root = bytearray(b"\xd3" * prefix + before + b"\x6b" * 32)
    guarded_before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(before)]
    supplied = words if item["entry"] == ENTRIES[0] else (view, *words)
    result = vm.run(program, item["entry"], *supplied, fuel=fuel, trace=trace)
    record = {"label": item["label"], "entry": item["entry"], "alignment": alignment,
              "raw_words": list(words), "before": before.hex(), "after": bytes(view).hex(),
              "guarded_before": guarded_before.hex(), "guarded_after": bytes(root).hex(),
              "expected": reference.hex_reference(item["entry"], before, *words), "result": result}
    validate_record(record, program, check_semantics)
    sink.append(record)
    return record


def reject_call(label, entry, action, counted_call, expected_message=None, arena=None):
    prior = dict(vm.COUNTERS)
    before = bytes(arena) if arena is not None else None
    try:
        action()
    except ValueError as error:
        message = str(error)
    else:
        raise AssertionError("expected actual interpreter rejection: " + label)
    delta = {key: vm.COUNTERS[key] - prior[key] for key in prior}
    require(delta["calls"] == counted_call and delta["returns"] == 0, "actual rejected-call accounting")
    if expected_message is not None:
        require(expected_message in message, "exact rejection family")
    REFUSAL_OBSERVATIONS.append({"label": label, "entry": entry, "counted_call": counted_call,
                                "error": message, "counter_delta": delta,
                                "arena_before_hex": before.hex() if before is not None else None,
                                "arena_after_hex": bytes(arena).hex() if arena is not None else None,
                                "returned_context": False})


class HexControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.program = vm.parse(cls.source)
        cls.abi = json.loads(ABI.read_text(encoding="utf-8"))
        cls.goldens = json.loads((FIXTURE / "literal-goldens.json").read_text(encoding="utf-8"))
        cls.byte_values = json.loads((FIXTURE / "all-byte-values.json").read_text(encoding="utf-8"))["values"]

    def test_01_exact_contract_and_resource_caps(self):
        self.assertEqual(tuple(self.program), ENTRIES)
        self.assertEqual(ENTRIES, vm.EXPORTS)
        blocks = [block for fn in self.program.values() for block in fn["blocks"].values()]
        self.assertEqual((len(self.program), len(blocks), sum(len(b["instructions"]) for b in blocks)), (3, 25, 150))
        self.assertEqual(max(len(b["parameters"]) for b in blocks), 15)
        self.assertEqual(max(sum(2 if typ == "mutbuf" else 1 for _, typ in b["parameters"]) for b in blocks), 16)
        self.assertEqual(max(len(b["instructions"]) for b in blocks), 14)
        self.assertEqual(self.abi["source_counts"], {"functions": 3, "blocks": 25, "instructions": 150})
        self.assertEqual(self.abi["expected_metadata_bytes"], 992)
        self.assertEqual(self.abi["domain"]["arena_max_bytes"], 8192)
        self.assertEqual(self.abi["domain"]["count_max"], 2048)
        self.assertEqual(self.abi["domain"]["each_logical_prefix_max_bytes"], 4096)
        for index, item in enumerate(self.abi["exports"]):
            self.assertEqual(item["name"], ENTRIES[index])
            self.assertEqual(item["parameter_codes"], [1] if index == 0 else [7, 1, 1, 1])
            self.assertEqual(item["effect_mask"], 0 if index == 0 else 14)
            self.assertEqual(item["scalar_register_words"], 1 if index == 0 else 5)
            self.assertEqual(item["output_argument_index"], None if index == 0 else 0)
            self.assertEqual(vm.INSTRUCTION_FUEL[item["name"]], 65536)
            self.assertEqual(vm.BLOCK_FUEL[item["name"]], 8192)

    def test_02_full_finite_corpus_and_order(self):
        digest = hashlib.sha256()
        count, total = 0, 0
        entries = {entry: 0 for entry in ENTRIES}
        labels = set()
        for ordinal, item in enumerate(cases.selected_cases()):
            encoded = (json.dumps(item, sort_keys=True, indent=2) + "\n").encode("ascii")
            digest.update(encoded)
            total += len(encoded)
            actual_item = {**item, "label": "%06d/" % ordinal + item["label"]}
            self.assertNotIn((actual_item["entry"], actual_item["label"]), labels)
            labels.add((actual_item["entry"], actual_item["label"]))
            observe(self.program, actual_item, OBSERVATIONS)
            entries[item["entry"]] += 1
            count += 1
        census = json.loads((FIXTURE / "case-census.json").read_text(encoding="utf-8"))
        self.assertEqual(count, census["count"])
        self.assertEqual(entries, census["entries"])
        self.assertEqual(total, census["ordered_complete_rows_identity"]["bytes"])
        self.assertEqual(digest.hexdigest(), census["ordered_complete_rows_identity"]["sha256"])

    def test_03_literal_full_roots_at_all_eight_offsets(self):
        self.assertEqual(len(self.goldens["rows"]), 128)
        for item in self.goldens["rows"]:
            for alignment in range(8):
                record = observe(self.program, item, GOLDEN_OBSERVATIONS, alignment=alignment)
                serialized = json.loads(json.dumps(record["expected"]))
                serialized["return"] = str(serialized["return"])
                self.assertTrue(exact_equal(serialized, item["expected"]))

    def test_04_exhaustive_256_character_values_and_low8(self):
        self.assertEqual(len(self.byte_values), 256)
        for byte in range(256):
            self.assertEqual(reference.digit(byte), self.byte_values[byte])
            for high in (1 << 8, 1 << 56):
                item = cases.row("all-byte-high/%d/%d" % (byte, high), 0, (), (high | byte,))
                record = observe(self.program, item, PROPERTY_OBSERVATIONS)
                self.assertEqual(record["result"]["return"], self.byte_values[byte] & reference.MASK64)
                self.assertEqual(record["result"]["memory_events"], [])

    def test_05_all_byte_values_after_one_completed_pair(self):
        for byte in range(256):
            for half in range(2):
                data = bytearray(b"4110......")
                data[2 + half] = byte
                item = cases.row("second-pair-byte/%d/%d" % (byte, half), 1, data, (6, 0, 2))
                record = observe(self.program, item, PROPERTY_OBSERVATIONS)
                self.assertEqual(bytes.fromhex(record["after"])[6], 65)
                if reference.digit(byte) < 0:
                    self.assertEqual(record["expected"]["completed"], 1)
                    self.assertEqual(record["result"]["return"], reference.INVALID_CHARACTER)
                    self.assertEqual(len(record["result"]["loads"]), 3 + half)
                    self.assertEqual(len(record["result"]["stores"]), 1)

    def test_06_all_binary_bytes_lowercase_and_roundtrip(self):
        original = bytes(range(256))
        arena = original + bytes([165]) * 512
        encoded = observe(self.program, cases.row("all-binary-encode", 2, arena, (256, 0, 256)), PROPERTY_OBSERVATIONS)
        after = bytes.fromhex(encoded["after"])
        self.assertEqual(after[256:], original.hex().encode("ascii"))
        self.assertEqual(encoded["result"]["return"], 768)
        decoded = observe(self.program, cases.row("all-binary-decode", 1, after, (0, 256, 256)), PROPERTY_OBSERVATIONS)
        self.assertEqual(bytes.fromhex(decoded["after"])[:256], original)
        self.assertEqual(len(encoded["result"]["stores"]), 512)
        self.assertEqual(len(decoded["result"]["stores"]), 256)

    def test_07_capacity_before_zero_and_raw_destination_return(self):
        for entry in (1, 2):
            for length in (0, 1, 8192, 8193):
                for dst in (0, reference.MASK64):
                    for src in (0, reference.MASK64):
                        record = observe(self.program, cases.row("capacity-zero", entry, bytes(length), (dst, src, 0)), PROPERTY_OBSERVATIONS)
                        expected = reference.CALLER_REFUSAL if length > 8192 else (0 if entry == 1 else dst)
                        self.assertEqual(record["result"]["return"], expected)
                        self.assertEqual(record["result"]["memory_events"], [])
                        self.assertEqual(record["before"], record["after"])

    def test_08_full_u64_count_offsets_and_both_complete_extents(self):
        for entry in (1, 2):
            for count in (2049, (1 << 32) + 1, 1 << 63, reference.MASK64):
                record = observe(self.program, cases.row("full-count", entry, bytes([49]) * 8192, (0, 0, count)), PROPERTY_OBSERVATIONS)
                self.assertEqual(record["expected"]["path"], "count")
            for slot in (0, 1):
                for offset in (1 << 32, 1 << 63, reference.MASK64):
                    words = [2, 0, 1]
                    words[slot] = offset
                    record = observe(self.program, cases.row("full-offset", entry, b"012345", words), PROPERTY_OBSERVATIONS)
                    self.assertEqual(record["expected"]["path"], "offset")
            for length, dst, src in ((2, 2, 0), (2, 0, 2), (1, 0, 0), (3, 2, 2)):
                record = observe(self.program, cases.row("both-extents", entry, bytes([49]) * length, (dst, src, 1)), PROPERTY_OBSERVATIONS)
                self.assertEqual(record["result"]["return"], reference.CALLER_REFUSAL)
                self.assertEqual(record["result"]["memory_events"], [])

    def test_09_every_partial_failure_position_preserves_prefix(self):
        for at in range(16):
            for half in range(2):
                arena = bytearray(b"." + b"41" * 16 + b"." * 31)
                arena[1 + 2 * at + half] = 47
                record = observe(self.program, cases.row("partial-position/%d/%d" % (at, half), 1, arena, (40, 1, 16)),
                                 PROPERTY_OBSERVATIONS, alignment=at % 8)
                self.assertEqual(record["result"]["return"], reference.INVALID_CHARACTER)
                self.assertEqual(record["expected"]["completed"], at)
                self.assertEqual(len(record["result"]["loads"]), 2 * at + 1 + half)
                self.assertEqual(len(record["result"]["stores"]), at)
                after = bytes.fromhex(record["after"])
                self.assertEqual(after[40:40 + at], b"A" * at)
                self.assertEqual(after[40 + at:], arena[40 + at:])

    def test_10_live_overlap_and_snapshot_counterexamples(self):
        examples = (
            (1, b"41424344________", (2, 0, 4), "343141a2434434345f5f5f5f5f5f5f5f", "34314142434434345f5f5f5f5f5f5f5f"),
            (2, bytes.fromhex("abcdef000000000000"), (1, 0, 3), "ab6162363136320000", "ab6162636465660000"),
            (2, bytes.fromhex("abcdef000000000000"), (0, 0, 3), "616236323336000000", "616263646566000000"))
        for index, (entry, arena, words, expected, snapshot) in enumerate(examples):
            record = observe(self.program, cases.row("live-feedback/%d" % index, entry, arena, words), PROPERTY_OBSERVATIONS, trace=True)
            self.assertEqual(record["after"], expected)
            self.assertNotEqual(record["after"], snapshot)

    def test_11_high_failure_does_not_read_low(self):
        for byte in (16, 25, 47, 58, 64, 71, 103, 255):
            high = observe(self.program, cases.row("invalid-high-no-low", 1, (byte, 255, 90, 90), (2, 0, 1)), PROPERTY_OBSERVATIONS)
            self.assertEqual(high["result"]["memory_events"], [("load", 0, byte)])
            low = observe(self.program, cases.row("invalid-low-no-store", 1, (49, byte, 90, 90), (2, 0, 1)), PROPERTY_OBSERVATIONS)
            self.assertEqual(low["result"]["memory_events"], [("load", 0, 49), ("load", 1, byte)])
            self.assertEqual(high["result"]["return"], reference.INVALID_CHARACTER)
            self.assertEqual(low["result"]["return"], reference.INVALID_CHARACTER)

    def test_12_full_domain_cost_and_late_failure_bounds(self):
        for count in (1, 2, 3, 7, 31, 255, 2048):
            for entry in (1, 2):
                source = b"ff" * count if entry == 1 else bytes([171]) * count
                arena = source + bytes([90]) * (count if entry == 1 else 2 * count)
                dst = len(source)
                record = observe(self.program, cases.row("exact-cost/%d/%d" % (entry, count), entry, arena, (dst, 0, count)), PROPERTY_OBSERVATIONS)
                self.assertEqual(record["result"]["instructions"], 39 + 29 * count if entry == 1 else 37 + 18 * count)
                self.assertEqual(record["result"]["blocks"], 7 + 3 * count if entry == 1 else 7 + 2 * count)
                self.assertEqual(record["result"]["active_frames_max"], 1)
        for half in range(2):
            arena = bytearray(b"11" * 2048 + bytes(2048))
            arena[4094 + half] = 47
            record = observe(self.program, cases.row("late-error-cost", 1, arena, (4096, 0, 2048)), PROPERTY_OBSERVATIONS)
            self.assertEqual(record["result"]["instructions"], 59413 + 12 * half)
            self.assertEqual(record["result"]["blocks"], 6149 + half)

    def test_13_instruction_fuel_is_not_relaxed(self):
        reject_call("instruction-fuel/scalar", ENTRIES[0],
                    lambda: vm.run(self.program, ENTRIES[0], 48, fuel=19), 1, "instruction fuel")
        for entry in (1, 2):
            before = b"4142...." if entry == 1 else bytes.fromhex("abcd000000000000")
            root = bytearray(b"\xd3" * 32 + before + b"\x6b" * 32)
            view = memoryview(root)[32:32 + len(before)]
            exact = 97 if entry == 1 else 73
            reject_call("instruction-fuel/" + str(entry), ENTRIES[entry],
                        lambda: vm.run(self.program, ENTRIES[entry], view, 4, 0, 2, fuel=exact - 1),
                        1, "instruction fuel", root)
            self.assertEqual(root[:32], b"\xd3" * 32)
            self.assertEqual(root[-32:], b"\x6b" * 32)

    def test_14_block_fuel_and_checked_u8_shift_boundaries(self):
        for entry in (1, 2):
            before = b"4142...." if entry == 1 else bytes.fromhex("abcd000000000000")
            root = bytearray(b"\xd3" * 32 + before + b"\x6b" * 32)
            view = memoryview(root)[32:32 + len(before)]
            previous = vm.BLOCK_FUEL[ENTRIES[entry]]
            vm.BLOCK_FUEL[ENTRIES[entry]] = (13 if entry == 1 else 11) - 1
            try:
                reject_call("block-fuel/" + str(entry), ENTRIES[entry],
                            lambda: vm.run(self.program, ENTRIES[entry], view, 4, 0, 2),
                            1, "block fuel", root)
            finally:
                vm.BLOCK_FUEL[ENTRIES[entry]] = previous
            self.assertEqual(root[:32], b"\xd3" * 32)
            self.assertEqual(root[-32:], b"\x6b" * 32)
        edit = {"function": ENTRIES[2], "old": 'in_four:u8 = const() {"value":4}',
                "new": 'in_four:u8 = const() {"value":8}'}
        changed = vm.parse(apply_function_edit(self.source, edit))
        arena = bytearray((171, 0, 0, 0))
        reject_call("checked-shift/u8-count8", ENTRIES[2],
                    lambda: vm.run(changed, ENTRIES[2], arena, 1, 0, 1), 1, "checked shift range", arena)
        self.assertEqual(arena, bytearray((171, 0, 0, 0)))

    def test_15_normal_error_values_and_caller_refusal_are_distinct(self):
        samples = (
            cases.row("scalar-minus-one", 0, (), (47,)),
            cases.row("invalid-character", 1, b"41/0....", (4, 0, 2)),
            cases.row("caller-count-refusal", 1, b"41......", (4, 0, 2049)),
            cases.row("zero-pointer-token-collision", 2, (), (reference.CALLER_REFUSAL, reference.MASK64, 0)),
            cases.row("zero-pointer-maximum", 2, (), (reference.MASK64, reference.MASK64, 0)),
            cases.row("exact-empty-decode", 1, (), (reference.MASK64, reference.MASK64, 0)))
        records = [observe(self.program, row, PROPERTY_OBSERVATIONS) for row in samples]
        self.assertEqual(records[0]["result"]["return"], reference.MASK64)
        self.assertEqual(records[1]["result"]["return"], reference.INVALID_CHARACTER)
        self.assertTrue(records[1]["expected"]["admitted"])
        self.assertEqual(records[1]["expected"]["completed"], 1)
        self.assertEqual(records[2]["result"]["return"], reference.CALLER_REFUSAL)
        self.assertFalse(records[2]["expected"]["admitted"])
        self.assertEqual(records[3]["result"]["return"], reference.CALLER_REFUSAL)
        self.assertTrue(records[3]["expected"]["admitted"])
        self.assertEqual(records[4]["result"]["return"], reference.MASK64)
        self.assertEqual(records[5]["result"]["return"], 0)

    def test_16_semantic_mutants_must_return_a_distinct_observation(self):
        items = json.loads((FIXTURE / "semantic-mutants.json").read_text(encoding="utf-8"))["mutants"]
        self.assertEqual(len(items), 16)
        for edit in items:
            changed = vm.parse(apply_function_edit(self.source, edit))
            record = observe(changed, edit["witness"], MUTANT_OBSERVATIONS, check_semantics=False)
            expected = record["expected"]
            self.assertFalse(record["result"]["return"] == expected["return"] and
                             record["after"] == expected["after_hex"] and
                             exact_equal(record["result"]["memory_events"], expected["memory_events"]),
                             edit["label"])

    def test_17_parser_and_type_refusals(self):
        edits = json.loads((FIXTURE / "parser-refusals.json").read_text(encoding="utf-8"))["edits"]
        self.assertEqual(len(edits), 16)
        for edit in edits:
            source = apply_function_edit(self.source, edit)
            prior = dict(vm.COUNTERS)
            with self.assertRaises(ValueError):
                vm.parse(source)
            delta = {key: vm.COUNTERS[key] - prior[key] for key in prior}
            self.assertEqual(delta["parses"], 1)
            self.assertTrue(all(value == 0 for key, value in delta.items() if key != "parses"))
            PARSER_REFUSALS.append({"label": edit["label"], "function": edit["function"],
                                   "source_identity": identity(source.encode("utf-8")),
                                   "counter_delta": delta, "rejected": True})

    def test_18_exact_python_types_and_external_view_boundary(self):
        bad_values = (True, 1.0, -1, reference.MASK64 + 1, None, "1")
        for index, value in enumerate(bad_values):
            reject_call("scalar-type/" + str(index), ENTRIES[0],
                        lambda: vm.run(self.program, ENTRIES[0], value), 0)
        reject_call("scalar-missing", ENTRIES[0], lambda: vm.run(self.program, ENTRIES[0]), 0)
        reject_call("scalar-extra", ENTRIES[0], lambda: vm.run(self.program, ENTRIES[0], 0, 0), 0)
        for entry in ENTRIES[1:]:
            bad_roots = (b"", None, [], memoryview(b"1234"), memoryview(bytearray(8))[::2],
                         memoryview(bytearray(8)).cast("B", shape=[2, 4]),
                         memoryview(bytearray(8)).cast("H"))
            for index, root in enumerate(bad_roots):
                reject_call("root-type/" + str(index), entry, lambda: vm.run(self.program, entry, root, 0, 0, 0), 0)
            for slot in range(3):
                for index, value in enumerate(bad_values):
                    words = [0, 0, 0]
                    words[slot] = value
                    reject_call("raw-type/%d/%d" % (slot, index), entry,
                                lambda: vm.run(self.program, entry, bytearray(), *words), 0)
            reject_call("buffer-missing", entry, lambda: vm.run(self.program, entry, bytearray(), 0, 0), 0)
            reject_call("buffer-extra", entry, lambda: vm.run(self.program, entry, bytearray(), 0, 0, 0, 0), 0)
        for entry in ENTRIES:
            arguments = (0,) if entry == ENTRIES[0] else (bytearray(), 0, 0, 0)
            for value in (True, 0, 65537):
                reject_call("bad-fuel/" + str(value), entry,
                            lambda: vm.run(self.program, entry, *arguments, fuel=value), 0)
            reject_call("bad-trace", entry, lambda: vm.run(self.program, entry, *arguments, trace=1), 0)

    def test_19_strict_observer_rejects_typed_and_incomplete_records(self):
        baseline = observe(self.program, cases.row("observer-baseline", 1, b"12ab........", (6, 0, 2)),
                           PROPERTY_OBSERVATIONS, trace=True)
        mutations = [
            ("extra-field", lambda r: r.__setitem__("extra", 0)),
            ("empty-label", lambda r: r.__setitem__("label", "")),
            ("numeric-label", lambda r: r.__setitem__("label", 1)),
            ("unknown-entry", lambda r: r.__setitem__("entry", "unknown")),
            ("bool-alignment", lambda r: r.__setitem__("alignment", True)),
            ("alignment-eight", lambda r: r.__setitem__("alignment", 8)),
            ("raw-arity", lambda r: r["raw_words"].append(0)),
            ("raw-float", lambda r: r["raw_words"].__setitem__(0, 6.0)),
            ("raw-negative", lambda r: r["raw_words"].__setitem__(0, -1)),
            ("raw-bool", lambda r: r["raw_words"].__setitem__(0, True)),
            ("noncanonical-hex", lambda r: r.__setitem__("before", r["before"].upper())),
            ("truncated-before", lambda r: r.__setitem__("before", r["before"][:-2])),
            ("wrong-after", lambda r: r.__setitem__("after", "00" + r["after"][2:])),
            ("before-guard", lambda r: r.__setitem__("guarded_before", "00" + r["guarded_before"][2:])),
            ("after-guard", lambda r: r.__setitem__("guarded_after", r["guarded_after"][:-2] + "00")),
            ("expected-return", lambda r: r["expected"].__setitem__("return", 1)),
            ("expected-return-bool", lambda r: r["expected"].__setitem__("return", False)),
            ("expected-path", lambda r: r["expected"].__setitem__("path", "invalid-low")),
            ("expected-completed", lambda r: r["expected"].__setitem__("completed", 1)),
            ("expected-admission", lambda r: r["expected"].__setitem__("admitted", False)),
            ("return-bool", lambda r: r["result"].__setitem__("return", False)),
            ("return-range", lambda r: r["result"].__setitem__("return", 1 << 64)),
            ("instructions-bool", lambda r: r["result"].__setitem__("instructions", True)),
            ("instructions-value", lambda r: r["result"].__setitem__("instructions", r["result"]["instructions"] + 1)),
            ("blocks-zero", lambda r: r["result"].__setitem__("blocks", 0)),
            ("frames-two", lambda r: r["result"].__setitem__("active_frames_max", 2)),
            ("empty-visits", lambda r: r["result"]["block_visits"].clear()),
            ("loads-type", lambda r: r["result"].__setitem__("loads", 0)),
            ("store-order", lambda r: r["result"]["stores"].reverse()),
            ("missing-load", lambda r: r["result"]["memory_events"].pop(0)),
            ("event-not-tuple", lambda r: r["result"]["memory_events"].__setitem__(0, list(r["result"]["memory_events"][0]))),
            ("unknown-block", lambda r: r["result"].__setitem__("block_visits", {"unknown:start": r["result"]["blocks"]})),
        ]
        self.assertEqual(len(mutations), 32)
        for label, mutate in mutations:
            record = copy.deepcopy(baseline)
            mutate(record)
            prior = dict(vm.COUNTERS)
            with self.assertRaises(AssertionError):
                validate_record(record, self.program)
            delta = {key: vm.COUNTERS[key] - prior[key] for key in prior}
            self.assertTrue(all(value == 0 for value in delta.values()))
            REFUSAL_OBSERVATIONS.append({"label": "observer/" + label, "entry": ENTRIES[1],
                                        "counted_call": 0, "rejected": True, "counter_delta": delta,
                                        "returned_context": False})

    def test_20_pinned_sources_whole_inverses_and_actual_accounting(self):
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["source_files"]), 23)
        for item in lock["source_files"]:
            self.assertEqual(identity((ROOT / item["path"]).read_bytes()),
                             {key: item[key] for key in ("bytes", "sha256", "git_blob")})
        self.assertEqual(identity(SOURCE.read_bytes()),
                         {key: self.abi["source_identity"][key] for key in ("bytes", "sha256", "git_blob")})
        inverses = json.loads((FIXTURE / "source-inverses.json").read_text(encoding="utf-8"))["transforms"]
        self.assertEqual(len(inverses), 5)
        for proof in inverses:
            text = (ROOT / proof["child_path"]).read_text(encoding="utf-8")
            self.assertEqual(identity(text.encode("utf-8")),
                             {key: proof["child"][key] for key in ("bytes", "sha256", "git_blob")})
            for edit in reversed(proof["edits"]):
                self.assertEqual(text.count(edit["new"]), 1)
                text = text.replace(edit["new"], edit["old"], 1)
                self.assertEqual(identity(text.encode("utf-8")),
                                 {key: edit["state_before"][key] for key in ("bytes", "sha256", "git_blob")})
            self.assertEqual(text, (ROOT / proof["parent_path"]).read_text(encoding="utf-8"))
        streams = (OBSERVATIONS, GOLDEN_OBSERVATIONS, PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS)
        self.assertEqual([len(stream) for stream in streams], [3416, 1024, 1160, 16])
        self.assertEqual(len(PARSER_REFUSALS), 16)
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 112)
        returned = [row for stream in streams for row in stream]
        nonreturn = [row for row in REFUSAL_OBSERVATIONS if row["counted_call"] == 1]
        self.assertEqual(len(nonreturn), 6)
        self.assertEqual(vm.COUNTERS["parses"], 34)
        self.assertEqual(vm.COUNTERS["calls"], len(returned) + len(nonreturn))
        self.assertEqual(vm.COUNTERS["returns"], len(returned))
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        for key in ("instructions", "blocks"):
            self.assertEqual(vm.COUNTERS[key],
                             sum(row["result"][key] for row in returned) +
                             sum(row["counter_delta"][key] for row in nonreturn))
        for key in ("loads", "stores"):
            self.assertEqual(vm.COUNTERS[key],
                             sum(len(row["result"][key]) for row in returned) +
                             sum(row["counter_delta"][key] for row in nonreturn))


if __name__ == "__main__":
    unittest.main()
