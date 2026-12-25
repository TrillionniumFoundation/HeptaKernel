#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Twenty source-only controls for the isolated live-overlap Fold candidate.

No compiler, native loader or shared runtime is invoked. Actual VM counters and
results belong to the separate source qualification process, not this authoring.
"""
import copy
import hashlib
import json
from pathlib import Path
import unittest

import linux_bitmap_fold_v1_cases as cases
import linux_bitmap_fold_v1_reference as reference
import linux_bitmap_fold_v1_typed_vm as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_fold_v1.hepta"
FIXTURE = ROOT / "tests/fixtures/linux_bitmap_fold_v1"
ABI = ROOT / "compatibility/native-linux-bitmap-fold-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-bitmap-fold-v1-linux-source-lock.json"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_REFUSALS = []
REFUSAL_OBSERVATIONS = []
ENTRIES = dict(cases.ENTRIES)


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
    return (bytes.fromhex(row["arena_hex"]), int(row["dst"]), int(row["orig"]),
            int(row["raw_size"]), int(row["raw_nbits"]))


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
    require(type(words) is list and len(words) == 4 and
            all(type(v) is int and 0 <= v <= reference.MASK64 for v in words), "four complete raw-u64 words")
    before, after = hex_bytes(record["before"]), hex_bytes(record["after"])
    require(len(before) == len(after), "full variable arena length")
    guarded_before, guarded_after = hex_bytes(record["guarded_before"]), hex_bytes(record["guarded_after"])
    prefix = 32 + alignment
    require(guarded_before == b"\xd3" * prefix + before + b"\x6b" * 32, "original complete guarded allocation")
    require(guarded_after == b"\xd3" * prefix + after + b"\x6b" * 32, "both guards and complete arena")
    expected = reference.fold_reference(before, *words, ENTRIES[entry])
    require(exact_equal(record["expected"], expected), "independent full reference fields")
    result = record["result"]
    fields = {"return", "instructions", "blocks", "loads", "stores", "memory_events",
              "block_visits", "active_frames_max"}
    require(type(result) is dict and set(result) in (fields, fields | {"block_states"}), "exact interpreter fields")
    require(type(result["return"]) is int and 0 <= result["return"] <= reference.MASK64, "exact return word")
    for key, bound in (("instructions", 65536), ("blocks", 8192), ("active_frames_max", 4)):
        require(type(result[key]) is int and 0 < result[key] <= bound, "bounded exact counter " + key)
    visits = result["block_visits"]
    require(type(visits) is dict and all(type(k) is str and type(v) is int and v > 0
                                       for k, v in visits.items()), "exact visit map")
    require(sum(visits.values()) == result["blocks"], "all actual block visits")
    instruction_total = 0
    for key, count in visits.items():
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
            require(replay[offset] == value, "load observes preceding stores in the same arena")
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
            require(type(state) is dict and set(state) == {"block", "scalars"}, "exact scalar block state")
            function, block = state["block"].split(":")
            expected_types = {name: typ for name, typ in program[function]["blocks"][block]["parameters"]
                              if typ not in ("readbuf", "mutbuf")}
            require(type(state["scalars"]) is dict and set(state["scalars"]) == set(expected_types),
                    "all scalar block arguments")
            require(all(type(value) is int and 0 <= value <= vm.LIMITS[expected_types[name]]
                        for name, value in state["scalars"].items()), "exact typed trace values")
    if check_semantics:
        require(result["return"] == expected["return"] and after.hex() == expected["after_hex"],
                "full independent value and arena")
        if expected["return"] == reference.EINVAL:
            require(after == before and not result["stores"], "all refusals preserve the whole arena")
            if expected["path"] != "undefined-modulo":
                require(not result["loads"], "preflight refusal precedes every load")
        elif expected["extent"] is None:
            require(not result["memory_events"] and after == before, "alias/zero no-access path")
        else:
            dst, _, _, _ = words
            end = dst + expected["extent"]
            require(after[:dst] == before[:dst] and after[end:] == before[end:], "outside destination unchanged")
    return record


def observe(program, label, entry, data, dst, orig, size, nbits, sink,
            alignment=0, trace=False, fuel=None, check_semantics=True):
    before = bytes(data)
    prefix = 32 + alignment
    root = bytearray(b"\xd3" * prefix + before + b"\x6b" * 32)
    guarded_before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(before)]
    result = vm.run(program, entry, view, dst, orig, size, nbits, fuel=fuel, trace=trace)
    record = {"label": label, "entry": entry, "alignment": alignment,
              "raw_words": [dst, orig, size, nbits], "before": before.hex(), "after": bytes(view).hex(),
              "guarded_before": guarded_before.hex(), "guarded_after": bytes(root).hex(),
              "expected": reference.fold_reference(before, dst, orig, size, nbits, ENTRIES[entry]),
              "result": result}
    validate_record(record, program, check_semantics)
    sink.append(record)
    return record


class FoldControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.program = vm.parse(cls.source)
        cls.abi = json.loads(ABI.read_text(encoding="utf-8"))
        cls.goldens = json.loads((FIXTURE / "literal-goldens.json").read_text(encoding="utf-8"))

    def test_01_exact_typed_contract_and_limits(self):
        self.assertEqual(tuple(self.program), tuple(vm.SIGNATURES))
        self.assertEqual(len(self.program), 19)
        blocks = [b for f in self.program.values() for b in f["blocks"].values()]
        self.assertEqual(len(blocks), 135)
        self.assertEqual(sum(len(b["instructions"]) for b in blocks), 792)
        self.assertEqual(max(len(b["parameters"]) for b in blocks), 15)
        self.assertEqual(max(sum(2 if t == "mutbuf" else 1 for _, t in b["parameters"])
                             for b in blocks), 16)
        self.assertEqual(self.abi["source_counts"], {"functions": 19, "blocks": 135, "instructions": 792})
        self.assertEqual(self.abi["expected_metadata_bytes"], 672)
        self.assertEqual(self.abi["source_interpreter_bounds"]["active_frames"], 4)
        for row in self.abi["exports"]:
            self.assertEqual(row["parameter_codes"], [7, 1, 1, 1, 1])
            self.assertEqual(row["scalar_register_words"], 6)
            self.assertEqual(row["effect_mask"], 14)
            self.assertEqual(row["output_argument_index"], 0)
            self.assertEqual(vm.INSTRUCTION_FUEL[row["name"]], 65536)
            self.assertEqual(vm.BLOCK_FUEL[row["name"]], 8192)

    def test_02_complete_finite_corpus(self):
        count = 0
        names = set()
        for ordinal, item in enumerate(cases.selected_cases()):
            label = str(ordinal).zfill(6) + "/" + item["label"]
            self.assertNotIn((item["entry"], label), names)
            names.add((item["entry"], label))
            observe(self.program, label, item["entry"], *item["arguments"], OBSERVATIONS)
            count += 1
        self.assertEqual(count, 2618)

    def test_03_full_literal_results_at_eight_offsets(self):
        self.assertEqual(self.goldens["tuple_count"], 64)
        self.assertEqual(self.goldens["profile_observations"], 128)
        self.assertEqual(len(self.goldens["rows"]), 128)
        for row in self.goldens["rows"]:
            self.assertEqual(ENTRIES[row["entry"]], row["word_bits"])
            for alignment in range(8):
                record = observe(self.program, row["label"], row["entry"],
                                 *arguments_from_row(row), GOLDEN_OBSERVATIONS,
                                 alignment=alignment)
                value = record["expected"]
                serialized = {**value, "return": str(value["return"]),
                              "size": str(value["size"]), "nbits": str(value["nbits"])}
                self.assertTrue(exact_equal(serialized, row["expected"]))

    def test_04_capture_alias_zero_order(self):
        for entry in ENTRIES:
            for length in (0, 1, 8192, 8193):
                for alias in (False, True):
                    record = observe(self.program, "capture-alias-zero", entry, bytes([90]) * length,
                                     reference.MASK64, reference.MASK64 if alias else 0,
                                     0, 1 << 63, PROPERTY_OBSERVATIONS)
                    expected = reference.EINVAL if length > 8192 else 0
                    self.assertEqual(record["result"]["return"], expected)
                    self.assertEqual(record["result"]["memory_events"], [])

    def test_05_full_raw_words_and_extent_order(self):
        for entry in ENTRIES:
            for high in (0, 1 << 32, 1 << 63, 0xffffffff00000000):
                observe(self.program, "both-low32", entry, bytes([165]) * 32,
                        16, 0, high | 7, high | 17, PROPERTY_OBSERVATIONS)
            for offset in (1 << 32, (1 << 63) + 1, reference.MASK64):
                for slot in (0, 1):
                    offsets = [16, 0]
                    offsets[slot] = offset
                    r = observe(self.program, "wide-byte-offset", entry, bytes([165]) * 32,
                                *offsets, 7, 17, PROPERTY_OBSERVATIONS)
                    self.assertEqual(r["result"]["return"], reference.EINVAL)
            r = observe(self.program, "count-before-offset", entry, bytes([165]) * 32,
                        reference.MASK64, 0, 1, 32769, PROPERTY_OBSERVATIONS)
            self.assertEqual(r["expected"]["path"], "count")

    def test_06_complete_word_prefixes(self):
        for entry, width in ENTRIES.items():
            unit = width // 8
            for length, dst, orig, accepted in ((2 * unit, unit, 0, True),
                                                (2 * unit - 1, unit, 0, False),
                                                (2 * unit, 0, unit, True),
                                                (2 * unit - 1, 0, unit, False)):
                r = observe(self.program, "complete-word", entry, bytes([255]) * length,
                            dst, orig, 1, 1, PROPERTY_OBSERVATIONS)
                self.assertEqual(r["result"]["return"], 0 if accepted else reference.EINVAL)
        for entry, expected in ((vm.EXPORTS[0], 0), (vm.EXPORTS[1], reference.EINVAL)):
            r = observe(self.program, "profile-different-extent", entry, bytes([255]) * 8,
                        4, 0, 1, 1, PROPERTY_OBSERVATIONS)
            self.assertEqual(r["result"]["return"], expected)

    def test_07_zero_size_defined_and_undefined_paths(self):
        examples = ((bytes(16), 8, 0, 64, 0),
                    (bytes([1]) * 16, 1, 0, 17, reference.EINVAL),
                    (bytes([255]) * 16, 0, 1, 17, 0),
                    (bytes([255]) * 16, 0, 1, 64, reference.EINVAL))
        for entry in ENTRIES:
            for data, dst, orig, count, expected in examples:
                r = observe(self.program, "zero-size-domain", entry, data, dst, orig,
                            0, count, PROPERTY_OBSERVATIONS)
                self.assertEqual(r["result"]["return"], expected)
                if expected:
                    self.assertEqual(r["before"], r["after"])
                    self.assertEqual(r["result"]["stores"], [])

    def test_08_live_feedback_discriminating_literals(self):
        labels = {"backward-wrap-once-0x79", "seed-above-prefix-P-survives",
                  "live-copy-final-byte-mask"}
        for row in self.goldens["rows"]:
            if row["label"] not in labels:
                continue
            r = observe(self.program, row["label"], row["entry"], *arguments_from_row(row),
                        PROPERTY_OBSERVATIONS)
            after = bytes.fromhex(r["after"])
            if row["label"] == "backward-wrap-once-0x79":
                self.assertEqual(after[1], 0x79)
                self.assertNotEqual(after[1], 0x7f)
            elif row["label"] == "seed-above-prefix-P-survives":
                self.assertEqual(after[3] & 0x40, 0x40)
            else:
                self.assertEqual(after[1:4], bytes([0x81, 0x81, 1]))

    def test_09_copy_branch_and_partial_tail(self):
        for entry in ENTRIES:
            for count in (1, 7, 8, 9, 17, 65, 129):
                for size in (count, count + 1):
                    for dst, orig in ((1, 0), (0, 1), (32, 0)):
                        r = observe(self.program, "size-at-least-count", entry,
                                    bytes([129]) * 64, dst, orig, size, count,
                                    PROPERTY_OBSERVATIONS)
                        self.assertIn("fold_engine:copy", r["result"]["block_visits"])
                        extent = r["expected"]["extent"]
                        value = int.from_bytes(bytes.fromhex(r["after"])[dst:dst + extent], "little")
                        self.assertEqual(value >> count, 0)

    def test_10_actual_route_and_scalar_trace(self):
        routes = ((16, 0, 0, 65, "zero_probe"),
                  (1, 0, 257, 257, "copy"),
                  (1, 0, 7, 15, "small"),
                  (2, 0, 65, 257, "q0"),
                  (10, 0, 65, 257, "q1"),
                  (20, 0, 65, 257, "gather_setup"),
                  (0, 8, 65, 257, "gather_setup"),
                  (40, 0, 65, 257, "gather_setup"))
        for entry in ENTRIES:
            for dst, orig, size, count, block in routes:
                data = bytes(80) if size == 0 else bytes((i * 37 + 90) & 255 for i in range(80))
                r = observe(self.program, "route-" + block, entry, data, dst, orig,
                            size, count, PROPERTY_OBSERVATIONS, trace=True)
                self.assertIn("fold_engine:" + block, r["result"]["block_visits"])
                self.assertEqual(len(r["result"]["block_states"]), r["result"]["blocks"])

    def test_11_full_domain_cost_envelopes(self):
        for entry in ENTRIES:
            for dst, orig, size in ((4096, 0, 67), (1, 0, 1),
                                    (2048, 0, 16384), (0, 1, 0)):
                r = observe(self.program, "full-32768-domain", entry, bytes([255]) * 8192,
                            dst, orig, size, 32768, PROPERTY_OBSERVATIONS)
                self.assertLessEqual(r["result"]["instructions"], 64273)
                self.assertLessEqual(r["result"]["blocks"], 8047)
                self.assertLessEqual(r["result"]["active_frames_max"], 4)

    def test_12_instruction_fuel_boundary(self):
        for entry in ENTRIES:
            r = observe(self.program, "fuel-original", entry, bytes([165]) * 16,
                        0, 0, 0, reference.MASK64, PROPERTY_OBSERVATIONS)
            exact = r["result"]["instructions"]
            observe(self.program, "fuel-exact", entry, bytes([165]) * 16,
                    0, 0, 0, reference.MASK64, PROPERTY_OBSERVATIONS, fuel=exact)
            arena = bytearray([165] * 16)
            before = bytes(arena)
            counters_before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
                vm.run(self.program, entry, arena, 0, 0, 0, reference.MASK64, fuel=exact - 1)
            self.assertEqual(bytes(arena), before)
            REFUSAL_OBSERVATIONS.append({"kind": "instruction-fuel", "entry": entry,
                                        "exact": exact, "one_short": exact - 1,
                                        "before": before.hex(), "after": bytes(arena).hex(),
                                        "counter_delta": {k: vm.COUNTERS[k] - counters_before[k]
                                                          for k in vm.COUNTERS}})

    def test_13_block_fuel_boundary(self):
        for entry in ENTRIES:
            r = observe(self.program, "blocks-original", entry, bytes([165]) * 16,
                        0, 0, 0, reference.MASK64, PROPERTY_OBSERVATIONS)
            exact = r["result"]["blocks"]
            original = vm.BLOCK_FUEL[entry]
            arena = bytearray([165] * 16)
            before = bytes(arena)
            try:
                vm.BLOCK_FUEL[entry] = exact
                observe(self.program, "blocks-exact", entry, before, 0, 0, 0,
                        reference.MASK64, PROPERTY_OBSERVATIONS)
                vm.BLOCK_FUEL[entry] = exact - 1
                counters_before = dict(vm.COUNTERS)
                with self.assertRaisesRegex(ValueError, "transitive block fuel"):
                    vm.run(self.program, entry, arena, 0, 0, 0, reference.MASK64)
            finally:
                vm.BLOCK_FUEL[entry] = original
            self.assertEqual(bytes(arena), before)
            REFUSAL_OBSERVATIONS.append({"kind": "block-fuel", "entry": entry,
                                        "exact": exact, "one_short": exact - 1,
                                        "before": before.hex(), "after": bytes(arena).hex(),
                                        "counter_delta": {k: vm.COUNTERS[k] - counters_before[k]
                                                          for k in vm.COUNTERS}})

    def test_14_checked_shift_count_before_access(self):
        for entry, width in ENTRIES.items():
            old = 'start_v0:u64 = const() {"value":' + str(5 if width == 32 else 6) + '}'
            source = apply_function_edit(self.source, {"function": entry, "old": old,
                                                      "new": 'start_v0:u64 = const() {"value":64}'})
            program = vm.parse(source)
            arena = bytearray([255] * 16)
            before = bytes(arena)
            counters_before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "checked shift range"):
                vm.run(program, entry, arena, 8, 0, 1, 1)
            self.assertEqual(bytes(arena), before)
            REFUSAL_OBSERVATIONS.append({"kind": "checked-shift", "entry": entry,
                                        "before": before.hex(), "after": bytes(arena).hex(),
                                        "counter_delta": {k: vm.COUNTERS[k] - counters_before[k]
                                                          for k in vm.COUNTERS}})

    def test_15_word_reduction_and_rotation_identity(self):
        values = (0, 1, 1 << 63, 0x8000000000000001, 0x0123456789abcdef, reference.MASK64)
        for size in range(1, 65):
            mask = (1 << size) - 1
            for value in values:
                reduced, step = value, size
                while step < 64:
                    reduced |= reduced >> step
                    step *= 2
                reduced &= mask
                direct = 0
                for bit in range(64):
                    if (value >> bit) & 1:
                        direct |= 1 << (bit % size)
                self.assertEqual(reduced, direct)
                for offset in (0, size - 1):
                    rotated = (((reduced << offset) & reference.MASK64) |
                               (reduced >> ((size - offset) & 63))) & mask
                    direct_rotation = 0
                    for bit in range(size):
                        if (direct >> bit) & 1:
                            direct_rotation |= 1 << ((bit + offset) % size)
                    self.assertEqual(rotated, direct_rotation)

    def test_16_semantic_mutants_return_wrong_values(self):
        plan = json.loads((FIXTURE / "semantic-mutants.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["count"], 18)
        for item in plan["rows"]:
            source = apply_function_edit(self.source, item)
            expected_id = item["mutated_source_identity"]
            self.assertEqual(identity(source.encode("utf-8")),
                             {k: expected_id[k] for k in ("bytes", "sha256", "git_blob")})
            program = vm.parse(source)
            record = observe(program, item["id"], item["entry"],
                             *arguments_from_row(item["input"]), MUTANT_OBSERVATIONS,
                             check_semantics=False)
            expected = record["expected"]
            serialized = {**expected, "return": str(expected["return"]),
                          "size": str(expected["size"]), "nbits": str(expected["nbits"])}
            self.assertTrue(exact_equal(serialized, item["expected_original"]))
            self.assertNotEqual((record["result"]["return"], record["after"]),
                                (expected["return"], expected["after_hex"]))

    def test_17_parser_refusals(self):
        plan = json.loads((FIXTURE / "parser-refusals.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["count"], 16)
        for row in plan["rows"]:
            if row["kind"] == "empty":
                source = ""
            elif row["kind"] == "strip-final-LF":
                source = self.source[:-1]
            elif row["kind"] == "function":
                source = apply_function_edit(self.source, row)
            else:
                self.assertEqual(self.source.count(row["old"]), 1)
                source = self.source.replace(row["old"], row["new"], 1)
            with self.assertRaises(ValueError):
                vm.parse(source)
            PARSER_REFUSALS.append({"id": row["id"], "kind": row["kind"],
                                    "mutant_identity": identity(source.encode("utf-8"))})

    def test_18_exact_scalar_and_mutable_view_types(self):
        for entry, width in ENTRIES.items():
            for value in (True, False, None, 1.0, -1, 1 << 64, "1", [], {}):
                for slot in range(1, 5):
                    args = [bytearray(32), 16, 0, 7, 17]
                    args[slot] = value
                    before = bytes(args[0])
                    with self.assertRaises(ValueError):
                        reference.fold_reference(*args, width)
                    with self.assertRaises(ValueError):
                        vm.run(self.program, entry, *args)
                    self.assertEqual(bytes(args[0]), before)
                    REFUSAL_OBSERVATIONS.append({"kind": "argument-domain", "entry": entry,
                                                "slot": slot, "type": type(value).__name__,
                                                "repr": repr(value), "before": before.hex(),
                                                "after": bytes(args[0]).hex()})
            bad_roots = (None, [], "00", 1, memoryview(bytes(16)),
                         memoryview(bytearray(32))[::2])
            for value in bad_roots:
                with self.assertRaises(ValueError):
                    reference.fold_reference(value, 8, 0, 1, 1, width)
                with self.assertRaises(ValueError):
                    vm.run(self.program, entry, value, 8, 0, 1, 1)
                REFUSAL_OBSERVATIONS.append({"kind": "root-domain", "entry": entry,
                                            "type": type(value).__name__})

    def test_19_strict_complete_observer_negatives(self):
        for entry in ENTRIES:
            record = observe(self.program, "observer-control", entry,
                             bytes([8]) + bytes(15), 1, 0, 7, 15,
                             PROPERTY_OBSERVATIONS)
            changes = (
                ("label-bool", lambda r: r.__setitem__("label", True)),
                ("alignment-bool", lambda r: r.__setitem__("alignment", False)),
                ("word-bool", lambda r: r["raw_words"].__setitem__(0, True)),
                ("return-bool", lambda r: r["result"].__setitem__("return", False)),
                ("return-float", lambda r: r["result"].__setitem__("return", 0.0)),
                ("return-value", lambda r: r["result"].__setitem__("return", 1)),
                ("short-root", lambda r: r.__setitem__("after", r["after"][:-2])),
                ("guard-value", lambda r: r.__setitem__("guarded_after", r["guarded_after"][:-2] + "00")),
                ("extent-bool", lambda r: r["expected"].__setitem__("extent", True)),
                ("event-offset-bool", lambda r: r["result"]["memory_events"].__setitem__(
                    0, (r["result"]["memory_events"][0][0], False, r["result"]["memory_events"][0][2]))),
                ("event-value-float", lambda r: r["result"]["memory_events"].__setitem__(
                    0, (r["result"]["memory_events"][0][0], r["result"]["memory_events"][0][1], 8.0))),
                ("load-owner", lambda r: r["result"]["loads"].__setitem__(
                    0, ("unknown", r["result"]["loads"][0][1], r["result"]["loads"][0][2]))),
                ("store-value-bool", lambda r: r["result"]["stores"].__setitem__(
                    0, (r["result"]["stores"][0][0], False))),
                ("visit-float", lambda r: r["result"]["block_visits"].__setitem__(
                    next(iter(r["result"]["block_visits"])), 1.0)),
                ("frames-bool", lambda r: r["result"].__setitem__("active_frames_max", True)),
                ("extra-field", lambda r: r.__setitem__("extra", 0)),
            )
            for label, mutate in changes:
                changed = copy.deepcopy(record)
                mutate(changed)
                with self.assertRaises(AssertionError):
                    validate_record(changed, self.program)
                REFUSAL_OBSERVATIONS.append({"kind": "observer", "entry": entry, "label": label})

    def test_20_original_sources_lineage_and_suite_accounting(self):
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 37)
        self.assertEqual(len(lock["definitions"]), 23)
        originals = {}
        for row in lock["files"]:
            data = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(identity(data), {k: row[k] for k in ("bytes", "sha256", "git_blob")})
            originals[row["upstream_path"]] = data.decode("utf-8")
        for row in lock["definitions"]:
            actual = "\n".join(originals[row["upstream_path"]].split("\n")[row["start_line"] - 1:row["end_line"]])
            self.assertEqual(actual, row["text"])
            self.assertEqual(identity(actual.encode("utf-8")),
                             {k: row[k] for k in ("bytes", "sha256", "git_blob")})
        for filename, current_path, parent_path, count in (
            ("hia-whole-inverse.json", SOURCE, FIXTURE / "parent-direct.hepta.txt", 1),
            ("typed-vm-whole-inverse.json", ROOT / "tests/linux_bitmap_fold_v1_typed_vm.py",
             FIXTURE / "parent-bitremap-typed-vm.py.txt", 13),
        ):
            proof = json.loads((FIXTURE / filename).read_text(encoding="utf-8"))
            current = current_path.read_text(encoding="utf-8")
            original = current
            self.assertEqual(len(proof["edits"]), count)
            self.assertEqual(identity(current.encode("utf-8")),
                             {k: proof["candidate"][k] for k in ("bytes", "sha256", "git_blob")})
            for edit in reversed(proof["edits"]):
                at = edit["position"]
                self.assertIs(type(edit["count"]), int)
                self.assertEqual(edit["count"], 1)
                self.assertEqual(current[at:at + len(edit["new"])], edit["new"])
                current = current[:at] + edit["old"] + current[at + len(edit["new"]):]
            self.assertEqual(current, parent_path.read_text(encoding="utf-8"))
            for edit in proof["edits"]:
                at = edit["position"]
                self.assertEqual(current[at:at + len(edit["old"])], edit["old"])
                current = current[:at] + edit["new"] + current[at + len(edit["old"]):]
            self.assertEqual(current, original)
        cost = json.loads((FIXTURE / "static-cost.json").read_text(encoding="utf-8"))
        self.assertEqual(identity(self.source.encode("utf-8")),
                         {k: cost["subject"][k] for k in ("bytes", "sha256", "git_blob")})
        self.assertEqual(cost["overall_upper"], {"instructions": 64273, "blocks": 8047})
        self.assertEqual([len(x) for x in (OBSERVATIONS, GOLDEN_OBSERVATIONS,
                         PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS,
                         PARSER_REFUSALS, REFUSAL_OBSERVATIONS)],
                         [2618, 1024, 180, 18, 16, 122])
        self.assertEqual(vm.COUNTERS["parses"], 37)
        self.assertEqual(vm.COUNTERS["calls"], 3846)
        self.assertEqual(vm.COUNTERS["returns"], 3840)
        returned = OBSERVATIONS + GOLDEN_OBSERVATIONS + PROPERTY_OBSERVATIONS + MUTANT_OBSERVATIONS
        exceptional = [r["counter_delta"] for r in REFUSAL_OBSERVATIONS if "counter_delta" in r]
        self.assertEqual(len(exceptional), 6)
        for field in ("instructions", "blocks"):
            self.assertEqual(vm.COUNTERS[field], sum(r["result"][field] for r in returned) +
                             sum(r[field] for r in exceptional))
        for field in ("loads", "stores"):
            self.assertEqual(vm.COUNTERS[field], sum(len(r["result"][field]) for r in returned) +
                             sum(r[field] for r in exceptional))
        self.assertEqual(sum(r["calls"] for r in exceptional), 6)
        self.assertEqual(sum(r["returns"] for r in exceptional), 0)


if __name__ == "__main__":
    unittest.main()
