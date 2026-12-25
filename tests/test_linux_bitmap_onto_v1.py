#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Twenty controls for the explicit full-domain Onto SOURCE correctness profile.

No compiler, native loader or shared runtime is invoked. Actual VM counters and
results belong to the separate source qualification process, not this authoring.
"""
import copy
import hashlib
import json
from pathlib import Path
import unittest

import linux_bitmap_onto_v1_cases as cases
import linux_bitmap_onto_v1_reference as reference
import linux_bitmap_onto_v1_typed_vm as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_onto_v1.hepta"
FIXTURE = ROOT / "tests/fixtures/linux_bitmap_onto_v1"
ABI = ROOT / "compatibility/native-linux-bitmap-onto-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-bitmap-onto-v1-linux-source-lock.json"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_REFUSALS = []
REFUSAL_OBSERVATIONS = []
ENTRIES = dict(cases.ENTRIES)
CANONICAL_SOURCE_IDENTITY = {"bytes":16266,"sha256":"caabed13868bc84f45e820334ea89fd85e468bec590450dfd3c33fee95f349c4","git_blob":"f3eddbc1e782c42f0f5b6c829c954507850d9ff7"}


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
            int(row["relative"]), int(row["raw_nbits"]))


def validate_record(record, program, check_semantics=True):
    require(type(check_semantics) is bool, "explicit semantic observer mode")
    require(type(record) is dict and set(record) ==
            {"label", "entry", "alignment", "raw_words", "before", "after",
             "guarded_before", "guarded_after", "expected", "result", "validation", "source_variant"}, "exact observation fields")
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
    expected = reference.onto_reference(before, *words, ENTRIES[entry])
    require(exact_equal(record["expected"], expected), "independent full reference fields")
    variant = record["source_variant"]
    require(type(variant) is dict and set(variant) == {"kind", "identity"} and
            type(variant["kind"]) is str and variant["kind"] in
            ("canonical", "primitive-conformance", "semantic-mutant"), "exact source-variant role")
    source_id = variant["identity"]
    require(type(source_id) is dict and set(source_id) == {"bytes", "sha256", "git_blob"} and
            type(source_id["bytes"]) is int and 0 < source_id["bytes"] <= 65536 and
            type(source_id["sha256"]) is str and len(source_id["sha256"]) == 64 and
            all(c in "0123456789abcdef" for c in source_id["sha256"]) and
            type(source_id["git_blob"]) is str and len(source_id["git_blob"]) == 40 and
            all(c in "0123456789abcdef" for c in source_id["git_blob"]), "exact whole source identity")
    require(check_semantics == (variant["kind"] == "canonical"), "explicit independent semantic-check mode")
    if check_semantics:
        require(exact_equal(source_id, CANONICAL_SOURCE_IDENTITY), "unchanged canonical HIA identity")
    else:
        require(not exact_equal(source_id, CANONICAL_SOURCE_IDENTITY), "explicit changed control source")
    result = record["result"]
    fields = {"return", "instructions", "blocks", "loads", "stores", "memory_events",
              "block_visits", "active_frames_max", "validation_profile", "instruction_fuel", "block_fuel"}
    require(type(result) is dict and set(result) in (fields, fields | {"block_states"}), "exact interpreter fields")
    require(type(result["return"]) is int and 0 <= result["return"] <= reference.MASK64, "exact return word")
    validation = record["validation"]
    require(type(validation) is dict and set(validation) == {"profile", "instruction_fuel", "block_fuel"},
            "exact requested validation configuration")
    profile = validation["profile"]
    require(type(profile) is str and profile in vm.VALIDATION_PROFILES, "known named profile")
    instruction_cap, block_cap = vm.VALIDATION_PROFILES[profile]
    require(type(validation["instruction_fuel"]) is int and
            0 < validation["instruction_fuel"] <= instruction_cap and
            type(validation["block_fuel"]) is int and 0 < validation["block_fuel"] <= block_cap,
            "strict validation request bounds")
    require(exact_equal(result["validation_profile"], profile) and
            exact_equal(result["instruction_fuel"], validation["instruction_fuel"]) and
            exact_equal(result["block_fuel"], validation["block_fuel"]), "actual/requested profile identity")
    for key, bound in (("instructions", validation["instruction_fuel"]),
                       ("blocks", validation["block_fuel"]), ("active_frames_max", 4)):
        require(type(result[key]) is int and 0 < result[key] <= bound, "bounded exact counter " + key)
    visits = result["block_visits"]
    require(type(visits) is dict and all(type(k) is str and type(v) is int and v > 0
                                       for k, v in visits.items()), "exact visit map")
    require(sum(visits.values()) == result["blocks"], "all actual block visits")
    instruction_total = 0
    expected_load_owners = {}
    ordinary_store_total = 0
    fill_instruction_total = 0
    for key, count in visits.items():
        function, block = key.split(":")
        require(function in program and block in program[function]["blocks"], "known visited block")
        instructions = program[function]["blocks"][block]["instructions"]
        instruction_total += count * len(instructions)
        ordinary_store_total += count * sum(i[0] == "store" for i in instructions)
        fill_instruction_total += count * sum(i[0] == "fill_range" for i in instructions)
        loads_in_block = sum(i[0] == "assign" and i[3] == "buffer.load" for i in instructions)
        if loads_in_block:
            expected_load_owners[function] = expected_load_owners.get(function, 0) + count * loads_in_block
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
    actual_load_owners = {}
    for item in result["loads"]:
        require(type(item) is tuple and len(item) == 3 and type(item[0]) is str and
                item[0] in program and type(item[1]) is int and type(item[2]) is int,
                "exact attributed load")
        actual_loads.append((item[1], item[2]))
        actual_load_owners[item[0]] = actual_load_owners.get(item[0], 0) + 1
    require(exact_equal(actual_loads, loads), "ordered complete loads")
    require(exact_equal(actual_load_owners, expected_load_owners), "attributed loads from actual block visits")
    if "block_states" in result:
        states = result["block_states"]
        require(type(states) is list and len(states) == result["blocks"], "complete scalar block trace")
        for state in states:
            require(type(state) is dict and set(state) == {"block", "scalars"}, "exact scalar block state")
            require(type(state["block"]) is str and state["block"].count(":") == 1,
                    "exact scalar block identifier")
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
                "full independent value and arena")
        if expected["return"] == reference.EINVAL:
            require(after == before and not result["stores"], "all refusals preserve the whole arena")
            require(not result["loads"], "preflight refusal precedes every load")
        elif expected["extent"] is None:
            require(not result["memory_events"] and after == before, "alias/zero no-access path")
        else:
            dst, _, _, _ = words
            end = dst + expected["extent"]
            require(after[:dst] == before[:dst] and after[end:] == before[end:], "outside destination unchanged")
            require(fill_instruction_total == 1 and
                    len(result["stores"]) == expected["extent"] + ordinary_store_total,
                    "complete canonical fill plus every actual scalar store")
            require(all(dst <= offset < end for offset, _ in result["stores"]),
                    "every canonical store belongs to the destination prefix")
            clear = [("store", i, 0) for i in range(dst, end)]
            require(exact_equal(result["memory_events"][:len(clear)], clear),
                    "complete padded fill occurs before the first live read")
    return record


def observe(program, label, entry, data, dst, orig, relative, nbits, sink,
            alignment=0, trace=False, fuel=None, block_fuel=None,
            profile=vm.CORRECTNESS_PROFILE, check_semantics=True,
            variant="canonical", source_identity=None):
    before = bytes(data)
    prefix = 32 + alignment
    root = bytearray(b"\xd3" * prefix + before + b"\x6b" * 32)
    guarded_before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(before)]
    result = vm.run(program, entry, view, dst, orig, relative, nbits, fuel=fuel,
                    block_fuel=block_fuel, trace=trace, profile=profile)
    instruction_cap, block_cap = vm.VALIDATION_PROFILES[profile]
    validation = {"profile": profile,
                  "instruction_fuel": instruction_cap if fuel is None else fuel,
                  "block_fuel": block_cap if block_fuel is None else block_fuel}
    record = {"label": label, "entry": entry, "alignment": alignment,
              "raw_words": [dst, orig, relative, nbits], "before": before.hex(), "after": bytes(view).hex(),
              "guarded_before": guarded_before.hex(), "guarded_after": bytes(root).hex(),
              "expected": reference.onto_reference(before, dst, orig, relative, nbits, ENTRIES[entry]),
              "validation": validation, "result": result,
              "source_variant": {"kind": variant,
                                 "identity": CANONICAL_SOURCE_IDENTITY if source_identity is None else source_identity}}
    validate_record(record, program, check_semantics)
    sink.append(record)
    return record


class OntoControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.program = vm.parse(cls.source)
        cls.abi = json.loads(ABI.read_text(encoding="utf-8"))
        cls.goldens = json.loads((FIXTURE / "literal-goldens.json").read_text(encoding="utf-8"))
        cls.plan = json.loads((FIXTURE / "control-plan.json").read_text(encoding="utf-8"))

    def test_01_exact_typed_contract_and_profiles(self):
        self.assertEqual(tuple(self.program), tuple(vm.SIGNATURES))
        self.assertEqual(len(self.program), 7)
        blocks = [b for f in self.program.values() for b in f["blocks"].values()]
        self.assertEqual(len(blocks), 36)
        self.assertEqual(sum(len(b["instructions"]) for b in blocks), 210)
        self.assertEqual(max(len(b["parameters"]) for b in blocks), 11)
        self.assertEqual(max(sum(2 if t == "mutbuf" else 1 for _, t in b["parameters"])
                             for b in blocks), 12)
        self.assertEqual(max(len(b["instructions"]) for b in blocks), 43)
        self.assertEqual(self.abi["source_counts"], {"functions": 7, "blocks": 36, "instructions": 210})
        self.assertEqual(self.abi["original_performance_contract"]["state"], "BLOCKED")
        self.assertEqual(vm.VALIDATION_PROFILES,
                         {"original-performance": (65536, 8192),
                          "onto-source-correctness-v1": (524288, 65536)})
        self.assertEqual(self.abi["source_correctness_profile"]["name"], vm.CORRECTNESS_PROFILE)
        self.assertEqual(vm.SOURCE_BOUNDS,
                         {"bytes": 65536, "lines": 1024, "blocks_per_function": 40,
                          "instructions_per_block": 64, "typed_parameters": 16,
                          "physical_parameters": 16, "active_frames": 4})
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
        self.assertEqual(count, 3984)

    def test_03_full_literals_at_eight_offsets(self):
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
                              "nbits": str(value["nbits"])}
                self.assertTrue(exact_equal(serialized, row["expected"]))

    def test_04_capture_alias_zero_order(self):
        for entry in ENTRIES:
            for length in (0, 1, 16384, 16385):
                for alias in (False, True):
                    record = observe(self.program, "capture-alias-zero", entry, bytes([90]) * length,
                                     reference.MASK64, reference.MASK64 if alias else 0,
                                     reference.MASK64, 1 << 63, PROPERTY_OBSERVATIONS)
                    self.assertEqual(record["result"]["return"], reference.EINVAL if length > 16384 else 0)
                    self.assertEqual(record["result"]["memory_events"], [])
            r = observe(self.program, "alias-before-invalid-count", entry, bytes(1),
                        reference.MASK64, reference.MASK64, reference.MASK64,
                        reference.MASK64, PROPERTY_OBSERVATIONS)
            self.assertEqual(r["expected"]["path"], "exact-alias")

    def test_05_full_raw_words_and_prefix_order(self):
        for entry in ENTRIES:
            for high in (0, 1 << 32, 1 << 63, 0xffffffff00000000):
                observe(self.program, "count-low32", entry, bytes([165]) * 32,
                        16, 0, 8, high | 17, PROPERTY_OBSERVATIONS)
            for offset in (1 << 32, (1 << 63) + 1, reference.MASK64):
                for slot in range(3):
                    offsets = [16, 0, 8]
                    offsets[slot] = offset
                    r = observe(self.program, "wide-byte-offset", entry, bytes([165]) * 32,
                                *offsets, 1, PROPERTY_OBSERVATIONS)
                    self.assertEqual(r["result"]["return"], reference.EINVAL)
                    self.assertEqual(r["expected"]["path"], ("destination", "original", "relative")[slot])
            r = observe(self.program, "count-before-offset", entry, bytes([165]) * 32,
                        reference.MASK64, 0, reference.MASK64, 32769, PROPERTY_OBSERVATIONS)
            self.assertEqual(r["expected"]["path"], "count")

    def test_06_three_complete_word_prefixes(self):
        for entry, width in ENTRIES.items():
            unit = width // 8
            for slot in range(3):
                for delta in (-1, 0, 1):
                    offsets = [0, 0, 0]
                    offsets[slot] = unit + 2
                    if slot == 2:
                        offsets[0] = 1
                    r = observe(self.program, "complete-word-prefix", entry,
                                bytes([255]) * (2 * unit + 2 + delta),
                                *offsets, 1, PROPERTY_OBSERVATIONS)
                    self.assertEqual(r["result"]["return"], reference.EINVAL if delta < 0 else 0)
            r = observe(self.program, "profile-physical-tail", entry,
                        bytes([255]) * 12, 4, 0, 8, 1, PROPERTY_OBSERVATIONS)
            self.assertEqual(r["result"]["return"], 0 if width == 32 else reference.EINVAL)

    def test_07_exact_alias_and_live_relative_clear(self):
        for entry in ENTRIES:
            for dst, orig, relative in ((0, 0, 16), (0, 16, 0), (16, 0, 0), (0, 0, 0)):
                r = observe(self.program, "exact-alias-combinations", entry, bytes([165]) * 32,
                            dst, orig, relative, 17, PROPERTY_OBSERVATIONS)
                if dst == orig:
                    self.assertEqual(r["result"]["memory_events"], [])
                elif dst == relative:
                    self.assertEqual(r["expected"]["visits"], 0)
                    self.assertTrue(all(name == "onto_live_bytes" for name, _, _ in r["result"]["loads"]))

    def test_08_live_discriminating_literals(self):
        selected = {"live-relative-snapshot-discriminator", "live-original-snapshot-discriminator",
                    "visit-ordinal-not-current-rank", "padded-zero-profile-discriminator"}
        count = 0
        for row in self.goldens["rows"]:
            if row["label"] not in selected:
                continue
            r = observe(self.program, row["label"], row["entry"], *arguments_from_row(row),
                        PROPERTY_OBSERVATIONS)
            after = bytes.fromhex(r["after"])
            if row["label"] == "live-relative-snapshot-discriminator":
                self.assertEqual(after[1:3], bytes([3, 1]))
                self.assertEqual(r["expected"]["visits"], 6)
            elif row["label"] == "live-original-snapshot-discriminator":
                self.assertEqual(after[1:3], bytes([252, 100]))
            elif row["label"] == "visit-ordinal-not-current-rank":
                self.assertEqual(after[2], 136 if row["word_bits"] == 32 else 0)
            else:
                self.assertEqual(after[0], 1 if row["word_bits"] == 32 else 0)
            count += 1
        self.assertEqual(count, 8)

    def test_09_tail_clear_and_no_speculative_original_load(self):
        for entry in ENTRIES:
            for count in (1, 7, 8, 9, 17, 65):
                r = observe(self.program, "tail-and-live-read", entry, bytes([255]) * 64,
                            32, 0, 16, count, PROPERTY_OBSERVATIONS)
                extent = r["expected"]["extent"]
                after = bytes.fromhex(r["after"])[32:32 + extent]
                self.assertEqual(int.from_bytes(after, "little"), (1 << count) - 1)
                self.assertEqual(len([x for x in r["result"]["loads"] if x[0] == "onto_apply_byte"]),
                                 (count + 7) // 8)

    def test_10_actual_route_and_scalar_trace(self):
        for entry in ENTRIES:
            for mask, expected_block in ((0, None), (255, "full"), (127, "count")):
                data = bytearray([165] * 32)
                data[8:10] = bytes([mask, 255])
                r = observe(self.program, "route-" + str(mask), entry, data,
                            16, 0, 8, 16, PROPERTY_OBSERVATIONS, trace=True)
                self.assertEqual(len(r["result"]["block_states"]), r["result"]["blocks"])
                if expected_block is not None:
                    self.assertIn("onto_apply_byte:" + expected_block, r["result"]["block_visits"])
                if mask == 127:
                    self.assertIn("onto_apply_byte:high", r["result"]["block_visits"])
                for state in r["result"]["block_states"]:
                    if state["block"] == "onto_live_bytes:loop":
                        scalars = state["scalars"]
                        self.assertLessEqual(scalars["loop_m"], 8 * (scalars["loop_d"] - 16))

    def test_11_full_domain_cost_and_original_performance_block(self):
        for entry in ENTRIES:
            for kind in ("max-ir", "max-blocks", "all-zero", "all-ones"):
                r = observe(self.program, "full-domain-" + kind, entry, *cases.maximum_case(kind),
                            PROPERTY_OBSERVATIONS)
                value = r["result"]
                self.assertLessEqual(value["instructions"], 385103)
                self.assertLessEqual(value["blocks"], 40976)
                self.assertLessEqual(len(value["loads"]), 12287)
                self.assertLessEqual(len(value["stores"]), 8192)
                if kind == "max-ir":
                    self.assertEqual(value["instructions"], 385103)
                if kind == "max-blocks":
                    self.assertEqual(value["blocks"], 40976)
                    self.assertEqual(len(value["loads"]), 12287)
            args = cases.maximum_case("max-ir")
            before = bytes(args[0])
            counters_before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "transitive (instruction|block) fuel"):
                vm.run(self.program, entry, *args)
            delta = {k: vm.COUNTERS[k] - counters_before[k] for k in vm.COUNTERS}
            self.assertEqual(delta["calls"], 1)
            self.assertEqual(delta["returns"], 0)
            REFUSAL_OBSERVATIONS.append({"kind": "original-performance-remains-blocked", "entry": entry,
                                        "profile": vm.PERFORMANCE_PROFILE,
                                        "before": before.hex(), "after": bytes(args[0]).hex(),
                                        "counter_delta": delta})
    def test_12_instruction_fuel_boundary(self):
        for entry in ENTRIES:
            r = observe(self.program, "fuel-original", entry, bytes([165]) * 16,
                        0, 0, reference.MASK64, reference.MASK64, PROPERTY_OBSERVATIONS)
            exact = r["result"]["instructions"]
            observe(self.program, "fuel-exact", entry, bytes([165]) * 16,
                    0, 0, reference.MASK64, reference.MASK64, PROPERTY_OBSERVATIONS, fuel=exact)
            arena = bytearray([165] * 16)
            before = bytes(arena)
            counters_before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
                vm.run(self.program, entry, arena, 0, 0, reference.MASK64, reference.MASK64,
                       profile=vm.CORRECTNESS_PROFILE, fuel=exact - 1)
            self.assertEqual(bytes(arena), before)
            REFUSAL_OBSERVATIONS.append({"kind": "instruction-fuel", "entry": entry,
                                        "exact": exact, "one_short": exact - 1,
                                        "before": before.hex(), "after": bytes(arena).hex(),
                                        "counter_delta": {k: vm.COUNTERS[k] - counters_before[k]
                                                          for k in vm.COUNTERS}})

    def test_13_block_fuel_boundary_and_profile_isolation(self):
        for entry in ENTRIES:
            r = observe(self.program, "blocks-original", entry, bytes([165]) * 16,
                        0, 0, reference.MASK64, reference.MASK64, PROPERTY_OBSERVATIONS)
            exact = r["result"]["blocks"]
            observe(self.program, "blocks-exact", entry, bytes([165]) * 16,
                    0, 0, reference.MASK64, reference.MASK64, PROPERTY_OBSERVATIONS, block_fuel=exact)
            arena = bytearray([165] * 16)
            before = bytes(arena)
            counters_before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "transitive block fuel"):
                vm.run(self.program, entry, arena, 0, 0, reference.MASK64, reference.MASK64,
                       profile=vm.CORRECTNESS_PROFILE, block_fuel=exact - 1)
            self.assertEqual(bytes(arena), before)
            REFUSAL_OBSERVATIONS.append({"kind": "block-fuel", "entry": entry,
                                        "exact": exact, "one_short": exact - 1,
                                        "before": before.hex(), "after": bytes(arena).hex(),
                                        "counter_delta": {k: vm.COUNTERS[k] - counters_before[k]
                                                          for k in vm.COUNTERS}})
            bad_options = (
                {"profile": True}, {"profile": "correctness"}, {"profile": None},
                {"fuel": 65537}, {"block_fuel": 8193},
                {"profile": vm.CORRECTNESS_PROFILE, "fuel": 524289},
                {"profile": vm.CORRECTNESS_PROFILE, "block_fuel": 65537},
                {"profile": vm.CORRECTNESS_PROFILE, "fuel": True},
                {"profile": vm.CORRECTNESS_PROFILE, "block_fuel": False},
                {"profile": vm.CORRECTNESS_PROFILE, "fuel": 1.0},
                {"profile": vm.CORRECTNESS_PROFILE, "block_fuel": 1.0},
                {"profile": vm.CORRECTNESS_PROFILE, "fuel": 0},
                {"profile": vm.CORRECTNESS_PROFILE, "block_fuel": -1},
            )
            for options in bad_options:
                counters_before = dict(vm.COUNTERS)
                with self.assertRaises(ValueError):
                    vm.run(self.program, entry, arena, 0, 0, 0, 0, **options)
                self.assertTrue(exact_equal(vm.COUNTERS, counters_before))
                self.assertEqual(bytes(arena), before)
                REFUSAL_OBSERVATIONS.append({"kind": "validation-profile", "entry": entry,
                                            "options_repr": repr(options)})
            self.assertEqual(vm.INSTRUCTION_FUEL[entry], 65536)
            self.assertEqual(vm.BLOCK_FUEL[entry], 8192)

    def test_14_checked_shift_width_before_access(self):
        for entry, width in ENTRIES.items():
            old = 'start_shift:u64 = const() {"value":' + str(5 if width == 32 else 6) + '}'
            variants = (
                ("u64", 'start_shift:u64 = const() {"value":64}'),
                ("u8", 'probe_one:u8 = const() {"value":1}\n'
                 '  probe_count:u8 = const() {"value":8}\n'
                 '  probe_bad:u8 = int.shl.checked(probe_one,probe_count)\n  ' + old),
            )
            for typ, replacement in variants:
                source = apply_function_edit(self.source, {"function": entry, "old": old, "new": replacement})
                program = vm.parse(source)
                arena = bytearray([255] * 32)
                before = bytes(arena)
                counters_before = dict(vm.COUNTERS)
                with self.assertRaisesRegex(ValueError, "checked shift range"):
                    vm.run(program, entry, arena, 16, 0, 8, 1, profile=vm.CORRECTNESS_PROFILE)
                self.assertEqual(bytes(arena), before)
                delta = {k: vm.COUNTERS[k] - counters_before[k] for k in vm.COUNTERS}
                self.assertEqual(delta["loads"], 0)
                self.assertEqual(delta["stores"], 0)
                REFUSAL_OBSERVATIONS.append({"kind": "checked-shift", "entry": entry, "type": typ,
                                            "before": before.hex(), "after": bytes(arena).hex(),
                                            "counter_delta": delta})
    def test_15_primitive_width_fill_and_ordered_observer(self):
        operations = (
            ("u8-sub-wrap", ('a:u8 = const() {"value":0}', 'b:u8 = const() {"value":1}',
                              'v:u8 = int.sub.wrap(a,b)'), 255),
            ("u8-add-wrap", ('a:u8 = const() {"value":250}', 'b:u8 = const() {"value":10}',
                              'v:u8 = int.add.wrap(a,b)'), 4),
            ("u8-mul-wrap", ('a:u8 = const() {"value":17}', 'v:u8 = int.mul.wrap(a,a)'), 33),
            ("u8-shl-wrap", ('a:u8 = const() {"value":129}', 'b:u8 = const() {"value":1}',
                              'v:u8 = int.shl.checked(a,b)'), 2),
            ("u8-shr", ('a:u8 = const() {"value":128}', 'b:u8 = const() {"value":7}',
                         'v:u8 = int.shr.checked(a,b)'), 1),
            ("u8-xor", ('a:u8 = const() {"value":165}', 'b:u8 = const() {"value":90}',
                         'v:u8 = bit.xor(a,b)'), 255),
            ("usize-and", ('a:usize = const() {"value":9223372036854775973}',
                           'b:usize = const() {"value":255}', 'w:usize = bit.and(a,b)',
                           'v:u8 = int.cast(w) {"mode":"wrap"}'), 165),
            ("usize-shr", ('a:usize = const() {"value":9223372036854775808}',
                           'b:usize = const() {"value":63}', 'w:usize = int.shr.checked(a,b)',
                           'v:u8 = int.cast(w) {"mode":"wrap"}'), 1),
            ("u8-compare-select", ('a:u8 = const() {"value":9}', 'b:u8 = const() {"value":165}',
                                   'z:u8 = const() {"value":0}', 'c:bool = compare.eq(a,a)',
                                   'v:u8 = select(c,b,z)'), 165),
            ("u64-high-select", ('a:u64 = const() {"value":9223372036854775809}',
                                 'z:u64 = const() {"value":0}', 'c:bool = compare.eq(a,a)',
                                 'w:u64 = select(c,a,z)', 'ok:bool = compare.eq(w,a)',
                                 'yes:u8 = const() {"value":165}', 'no:u8 = const() {"value":0}',
                                 'v:u8 = select(ok,yes,no)'), 165),
            ("usize-false-select", ('a:usize = const() {"value":18446744073709551615}',
                                    'z:usize = const() {"value":0}', 'c:bool = compare.eq(a,z)',
                                    'w:usize = select(c,z,a)', 'ok:bool = compare.eq(w,a)',
                                    'yes:u8 = const() {"value":165}', 'no:u8 = const() {"value":0}',
                                    'v:u8 = select(ok,yes,no)'), 165),
            ("u8-rem", ('a:u8 = const() {"value":255}', 'b:u8 = const() {"value":128}',
                         'v:u8 = int.rem.checked(a,b)'), 127),
        )
        start = self.source.index("block generic(", self.source.index("fn onto_deposit_byte("))
        stop = self.source.index("\nend", start)
        header = self.source[start:self.source.index("\n", start) + 1]
        old = self.source[start:stop]
        for label, lines, expected_byte in operations:
            replacement = header + "\n".join("  " + line for line in lines) + (
                '\n  result:u64 = int.cast(v) {"mode":"wrap"}\n  ret(result)')
            source = apply_function_edit(self.source, {"function": "onto_deposit_byte",
                                                      "old": old, "new": replacement})
            program = vm.parse(source)
            for entry in ENTRIES:
                data = bytearray(32)
                data[0], data[8] = 165, 1
                r = observe(program, label, entry, data, 16, 0, 8, 8,
                            MUTANT_OBSERVATIONS, check_semantics=False,
                            variant="primitive-conformance", source_identity=identity(source.encode("utf-8")))
                after = bytes.fromhex(r["after"])
                self.assertEqual(after[16], expected_byte)
                self.assertEqual(after[:16], bytes(data[:16]))
        start = self.source.index("block start(", self.source.index("fn onto_zero_bytes("))
        stop = self.source.index("\nend", start)
        header = self.source[start:self.source.index("\n", start) + 1]
        old = self.source[start:stop]
        fills = (
            ("fill-value", ('v:u8 = const() {"value":255}',
                            '_ = buffer.fill_range(start_a,start_at,start_count,v)'), None),
            ("empty-at-end", ('z:usize = const() {"value":0}', 'v:u8 = const() {"value":255}',
                              'end:usize = buffer.len(start_a)',
                              '_ = buffer.fill_range(start_a,end,z,v)'), None),
            ("empty-past-end", ('z:usize = const() {"value":0}', 'v:u8 = const() {"value":0}',
                                'end:usize = buffer.len(start_a)', 'one:usize = const() {"value":1}',
                                'bad:usize = int.add.wrap(end,one)',
                                '_ = buffer.fill_range(start_a,bad,z,v)'), "complete checked fill range"),
            ("full-count-overflow", ('v:u8 = const() {"value":0}',
                                     'bad:usize = const() {"value":18446744073709551615}',
                                     '_ = buffer.fill_range(start_a,start_at,bad,v)'), "complete checked fill range"),
            ("wide-offset", ('v:u8 = const() {"value":0}', 'z:usize = const() {"value":0}',
                             'bad:usize = const() {"value":9223372036854775808}',
                             '_ = buffer.fill_range(start_a,bad,z,v)'), "complete checked fill range"),
        )
        for label, lines, error in fills:
            replacement = header + "\n".join("  " + line for line in lines) + (
                '\n  result:u64 = const() {"value":0}\n  ret(result)')
            source = apply_function_edit(self.source, {"function": "onto_zero_bytes",
                                                      "old": old, "new": replacement})
            program = vm.parse(source)
            for entry, width in ENTRIES.items():
                data = bytearray([90]) * 32
                data[8:16] = bytes(8)
                if error is None:
                    r = observe(program, label, entry, data, 16, 0, 8, 1,
                                MUTANT_OBSERVATIONS, check_semantics=False,
                                variant="primitive-conformance", source_identity=identity(source.encode("utf-8")))
                    if label == "empty-at-end":
                        self.assertEqual(r["result"]["stores"], [])
                        self.assertEqual(r["before"], r["after"])
                    else:
                        expected = [(16 + i, 255) for i in range(width // 8)]
                        self.assertTrue(exact_equal(r["result"]["stores"], expected))
                        self.assertEqual(r["after"][32:32 + width // 4], "ff" * (width // 8))
                else:
                    before = bytes(data)
                    counters_before = dict(vm.COUNTERS)
                    with self.assertRaisesRegex(ValueError, error):
                        vm.run(program, entry, data, 16, 0, 8, 1, profile=vm.CORRECTNESS_PROFILE)
                    self.assertEqual(bytes(data), before)
                    delta = {k: vm.COUNTERS[k] - counters_before[k] for k in vm.COUNTERS}
                    self.assertEqual(delta["loads"], 0)
                    self.assertEqual(delta["stores"], 0)
                    REFUSAL_OBSERVATIONS.append({"kind": "checked-fill", "label": label, "entry": entry,
                                                "before": before.hex(), "after": bytes(data).hex(),
                                                "counter_delta": delta})

    def test_16_semantic_mutants_return_wrong_values(self):
        plan = json.loads((FIXTURE / "semantic-mutants.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["count"], 32)
        for item in plan["rows"]:
            source = apply_function_edit(self.source, item)
            expected_id = item["mutated_source_identity"]
            self.assertEqual(identity(source.encode("utf-8")),
                             {k: expected_id[k] for k in ("bytes", "sha256", "git_blob")})
            program = vm.parse(source)
            record = observe(program, item["id"], item["entry"],
                             *arguments_from_row(item["input"]), MUTANT_OBSERVATIONS,
                             check_semantics=False, variant="semantic-mutant",
                             source_identity=identity(source.encode("utf-8")))
            expected = record["expected"]
            serialized = {**expected, "return": str(expected["return"]), "nbits": str(expected["nbits"])}
            self.assertTrue(exact_equal(serialized, item["expected_original"]))
            self.assertNotEqual((record["result"]["return"], record["after"]),
                                (expected["return"], expected["after_hex"]))

    def test_17_parser_refusals(self):
        plan = json.loads((FIXTURE / "parser-refusals.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["count"], 33)
        for row in plan["rows"]:
            if row["kind"] == "empty":
                source = ""
            elif row["kind"] == "strip-final-LF":
                source = self.source[:-1]
            elif row["kind"] == "oversized-source":
                source = self.source + " " * 65536 + "\n"
            elif row["kind"] == "too-many-lines":
                source = self.source + "\n" * 1025
            elif row["kind"] == "missing-final-end":
                source = self.source[:-4]
            else:
                self.assertEqual(row["kind"], "spans")
                source = self.source
                for edit in row["edits"]:
                    at = edit["position"]
                    self.assertEqual(source[at:at + len(edit["old"])], edit["old"])
                    source = source[:at] + edit["new"] + source[at + len(edit["old"]):]
            self.assertEqual(identity(source.encode("utf-8")),
                             {k: row["mutated_source_identity"][k] for k in ("bytes", "sha256", "git_blob")})
            with self.assertRaises(ValueError):
                vm.parse(source)
            PARSER_REFUSALS.append({"id": row["id"], "kind": row["kind"],
                                    "mutant_identity": identity(source.encode("utf-8"))})

    def test_18_exact_scalar_and_mutable_view_types(self):
        for entry, width in ENTRIES.items():
            for value in (True, False, None, 1.0, -1, 1 << 64, "1", [], {}):
                for slot in range(1, 5):
                    args = [bytearray(32), 16, 0, 8, 17]
                    args[slot] = value
                    before = bytes(args[0])
                    with self.assertRaises(ValueError):
                        reference.onto_reference(*args, width)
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
                    reference.onto_reference(value, 8, 0, 1, 1, width)
                with self.assertRaises(ValueError):
                    vm.run(self.program, entry, value, 8, 0, 1, 1)
                REFUSAL_OBSERVATIONS.append({"kind": "root-domain", "entry": entry,
                                            "type": type(value).__name__})

    def test_19_strict_complete_observer_negatives(self):
        for entry in ENTRIES:
            data = bytearray([90]) * 32
            data[0], data[8] = 1, 1
            record = observe(self.program, "observer-control", entry, data, 16, 0, 8, 1,
                             PROPERTY_OBSERVATIONS, trace=True)
            changes = (
                ("extra-idempotent-outside-store", lambda r: (
                    r["result"]["memory_events"].append(("store", 0, 1)),
                    r["result"]["stores"].append((0, 1)))),
                ("extra-idempotent-inside-store", lambda r: (
                    r["result"]["memory_events"].append(("store", 16, 1)),
                    r["result"]["stores"].append((16, 1)))),
                ("source-role", lambda r: r["source_variant"].__setitem__("kind", "unknown")),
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
                    0, ("onto_validate", r["result"]["loads"][0][1], r["result"]["loads"][0][2]))),
                ("store-value-bool", lambda r: r["result"]["stores"].__setitem__(
                    0, (r["result"]["stores"][0][0], False))),
                ("visit-float", lambda r: r["result"]["block_visits"].__setitem__(
                    next(iter(r["result"]["block_visits"])), 1.0)),
                ("frames-bool", lambda r: r["result"].__setitem__("active_frames_max", True)),
                ("extra-field", lambda r: r.__setitem__("extra", 0)),
                ("result-profile-type", lambda r: r["result"].__setitem__("validation_profile", True)),
                ("result-profile-mismatch", lambda r: r["result"].__setitem__(
                    "validation_profile", vm.PERFORMANCE_PROFILE)),
                ("request-profile-type", lambda r: r["validation"].__setitem__("profile", True)),
                ("request-profile-unknown", lambda r: r["validation"].__setitem__("profile", "correctness")),
                ("request-instruction-cap", lambda r: r["validation"].__setitem__("instruction_fuel", 524289)),
                ("request-block-cap", lambda r: r["validation"].__setitem__("block_fuel", 65537)),
                ("request-fuel-bool", lambda r: r["validation"].__setitem__("instruction_fuel", True)),
                ("result-fuel-mismatch", lambda r: r["result"].__setitem__("instruction_fuel", 524287)),
                ("result-blocks-float", lambda r: r["result"].__setitem__("blocks", float(r["result"]["blocks"]))),
                ("missing-first-clear", lambda r: r["result"]["memory_events"].pop(0)),
                ("event-list-not-tuple", lambda r: r["result"]["memory_events"].__setitem__(
                    0, list(r["result"]["memory_events"][0]))),
                ("request-extra", lambda r: r["validation"].__setitem__("extra", 0)),
                ("state-block-type", lambda r: r["result"]["block_states"][0].__setitem__("block", True)),
                ("state-extra", lambda r: r["result"]["block_states"][0].__setitem__("extra", 0)),
                ("uppercase-hex", lambda r: r.__setitem__("before", r["before"].upper())),
                ("visit-ordinal-bool", lambda r: r["expected"].__setitem__("visits", True)),
            )
            self.assertEqual(len(changes), 35)
            for label, mutate in changes:
                changed = copy.deepcopy(record)
                mutate(changed)
                with self.assertRaises(AssertionError):
                    validate_record(changed, self.program)
                REFUSAL_OBSERVATIONS.append({"kind": "observer", "entry": entry, "label": label})

    def test_20_original_lineage_profiles_and_suite_accounting(self):
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 39)
        self.assertEqual(len(lock["definitions"]), 34)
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
        for filename, current_path, parent_path, count, child_key in (
            ("hia-whole-inverse.json", SOURCE, FIXTURE / "parent-baseline.hepta.txt", 4, "child"),
            ("typed-vm-whole-inverse.json", ROOT / "tests/linux_bitmap_onto_v1_typed_vm.py",
             FIXTURE / "parent-fold-typed-vm.py.txt", 3, "candidate"),
            ("reference-whole-inverse.json", ROOT / "tests/linux_bitmap_onto_v1_reference.py",
             FIXTURE / "parent-fold-reference.py.txt", 1, "candidate"),
            ("cases-whole-inverse.json", ROOT / "tests/linux_bitmap_onto_v1_cases.py",
             FIXTURE / "parent-fold-cases.py.txt", 1, "candidate"),
            ("controls-whole-inverse.json", ROOT / "tests/test_linux_bitmap_onto_v1.py",
             FIXTURE / "parent-fold-controls.py.txt", 1, "candidate"),
        ):
            proof = json.loads((FIXTURE / filename).read_text(encoding="utf-8"))
            current = current_path.read_text(encoding="utf-8")
            original = current
            self.assertEqual(len(proof["edits"]), count)
            self.assertEqual(identity(current.encode("utf-8")),
                             {k: proof[child_key][k] for k in ("bytes", "sha256", "git_blob")})
            for edit in reversed(proof["edits"]):
                self.assertEqual(set(edit), {"label", "position", "old", "new", "count"})
                at = edit["position"]
                self.assertIs(type(edit["count"]), int)
                self.assertEqual(edit["count"], 1)
                self.assertEqual(current[at:at + len(edit["new"])], edit["new"])
                current = current[:at] + edit["old"] + current[at + len(edit["new"]):]
            self.assertEqual(current, parent_path.read_text(encoding="utf-8"))
            self.assertEqual(identity(current.encode("utf-8")),
                             {k: proof["parent"][k] for k in ("bytes", "sha256", "git_blob")})
            for edit in proof["edits"]:
                at = edit["position"]
                self.assertEqual(current[at:at + len(edit["old"])], edit["old"])
                self.assertEqual(current.count(edit["old"]), 1)
                current = current[:at] + edit["new"] + current[at + len(edit["old"]):]
            self.assertEqual(current, original)
        cost = json.loads((FIXTURE / "static-cost.json").read_text(encoding="utf-8"))
        self.assertEqual(identity(self.source.encode("utf-8")),
                         {k: cost["source"][k] for k in ("bytes", "sha256", "git_blob")})
        self.assertEqual(cost["state"], "BLOCKED_NO_EXECUTION")
        self.assertEqual(cost["limits"]["instructions"], 65536)
        self.assertEqual(cost["limits"]["blocks"], 8192)
        self.assertEqual(cost["maxima"], {"instructions": 385103, "blocks": 40976, "loads": 12287, "stores": 8192})
        self.assertEqual(identity(self.source.encode("utf-8")), CANONICAL_SOURCE_IDENTITY)
        self.assertEqual([len(x) for x in (OBSERVATIONS, GOLDEN_OBSERVATIONS,
                         PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS,
                         PARSER_REFUSALS, REFUSAL_OBSERVATIONS)],
                         [self.plan["streams"][key] for key in
                          ("corpus", "goldens", "properties", "mutants", "parser_refusals", "refusals")])
        self.assertEqual(vm.COUNTERS["parses"], self.plan["parses"])
        self.assertEqual(vm.COUNTERS["calls"], self.plan["calls"])
        self.assertEqual(vm.COUNTERS["returns"], self.plan["returns"])
        returned = OBSERVATIONS + GOLDEN_OBSERVATIONS + PROPERTY_OBSERVATIONS + MUTANT_OBSERVATIONS
        exceptional = [r["counter_delta"] for r in REFUSAL_OBSERVATIONS if "counter_delta" in r]
        self.assertEqual(len(exceptional), self.plan["controlled_nonreturns"])
        self.assertEqual(sum(r["calls"] for r in exceptional), len(exceptional))
        self.assertEqual(sum(r["returns"] for r in exceptional), 0)
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], len(exceptional))
        self.assertEqual(sum(r["source_variant"]["kind"] == "semantic-mutant" for r in MUTANT_OBSERVATIONS), 32)
        self.assertEqual(sum(r["source_variant"]["kind"] == "primitive-conformance" for r in MUTANT_OBSERVATIONS), 28)
        for field in ("instructions", "blocks"):
            self.assertEqual(vm.COUNTERS[field], sum(r["result"][field] for r in returned) +
                             sum(r[field] for r in exceptional))
        for field in ("loads", "stores"):
            self.assertEqual(vm.COUNTERS[field], sum(len(r["result"][field]) for r in returned) +
                             sum(r[field] for r in exceptional))
        self.assertTrue(all(vm.INSTRUCTION_FUEL[e] == 65536 and vm.BLOCK_FUEL[e] == 8192 for e in ENTRIES))
        self.assertEqual(vm.VALIDATION_PROFILES[vm.CORRECTNESS_PROFILE], (524288, 65536))


if __name__ == "__main__":
    unittest.main()
