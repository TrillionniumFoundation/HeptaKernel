"""Source-only controls for four Linux software hweight scalar exports."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import re
import stat
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_linux_hweight_v1 as author
import linux_hweight_v1_reference as ref
import linux_hweight_v1_cases as cases
import linux_hweight_v1_text as vm

MASK = (1 << 64) - 1
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
RAW = None
PROGRAM = None
ROWS = None
FACTS = None
OUTPUT = None

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def snapshot():
    rows = []
    for name in author.source_paths():
        path = ROOT / name
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or path.is_symlink() or before.st_nlink != 1:
            raise ValueError("regular single-link source")
        raw = path.read_bytes()
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns,
                before.st_mode) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                                   after.st_ctime_ns, after.st_mode):
            raise ValueError("source changed while reading")
        rows.append({"path": name, **identity(raw), "mode": stat.S_IMODE(before.st_mode)})
    return rows

def require_word_result(test, expected, actual):
    test.assertIs(type(expected), int)
    test.assertIs(type(actual), int)
    test.assertEqual(actual, expected)

def observe(test, entry, word, destination, label, program=None):
    expected = ref.expected(entry, word)
    actual, steps = vm.run(PROGRAM if program is None else program, entry, (word,))
    require_word_result(test, expected, actual)
    width = ref.WIDTHS[ref.EXPORTS.index(entry)]
    test.assertTrue(0 <= actual <= width)
    test.assertEqual(steps, len((PROGRAM if program is None else program)[entry]["instructions"]))
    row = {"label": label, "entry": entry, "arguments": [word],
           "argument_hex": format(word, "016x"), "expected": expected,
           "actual": actual, "result_type": type(actual).__name__, "steps": steps}
    destination.append(row)
    return actual

def function_text(raw, name):
    pattern = rb"(?m)^fn " + re.escape(name.encode()) + rb"\([^\n]*\)\n[\s\S]*?^end\n"
    matches = list(re.finditer(pattern, raw))
    if len(matches) != 1:
        raise ValueError("one complete named function")
    return matches[0]

def replace_in_function(raw, name, old, new):
    match = function_text(raw, name)
    body = match.group()
    if not old or old == new or body.count(old) != 1:
        raise ValueError("one nontrivial scoped mutation")
    changed = body.replace(old, new, 1)
    result = raw[:match.start()] + changed + raw[match.end():]
    if result[:match.start()] != raw[:match.start()] or result[match.start()+len(changed):] != raw[match.end():]:
        raise AssertionError("other full functions preserved")
    return result

def linux_branch_result(width, word, *, fast=False, long_bits=64):
    """C-expression branch witness, never the primary expected-value oracle."""
    if type(width) is not int or width not in (8, 16, 32, 64):
        raise ValueError("software width")
    if type(word) is not int or not 0 <= word <= MASK or type(fast) is not bool:
        raise ValueError("exact branch carriers")
    if type(long_bits) is not int or long_bits not in (32, 64):
        raise ValueError("Linux long width")
    if width == 64 and long_bits == 32:
        return (linux_branch_result(32, word >> 32, fast=fast) +
                linux_branch_result(32, word & 0xffffffff, fast=fast))
    carrier = MASK if width == 64 else 0xffffffff
    w = word & carrier
    if width == 8:
        r = (w - ((w >> 1) & 0x55)) & carrier
        r = ((r & 0x33) + ((r >> 2) & 0x33)) & carrier
        return ((r + (r >> 4)) & carrier) & 0x0f
    if width == 16:
        r = (w - ((w >> 1) & 0x5555)) & carrier
        r = ((r & 0x3333) + ((r >> 2) & 0x3333)) & carrier
        r = ((r + (r >> 4)) & carrier) & 0x0f0f
        return ((r + (r >> 8)) & carrier) & 0xff
    pair_mask = 0x55555555 if width == 32 else 0x5555555555555555
    quad_mask = 0x33333333 if width == 32 else 0x3333333333333333
    byte_mask = 0x0f0f0f0f if width == 32 else 0x0f0f0f0f0f0f0f0f
    r = (w - ((w >> 1) & pair_mask)) & carrier
    r = ((r & quad_mask) + ((r >> 2) & quad_mask)) & carrier
    r = ((r + (r >> 4)) & carrier) & byte_mask
    if fast:
        multiplier = 0x01010101 if width == 32 else 0x0101010101010101
        return ((r * multiplier) & carrier) >> (width - 8)
    r = (r + (r >> 8)) & carrier
    if width == 32:
        return ((r + (r >> 16)) & carrier) & 0xff
    r = (r + (r >> 16)) & carrier
    return ((r + (r >> 32)) & carrier) & 0xff

MUTATIONS = (
    (8, "pairs-mask", "  pairs_mask:u64 = const() {\"value\":85}\n", "  pairs_mask:u64 = const() {\"value\":0}\n", 255, 12),
    (8, "subtract-to-add", "  pairs:u64 = int.sub.wrap(word,pairs_subtrahend)\n", "  pairs:u64 = int.add.wrap(word,pairs_subtrahend)\n", 3, 1),
    (8, "quads-shift", "  shift_two:u64 = const() {\"value\":2}\n", "  shift_two:u64 = const() {\"value\":1}\n", 8, 2),
    (8, "byte-shift", "  shift_four:u64 = const() {\"value\":4}\n", "  shift_four:u64 = const() {\"value\":3}\n", 16, 2),
    (8, "result-cap", "  result_mask:u64 = const() {\"value\":15}\n", "  result_mask:u64 = const() {\"value\":7}\n", 255, 0),
    (8, "wrong-return", "  ret(result)\n", "  ret(word)\n", 3, 3),
    (16, "upper-pairs-mask", "  pairs_mask:u64 = const() {\"value\":21845}\n", "  pairs_mask:u64 = const() {\"value\":85}\n", 768, 3),
    (16, "upper-quads-mask", "  quads_mask:u64 = const() {\"value\":13107}\n", "  quads_mask:u64 = const() {\"value\":51}\n", 256, 0),
    (16, "upper-byte-mask", "  bytes_mask:u64 = const() {\"value\":3855}\n", "  bytes_mask:u64 = const() {\"value\":15}\n", 256, 0),
    (16, "halfword-shift", "  shift_eight:u64 = const() {\"value\":8}\n", "  shift_eight:u64 = const() {\"value\":7}\n", 256, 2),
    (16, "missing-halfword-fold", "  result:u64 = bit.and(halfwords,result_mask)\n", "  result:u64 = bit.and(bytes_count,result_mask)\n", 256, 0),
    (16, "result-cap", "  result_mask:u64 = const() {\"value\":255}\n", "  result_mask:u64 = const() {\"value\":15}\n", 65535, 0),
    (32, "input-truncation", "  input_mask:u64 = const() {\"value\":4294967295}\n", "  input_mask:u64 = const() {\"value\":65535}\n", 65536, 0),
    (32, "subtract-to-add", "  pairs:u64 = int.sub.wrap(word,pairs_subtrahend)\n", "  pairs:u64 = int.add.wrap(word,pairs_subtrahend)\n", 3, 1),
    (32, "upper-quads-mask", "  quads_mask:u64 = const() {\"value\":858993459}\n", "  quads_mask:u64 = const() {\"value\":13107}\n", 65536, 0),
    (32, "upper-byte-mask", "  bytes_mask:u64 = const() {\"value\":252645135}\n", "  bytes_mask:u64 = const() {\"value\":3855}\n", 65536, 0),
    (32, "word-shift", "  shift_sixteen:u64 = const() {\"value\":16}\n", "  shift_sixteen:u64 = const() {\"value\":8}\n", 16777216, 0),
    (32, "result-cap", "  result_mask:u64 = const() {\"value\":255}\n", "  result_mask:u64 = const() {\"value\":31}\n", 4294967295, 0),
    (64, "input-truncation", "  input_mask:u64 = const() {\"value\":18446744073709551615}\n", "  input_mask:u64 = const() {\"value\":4294967295}\n", 9223372036854775808, 0),
    (64, "upper-quads-mask", "  quads_mask:u64 = const() {\"value\":3689348814741910323}\n", "  quads_mask:u64 = const() {\"value\":858993459}\n", 4294967296, 0),
    (64, "upper-byte-mask", "  bytes_mask:u64 = const() {\"value\":1085102592571150095}\n", "  bytes_mask:u64 = const() {\"value\":252645135}\n", 4294967296, 0),
    (64, "whole-shift", "  shift_thirty_two:u64 = const() {\"value\":32}\n", "  shift_thirty_two:u64 = const() {\"value\":16}\n", 72057594037927936, 0),
    (64, "missing-word-fold", "  words:u64 = int.add.wrap(halfwords,words_high)\n", "  words:u64 = bit.and(halfwords,input_mask)\n", 65536, 0),
    (64, "result-cap", "  result_mask:u64 = const() {\"value\":255}\n", "  result_mask:u64 = const() {\"value\":63}\n", 18446744073709551615, 0),
)

class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global RAW, PROGRAM, ROWS, FACTS
        RAW = (ROOT / author.SOURCE_REL).read_bytes()
        PROGRAM = vm.parse(RAW)
        ROWS = cases.selected_cases()
        tree = ast.parse((ROOT / author.LITERALS).read_text())
        assignments = [node for node in tree.body if isinstance(node, ast.Assign)]
        if len(assignments) != 1 or len(assignments[0].targets) != 1 or \
                not isinstance(assignments[0].targets[0], ast.Name) or assignments[0].targets[0].id != "LITERALS":
            raise ValueError("single literal tuple fixture")
        FACTS = ast.literal_eval(assignments[0].value)
        if type(FACTS) is not tuple or len(FACTS) != 96:
            raise ValueError("all96 literal facts")

    def test_01_complete_source_pins_scalar_abi_and_ssa(self):
        actual = author.check(ROOT)
        self.assertEqual(actual["declared_inputs"], 32)
        self.assertEqual(actual["source_counts"], {"functions": 4, "blocks": 4, "instructions": 100})
        self.assertEqual(tuple(actual["exports"]), ref.EXPORTS)
        self.assertEqual(ref.EXPORTS, vm.EXPORTS)
        self.assertEqual(ref.EXPORTS, cases.EXPORTS)
        self.assertEqual(RAW, author.render())
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual(abi["metadata_bytes_expected"], 32 + 320 * len(abi["exports"]))
        self.assertEqual(abi["metadata_bytes_expected"], 1312)
        self.assertEqual((abi["import_count"], abi["imports"], abi["buffers"], abi["state"]), (0, [], 0, 0))
        self.assertEqual(abi["relocations_expected"], 0)
        for width, row in zip((8, 16, 32, 64), abi["exports"]):
            self.assertEqual(row["parameters"], ["value:u64"])
            self.assertEqual(row["parameter_codes"], [1])
            self.assertEqual((row["scalar_register_words"], row["result_code"], row["effect_mask"]), (1, 1, 8))
            self.assertEqual(row["result_range"], [0, width])
            self.assertEqual(row["effects"], ["trap"])
        for entry in ref.EXPORTS:
            names = ["value"]
            names += [instruction[1] for instruction in PROGRAM[entry]["instructions"] if instruction[0] != "ret"]
            self.assertEqual(len(names), len(set(names)))
            self.assertNotIn(b"buffer.", function_text(RAW, entry).group())
            self.assertNotIn(b"call(", function_text(RAW, entry).group())
        PROPERTY_OBSERVATIONS.append({"kind": "whole_source_contract", "inputs": 32,
                                      "exports": list(ref.EXPORTS), "metadata_expected_only": 1312})

    def test_02_complete_raw_corpus_observed_from_actual_hia(self):
        self.assertEqual(len(ROWS), 79700)
        self.assertEqual(len({row["label"] for row in ROWS}), 79700)
        counts = dict.fromkeys(ref.EXPORTS, 0)
        for row in ROWS:
            self.assertEqual(set(row), {"label", "entry", "arguments"})
            self.assertIs(type(row["arguments"]), tuple)
            self.assertEqual(len(row["arguments"]), 1)
            self.assertIs(type(row["arguments"][0]), int)
            expected = ref.expected_case(row)
            actual = observe(self, row["entry"], row["arguments"][0], CORPUS_OBSERVATIONS, row["label"])
            require_word_result(self, expected, actual)
            counts[row["entry"]] += 1
        self.assertEqual(counts, dict(zip(ref.EXPORTS, (3733, 69013, 3477, 3477))))

    def test_03_ninety_six_literal_boundary_facts(self):
        for label, entry, word, literal in FACTS:
            self.assertIs(type(literal), int)
            self.assertIs(type(word), int)
            require_word_result(self, literal, ref.expected(entry, word))
            actual = observe(self, entry, word, GOLDEN_OBSERVATIONS, label)
            require_word_result(self, literal, actual)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 96)

    def test_04_exhaustive_low8_and_low16_domains_retained(self):
        for width in (8, 16):
            entry = "native_linux_hweight" + str(width) + "_v1"
            prefix = entry + "/exhaustive-" + str(width) + "/"
            rows = [row for row in CORPUS_OBSERVATIONS if row["label"].startswith(prefix)]
            self.assertEqual(len(rows), 1 << width)
            self.assertEqual([row["arguments"][0] for row in rows], list(range(1 << width)))
            self.assertTrue(all(type(row["actual"]) is int and 0 <= row["actual"] <= width for row in rows))
            histogram = [sum(row["actual"] == count for row in rows) for count in range(width + 1)]
            coefficient = 1
            expected = []
            for count in range(width + 1):
                expected.append(coefficient)
                if count != width:
                    coefficient = coefficient * (width - count) // (count + 1)
            self.assertEqual(histogram, expected)
            PROPERTY_OBSERVATIONS.append({"kind": "exhaustive_binomial_histogram",
                                          "width": width, "cases": len(rows), "histogram": histogram})

    def test_05_full_u64_upper_aliases_and_full64_distinction(self):
        for width, entry in zip(ref.WIDTHS, ref.EXPORTS):
            low_mask = (1 << width) - 1
            lows = (0, 1, 3, low_mask, low_mask >> 1)
            if width < 64:
                for low in lows:
                    for high in (0, MASK ^ low_mask, 1 << width, 1 << 63):
                        word = low | (high & (MASK ^ low_mask))
                        value = observe(self, entry, word, PROPERTY_OBSERVATIONS,
                                        "upper-alias-" + str(width) + "/" + str(low) + "/" + str(high))
                        require_word_result(self, ref.expected(entry, low), value)
            else:
                zero = observe(self, entry, 0, PROPERTY_OBSERVATIONS, "full64-zero")
                top = observe(self, entry, 1 << 63, PROPERTY_OBSERVATIONS, "full64-top")
                self.assertEqual((zero, top), (0, 1))
        for entry in ref.EXPORTS[:3]:
            self.assertEqual(ref.expected(entry, MASK ^ 0xffffffff), 0)

    def test_06_complement_rotation_and_single_bit_properties(self):
        for width, entry in zip(ref.WIDTHS, ref.EXPORTS):
            mask = (1 << width) - 1
            for bit in range(width):
                value = observe(self, entry, 1 << bit, PROPERTY_OBSERVATIONS,
                                "one-" + str(width) + "/" + str(bit))
                complement = observe(self, entry, mask ^ (1 << bit), PROPERTY_OBSERVATIONS,
                                     "complement-one-" + str(width) + "/" + str(bit))
                self.assertEqual((value, complement), (1, width - 1))
            state = 0xA4093822299F31D0 ^ width
            for index in range(128):
                state = (state * 2862933555777941757 + 3037000493) & MASK
                low = state & mask
                value = observe(self, entry, low, PROPERTY_OBSERVATIONS,
                                "complement-base-" + str(width) + "/" + str(index))
                complement = observe(self, entry, mask ^ low, PROPERTY_OBSERVATIONS,
                                     "complement-" + str(width) + "/" + str(index))
                self.assertEqual(value + complement, width)
                distance = index % width
                rotated = ((low << distance) | (low >> ((width - distance) % width))) & mask
                rotated_value = observe(self, entry, rotated, PROPERTY_OBSERVATIONS,
                                        "rotate-" + str(width) + "/" + str(index))
                self.assertEqual(rotated_value, value)

    def test_07_split_additivity_flip_direction_and_nonmonotonicity(self):
        for width, entry in zip(ref.WIDTHS, ref.EXPORTS):
            mask = (1 << width) - 1
            for index, (_, raw) in enumerate(cases.BOUNDARIES):
                low = raw & mask
                value = observe(self, entry, raw, PROPERTY_OBSERVATIONS, "split-base-" + str(width) + "/" + str(index))
                bit = index % width
                flipped = low ^ (1 << bit)
                other = observe(self, entry, flipped, PROPERTY_OBSERVATIONS, "flip-" + str(width) + "/" + str(index))
                self.assertEqual(other - value, -1 if low & (1 << bit) else 1)
                byte_sum = sum(ref.expected(ref.EXPORTS[0], (low >> offset) & 255)
                               for offset in range(0, width, 8))
                self.assertEqual(value, byte_sum)
            before = observe(self, entry, 127, PROPERTY_OBSERVATIONS, "nonmonotonic-before-" + str(width))
            after = observe(self, entry, 128, PROPERTY_OBSERVATIONS, "nonmonotonic-after-" + str(width))
            self.assertEqual((before, after), (7, 1))
        for raw in (0, 1, MASK, 0x123456789abcdef0, 1 << 63):
            whole = observe(self, ref.EXPORTS[3], raw, PROPERTY_OBSERVATIONS, "split64/" + str(raw))
            lower = observe(self, ref.EXPORTS[2], raw & 0xffffffff, PROPERTY_OBSERVATIONS, "split-low/" + str(raw))
            upper = observe(self, ref.EXPORTS[2], raw >> 32, PROPERTY_OBSERVATIONS, "split-high/" + str(raw))
            self.assertEqual(whole, lower + upper)

    def test_08_complete_linux_conditional_branches_and_u32_product_wrap(self):
        definitions = author.linux_definitions(author.read_pins(ROOT))
        self.assertEqual(set(definitions), {"__sw_hweight8", "__sw_hweight16", "__sw_hweight32", "__sw_hweight64"})
        self.assertIn("#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER", definitions["__sw_hweight32"])
        self.assertIn("#if BITS_PER_LONG == 32", definitions["__sw_hweight64"])
        self.assertIn("#elif BITS_PER_LONG == 64", definitions["__sw_hweight64"])
        counts = {"selected": 0, "fast": 0, "long32-split": 0}
        for row in ROWS:
            entry, word = row["entry"], row["arguments"][0]
            width = ref.WIDTHS[ref.EXPORTS.index(entry)]
            expected = ref.expected(entry, word)
            require_word_result(self, expected, linux_branch_result(width, word))
            counts["selected"] += 1
            if width >= 32:
                require_word_result(self, expected, linux_branch_result(width, word, fast=True))
                counts["fast"] += 1
            if width == 64:
                for fast in (False, True):
                    require_word_result(self, expected, linux_branch_result(width, word, fast=fast, long_bits=32))
                    counts["long32-split"] += 1
        self.assertEqual(counts, {"selected": 79700, "fast": 6954, "long32-split": 6954})
        # The C 32-bit multiplier wraps before the right shift. An unbounded
        # Python product is a deliberately wrong branch, not a valid oracle.
        subtotal = 0x08080808
        self.assertEqual(((subtotal * 0x01010101) & 0xffffffff) >> 24, 32)
        self.assertNotEqual((subtotal * 0x01010101) >> 24, 32)
        self.assertEqual(linux_branch_result(64, MASK, fast=True), 64)
        PROPERTY_OBSERVATIONS.append({"kind": "all_linux_conditional_branches",
                                      "counts": counts, "u32_product_wrap_witness": 0xffffffff})

    def test_09_complete_typed_parent_inverse(self):
        parent = (ROOT / author.VM_PARENT).read_bytes()
        current = (ROOT / "tests/linux_hweight_v1_text.py").read_bytes()
        lineage = json.loads((ROOT / author.VM_LINEAGE).read_bytes())
        self.assertEqual(identity(parent), {key: lineage["parent"][key] for key in ("bytes", "sha256", "git_blob")})
        self.assertEqual(identity(current), {key: lineage["candidate"][key] for key in ("bytes", "sha256", "git_blob")})
        self.assertEqual(len(lineage["edits"]), 10)
        forward = parent.decode()
        for edit in lineage["edits"]:
            position, old, new = edit["position"], edit["old"], edit["new"]
            self.assertEqual(forward[position:position+len(old)], old)
            self.assertEqual(forward.count(old), 1)
            forward = forward[:position] + new + forward[position+len(old):]
        self.assertEqual(forward.encode(), current)
        inverse = current.decode()
        for edit in reversed(lineage["edits"]):
            position, old, new = edit["position"], edit["old"], edit["new"]
            self.assertEqual(inverse[position:position+len(new)], new)
            inverse = inverse[:position] + old + inverse[position+len(new):]
        self.assertEqual(inverse.encode(), parent)
        self.assertEqual([row["name"] for row in lineage["functions"] if row["whole_text_equal"]], ["require"])
        PROPERTY_OBSERVATIONS.append({"kind": "whole_vm_inverse", "edits": 10,
                                      "parent": identity(parent), "current": identity(current)})

    def test_10_twenty_four_scoped_actual_hia_mutants(self):
        self.assertEqual(len(MUTATIONS), 24)
        self.assertEqual(len({(row[0], row[1]) for row in MUTATIONS}), 24)
        for width, label, old, new, word, wrong_literal in MUTATIONS:
            entry = "native_linux_hweight" + str(width) + "_v1"
            canonical, _ = vm.run(PROGRAM, entry, (word,))
            expected = ref.expected(entry, word)
            require_word_result(self, expected, canonical)
            self.assertIs(type(wrong_literal), int)
            self.assertNotEqual(expected, wrong_literal)
            mutant = replace_in_function(RAW, entry, old.encode(), new.encode())
            changed = vm.parse(mutant)
            actual, steps = vm.run(changed, entry, (word,))
            self.assertIs(type(actual), int)
            self.assertNotEqual((type(actual), actual), (type(canonical), canonical))
            self.assertEqual(actual, wrong_literal)
            MUTANT_OBSERVATIONS.append({"label": label, "entry": entry, "input_raw": word,
                                        "input_hex": format(word, "016x"), "original": canonical,
                                        "mutant": actual, "expected_wrong_literal": wrong_literal,
                                        "steps": steps, "mutated_source": identity(mutant),
                                        "old": old, "new": new, "scope": entry})
        self.assertEqual(len(MUTANT_OBSERVATIONS), 24)

    def test_11_eighteen_typed_parser_refusals(self):
        first = ref.EXPORTS[0]
        body = function_text(RAW, ref.EXPORTS[-1])
        variants = [
            ("blank-line", RAW.replace(b"exports(", b"\nexports(", 1)),
            ("carriage-return", RAW.replace(b"\n", b"\r\n", 1)),
            ("reversed-exports", RAW.replace(("exports(" + ",".join(ref.EXPORTS) + ")").encode(),
                                             ("exports(" + ",".join(reversed(ref.EXPORTS)) + ")").encode(), 1)),
            ("missing-function", RAW[:body.start()]),
            ("missing-effect", RAW.replace(b"effects(trap)", b"effects()", 1)),
            ("extra-parameter", RAW.replace(b"(value:u64) ->", b"(value:u64,other:u64) ->", 1)),
            ("wrong-result-type", RAW.replace(b"-> (u64)", b"-> (bool)", 1)),
            ("duplicate-ssa", RAW.replace(b"  word:u64 =", b"  value:u64 =", 1)),
            ("unknown-operand", RAW.replace(b"bit.and(value,input_mask)", b"bit.and(missing,input_mask)", 1)),
            ("unknown-return", RAW.replace(b"  ret(result)", b"  ret(missing)", 1)),
            ("unknown-opcode", RAW.replace(b"bit.and(value,input_mask)", b"bit.xor(value,input_mask)", 1)),
            ("wrong-scalar-type", RAW.replace(b"  word:u64 =", b"  word:u8 =", 1)),
            ("extra-import", RAW.replace(b"\nfn ", b"\nimports(other)\nfn ", 1)),
            ("duplicate-json-key", RAW.replace(b'{"value":4294967295}', b'{"value":1,"value":4294967295}', 1)),
            ("literal-overflow", RAW.replace(b'{"value":4294967295}', b'{"value":18446744073709551616}', 1)),
            ("negative-literal", RAW.replace(b'{"value":4294967295}', b'{"value":-1}', 1)),
            ("instruction-after-return", RAW.replace(b"  ret(result)\nend\n",
                                                     b'  ret(result)\n  late:u64 = const() {"value":0}\nend\n', 1)),
            ("duplicate-block", RAW.replace(b"block start(value:u64)\n",
                                            b"block start(value:u64)\nblock start(value:u64)\n", 1)),
        ]
        self.assertEqual(len(variants), 18)
        for label, bad in variants:
            self.assertNotEqual(bad, RAW)
            with self.assertRaises(ValueError) as refusal:
                vm.parse(bad)
            PARSER_OBSERVATIONS.append({"label": label, "source_identity": identity(bad),
                                        "refusal_type": type(refusal.exception).__name__,
                                        "refusal": str(refusal.exception)})
        self.assertEqual(len(PARSER_OBSERVATIONS), 18)

    def test_12_strict_python_carriers_and_bool_distinction(self):
        class IntSubclass(int):
            pass
        invalid = (False, True, -1, 1 << 64, 0.0, "0", None, IntSubclass(0))
        for entry in ref.EXPORTS:
            for value in invalid:
                with self.assertRaises(ValueError):
                    ref.expected(entry, value)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, (value,))
                PROPERTY_OBSERVATIONS.append({"kind": "python_word_refusal", "entry": entry,
                                              "type": type(value).__name__, "repr": repr(value)})
        for bad_entry in ("", "hweight8", 0, False):
            with self.assertRaises(ValueError):
                ref.expected(bad_entry, 0)
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, bad_entry, (0,))
        for bad_arguments in ((), (0, 1), None, "0", 0):
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, ref.EXPORTS[0], bad_arguments)
        good = {"label": "x", "entry": ref.EXPORTS[0], "arguments": (0,)}
        for changed in ({**good, "arguments": [0]}, {**good, "arguments": (False,)},
                        {**good, "label": 1}, {**good, "extra": 1}):
            with self.assertRaises(ValueError):
                ref.expected_case(changed)
        with self.assertRaises(AssertionError):
            require_word_result(self, 0, False)
        with self.assertRaises(AssertionError):
            require_word_result(self, 1, True)
        self.assertEqual(False, 0)
        self.assertNotEqual((type(False), False), (type(0), 0))

    def test_13_exact_fuel_and_checked_shift_refusals(self):
        initial_calls, initial_returns = vm.COUNTERS["calls"], vm.COUNTERS["returns"]
        for entry in ref.EXPORTS:
            with self.assertRaisesRegex(ValueError, "^fuel$"):
                vm.run(PROGRAM, entry, (MASK,), fuel=1)
            PROPERTY_OBSERVATIONS.append({"kind": "explicit_fuel_refusal", "entry": entry, "fuel": 1})
        for fuel in (False, True, 0, -1, 65, 1.0):
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, ref.EXPORTS[0], (0,), fuel=fuel)
        bad = replace_in_function(RAW, ref.EXPORTS[0],
                                  b'  shift_one:u64 = const() {"value":1}\n',
                                  b'  shift_one:u64 = const() {"value":64}\n')
        with self.assertRaisesRegex(ValueError, "^checked shift$"):
            vm.run(vm.parse(bad), ref.EXPORTS[0], (0,))
        PROPERTY_OBSERVATIONS.append({"kind": "checked_shift_mutant_refusal",
                                      "entry": ref.EXPORTS[0], "shift": 64, "source": identity(bad)})
        self.assertEqual(vm.COUNTERS["calls"] - initial_calls, 5)
        self.assertEqual(vm.COUNTERS["returns"] - initial_returns, 0)

    def test_14_actual_author_pin_refusals_and_linux_definition_refusal(self):
        original = author.read_pins(ROOT)
        changed = dict(original)
        changed[author.HEADER] = original[author.HEADER].replace(b"0x5555", b"0x5554", 1)
        with self.assertRaises(ValueError):
            author.linux_definitions(changed)
        changed = dict(original)
        effects_path = author.FIXTURES + "hia_selfhost_effects.py.txt"
        changed[effects_path] = original[effects_path].replace(b'"int.shr.checked": 8',
                                                               b'"int.shr.checked": 0', 1)
        with self.assertRaises(ValueError):
            author.linux_definitions(changed)
        first = author.PINS[0]
        for kind in ("hash", "mode", "directory"):
            root = OUTPUT / ("pin-refusal-" + kind)
            target = root / first["path"]
            target.parent.mkdir(parents=True, exist_ok=False)
            if kind == "directory":
                target.mkdir()
            else:
                target.write_bytes(original[first["path"]] + (b"\n" if kind == "hash" else b""))
                target.chmod(0o600 if kind == "mode" else 0o644)
            with self.assertRaises(ValueError) as refusal:
                author.read_pins(root)
            PROPERTY_OBSERVATIONS.append({"kind": "author_pin_refusal", "reason": kind,
                                          "message": str(refusal.exception)})

    def test_15_deterministic_inputs_and_complete_parent_helpers(self):
        second = cases.selected_cases()
        self.assertEqual(ROWS, second)
        self.assertTrue(all(a is not b for a, b in zip(ROWS, second)))
        second[0]["label"] = "changed-copy"
        self.assertNotEqual(ROWS[0]["label"], second[0]["label"])
        self.assertEqual(len(author.source_paths()), 32)
        self.assertEqual(len(set(author.source_paths())), 32)
        self.assertEqual(len(author.PINS), 23)
        self.assertEqual(len([row for row in author.PINS if row["repository"] == "gregkh/linux"]), 14)
        current = (ROOT / "tools/author_linux_hweight_v1.py").read_text()
        parent = (ROOT / (author.FIXTURES + "author-parent.py.txt")).read_text()
        def bodies(text):
            tree = ast.parse(text)
            lines = text.splitlines(keepends=True)
            return {node.name: "".join(lines[node.lineno-1:node.end_lineno])
                    for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        a, b = bodies(parent), bodies(current)
        self.assertEqual(set(a), set(b))
        for name in ("identity", "json_bytes", "read_pins", "emit", "main"):
            self.assertEqual(a[name], b[name])
        PROPERTY_OBSERVATIONS.append({"kind": "complete_parent_helpers", "unchanged": [
            "identity", "json_bytes", "read_pins", "emit", "main"], "inputs": 32, "pins": 23})

    def test_16_canonical_shift_totality_and_exact_result_width(self):
        for width, entry in zip(ref.WIDTHS, ref.EXPORTS):
            constants = {}
            shifts = []
            for instruction in PROGRAM[entry]["instructions"]:
                if instruction[0] == "const":
                    constants[instruction[1]] = instruction[2]
                elif instruction[0] == "int.shr.checked":
                    self.assertIn(instruction[3], constants)
                    shift = constants[instruction[3]]
                    self.assertIs(type(shift), int)
                    self.assertTrue(0 <= shift < 64)
                    shifts.append(shift)
            expected_shifts = {8: [1, 2, 4], 16: [1, 2, 4, 8],
                               32: [1, 2, 4, 8, 16], 64: [1, 2, 4, 8, 16, 32]}[width]
            self.assertEqual(shifts, expected_shifts)
            self.assertLessEqual(len(PROGRAM[entry]["instructions"]), 64)
            self.assertEqual(constants["input_mask"], MASK if width == 64 else 0xffffffff)
            result = observe(self, entry, MASK, PROPERTY_OBSERVATIONS, "max-result-" + str(width))
            self.assertEqual(result, width)
            self.assertEqual(len(result.to_bytes(8, "little")), 8)
            PROPERTY_OBSERVATIONS.append({"kind": "constant_shift_totality", "entry": entry,
                                          "shifts": shifts, "effect_mask": 8, "result_max": width})

def main():
    global OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    OUTPUT = args.output
    if not OUTPUT.is_absolute() or OUTPUT.resolve() != OUTPUT or \
            ROOT == OUTPUT or ROOT in OUTPUT.parents or OUTPUT in ROOT.parents or OUTPUT.exists():
        raise ValueError("fresh canonical output outside source root")
    OUTPUT.mkdir(parents=True, mode=0o700, exist_ok=False)
    before = snapshot()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    after = snapshot()
    streams = {}
    for name, rows in (("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS),
                       ("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS),
                       ("parser-refusals", PARSER_OBSERVATIONS)):
        raw = b"".join((json.dumps(row, sort_keys=True) + "\n").encode() for row in rows)
        path = OUTPUT / (name + ".jsonl")
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(0o600)
        if path.read_bytes() != raw:
            raise AssertionError("complete original observation readback")
        streams[name] = {"path": str(path), "rows": len(rows), **identity(raw), "mode": 0o600}
    passed = result.wasSuccessful() and before == after
    report = {
        "schema": "heptakernel.linux-hweight-v1-source-controls.v1",
        "status": "PASS" if passed else "FAIL", "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "observation_streams": streams, "counts": dict(vm.COUNTERS),
        "vm_calls_minus_returns": vm.COUNTERS["calls"] - vm.COUNTERS["returns"],
        "scope": "Actual bounded HIA text interpretation and independent Python bit-count mathematics; no machine execution.",
        "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
        "native_loads": 0, "native_calls": 0, "guest_executions": 0,
    }
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    path = OUTPUT / "report.json"
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    if path.read_bytes() != raw:
        raise AssertionError("original report readback")
    print(json.dumps({"status": report["status"], "tests": result.testsRun,
                      "corpus": len(CORPUS_OBSERVATIONS)}, sort_keys=True))
    if not passed:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
