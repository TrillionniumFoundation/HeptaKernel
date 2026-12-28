#!/usr/bin/env python3
"""Data, provenance and complete observation controls for native bitmap_onto."""
from __future__ import annotations
import argparse
import array
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_bitmap_onto_native_cases_v1 as cases
import linux_bitmap_onto_native_v1 as native
import author_linux_bitmap_onto_native_v1 as author

RECORDS = {"synthetic_observations": 0, "refusals": [], "source_cases_checked": 0,
           "literal_cases_checked": 0, "complete_oracle_cases_checked": 0}


def frozen(args):
    return (bytes(args[0]),) + tuple(args[1:])


def observe(case, alignment):
    result, after = cases.expected(case)
    before = bytes(case["args"][0])
    prefix = native.guard(0, 0, native.GUARD + alignment)
    suffix = native.guard(0, 1, native.GUARD)
    return dict(id=case["id"], entry=case["entry"], alignment=alignment,
                result=result, arguments=native.encoded_arguments(case["args"]),
                roots=[dict(index=0, allocation_address=1048576,
                            address=1048576 + len(prefix),
                            before_hex=(prefix + before + suffix).hex(),
                            after_hex=(prefix + bytes(after[0]) + suffix).hex())])


def altered_hex(value, index):
    raw = bytearray.fromhex(value)
    raw[index] ^= 1
    return raw.hex()


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = cases.selected_cases()
        cls.subject = native.component("bitmap_onto")
        cls.literals = cls.rows[cases.SOURCE_CASES:]

    def refused(self, label, function):
        try:
            function()
        except (AssertionError, ValueError, TypeError, KeyError, FileNotFoundError):
            RECORDS["refusals"].append(label)
            return
        self.fail("Accepted refusal control: " + label)

    def test_01_complete_source_derivation(self):
        report = author.validate()
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["frozen_original_sources"], 78)
        self.assertEqual(report["bound_author_inputs"], 86)
        self.assertEqual(native.campaign_alignments(self.subject), tuple(range(8)))
        self.assertEqual([row["parameter_codes"] for row in self.subject["exports"]],
                         [[7, 1, 1, 1, 1], [7, 1, 1, 1, 1]])
        self.assertEqual([row["scalar_register_words"] for row in self.subject["exports"]], [6, 6])
        self.assertEqual(len(native.validate_cases(self.subject)), 4112)

    def test_02_original_corpus_complete_and_owned(self):
        original = list(cases.source_cases.selected_cases())
        self.assertEqual(len(original), 3984)
        for ordinal, (before, after) in enumerate(zip(original, self.rows)):
            self.assertEqual(before["entry"], after["entry"])
            self.assertEqual(before["label"], after["label"])
            self.assertEqual(frozen(before["arguments"]), frozen(after["arguments"]))
            self.assertEqual(frozen(before["arguments"]), frozen(after["args"]))
            self.assertIsNot(before["arguments"][0], after["args"][0])
            self.assertIsNot(after["arguments"][0], after["args"][0])
            self.assertEqual(after["source_ordinal"], ordinal)
            RECORDS["source_cases_checked"] += 1
        self.assertEqual(len({row["id"] for row in self.rows}), 4112)
        self.assertLess(len({row["label"] for row in self.rows[:3984]}), 3984)
        for entry in cases.EXPORTS:
            self.assertEqual(sum(row["entry"] == entry for row in self.rows[:3984]), 1992)

    def test_03_all_original_literals_preserved(self):
        original = cases.literal_rows()
        self.assertEqual(len(self.literals), 128)
        for ordinal, (literal, case) in enumerate(zip(original, self.literals)):
            self.assertEqual(literal, case["literal"])
            self.assertEqual(case["source_ordinal"], ordinal)
            self.assertEqual(frozen(case["args"]), frozen(cases._literal_arguments(literal)))
            self.assertIsNot(case["arguments"][0], case["args"][0])
            result, after = cases.expected(case)
            self.assertEqual(str(result), literal["expected"]["return"])
            self.assertEqual(bytes(after[0]).hex(), literal["expected"]["after_hex"])
            RECORDS["literal_cases_checked"] += 1
        self.assertEqual(len({row["label"] for row in self.literals}), 64)

    def test_04_complete_oracle_and_no_input_side_effects(self):
        for case in self.rows:
            before = frozen(case["args"])
            result, after = cases.expected(case)
            raw = cases.source_reference.onto_reference(
                before[0], *before[1:], cases.WIDTHS[case["entry"]])
            self.assertEqual(result, raw["return"])
            self.assertEqual(bytes(after[0]).hex(), raw["after_hex"])
            self.assertEqual(after[1:], case["args"][1:])
            self.assertEqual(frozen(case["args"]), before)
            self.assertIsNot(after[0], case["args"][0])
            RECORDS["complete_oracle_cases_checked"] += 1

    def test_05_complete_u64_carriers_and_owned_byte_view(self):
        base = (bytearray(b"\xff\x81\x00\x7f"), 0, 1, 2, (1 << 64) - 1)
        for payload in (bytes(base[0]), bytearray(base[0]), memoryview(base[0])):
            owned = cases.clone_args((payload,) + base[1:])
            self.assertEqual(frozen(owned), frozen(base))
            owned[0][0] ^= 255
            self.assertEqual(bytes(payload), bytes(base[0]))
        for value in (-1, 1 << 64, True, False, 1.0, "1", None):
            for index in range(1, 5):
                bad = list(base);bad[index] = value
                self.refused("carrier/%d/%r" % (index, value), lambda bad=bad: cases.clone_args(bad))
        for label, bad in (
                ("count", base[:-1]), ("mapping", dict(enumerate(base))),
                ("string", ("abcd",) + base[1:]),
                ("strided", (memoryview(base[0])[::2],) + base[1:]),
                ("typed", (memoryview(array.array("I", [1, 2])),) + base[1:]),
                ("ndim", (memoryview(base[0]).cast("B", (2, 2)),) + base[1:])):
            self.refused("clone/" + label, lambda bad=bad: cases.clone_args(bad))

    def test_06_admission_order_and_full_arena_preservation(self):
        maximum = (1 << 64) - 1
        vectors = (
            (bytes(16385), maximum, maximum, maximum, 0, cases.source_reference.EINVAL),
            (bytes(32), maximum, maximum, maximum, maximum, 0),
            (bytes(32), maximum, 0, maximum, 0xffffffff00000000, 0),
            (bytes(32), 0, 16, 8, 32769, cases.source_reference.EINVAL),
            (bytes(32), maximum, 0, 8, 1, cases.source_reference.EINVAL),
            (bytes(32), 16, maximum, 8, 1, cases.source_reference.EINVAL),
            (bytes(32), 16, 0, maximum, 1, cases.source_reference.EINVAL),
        )
        for entry in cases.EXPORTS:
            for payload, dst, orig, relative, count, wanted in vectors:
                case = dict(entry=entry, output_index=0, args=(payload, dst, orig, relative, count))
                result, after = cases.expected(case)
                self.assertEqual(result, wanted)
                self.assertEqual(bytes(after[0]), payload)

    def test_07_full_offsets_and_low_count_word(self):
        for entry in cases.EXPORTS:
            base = (bytes([165]) * 64, 32, 0, 16, 17)
            low = dict(entry=entry, output_index=0, args=base)
            wanted = cases.expected(low)
            for high in (0, 1 << 32, 0x8000000000000000, 0xffffffff00000000):
                raw = base[:-1] + (high | 17,)
                result, after = cases.expected(dict(entry=entry, output_index=0, args=raw))
                self.assertEqual((result, bytes(after[0])), (wanted[0], bytes(wanted[1][0])))
                self.assertEqual(after[4], high | 17)
            for slot in range(1, 4):
                for high in (1 << 32, 1 << 63, (1 << 64) - 1):
                    raw = list(base);raw[slot] = high
                    result, after = cases.expected(dict(entry=entry, output_index=0, args=raw))
                    self.assertEqual(result, cases.source_reference.EINVAL)
                    self.assertEqual(frozen(after), frozen(raw))

    def test_08_all_literals_at_all_alignment_classes(self):
        for alignment in range(8):
            for case in self.literals:
                record = observe(case, alignment)
                checked = native.validate_observation(case, alignment, record, self.subject)
                self.assertEqual(checked, 64 + alignment + len(case["args"][0]))
                RECORDS["synthetic_observations"] += 1

    def test_09_source_observation_full_roots(self):
        sample = list(self.rows[:16]) + list(self.rows[1992:2008])
        for alignment in range(8):
            for case in sample:
                record = observe(case, alignment)
                native.validate_observation(case, alignment, record, self.subject)
                RECORDS["synthetic_observations"] += 1

    def test_10_observation_refusals(self):
        case = self.literals[0]
        mutations = (
            ("id", lambda r: r.update(id="wrong")),
            ("entry", lambda r: r.update(entry=cases.EXPORTS[1])),
            ("alignment-bool", lambda r: r.update(alignment=True)),
            ("result-bool", lambda r: r.update(result=False)),
            ("result-high-word", lambda r: r.update(result=1 << 64)),
            ("result-signed", lambda r: r.update(result=-22)),
            ("result-wrong", lambda r: r.update(result=1)),
            ("offset-narrowed", lambda r: r["arguments"][1].update(word=1 + (1 << 32))),
            ("offset-bool", lambda r: r["arguments"][1].update(word=True)),
            ("arguments-incomplete", lambda r: r["arguments"].pop()),
            ("root-missing", lambda r: r.update(roots=[])),
            ("root-extra", lambda r: r["roots"].append(copy.deepcopy(r["roots"][0]))),
            ("root-index-bool", lambda r: r["roots"][0].update(index=False)),
            ("root-address", lambda r: r["roots"][0].update(address=r["roots"][0]["address"] + 8)),
            ("root-base-bool", lambda r: r["roots"][0].update(allocation_address=True)),
            ("before-prefix", lambda r: r["roots"][0].update(before_hex=altered_hex(r["roots"][0]["before_hex"], 0))),
            ("after-prefix", lambda r: r["roots"][0].update(after_hex=altered_hex(r["roots"][0]["after_hex"], 0))),
            ("after-suffix", lambda r: r["roots"][0].update(after_hex=altered_hex(r["roots"][0]["after_hex"], -1))),
            ("after-arena", lambda r: r["roots"][0].update(after_hex=altered_hex(r["roots"][0]["after_hex"], native.GUARD + r["alignment"]))),
            ("extra-field", lambda r: r.update(accepted=True)),
            ("upper-hex", lambda r: r["roots"][0].update(after_hex=r["roots"][0]["after_hex"].upper())),
        )
        for alignment in range(8):
            positive = observe(case, alignment)
            for label, mutate in mutations:
                candidate = copy.deepcopy(positive);mutate(candidate)
                self.refused("observation/%d/%s" % (alignment, label),
                    lambda candidate=candidate, alignment=alignment:
                    native.validate_observation(case, alignment, candidate, self.subject))

    def test_11_oracle_shape_and_extent_refusals(self):
        source = self.literals[0]
        case = {key: source[key] for key in ("entry", "output_index", "args")}
        raw = cases.source_reference.onto_reference(
            bytes(case["args"][0]), *case["args"][1:], cases.WIDTHS[case["entry"]])
        modifications = (
            ("status-bool", dict(raw, **{"return": False})),
            ("status-signed", dict(raw, **{"return": -22})),
            ("missing-field", {key: value for key, value in raw.items() if key != "extent"}),
            ("count-bool", dict(raw, nbits=True)),
            ("wrong-count", dict(raw, nbits=10)),
            ("visits-bool", dict(raw, visits=True)),
            ("visits-unbounded", dict(raw, visits=32769)),
            ("extent-bool", dict(raw, extent=True)),
            ("wrong-extent", dict(raw, extent=8)),
            ("unknown-path", dict(raw, path="ignored")),
            ("short-arena", dict(raw, after_hex=raw["after_hex"][:-2])),
            ("upper-arena", dict(raw, after_hex=raw["after_hex"].upper())),
            ("changed-prefix", dict(raw, after_hex=altered_hex(raw["after_hex"], 0))),
            ("changed-suffix", dict(raw, after_hex=altered_hex(raw["after_hex"], -1))),
            ("refusal-publishes", dict(raw, **{"return": cases.source_reference.EINVAL, "path": "count"})),
        )
        for label, candidate in modifications:
            with mock.patch.object(cases.source_reference, "onto_reference", return_value=candidate):
                self.refused("oracle/" + label, lambda: cases.expected(case))

    def test_12_literal_and_input_consistency(self):
        positive = self.literals[0]
        for label, mutate in (
                ("literal-status", lambda r: r["literal"]["expected"].update({"return": "1"})),
                ("literal-arena", lambda r: r["literal"]["expected"].update(after_hex="")),
                ("literal-leading-zero", lambda r: r["literal"].update(raw_nbits="09")),
                ("literal-profile", lambda r: r["literal"].update(word_bits=64)),
                ("literal-input", lambda r: r["literal"].update(dst="2"))):
            candidate = copy.deepcopy(positive);mutate(candidate)
            self.refused(label, lambda candidate=candidate: cases.expected(candidate))
        self.assertEqual(positive["literal"], cases.literal_rows()[0])

    def test_13_pin_identity_and_regular_file_controls(self):
        with tempfile.TemporaryDirectory(prefix="onto-pins-") as temporary:
            root = Path(temporary).resolve()
            path = root / "input.txt";raw = b"retained complete bytes\n"
            path.write_bytes(raw);path.chmod(0o644)
            pin = dict(path="input.txt", mode=0o644, **author.identity(path))
            self.assertEqual(cases._checked_pin(root, pin), path)
            for label, bad in (
                    ("digest", dict(pin, sha256="0" * 64)),
                    ("git", dict(pin, git_blob="0" * 40)),
                    ("length", dict(pin, bytes=len(raw) - 1)),
                    ("absolute", dict(pin, path=str(path))),
                    ("parent", dict(pin, path="../input.txt")),
                    ("missing", dict(pin, path="missing.txt"))):
                self.refused("pin/" + label, lambda bad=bad: cases._checked_pin(root, bad))
            path.chmod(0o600)
            self.refused("pin/mode", lambda: cases._checked_pin(root, pin))
            path.chmod(0o644);path.write_bytes(raw[:-1])
            self.refused("pin/truncation", lambda: cases._checked_pin(root, pin))
            path.write_bytes(raw);(root / "alias.txt").symlink_to(path)
            self.refused("pin/symlink", lambda: cases._checked_pin(root, dict(pin, path="alias.txt")))

    def test_14_other_component_has_no_filesystem_access(self):
        self.assertEqual(cases.author_data_paths(object(), component="unrelated"), set())
        self.assertEqual(len(cases.author_data_paths(ROOT, component="bitmap_onto")), 86)


    def test_15_exact_rep_stosb_decoder_spelling(self):
        base = 8192
        for spelling in ("stos BYTE PTR [rdi],al", "stos BYTE PTR es:[rdi],al"):
            rows = native.decode_saved(b"\xf3\xaa", base,
                "2000:\tf3 aa \trep " + spelling + "\n")
            self.assertEqual(rows[base].operation, "rep")
            self.assertEqual(rows[base].operands, "stos BYTE PTR es:[rdi],al")
            self.assertEqual(rows[base].raw, b"\xf3\xaa")
        for label, raw in (("different-width", b"\xf3\xab"),
                           ("extra-prefix", b"\x66\xf3\xaa"),
                           ("different-repeat", b"\xf2\xaa")):
            text = "2000:\t" + raw.hex(" ") + " \trep stos BYTE PTR [rdi],al\n"
            self.refused("decoder/" + label,
                         lambda raw=raw, text=text: native.decode_saved(raw, base, text))
        self.refused("decoder/bytes-mismatch", lambda: native.decode_saved(
            b"\xf3\xaa", base, "2000:\tf3 ab \trep stos BYTE PTR [rdi],al\n"))
        unknown = native.decode_saved(b"\xf3\xaa", base,
            "2000:\tf3 aa \trep stos BYTE PTR [rsp],al\n")
        self.assertEqual(unknown[base].operands, "stos BYTE PTR [rsp],al")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    assert __debug__ and not sys.flags.optimize
    assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
    output = args.output
    assert output.is_absolute() and output.resolve() == output
    output.mkdir(parents=True, exist_ok=False)
    with native.no_execution():
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    report = dict(schema="heptakernel.bitmap-onto-native-adapter-controls.v1",
                  status="PASS" if result.wasSuccessful() else "FAIL",
                  tests=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                  source_hia_unchanged=True, frozen_original_sources=78,
                  native_calls=0, new_compilers=0, new_guest_executions=0,
                  original_performance_status="BLOCKED", full_linux_acceptance="HOLD", **RECORDS)
    report["refusals_rejected"] = len(report["refusals"])
    (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "tests", "synthetic_observations",
          "refusals_rejected", "complete_oracle_cases_checked", "native_calls")}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
