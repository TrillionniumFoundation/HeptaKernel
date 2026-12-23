#!/usr/bin/env python3
"""Observer and immutable-source controls; these tests add no HIA native calls."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native


class NativeTime64Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.subject = native.component("values")
        cls.rows = list(cls.subject["cases"].selected_cases())

    def observation(self, case, alignment=0):
        result, arguments = self.subject["cases"].expected(case)
        roots = []
        for index, value in enumerate(case["args"]):
            if isinstance(value, int):
                continue
            prefix = native.guard(index, 0, native.GUARD + alignment)
            suffix = native.guard(index, 1, native.GUARD)
            base = 0x10000 + index * 0x1000
            roots.append({"index": index, "allocation_address": base,
                          "address": base + len(prefix),
                          "before_hex": (prefix + bytes(value) + suffix).hex(),
                          "after_hex": (prefix + bytes(arguments[index]) + suffix).hex()})
        return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
                "arguments": native.encoded_arguments(case["args"]), "result": result, "roots": roots}

    def test_all_oracle_observations_and_alignments(self):
        for alignment in native.ALIGNMENTS:
            for case in self.rows:
                observed = self.observation(case, alignment)
                self.assertGreater(native.validate_observation(case, alignment, observed, self.subject), 0)

    def test_result_and_identity_mutations_are_refused(self):
        case = self.rows[0]
        for key, value in (("id", "invented"), ("entry", "invented"), ("result", 17), ("alignment", 1)):
            observed = self.observation(case)
            observed[key] = value
            with self.subTest(key=key), self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)

    def test_scalar_arguments_are_bound(self):
        case = self.rows[0]
        observed = self.observation(case)
        observed["arguments"][0]["word"] ^= 1
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_whole_guards_and_payload_are_compared(self):
        case = self.rows[0]
        original = self.observation(case)
        for key in ("before_hex", "after_hex"):
            for offset in (0, native.GUARD, len(bytes.fromhex(original["roots"][0][key])) - 1):
                observed = copy.deepcopy(original)
                altered = bytearray.fromhex(observed["roots"][0][key])
                altered[offset] ^= 1
                observed["roots"][0][key] = altered.hex()
                with self.subTest(key=key, offset=offset), self.assertRaises(AssertionError):
                    native.validate_observation(case, 0, observed, self.subject)

    def test_readonly_root_mutation_is_refused(self):
        case = next(row for row in self.rows if row["entry"] == self.subject["reference"].COMPARE)
        observed = self.observation(case)
        changed = bytearray.fromhex(observed["roots"][0]["after_hex"])
        changed[native.GUARD] ^= 1
        observed["roots"][0]["after_hex"] = changed.hex()
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_refusal_preserves_output(self):
        case = next(row for row in self.rows if self.subject["cases"].expected(row)[0] == self.subject["reference"].EINVAL
                    and row["output_index"] is not None and len(row["args"][row["output_index"]]) > 0)
        observed = self.observation(case)
        output = next(row for row in observed["roots"] if row["index"] == case["output_index"])
        changed = bytearray.fromhex(output["after_hex"])
        changed[native.GUARD] ^= 1
        output["after_hex"] = changed.hex()
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_minus_22_data_is_not_an_error(self):
        reference = self.subject["reference"]
        case = self.subject["cases"].make_case("negative-comparison-data", reference.COMPARE,
            reference.pair(0, 0), reference.pair(0, 22), bytearray(8))
        observed = self.observation(case)
        self.assertEqual(observed["result"], 0)
        native.validate_observation(case, 0, observed, self.subject)
        observed["result"] = reference.EINVAL
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_root_removal_and_reordering_are_refused(self):
        case = next(row for row in self.rows if row["entry"] == self.subject["reference"].COMPARE)
        for action in (lambda rows: rows.pop(), lambda rows: rows.reverse()):
            observed = self.observation(case)
            action(observed["roots"])
            with self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)

    def test_overlapping_live_allocations_are_refused(self):
        case = next(row for row in self.rows if row["entry"] == self.subject["reference"].COMPARE)
        observed = self.observation(case)
        observed["roots"][1]["allocation_address"] = observed["roots"][0]["allocation_address"]
        observed["roots"][1]["address"] = observed["roots"][0]["address"]
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_pointer_alignment_and_bounds_are_checked(self):
        case = self.rows[0]
        for key, value in (("address", 0), ("allocation_address", -1), ("allocation_address", 1 << 64)):
            observed = self.observation(case)
            observed["roots"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)

    def test_empty_views_still_have_disjoint_guards(self):
        case = next(row for row in self.rows if any(isinstance(value, bytearray) and not value for value in row["args"]))
        for alignment in native.ALIGNMENTS:
            observed = self.observation(case, alignment)
            native.validate_observation(case, alignment, observed, self.subject)

    def test_raw_decoder_requires_exact_total_coverage(self):
        raw = b"\x90\xc3"
        good = " 1000: 90    nop\n 1001: c3    ret\n"
        self.assertEqual(len(native.decode_saved(raw, 0x1000, good)), 2)
        for altered in (good.splitlines()[0], good + good, good.replace("1001:", "1002:"),
                        good.replace("c3", "cc")):
            with self.assertRaises(AssertionError):
                native.decode_saved(raw, 0x1000, altered)

    def test_replay_barrier_rejects_execution_events(self):
        for event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system", "os.fork",
                      "os.forkpty", "os.posix_spawn", "os.exec", "os.spawn"):
            with self.subTest(event=event), native.no_execution(), self.assertRaises(AssertionError):
                sys.audit(event)

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory(dir=native.ROOT.parent) as temporary:
            output = Path(temporary) / "evidence"
            native.fresh_output(output)
            sentinel = output / "original"
            sentinel.write_bytes(b"preserve")
            with self.assertRaises(FileExistsError):
                native.fresh_output(output)
            self.assertEqual(sentinel.read_bytes(), b"preserve")

    def test_checkout_outputs_are_rejected(self):
        with self.assertRaises(AssertionError):
            native.fresh_output(native.ROOT / "not-a-valid-evidence-output")

    def test_failed_build_and_host_reports_are_rejected(self):
        with self.assertRaises(AssertionError):
            native.verify_build({"schema": native.BUILD_SCHEMA, "status": "FAIL"})
        with tempfile.TemporaryDirectory(dir=native.ROOT.parent) as temporary:
            report = Path(temporary) / "report.json"
            report.write_text(json.dumps({"schema": native.HOST_SCHEMA, "status": "FAIL"}))
            with self.assertRaises(AssertionError):
                native.verify_host(report)

    def test_source_identity_is_required(self):
        original = Path.read_bytes
        def mutated(path):
            raw = original(path)
            return raw + b"\n" if path == self.subject["source"] else raw
        with mock.patch.object(Path, "read_bytes", mutated), self.assertRaises(AssertionError):
            native.component("values")


if __name__ == "__main__":
    unittest.main(verbosity=2)
