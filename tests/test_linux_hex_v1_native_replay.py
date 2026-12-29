#!/usr/bin/env python3
"""Reject altered saved hex results without compiling or loading native subjects."""
import argparse
import copy
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_linux_hex_v1_native as subject


class HexNativeReplay(unittest.TestCase):
    report = None

    def setUp(self):
        for guard in (
            patch.object(subject.ctypes, "CDLL", side_effect=AssertionError("Replay loaded a library")),
            patch.object(subject.native, "build", side_effect=AssertionError("Replay compiled a subject")),
            patch.object(subject.native, "Loaded", side_effect=AssertionError("Replay entered a subject")),
            patch.object(subject, "build_oracle", side_effect=AssertionError("Replay compiled the oracle")),
            patch.object(subject, "run_protected", side_effect=AssertionError("Replay ran protected calls")),
        ):
            guard.start()
            self.addCleanup(guard.stop)

    def reject(self, edit):
        report = copy.deepcopy(self.report)
        edit(report)
        with self.assertRaises((ValueError, KeyError, StopIteration)):
            subject.verify_report(report)

    def test_original(self):
        self.assertEqual(subject.verify_report(copy.deepcopy(self.report)), dict(
            status="PASS", saved_observations=92864, linux_oracle_observations=91840,
            protected_observations=59, compiled_incorrect_observations=4,
            new_subject_calls=0, new_subject_compiles=0, new_library_loads=0))

    def test_native_count(self):
        self.reject(lambda report: report.update(native_calls=report["native_calls"] + 1))

    def test_float_count(self):
        self.reject(lambda report: report.update(native_calls=float(report["native_calls"])))

    def test_oracle_count(self):
        self.reject(lambda report: report.update(linux_oracle_calls=report["linux_oracle_calls"] - 1))

    def test_protected_count(self):
        self.reject(lambda report: report.update(protected_calls=report["protected_calls"] - 1))

    def test_guest_claim(self):
        self.reject(lambda report: report["scope"].update(guest_executions=1))

    def test_default_claim(self):
        self.reject(lambda report: report["scope"].update(default_runtime_integrated=True))

    def test_timing_claim(self):
        self.reject(lambda report: report["scope"].update(constant_time_qualified=True))

    def test_access_trace_claim(self):
        self.reject(lambda report: report["scope"].update(native_memory_access_trace_observed=True))

    def test_loaded_text_type(self):
        self.reject(lambda report: report.update(loaded_text_unchanged=1))

    def test_missing_control(self):
        self.reject(lambda report: report["controls"].pop())

    def test_changed_control_return(self):
        self.reject(lambda report: report["controls"][0].update(result=0))

    def test_changed_control_count_type(self):
        self.reject(lambda report: report["controls"][0].update(native_calls=True))

    def changed_journal(self, role):
        with tempfile.TemporaryDirectory(prefix="hex-replay-") as directory:
            path = Path(directory) / "changed.jsonl.gz"
            changed = False
            with gzip.open(self.report["journal"]["path"], "rt") as reader, gzip.open(path, "wt") as writer:
                for line in reader:
                    row = json.loads(line)
                    if not changed and (role == "return_type" or row["complete_roots_hex"]):
                        if role == "return_type":
                            row["result"] = float(row["result"])
                        elif role == "raw_word":
                            row["case"]["raw_words"][0] = str(int(row["case"]["raw_words"][0]) + 1)
                        else:
                            target = row["oracle"] if role == "oracle" else row
                            if target is None:
                                writer.write(line)
                                continue
                            raw = bytearray.fromhex(target["complete_roots_hex"][0])
                            raw[0] ^= 1
                            target["complete_roots_hex"][0] = raw.hex()
                        changed = True
                    writer.write(json.dumps(row) + "\n")
            self.assertTrue(changed)
            self.reject(lambda report: report.update(journal=subject.native.identity(path)))

    def test_changed_native_guard_with_valid_identity(self):
        self.changed_journal("native")

    def test_changed_oracle_guard_with_valid_identity(self):
        self.changed_journal("oracle")

    def test_changed_result_type_with_valid_identity(self):
        self.changed_journal("return_type")

    def test_changed_full_width_input_with_valid_identity(self):
        self.changed_journal("raw_word")

    def test_truncated_journal_with_valid_identity(self):
        with tempfile.TemporaryDirectory(prefix="hex-replay-short-") as directory:
            path = Path(directory) / "short.jsonl.gz"
            with gzip.open(self.report["journal"]["path"], "rt") as reader, gzip.open(path, "wt") as writer:
                writer.write(next(reader))
            self.reject(lambda report: report.update(journal=subject.native.identity(path)))

    def changed_protected(self, role):
        with tempfile.TemporaryDirectory(prefix="hex-protected-replay-") as directory:
            output = Path(directory)
            receipt = json.loads(Path(self.report["protected_process"]["path"]).read_bytes())
            observations = json.loads(Path(receipt["stdout"]["path"]).read_bytes())
            if role == "pointer":
                observations["pointers"][0]["result"] ^= 1
            elif role == "mapping":
                observations["rows"][0]["root"]["observed_complete_mapping_sha256"] = "0" * 64
            else:
                observations["rows"][0]["result"] = 1
            stream = output / "protected.stdout"
            stream.write_text(json.dumps(observations))
            receipt["stdout"] = subject.native.identity(stream)
            record = output / "protected-process.json"
            record.write_text(json.dumps(receipt))
            self.reject(lambda report: report.update(protected_process=subject.native.identity(record)))

    def test_changed_protected_return_with_valid_identity(self):
        self.changed_protected("return")

    def test_changed_protected_mapping_with_valid_identity(self):
        self.changed_protected("mapping")

    def test_changed_inaccessible_pointer_result_with_valid_identity(self):
        self.changed_protected("pointer")

    def test_changed_oracle_source_with_valid_identity(self):
        with tempfile.TemporaryDirectory(prefix="hex-oracle-replay-") as directory:
            source = Path(directory) / "changed.c"
            source.write_text(Path(self.report["linux_reference"]["source"]["path"]).read_text() + "\n")
            self.reject(lambda report: report["linux_reference"].update(source=subject.native.identity(source)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    HexNativeReplay.report = json.loads(parser.parse_args().report.read_bytes())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(HexNativeReplay))
    raise SystemExit(not result.wasSuccessful())


if __name__ == "__main__":
    main()
