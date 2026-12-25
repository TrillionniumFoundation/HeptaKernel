#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject forged saved stack records using an existing native build, without loading it."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_primitives_native as native


class SavedStackTests(unittest.TestCase):
    report = None

    def setUp(self):
        self.subject = copy.deepcopy(self.report)
        self.name = next(iter(self.subject["exports"]))
        for target in ("compile_twice", "gate_call"):
            blocker = patch.object(native, target, side_effect=AssertionError("Verifier executed subject tools"))
            blocker.start()
            self.addCleanup(blocker.stop)
        blocker = patch.object(native.ctypes, "CDLL", side_effect=AssertionError("Verifier loaded a library"))
        blocker.start()
        self.addCleanup(blocker.stop)

    def test_valid_stack_is_reconstructed(self):
        with patch.object(native.stack, "decode", wraps=native.stack.decode) as decoder:
            native.verify_build(self.subject)
            self.assertEqual(decoder.call_count, 1)

    def test_omitted_export_is_rejected(self):
        del self.subject["stack"][self.name]
        with self.assertRaisesRegex(ValueError, "Saved stack export set differs"):
            native.verify_build(self.subject)

    def test_foreign_export_is_rejected(self):
        self.subject["stack"]["not_an_export"] = self.subject["stack"].pop(self.name)
        with self.assertRaisesRegex(ValueError, "Saved stack export set differs"):
            native.verify_build(self.subject)

    def test_understated_values_are_rejected(self):
        for field in ("body_bytes", "required_stack_bytes"):
            with self.subTest(field=field):
                subject = copy.deepcopy(self.subject)
                self.assertGreater(subject["stack"][self.name][field], 0)
                subject["stack"][self.name][field] -= 1
                with self.assertRaisesRegex(ValueError, "Saved stack differs from ELF reconstruction"):
                    native.verify_build(subject)

    def test_negative_values_are_rejected(self):
        for field in ("body_bytes", "required_stack_bytes"):
            with self.subTest(field=field):
                subject = copy.deepcopy(self.subject)
                subject["stack"][self.name][field] = -1
                with self.assertRaisesRegex(ValueError, "Invalid saved stack values"):
                    native.verify_build(subject)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path, required=True)
    args = parser.parse_args()
    SavedStackTests.report = json.loads(args.build_report.read_bytes())
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(SavedStackTests))
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(json.dumps(dict(status="PASS", tests=result.testsRun,
                          new_subject_calls=0, new_subject_compilations=0, new_subject_loads=0)))


if __name__ == "__main__":
    main()
