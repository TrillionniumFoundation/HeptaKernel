#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Parent traversal: actual closed HIA IR, independent raw model and Linux."""
from __future__ import annotations
import argparse
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_ext2_typed_openat_v2 as author
import ext2_typed_openat_v2_cases as cases
import ext2_typed_openat_v2_reference as reference
import test_author_ext2_typed_openat_v1 as original_ir
RESULTS = {}


class NoSyntheticHelpers:
    def invoke(self, name, arguments):
        raise AssertionError(("unexpected external helper", name))


class ProductionPreparationIR(original_ir.ActualNewIR):
    def __init__(self, source):
        self.functions = author.previous.functions(source)
        self.blocks = {name: original_ir.parse(body)
                       for name, body in self.functions.items()}
        self.helpers = NoSyntheticHelpers()
        self.visits, self.steps = [], 0


def walk(source, row):
    roots = [bytearray(row[key]) for key in ("image", "context", "path")]
    interpreter = ProductionPreparationIR(source)
    result = interpreter.call(author.PREPARE_EXPORT, roots)
    assert tuple(map(bytes, roots)) == tuple(row[key] for key in ("image", "context", "path"))
    return result, interpreter


class ParentOpenatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = author.previous.read_inputs()
        cls.source = author.preparation_source(cls.inputs).decode()

    def test_complete_source_inverse_and_closed_projection(self):
        report = author.check()
        self.assertTrue(report["complete_v1_inverse"])
        self.assertEqual(len(report["retained_complete_functions"]), 50)
        self.assertEqual(report["source_functions"], 53)
        table = author.previous.functions(self.source)
        self.assertEqual(len(table), 39)
        self.assertEqual(author.previous.calls(self.source) - set(table), set())
        self.assertNotIn("buffer.store(", self.source)
        self.assertIn("top_parent_v2", table)
        RESULTS["source"] = {key: value for key, value in report.items()
                             if key != "retained_complete_functions"}

    def test_independent_raw_model_matches_authored_tree(self):
        count = 0
        for row in cases.selected_cases():
            with self.subTest(case=row["name"]):
                prepared = reference.prepare(row["image"], row["context"], row["path"])
                self.assertEqual(prepared["code"], reference.expected_prepare(row))
                observed = reference.explain(row["image"], row["context"], row["path"])
                code, roots = reference.expected(row)
                self.assertEqual((observed["code"], observed["context"]), (code, roots[1]))
                self.assertEqual(observed["context"][:128], row["context"][:128])
                count += 1
        RESULTS["independent_model_cases"] = count

    def test_actual_production_hia_source_complete_raw_roots(self):
        visited, worst, count = set(), 0, 0
        for row in cases.selected_cases():
            with self.subTest(case=row["name"]):
                result, interpreter = walk(self.source, row)
                self.assertEqual(result, reference.expected_prepare(row))
                visited.update(interpreter.visits)
                worst, count = max(worst, interpreter.steps), count + 1
        RESULTS["production_source_cases"] = count
        RESULTS["visited_blocks"] = len(visited)
        RESULTS["maximum_source_block_steps"] = worst
        RESULTS["synthetic_helper_calls"] = 0
        RESULTS["complete_input_roots_compared"] = 3 * count

    def test_source_semantic_mutants_have_returned_wrong_results(self):
        mutations = (
            ("parent-kind", "  parent_is_directory:bool = compare.eq(parent_type,parent_directory)",
             '  parent_is_directory:bool = const() {"value":true}', "corrupt-parent-regular"),
            ("parent-self", "  parent_distinct:bool = compare.ne(distinct_current,distinct_parent)",
             '  parent_distinct:bool = const() {"value":true}', "corrupt-parent-self"),
            ("root-clamp", "  parent_root_ok:bool = compare.eq(parent_root_ino,parent_root_two)",
             '  parent_root_ok:bool = const() {"value":false}', "1024-type-root-clamp"),
            ("parent-span", '  parent_two:u64 = const() {"value":2}',
             '  parent_two:u64 = const() {"value":1}', "1024-type-parent"),
        )
        wanted = {mutation[3] for mutation in mutations}
        witnesses = {row["name"]: row for row in cases.selected_cases() if row["name"] in wanted}
        evidence = []
        for name, before, after, witness in mutations:
            with self.subTest(mutation=name):
                self.assertEqual(self.source.count(before), 1)
                result, _ = walk(self.source.replace(before, after, 1), witnesses[witness])
                expected = reference.expected_prepare(witnesses[witness])
                self.assertNotEqual(result, expected)
                evidence.append(dict(name=name, case=witness, actual=result, expected=expected,
                                     returned_normally=True))
        RESULTS["source_semantic_controls"] = evidence

    def test_parent_failures_preserve_every_byte(self):
        count = 0
        for row in cases.selected_cases():
            if not row["name"].startswith(("corrupt-parent-", "parent-malformed-", "parent-unallocated-",
                                            "parent-deleted-", "parent-invalid-")):
                continue
            result = reference.explain(row["image"], row["context"], row["path"])
            self.assertEqual(result["context"], row["context"])
            self.assertGreaterEqual(result["code"], 1 << 63)
            if row["name"] in ("parent-unallocated-root", "parent-deleted-root"):
                self.assertTrue(any(step.get("component_hex") == b"..".hex()
                                    for step in result["trace"]))
            count += 1
        RESULTS["complete_negative_contexts"] = count

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux openat comparison")
    def test_linux_openat_directory_relative_parent_paths(self):
        checks = (("../../file", b"root", None), ("../leaf", b"leaf", None),
                  ("../../other/child", b"child", None),
                  ("../nested/../../file", b"root", None),
                  ("../../file/..", None, errno.ENOTDIR),
                  ("../../file/", None, errno.ENOTDIR),
                  ("../../missing", None, errno.ENOENT))
        evidence = []
        with tempfile.TemporaryDirectory(prefix="hepta-parent-v2-") as directory:
            root = Path(directory)
            (root / "dir/nested").mkdir(parents=True)
            (root / "other").mkdir()
            for path, content in (("file", b"root"), ("dir/leaf", b"leaf"), ("other/child", b"child")):
                (root / path).write_bytes(content)
            dirfd = os.open(root / "dir/nested", os.O_RDONLY | os.O_DIRECTORY)
            try:
                fixture = cases.fixture()
                before = cases.previous.directory_context(fixture, 4)
                for path, content, error in checks:
                    with self.subTest(path=path):
                        if error is None:
                            fd = os.open(path, os.O_RDONLY, dir_fd=dirfd)
                            try:
                                self.assertEqual(os.read(fd, 64), content)
                            finally:
                                os.close(fd)
                        else:
                            with self.assertRaises(OSError) as caught:
                                os.open(path, os.O_RDONLY, dir_fd=dirfd)
                            self.assertEqual(caught.exception.errno, error)
                        row = cases.row("linux-" + path, fixture, path.encode(), before=before,
                                        dirfd=0, start=4, errno=error)
                        result, _ = walk(self.source, row)
                        self.assertEqual(result, reference.expected_prepare(row))
                        evidence.append(dict(path=path, errno=error, source_result=result))
            finally:
                os.close(dirfd)
        RESULTS["linux_openat_comparisons"] = evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args, remainder = parser.parse_known_args()
    program = unittest.main(argv=[sys.argv[0], *remainder], exit=False)
    result = dict(schema="heptakernel.ext2-parent-traversal-v2-source.v1",
                  status="PASS" if program.result.wasSuccessful() else "FAIL",
                  tests=program.result.testsRun, failures=len(program.result.failures),
                  errors=len(program.result.errors), native_subject_calls=0, guest_calls=0,
                  **RESULTS)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(0 if program.result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
