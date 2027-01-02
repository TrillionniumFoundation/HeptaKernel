#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-Python regression tests for the independent joint-frame native oracle."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
PROHIBITED_EVENTS = []


def pure_python_audit(event, arguments):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.posix_spawnp", "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"):
        PROHIBITED_EVENTS.append(event)
        raise AssertionError("Pure Python reference tests prohibit native/process execution: " + event)


sys.addaudithook(pure_python_audit)
import disk_init_exec_joint_frames_native_reference_v1 as ref
import run_disk_init_exec_joint_frames_native_v1 as driver


class ReferenceTests(unittest.TestCase):
    def test_known_fragmented_bitmap_and_all_eight_addresses(self):
        f = ref.fixture("known", ((ref.LOW, 10),), (frozenset({1, 7}),), tail=0xD3)
        self.assertEqual(f.used, 106)
        self.assertEqual(f.before[104:106], bytes((0x82, 0)))
        self.assertEqual(f.after[104:106], bytes((0xFF, 3)))
        self.assertEqual(ref.word(f.before, 72), 8)
        self.assertEqual(ref.word(f.after, 72), 0)
        self.assertEqual(f.before[106:], b"\xD3" * (4096 - 106))
        self.assertEqual(f.before[106:], f.after[106:])
        expected_indices = (0, 2, 3, 4, 5, 6, 8, 9)
        self.assertEqual(tuple(page for _, page, _ in f.choices), expected_indices)
        self.assertEqual(f.receipt()[128:192],
                         struct.pack("<8Q", *(ref.LOW + page * 4096 for page in expected_indices)))
        self.assertEqual(f.receipt()[192:256], bytes(64))
        self.assertEqual(struct.unpack("<16Q", f.receipt()[:128]),
                         (int.from_bytes(b"HKXJS001", "little"), 1, 8, 4096, 106, 1,
                          8, 0, 1, 4, 0xC01000, 0x4000000, 1, 0, 0, 0))

    def test_distinct_arena_indices_expose_shifted_array(self):
        f = next(row for row in ref.fixtures() if row.name == "eight-arenas")
        self.assertEqual(f.used, 616)
        self.assertEqual(f.receipt()[192:], struct.pack("<8Q", *range(8)))
        self.assertEqual(f.receipt()[128:192],
                         struct.pack("<8Q", *(ref.LOW + 0x3000 * i for i in range(8))))
        self.assertEqual([ref.word(f.before, 24 + i * 8) for i in range(9)],
                         [96 + 65 * i for i in range(9)])
        for i in range(8):
            start = 96 + 65 * i
            self.assertEqual(ref.word(f.before, start + 32), 1)
            self.assertEqual(ref.word(f.after, start + 32), 0)
            self.assertEqual(f.before[start + 64], 0)
            self.assertEqual(f.after[start + 64], 1)

    def test_maximum_arena_inventory_and_upper_window(self):
        largest = next(row for row in ref.fixtures() if row.name == "thirty-two-arenas")
        self.assertEqual(largest.used, 2368)
        self.assertEqual(largest.free, 21)
        self.assertEqual([arena for arena, _, _ in largest.choices], [1, 2, 4, 5, 7, 8, 10, 11])
        upper = next(row for row in ref.fixtures() if row.name == "window-upper-bound")
        self.assertEqual(upper.choices[-1][2] + 4096, 0x4000000)
        self.assertEqual(ref.word(upper.receipt(), 56), 0)
        self.assertEqual(upper.receipt()[104:128], bytes(24))

    def test_fixture_rejects_invalid_arena_inputs(self):
        for rows, occupied in (
            (((ref.LOW, 8), (ref.LOW + 4096, 8)), (frozenset(), frozenset())),
            (((ref.LOW + 1, 8),), (frozenset(),)),
            (((ref.HIGH - 4096, 2),), (frozenset(),)),
            (((ref.LOW, 8),), (frozenset({8}),)),
        ):
            with self.subTest(rows=rows), self.assertRaises(AssertionError):
                ref.fixture("invalid", rows, occupied)

    def test_full_matrix_counts_and_refusal_categories(self):
        rows = ref.matrix()
        expected = {
            "lifecycle": 63, "shape": 54, "busy": 32, "state": 8,
            "old-magic": 3, "pool": 120, "receipt": 64, "stale": 8,
            "snapshot": 8, "capacity": 8, "metadata": 5,
        }
        summary = ref.summary(rows)
        self.assertEqual(summary["cases"], 373)
        self.assertEqual(summary["groups"], expected)
        self.assertEqual(summary["actions"], {"reserve": 132, "abort": 124, "handoff": 117})
        self.assertEqual(summary["expected_successes"], 28)
        self.assertEqual(summary["expected_refusals"], 345)
        self.assertEqual(summary["chained_calls"], 56)
        self.assertEqual(summary["compiler_invocations"], 0)
        self.assertEqual(summary["native_subject_calls"], 0)
        self.assertEqual(len({row.name for row in rows}), 373)

    def test_all_reference_cases_are_internally_consistent_without_subject(self):
        previous = None
        for template in ref.matrix():
            with self.subTest(case=template.name):
                row = ref.resolve_inputs(template, previous)
                previous = ref.synthetic_expected(row)
                checks = ref.check(row, row.expected_status, previous)
                self.assertTrue(checks["complete_metadata_matches"])
                self.assertTrue(checks["complete_receipt_matches"])

    def test_actual_lifecycle_inputs_cannot_supply_expected_values(self):
        rows = ref.lifecycle(ref.fixture())
        first = ref.synthetic_expected(rows[0])
        private = bytearray(first[2])
        private[1000] ^= 0x33
        carried = (first[0], first[1], bytes(private))
        continued = ref.resolve_inputs(rows[1], carried)
        self.assertEqual(continued.roots[2][1000], private[1000])
        self.assertEqual(continued.metadata_after, rows[1].metadata_after)
        self.assertEqual(continued.work_regions, rows[1].work_regions)
        for root, offset in ((0, 12), (1, 4095), (2, 255), (2, ref.BEFORE + 4095),
                             (2, ref.AFTER + 4095)):
            altered = list(first)
            altered[root] = ref.flipped(altered[root], offset)
            with self.subTest(root=root, offset=offset), self.assertRaises(AssertionError):
                ref.resolve_inputs(rows[1], altered)

    def test_oracle_rejects_changes_in_every_receipt_word(self):
        row = ref.lifecycle(ref.fixture())[0]
        observed = ref.synthetic_expected(row)
        for offset in range(0, 256, 8):
            for octet in (offset, offset + 7):
                changed = (observed[0], observed[1], ref.flipped(observed[2], octet))
                with self.subTest(octet=octet), self.assertRaises(AssertionError):
                    ref.check(row, 0, changed)

    def test_oracle_checks_complete_metadata_and_both_snapshots(self):
        row = ref.lifecycle(ref.fixture())[0]
        observed = ref.synthetic_expected(row)
        for offset in (0, 8, 24, 39, 40, 72, 104, 106, 2048, 4095):
            changed = (observed[0], ref.flipped(observed[1], offset), observed[2])
            with self.subTest(metadata=offset), self.assertRaises(AssertionError):
                ref.check(row, 0, changed)
        for start in (ref.BEFORE, ref.AFTER):
            for offset in (0, 64, 2048, 4095):
                changed = (observed[0], observed[1], ref.flipped(observed[2], start + offset))
                with self.subTest(snapshot=start, offset=offset), self.assertRaises(AssertionError):
                    ref.check(row, 0, changed)

    def test_six_frame_underallocation_and_old_arena_offset_are_rejected(self):
        f = next(row for row in ref.fixtures() if row.name == "eight-arenas")
        row = ref.lifecycle(f)[0]
        observed = ref.synthetic_expected(row)
        six_metadata = bytearray(observed[1])
        for arena in (6, 7):
            at = 96 + 65 * arena
            struct.pack_into("<Q", six_metadata, at + 32, 1)
            six_metadata[at + 64] = 0
        with self.assertRaises(AssertionError):
            ref.check(row, 0, (observed[0], bytes(six_metadata), observed[2]))
        shifted = bytearray(observed[2])
        shifted[176:240] = struct.pack("<8Q", *range(8))
        with self.assertRaises(AssertionError):
            ref.check(row, 0, (observed[0], observed[1], bytes(shifted)))

    def test_handoff_changes_phase_and_blocks_three_followups(self):
        rows = ref.lifecycle(ref.fixture())
        handoff = rows[5]
        observed = ref.synthetic_expected(handoff)
        self.assertEqual(ref.word(observed[2], 96), 2)
        self.assertEqual(observed[1], handoff.roots[1])
        wrong = ref.changed_word(observed[2], 96, 1)
        with self.assertRaises(AssertionError):
            ref.check(handoff, 0, (observed[0], observed[1], wrong))
        self.assertEqual([row.action for row in rows[6:]], ["reserve", "abort", "handoff"])
        self.assertTrue(all(row.expected_status == ref.neg(16) and row.full_work_unchanged
                            for row in rows[6:]))

    def test_refusal_preserves_pool_metadata_authority_and_early_scratch(self):
        rows = {row.name: row for row in ref.matrix()}
        for name in ("pool-0000-abort", "stale-4095-handoff", "receipt-248-abort", "capacity-7"):
            row = rows[name]
            output = ref.synthetic_expected(row)
            ref.check(row, row.expected_status, output)
            for root, offset in ((0, 12000), (1, 4095), (2, 255)):
                changed = list(output)
                changed[root] = ref.flipped(changed[root], offset)
                with self.subTest(case=name, root=root), self.assertRaises(AssertionError):
                    ref.check(row, row.expected_status, tuple(changed))
        early = rows["pool-0000-abort"]
        output = ref.synthetic_expected(early)
        with self.assertRaises(AssertionError):
            ref.check(early, early.expected_status,
                      (output[0], output[1], ref.flipped(output[2], 1000)))
        late = rows["receipt-248-abort"]
        output = ref.synthetic_expected(late)
        ref.check(late, late.expected_status,
                  (output[0], output[1], ref.flipped(output[2], 1000)))

    def test_u64_error_status_is_not_a_truncated_u32(self):
        row = next(row for row in ref.matrix() if row.name == "busy-word-000")
        with self.assertRaises(AssertionError):
            ref.check(row, row.expected_status & 0xFFFFFFFF, ref.synthetic_expected(row))

    def test_capacity_cases_cover_zero_through_seven(self):
        rows = [row for row in ref.matrix() if row.group == "capacity"]
        self.assertEqual([row.name for row in rows], [f"capacity-{i}" for i in range(8)])
        for row in rows:
            self.assertEqual(row.expected_status, ref.neg(12))
            self.assertEqual(row.metadata_after, row.roots[1])
            self.assertEqual(dict(row.work_regions)[0], bytes(256))
            self.assertEqual(dict(row.work_regions)[ref.BEFORE], row.roots[1])
            self.assertEqual(dict(row.work_regions)[ref.AFTER], b"\xA5" * 4096)

    def test_reference_has_no_subject_interpreter_or_native_dependency(self):
        raw = Path(ref.__file__).read_text()
        tree = ast.parse(raw)
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.append(node.module)
        self.assertEqual(set(imports), {"__future__", "dataclasses", "collections", "hashlib", "struct"})
        self.assertNotIn("SourceInterpreter", raw)
        self.assertNotIn("subprocess", imports)
        self.assertNotIn("ctypes", imports)

    def test_native_entry_keeps_original_gate_observer_and_deferred_execution(self):
        raw = Path(driver.__file__).read_text()
        tree = ast.parse(raw)
        calls = {ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
        self.assertIn("unified.admit_and_link", calls)
        self.assertIn("unified.strict.compile_twice", calls)
        self.assertIn("restored.verify", calls)
        self.assertIn("views.GuardedView", calls)
        self.assertIn("reference.check", calls)
        self.assertNotIn("reference.synthetic_expected", calls)
        self.assertNotIn("execution_observer", raw)
        self.assertNotIn("build_disk_init_exec_frame_reserve_static", raw)
        self.assertIn("function.restype = C.c_uint64", raw)
        self.assertIn('guard_end=True', raw)
        rows, plan = driver.reference_plan()
        self.assertEqual(len(rows), 373)
        self.assertFalse(plan["source_interpreter_used"])
        self.assertFalse(plan["expected_values_learned_from_native"])
        self.assertEqual(PROHIBITED_EVENTS, [])
        self.assertNotIn("ctypes", sys.modules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("Use python3 -I -S -B")
    output = args.output.resolve()
    if not args.output.is_absolute() or output.exists() or ROOT in output.parents:
        raise SystemExit("Fresh absolute output outside checkout required")
    output.mkdir(parents=True)
    inputs = [Path(__file__).resolve(), Path(ref.__file__).resolve(), Path(driver.__file__).resolve()]
    before = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    for path in inputs:
        ast.parse(path.read_bytes(), filename=str(path))
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ReferenceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    unchanged = before == {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    report = dict(schema="heptakernel.disk-init-exec-joint-frames-native-reference-tests.v1",
                  status="PASS" if result.wasSuccessful() and unchanged and not PROHIBITED_EVENTS else "FAIL",
                  tests=result.testsRun, matrix=ref.summary(ref.matrix()), source_inputs=before,
                  source_inputs_unchanged=unchanged, prohibited_execution_events=PROHIBITED_EVENTS,
                  compiler_invocations=0, native_subject_calls=0, guest_executions=0,
                  ast_checked_files=len(inputs), full_linux_acceptance="HOLD",
                  failures=[dict(test=str(test), traceback=trace)
                            for test, trace in result.failures + result.errors])
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key not in ("failures", "source_inputs")}))
    raise SystemExit(0 if report["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
