#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check descriptor-set expectations and retained typed-owner transitions."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_fd_lifecycle_v1_model as model


class LifecycleModel(unittest.TestCase):
    def apply(self, context, first, last, flags):
        before = model.range_request(context, first, last, flags)
        code, after, output = model.oracle(model.DISPATCH, b"", before, model.OUTPUT_POISON)
        self.assertEqual(output, model.OUTPUT_POISON)
        return before, code, after

    def test_cloexec_is_descriptor_local_without_generations(self):
        for kind in (1, 2, 3):
            context = model.mask_context(kind, 255, True,
                                         fd_generations={1: model.MASK},
                                         ofd_generations={0: model.MASK, 1: model.MASK})
            before, code, after = self.apply(context, 1, 2, 4)
            self.assertEqual(code, 0)
            self.assertEqual(before[model.ROWS:model.STATE + 256], after[model.ROWS:model.STATE + 256])
            self.assertEqual(before[model.STATE + 384:model.STATE + 8992],
                             after[model.STATE + 384:model.STATE + 8992])
            for fd in range(8):
                self.assertEqual(model.word(after, model.STATE + 256 + 16 * fd + 8),
                                 1 if fd in (1, 2) else fd & 1)
                self.assertEqual(model.word(before, model.STATE + 256 + 16 * fd),
                                 model.word(after, model.STATE + 256 + 16 * fd))

    def test_aggregate_preflight_keeps_all_selected_descriptors(self):
        context = model.mask_context(3, 255, True, ofd_generations={1: model.MASK - 3})
        before, code, after = self.apply(context, 0, 7, 0)
        self.assertEqual(code, -75 & model.MASK)
        expected = bytearray(before)
        expected[model.REPLY:model.REPLY + 96] = bytes(96)
        model.put(expected, model.REPLY, -75)
        self.assertEqual(after, bytes(expected))

    def test_exact_headroom_closes_all_and_clears_typed_rows(self):
        context = model.mask_context(3, 255, True, ofd_generations={1: model.MASK - 4})
        before, code, after = self.apply(context, 0, 7, 0)
        self.assertEqual(code, 0)
        self.assertTrue(all(model.word(after, model.STATE + 32 * fd + 8) == 0 for fd in range(8)))
        self.assertEqual(after[model.ROWS:model.STATE], bytes(model.STATE - model.ROWS))
        self.assertEqual(model.word(after, model.STATE + 384 + 48), model.MASK)
        self.assertEqual(before[model.STATE + 768:model.STATE + 8992],
                         after[model.STATE + 768:model.STATE + 8992])

    def test_retained_native_case_expectations(self):
        for block in (1024, 2048, 4096):
            image, context, output, steps = model.lifecycle(block)
            seen = {}
            for name, entry, patch in steps:
                context = model.apply_request(context, patch)
                code, context, output = model.oracle(entry, image, context, output)
                seen[name] = code
            self.assertEqual(seen["get-first-unchanged"], 0)
            self.assertEqual(seen["get-middle-marked"], 1)
            self.assertEqual(seen["closed-middle-flags"], -9 & model.MASK)
            self.assertEqual(seen["unknown-flags"], -22 & model.MASK)
            self.assertEqual(seen["unshare-refusal"], -95 & model.MASK)
            self.assertEqual(seen["read-reused-at-zero"], 9)
            self.assertTrue(model.previous.previous.bound(context))
            self.assertTrue(all(model.word(context, model.STATE + 32 * fd + 8) == 0 for fd in range(8)))
            self.assertEqual(context[model.ROWS:model.STATE], bytes(model.STATE - model.ROWS))


if __name__ == "__main__":
    unittest.main()
