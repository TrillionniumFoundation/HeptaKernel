#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""File-only contracts for the literal ppoll production fixture proposal.

No target implementation, model evaluator, ctypes, process, decoder or compiler
is imported or called. A future native driver must supply its own observations.
"""
import copy
import struct
import unittest
import x86_vfs_poll_zero_v1_dispatch_cases as predecessor
import x86_vfs_ppoll_zero_v1_dispatch_cases as subject

class PPollProductionFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = subject.cases()
        cls.new_rows = cls.rows[85:]

    def find(self, label, arena=4192):
        found = [row for row in self.rows if row["label"] == label + "-arena-" + str(arena)]
        self.assertEqual(len(found), 1)
        return found[0]

    def data(self, row, role, after=False):
        return bytes.fromhex(row["expected_roots_after_hex" if after else "roots_hex"][role])

    def q(self, row, offset, after=False):
        return struct.unpack_from("<Q", self.data(row, 0, after), offset)[0]

    def only_normalized(self, row):
        before = list(row["roots_hex"])
        request = bytearray.fromhex(before[0])
        request[4:8] = bytes(4)
        before[0] = request.hex()
        self.assertEqual(row["expected_roots_after_hex"], before)

    def test_01_complete_declared_plan(self):
        self.assertEqual(len(self.rows), 211)
        self.assertEqual([row["id"] for row in self.rows], list(range(211)))
        self.assertEqual(len({row["label"] for row in self.rows}), 211)
        self.assertEqual(subject.CANDIDATE_CASE_COUNT, 211)
        self.assertEqual(subject.BASELINE_CONTROL_COUNT, 1)
        self.assertTrue(all(row["entry"] == "native_linux_vfs_dispatch" for row in self.rows))

    def test_02_preserve_all_85_predecessor_cases(self):
        self.assertEqual(self.rows[:85], predecessor.cases())
        self.assertEqual(subject.BASELINE_ROUTER_GIT_BLOB,
                         "0995ecdad841107b4f1ab7f003ea6b360c37a9ac")
        self.assertEqual(subject.CANDIDATE_ROUTER_GIT_BLOB,
                         "8454196873c5ff8081a6eb5e80eb54250e58f681")
        self.assertEqual(subject.CANDIDATE_BUILDER_GIT_BLOB,
                         "f734049295ac5c9009c27df86f09e6935e243fe8")

    def test_03_four_existing_arenas_for_every_new_recipe(self):
        self.assertEqual(subject.ARENA_SIZES, (4192, 33264, 33272, 33288))
        self.assertEqual(len(subject.PPOLL_MATRIX), 30)
        self.assertEqual(len(subject.OUTER_SHAPE_ROWS), 6)
        for recipe in subject.PPOLL_MATRIX:
            for arena in subject.ARENA_SIZES:
                self.assertEqual(self.find(recipe[0], arena)["lengths"], [224, arena, 9024])
        self.assertEqual(sum(row["category"] == "ppoll-route" for row in self.new_rows), 112)
        self.assertEqual(sum(row["category"] == "ppoll-number-boundary" for row in self.new_rows), 8)
        self.assertEqual(sum(row["category"] == "ppoll-outer-shape" for row in self.new_rows), 6)

    def test_04_complete_owner_before_and_after_bytes(self):
        for row in self.rows:
            self.assertEqual(len(row["roots_hex"]), 3)
            self.assertEqual(len(row["expected_roots_after_hex"]), 3)
            self.assertIs(type(row["expected_return_u64"]), int)
            self.assertGreaterEqual(row["expected_return_u64"], 0)
            self.assertLessEqual(row["expected_return_u64"], (1 << 64) - 1)
            for role, size in enumerate(row["lengths"]):
                self.assertEqual(len(self.data(row, role)), size)
                self.assertEqual(len(self.data(row, role, True)), size)

    def test_05_normalization_precedes_supported_and_unknown_numbers(self):
        for row in self.new_rows:
            before, after = self.data(row, 0), self.data(row, 0, True)
            if row["category"] == "ppoll-outer-shape":
                self.assertEqual(after, before)
                self.assertEqual(row["expected_return_u64"], subject.EIO)
            else:
                self.assertEqual(before[4:8], bytes.fromhex("df9b5713"))
                self.assertEqual(after, before[:4] + bytes(4) + before[8:])

    def test_06_readonly_state_and_all_outer_padding(self):
        for row in self.new_rows:
            self.assertEqual(self.data(row, 2), self.data(row, 2, True))
            self.assertEqual(self.data(row, 0)[128:], self.data(row, 0, True)[128:])
            self.assertEqual(self.data(row, 1)[4096:], self.data(row, 1, True)[4096:])

    def test_07_six_independent_full_revents_results(self):
        row = self.find("ppoll-six-independent-records")
        self.assertEqual(row["expected_return_u64"], 4)
        before, after = self.data(row, 1), self.data(row, 1, True)
        self.assertEqual([struct.unpack_from("<H", after, 8*i+6)[0] for i in range(6)],
                         [0, 32, 325, 0, 32, 4])
        changed = {i for i, pair in enumerate(zip(before, after)) if pair[0] != pair[1]}
        self.assertEqual(changed, {8*i+j for i in range(6) for j in (6, 7)})

    def test_08_last_pollfd_and_last_timespec_are_separate_boundaries(self):
        last_fd = self.find("ppoll-single-last-pollfd")
        last_ts = self.find("ppoll-last-complete-timespec")
        self.assertEqual(self.q(last_fd, 24), 0x600000 + 4088)
        self.assertEqual(self.q(last_fd, 40), 0x600000 + 128)
        self.assertEqual(self.q(last_ts, 24), 0x600000)
        self.assertEqual(self.q(last_ts, 40), 0x600000 + 4080)
        self.assertEqual(self.data(last_ts, 1)[4080:4096], bytes(16))
        self.assertEqual(self.data(last_ts, 1, True)[4080:4096], bytes(16))
        self.assertEqual(struct.unpack_from("<H", self.data(last_fd, 1, True), 4094)[0], 325)
        self.assertEqual(struct.unpack_from("<H", self.data(last_ts, 1, True), 6)[0], 325)

    def test_09_low32_count_and_empty_ignored_fd_pointer(self):
        empty = self.find("ppoll-empty-uint32-count-null-mask-ignores-size")
        one = self.find("ppoll-count-low32-one")
        self.assertEqual(self.q(empty, 32), 1 << 32)
        self.assertEqual(self.q(empty, 24), (1 << 64) - 1)
        self.assertEqual(empty["expected_return_u64"], 0)
        self.only_normalized(empty)
        self.assertEqual(self.q(one, 32), (1 << 32) + 1)
        self.assertEqual(one["expected_return_u64"], 1)

    def test_10_null_mask_ignores_both_size_extremes(self):
        zero = self.find("ppoll-null-mask-ignores-zero-size")
        maximum = self.find("ppoll-null-mask-ignores-allbits-size")
        self.assertEqual([self.q(row, 64) for row in (zero, maximum)], [0, 0])
        self.assertEqual([self.q(row, 72) for row in (zero, maximum)], [0, (1 << 64)-1])
        self.assertEqual([row["expected_return_u64"] for row in (zero, maximum)], [1, 1])
        self.assertEqual(self.data(zero, 1, True), self.data(maximum, 1, True))

    def test_11_timeout_address_fault_precedes_empty_and_mask(self):
        labels = ("ppoll-timeout-below-user-before-empty-and-mask",
                  "ppoll-timeout-at-user-end", "ppoll-timeout-only-fifteen-bytes-left")
        rows = [self.find(label) for label in labels]
        self.assertEqual([self.q(row, 40) for row in rows],
                         [0x600000-1, 0x601000, 0x601000-15])
        self.assertEqual(self.q(rows[0], 32), 0)
        self.assertEqual(self.q(rows[0], 64), (1 << 64)-1)
        for row in rows:
            self.assertEqual(row["expected_return_u64"], subject.EFAULT)
            self.only_normalized(row)

    def test_12_invalid_timespec_values_keep_full_unsigned_inputs(self):
        labels = ("ppoll-negative-seconds-before-empty-and-mask",
                  "ppoll-negative-nanoseconds", "ppoll-nanoseconds-one-billion")
        rows = [self.find(label) for label in labels]
        self.assertEqual([struct.unpack_from("<QQ", self.data(row, 1), 128) for row in rows],
                         [((1 << 64)-1, 0), (0, (1 << 64)-1), (0, 1000000000)])
        self.assertEqual(self.q(rows[0], 32), 0)
        self.assertEqual(self.q(rows[0], 64), (1 << 64)-1)
        for row in rows:
            self.assertEqual(row["expected_return_u64"], subject.EINVAL)
            self.only_normalized(row)

    def test_13_null_or_nonzero_timeouts_are_explicit_domain_refusals(self):
        null = self.find("ppoll-null-timeout-domain-refusal")
        second = self.find("ppoll-positive-seconds-domain-refusal")
        nano = self.find("ppoll-positive-nanoseconds-domain-refusal")
        self.assertEqual(self.q(null, 40), 0)
        self.assertEqual(struct.unpack_from("<QQ", self.data(second, 1), 128), (1, 0))
        self.assertEqual(struct.unpack_from("<QQ", self.data(nano, 1), 128), (0, 1))
        for row in (null, second, nano):
            self.assertEqual(row["expected_return_u64"], subject.ENOSYS)
            self.only_normalized(row)

    def test_14_nonnull_mask_is_not_dereferenced_even_for_empty_count(self):
        rows = [self.find("ppoll-nonnull-inrange-mask-domain-refusal"),
                self.find("ppoll-nonnull-poison-mask-domain-refusal")]
        self.assertEqual([self.q(row, 64) for row in rows], [0x600100, (1 << 64)-1])
        for row in rows:
            self.assertEqual(self.q(row, 32), 0)
            self.assertEqual(row["expected_return_u64"], subject.ENOSYS)
            self.only_normalized(row)

    def test_15_capacity_and_pollfd_span_have_distinct_outcomes(self):
        capacity = self.find("ppoll-capacity-before-fd-pointer")
        self.assertEqual(self.q(capacity, 32), 513)
        self.assertEqual(self.q(capacity, 24), (1 << 64)-1)
        self.assertEqual(capacity["expected_return_u64"], subject.ENOSYS)
        self.only_normalized(capacity)
        rows = [self.find("ppoll-fd-pointer-below-user"), self.find("ppoll-fd-pointer-at-user-end"),
                self.find("ppoll-fd-record-only-seven-bytes-left")]
        self.assertEqual([self.q(row, 24) for row in rows],
                         [0x600000-1, 0x601000, 0x601000-7])
        for row in rows:
            self.assertEqual(row["expected_return_u64"], subject.EFAULT)
            self.only_normalized(row)

    def test_16_invalid_owner_precedes_pollfd_publication(self):
        malformed = self.find("ppoll-owner-before-user-publication")
        negative = self.find("ppoll-owner-before-negative-fd")
        self.assertEqual(struct.unpack_from("<Q", self.data(malformed, 2), 24)[0], 1)
        self.assertEqual(struct.unpack_from("<I", self.data(negative, 1), 4088)[0], 0xFFFFFFFF)
        self.assertEqual(self.data(negative, 2), bytes([0xF3]) * 9024)
        for row in (malformed, negative):
            self.assertEqual(row["expected_return_u64"], subject.EIO)
            self.only_normalized(row)

    def test_17_readiness_mask_and_invalid_descriptors(self):
        vectors = (
            ("ppoll-single-last-pollfd", 1, 325),
            ("ppoll-live-descriptor-zero-events", 0, 0),
            ("ppoll-negative-fd-clears-revents", 0, 0),
            ("ppoll-closed-fd-zero-events", 1, 32),
            ("ppoll-out-of-table-fd-zero-events", 1, 32))
        for label, result, revents in vectors:
            row = self.find(label)
            self.assertEqual(row["expected_return_u64"], result)
            self.assertEqual(struct.unpack_from("<H", self.data(row, 1), 4094)[0], 0xA55A)
            self.assertEqual(struct.unpack_from("<H", self.data(row, 1, True), 4094)[0], revents)
            before, after = self.data(row, 1), self.data(row, 1, True)
            self.assertEqual(before[:4094], after[:4094])
            self.assertEqual(before[4096:], after[4096:])

    def test_18_both_adjacent_numbers_remain_unsupported(self):
        for number in (270, 272):
            row = self.find("ppoll-neighbor-number-" + str(number))
            self.assertEqual(self.q(row, 0) & 0xFFFFFFFF, number)
            self.assertEqual(self.q(row, 0, True), number)
            self.assertEqual(row["expected_return_u64"], subject.ENOSYS)
            self.only_normalized(row)

    def test_19_old_poll_router_has_one_distinguishing_ppoll_control(self):
        control = subject.baseline_control_case()
        positive = self.find("ppoll-single-last-pollfd")
        self.assertEqual(control["id"], 211)
        self.assertEqual(control["category"], "poll-only-router-control")
        self.assertEqual(control["entry"], positive["entry"])
        self.assertEqual(control["lengths"], positive["lengths"])
        self.assertEqual(control["roots_hex"], positive["roots_hex"])
        self.assertEqual(control["expected_return_u64"], subject.ENOSYS)
        self.assertEqual(positive["expected_return_u64"], 1)
        self.only_normalized(control)
        self.assertNotEqual(control["expected_roots_after_hex"], positive["expected_roots_after_hex"])

    def test_20_fresh_outputs_and_explicit_plan_control(self):
        first, second = subject.cases(), subject.cases()
        first[0]["roots_hex"][0] = "changed-only-this-return"
        first[85]["label"] = "changed-only-this-return"
        self.assertEqual(second, self.rows)
        plan = list(subject.plan())
        self.assertEqual(len(plan), 212)
        self.assertEqual([row["case"]["id"] for row in plan], list(range(212)))
        self.assertTrue(all(row["group"] == row["variant"] == "candidate" for row in plan[:211]))
        self.assertEqual(plan[-1]["variant"], "poll-only-baseline")
        self.assertEqual(len(list(subject.plan(include_baseline_control=False))), 211)
        for invalid in (0, 1, None, "false"):
            with self.assertRaises(ValueError):
                list(subject.plan(include_baseline_control=invalid))

if __name__ == "__main__":
    unittest.main(verbosity=2)
