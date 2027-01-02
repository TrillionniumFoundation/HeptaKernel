#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent shared-owner mmap/mprotect/munmap expectations.

Inputs are authored calls, loader metadata and immutable accepted ELF bytes.
No native implementation, guest memory or observed physical pointer supplies
an expected result. Hardware A/D follows the authored full-page accesses.
"""
from __future__ import annotations

import struct
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Shared VM expectations require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_prepared_shared_vm_guest_reference_v1 as prepared
import test_disk_init_shared_usercopy_plan as shared

PAGE = 4096
MASK = (1 << 64) - 1
ANON = shared.ANON
words, word, store = shared.words, shared.get, shared.store
PATTERN_MULTIPLIER = 0x9e3779b97f4a7c15


class Model(prepared.Model):
    """Predict complete official/private owner bytes and physical page contents."""

    def __init__(self, owners):
        super().__init__(owners)
        self.allocations = self.frees = self.rezeroed_dirty_pages = 0
        self.protect_calls = self.protect_transactions = self.protected_pages = 0
        self.committed_prefix_errors = self.early_protect_errors = 0
        self.empty_protect_successes = 0
        self.anonymous_history = []

    def anonymous(self, number, args):
        assert type(number) is int and 0 <= number <= MASK
        assert len(args) == 6 and all(type(v) is int and 0 <= v <= MASK for v in args)
        nr = number & 0xffffffff
        assert nr in (9, 10, 11)
        before = self.owners
        old = shared.owner_model(before)
        assert old is not None
        ctx = bytearray(before[:40960])
        store(ctx, 384, 0, nr, *args)
        address, length, protection, flags, fd, offset = args
        if nr == 10:
            self.protect_calls += 1
        committed = False
        changes = []
        count = first = 0

        def finish(value, route):
            value &= MASK
            self.owners = bytes(ctx) + before[40960:]
            state = shared.owner_model(self.owners)
            assert state is not None
            assert state["heap"] == old["heap"]
            assert state["heap_generation"] == old["heap_generation"]
            assert state["byte_epoch"] == old["byte_epoch"]
            assert state["current_break"] == old["current_break"]
            assert self.owners[752:816] == before[752:816]
            assert self.owners[8736:9280] == before[8736:9280]
            assert self.owners[40960:] == before[40960:]
            if not committed:
                assert self.owners[256:384] == before[256:384]
                assert self.owners[4096:9280] == before[4096:9280]
                assert self.owners[32768:40960] == before[32768:40960]
            else:
                assert state["generation"] == old["generation"] + 1
                assert state["anonymous_generation"] == old["anonymous_generation"] + 1
            if nr == 10:
                assert state["anonymous"] == old["anonymous"]
                assert self.owners[4096:8192] == before[4096:8192]
                self.early_protect_errors += int(value >> 63 and not committed)
            row = dict(number=number, normalized_number=nr, arguments=list(args),
                result=value, route=route, before=before, after=self.owners,
                transaction_committed=committed, first=first, count=count,
                changed_physical_pages=list(changes), state=state,
                native_subject_calls=0, guest_memory_used_for_prediction=False)
            self.anonymous_history.append(row)
            return row

        if nr == 9 and (protection != 3 or flags != 0x22) or nr == 10 and protection > 3:
            return finish(-95, "anonymous-policy-refusal")
        ctx[12288:17472] = ctx[4096:9280]
        status, reply, unchanged = shared.policy.map_model(
            bytes(ctx[384:448]), bytes(ctx[448:480]), bytes(ctx[16384:16928]))
        assert status == 0 and unchanged == bytes(ctx[16384:16928])
        ctx[448:480] = reply
        _, value, first, count = struct.unpack("<4Q", reply)
        partial = nr == 10 and value == ((-12) & MASK) and count > 0
        if value >> 63 and not partial or count == 0:
            self.empty_protect_successes += int(nr == 10 and value == 0 and count == 0)
            return finish(value, "anonymous-admission-or-empty")
        generation = old["anonymous_generation"]
        if generation == MASK or old["generation"] == MASK:
            return finish(-75, "mapping-epoch-refusal")
        assert 0 <= first < 64 and 1 <= count <= 64 - first

        def pmm(operation, argument=0):
            used = word(ctx, 288)
            store(ctx, 480, operation, argument, 0, 0)
            answer, after, change = shared.coordinator.allocator_transition(
                bytes(ctx[12288:12288 + used]), operation, argument)
            ctx[512:536] = answer
            ctx[12288:12288 + len(after)] = after
            return struct.unpack("<3Q", answer), change

        answer, _ = pmm(2)
        assert answer == (0, old["free"], MASK)
        free_before = old["free"]
        if nr == 9:
            if free_before < count:
                return finish(-12, "physical-capacity-refusal")
            for ordinal in range(count):
                ctx[20480:24576] = ctx[12288:16384]
                (status, physical, arena), change = pmm(0, 1)
                assert status == 0 and change == (0, physical, arena)
                assert physical not in old["initial"]
                assert physical not in old["heap"]
                assert physical not in old["anonymous"]
                assert physical not in changes
                store(ctx, 672, shared.coordinator.ZERO_MAGIC, 1, physical, arena,
                      word(ctx, 288), shared.coordinator.LOW, shared.coordinator.HIGH, 0)
                self.rezeroed_dirty_pages += int(any(self.physical.get(physical, b"")))
                self.physical[physical] = bytes(PAGE)
                store(ctx, 9312 + ordinal * 8, physical)
                changes.append(physical)
            self.allocations += count
            free_after, operation = free_before - count, 1
        elif nr == 11:
            changes = [pa for pa in old["anonymous"][first:first + count] if pa]
            for physical in changes:
                (status, released, arena), change = pmm(1, physical)
                assert status == 0 and released == physical and change == (1, physical, arena)
            self.frees += len(changes)
            free_after, operation = free_before + len(changes), 2
        else:
            assert nr == 10 and value in (0, (-12) & MASK)
            free_after = free_before
            operation = {0: 5, 1: 3, 2: 4, 3: 4}[protection]

        store(ctx, 9280, operation, first, count, generation)
        size = 32 + 8 * count if operation == 1 else 32
        status, reply, book = shared.policy.map_model(
            bytes(ctx[9280:9280 + size]), bytes(ctx[448:480]), bytes(ctx[16384:16928]))
        assert status == 0 and reply == words(0, generation + 1, first, count)
        ctx[448:480], ctx[16384:16928] = reply, book
        staged = shared.combined.model(before[40960:53248], before[53312:],
                                        bytes(ctx[12288:17472]))
        assert staged["status"] == 0
        assert ctx[8736:9280] == ctx[16928:17472], "anonymous operation preserves heap book"
        if nr == 10:
            assert ctx[4096:8192] == ctx[12288:16384]
            assert ctx[8192:8208] == ctx[16384:16400]
            assert ctx[8216:8736] == ctx[16408:16928]
        answer, _ = pmm(2)
        assert answer == (0, free_after, MASK)
        active = word(ctx, 280)
        current_at, candidate_at = 32768 + active * PAGE, 32768 + (1 - active) * PAGE
        shadow = shared.policy.shadow_request(operation, first, count,
            bytes(ctx[8192:8736]), book, bytes(ctx[current_at:current_at + PAGE]))
        ctx[24576:24576 + len(shadow)] = shadow
        status, shadow_reply, table = shared.policy.shadow_model(
            shadow, bytes(ctx[736:752]), bytes(ctx[candidate_at:candidate_at + PAGE]))
        changed = count if nr == 10 else abs(free_after - free_before)
        assert status == 0 and word(shadow_reply, 8) == changed > 0
        ctx[736:752], ctx[candidate_at:candidate_at + PAGE] = shadow_reply, table
        ctx[544:672] = shared.coordinator.publish_packet(ctx, 1)
        ctx[4096:9280] = ctx[12288:17472]
        live = sum(bool(pa) for pa in shared.policy.decode_book(book)[1])
        for at, value_at in ((272, generation + 1), (280, 1 - active), (304, live),
            (312, free_after), (320, value), (328, nr), (336, first), (344, count),
            (352, generation), (360, old["generation"] + 1), (256, shared.STATE_MAGIC)):
            store(ctx, at, value_at)
        committed = True
        if nr == 10:
            self.protect_transactions += 1
            self.protected_pages += count
            self.committed_prefix_errors += int(value == ((-12) & MASK))
        return finish(value, "anonymous-commit")

    def inspect(self, encoded):
        if encoded == 0:
            return [0] * 5
        kind, first, count, seed = (encoded >> shift & 255 for shift in (0, 8, 16, 24))
        assert kind in (1, 2, 3) and count and first + count <= 64 and not encoded >> 32
        state = shared.owner_model(self.owners)
        assert state is not None
        pages = state["anonymous"][first:first + count]
        assert all(pages)
        ctx = bytearray(self.owners[:40960])
        table_at = 32768 + word(ctx, 280) * PAGE
        for index in range(first, first + count):
            flags = word(ctx, table_at + index * 8) & 3
            assert flags & 1
            if kind in (1, 3):
                assert flags == 3
        zero_words = write_words = 0
        if kind in (1, 3):
            if kind == 1:
                assert all(self.physical[pa] == bytes(PAGE) for pa in pages)
                zero_words = count * 512
            write_words = count * 512
            for i, physical in enumerate(pages):
                address = ANON + (first + i) * PAGE
                pattern = seed * PATTERN_MULTIPLIER & MASK
                self.physical[physical] = words(*(pattern ^ (address + j * 8) for j in range(512)))
                at = table_at + (first + i) * 8
                store(ctx, at, word(ctx, at) | 0x60)
        for i, physical in enumerate(pages):
            address = ANON + (first + i) * PAGE
            pattern = seed * PATTERN_MULTIPLIER & MASK
            assert self.physical[physical] == words(*(pattern ^ (address + j * 8) for j in range(512)))
            at = table_at + (first + i) * 8
            store(ctx, at, word(ctx, at) | 0x20)
        self.owners = bytes(ctx) + self.owners[40960:]
        assert shared.owner_model(self.owners) is not None
        return [0, 0, zero_words, write_words, count * 512]
