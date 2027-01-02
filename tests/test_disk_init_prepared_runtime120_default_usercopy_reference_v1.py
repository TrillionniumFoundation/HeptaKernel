#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure byte/owner regressions for the prepared default usercopy composition."""
from __future__ import annotations
from pathlib import Path
import copy
import hashlib
import struct
import sys
import tempfile
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit("Prepared usercopy tests require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_prepared_runtime120_default_usercopy_reference_v1 as oracle

original, shared, support = oracle.original, oracle.shared, oracle.support
PAGE, MASK, ANON = oracle.PAGE, oracle.MASK, oracle.ANON
SYMBOLS = dict(__kernel_start=0x100000, __kernel_end=0x358000, pml4=0x200000,
               anon_context=0x280000, user_first=0x230000)
SOURCE_PINS = {
    "tests/disk_init_usercopy_runtime_support.py":
        "06f7d33b522690a7ae369cd30c9da5af81270b5cf5d2a4e523edc2c5d50ef969",
    "tests/test_disk_init_shared_usercopy_plan.py":
        "ae95d1966fca211bd6a99be5c0ee89b31cbd6a7d2dc73349818222788144fe06",
    "tests/disk_init_prepared_runtime120_default_vm_reference_v1.py":
        "8c0e6aec4a703b5af3bba4d68706c35e14e02c92e3cef8bdfc448b89cd636e47",
}


def fixture(directory, variant):
    """Write deterministic valid ELF/data inputs without invoking a toolchain."""
    directory.mkdir(parents=True)
    image = bytearray(4352)
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    entry = support.CODE + (0x100 if variant == "a" else 0x180)
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, 2, 62, 1, entry, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, support.CODE, support.CODE, 1024, PAGE, PAGE)
    struct.pack_into("<IIQQQQQQ", image, 120, 1, 6, PAGE, support.DATA, support.DATA, 256, support.DATA_BYTES, PAGE)
    image[256:1024] = bytes((17 * i + 3) & 255 for i in range(768))
    image[PAGE:] = bytes((19 * i + 7) & 255 for i in range(256))
    assert support.disk.elf_oracle.reference(bytes(image)) == 0
    path = directory / "init.elf"
    path.write_bytes(image)
    program = dict(path=str(path), bytes=len(image), sha256=support.sha(image), variant=variant,
        entry=entry, symbols={"user_return": support.CODE + 0x300}, plan=original.plan(variant),
        actual_syscall_goal=29, expected_hash=0x1234567812345678, token=0x7171717171717171)
    files = {}
    for index, name in enumerate(("/vfs/alpha.bin", "/vfs/beta.bin")):
        data = bytes((7 * i + index + 13) & 255 for i in range(PAGE))
        payload = directory / ("payload" + str(index) + ".bin")
        payload.write_bytes(data)
        files[name] = dict(payload_path=str(payload), size=len(data), sha256=support.sha(data))
    return dict(program=program, files=files)


class PreparedUsercopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(prefix="prepared-default-usercopy-")
        cls.allocation = shared.coordinator.fixture([(shared.coordinator.LOW, 128 * PAGE, 1, 1)])
        cls.callables = (
            original.expected, original.plan, original.Memory.read, original.Memory.write,
            original.Memory.copy_plan, shared.model, shared.owner_model,
            oracle.vm_reference.Model.anonymous)
        cls.code = tuple(fn.__code__ for fn in cls.callables)
        cls.global_ids = tuple((fn.__globals__, dict(fn.__globals__)) for fn in cls.callables)
        cls.fixtures, cls.results = {}, {}
        for variant in ("a", "b"):
            value = fixture(Path(cls.folder.name) / variant, variant)
            cls.fixtures[variant] = value
            cls.results[variant] = oracle.expected(value, SYMBOLS,
                cls.allocation["pool"], cls.allocation["claim"])

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def memory(self):
        program = self.fixtures["a"]["program"]
        cold = oracle.prepared.cold(SYMBOLS, Path(program["path"]).read_bytes(),
            self.allocation["pool"], self.allocation["claim"])
        return oracle.Memory(self.allocation["pool"], self.allocation["claim"], program, cold)

    def rows(self, variant):
        return {row["label"]: row for row in self.results[variant]["rows"]}

    def transitions(self, variant):
        return {row["label"]: row for row in self.results[variant]["prepared"]["transitions"]}

    def test_all_original_keys_and_two_complete_29_call_histories(self):
        required = {"rows", "memory", "vm", "state", "context", "private_request",
                    "planner_request", "plan", "anonymous"}
        for variant, result in self.results.items():
            with self.subTest(variant=variant):
                self.assertLessEqual(required, result.keys())
                packed = result["prepared"]
                self.assertEqual(packed["suite"], "usercopy")
                self.assertEqual(len(result["rows"]), 29)
                self.assertEqual(packed["original_public_returns_compared"], 29)
                self.assertEqual(len(packed["transitions"]), 29)
                self.assertEqual(len(packed["owners"]), 65600)
                self.assertEqual(len(packed["initial_owners"]), 65600)
                self.assertEqual(packed["complete_owner_bytes_per_transition"], 65600)
                self.assertEqual(len(packed["context"]), 13712)
                self.assertEqual(packed["context"], result["context"])
                self.assertEqual(packed["physical"], result["vm"].contents)
                self.assertEqual(packed["fs"], oracle.prepared.fs_model.initial_fs())
                self.assertEqual(packed["native_subject_calls"], 0)
                self.assertFalse(packed["guest_memory_used_for_prediction"])

    def test_original_sources_and_callable_bodies_are_unchanged(self):
        for path, wanted in SOURCE_PINS.items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), wanted)
        self.assertEqual(tuple(fn.__code__ for fn in self.callables), self.code)
        for namespace, snapshot in self.global_ids:
            self.assertEqual(namespace.keys(), snapshot.keys())
            self.assertTrue(all(namespace[key] is value for key, value in snapshot.items()))
        self.assertIs(oracle.Memory.read, original.Memory.read)
        self.assertIs(oracle.Memory.data, original.Memory.data)

    def test_complete_initial_and_anonymous_page_contents_match_original(self):
        for variant, result in self.results.items():
            with self.subTest(variant=variant):
                current = result["shared_memory"]
                old = result["memory"]
                self.assertEqual(set(current.initial), set(old.initial))
                self.assertEqual(len(current.initial), 6)
                for address in current.initial:
                    self.assertEqual(bytes(current.initial[address]), bytes(old.initial[address]))
                    self.assertEqual(len(current.initial[address]), PAGE)
                self.assertEqual(current.legacy, old.legacy)
                self.assertEqual(current.model.physical, old.vm.contents)
                self.assertTrue(all(len(page) == PAGE for page in current.model.physical.values()))

    def test_both_complete_512_entry_tables_and_unchanged_owner_inputs(self):
        for variant, result in self.results.items():
            with self.subTest(variant=variant):
                packed = result["prepared"]
                self.assertEqual(packed["owners"][40960:], packed["initial_owners"][40960:])
                for index in (0, 1):
                    table = struct.unpack_from("<512Q", packed["owners"], 32768 + index * PAGE)
                    self.assertEqual(table, tuple(result["vm"].tables[index]))
                    self.assertEqual(table[64:], (0,) * 448)
                self.assertEqual(packed["owners"][4096:8192], self.allocation["claim"]["metadata"])

    def test_all_retained_192_byte_plans_use_v2_and_independent_epoch(self):
        for variant, result in self.results.items():
            with self.subTest(variant=variant):
                for transition in result["prepared"]["transitions"]:
                    plan = transition["copy_plan"]
                    self.assertEqual(len(plan), 192)
                    if any(plan):
                        self.assertEqual(struct.unpack_from("<2Q", plan), (shared.PLAN_MAGIC, 2))
                self.assertEqual(result["prepared"]["copy_plan"][16:], result["plan"][16:])
                self.assertEqual(oracle.word(result["prepared"]["copy_plan"], 184),
                                 oracle.word(result["plan"], 184))

    def test_each_owner_epoch_is_derived_from_two_books(self):
        for result in self.results.values():
            for transition in result["prepared"]["transitions"]:
                state = shared.owner_model(transition["after"])
                self.assertIsNotNone(state)
                self.assertEqual(state["generation"],
                    state["anonymous_generation"] + state["heap_generation"] - 1)
                self.assertEqual(state["heap_generation"], 1)
                self.assertEqual(state["byte_epoch"], 1)

    def test_noncontiguous_copy_preserves_exact_two_segment_mapping(self):
        rows = self.rows("a")
        for name in ("read-noncontiguous-pair", "write-noncontiguous-pair"):
            row = rows[name]
            self.assertEqual(row["copied"], 127)
            self.assertEqual(len(row["segments"]), 2)
            first, second = row["segments"]
            self.assertEqual((first[2], first[3], first[4]), (PAGE - 7, 7, 0))
            self.assertEqual((second[2], second[3], second[4]), (0, 120, 7))
            self.assertNotEqual(second[1], first[1] + PAGE)
            transition = self.transitions("a")[name]
            self.assertEqual(transition["copy_plan"][64:],
                oracle.words(*first, *second))

    def test_readonly_second_segment_commits_only_seven_byte_prefix(self):
        row = self.rows("a")["read-stops-before-readonly"]
        self.assertEqual(row["copied"], 7)
        self.assertEqual(row["result"], 7)
        self.assertEqual(len(row["segments"]), 1)
        self.assertEqual(row["segments"][0][3], 7)
        plan = self.transitions("a")[row["label"]]["copy_plan"]
        self.assertEqual(plan[128:], bytes(64))
        self.assertEqual(self.rows("a")["write-can-read-readonly"]["copied"], 127)

    def test_first_readonly_and_nonpresent_pages_produce_zero_prefix(self):
        rows = self.rows("a")
        for name in ("read-first-byte-readonly", "read-first-byte-none", "write-first-byte-none"):
            self.assertEqual(rows[name]["copied"], 0)
            self.assertEqual(rows[name]["signed_result"], -14)
            self.assertEqual(rows[name]["segments"], [])
            self.assertEqual(self.transitions("a")[name]["copy_plan"][64:], bytes(128))

    def test_full_unaligned_page_and_hole_prefix_are_preserved(self):
        rows = self.rows("b")
        row = rows["read-full-unaligned-anonymous"]
        self.assertEqual(row["copied"], PAGE)
        self.assertEqual([segment[3] for segment in row["segments"]], [PAGE - 31, 31])
        for name in ("read-prefix-before-hole", "write-prefix-before-hole"):
            self.assertEqual(rows[name]["copied"], 17)
            self.assertEqual(rows[name]["result"], 17)

    def test_sparse_zero_prefix_preserves_completed_file_state_side_effect(self):
        row = self.rows("b")["sparse-zero-prefix-write"]
        self.assertEqual(row["copied"], 0)
        self.assertEqual(row["signed_result"], -14)
        self.assertNotEqual(row["state_after"], row["state_before"])
        self.assertEqual(oracle.word(row["state_after"], 776), 64)
        self.assertEqual(self.rows("b")["read-sparse-gap-back"]["result"], 64)

    def test_admission_precedes_address_and_retains_plan(self):
        for variant, names in (("a", ("zero-read-unmapped", "bad-fd-before-unmapped",
                                     "eof-before-unmapped")),
                               ("b", ("capacity-before-unmapped", "zero-write-unmapped",
                                     "bad-fd-write-before-address"))):
            transitions = self.results[variant]["prepared"]["transitions"]
            rows = self.rows(variant)
            for name in names:
                index = rows[name]["index"]
                self.assertIsNone(rows[name]["copied"])
                self.assertLessEqual(rows[name]["admitted"], 0)
                self.assertEqual(transitions[index]["copy_plan"], transitions[index - 1]["copy_plan"])
                self.assertEqual(transitions[index]["copy_plan_request"],
                                 transitions[index - 1]["copy_plan_request"])

    def test_full_width_syscall_and_fd_registers_are_retained(self):
        result = self.results["a"]
        for row, call in zip(result["rows"], self.fixtures["a"]["program"]["plan"], strict=True):
            saved = struct.unpack("<16Q", row["saved"])
            registers = dict(zip(support.raw.SAVED_ORDER, saved, strict=True))
            self.assertEqual(registers["rax"], call["nr"])
            for name in oracle.ARGUMENTS:
                self.assertEqual(registers[name], call[name])
        self.assertGreater(self.fixtures["b"]["program"]["plan"][-1]["nr"], 1 << 32)
        self.assertEqual(self.results["b"]["rows"][-1]["result"], 1)

    def test_kernel_physical_copy_sets_no_user_pte_accessed_or_dirty_bits(self):
        memory = self.memory()
        memory.model.anonymous(9, (0, 2 * PAGE, 3, 0x22, MASK, 0))
        before = memory.model.owners
        count, plan, segments = memory.copy_plan(1, ANON + PAGE - 13, 64)
        self.assertEqual(count, 64)
        self.assertEqual(len(segments), 2)
        memory.write(ANON + PAGE - 13, bytes(range(64)), access=False)
        self.assertEqual(memory.read(ANON + PAGE - 13, 64, access=False), bytes(range(64)))
        self.assertEqual(memory.model.owners, before)
        self.assertEqual(memory.user_accesses, [])
        self.assertEqual(oracle.word(plan, 56), shared.owner_model(before)["generation"])

    def test_authored_read_then_write_derives_ad_without_observed_pte_input(self):
        memory = self.memory()
        memory.model.anonymous(9, (0, PAGE, 3, 0x22, MASK, 0))
        state = shared.owner_model(memory.model.owners)
        physical = state["anonymous"][0]
        self.assertEqual(state["table"][0], physical | support.NX | 7)
        self.assertEqual(memory.read(ANON, 8), bytes(8))
        self.assertEqual(shared.owner_model(memory.model.owners)["table"][0],
                         physical | support.NX | 7 | 0x20)
        memory.write(ANON + 7, b"test")
        after = shared.owner_model(memory.model.owners)
        self.assertEqual(after["table"][0], physical | support.NX | 7 | 0x60)
        self.assertEqual(memory.model.physical[physical][7:11], b"test")
        self.assertEqual(after["table"][1:], (0,) * 511)

    def test_readonly_access_marks_only_accessed_and_disallowed_write_is_unchanged(self):
        memory = self.memory()
        memory.model.anonymous(9, (0, PAGE, 3, 0x22, MASK, 0))
        memory.model.anonymous(10, (ANON, PAGE, 1, 0, 0, 0))
        memory.read(ANON, 1)
        state = shared.owner_model(memory.model.owners)
        self.assertEqual(state["table"][0] & 0x63, 0x21)
        before, contents = memory.model.owners, dict(memory.model.physical)
        with self.assertRaises(AssertionError):
            memory.write(ANON, b"x")
        self.assertEqual(memory.model.owners, before)
        self.assertEqual(memory.model.physical, contents)

    def test_nonpresent_transition_carries_independently_predicted_ad_bits(self):
        memory = self.memory()
        memory.model.anonymous(9, (0, PAGE, 3, 0x22, MASK, 0))
        memory.write(ANON + 4095, b"x")
        memory.model.anonymous(10, (ANON, PAGE, 0, 0, 0, 0))
        state = shared.owner_model(memory.model.owners)
        self.assertEqual(state["table"][0] & 0x63, 0x60)
        self.assertIsNone(memory.page(ANON))
        count, encoded, segments = memory.copy_plan(0, ANON, 8)
        self.assertEqual((count, segments), (0, []))
        self.assertEqual(encoded[64:], bytes(128))

    def test_heap_and_anonymous_generations_jointly_determine_plan_epoch(self):
        memory = self.memory()
        memory.model.brk(shared.HEAP + PAGE)
        memory.model.anonymous(9, (0, PAGE, 3, 0x22, MASK, 0))
        state = shared.owner_model(memory.model.owners)
        self.assertEqual((state["heap_generation"], state["anonymous_generation"],
                          state["generation"]), (2, 2, 3))
        count, encoded, segments = memory.copy_plan(0, ANON, 16)
        self.assertEqual(count, 16)
        self.assertEqual(oracle.word(encoded, 56), 3)
        self.assertEqual(segments[0][5], 1)
        count, heap_plan, heap_segments = memory.copy_plan(1, shared.HEAP, 16)
        self.assertEqual(count, 16)
        self.assertEqual(oracle.word(heap_plan, 56), 3)
        self.assertEqual(heap_segments[0][5], 2)

    def test_byte_only_heap_revision_does_not_invent_new_mapping_epoch(self):
        memory = self.memory()
        memory.model.brk(shared.HEAP + PAGE - 19)
        before = shared.owner_model(memory.model.owners)
        memory.model.brk(shared.HEAP + PAGE - 7)
        after = shared.owner_model(memory.model.owners)
        self.assertEqual(after["generation"], before["generation"])
        self.assertGreater(after["byte_epoch"], before["byte_epoch"])
        count, encoded, _ = memory.copy_plan(0, shared.HEAP, 8)
        self.assertEqual(count, 8)
        self.assertEqual(oracle.word(encoded, 56), after["generation"])

    def test_full_u64_invalid_request_fields_preserve_all_192_previous_bytes(self):
        memory = self.memory()
        before = bytes((37 * i + 11) & 255 for i in range(192))
        owners, physical = memory.model.owners, dict(memory.model.physical)
        for direction, address, amount, status in (
                (1 + (1 << 32), support.DATA, 8, -22),
                (0, support.DATA, PAGE + (1 << 32), -22),
                (0, MASK - 3, 8, -14), (0, 0xdead, 8, -14)):
            with self.subTest(direction=direction, address=address, amount=amount):
                actual = shared.model(shared.request(address, amount, direction), owners, before)
                self.assertEqual(actual["signed_status"], status)
                self.assertEqual(actual["output"], before)
                self.assertEqual(memory.copy_plan(direction, address, amount, before),
                                 (status, None, []))
        self.assertEqual(memory.model.owners, owners)
        self.assertEqual(memory.model.physical, physical)

    def test_old_owner_header_stale_epoch_and_last_pte_are_rejected(self):
        memory = self.memory()
        memory.model.anonymous(9, (0, PAGE, 3, 0x22, MASK, 0))
        pristine = memory.model.owners
        last_pte = 32768 + oracle.word(pristine, 280) * PAGE + 511 * 8
        for offset, value in ((0, int.from_bytes(b"HKVMC001", "little")),
                              (360, 1), (last_pte, support.NX | 7)):
            with self.subTest(offset=offset):
                mutated = bytearray(pristine)
                oracle.store(mutated, offset, value)
                before = bytes((i * 7 + 3) & 255 for i in range(192))
                actual = shared.model(shared.request(ANON, 16, 0), bytes(mutated), before)
                self.assertEqual(actual["signed_status"], -5)
                self.assertEqual(actual["output"], before)

    def test_wrong_owner_or_plan_lengths_preserve_supplied_output(self):
        owners = self.memory().model.owners
        for broken, previous in ((owners[:-1], bytes(192)), (owners + b"x", bytes(192)),
                                 (owners, bytes(191)), (owners, bytes(193))):
            with self.subTest(owner_bytes=len(broken), plan_bytes=len(previous)):
                actual = shared.model(shared.request(), broken, previous)
                self.assertEqual(actual["signed_status"], -22)
                self.assertEqual(actual["output"], previous)

    def test_corrupt_program_payload_and_authored_plan_are_refused(self):
        value = self.fixtures["a"]
        bad = copy.deepcopy(value)
        bad["program"]["sha256"] = "0" * 64
        with self.assertRaises(AssertionError):
            oracle.expected(bad, SYMBOLS, self.allocation["pool"], self.allocation["claim"])
        bad = copy.deepcopy(value)
        bad["files"]["/vfs/alpha.bin"]["sha256"] = "0" * 64
        with self.assertRaises(AssertionError):
            oracle.expected(bad, SYMBOLS, self.allocation["pool"], self.allocation["claim"])
        bad = copy.deepcopy(value)
        bad["program"]["plan"][4]["rdx"] += 1 << 32
        with self.assertRaises(AssertionError):
            oracle.expected(bad, SYMBOLS, self.allocation["pool"], self.allocation["claim"])

    def test_all_private_requests_plans_and_tail_bytes_are_retained(self):
        for result in self.results.values():
            packed = result["prepared"]
            self.assertEqual(packed["private_request"], result["private_request"])
            self.assertEqual(packed["copy_plan_request"], result["planner_request"])
            self.assertEqual(packed["copy_plan"][16:], result["plan"][16:])
            self.assertEqual(len(packed["fs"]), 176)
            for transition in packed["transitions"]:
                self.assertEqual(len(transition["before"]), 65600)
                self.assertEqual(len(transition["after_kernel"]), 65600)
                self.assertEqual(len(transition["after"]), 65600)
                self.assertEqual(len(transition["private_request"]), 136)
                self.assertEqual(len(transition["copy_plan_request"]), 64)
                self.assertEqual(len(transition["copy_plan"]), 192)
                self.assertEqual(transition["before"][40960:], transition["after"][40960:])


if __name__ == "__main__":
    def no_execution(event, arguments):
        if event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.dlsym", "os.system",
                     "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty"):
            raise AssertionError("Pure usercopy model attempted execution: " + event)
    sys.addaudithook(no_execution)
    unittest.main()
