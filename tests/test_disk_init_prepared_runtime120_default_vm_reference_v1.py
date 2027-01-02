#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure independent regressions for prepared default anonymous-owner predictions."""
from __future__ import annotations
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_prepared_runtime120_default_vm_reference_v1 as vm
import disk_init_prepared_runtime120_default_reference_v1 as oracle

SYMBOLS = dict(__kernel_start=0x100000,__kernel_end=0x358000,pml4=0x200000,
               anon_context=0x280000,user_first=0x230000)
PAGE = 4096


def fixture(directory, suite, variant):
    """A valid deterministic ELF/data fixture; no executable is invoked."""
    support = oracle.support
    image = bytearray(4352)
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    entry = support.CODE + (0x100 if variant == "a" else 0x180)
    struct.pack_into("<HHIQQQIHHHHHH",image,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into("<IIQQQQQQ",image,64,1,5,0,support.CODE,support.CODE,1024,PAGE,PAGE)
    struct.pack_into("<IIQQQQQQ",image,120,1,6,PAGE,support.DATA,support.DATA,256,support.DATA_BYTES,PAGE)
    image[256:1024] = bytes((17 * i + 3) & 255 for i in range(768))
    image[PAGE:] = bytes((19 * i + 7) & 255 for i in range(256))
    assert support.disk.elf_oracle.reference(bytes(image)) == 0
    path = directory / "init.elf";path.write_bytes(image)
    plan = support.stimulus(variant) if suite == "runtime" else oracle.VM_SUITES[suite].plan(variant)
    goal = (66 if variant == "a" else 88) if suite == "runtime" else len(plan)
    program = dict(path=str(path),bytes=len(image),sha256=support.sha(image),variant=variant,
        entry=entry,symbols={"user_return":support.CODE+0x300},plan=plan,
        actual_syscall_goal=goal,expected_hash=0x1234567812345678,token=0x7171717171717171)
    files = {}
    for index,name in enumerate(("/vfs/alpha.bin","/vfs/beta.bin")):
        data = bytes((7 * i + index + 13) & 255 for i in range(4096))
        payload = directory / ("payload" + str(index) + ".bin");payload.write_bytes(data)
        files[name] = dict(payload_path=str(payload),size=len(data),sha256=support.sha(data))
    return dict(program=program,files=files)


class PreparedOwnerTests(unittest.TestCase):
    def setUp(self):
        self.allocation = vm.shared.coordinator.fixture([(vm.shared.coordinator.LOW,128*PAGE,1,1)])
        self.owners = vm.prepared.cold(SYMBOLS,vm.prepared.policy.accepted_image(filesz=256),
            self.allocation["pool"],self.allocation["claim"])

    def test_all_four_original_vm_histories(self):
        for suite,module in oracle.VM_SUITES.items():
            for variant in ("a","b"):
                with self.subTest(suite=suite,variant=variant):
                    current = vm.Model(self.owners)
                    original = module.VirtualMemory(self.allocation["pool"],self.allocation["claim"])
                    for call in module.plan(variant):
                        if call["nr"] & 0xffffffff in (9,10,11):
                            result = current.anonymous(call["nr"],
                                tuple(call[k] for k in ("rdi","rsi","rdx","r10","r8","r9")))
                            self.assertEqual(result["result"],original.call(call))
                        self.assertEqual(current.inspect(call["action"]),original.inspect(call["action"]))
                        oracle.compare_vm_public(current,original,suite)
                    self.assertEqual(current.allocations,current.frees)
                    self.assertEqual(current.owners[4096:8192],self.owners[4096:8192])

    def test_all_six_complete_fixture_return_and_owner_predictions(self):
        for suite in ("runtime","anon","mprotect"):
            for variant in ("a","b"):
                with self.subTest(suite=suite,variant=variant),tempfile.TemporaryDirectory() as folder:
                    value = fixture(Path(folder),suite,variant)
                    result = oracle.expected(value,SYMBOLS,self.allocation["pool"],self.allocation["claim"],suite)
                    packed = result if suite == "runtime" else result["prepared"]
                    self.assertEqual(len(packed["owners"]),65600)
                    self.assertEqual(len(packed["context"]),13712)
                    self.assertEqual(packed["original_public_returns_compared"],value["program"]["actual_syscall_goal"])
                    self.assertFalse(any(packed["owner_state"]["heap"]))
                    self.assertFalse(any(packed["owner_state"]["anonymous"]))

    def test_interleaved_heap_and_anonymous_owners_restore(self):
        model = vm.Model(self.owners)
        model.brk(vm.prepared.HEAP+2*PAGE-13)
        heap = vm.shared.owner_model(model.owners)["heap"]
        result = model.anonymous(9,(0,3*PAGE,3,0x22,vm.MASK,0))
        self.assertEqual(result["result"],vm.ANON)
        state = vm.shared.owner_model(model.owners)
        self.assertFalse((set(heap)-{0}) & (set(state["anonymous"])-{0}))
        model.inspect(1|(3<<16)|(17<<24))
        model.anonymous(11,(vm.ANON,3*PAGE,0,0,vm.MASK,0))
        self.assertEqual(vm.shared.owner_model(model.owners)["heap"],heap)
        model.brk(vm.prepared.HEAP)
        self.assertEqual(model.owners[4096:8192],self.owners[4096:8192])

    def test_full_width_policy_arguments_are_not_truncated(self):
        for protection,flags in ((3+(1<<32),0x22),(3,0x22+(1<<32))):
            with self.subTest(protection=protection,flags=flags):
                model = vm.Model(self.owners)
                result = model.anonymous(9,(0,PAGE,protection,flags,vm.MASK,0))
                self.assertEqual(result["result"],(-95)&vm.MASK)
                self.assertEqual(model.owners[:384],self.owners[:384])
                self.assertEqual(model.owners[448:],self.owners[448:])
                self.assertEqual(model.physical,{})

    def test_full_number_is_retained_while_syscall_selection_uses_low32(self):
        model = vm.Model(self.owners)
        number = (1<<63)|9
        result = model.anonymous(number,(0,PAGE,3,0x22,vm.MASK,0))
        self.assertEqual(result["number"],number)
        self.assertEqual(result["normalized_number"],9)
        self.assertEqual(result["result"],vm.ANON)

    def test_exhausted_mapping_epoch_never_publishes(self):
        prior = vm.Model(self.owners)
        prior.anonymous(9,(0,PAGE,3,0x22,vm.MASK,0))
        prior.anonymous(11,(vm.ANON,PAGE,0,0,vm.MASK,0))
        owners = bytearray(prior.owners)
        for offset in (272,360,8208):
            vm.store(owners,offset,vm.MASK)
        vm.store(owners,352,vm.MASK-1)
        self.assertIsNotNone(vm.shared.owner_model(bytes(owners)))
        model = vm.Model(bytes(owners))
        result = model.anonymous(9,(0,PAGE,3,0x22,vm.MASK,0))
        self.assertEqual(result["result"],(-75)&vm.MASK)
        self.assertEqual(model.owners[256:384],owners[256:384])
        self.assertEqual(model.owners[4096:9280],owners[4096:9280])
        self.assertEqual(model.owners[32768:],owners[32768:])
        self.assertEqual(model.physical,{})

    def scalar_inputs(self, nr, address, *, count=0, offset=0, fd=0):
        call = dict(nr=nr, rdi=fd, rsi=address, rdx=count, r10=offset)
        saved = oracle.authored_saved({"symbols": {"user_return": oracle.support.CODE + 0x300}}, call)
        admission = oracle.positional_reference.admission
        state = admission.state_of(admission.layout(mode=3, size=64))
        stage = bytes((11 * i + 7) & 255 for i in range(PAGE))
        private = bytes((13 * i + 3) & 255 for i in range(136))
        request = bytes((17 * i + 5) & 255 for i in range(64))
        plan = bytes((19 * i + 9) & 255 for i in range(192))
        return saved, self.owners, stage, state, private, request, plan

    def test_runtime_retains_last_positional_capture_across_every_cycle(self):
        for variant, cycles in (("a", 3), ("b", 4)):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as folder:
                value = fixture(Path(folder), "runtime", variant)
                result = oracle.runtime_expected(value, SYMBOLS,
                    self.allocation["pool"], self.allocation["claim"])
                history = result["scalar_private_history"]
                captured = [row for row in history if row["selected"]]
                self.assertEqual([row["index"] for row in captured], [13 + 22*i for i in range(cycles)])
                self.assertEqual(result["predicted_scalar_captures"], cycles)
                self.assertEqual(result["predicted_shared_plans"], 0)
                retained = bytes(136)
                for index, row in enumerate(history):
                    if index % 22 == 13:
                        saved = oracle.authored_saved(value["program"], value["program"]["plan"][13])
                        retained = saved + bytes(8)
                        self.assertEqual(row["admitted"], 0)
                        self.assertEqual(row["result"], 0)
                        self.assertEqual(struct.unpack_from("<Q", retained, 64)[0], (1 << 63) - 1)
                    self.assertEqual(row["private_request"], retained)
                    self.assertEqual(row["copy_plan_request"], bytes(64))
                    self.assertEqual(row["copy_plan"], bytes(192))
                    self.assertEqual(result["rows"][index]["private_request"], retained)
                self.assertEqual(result["private_request"], retained)
                self.assertNotEqual(retained[:128], result["rows"][-1]["saved"])
                self.assertEqual((result["copy_plan_request"], result["copy_plan"]),
                                 (bytes(64), bytes(192)))

    def test_all_four_vm_plans_prove_nonselection_and_full_scratch_retention(self):
        for suite in ("anon", "mprotect"):
            for variant in ("a", "b"):
                with self.subTest(suite=suite, variant=variant), tempfile.TemporaryDirectory() as folder:
                    value = fixture(Path(folder), suite, variant)
                    result = oracle.vm_expected(value, SYMBOLS,
                        self.allocation["pool"], self.allocation["claim"], suite)["prepared"]
                    self.assertEqual(result["predicted_scalar_captures"], 0)
                    self.assertEqual(result["predicted_shared_plans"], 0)
                    self.assertEqual(len(result["scalar_private_history"]), len(value["program"]["plan"]))
                    for row in result["scalar_private_history"]:
                        self.assertFalse(row["selected"])
                        self.assertEqual((row["private_request"], row["copy_plan_request"], row["copy_plan"]),
                                         (bytes(136), bytes(64), bytes(192)))

    def test_scalar_route_uses_low32_number_and_exact_start_pointer_bounds(self):
        base = oracle.support.COPY
        for number in oracle.SCALAR_NUMBERS:
            for address in (base-1, base, base+PAGE-1, base+PAGE):
                with self.subTest(number=number, address=address):
                    args = self.scalar_inputs((1 << 63) | number, address)
                    row = oracle.scalar_scratch(*args)
                    selected = not base <= address < base+PAGE
                    self.assertEqual(row["selected"], selected)
                    self.assertEqual(row["private_request"], args[0] + bytes(8) if selected else args[4])
                    self.assertEqual((row["copy_plan_request"], row["copy_plan"]), args[5:])
                    self.assertEqual(row["stage"], args[2])
                    self.assertEqual(row["state"], args[3])
                    self.assertFalse(row["planner_called"])
                    self.assertEqual(row["admitted"], 0 if selected else None)

    def test_positional_signed_offset_is_checked_before_zero_count_and_fd(self):
        for number in (17, 18):
            for offset in (1 << 63, vm.MASK):
                with self.subTest(number=number, offset=offset):
                    args = self.scalar_inputs((1 << 63) | number, vm.MASK,
                                              count=0, offset=offset, fd=vm.MASK)
                    row = oracle.scalar_scratch(*args)
                    self.assertEqual(row["admitted"], -22)
                    self.assertEqual(row["result"], (-22) & vm.MASK)
                    self.assertEqual(row["private_request"], args[0] + bytes(8))
                    self.assertEqual(struct.unpack_from("<Q", row["private_request"])[0], (1 << 63) | number)
                    self.assertEqual(struct.unpack_from("<Q", row["private_request"], 64)[0], offset)
                    for name in ("r8", "r9"):
                        at = oracle.support.raw.SAVED_ORDER.index(name) * 8
                        self.assertEqual(struct.unpack_from("<Q", row["private_request"], at)[0],
                                         oracle.support.raw.SEEDS[name])
                    self.assertEqual((row["copy_plan_request"], row["copy_plan"]), args[5:])
                    self.assertEqual((row["stage"], row["state"]), args[2:4])

    def test_zero_and_bad_fd_capture_before_admission_without_touching_plan_tail(self):
        for number in oracle.SCALAR_NUMBERS:
            for fd, wanted in ((0, 0), (8, -9)):
                with self.subTest(number=number, fd=fd):
                    args = self.scalar_inputs(number, oracle.support.COPY+PAGE, fd=fd)
                    row = oracle.scalar_scratch(*args)
                    self.assertEqual(row["admitted"], wanted)
                    self.assertEqual(row["result"], wanted & vm.MASK)
                    self.assertEqual(row["private_request"], args[0] + bytes(8))
                    self.assertEqual((row["copy_plan_request"], row["copy_plan"]), args[5:])
                    self.assertEqual((row["stage"], row["state"]), args[2:4])
                    self.assertFalse(row["planner_called"])

    def test_positive_admission_and_shared_plan_refusal_keep_complete_prior_plan(self):
        for number in oracle.SCALAR_NUMBERS:
            address = (1 << 32) | 0xdead
            with self.subTest(number=number):
                args = self.scalar_inputs(number, address, count=9, offset=3)
                row = oracle.scalar_scratch(*args)
                self.assertEqual(row["admitted"], 9)
                self.assertTrue(row["planner_called"])
                self.assertEqual(row["result"], (-14) & vm.MASK)
                self.assertEqual(row["private_request"], args[0] + bytes(8))
                self.assertEqual(row["copy_plan_request"], oracle.shared.request(
                    address, 9, int(number in (0, 17))))
                self.assertEqual(struct.unpack_from("<Q", row["copy_plan_request"], 24)[0], address)
                self.assertEqual(row["copy_plan"], args[6])
                self.assertEqual(row["state"], args[3])
                if number in (0, 17):
                    offset = 3 if number == 17 else 0
                    self.assertEqual(row["stage"], args[3][784+offset:784+offset+9] + args[2][9:])
                else:
                    self.assertEqual(row["stage"], args[2])

    def test_successful_copy_plan_requires_the_separate_complete_memory_oracle(self):
        for number in oracle.SCALAR_NUMBERS:
            with self.subTest(number=number):
                args = self.scalar_inputs(number, oracle.support.DATA, count=9, offset=3)
                with self.assertRaisesRegex(AssertionError, "requires a non-transfer outcome"):
                    oracle.scalar_scratch(*args)

    def test_legacy_copy_route_does_not_capture_even_for_invalid_positional_offset(self):
        for number in (*oracle.SCALAR_NUMBERS, 2, 3, 39, 9999):
            with self.subTest(number=number):
                args = self.scalar_inputs((1 << 63) | number, oracle.support.COPY+PAGE-1,
                                          count=vm.MASK, offset=vm.MASK, fd=vm.MASK)
                row = oracle.scalar_scratch(*args)
                self.assertFalse(row["selected"])
                self.assertIsNone(row["admitted"])
                self.assertIsNone(row["result"])
                self.assertEqual((row["private_request"], row["copy_plan_request"], row["copy_plan"]), args[4:])
                self.assertEqual((row["stage"], row["state"]), args[2:4])


if __name__ == "__main__":
    def no_execution(event,arguments):
        if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","os.system",
                     "os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty"):
            raise AssertionError("Pure model test attempted execution: "+event)
    sys.addaudithook(no_execution)
    unittest.main()
