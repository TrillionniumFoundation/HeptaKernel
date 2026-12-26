#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded HIA SIDT source and saved-object controls; zero subject executions.

The reader evaluates actual f36/f37/f7 operations. The unchanged f32 is an
explicit result oracle; its complete source and native bytes are preserved by
the builder, and its actual execution remains the separate guest obligation.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import re
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_terminal_teardown_v4 as builder
import test_x86_owner_terminal_teardown_v3 as previous

require = builder.require
BASE = 0x180000
DESCRIPTOR = 0x33960
LOW_GUARD, HIGH_GUARD = 0x123456780badcafe, 0x87654321c001d00d
ARGUMENTS = [BASE + 66104, 0x100100, 0x100200, 0x100300, 0x100400]
NATIVE_REPORT = None


class Program(previous.Program):
    def __init__(self, raw):
        bodies = builder.release.functions(raw)
        self.functions = {'f32': None}
        self.calls, self.steps = [], 0
        for name in ('f7', 'f36', 'f37'):
            lines = bodies[name].decode().splitlines()
            head = re.fullmatch(r'fn f[0-9]+\(([^)]*)\) -> \((u64)\) effects\([a-z,]+\) entry\(([a-z0-9]+)\)', lines[0])
            require(head is not None, 'Unexpected IDTR function header')
            fn = dict(args=previous.parameters(head[1]), kind=head[2], entry=head[3], blocks={})
            self.functions[name] = fn
            for line in lines[1:]:
                line = line.strip()
                if not line or line == 'end':
                    continue
                block = re.fullmatch(r'block ([a-z0-9]+)\(([^)]*)\)', line)
                if block:
                    require(block[1] not in fn['blocks'], 'Repeated IDTR block')
                    current = [previous.parameters(block[2]), []]
                    fn['blocks'][block[1]] = current
                    continue
                assign = re.fullmatch(r'(v[0-9]+):(u8|u16|u32|u64|bool) = ([a-z0-9.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
                effect = re.fullmatch(r'_ = ([a-z0-9.]+)\(([^)]*)\)', line)
                if assign:
                    dest, kind, op, args, attrs = assign.groups()
                    statement = ('op', dest, kind, op, previous.quiet.names(args), json.loads(attrs) if attrs else {})
                elif effect:
                    statement = ('op', None, None, effect[1], previous.quiet.names(effect[2]), {})
                else:
                    ret = re.fullmatch(r'ret\((v[0-9]+)\)', line)
                    jump = re.fullmatch(r'jump ([a-z0-9]+)\(([^)]*)\)', line)
                    branch = re.fullmatch(r'branch (v[0-9]+) ([a-z0-9]+)\(([^)]*)\) ([a-z0-9]+)\(([^)]*)\)', line)
                    if ret:
                        statement = ('ret', ret[1])
                    elif jump:
                        statement = ('jump', jump[1], previous.quiet.names(jump[2]))
                    elif branch:
                        statement = ('branch', branch[1], branch[2], previous.quiet.names(branch[3]),
                                     branch[4], previous.quiet.names(branch[5]))
                    else:
                        raise ValueError('Unsupported IDTR source statement: ' + line)
                current[1].append(statement)

    def call(self, name, args, hardware, depth=0):
        if name == 'f32':
            require(depth < 6 and len(args) == 5, 'Retained f32 oracle arity differs')
            self.calls.append((name, tuple(args)))
            hardware.detach_calls.append(tuple(args))
            if hardware.after_detach:
                hardware.after_detach(hardware)
            return previous.quiet.typed(hardware.detach_result, 'u64')
        return super().call(name, args, hardware, depth)


class Hardware:
    """Independent packed 10-byte architectural descriptor and two guards."""
    def __init__(self, *, base=BASE, flags=(2,), cr3=None, descriptors=None, detach_result=0):
        self.base, self.scratch = base, base + DESCRIPTOR
        self.flags = list(flags)
        self.roots = list(cr3 or (base,))
        self.descriptors = list(descriptors or ((base + 4 * 4096, 256 * 16 - 1),))
        self.memory = bytearray(40)
        struct.pack_into('<Q', self.memory, 0, LOW_GUARD)
        struct.pack_into('<Q', self.memory, 32, HIGH_GUARD)
        self.sidt_calls, self.atomic_reads, self.changing_cas, self.detach_calls = [], [], [], []
        self.flag_reads, self.cr3_reads = 0, 0
        self.detach_result = detach_result
        self.after_sidt = self.after_detach = None

    def operation(self, operation, args):
        if operation == 'x86.rflags.read':
            require(not args, 'RFLAGS arity differs')
            value = self.flags[min(self.flag_reads, len(self.flags)-1)]
            self.flag_reads += 1
            return value
        if operation == 'x86.cr3.read':
            require(not args, 'CR3 arity differs')
            value = self.roots[min(self.cr3_reads, len(self.roots)-1)]
            self.cr3_reads += 1
            return value
        if operation == 'x86.idtr.store':
            require(args == [self.scratch], 'SIDT escaped the independent scratch')
            base, limit = self.descriptors[min(len(self.sidt_calls), len(self.descriptors)-1)]
            self.sidt_calls.append(args[0])
            struct.pack_into('<HQ', self.memory, 16, limit, base)
            if self.after_sidt:
                self.after_sidt(self)
            return None
        if operation == 'x86.fence.mfence':
            require(not args, 'Fence arity differs')
            return None
        require(operation == 'x86.atomic.cmpxchg64' and len(args) == 3, 'Unsupported IDTR hardware operation')
        address, expected, replacement = args
        offset = address - (self.scratch - 16)
        require(offset in (0, 16, 24, 32), 'Atomic read escaped scratch and guards')
        before = struct.unpack_from('<Q', self.memory, offset)[0]
        self.atomic_reads.append(address)
        if before == expected and before != replacement:
            self.changing_cas.append((address, before, replacement))
            struct.pack_into('<Q', self.memory, offset, replacement)
        return before


class SourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.proof = builder.source()
        cls.program = Program(cls.raw)

    def invoke(self, hardware, *, name='f37', args=None):
        self.program.calls, self.program.steps = [], 0
        result = self.program.call(name, args or ([hardware.scratch] if name == 'f37'
                                   else [*ARGUMENTS, hardware.scratch]), hardware)
        self.assertEqual(hardware.changing_cas, [])
        return result

    def test_complete_parent_functions_and_narrow_scope(self):
        self.assertEqual(self.proof['unchanged_original_functions'], 36)
        self.assertEqual(self.proof['functions'], 38)
        self.assertEqual(len(self.proof['exports']), 17)
        self.assertEqual(builder.SCRATCH_OFFSET, 0x33960)
        self.assertTrue(self.proof['loaded_idtr_is_no_longer_a_caller_premise'])
        self.assertFalse(self.proof['physical_reclamation_qualified'])

    def test_actual_sidt_operation_stores_only_the_packed_descriptor(self):
        hardware = Hardware()
        before = bytes(hardware.memory)
        self.assertEqual(self.invoke(hardware), 0)
        wanted = bytearray(before)
        wanted[16:26] = struct.pack('<HQ', 4095, BASE + 16384)
        self.assertEqual(hardware.memory, wanted)
        self.assertEqual(hardware.sidt_calls, [BASE + 0x33960])
        self.assertEqual((hardware.flag_reads, hardware.cr3_reads), (2, 2))

    def test_public_order_preserves_all_five_old_arguments(self):
        hardware = Hardware()
        self.assertEqual(self.invoke(hardware, name='f36'), 0)
        self.assertEqual([name for name, _ in self.program.calls], ['f36', 'f37', 'f32', 'f37'])
        self.assertEqual(hardware.detach_calls, [tuple(ARGUMENTS)])
        self.assertEqual(len(hardware.sidt_calls), 2)

    def test_aliases_and_arbitrary_scratch_are_refused_before_memory(self):
        for address in (0, BASE + 0x4000, BASE + 66104, BASE + 0x33950, BASE + 0x33970,
                        BASE + 0x33961, BASE + 0x33968, (1 << 63) + BASE + 0x33960, (1 << 64)-1):
            hardware = Hardware()
            before = bytes(hardware.memory)
            with self.subTest(address=address):
                self.assertEqual(self.invoke(hardware, name='f36', args=[*ARGUMENTS, address]), 1)
                self.assertEqual(hardware.memory, before)
                self.assertEqual(hardware.sidt_calls + hardware.atomic_reads + hardware.detach_calls, [])

    def test_if_and_cr3_geometry_refuse_before_any_scratch_access(self):
        cases = [Hardware(flags=(514,))]
        cases += [Hardware(cr3=(value,)) for value in (0, 0xff000, BASE+1, BASE+4095,
                    0x400000, 0x3cd000, (1 << 63) | BASE, (1 << 64)-1)]
        for hardware in cases:
            before = bytes(hardware.memory)
            self.assertEqual(self.invoke(hardware), 1)
            self.assertEqual(hardware.memory, before)
            self.assertEqual(hardware.sidt_calls + hardware.atomic_reads, [])

    def test_admitted_geometry_endpoints_keep_the_complete_guard_below_four_mib(self):
        for base in (0x100000, (0x400000-0x33978) & ~0xfff):
            hardware = Hardware(base=base)
            self.assertEqual(self.invoke(hardware), 0)
            self.assertLess(hardware.scratch + 16, 0x400000)
            self.assertLessEqual(hardware.scratch + 24, 0x400000)

    def test_each_guard_and_padding_bit_is_required_before_sidt(self):
        for offset in (*range(8), *range(26, 40)):
            for bit in range(8):
                hardware = Hardware()
                hardware.memory[offset] ^= 1 << bit
                before = bytes(hardware.memory)
                with self.subTest(offset=offset, bit=bit):
                    self.assertEqual(self.invoke(hardware), 1)
                    self.assertEqual(hardware.memory, before)
                    self.assertEqual(hardware.sidt_calls, [])

    def test_every_actual_base_bit_and_limit_bit_is_compared(self):
        descriptors = [(BASE + 16384 ^ (1 << bit), 4095) for bit in range(64)]
        descriptors += [(BASE + 16384, 4095 ^ (1 << bit)) for bit in range(16)]
        for descriptor in descriptors:
            hardware = Hardware(descriptors=(descriptor,))
            with self.subTest(descriptor=descriptor):
                self.assertEqual(self.invoke(hardware), 2)
                self.assertEqual(len(hardware.sidt_calls), 1)
                self.assertEqual(hardware.detach_calls, [])

    def test_guard_padding_if_and_cr3_postchecks_cannot_be_skipped(self):
        for offset in (0, 7, 26, 31, 32, 39):
            hardware = Hardware()
            hardware.after_sidt = lambda h, offset=offset: h.memory.__setitem__(offset, h.memory[offset] ^ 1)
            self.assertEqual(self.invoke(hardware), 2)
        for hardware in (Hardware(flags=(2, 514)), Hardware(cr3=(BASE, BASE+4096))):
            self.assertEqual(self.invoke(hardware), 2)
            self.assertEqual(len(hardware.sidt_calls), 1)

    def test_wrong_actual_idtr_prevents_retained_detachment(self):
        for descriptor in ((BASE + 16384, 4094), (BASE + 16384 + 16, 4095)):
            hardware = Hardware(descriptors=(descriptor,))
            self.assertEqual(self.invoke(hardware, name='f36'), 1)
            self.assertEqual([name for name, _ in self.program.calls], ['f36', 'f37'])
            self.assertEqual(hardware.detach_calls, [])

    def test_retained_detachment_refusal_and_partial_failure_are_preserved(self):
        for status in (1, 2):
            hardware = Hardware(detach_result=status)
            self.assertEqual(self.invoke(hardware, name='f36'), status)
            self.assertEqual(len(hardware.sidt_calls), 1)
            self.assertEqual([name for name, _ in self.program.calls], ['f36', 'f37', 'f32'])

    def test_post_detachment_idtr_or_admission_failure_is_quarantined(self):
        hardware = Hardware(descriptors=((BASE + 16384, 4095), (BASE + 16384, 4094)))
        self.assertEqual(self.invoke(hardware, name='f36'), 2)
        self.assertEqual(len(hardware.sidt_calls), 2)
        self.assertEqual(len(hardware.detach_calls), 1)
        hardware = Hardware(flags=(2, 2, 514))
        self.assertEqual(self.invoke(hardware, name='f36'), 2)
        self.assertEqual(len(hardware.sidt_calls), 1)
        self.assertEqual(len(hardware.detach_calls), 1)

    def test_reader_rejects_unsupported_hardware_or_callee(self):
        hardware = Hardware()
        with self.assertRaises(ValueError):
            hardware.operation('x86.idtr.store', [BASE + 0x4000])
        with self.assertRaises(ValueError):
            hardware.operation('x86.atomic.cmpxchg64', [BASE + 0x33958, 0, 0])
        with self.assertRaises(ValueError):
            self.program.operation('call', [], {'function': 'f21'}, 'u64', hardware, 0)


@unittest.skipUnless(NATIVE_REPORT, 'Pass --native-report for saved-native controls')
class NativeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = builder.verify(NATIVE_REPORT)
        cls.raw = builder.read(cls.report['compilations'][0]['object'])
        cls.aliased = builder.read(cls.report['object'])
        parent = json.loads(builder.read(cls.report['teardown_report']))
        cls.old = builder.read(parent['compilations'][0]['object'])

    def mutate_both(self, offset):
        mutated = []
        for raw in (self.raw, self.aliased):
            at = builder.owner.elf_object(raw)['sections']['.text']['offset'] + offset
            value = bytearray(raw)
            value[at] ^= 1
            mutated.append(bytes(value))
        with self.assertRaises(ValueError):
            builder.binding(*mutated, self.old, self.report['symbol_renames'])

    def test_complete_original_native_core_is_bound(self):
        for offset in (0, 64954+25, 94059+25, 96051+25, 97284+25, 110570):
            self.mutate_both(offset)

    def test_both_new_bodies_and_all_ret_sites_are_bound(self):
        for name, (start, _, _) in builder.BODIES.items():
            self.mutate_both(start+25)
            for offset in builder.RETURNS[name]:
                self.mutate_both(offset)

    def test_every_internal_call_and_the_actual_sidt_are_bound(self):
        for calls in builder.CALLS.values():
            for offset, _ in calls:
                self.mutate_both(offset+1)
        for offset in range(builder.SIDT_OFFSET, builder.SIDT_OFFSET+6):
            self.mutate_both(offset)

    def test_old_and_new_wrapper_argument_transports_are_preserved(self):
        for row in self.report['object_binding']['old_wrappers'].values():
            self.mutate_both(row['new_offset']+12)
        self.mutate_both(builder.owner.elf_object(self.raw)['symbols']['f36']['value']+12)

    def test_compilation_and_execution_credit_are_separate(self):
        report = self.report
        self.assertEqual(report['actual_compiler_executions'], 2)
        self.assertEqual(report['object_binding']['original_v3_core']['bytes'], 110571)
        self.assertEqual(report['object_binding']['actual_exported_alias_count'], 17)
        self.assertEqual(report['object_binding']['sidt']['instruction_hex'], '0f010a')
        for key in ('guest_executions', 'native_target_executions', 'privileged_host_calls'):
            self.assertEqual(report[key], 0)
        self.assertFalse(report['loaded_idtr_observed_in_hia'])
        self.assertFalse(report['physical_reclamation_qualified'])
        self.assertEqual(report['full_linux_acceptance'], 'HOLD')
        changed = copy.deepcopy(report)
        changed['loaded_idtr_observed_in_hia'] = True
        with self.assertRaisesRegex(ValueError, 'scope'):
            builder.verify(changed)


def main():
    global NATIVE_REPORT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    args, other = parser.parse_known_args()
    NATIVE_REPORT = args.native_report
    NativeControls.__unittest_skip__ = not bool(NATIVE_REPORT)
    unittest.main(argv=[sys.argv[0], *other])


if __name__ == '__main__':
    main()
