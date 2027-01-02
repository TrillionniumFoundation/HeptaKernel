#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check real ELF transport bytes using nonexecuted, trapping link fixtures."""
from __future__ import annotations

from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_prepared_shared_vm_boot_binding_v1 as binding


class PreparedBootTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='prepared-boot-transport-')
        cls.output = Path(cls.temporary.name)
        boot_object, stubs = cls.output / 'boot.o', cls.output / 'stubs.o'
        subprocess.run(['as', '--64', str(ROOT / binding.author.SOURCE), '-o', str(boot_object)], check=True)
        missing = {line.split()[-1] for line in subprocess.check_output(['nm', '-u', str(boot_object)]).decode().splitlines()}
        missing |= set(binding.original.original.native.EXPORTS.values()) | {
            binding.author.CONFIG, binding.author.COLD, binding.original.EXPORT}
        missing -= {'__kernel_start', '__kernel_end', '__writable_start'}
        # These are link fixtures, never executable substitutes for HIA. UD2
        # also makes accidental execution fail instead of reporting success.
        source = '.section .text,"ax",@progbits\n' + ''.join(
            '.global ' + name + '\n.type ' + name + ',@function\n' + name +
            ':\n  ud2\n.size ' + name + ',.-' + name + '\n' for name in sorted(missing))
        source += '.section .note.GNU-stack,"",@progbits\n'
        (cls.output / 'transport-only-stubs.S').write_text(source)
        subprocess.run(['as', '--64', str(cls.output / 'transport-only-stubs.S'), '-o', str(stubs)], check=True)
        cls.images = [cls.output / 'linked.elf', cls.output / 'boot32.elf']
        subprocess.run(['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '-T', str(ROOT / 'arch/x86_64/disk_init_boot.ld'), str(boot_object), str(stubs),
            '-o', str(cls.images[0])], check=True)
        subprocess.run(['objcopy', '-O', 'elf32-i386', str(cls.images[0]), str(cls.images[1])], check=True)
        cls.originals = [path.read_bytes() for path in cls.images]
        cls.symbols = binding.original.original.physical_binding(cls.images[0])['symbols']

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def tearDown(self):
        self.assertEqual([path.read_bytes() for path in self.images], self.originals)

    def offset(self, raw, address, count):
        parsed = binding.original.original.elf(raw)
        loads = [s for s in parsed['segments'] if s['type'] == 1 and
                 s['physical'] <= address < address + count <= s['physical'] + s['file_bytes']]
        self.assertEqual(len(loads), 1)
        return loads[0]['offset'] + address - loads[0]['physical']

    def reject_patch(self, index, address, replacement):
        original = self.originals[index]
        offset = self.offset(original, address, len(replacement))
        self.assertNotEqual(original[offset:offset + len(replacement)], replacement)
        changed = bytearray(original)
        changed[offset:offset + len(replacement)] = replacement
        path = self.output / 'incorrect.elf'
        path.write_bytes(changed)
        pair = list(self.images)
        pair[index] = path
        with self.assertRaises(AssertionError):
            binding.binding(*pair)

    def test_real_elf_transport_has_exact_owners_arguments_and_full_width_guards(self):
        report = binding.binding(*self.images)
        self.assertEqual(report['status'], 'TRANSPORT_BOUND')
        self.assertEqual(report['configuration_export'], 'native_disk_init_shared_config_v2')
        self.assertEqual(report['cold_export'], 'native_disk_init_prepared_anon_start_v1')
        self.assertEqual(report['cold']['actual_length_address'], self.symbols['runtime_state'] + 160)
        self.assertEqual(report['cold']['actual_length_bits'], 64)
        self.assertEqual([r['bytes'] for r in report['cold']['views']], [65536, 65600, 16])
        self.assertTrue(report['cold']['all_three_roots_disjoint'])
        self.assertTrue(report['cold']['all_four_stacks_excluded'])
        self.assertTrue(report['complete_u64_guards'])
        self.assertTrue(report['actual_pt_load_bytes_checked'])
        self.assertEqual(len(report['encoded_records']), 6)
        self.assertEqual(report['full_initial_context_bytes_checked'], 122880)
        self.assertEqual(report['native_subject_calls'], 0)
        self.assertEqual(report['guest_executions'], 0)
        self.assertFalse(report['default_runtime_adopted'])
        self.assertTrue(report['native_object_admission_required'])
        self.assertTrue(report['complete_stack_proof_required'])
        self.assertEqual(report['full_linux_acceptance'], 'HOLD')

    def test_changed_register_arguments_are_rejected_in_each_image(self):
        s = self.symbols
        config, cold = s['anon_config_arguments_site'], s['anon_init_arguments_site']
        shifts = (config + 3, config + 15, config + 27,
                  cold + 3, cold + 10, cold + 17, cold + 29)
        lengths = ((config + 8, 65599), (config + 20, 4), (config + 33, 24),
                   (cold + 22, 65599), (cold + 35, 8))
        for index, raw in enumerate(self.originals):
            for address in shifts:
                with self.subTest(bits=(64, 32)[index], rip_displacement=address):
                    offset = self.offset(raw, address, 4)
                    old, = struct.unpack_from('<i', raw, offset)
                    self.reject_patch(index, address, struct.pack('<i', old + 8))
            for address, value in lengths:
                with self.subTest(bits=(64, 32)[index], length=address):
                    self.reject_patch(index, address, struct.pack('<I', value))
            with self.subTest(bits=(64, 32)[index], narrowed_elf_length=True):
                self.reject_patch(index, cold + 7, b'\x90')

    def test_wrong_targets_and_narrowed_or_reversed_guards_are_rejected(self):
        for index, raw in enumerate(self.originals):
            for name in ('anon_config', 'anon_init'):
                with self.subTest(bits=(64, 32)[index], caller=name):
                    address = self.symbols[name + '_call_site'] + 1
                    old, = struct.unpack_from('<i', raw, self.offset(raw, address, 4))
                    self.reject_patch(index, address, struct.pack('<i', old + 1))
            for name in ('anon_config', 'anon_init', 'loader_alias_retire'):
                for delta, replacement in ((0, b'\x90'), (4, b'\x84')):
                    with self.subTest(bits=(64, 32)[index], caller=name, byte=delta):
                        self.reject_patch(index, self.symbols[name + '_call_return'] + delta, replacement)

    def test_wrong_readonly_configuration_and_initial_phase_are_rejected(self):
        s = self.symbols
        changes = ((s['anon_config_request'], s['system_context'] + 4096),
                   (s['anon_config_request'] + 8, s['pml4'] + 4096),
                   (s['anon_config_request'] + 16, s['__kernel_end'] - 4096),
                   (s['anon_config_request'] + 24, 2),
                   (s['runtime_state'] + 16, 8), (s['runtime_state'] + 160, 65536))
        for index in range(2):
            for address, value in changes:
                with self.subTest(bits=(64, 32)[index], address=address):
                    self.reject_patch(index, address, struct.pack('<Q', value))

    def test_caller_cannot_supply_different_symbol_addresses(self):
        symbols = dict(self.symbols)
        symbols['elf_file'] += 8
        with self.assertRaises(AssertionError):
            binding.binding(*self.images, symbols=symbols)

    def test_images_cannot_be_exchanged(self):
        with self.assertRaises(AssertionError):
            binding.binding(*reversed(self.images))


if __name__ == '__main__':
    unittest.main(verbosity=2)
