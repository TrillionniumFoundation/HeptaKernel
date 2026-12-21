#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real binutils and parsers on explicit INT3 fixtures; zero HIA/guest credit."""
from __future__ import annotations
import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_current_support as support
from test_disk_init_getcwd_owned_provider_binding import encoded_object

AVAILABLE = all(shutil.which(name) for name in ('as', 'ld', 'objcopy'))
OBSERVER = '''.section .multiboot,"a",@progbits
.long 0x1badb002,0,-0x1badb002
.section .text.boot,"ax",@progbits
.globl _start
_start:
call native_disk_init_getcwd_owned_frame
int3
.section .data,"aw",@progbits
.quad 0
.section .bss,"aw",@nobits
.balign 4096
.globl boot_stack,boot_top,fault_stack,fault_top,syscall_stack,syscall_top,irq_stack,irq_top
boot_stack: .skip 65536
boot_top:
fault_stack: .skip 16384
fault_top:
syscall_stack: .skip 262144
syscall_top:
irq_stack: .skip 262144
irq_top:
.section .note.GNU-stack,"",@progbits
'''


@unittest.skipUnless(AVAILABLE, 'Static regressions need GNU binutils')
class CurrentImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='getcwd-current-synthetic-')
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name); paths = []
        names = list(support.link.candidate_owner.IMPORTS)
        for index in range(101):
            name = names[index] if index < len(names) else 'synthetic_provider_' + str(index)
            exports, imports, contract = {name: ([], 1, 0, 0)}, {}, None
            if index == 75:
                exports = {'native_disk_init_usercopy_frame': ([7, 7, 7], 3, 30, 0)}
                contract = 4
            elif index == 20:
                contract = 1
            path = cls.root / ('old-' + str(index) + '.o')
            path.write_bytes(encoded_object(exports, imports, contract=contract)); paths.append(str(path))
        candidate = cls.root / 'owned.o'
        candidate.write_bytes(encoded_object(support.link.candidate_owner.EXPORTS,
            support.link.candidate_owner.IMPORTS, contract=4)); paths.append(str(candidate))
        cls.inventory = dict(object_paths=paths, object_sha256=[support.sha(Path(p).read_bytes()) for p in paths])
        assembly = cls.root / 'observer.S'; assembly.write_text(OBSERVER)
        observer = cls.root / 'observer.o'
        subprocess.run([shutil.which('as'), '--64', '-o', str(observer), str(assembly)], check=True, capture_output=True)
        cls.observer = observer
        cls.linked, cls.image = cls.root / 'guest.elf', cls.root / 'guest32.elf'
        with support.sealed_objects([observer, *paths],
                [support.sha(observer.read_bytes()), *cls.inventory['object_sha256']]) as objects:
            native = list(objects['descriptors'][1:]); observer_fd = objects['descriptors'][0]
            script = cls.root / 'linker.ld'; script.write_bytes(support.author.linker_bytes(native[-1]))
            with support.sealed_objects([script], [support.sha(script.read_bytes())]) as linker:
                host = [observer_fd, linker['descriptors'][0]]
                cls.sealing = dict(native_descriptors=native, host_descriptors=host,
                    candidate_descriptor=native[-1], candidate_selector=support.author.descriptor_pattern(native[-1]),
                    native_seals=objects['seals'], observer_seals=objects['seals'], linker_seals=linker['seals'],
                    object_sha256=cls.inventory['object_sha256'])
                subprocess.run([shutil.which('ld'), '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                    '-T', str(linker['paths'][0]), '-o', str(cls.linked), *map(str, objects['paths'])],
                    check=True, capture_output=True, pass_fds=objects['descriptors'] + linker['descriptors'])
        cls.script = script.read_bytes()
        subprocess.run([shutil.which('objcopy'), '-O', 'elf32-i386', str(cls.linked), str(cls.image)],
                       check=True, capture_output=True)
        cls.raw64, cls.raw32 = cls.linked.read_bytes(), cls.image.read_bytes()

    def final(self, bits=64):
        return support.current.image_elf(self.raw64 if bits == 64 else self.raw32)

    def mutated(self, name, offset=0, bits=64):
        raw = bytearray(self.raw64 if bits == 64 else self.raw32)
        section = self.final(bits)['sections'][name]; raw[section['offset'] + offset] ^= 1
        return support.current.image_elf(raw)

    def test_author_pins_actual_current_observer_and_full_inverse(self):
        result = support.author.check()
        self.assertIn('arch/x86_64/disk_init_callback_dispatch_boot.S', result['originals'])
        self.assertEqual(result['observer_changes'], 1)
        self.assertTrue(result['complete_observer_inverse'])

    def test_fixture_fails_the_real_native_candidate_identity_gate(self):
        candidate = dict(compile=dict(object=support.identity(self.inventory['object_paths'][-1])))
        with self.assertRaisesRegex(ValueError, 'Exact owned getcwd object identity differs'):
            support.link.provider_binding._candidate_identity(candidate)

    def test_all_37_candidate_calls_and_19_imports_are_bound_in_both_images(self):
        rows = [support.candidate_text_binding(self.inventory, self.final(bits)) for bits in (64, 32)]
        self.assertEqual(rows[0], rows[1]); self.assertEqual(len(rows[0]['relocations']), 37)
        self.assertEqual(len({r['target'] for r in rows[0]['relocations']}), 19)

    def test_both_complete_user_metadata_sections_are_exclusive_and_nonallocated(self):
        for bits in (64, 32):
            result = support.metadata_binding(self.inventory, self.final(bits))
            self.assertEqual(result['.hia.uabi']['inputs'][0]['index'], 75)
            self.assertEqual(result[support.author.OWNED_SECTION]['inputs'][0]['index'], 101)

    def test_original_user_metadata_byte_mutation_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Complete final metadata differs'):
            support.metadata_binding(self.inventory, self.mutated('.hia.uabi'))

    def test_new_user_metadata_byte_mutation_is_rejected_in_elf32(self):
        with self.assertRaisesRegex(ValueError, 'Complete final metadata differs'):
            support.metadata_binding(self.inventory, self.mutated(support.author.OWNED_SECTION, bits=32))

    def test_ordinary_metadata_mutation_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Complete final metadata differs'):
            support.metadata_binding(self.inventory, self.mutated('.hia.abi'))

    def test_metadata_cannot_become_allocated(self):
        final = self.final(); final['sections'][support.author.OWNED_SECTION]['flags'] = 2
        with self.assertRaisesRegex(ValueError, 'Complete final metadata differs'):
            support.metadata_binding(self.inventory, final)

    def test_candidate_nonrelocation_byte_mutation_is_rejected(self):
        final = self.final(); at = final['symbols'][support.EXPORT]['value'] - final['sections']['.text']['address']
        with self.assertRaisesRegex(ValueError, 'Complete linked candidate text differs'):
            support.candidate_text_binding(self.inventory, self.mutated('.text', at))

    def test_candidate_rel32_operand_mutation_is_rejected(self):
        final = self.final(); row = support.candidate_text_binding(self.inventory, final)
        at = row['text_base'] - final['sections']['.text']['address'] + row['relocations'][0]['offset']
        with self.assertRaisesRegex(ValueError, 'Complete linked candidate text differs'):
            support.candidate_text_binding(self.inventory, self.mutated('.text', at))

    def test_candidate_symbol_cannot_move_to_metadata(self):
        final = self.final(); final['symbols'][support.EXPORT]['section'] = final['sections']['.hia.uabi']['index']
        with self.assertRaisesRegex(ValueError, 'Candidate export is not fully in executable text'):
            support.candidate_text_binding(self.inventory, final)

    def rows(self):
        final = self.final(); result = []
        for path in self.inventory['object_paths']:
            parsed = support.current.object_elf(Path(path).read_bytes()); text = parsed['sections']['.text']
            exports = {name: row for name, row in parsed['symbols'].items()
                       if row['section'] == text['index'] and row['info'] == 18}
            name, row = next(iter(exports.items()))
            result.append(dict(path=path, text_base=final['symbols'][name]['value'] - row['value'], text_bytes=text['size']))
        return result

    def test_native_prefix_order_and_all_102_ranges_are_preserved(self):
        spans = support.native_ranges(self.rows(), self.final(), self.inventory)
        self.assertEqual(len(spans), 102); self.assertLessEqual(spans[100]['end'], spans[101]['start'])

    def test_missing_102nd_row_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Complete native row inventory differs'):
            support.native_ranges(self.rows()[:-1], self.final(), self.inventory)

    def test_new_text_overlap_with_original_prefix_is_rejected(self):
        rows = self.rows(); rows[-1]['text_base'] = rows[0]['text_base']
        with self.assertRaisesRegex(ValueError, 'order changed or whole text intervals overlap'):
            support.native_ranges(rows, self.final(), self.inventory)

    def test_old_row_reordering_is_rejected(self):
        rows = self.rows(); rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaisesRegex(ValueError, 'Complete native row inventory differs'):
            support.native_ranges(rows, self.final(), self.inventory)

    def test_glob_is_bound_to_the_unique_appended_sealed_fd(self):
        result = support.descriptor_binding(self.sealing, self.inventory, self.script)
        self.assertEqual(result['candidate_descriptor'], self.sealing['native_descriptors'][-1])
        self.assertTrue(result['actual_linker_script_bound'])

    def test_wrong_fd_is_rejected(self):
        sealing = copy.deepcopy(self.sealing); sealing['candidate_descriptor'] = sealing['native_descriptors'][0]
        with self.assertRaisesRegex(ValueError, 'Candidate FD differs'):
            support.descriptor_binding(sealing, self.inventory, self.script)

    def test_duplicate_input_fd_is_rejected(self):
        sealing = copy.deepcopy(self.sealing); sealing['native_descriptors'][0] = sealing['native_descriptors'][-1]
        with self.assertRaisesRegex(ValueError, 'Sealed FD inventory differs'):
            support.descriptor_binding(sealing, self.inventory, self.script)

    def test_broad_glob_or_missing_seals_are_rejected(self):
        for key, value in (('candidate_selector', '/proc/self/fd/*'), ('native_seals', 0), ('linker_seals', True)):
            with self.subTest(key=key):
                sealing = copy.deepcopy(self.sealing); sealing[key] = value
                with self.assertRaises((ValueError, AssertionError)):
                    support.descriptor_binding(sealing, self.inventory, self.script)

    def test_descriptor_boolean_is_not_an_integer(self):
        with self.assertRaisesRegex(ValueError, 'descriptor integer'):
            support.author.descriptor_pattern(True)

    def test_final_observer_call_is_bound_to_owned_entry(self):
        result = support.link.observer_linked_calls(self.observer.read_bytes(), self.linked, self.image)
        self.assertTrue(result['direct_call_sites_bound']); self.assertEqual(len(result['images'][0]['calls']), 1)

    def test_observer_call_back_to_old_entry_is_rejected(self):
        raw = bytearray(self.raw64); final = self.final()
        call = support.link.observer_linked_calls(self.observer.read_bytes(), self.linked, self.image)['images'][0]['calls'][0]
        site = call['call_address']; old = final['symbols']['native_disk_init_usercopy_frame']['value']
        offset = final['sections']['.text']['offset'] + site - final['sections']['.text']['address']
        raw[offset + 1:offset + 5] = struct.pack('<i', old - site - 5)
        path = self.root / 'wrong-call.elf'; path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'Final observer call does not target'):
            support.link.observer_linked_calls(self.observer.read_bytes(), path, self.image)

    def test_original_101_owner_refusal_is_never_replaced_by_new_binding(self):
        with mock.patch.object(support.current, 'linked_binding', side_effect=ValueError('original 101 refused')) as guard:
            with self.assertRaisesRegex(ValueError, 'original 101 refused'):
                support.linked_binding({}, {}, self.inventory, self.linked, self.image)
            guard.assert_called_once_with({}, self.linked, self.image)

    def test_observer_changes_beyond_the_one_call_are_rejected(self):
        read = Path.read_bytes
        def changed(path):
            raw = read(path)
            return raw + b'\n# extra observer change\n' if path == support.author.BOOT else raw
        with mock.patch.object(Path, 'read_bytes', changed):
            with self.assertRaisesRegex(ValueError, 'Complete derived source differs'):
                support.author.check()

    def test_weakened_derived_stack_checker_is_rejected(self):
        read = Path.read_bytes
        def changed(path):
            raw = read(path)
            return raw.replace(b'required<=262144', b'required<=999999999') if path == support.author.STACK else raw
        with mock.patch.object(Path, 'read_bytes', changed):
            with self.assertRaisesRegex(ValueError, 'Complete derived source differs'):
                support.author.check()

    def test_existing_output_is_not_reused(self):
        path = self.root / 'existing'; path.mkdir(exist_ok=True); marker = path / 'keep'; marker.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            support.build(path, self.root / 'unused.json', self.root / 'unused-selection.json')
        self.assertEqual(marker.read_bytes(), b'keep')

    def test_runtime_or_guest_promotion_is_rejected_before_any_input_read(self):
        report = dict(schema=support.SCHEMA, status='LINKED', **dict.fromkeys(support.FALSE_CLAIMS, False))
        report['runtime_qualified'] = True
        with self.assertRaisesRegex(ValueError, 'Unsupported qualification claim'):
            support.verify(report)

    def test_saved_cli_receipt_uses_the_same_verified_snapshot(self):
        path = self.root / 'saved-cli.json'; raw = b'{"snapshot":"verified"}'
        path.write_bytes(raw); actual_read = Path.read_bytes; reads = []
        def changing_read(candidate):
            if candidate == path:
                reads.append(candidate)
                return raw if len(reads) <= 2 else b'{"snapshot":"unverified"}'
            return actual_read(candidate)
        output = io.StringIO()
        with mock.patch.object(Path, 'read_bytes', changing_read), \
                mock.patch.object(support, 'verify', return_value={}) as checked, \
                contextlib.redirect_stdout(output):
            support.main(['--verify-report', str(path)])
        checked.assert_called_once_with({'snapshot': 'verified'})
        self.assertEqual(len(reads), 2)
        self.assertEqual(json.loads(output.getvalue())['report'], support.link._receipt(path, raw))


if __name__ == '__main__':
    unittest.main()
