#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent admission/evidence fault controls; these earn no guest credit.

Assembly checks use the actual observer with inert link-only provider stubs.
Physical checks replay retained actual guest bytes from the evidence archive.
"""
from __future__ import annotations
import base64
import copy
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_x86_native_stack_reclaim_qemu_v2 as subject

EVIDENCE = Path(os.environ.get('HEPTAKERNEL_STACK_V2_EVIDENCE', str(ROOT /
    'validation/native-stack-reclaim-v2-20261226/native-stack-reclaim-v2-evidence.zip')))


class ActualInstructionAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='stack-v2-admission-')
        cls.folder = Path(cls.temporary.name)
        cls.previous = dict(subject.base.ACTIVE_TOOLS)
        subject.base.ACTIVE_TOOLS.update({name: str(Path(shutil.which(name)).resolve())
                                        for name in ('cc', 'ld', 'objdump')})
        cls.counter = 0
        stub = cls.folder / 'inert-link-only.S'
        stub.write_text('.text\n.global page_recycle,hia_restore_frame,hia_restore_private_return\n'
                        'page_recycle: ret\nhia_restore_frame: ret\nhia_restore_private_return: ret\n'
                        '.section .note.GNU-stack,"",@progbits\n')
        cls.stub_object = cls.folder / 'inert-link-only.o'
        subject.base.run(['cc', '-m64', '-c', '-nostdlib', '-fno-pie', stub, '-o', cls.stub_object])

    @classmethod
    def tearDownClass(cls):
        subject.base.ACTIVE_TOOLS.clear()
        subject.base.ACTIVE_TOOLS.update(cls.previous)
        cls.temporary.cleanup()

    def assemble(self, replacement=None):
        source = subject.BOOT.read_text()
        if replacement is not None:
            before, after = replacement
            self.assertEqual(source.count(before), 1, 'Mutation must have exactly one authored target')
            source = source.replace(before, after)
        type(self).counter += 1
        base = self.folder / str(self.counter)
        assembly, obj, image = base.with_suffix('.S'), base.with_suffix('.o'), base.with_suffix('.elf')
        assembly.write_text(source)
        subject.base.run(['cc', '-m64', '-c', '-nostdlib', '-fno-pie', '-DRESTORE_PRIVATE_SLOT=104',
                          assembly, '-o', obj])
        subject.base.run(['ld', '-nostdlib', '-z', 'noexecstack', '-T', subject.LINKER,
                          '-o', image, obj, self.stub_object])
        return subject.elf_reader.elf(image.read_bytes()), subject.decode(image)

    def test_actual_prefix_captures_all_gprs_then_admits_disjoint_rsp(self):
        result = subject.control_entry_binding(*self.assemble())
        self.assertEqual(result['incoming_gprs_captured_before_stack_use'], 15)
        self.assertTrue(result['rsp_captured_before_stack_use'])
        self.assertTrue(result['first_stack_use_after_exact_disjoint_rsp_check'])

    def test_wrong_capture_register_and_truncated_width_are_refused(self):
        before = 'movq %r15,observed_gprs+0(%rip)'
        for after in ('movq %r14,observed_gprs+0(%rip)', 'movl %r15d,observed_gprs+0(%rip)'):
            with self.subTest(after=after), self.assertRaisesRegex(ValueError, 'capture each complete incoming GPR'):
                subject.control_entry_binding(*self.assemble((before, after)))

    def test_stack_use_before_or_after_capture_is_refused(self):
        for before, after in (
            ('control_entry:\n', 'control_entry:\n    pushq %rax\n'),
            ('    movw %cs,%ax\n', '    pushq %rax\n    movw %cs,%ax\n'),
            ('    movw %cs,%ax\n', '    movq (%rsp),%rax\n    movw %cs,%ax\n'),
            ('    movw %cs,%ax\n', '    movq %rax,%rsp\n    movw %cs,%ax\n'),
            ('    movw %cs,%ax\n', '    call check_words\n    movw %cs,%ax\n'),
        ):
            with self.subTest(after=after), self.assertRaises(ValueError):
                subject.control_entry_binding(*self.assemble((before, after)))

    def test_old_rsp_target_and_wrong_refusal_branch_are_refused(self):
        mutations = (
            ('leaq control_stack_top(%rip),%r11', 'leaq old_stack_top(%rip),%r11'),
            ('    jne alias_refused\n', '    jne failure\n'),
            ('control_entry_stack_admitted:\n    pushfq', 'control_entry_stack_admitted:\n    nop\n    pushfq'),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                subject.control_entry_binding(*self.assemble(mutation))


class ObserverRebuildControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='stack-v2-observer-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        previous = dict(subject.base.ACTIVE_TOOLS)
        self.addCleanup(lambda: (subject.base.ACTIVE_TOOLS.clear(), subject.base.ACTIVE_TOOLS.update(previous)))
        subject.base.ACTIVE_TOOLS.update({name: str(Path(shutil.which(name)).resolve())
                                         for name in ('cc', 'ld', 'objcopy')})
        self.built = {'name': 'native', 'restore_layout': {'old_private_return_slot': 104}, 'providers': {}}
        for role, labels in (('recycle', ('page_recycle',)),
                             ('restore', ('hia_restore_frame', 'hia_restore_private_return'))):
            source, obj = self.folder / (role + '.S'), self.folder / (role + '.o')
            source.write_text('.text\n.global ' + ','.join(labels) + '\n' +
                              ''.join(label + ': ret\n' for label in labels) +
                              '.section .note.GNU-stack,"",@progbits\n')
            subject.base.run(['cc', '-m64', '-c', '-nostdlib', '-fno-pie', source, '-o', obj])
            self.built['providers'][role] = {'linked_object': subject.identity(obj)}
        observer, guest, image = (self.folder / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
        command = ['cc', '-m64', '-c', '-nostdlib', '-fno-pie', '-DRESTORE_PRIVATE_SLOT=104',
                   str(subject.BOOT), '-o', str(observer)]
        subject.base.run(command)
        self.built['observer_command'] = [subject.base.ACTIVE_TOOLS['cc'], *command[1:]]
        objects = [self.built['providers'][role]['linked_object']['path'] for role in ('recycle', 'restore')]
        subject.base.run(['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                          '-T', subject.LINKER, '-o', guest, observer, *objects])
        subject.base.run(['objcopy', '-O', 'elf32-i386', guest, image])
        self.built.update(observer=subject.identity(observer), guest=subject.identity(guest), image=subject.identity(image))

    def test_frozen_observer_object_and_complete_images_rebuild(self):
        subject.verify_observer(self.built)

    def test_substituted_observer_object_and_command_role_are_refused(self):
        built = copy.deepcopy(self.built)
        built['observer'] = built['providers']['recycle']['linked_object']
        built['observer_command'][-1] = built['observer']['path']
        with self.assertRaisesRegex(ValueError, 'Observer object differs from the frozen assembly source'):
            subject.verify_observer(built)

    def test_changed_complete_guest_or_boot_code_is_refused_with_fresh_receipts(self):
        for key, message in (('guest', 'Complete linked guest differs'), ('image', 'Boot image differs')):
            built = copy.deepcopy(self.built)
            raw = subject.read(built[key])
            code = subject.elf_reader.elf(raw)['sections']['.text']['data']
            self.assertEqual(raw.count(code), 1)
            changed = bytearray(raw)
            changed[raw.index(code)] ^= 1
            path = self.folder / ('changed-' + key + '.elf')
            path.write_bytes(changed)
            built[key] = subject.identity(path)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, message):
                subject.verify_observer(built)


class WireOrderControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='stack-v2-wire-')
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'wire.jsonl'
        self.machine = {'cpu_text': 'actual CPU observation',
            'vm_status': {'status': 'paused', 'running': False}, 'dumps': [
                {'address': 1048576, 'bytes': 12288, 'artifact': {'path': '/retained/image.bin'}},
                {'address': 1060864, 'bytes': 405808, 'artifact': {'path': '/retained/bss.bin'}},
            ]}
        requests = [{'execute': 'qmp_capabilities'}, {'execute': 'cont'}, {'execute': 'stop'},
            {'execute': 'human-monitor-command', 'arguments': {'command-line': 'info registers'}},
            {'execute': 'query-status'}]
        requests += [{'execute': 'pmemsave', 'arguments': {'val': row['address'], 'size': row['bytes'],
                     'filename': row['artifact']['path']}} for row in self.machine['dumps']]
        requests.append({'execute': 'quit'})
        self.rows = [('receive', {'QMP': {'version': {'qemu': {'major': 10}}, 'capabilities': []}})]
        for index, request in enumerate(requests, 1):
            self.rows.append(('send', dict(request, id=index)))
            result = self.machine['cpu_text'] if index == 4 else self.machine['vm_status'] if index == 5 else {}
            self.rows.append(('receive', {'return': result, 'id': index}))

    def check(self, rows=None):
        lines = [json.dumps({'direction': direction,
                 'base64': base64.b64encode((json.dumps(value) + '\r\n').encode()).decode()})
                 for direction, value in (self.rows if rows is None else rows)]
        self.path.write_text('\n'.join(lines) + '\n')
        self.machine['wire'] = subject.identity(self.path)
        subject.verify_wire(self.machine)

    def test_complete_serialized_transcript_is_admitted(self):
        self.check()

    def test_response_before_request_and_overlapping_request_are_refused(self):
        for first, second in ((1, 2), (2, 3)):
            rows = copy.deepcopy(self.rows)
            rows[first], rows[second] = rows[second], rows[first]
            with self.subTest(first=first), self.assertRaises(ValueError):
                self.check(rows)

    def test_missing_reply_duplicate_reply_and_event_reply_hiding_are_refused(self):
        hidden = copy.deepcopy(self.rows)
        hidden[2][1]['event'] = 'STOP'
        for rows in (self.rows[:-1], self.rows + [self.rows[-1]], hidden):
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                self.check(rows)

    def test_cpu_status_and_dump_target_changes_are_refused(self):
        for index, key, value in ((8, 'return', 'different CPU'), (10, 'return', {'status': 'running'}),
                                  (11, 'arguments', {'val': 0, 'size': 4096, 'filename': '/elsewhere'})):
            rows = copy.deepcopy(self.rows)
            rows[index][1][key] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check(rows)

    def test_nonempty_or_wrong_type_command_acknowledgements_are_refused(self):
        for request_id in (1, 2, 3, 6, 7, 8):
            for payload in (None, [], False, 0, '', {'unexpected': 'acknowledgement'}):
                rows = copy.deepcopy(self.rows)
                rows[request_id * 2][1]['return'] = payload
                with self.subTest(request_id=request_id, payload=payload), self.assertRaisesRegex(
                        ValueError, 'acknowledgement is not an empty object'):
                    self.check(rows)

    def test_boolean_request_or_reply_ids_are_refused(self):
        for index in (1, 2):
            rows = copy.deepcopy(self.rows)
            rows[index][1]['id'] = True
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check(rows)


class CompilerRoleControls(unittest.TestCase):
    def test_an_unqualified_executable_cannot_replace_the_saved_compiler(self):
        with tempfile.TemporaryDirectory(prefix='stack-v2-compiler-role-') as tmp:
            root = Path(tmp)
            qualified = root / 'qualified'
            qualified.mkdir()
            (qualified / 'compiler-rebuilt-2').write_bytes(b'qualified executable')
            substituted = root / 'substituted-executable'
            qualification = {'verified': 'independent qualification receipt'}
            report = {'schema': subject.SCHEMA, 'status': 'PASS', 'source_inputs': {},
                      'compiler_directory': str(qualified), 'compiler_qualification': qualification}
            for raw in (b'qualified executable', b'unrelated executable'):
                substituted.write_bytes(raw)
                report['compiler'] = subject.identity(substituted)
                with self.subTest(raw=raw), mock.patch.object(subject, 'inputs', return_value={}), \
                     mock.patch.object(subject.base.bootstrap, 'validate_compiler', return_value=qualification), \
                     self.assertRaisesRegex(ValueError, 'compiler identity or execution role changed'):
                    subject.verify(report)


class FailureReceipts(unittest.TestCase):
    def test_final_replay_failure_persists_fail_with_no_guest_credit(self):
        with tempfile.TemporaryDirectory(prefix='stack-v2-final-failure-') as tmp:
            root = Path(tmp)
            compiler = root / 'compiler'
            compiler.mkdir()
            (compiler / 'compiler-rebuilt-2').write_bytes(b'not executed')
            output = root / 'output'
            argv = ['stack-v2', '--compiler-dir', str(compiler), '--qemu-runtime', str(root), '--output', str(output)]
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(subject, 'CASES', ()), \
                 mock.patch.object(subject, 'inputs', return_value={}), \
                 mock.patch.object(subject.base.bootstrap, 'validate_compiler', return_value={}), \
                 mock.patch.object(subject.base, 'qemu_runtime', return_value={}), \
                 mock.patch.object(subject, 'verify', side_effect=ValueError('forced final replay refusal')):
                with self.assertRaisesRegex(ValueError, 'forced final replay refusal'):
                    subject.main()
            report = json.loads((output / 'report.json').read_bytes())
            self.assertEqual(report['status'], 'FAIL')
            self.assertEqual(report['actual_guest_boots'], 0)
            self.assertEqual(report['actual_compiler_executions'], 0)
            self.assertIn('forced final replay refusal', report['error'])

    def test_failed_process_attempt_retains_diagnostics_and_count(self):
        with tempfile.TemporaryDirectory(prefix='stack-v2-process-failure-') as tmp:
            root = Path(tmp)
            fake = root / 'synthetic-refusal'
            fake.write_text('#!/bin/sh\nprintf synthetic-refusal >&2\nexit 7\n')
            fake.chmod(0o700)
            report, built = {'actual_compiler_executions': 0}, {'providers': {}}
            with self.assertRaisesRegex(ValueError, 'Pinned compiler refused'):
                subject.compile_native('native', 'restore', str(fake), root, report, built)
            self.assertEqual(report['actual_compiler_executions'], 1)
            rows = built['providers']['restore']['compilations']
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['returncode'], 7)
            self.assertEqual(subject.read(rows[0]['stderr']), b'synthetic-refusal')
            self.assertEqual(subject.read(rows[0]['object']), b'')


class RetainedPhysicalControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not EVIDENCE.is_file():
            raise unittest.SkipTest('Actual retained v2 evidence archive is not available')
        with zipfile.ZipFile(EVIDENCE) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise AssertionError('Repeated archive member')
            cls.files = {name: archive.read(name) for name in names}
        manifest = json.loads(cls.files.pop('MANIFEST.json'))
        if manifest['schema'] != 'heptakernel.native-stack-reclaim-evidence-archive.v2' or set(cls.files) != set(manifest['files']):
            raise AssertionError('Archive membership changed')
        for name, raw in cls.files.items():
            if manifest['files'][name] != {'bytes': len(raw), 'sha256': subject.digest(raw)}:
                raise AssertionError('Archive member identity changed: ' + name)
        cls.report = json.loads(cls.files['build/report.json'])
        cls.remote = Path(manifest['execution_root'])
        for name, row in cls.report['source_inputs'].items():
            relative = str(Path(name).relative_to(cls.remote))
            raw = cls.files[relative]
            if (len(raw), subject.digest(raw)) != (row['bytes'], row['sha256']) or (ROOT / relative).read_bytes() != raw:
                raise AssertionError('Archived execution source differs: ' + relative)
        for built in cls.report['cases']:
            for actual in built['machines']:
                relative = str((Path(actual['folder']) / 'machine.json').relative_to(cls.remote))
                if json.loads(cls.files[relative]) != actual:
                    raise AssertionError('Archived machine receipt differs from campaign report')

    def verify_retained(self, case='native', machine='pc', changes=(), relocations=()):
        built = copy.deepcopy(next(row for row in self.report['cases'] if row['name'] == case))
        actual = next(row for row in built['machines'] if row['machine'] == machine)
        files = dict(self.files)
        symbols = built['binding']['symbols']
        for key in relocations:
            row = actual[key]
            old = str(Path(row['path']).relative_to(self.remote))
            row['path'] = str(Path(actual['folder']) / ('redirected-' + key))
            files[str(Path(row['path']).relative_to(self.remote))] = files[old]
        for kind, address, replacement in changes:
            if callable(replacement):
                replacement = replacement(symbols)
            row = next(row for row in actual['dumps'] if row['name'] == kind)
            name = str(Path(row['artifact']['path']).relative_to(self.remote))
            raw = bytearray(files[name])
            offset = address(symbols) - row['address']
            self.assertTrue(0 <= offset <= len(raw) - len(replacement))
            raw[offset:offset + len(replacement)] = replacement
            files[name] = bytes(raw)
            # Recompute the local identity deliberately so refusal must come
            # from physical semantics, not merely from a changed digest.
            row['artifact'].update(bytes=len(raw), sha256=subject.digest(raw))
        receipt_path = Path(actual['folder']) / 'machine.json'
        receipt_bytes = (json.dumps(actual, sort_keys=True) + '\n').encode()
        original_read = Path.read_bytes

        def retained(row):
            name = str(Path(row['path']).relative_to(self.remote))
            raw = files[name]
            self.assertEqual((len(raw), subject.digest(raw)), (row['bytes'], row['sha256']))
            return raw

        def filesystem(path):
            return receipt_bytes if path == receipt_path else original_read(path)

        with mock.patch.object(subject, 'read', side_effect=retained), \
             mock.patch.object(Path, 'read_bytes', filesystem):
            return subject.verify_machine(actual, built, self.report['qemu']['wrapper']['path'])

    def test_all_eight_original_physical_observations_replay_without_booting(self):
        for case in subject.CASES:
            for machine in ('pc', 'q35'):
                with self.subTest(case=case, machine=machine):
                    row = self.verify_retained(case, machine)
                    self.assertEqual(row['old_stack_pages_reused'], 4 if case == 'native' else 0)

    def test_machine_log_roles_cannot_be_redirected_to_identical_bytes(self):
        for key in ('stdout', 'stderr', 'debug', 'wire'):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Saved machine artifact role differs'):
                self.verify_retained(relocations=(key,))

    def test_provider_and_image_artifact_roles_are_bound(self):
        original = self.report['cases'][0]
        subject.artifact_roles(original)
        for path in (('observer',), ('guest',), ('image',), ('providers', 'recycle', 'source'),
                     ('providers', 'restore', 'compiler_input'), ('providers', 'restore', 'linked_object'),
                     ('providers', 'recycle', 'compilations', 0, 'object'),
                     ('providers', 'restore', 'compilations', 1, 'stderr')):
            built = copy.deepcopy(original)
            row = built
            for key in path:
                row = row[key]
            row['path'] += '.wrong-role'
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'role differs'):
                subject.artifact_roles(built)

    def test_observed_rsp_or_rbp_root_back_into_old_stack_is_refused(self):
        for name, offset in (('observed_control_rsp', 0), ('observed_gprs', 64)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify_retained(changes=[('bss', lambda s: s[name] + offset,
                                               lambda s: struct.pack('<Q', s['old_stack_top'] - 16))])

    def test_stale_generation_and_unscrubbed_old_return_are_refused(self):
        changes = [('bss', lambda s: s['slab'] + 3584, struct.pack('<Q', 6144)),
                   ('bss', lambda s: s['old_stack_top'] - 8, struct.pack('<Q', 0x100000))]
        for change in changes:
            with self.subTest(change=change[1]), self.assertRaises(ValueError):
                self.verify_retained(changes=[change])

    def test_reuse_contents_and_partial_page_count_are_refused(self):
        for name in ('reused_snapshot', 'first_recycled_pages', 'reused_pages', 'second_recycled_pages'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify_retained(changes=[('bss', lambda s: s[name], struct.pack('<Q', 1))])

    def test_unrelated_page_ledger_and_control_guard_corruption_are_refused(self):
        for address in (lambda s: s['pool'] + 4 * 4096, lambda s: s['slab'] + 3584 + 4 * 8,
                        lambda s: s['control_guard_low'], lambda s: s['control_guard_high']):
            with self.subTest(address=address), self.assertRaises(ValueError):
                self.verify_retained(changes=[('bss', address, struct.pack('<Q', 1))])

    def test_loaded_provider_or_restore_frame_corruption_is_refused(self):
        for address in (lambda s: s['hia_restore_frame'], lambda s: s['page_recycle'],
                        lambda s: s['restore_frame'] + 18 * 8):
            with self.subTest(address=address), self.assertRaises(ValueError):
                self.verify_retained(changes=[('image', address, b'\x00' * 8)])

    def test_negative_control_cannot_claim_reused_pages(self):
        for case in subject.CASES[1:]:
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.verify_retained(case, changes=[('bss', lambda s: s['reused_pages'], struct.pack('<Q', 4))])


if __name__ == '__main__':
    unittest.main(verbosity=2)
