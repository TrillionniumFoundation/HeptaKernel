#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cloexec adapter corruption controls; synthetic fixtures carry no HIA credit."""
from __future__ import annotations
import contextlib
import copy
import gzip
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_cloexec_support as reader
import test_host_disk_init_fault_controls_cloexec as runner
import test_disk_init_ioctl_cloexec_frame as original


def put_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True) + '\n')
    return reader.identity(path)


class SelectionControls(unittest.TestCase):
    def test_original_recipe_binds_three_objects_and_independent_reference(self):
        inventory = reader.workflow_inventory()
        self.assertEqual(inventory['target_count'], 83)
        self.assertEqual(inventory['component_arguments'], reader.ARGUMENTS)
        self.assertEqual(inventory['independent_input_arguments'], ['linux-reference-report'])
        selection = dict(original_root='/original', native_selection=dict(runtime_selection=dict(
            baseline_report=dict(path='/original101/report.json'))),
            components={role: dict(path='/components/' + role + '.json') for role in reader.ARGUMENTS.values()},
            linux_reference=dict(report=dict(path='/retained-linux/report.json')))
        command = reader.command(selection, '/tools/python', '/new/output')
        self.assertEqual(command[:9], ['/tools/python', '-I', '-S', '-B',
            '/original/tools/run_disk_init_runtime_consumer.py', '--profile', 'frozen-open',
            '--profile-report', '/original101/report.json'])
        self.assertEqual(command[9:11], ['--', '/original/' + reader.OBSERVER])
        self.assertNotIn('--runtime-report', command)
        for flag, role in reader.ARGUMENTS.items():
            self.assertEqual(command[command.index('--' + flag)+1], selection['components'][role]['path'])
        self.assertEqual(command[-4:], ['--linux-reference-report', '/retained-linux/report.json', '--output', '/new/output'])

    def test_recipe_role_changes_and_reference_abbreviations_are_rejected(self):
        before = reader.native.MAKEFILE.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'runtime.mk'
            for old, new in (
                ('--owner-report $(call disk_init_component_report,usercopy_providers.cloexec_report)',
                 '--owner-report $(call disk_init_component_report,usercopy_providers.fionread_report)'),
                ('tests/test_disk_init_ioctl_cloexec_frame.py', 'tests/test_disk_init_ioctl_cloexec_frame.py --runtime-report /other'),
                ('--linux-reference-report "$(DISK_INIT_CLOEXEC_REFERENCE_REPORT)"', '--linux-ref "$(DISK_INIT_CLOEXEC_REFERENCE_REPORT)"')):
                path.write_text(before.replace(old, new))
                with self.subTest(old=old), self.assertRaises(ValueError):
                    reader.workflow_inventory(makefile=path)
        for args in (['--runtime-r', '/candidate'], ['--linux-ref', '/reference'], ['--owner-report', '/other']):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)
        with self.assertRaisesRegex(ValueError, 'Explicit'):
            runner.main(['--runtime-report', '/candidate', '--output', '/new'])

    def test_all_three_single_object_shapes_use_exact_complete_copy_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, parts, whole = Path(tmp), {}, []
            for index, role in enumerate(reader.ARGUMENTS.values()):
                source, loaded = root / f'original-{index}.o', root / f'loaded-{index}.o'
                source.write_bytes(b'unit object fixture; never executed: ' + bytes([index]))
                loaded.write_bytes(source.read_bytes())
                parts[role] = dict(native=dict(path=str(source), object_sha256=reader.identity(source)['sha256']))
                whole.append(dict(path=str(loaded), object_sha256=reader.identity(loaded)['sha256']))
            result = reader.bind_single_objects(parts, whole)
            self.assertEqual(set(result), set(reader.ARGUMENTS.values()))
            for role, row in result.items():
                self.assertEqual(row['original_report_role'], role)
                self.assertEqual(row['selector_shape'], 'single-native')
                self.assertEqual(row['objects'][0]['object_relation'], 'identical-object-copy')
                self.assertTrue(row['objects'][0]['full_object_bytes_equal'])
            with self.assertRaises(ValueError):
                reader.bind_single_objects(parts, whole + [whole[1]])
            Path(whole[1]['path']).write_bytes(b'changed complete object')
            with self.assertRaises(ValueError):
                reader.bind_single_objects(parts, whole)

    def test_scope_cannot_promote_saved_artifacts_into_execution_or_full_runtime(self):
        report = dict(schema=runner.SCHEMA, status='PASS', target=reader.TARGET, failed_launch=None,
            candidate_native_objects=102, full_linux_acceptance='HOLD', runtime_qualified=False,
            default_profile_changed=False, full_runtime_consumer_matrix_qualified=False, guest_credit_transferred=False,
            historical_reports_rewritten=False, validator_functions_replaced=False,
            full_semantic_replay_added_by_adapter=False, guest_executions=0, privileged_host_calls=0,
            new_linux_executions=0, new_hia_compiler_executions=0, full_original_cloexec_caller_completed=True,
            original_consumer_main_executed=True, completed_original_consumers=1, actual_native_caller_calls=734,
            saved_verification_scope='artifact/full-case-catalog/full-blob readback')
        runner.scope(report)
        for key, value in dict(runtime_qualified=True, new_linux_executions=1, guest_executions=1,
                full_semantic_replay_added_by_adapter=True, actual_native_caller_calls=733,
                completed_original_consumers=True, full_runtime_consumer_matrix_qualified=True,
                full_original_cloexec_caller_completed=False, failed_launch={'returncode': 1}).items():
            changed = dict(report, **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.scope(changed)

    def test_every_original_recorded_source_requires_a_complete_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / 'original', Path(tmp) / 'output'
            files = (reader.OBSERVER, 'tests/linux_reference/owned_cloexec_init.c')
            for name in files:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes())
                snapshot = out / 'inputs' / name
                snapshot.parent.mkdir(parents=True, exist_ok=True)
                snapshot.write_bytes(path.read_bytes())
            module = types.SimpleNamespace(ROOT=root, __file__=str(root / files[0]),
                native=types.SimpleNamespace(source_paths=lambda: []),
                providers=types.SimpleNamespace(source_paths=lambda: []),
                linux_reference=types.SimpleNamespace(SOURCE=root / files[1]))
            report = dict(source_inputs={name: reader.identity(root / name) for name in files})
            selection = dict(original_root=str(root), wrapper_source_inputs={})
            receipt = dict(source_inputs={})
            frozen = {row['path']: row for row in report['source_inputs'].values()}
            self.assertEqual(reader.original_sources(module, report, receipt, selection, out, frozen)['original_recorded_source_files'], 2)
            with self.assertRaisesRegex(ValueError, 'frozen'):
                reader.original_sources(module, report, receipt, selection, out, {})
            (out / 'inputs' / files[1]).write_bytes(b'changed snapshot')
            with self.assertRaisesRegex(ValueError, 'snapshot'):
                reader.original_sources(module, report, receipt, selection, out, frozen)
            (out / 'inputs' / files[1]).unlink()
            with self.assertRaises(FileNotFoundError):
                reader.original_sources(module, report, receipt, selection, out, frozen)


class CatalogControls(unittest.TestCase):
    """These are catalog fixtures, explicitly not observations of a subject."""
    @classmethod
    def setUpClass(cls):
        cls.saved = tempfile.TemporaryDirectory(prefix='cloexec-catalog-')
        cls.root = Path(cls.saved.name)
        controls = list(original.linux_reference.cases())
        control_receipt = put_json(cls.root / 'controls.json', controls)
        observed = [dict(index=index, step=step, observed=value)
            for index, case in enumerate(controls) for step, value in enumerate(original.linux_reference.expected_steps(case))]
        cls.reference = dict(controls=control_receipt, cases=222,
            campaigns={board: dict(status='PASS', rows=observed, calls=246) for board in ('host', 'pc', 'q35')})
        cls.cases = reader.catalog(original, cls.reference)

    @classmethod
    def tearDownClass(cls):
        cls.saved.cleanup()

    def setUp(self):
        self.saved_case = tempfile.TemporaryDirectory(prefix='cloexec-trace-')
        self.addCleanup(self.saved_case.cleanup)
        self.directory = Path(self.saved_case.name)
        self.rows, blobs = [], {}
        def root(data):
            return original.persist_root(self.directory, blobs, data)
        user, context = bytes(4096), bytes(122880)
        for case in self.cases:
            for step, command in enumerate(case['commands']):
                before = bytearray(160)
                struct.pack_into('<Q', before, 112, 16)
                entered = 'status' not in case
                controlled = 'controlled_status' in case
                owner = (case['controlled_status'] if controlled else 0) if entered else None
                result = (case['controlled_reply'] if owner == 0 else -5) if controlled else 0 if entered else None
                after = bytearray(before)
                if entered:
                    struct.pack_into('<Q', after, 112, result & reader.MASK)
                self.rows.append(dict(case=case, step=step, command=command, status='PASS',
                    structural_status=case.get('status', 0), result=result, owner_result=owner,
                    actual_return_u64=struct.unpack_from('<Q', after, 112)[0],
                    calls=[19] if controlled and entered else [], entered=entered, real_owner=entered and not controlled,
                    cloexec=command & 0xffffffff in (original.SET, original.CLEAR),
                    descriptor_flags_before=[0]*8, descriptor_flags_after=[0]*8,
                    full_root_bytes_compared=127136,
                    before_sha256=[root(bytes(before)), root(user), root(context)],
                    after_sha256=[root(bytes(after)), root(user), root(context)]))
        real = [row for row in self.rows if row['real_owner']]
        self.report = dict(complete_root_blobs=blobs, native_caller_calls=734, real_owner_calls=668,
            controlled_import_calls=26, successful_cloexec_calls=sum(row['cloexec'] and row['result'] == 0 for row in real),
            retained_fionread_calls=sum(row['command'] & 0xffffffff == original.AVAILABLE for row in real),
            ebadf_returns=0, enotty_returns=0, internal_eio_returns=0, full_root_bytes_compared=734*127136,
            root_blob_logical_bytes=sum(row['logical_bytes'] for row in blobs.values()),
            root_blob_compressed_bytes=sum(row['compressed']['bytes'] for row in blobs.values()))
        self.save_trace()

    def save_trace(self):
        path = self.directory / 'calls.jsonl.gz'
        path.write_bytes(gzip.compress(b''.join((json.dumps(row, sort_keys=True)+'\n').encode() for row in self.rows), mtime=0))
        self.report['trace'] = reader.identity(path)

    def check(self):
        return reader.trace_readback(original, self.reference, self.report, self.directory)

    def test_complete_ordered_catalog_and_all_blob_bytes_are_read_without_execution(self):
        with mock.patch('ctypes.CDLL', side_effect=AssertionError('No subject library load')), \
                mock.patch('subprocess.run', side_effect=AssertionError('No tool execution')):
            result = self.check()
        self.assertEqual((len(self.cases), result['ordered_calls']), (522, 734))
        self.assertEqual(result['shape_frame_stopped_refusal_calls'], 40)
        self.assertEqual(result['saved_guard_bytes'], 0)
        self.assertFalse(result['full_semantic_replay_added_by_adapter'])
        self.assertEqual(result['new_native_calls'], 0)

    def test_omitted_repeated_and_reordered_cases_fail_even_with_a_new_trace_receipt(self):
        original_rows = copy.deepcopy(self.rows)
        for mutation in ('missing', 'duplicate', 'reorder'):
            self.rows = copy.deepcopy(original_rows)
            if mutation == 'missing':
                self.rows.pop()
            elif mutation == 'duplicate':
                self.rows[-1] = copy.deepcopy(self.rows[0])
            else:
                self.rows[0], self.rows[1] = self.rows[1], self.rows[0]
            self.save_trace()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check()

    def test_full_width_command_step_and_row_scope_are_bound(self):
        before = copy.deepcopy(self.rows)
        for key, value in dict(command=self.rows[0]['command'] | 1 << 32, step=True,
                entered=False, real_owner=False, calls=[19], structural_status=1,
                full_root_bytes_compared=127135).items():
            self.rows = copy.deepcopy(before)
            self.rows[0][key] = value
            self.save_trace()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()

    def test_complete_root_corruption_and_resigned_compression_are_rejected(self):
        digest = self.rows[0]['before_sha256'][2]
        row = self.report['complete_root_blobs'][digest]
        path = Path(row['compressed']['path'])
        data = bytearray(gzip.decompress(path.read_bytes()))
        data[-1] = 1
        path.write_bytes(gzip.compress(data, mtime=0))
        row['compressed'] = reader.identity(path)
        with self.assertRaisesRegex(ValueError, 'decompressed'):
            self.check()

    def test_unreferenced_blob_wrong_root_role_and_context_record_are_rejected(self):
        before = copy.deepcopy(self.rows)
        self.rows[0]['after_sha256'][0], self.rows[0]['after_sha256'][1] = self.rows[0]['after_sha256'][1], self.rows[0]['after_sha256'][0]
        self.save_trace()
        with self.assertRaisesRegex(ValueError, 'extents'):
            self.check()
        self.rows = copy.deepcopy(before)
        self.rows[0]['descriptor_flags_after'][0] = 1
        self.save_trace()
        with self.assertRaisesRegex(ValueError, 'descriptor'):
            self.check()
        self.rows = before
        self.save_trace()
        original.persist_root(self.directory, self.report['complete_root_blobs'], b'x'*160)
        with self.assertRaisesRegex(ValueError, 'unreferenced'):
            self.check()

    def test_every_aggregate_counter_is_recomputed(self):
        for key in reader.COUNTERS:
            before = self.report[key]
            self.report[key] += 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'counters'):
                self.check()
            self.report[key] = before

    def test_terminal_success_logs_must_match_both_original_reports(self):
        observation = dict(original_stdout_summary={'status': 'PASS', 'native_caller_calls': 734},
            wrapper_stdout_summary={'schema': 'original-wrapper', 'status': 'PASS'})
        out, err = self.directory / 'stdout', self.directory / 'stderr'
        out.write_text(json.dumps(observation['original_stdout_summary'])+'\n'+json.dumps(observation['wrapper_stdout_summary'])+'\n')
        err.write_bytes(b'')
        launch = dict(stdout=reader.identity(out), stderr=reader.identity(err))
        reader.terminal_logs(launch, observation)
        out.write_text(json.dumps(observation['original_stdout_summary'])+'\n')
        launch['stdout'] = reader.identity(out)
        with self.assertRaisesRegex(ValueError, 'terminal output'):
            reader.terminal_logs(launch, observation)


@unittest.skipUnless(all(shutil.which(name) for name in ('as', 'objcopy', 'cc', 'ld')),
                     'Independent linked ELF controls require binutils and a C compiler')
class LinkedObjectControls(unittest.TestCase):
    """Tiny assembled ABI fixtures, never a HIA compiler or loaded subject."""
    @classmethod
    def setUpClass(cls):
        cls.saved = tempfile.TemporaryDirectory(prefix='cloexec-linked-')
        cls.directory = Path(cls.saved.name)
        root = cls.directory
        def run(argv):
            done = subprocess.run(list(map(str, argv)), capture_output=True, timeout=30)
            if done.returncode:
                raise AssertionError((argv, done.stderr))
            return done
        symbols = [(original.native.EXPORT, original.native.EXPORTS[original.native.EXPORT], 2),
                   *((name, specification, 1) for name, specification in original.native.IMPORTS.items())]
        source = '.text\n.local unit_anchor\nunit_anchor:\n'
        source += ''.join(f'.global {name}\n.type {name},@function\n' for name, _, _ in symbols)
        source += original.native.EXPORT + ':\n'
        source += ''.join(('call ' + name + '\n') * specification[3] for name, specification, kind in symbols if kind == 1)
        source += 'ret\n.size ' + original.native.EXPORT + ',.-' + original.native.EXPORT + '\n'
        source += '.section .hia.uabi,"",@progbits\n.balign 8\n.ascii "HIAUVW01"\n.quad 1,20,320\n'
        for index, (name, (parameters, result, effects, calls), kind) in enumerate(symbols):
            source += f'.quad {kind},{len(name)},{len(parameters)},{result},{effects}\n'
            source += '.quad ' + ','.join(map(str, parameters + [0]*(16-len(parameters)))) + '\n'
            source += f'.ascii "{name}"\n.zero {128-len(name)}\n.quad {index+2},{calls},4\n'
        source += '.section .note.GNU-stack,"",@progbits\n'
        (root / 'caller.S').write_text(source)
        run(['as', '--64', '-o', root / 'unstripped.o', root / 'caller.S'])
        run(['objcopy', '--remove-section=.data', '--remove-section=.bss', root / 'unstripped.o', root / 'caller.o'])
        original.contract.inspect_object((root / 'caller.o').read_bytes(), imports=original.native.IMPORTS, exports=original.native.EXPORTS)
        owners = []
        for symbol, stem in (('vfs_dupfd_syscalls', 'cloexec'), ('vfs_fionread_syscalls', 'fionread')):
            (root / (stem + '.S')).write_text(f'.text\n.global {symbol}\n.type {symbol},@function\n{symbol}:\nret\n'
                f'.size {symbol},.-{symbol}\n.section .note.GNU-stack,"",@progbits\n')
            run(['as', '--64', '-o', root / (stem + '.o'), root / (stem + '.S')])
            owners.append(root / (stem + '.o'))
        cls.parts = {role: dict(native=dict(path=str(path))) for role, path in
            zip(reader.ARGUMENTS.values(), (root / 'caller.o', *owners), strict=True)}
        cls.report = dict(tools={name: reader.identity(shutil.which(name)) for name in ('cc', 'ld')}, commands=[], linked_bindings=[])
        cls.report['tools']['python'] = reader.identity(sys.executable)
        for controlled in (False, True):
            name = 'controlled' if controlled else 'original-owners'
            c, obj, library = [root / (name + suffix) for suffix in ('.c', '.o', '.so')]
            c.write_bytes(reader.doubles_source(original, controlled))
            commands = [[cls.report['tools']['cc']['path'], '-O2', '-fPIC', '-fno-stack-protector', '-c', str(c), '-o', str(obj)],
                [cls.report['tools']['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library),
                 str(root / 'caller.o'), *([] if controlled else list(map(str, owners))), str(obj)]]
            for command in commands:
                done = run(command)
                number = len(cls.report['commands'])
                streams = {}
                for stream in ('stdout', 'stderr'):
                    path = root / f'command-{number}.{stream}'
                    path.write_bytes(getattr(done, stream))
                    streams[stream] = reader.identity(path)
                cls.report['commands'].append(dict(argv=command, returncode=done.returncode, **streams))
            cls.report['linked_bindings'].append(dict(library=reader.identity(library),
                caller_binding=original.contract.linked_binding((root / 'caller.o').read_bytes(), library,
                    imports=original.native.IMPORTS, exports=original.native.EXPORTS),
                owner_bindings=[] if controlled else original.providers.linked_object_bindings([path.read_bytes() for path in owners], library)))

    @classmethod
    def tearDownClass(cls):
        cls.saved.cleanup()

    def check(self, report=None):
        return reader.linked_readback(original, self.parts, report or self.report, self.directory)

    def test_caller_and_both_owners_are_read_without_library_loading(self):
        with mock.patch('ctypes.CDLL', side_effect=AssertionError('No subject load')), \
                mock.patch('subprocess.run', side_effect=AssertionError('No compilation during readback')):
            observed = self.check()
        self.assertEqual([len(row['owner_bindings']) for row in observed['libraries']], [2, 0])
        self.assertEqual(observed['new_library_loads'], 0)
        self.assertEqual(observed['new_compiler_executions'], 0)

    def test_resigned_linked_caller_owner_and_privilege_metadata_corruption_fails(self):
        path = self.directory / 'original-owners.so'
        before = path.read_bytes()
        parsed = original.contract.elf(before)
        text = parsed['sections']['.text']
        offsets = [text['offset'] + parsed['symbols'][name]['value'] - text['address']
                   for name in (original.native.EXPORT, 'vfs_dupfd_syscalls', 'vfs_fionread_syscalls')]
        offsets += [parsed['sections']['.hia.uabi']['offset'] + 32 + 40 + 8*3]
        try:
            for offset in offsets:
                changed = bytearray(before)
                changed[offset] ^= 1
                path.write_bytes(changed)
                report = copy.deepcopy(self.report)
                report['linked_bindings'][0]['library'] = reader.identity(path)
                with self.subTest(offset=offset), self.assertRaises((ValueError, AssertionError)):
                    self.check(report)
        finally:
            path.write_bytes(before)

    def test_c_double_changes_and_exact_compiler_linker_argument_changes_fail(self):
        path = self.directory / 'controlled.c'
        before = path.read_bytes()
        try:
            path.write_bytes(before.replace(b'observer(19,', b'observer(18,'))
            with self.assertRaisesRegex(ValueError, 'double source'):
                self.check()
        finally:
            path.write_bytes(before)
        for index in range(4):
            report = copy.deepcopy(self.report)
            report['commands'][index]['argv'].append('--unreviewed-option')
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'command'):
                self.check(report)


if __name__ == '__main__':
    unittest.main(verbosity=2)
