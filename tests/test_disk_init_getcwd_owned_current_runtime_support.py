#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic input-boundary tests; no native proof, compiler or guest is run."""
from __future__ import annotations
import argparse
import ast
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_current_runtime_support as subject


def image_pair(directory):
    """Only a schema/layout fixture; never presented as qualified native output."""
    directory = Path(directory)
    symbols = dict(__kernel_start=0x100000, __kernel_end=0x500000,
        system_context=0x200000, system_context_end=0x21e000,
        frame_bridge_context=0x210040, frame_bridge_context_end=0x2135d0,
        bridge_context=0x210040, bridge_context_end=0x213520,
        saved=0x213520, adapter_request=0x2135a0, process_state=0x2135b0,
        user_first=0x600000, user_second=0x601000, user_context=0x310000,
        user_context_end=0x3100c0, initial_frame=0x310020, idt=0x300000,
        descriptor_state=0x301068, descriptor_state_reserved=0x3104b0,
        startup=0x305000, startup_end=0x305058, load_reply=0x305000,
        stack_request=0x305020, stack_receipt=0x305048,
        boot_stack=0x400000, boot_top=0x410000,
        syscall_stack=0x420000, syscall_top=0x460000)
    symbols[subject.EXPORT] = 0x180000
    physical = dict(symbols=symbols)
    boot = dict(required_stack_bytes=65056)
    syscall = dict(required_stack_bytes=184048)
    paths = {}
    for name in ('linked', 'image'):
        path = directory / (name + '.bin')
        path.write_bytes(('synthetic-' + name).encode())
        paths[name] = subject.file_identity(path)
    image = dict(schema=subject.current.SCHEMA, status='LINKED',
        linked_object_count=102, preserved_object_count=101, appended_object_count=1,
        static_proofs=dict(physical_binding=physical, boot_stack=boot, syscall_stack=syscall),
        executable_binding=dict(images=[dict(native=[{} for _ in range(102)]) for _ in range(2)]),
        **paths)
    calls = {str(i): {} for i in range(24)}
    calls['bridge'] = dict(target_symbol=subject.EXPORT, target=symbols[subject.EXPORT])
    proof = dict(schema=subject.transport.SCHEMA, status='PASS',
        complete_current_image_verified=True, all_sources_and_inputs_reread=True,
        source_inputs={},
        proof=dict(original_transport_bindings=29, retained_original_functions=26,
            derived_functions=3, observer_calls=25, all_four_stack_proofs_recomputed=True,
            original_101_object_gate_required=True, complete_current_image_verification_required=True,
            original_globals_mutated=False, physical_binding=physical,
            bindings=dict(native_call_binding=calls,
                native_callback_observe_binding=dict(next_native_export=subject.EXPORT),
                native_anonymous_binding=dict(frame_export=subject.EXPORT)),
            boot_stack=boot, syscall_stack=syscall, fault_stack={}, callback_stack={}))
    image_path = directory / 'image-report.json'
    image_path.write_text(json.dumps(image))
    proof['image_report'] = subject.file_identity(image_path)
    proof_path = directory / 'transport-report.json'
    proof_path.write_text(json.dumps(proof))
    return image, proof, image_path, proof_path


def launch_fixture(directory, case, readonly):
    directory = Path(directory)
    image = dict(path=str(directory / 'image.elf'), bytes=7, sha256='a' * 64)
    fixture = dict(image=str(directory / 'disk' / 'ext2.img'))
    wrapper = str(directory / 'run-qemu')
    module = directory / 'module.bin' if case.get('module_bytes') else None
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    argv = [wrapper, '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
        '-m', str(case['ram_mib']) + 'M', '-nodefaults', '-no-user-config', '-display', 'none',
        '-serial', 'none', '-no-reboot', '-kernel', image['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': readonly, 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': readonly, 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(directory / 'debug.log'), '-device',
        'isa-debugcon,iobase=0xe9,chardev=debug', '-chardev', 'socket,id=qmp,fd=5', '-mon',
        'chardev=qmp,mode=control', '-d', 'int', '-D', str(directory / 'hardware.log')]
    if module is not None:
        argv += ['-initrd', str(module)]
    positive = case['kind'] == 'positive'
    machine = dict(command=argv, readonly_media=readonly, image=image, returncode=0, timeout_seconds=180,
        stopped_reason='user-owned-pause-loop' if positive else 'runtime-fail-stop',
        live_user_observed_at_cpl3=positive)
    return machine, wrapper, image, fixture, module


def journal_fixture(directory):
    """A saved parser specimen with zeroed files; this never starts a VM."""
    directory = Path(directory)
    case = subject.case_matrix()[-2]
    symbols = dict(__kernel_start=0x5dd000, __kernel_end=0x5de000)
    names = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10',
             'r11', 'r12', 'r13', 'r14', 'r15', 'rip', 'cr0', 'cr2', 'cr3', 'cr4', 'efer',
             'rfl', 'cs', 'ss', 'ds', 'es', 'fs', 'gs')
    cpu_text = ' '.join(name.upper() + '=0' for name in names)
    cpu_text += '\r\nCPL=0 HLT=1 SMM=0\r\nIDT= 0 0\r\nGDT= 0 0\r\nTR= 0 0 0 0\r\n'
    pic_text = 'synthetic PIC snapshot\r\n'
    (directory / 'cpu-registers.txt').write_bytes(cpu_text.encode())
    (directory / 'pic-registers.txt').write_bytes(pic_text.encode())
    machine = dict(started_monotonic_ns=1, finished_monotonic_ns=1000,
        cpu_registers_snapshot=subject.file_identity(directory / 'cpu-registers.txt'),
        pic_registers_snapshot=subject.file_identity(directory / 'pic-registers.txt'),
        cpu=subject.support.cpu_registers(cpu_text),
        user_memory_dump_prediction=dict(physical_pages=None, bytes=0,
            from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False),
        dumps={})
    geometry = {'low-memory': (0, 1048576), 'kernel-memory': (0x5dd000, 4096),
        'extra-metadata': (0x5de000, 4096), 'dma-reservation': (0x5df000, 0xb000),
        'context-reservation': (0x5ef000, 0x2000), 'snapshot-left-page': (0x7ff000, 4096)}
    for name, (address, size) in geometry.items():
        path = directory / (name + '.bin')
        path.write_bytes(bytes(size))
        machine['dumps'][name] = dict(address=address, bytes=size,
            file=subject.file_identity(path), monitor_response='')
    records = [dict(kind='greeting', monotonic_ns=2, value={'QMP': {}})]
    commands = [('qmp_capabilities', None, {}), ('stop', None, {}),
        ('human-monitor-command', {'command-line': 'info registers'}, cpu_text),
        ('query-status', None, {'running': False}),
        ('human-monitor-command', {'command-line': 'info pic'}, pic_text)]
    for row in machine['dumps'].values():
        commands.append(('human-monitor-command', {'command-line':
            f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'}, ''))
    commands.append(('quit', None, {}))
    for index, (command, arguments, answer) in enumerate(commands, 1):
        request = dict(execute=command, id=index)
        if arguments is not None:
            request['arguments'] = arguments
        records.append(dict(kind='request', monotonic_ns=2 * index + 1, value=request))
        records.append(dict(kind='response', monotonic_ns=2 * index + 2,
                            value={'id': index, 'return': answer}))
    path = directory / 'qmp.jsonl'
    path.write_text(''.join(json.dumps(row) + '\n' for row in records))
    return case, machine, dict(physical_binding=dict(symbols=symbols)), records


class CurrentRuntimeInputs(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_original_case_matrix_is_exact(self):
        raw = (subject.ROOT / 'tests/test_disk_init_runtime.py').read_bytes()
        main = next(node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == 'main')
        body = next(node for node in main.body if isinstance(node, ast.Try)).body
        start = next(index for index, node in enumerate(body)
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == 'cases')
        selected = ast.Module(body=copy.deepcopy(body[start:start + 3]), type_ignores=[])
        self.assertIsInstance(selected.body[1], ast.For)
        self.assertIsInstance(selected.body[2], ast.AugAssign)
        namespace = {'__builtins__': {'dict': dict}}
        exec(compile(ast.fix_missing_locations(selected), '<pinned case matrix>', 'exec'), namespace)
        self.assertEqual(namespace['cases'], subject.case_matrix())
        self.assertEqual(len(subject.case_matrix()), 12)

    def test_oracles_are_unmodified_and_have_no_getcwd_stimulus(self):
        binding = subject.oracle_binding()
        self.assertEqual(binding['ordinary_cycle_syscalls'], 22)
        self.assertEqual(binding['owned_getcwd_syscalls'], 0)
        self.assertIs(subject.original_cases.support, subject.support)
        self.assertIs(subject.original_cases.run_case.__globals__['support'], subject.support)
        self.assertEqual(binding['sources']['tests/disk_init_runtime_support.py']['sha256'],
                         subject.PINS['tests/disk_init_runtime_support.py'])
        changed = dict(subject.PINS)
        changed['tests/disk_init_runtime_support.py'] = '0' * 64
        with mock.patch.object(subject, 'PINS', changed), self.assertRaises(ValueError):
            subject.oracle_binding()

    def test_explicit_view_has_no_legacy_report_envelope(self):
        image, proof, _, _ = image_pair(self.root)
        view = subject.observer_view(image, proof)
        self.assertEqual(view['schema'], subject.VIEW_SCHEMA)
        self.assertEqual(view['native_object_count'], 102)
        self.assertFalse(view['legacy_runtime_report'])
        for field in ('native', 'runtime_qualified', 'status'):
            self.assertNotIn(field, view)

    def test_all_current_layout_relations_are_enforced(self):
        image, proof, _, _ = image_pair(self.root)
        baseline = subject.observer_view(image, proof)
        for left, right, delta in baseline['layout_relations']:
            with self.subTest(relation=(left, right, delta)):
                changed_image, changed_proof = copy.deepcopy((image, proof))
                changed_image['static_proofs']['physical_binding']['symbols'][left] += 8
                with self.assertRaises(ValueError):
                    subject.observer_view(changed_image, changed_proof)
        changed_image, changed_proof = copy.deepcopy((image, proof))
        changed_image['static_proofs']['physical_binding']['symbols']['descriptor_state_reserved'] += 48
        with self.assertRaises(ValueError):
            subject.observer_view(changed_image, changed_proof)

    def test_old_schema_counts_and_bridge_are_rejected(self):
        image, proof, _, _ = image_pair(self.root)
        changes = [
            lambda i, p: i.update(schema='heptakernel.disk-init-runtime-build.v1'),
            lambda i, p: i.update(linked_object_count=101),
            lambda i, p: i.update(linked_object_count=True),
            lambda i, p: p.update(complete_current_image_verified=False),
            lambda i, p: p['proof'].update(original_transport_bindings=28),
            lambda i, p: p['proof'].update(all_four_stack_proofs_recomputed=False),
            lambda i, p: p['proof']['bindings']['native_call_binding']['bridge'].update(
                target_symbol='native_disk_init_usercopy_frame'),
            lambda i, p: p['proof']['bindings']['native_call_binding']['bridge'].update(target=0),
            lambda i, p: p['proof']['bindings']['native_callback_observe_binding'].update(
                next_native_export='native_disk_init_usercopy_frame'),
            lambda i, p: p['proof']['bindings']['native_anonymous_binding'].update(
                frame_export='native_disk_init_usercopy_frame'),
            lambda i, p: i['executable_binding']['images'][1]['native'].pop(),
        ]
        for number, change in enumerate(changes):
            with self.subTest(control=number):
                a, b = copy.deepcopy((image, proof)); change(a, b)
                with self.assertRaises(ValueError):
                    subject.observer_view(a, b)

    def test_complete_transport_preflight_is_required_and_bound(self):
        image, proof, image_path, proof_path = image_pair(self.root)
        proof_receipt = subject.file_identity(proof_path)
        with mock.patch.object(subject, '_verify_transport', return_value=(proof, proof_receipt)) as gate:
            result = subject.prerequisites(image_path, proof_path)
        gate.assert_called_once_with(proof_path)
        self.assertEqual(result['image_report'], proof['image_report'])
        foreign = copy.deepcopy(proof); foreign['image_report']['path'] = str(self.root / 'foreign.json')
        with mock.patch.object(subject, '_verify_transport', return_value=(foreign, proof_receipt)):
            with self.assertRaises(ValueError):
                subject.prerequisites(image_path, proof_path)
        old = dict(image, schema='heptakernel.disk-init-runtime-build.v1')
        image_path.write_text(json.dumps(old))
        with mock.patch.object(subject, '_verify_transport') as gate, self.assertRaises(ValueError):
            subject.prerequisites(image_path, proof_path)
        gate.assert_not_called()

    def test_input_bytes_changed_during_preflight_are_rejected(self):
        image, proof, image_path, proof_path = image_pair(self.root)
        proof_receipt = subject.file_identity(proof_path)
        original = image_path.read_bytes()
        changed = original.replace(b'"LINKED"', b'"LINKXX"')
        self.assertEqual(len(original), len(changed))
        def gate(_):
            image_path.write_bytes(changed)
            return proof, proof_receipt
        with mock.patch.object(subject, '_verify_transport', side_effect=gate):
            with self.assertRaisesRegex(ValueError, 'changed during complete preflight'):
                subject.prerequisites(image_path, proof_path)

    def test_source_snapshots_keep_exact_inventory_and_bytes(self):
        image, proof, image_path, proof_path = image_pair(self.root)
        source = self.root / 'synthetic-source.py'; source.write_bytes(b'first source')
        sources = {'synthetic-source.py': subject.file_identity(source)}
        output = self.root / 'qualification'; snapshots = output / 'inputs'; snapshots.mkdir(parents=True)
        (snapshots / 'source').mkdir()
        (snapshots / 'source' / 'synthetic-source.py').write_bytes(source.read_bytes())
        (snapshots / 'image-report.json').write_bytes(image_path.read_bytes())
        (snapshots / 'transport-report.json').write_bytes(proof_path.read_bytes())
        report = dict(output=str(output), image_report=subject.file_identity(image_path),
            transport_report=subject.file_identity(proof_path), observer_view=subject.observer_view(image, proof),
            oracle_binding=subject.oracle_binding(), source_inputs=sources)
        with mock.patch.object(subject, 'source_records', return_value=sources):
            subject.check_inputs(report)
            source.write_bytes(b'other source')
            with self.assertRaises(ValueError):
                subject.check_inputs(report)
            source.write_bytes(b'first source')
            (snapshots / 'source' / 'synthetic-source.py').write_bytes(b'other source')
            with self.assertRaises(ValueError):
                subject.check_inputs(report)
            (snapshots / 'source' / 'synthetic-source.py').write_bytes(b'first source')
            (snapshots / 'source' / 'unrecorded.py').write_bytes(b'extra')
            with self.assertRaises(ValueError):
                subject.check_inputs(report)

    def test_original_program_metadata_uses_its_three_field_receipt(self):
        case = subject.case_matrix()[0]
        output = self.root / case['name']; (output / 'program').mkdir(parents=True); (output / 'disk').mkdir()
        program_path = output / 'program' / 'init.elf'; program_path.write_bytes(b'synthetic program')
        program = dict(subject.file_identity(program_path), actual_syscall_goal=66,
            plan=subject.support.stimulus('a'), created_monotonic_ns=2, frozen_monotonic_ns=1,
            variant='a', bad_magic=False, full_stat_records_observed=False, elf_kind=2)
        disk = output / 'disk' / 'ext2.img'; disk.write_bytes(b'synthetic disk')
        fixture = dict(image=str(disk), program=program, image_sha256=subject.sha(disk.read_bytes()),
                       block_size=1024, missing_second=False)
        machine = dict(started_monotonic_ns=3, stopped_monotonic_ns=4, finished_monotonic_ns=5)
        observations = dict(actual_syscalls=66, completed_returns=66, native_fixed_layout_refused=False)
        image = dict(path='/synthetic/current102.elf', bytes=1, sha256='a' * 64)
        result = dict(status='PASS', case=case, runtime_image=image, fixture=fixture, program=program,
            machine=machine, observations=observations, module=None,
            created_after_runtime_and_observer_freeze=True, disk_unchanged=True,
            external_qmp_quit=True, guest_exit_service_used=False,
            disk_before_sha256=fixture['image_sha256'], disk_after_sha256=fixture['image_sha256'],
            backing_disk_bytes_compared=len(disk.read_bytes()))
        for path, value in ((output / 'program' / 'program.json', program),
                            (output / 'disk' / 'runtime-fixture.json', fixture),
                            (output / 'machine.json', machine), (output / 'observations.json', observations)):
            subject.write_json(path, value)
        report = dict(all_inputs_frozen_monotonic_ns=1, tools=dict(qemu=dict(path='/not/executed')),
                      readonly_media=False)
        view = dict(executable=dict(image=image))
        # Test only metadata/receipt readback. Launcher and journal are independently
        # tested above; no old validator or oracle is replaced.
        with mock.patch.object(subject, 'launch_binding', return_value={}), \
             mock.patch.object(subject, 'journal_binding', return_value={}):
            bound = subject.check_case(output, case, result, report, view, replay=False)
            self.assertFalse(bound['original_oracle_replayed'])
            program_path.write_bytes(b'Synthetic program')
            with self.assertRaises(ValueError):
                subject.check_case(output, case, result, report, view, replay=False)

    def test_exact_launch_all_cases_and_readonly_modes(self):
        for case in subject.case_matrix():
            for readonly in (False, True):
                with self.subTest(case=case['name'], readonly=readonly):
                    machine, wrapper, image, fixture, module = launch_fixture(self.root, case, readonly)
                    result = subject.launch_binding(self.root, case, machine, wrapper, image, fixture, readonly, module)
                    self.assertEqual(result['readonly_media'], readonly)
                    self.assertTrue(result['complete_actual_argv_bound'])

    def test_launch_cross_case_kernel_wrapper_and_mode_changes_reject(self):
        case = subject.case_matrix()[0]
        machine, wrapper, image, fixture, module = launch_fixture(self.root, case, False)
        changes = [
            lambda m: m['command'].__setitem__(0, '/foreign/run-qemu'),
            lambda m: m['command'].__setitem__(m['command'].index('-kernel') + 1, '/foreign/image.elf'),
            lambda m: m['command'].__setitem__(m['command'].index('-machine') + 1, 'q35'),
            lambda m: m['command'].__setitem__(m['command'].index('-smp') + 1, '2'),
            lambda m: m['command'].extend(['-device', 'isa-debug-exit']),
            lambda m: m.update(readonly_media=True),
            lambda m: m.update(returncode=True),
            lambda m: m.update(stopped_reason='runtime-fail-stop'),
            lambda m: m['command'].__setitem__(m['command'].index('-blockdev') + 1,
                m['command'][m['command'].index('-blockdev') + 1].replace('"read-only": false', '"read-only": true')),
            lambda m: m['command'].extend(['-chardev', 'socket,id=qmp,fd=8']),
        ]
        for index, change in enumerate(changes):
            with self.subTest(control=index):
                altered = copy.deepcopy(machine); change(altered)
                with self.assertRaises(ValueError):
                    subject.launch_binding(self.root, case, altered, wrapper, image, fixture, False, module)

    def test_complete_readonly_qmp_dump_binding(self):
        case, machine, view, records = journal_fixture(self.root)
        bound = subject.journal_binding(self.root, case, machine, view)
        self.assertEqual(bound['dump_requests'], 6)
        self.assertEqual(bound['guest_memory_or_register_writes'], 0)
        self.assertTrue(bound['complete_dump_request_response_binding'])
        mutations = [
            lambda rows: rows[5]['value']['arguments'].update({'command-line': 'set $rax=1'}),
            lambda rows: rows[1]['value'].update(execute='quit'),
            lambda rows: rows[2]['value'].update(id=2),
            lambda rows: rows[12]['value'].update({'return': 'different dump response'}),
            lambda rows: rows[11]['value']['arguments'].update({'command-line':
                rows[11]['value']['arguments']['command-line'].replace('0x0 ', '0x1000 ')}),
            lambda rows: rows.pop(),
        ]
        for index, mutation in enumerate(mutations):
            with self.subTest(control=index):
                altered = copy.deepcopy(records); mutation(altered)
                (self.root / 'qmp.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in altered))
                with self.assertRaises((ValueError, KeyError)):
                    subject.journal_binding(self.root, case, machine, view)

    def test_complete_totals_require_each_case_not_only_aggregate(self):
        results = []
        for case in subject.case_matrix():
            count = (66 if case['variant'] == 'a' else 88) if case['kind'] == 'positive' else 0
            results.append(dict(case=case, status='PASS', observations=dict(actual_syscalls=count,
                completed_returns=count, native_fixed_layout_refused=case['kind'] == 'bad-layout')))
        totals = subject.totals(results)
        self.assertEqual((totals['boots'], totals['actual_syscalls'], totals['completed_returns']), (12, 308, 308))
        changed = copy.deepcopy(results)
        changed[0]['observations']['actual_syscalls'] -= 1
        changed[1]['observations']['actual_syscalls'] += 1
        with self.assertRaises(ValueError):
            subject.totals(changed)
        with self.assertRaises(ValueError):
            subject.totals(results[:-1])
        changed = copy.deepcopy(results); changed[2]['observations']['completed_returns'] = False
        with self.assertRaises(ValueError):
            subject.totals(changed)

    def test_artifact_inventory_rejects_changed_added_and_linked_files(self):
        (self.root / 'case').mkdir()
        (self.root / 'case' / 'report.json').write_bytes(b'case report')
        (self.root / 'report.json').write_bytes(b'outer report')
        rows = subject.artifacts(self.root)
        self.assertEqual(set(rows), {'case/report.json'})
        subject.write_json(self.root / 'artifact-manifest.json', rows)
        report = dict(output=str(self.root), artifact_manifest=subject.file_identity(self.root / 'artifact-manifest.json'))
        subject.check_manifest(report)
        (self.root / 'case' / 'report.json').write_bytes(b'Case report')
        with self.assertRaises(ValueError):
            subject.check_manifest(report)
        (self.root / 'case' / 'report.json').write_bytes(b'case report')
        (self.root / 'unrecorded').write_bytes(b'extra')
        with self.assertRaises(ValueError):
            subject.check_manifest(report)
        (self.root / 'unrecorded').unlink()
        (self.root / 'linked').symlink_to(self.root / 'case' / 'report.json')
        with self.assertRaises(ValueError):
            subject.artifacts(self.root)

    def test_failure_is_preserved_before_any_guest(self):
        output = self.root / 'failed-attempt'
        args = argparse.Namespace(output=output, readonly_media=False,
                                  image_report=self.root / 'image.json', transport_report=self.root / 'proof.json')
        with mock.patch.object(subject, 'prerequisites', side_effect=ValueError('synthetic preflight refusal')):
            with self.assertRaisesRegex(ValueError, 'synthetic preflight refusal'):
                subject.run(args)
        report = subject.read_json((output / 'report.json').read_bytes())
        self.assertEqual(report['status'], 'FAIL')
        self.assertFalse(report['fixed_disk_init_guest_qualified'])
        self.assertEqual(report['results'], [])

    def test_saved_mode_rejects_wrong_schema_and_execution_arguments(self):
        path = self.root / 'report.json'
        path.write_text(json.dumps(dict(schema='heptakernel.disk-init-runtime-qualification.v1', status='PASS')))
        with self.assertRaises(ValueError):
            subject.verify_saved(path)
        with self.assertRaises(ValueError):
            subject.main(['--verify-only', str(path), '--qemu', '/not/executed'])


if __name__ == '__main__':
    unittest.main()
