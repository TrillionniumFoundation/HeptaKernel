from __future__ import annotations

import ast
from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime consumer tests require assertions')

ROOT = Path(__file__).resolve().parents[1]
QUALIFIER = ROOT / 'tools/qualify_disk_init_descriptor_start.py'
SPEC = importlib.util.spec_from_file_location('runtime_consumer_qualifier', QUALIFIER)
consumer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(consumer)

LOADER_SCHEMA = 'heptakernel.disk-init-loader-alias-start-runtime-native-build.v1'
DISPATCH_SCHEMA = 'heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'
PROVIDER = 'native_disk_init_callback_finish'
EXPORT = 'native_disk_init_callback_dispatch'
WORKFLOWS = (
    'native-disk-init-activation-start.yml',
    'native-disk-init-callback-finish.yml',
    'native-disk-init-callback-observe.yml',
    'native-disk-init-descriptor-start.yml',
    'native-disk-init-device-prepare.yml',
    'native-disk-init-exit-publication.yml',
    'native-disk-init-fault-publication.yml',
    'native-disk-init-fault-stack.yml',
    'native-disk-init-import-prepare.yml',
    'native-disk-init-paging-activate.yml',
    'native-disk-init-stop-start.yml',
    'native-ext2-vfs-syscall.yml',
)


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
    return consumer.identity(path)


def set_field(mapping, path, value):
    for key in path[:-1]:
        mapping = mapping[key]
    mapping[path[-1]] = value


def python_blocks(source):
    lines = source.splitlines(keepends=True)
    blocks = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = re.search(r"<<\s*['\"]?([A-Z][A-Z0-9_]*)['\"]?\s*$", line) if 'python' in line else None
        index += 1
        if not match:
            continue
        marker = match.group(1)
        body = []
        while index < len(lines) and lines[index].strip() != marker:
            body.append(lines[index])
            index += 1
        if index == len(lines):
            raise AssertionError('Unterminated Python heredoc')
        blocks.append(textwrap.dedent(''.join(body)))
        index += 1
    return blocks


class RuntimeFixture:
    def __init__(self):
        self.directory = tempfile.TemporaryDirectory(prefix='runtime-consumer-')
        self.root = Path(self.directory.name).resolve()
        output = self.root / 'native'
        loader_output = output / 'loader-alias-start-runtime'
        timer_output = loader_output / 'timer-activate-runtime'
        syscall_output = timer_output / 'syscall-start-runtime'
        objects = syscall_output / 'objects'
        objects.mkdir(parents=True)
        self.rows = []
        for index in range(101):
            path = objects / f'object-{index:03d}.o'
            path.write_bytes(f'consumer fixture object {index}\n'.encode())
            self.rows.append(dict(path=str(path), object_sha256=consumer.identity(path)['sha256'],
                source_sha256=hashlib.sha256(f'source {index}'.encode()).hexdigest(),
                compiler_sha256='c' * 64, empty_PATH_identical_compiles=2))
        compilers = {'core': {'sha256': 'a' * 64}, 'disjoint': {'sha256': 'b' * 64}}
        qualifications = {'disjoint': {'profile': 'hepta.hia.program.disjoint.v1'}}
        finish = dict(schema='heptakernel.disk-init-callback-finish-native.v1',
            status='COMPILED', output=str(syscall_output / 'callback-finish'),
            caller=copy.deepcopy(self.rows[90]), compilers=compilers,
            compiler_qualification=qualifications)
        finish_receipt = write_json(Path(finish['output']) / 'report.json', finish)
        self.syscall = dict(schema='heptakernel.disk-init-syscall-start-runtime-native-build.v1',
            status='COMPILED', output=str(syscall_output), linked_object_count=98,
            object_paths=[row['path'] for row in self.rows[:98]],
            object_sha256=[row['object_sha256'] for row in self.rows[:98]],
            ordinary_graph_sizes=[2, 1, 1], compiler_identities=copy.deepcopy(compilers),
            toolchains=copy.deepcopy(qualifications), callback_finish=finish,
            callback_finish_report=finish_receipt)
        for key in ('syscall_start', 'import_prepare'):
            part = dict(status='COMPILED', output=str(syscall_output / key))
            self.syscall[key] = part
            self.syscall[key + '_report'] = write_json(Path(part['output']) / 'report.json', part)
        self.syscall['preserved_import_prepare_runtime_report'] = write_json(
            syscall_output / 'import-prepare-runtime/report.json', {'linked_object_count': 97})
        syscall_receipt = write_json(syscall_output / 'report.json', self.syscall)
        timer_part = dict(status='COMPILED', output=str(timer_output / 'timer-activate'),
            caller=copy.deepcopy(self.rows[98]))
        self.timer = copy.deepcopy(self.syscall)
        self.timer.update(schema='heptakernel.disk-init-timer-activate-runtime-native-build.v1',
            output=str(timer_output), linked_object_count=99, base_native_object_count=98,
            new_native_object_count=1, object_paths=[row['path'] for row in self.rows[:99]],
            object_sha256=[row['object_sha256'] for row in self.rows[:99]],
            timer_activate=timer_part,
            timer_activate_report=write_json(timer_output / 'timer-activate/report.json', timer_part),
            timer_activate_predecessor_storage='sha256-bound-json-report',
            preserved_syscall_start_runtime_report=syscall_receipt)
        self.timer['compiler_identities']['timercall'] = {'sha256': 'd' * 64}
        self.timer['toolchains']['timercall'] = {'profile': 'hepta.hia.program.timercall.v1'}
        timer_inputs = {key: self.timer[key] for key in ('object_paths', 'object_sha256')}
        self.timer['timercall_runtime_inputs_file'] = write_json(timer_output / 'timercall-inputs.json', timer_inputs)
        timer_digest = hashlib.sha256(json.dumps(timer_inputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        timer_receipt = write_json(timer_output / 'report.json', self.timer)
        loader_part = dict(status='COMPILED', output=str(loader_output / 'loader-alias-start'),
            caller=copy.deepcopy(self.rows[99]))
        self.loader = copy.deepcopy(self.timer)
        self.loader.update(schema=LOADER_SCHEMA, output=str(loader_output), linked_object_count=100,
            base_native_object_count=99, new_native_object_count=1,
            object_paths=[row['path'] for row in self.rows[:100]],
            object_sha256=[row['object_sha256'] for row in self.rows[:100]],
            new_object_paths=[self.rows[99]['path']], new_object_sha256=[self.rows[99]['object_sha256']],
            loader_alias_start=loader_part,
            loader_alias_start_report=write_json(loader_output / 'loader-alias-start/report.json', loader_part),
            loader_alias_start_predecessor_storage='sha256-bound-json-report',
            preserved_timer_activate_runtime_report=timer_receipt)
        self.loader_extension = dict(
            schema='heptakernel.disk-init-loader-alias-start-inventory-extension.v1',
            certified_prefix_count=99, current_inventory_count=100, appended_object_index=99,
            appended_object=consumer.identity(self.rows[99]['path']),
            appended_export='native_disk_init_loader_alias_retire_start',
            timercall_input_sha256=timer_digest,
            timercall_inventory_scope='authenticated-99-object-prefix',
            bootcall_inventory_scope='current-100-object-inventory',
            exact_prefix_order_and_digests_preserved=True, appended_bootcall_metadata_absent=True,
            appended_timercall_metadata_absent=True, appended_other_abi_metadata_absent=True,
            fixed_timercall_validator_unchanged=True, appended_external_imports=0,
            appended_relocations=0, ordinary_graphs_added=0, guest_executions=0,
            mixed_native_prelink_gate_claimed=False, runtime_qualified=False)
        self.loader['loader_alias_start_inventory_extension_file'] = write_json(
            loader_output / 'inventory-extension.json', self.loader_extension)
        loader_receipt = write_json(loader_output / 'report.json', self.loader)
        caller = copy.deepcopy(self.rows[100])
        graph_paths = [caller['path'], finish['caller']['path']]
        graph_digests = [caller['object_sha256'], finish['caller']['object_sha256']]
        self.part = dict(schema='heptakernel.disk-init-callback-dispatch-native.v1',
            status='COMPILED', output=str(output / 'callback-dispatch'), caller=caller,
            original_provider_build=copy.deepcopy(finish), original_provider_report=copy.deepcopy(finish_receipt),
            providers={PROVIDER: copy.deepcopy(finish['caller'])},
            compilers=copy.deepcopy(compilers), compiler_qualification=copy.deepcopy(qualifications),
            native_object_count=2, original_provider_count=1, provider_object_shared_without_recompilation=True,
            runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
            graph=dict(object_paths=graph_paths, object_sha256=graph_digests,
                prelink=dict(objects=2, records=3, relocations=1, object_capacity=24, code=0,
                    admitted_object_sha256=copy.deepcopy(graph_digests))))
        self.extension = dict(schema='heptakernel.disk-init-callback-dispatch-inventory-extension.v1',
            certified_prefix_count=100, current_inventory_count=101, appended_object_index=100,
            appended_object=consumer.identity(caller['path']), appended_export=EXPORT,
            timercall_input_sha256=timer_digest,
            timercall_inventory_scope='authenticated-99-object-prefix',
            bootcall_inventory_scope='current-101-object-inventory',
            exact_prefix_order_and_digests_preserved=True, appended_bootcall_metadata_absent=True,
            appended_timercall_metadata_absent=True, fixed_timercall_validator_unchanged=True,
            runtime_qualified=False, guest_executions=0)
        self.native = copy.deepcopy(self.loader)
        self.native.update(schema=DISPATCH_SCHEMA, output=str(output), linked_object_count=101,
            base_native_object_count=100, new_native_object_count=1,
            object_paths=[row['path'] for row in self.rows],
            object_sha256=[row['object_sha256'] for row in self.rows],
            new_object_paths=[caller['path']], new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=self.loader['ordinary_graph_sizes'] + [2],
            callback_dispatch_predecessor_storage='sha256-bound-json-report',
            preserved_loader_alias_start_runtime_report=loader_receipt, callback_dispatch=self.part,
            callback_dispatch_report=write_json(output / 'callback-dispatch/report.json', self.part),
            callback_dispatch_inventory_extension_file=write_json(output / 'inventory-extension.json', self.extension))
        self.component_module = ModuleType('disk_init_callback_dispatch_build_support')
        self.component_module.verify = Mock(return_value=self.part)
        self.dispatch_module = ModuleType('disk_init_callback_dispatch_runtime_build_support')
        self.dispatch_module.read_preserved_runtime = Mock(return_value=copy.deepcopy(self.loader))
        self.dispatch_module.inventory_extension = Mock(return_value=copy.deepcopy(self.extension))
        self.loader_module = ModuleType('disk_init_loader_alias_start_runtime_build_support')
        self.loader_module.EXPORT = self.loader_extension['appended_export']
        self.loader_module.read_preserved_runtime = Mock(return_value=copy.deepcopy(self.timer))
        self.loader_module.verify_component = Mock()
        self.loader_module.inventory_extension = Mock(return_value=copy.deepcopy(self.loader_extension))
        self.modules = patch.dict(sys.modules, {
            self.component_module.__name__: self.component_module,
            self.dispatch_module.__name__: self.dispatch_module,
            self.loader_module.__name__: self.loader_module,
        })
        self.built = self.runtime(self.native)

    def runtime(self, native):
        count = native['linked_object_count']
        executable = dict(total_native_object_count=count, base_native_object_count=count - 1,
            new_native_object_count=1,
            images=[dict(bits=bits, native=[{'path': path} for path in native['object_paths']]) for bits in (64, 32)],
            loader_alias_start_inventory_extension=copy.deepcopy(self.loader_extension),
            timercall_aggregate=dict(object_inventory_count=99, input_sha256=self.loader_extension['timercall_input_sha256']),
            bootcall_aggregate=dict(schema='heptakernel.disk-init-bootcall-runtime-aggregate.v1',
                metadata_bytes=2656, metadata_records=8, external_call_sites=5, contributing_objects=3,
                object_inventory_count=count))
        if count == 101:
            executable['callback_dispatch_inventory_extension'] = copy.deepcopy(self.extension)
        calls = {f'call-{index}': {'target_symbol': f'fixture_call_{index}'} for index in range(24)}
        calls['callback_finish'] = {'target_symbol': EXPORT if count == 101 else PROVIDER}
        return dict(status='BUILT', native=native, native_linked_object_count=count,
            native_call_binding=calls, closed_ordinary_graphs=list(native['ordinary_graph_sizes']),
            executable={'executable_binding': executable},
            callback_finish_stack_proof=dict(schema='heptakernel.disk-init-callback-dispatch-stack-proof.v1',
                status='PASS', callback_dispatch_transport_bound=True, original_finish_provider_shared=True),
            syscall_exit_stack_proof=dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v3',
                status='PASS', actual_dispatch_kind='hia-callback-dispatch-v1',
                expected_dispatch_kind='hia-callback-dispatch-v1', dispatch_transitive_bound_bytes=512,
                dispatch_peak_stack_bytes=744, component_bounds={'callback_dispatch': 744}))

    def seal_part(self):
        self.native['callback_dispatch_report'] = write_json(Path(self.part['output']) / 'report.json', self.part)

    def seal_extension(self):
        self.native['callback_dispatch_inventory_extension_file'] = write_json(
            Path(self.native['output']) / 'inventory-extension.json', self.extension)
        self.dispatch_module.inventory_extension.return_value = copy.deepcopy(self.extension)

    def __enter__(self):
        self.modules.start()
        return self

    def __exit__(self, *args):
        self.modules.stop()
        self.directory.cleanup()


class RuntimeConsumerTests(unittest.TestCase):
    def rejected(self, mutation, check=None):
        with RuntimeFixture() as fixture:
            mutation(fixture)
            if check is None:
                check = lambda f: consumer.check_runtime_consumer(f.built, expected_count=101)
            with self.assertRaises((AssertionError, KeyError, TypeError, ValueError, OSError)):
                check(fixture)

    def test_runtime101_accepts_one_dispatcher_and_original_provider(self):
        with RuntimeFixture() as fixture:
            before = copy.deepcopy(fixture.built)
            self.assertNotIn('original_runtime_build', fixture.native)
            self.assertNotIn('preserved_loader_alias_start_runtime_native', fixture.native)
            self.assertEqual(consumer.check_runtime_consumer(fixture.built, expected_count=101), 101)
            self.assertEqual(fixture.built, before)
            fixture.component_module.verify.assert_called_once_with(fixture.part)
            fixture.dispatch_module.read_preserved_runtime.assert_called_once_with(fixture.native)
            fixture.dispatch_module.inventory_extension.assert_called_once_with(fixture.native)
            fixture.loader_module.read_preserved_runtime.assert_called_once_with(fixture.loader)

    def test_runtime100_uses_the_unchanged_predecessor_path(self):
        with RuntimeFixture() as fixture:
            built = fixture.runtime(fixture.loader)
            del built['callback_finish_stack_proof']
            del built['syscall_exit_stack_proof']
            self.assertIs(consumer.check_loader_alias_start_predecessor(fixture.loader), fixture.loader)
            self.assertEqual(consumer.check_runtime_consumer(built, expected_count=100), 100)
            fixture.component_module.verify.assert_not_called()
            fixture.dispatch_module.read_preserved_runtime.assert_not_called()
            fixture.loader_module.read_preserved_runtime.assert_called_once_with(fixture.loader)
            with self.assertRaises(AssertionError):
                consumer.check_runtime_consumer(built, expected_count=101)

    def test_both_runtime_versions_reach_the_original_runtime98(self):
        with RuntimeFixture() as fixture:
            for current in (fixture.loader, fixture.native):
                with self.subTest(schema=current['schema']):
                    self.assertEqual(consumer.check_syscall_start_predecessor(current), fixture.syscall)

    def test_schema_status_and_inventory_counts_are_exact(self):
        mutations = (
            (('native', 'schema'), LOADER_SCHEMA),
            (('native', 'schema'), DISPATCH_SCHEMA.replace('.v1', '.v2')),
            (('native', 'status'), 'FAIL'), (('status',), 'FAIL'),
            (('native_linked_object_count',), 100), (('native_linked_object_count',), 101.0),
            (('native', 'linked_object_count'), 100), (('native', 'linked_object_count'), 101.0),
            (('native', 'base_native_object_count'), 99),
            (('native', 'new_native_object_count'), 2), (('native', 'new_native_object_count'), True),
            (('native', 'callback_dispatch_predecessor_storage'), 'embedded-json'),
        )
        for path, value in mutations:
            with self.subTest(path=path, value=value):
                self.rejected(lambda f: set_field(f.built, path, value))

    def test_missing_dispatch_keys_fail_closed(self):
        for key in ('callback_dispatch', 'callback_dispatch_report',
                    'preserved_loader_alias_start_runtime_report', 'callback_dispatch_predecessor_storage',
                    'callback_dispatch_inventory_extension_file', 'new_object_paths', 'new_object_sha256'):
            with self.subTest(key=key):
                self.rejected(lambda f: f.native.pop(key))

    def test_report_receipts_reject_wrong_hash_size_extra_fields_and_location(self):
        for key in ('callback_dispatch_report', 'preserved_loader_alias_start_runtime_report',
                    'callback_dispatch_inventory_extension_file'):
            for field, value in (('sha256', '0' * 64), ('bytes', 1), ('unbound', True)):
                with self.subTest(key=key, field=field):
                    self.rejected(lambda f: f.native[key].__setitem__(field, value))
            with self.subTest(key=key, field='path'):
                def relocate(f):
                    receipt = f.native[key]
                    target = f.root / 'relocated.json'
                    target.write_bytes(Path(receipt['path']).read_bytes())
                    f.native[key] = consumer.identity(target)
                self.rejected(relocate)

    def test_component_must_equal_its_authenticated_report(self):
        self.rejected(lambda f: f.part.__setitem__('status', 'FAIL'))

    def test_runtime101_rejects_inline_predecessors_even_when_the_report_matches(self):
        for key in ('original_runtime_build', 'preserved_loader_alias_start_runtime_native'):
            for form in ('null', 'empty', 'authenticated-report'):
                with self.subTest(key=key, form=form):
                    def change(f):
                        f.native[key] = None if form == 'null' else {} if form == 'empty' else copy.deepcopy(f.loader)
                    self.rejected(change)

    def test_predecessor_reader_must_return_the_exact_authenticated_report(self):
        for field, value in (('status', 'FAIL'), ('object_paths', []), ('object_sha256', []), ('unbound', True)):
            with self.subTest(field=field):
                def change(f):
                    f.dispatch_module.read_preserved_runtime.return_value[field] = value
                self.rejected(change)

    def test_predecessor_receipt_cannot_authenticate_the_wrong_runtime(self):
        for field, value in (('schema', DISPATCH_SCHEMA), ('linked_object_count', 99), ('linked_object_count', 100.0),
                             ('status', 'FAIL'), ('output', '/wrong-output'), ('object_paths', []), ('object_sha256', [])):
            with self.subTest(field=field):
                def change(f):
                    previous = consumer.authenticated(f.native['preserved_loader_alias_start_runtime_report'])
                    previous[field] = value
                    f.native['preserved_loader_alias_start_runtime_report'] = write_json(
                        f.native['preserved_loader_alias_start_runtime_report']['path'], previous)
                self.rejected(change)

    def test_prefix_order_hashes_lengths_and_appended_object_are_bound(self):
        def reorder(f):
            for key in ('object_paths', 'object_sha256'):
                f.native[key][0], f.native[key][1] = f.native[key][1], f.native[key][0]
        mutations = (
            reorder,
            lambda f: f.native['object_sha256'].__setitem__(0, '0' * 64),
            lambda f: f.native['object_paths'].pop(),
            lambda f: f.native['object_sha256'].pop(),
            lambda f: f.native['object_paths'].append(f.rows[90]['path']),
            lambda f: f.native.__setitem__('new_object_paths', [f.rows[90]['path']]),
            lambda f: f.native.__setitem__('new_object_sha256', [f.rows[90]['object_sha256']]),
            lambda f: Path(f.rows[90]['path']).write_bytes(b'changed original provider'),
            lambda f: Path(f.rows[100]['path']).write_bytes(b'changed dispatcher'),
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                self.rejected(mutation)

    def test_original_provider_row_and_report_are_shared_without_recompilation(self):
        def clone_provider(f):
            clone = f.root / 'recompiled-finish.o'
            clone.write_bytes(Path(f.rows[90]['path']).read_bytes())
            f.part['providers'][PROVIDER]['path'] = str(clone)
            f.seal_part()
        def clone_report(f):
            f.part['original_provider_report'] = write_json(f.root / 'recompiled-report.json', f.part['original_provider_build'])
            f.seal_part()
        self.rejected(clone_provider)
        self.rejected(clone_report)
        for path, value in (
            (('providers', PROVIDER, 'source_sha256'), '0' * 64),
            (('providers', 'extra_provider'), {}),
            (('original_provider_build', 'status'), 'FAIL'),
            (('provider_object_shared_without_recompilation',), False),
            (('provider_object_shared_without_recompilation',), 1),
            (('native_object_count',), 1), (('original_provider_count',), 2),
            (('original_provider_count',), True),
        ):
            with self.subTest(path=path, value=value):
                def change(f):
                    set_field(f.part, path, value)
                    f.seal_part()
                self.rejected(change)

    def test_provider_cannot_be_appended_again_as_the_dispatcher(self):
        def change(f):
            provider = copy.deepcopy(f.rows[90])
            f.part['caller'] = provider
            f.native['object_paths'][-1] = provider['path']
            f.native['object_sha256'][-1] = provider['object_sha256']
            f.native['new_object_paths'] = [provider['path']]
            f.native['new_object_sha256'] = [provider['object_sha256']]
            f.seal_part()
        self.rejected(change)

    def test_component_schema_counts_and_graph_order_are_exact(self):
        mutations = [
            (('schema',), 'heptakernel.disk-init-callback-finish-native.v1'),
            (('status',), 'FAIL'), (('output',), '/wrong-component'),
            (('graph', 'object_paths'), []), (('graph', 'object_sha256'), []),
            (('graph', 'prelink', 'admitted_object_sha256'), []),
        ]
        mutations.extend((('graph', 'prelink', key), value) for key, value in (
            ('objects', 3), ('records', 2), ('relocations', 0), ('object_capacity', 25),
            ('code', 1), ('code', False), ('relocations', True)))
        for path, value in mutations:
            with self.subTest(path=path, value=value):
                def change(f):
                    set_field(f.part, path, value)
                    f.native['callback_dispatch_report'] = write_json(
                        Path(f.native['output']) / 'callback-dispatch/report.json', f.part)
                self.rejected(change)
        def reverse_graph(f):
            f.part['graph']['object_paths'].reverse()
            f.part['graph']['object_sha256'].reverse()
            f.part['graph']['prelink']['admitted_object_sha256'].reverse()
            f.seal_part()
        self.rejected(reverse_graph)

    def test_compilers_toolchains_and_previous_component_receipts_are_preserved(self):
        for key in ('compiler_identities', 'toolchains', 'ordinary_graph_sizes',
                    'loader_alias_start_report', 'loader_alias_start', 'loader_alias_start_inventory_extension_file',
                    'preserved_timer_activate_runtime_report', 'timer_activate_report', 'timer_activate',
                    'preserved_syscall_start_runtime_report', 'syscall_start_report', 'syscall_start',
                    'callback_finish_report', 'callback_finish', 'timercall_runtime_inputs_file'):
            with self.subTest(key=key):
                self.rejected(lambda f: f.native.__setitem__(key, {}))
        for key in ('compilers', 'compiler_qualification'):
            with self.subTest(key=key):
                def change(f):
                    f.part[key] = {}
                    f.seal_part()
                self.rejected(change)

    def test_inventory_extension_keeps_the_fixed99_timercall_boundary(self):
        mutations = [
            ('schema', 'heptakernel.disk-init-loader-alias-start-inventory-extension.v1'),
            ('certified_prefix_count', 99), ('current_inventory_count', 100), ('appended_object_index', 99),
            ('appended_export', PROVIDER), ('appended_object', {}),
            ('timercall_inventory_scope', 'current-101-object-inventory'),
            ('bootcall_inventory_scope', 'current-100-object-inventory'),
            ('timercall_input_sha256', '0' * 64), ('runtime_qualified', True),
            ('guest_executions', 1), ('guest_executions', False),
        ]
        mutations.extend((key, False) for key in (
            'exact_prefix_order_and_digests_preserved', 'appended_bootcall_metadata_absent',
            'appended_timercall_metadata_absent', 'fixed_timercall_validator_unchanged'))
        for key, value in mutations:
            with self.subTest(key=key, value=value):
                def change(f):
                    f.extension[key] = value
                    f.seal_extension()
                self.rejected(change)

    def test_producer_verifiers_are_required_and_disagreements_fail_closed(self):
        for module, method in (('component_module', 'verify'), ('dispatch_module', 'read_preserved_runtime'),
                               ('dispatch_module', 'inventory_extension'), ('loader_module', 'verify_component'),
                               ('loader_module', 'read_preserved_runtime'), ('loader_module', 'inventory_extension')):
            with self.subTest(module=module, method=method):
                def refuse(f):
                    getattr(getattr(f, module), method).side_effect = AssertionError('producer rejected')
                self.rejected(refuse)
        self.rejected(lambda f: setattr(f.dispatch_module.read_preserved_runtime, 'return_value', {}))
        self.rejected(lambda f: setattr(f.dispatch_module.inventory_extension, 'return_value', {}))

    def test_executable_images_and_aggregate_counts_follow_runtime101(self):
        mutations = [
            (('total_native_object_count',), 100), (('base_native_object_count',), 99),
            (('new_native_object_count',), 2), (('new_native_object_count',), True),
            (('total_native_object_count',), 101.0),
            (('timercall_aggregate', 'object_inventory_count'), 101),
            (('timercall_aggregate', 'input_sha256'), '0' * 64),
            (('loader_alias_start_inventory_extension',), {}),
            (('callback_dispatch_inventory_extension',), {}),
        ]
        mutations.extend((('bootcall_aggregate', key), value) for key, value in (
            ('schema', 'unqualified'), ('metadata_bytes', 2657), ('metadata_records', 9),
            ('external_call_sites', 6), ('contributing_objects', 4), ('object_inventory_count', 100),
            ('object_inventory_count', 101.0)))
        for path, value in mutations:
            with self.subTest(path=path, value=value):
                self.rejected(lambda f: set_field(f.built['executable']['executable_binding'], path, value))
        self.rejected(lambda f: f.built['executable']['executable_binding']['images'].reverse())
        self.rejected(lambda f: f.built['executable']['executable_binding']['images'][0]['native'].pop())
        self.rejected(lambda f: f.built['executable']['executable_binding']['images'][1]['native'].append({}))

    def test_twentyfive_assembly_calls_include_exactly_one_dispatcher(self):
        self.rejected(lambda f: f.built['native_call_binding'].pop('call-0'))
        self.rejected(lambda f: f.built['native_call_binding'].__setitem__('extra', {'target_symbol': 'extra'}))
        self.rejected(lambda f: f.built['native_call_binding']['call-0'].__setitem__('target_symbol', EXPORT))
        self.rejected(lambda f: f.built['native_call_binding']['callback_finish'].__setitem__('target_symbol', PROVIDER))
        self.rejected(lambda f: f.built['native_call_binding']['call-0'].__setitem__('target_symbol', PROVIDER))

    def test_runtime101_requires_dispatch_stack_proof_schemas_and_bindings(self):
        for path, value in (
            (('callback_finish_stack_proof', 'schema'), 'heptakernel.disk-init-callback-finish-stack-proof.v1'),
            (('callback_finish_stack_proof', 'status'), 'FAIL'),
            (('callback_finish_stack_proof', 'callback_dispatch_transport_bound'), False),
            (('callback_finish_stack_proof', 'original_finish_provider_shared'), False),
            (('syscall_exit_stack_proof', 'schema'), 'heptakernel.disk-init-syscall-exit-stack-proof.v2'),
            (('syscall_exit_stack_proof', 'status'), 'FAIL'),
            (('syscall_exit_stack_proof', 'actual_dispatch_kind'), 'direct-finish'),
            (('syscall_exit_stack_proof', 'expected_dispatch_kind'), 'direct-finish'),
            (('syscall_exit_stack_proof', 'dispatch_peak_stack_bytes'), 512),
            (('syscall_exit_stack_proof', 'dispatch_transitive_bound_bytes'), 744),
            (('syscall_exit_stack_proof', 'component_bounds', 'callback_dispatch'), 512),
        ):
            with self.subTest(path=path):
                self.rejected(lambda f: set_field(f.built, path, value))

    def test_original_runtime100_predecessor_body_is_byte_preserved(self):
        source = QUALIFIER.read_text()
        tree = ast.parse(source)
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
            and node.name == 'check_timer_activate_predecessor')
        raw = ast.get_source_segment(source, function).encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            'a6d72634d9cc064a9df8e4f4beeafc94eebea86b9a7cd236a9f57a6a67151436')

    def test_runtime100_cannot_hide_dispatch_fields(self):
        with RuntimeFixture() as fixture:
            fixture.loader['callback_dispatch_report'] = fixture.native['callback_dispatch_report']
            with self.assertRaises(AssertionError):
                consumer.check_runtime_consumer(fixture.runtime(fixture.loader), expected_count=100)

    def test_runtime100_predecessor_checks_still_reject_changed_receipts(self):
        for key in ('preserved_timer_activate_runtime_report', 'loader_alias_start_report',
                    'loader_alias_start_inventory_extension_file'):
            with self.subTest(key=key):
                def change(f):
                    f.loader[key]['sha256'] = '0' * 64
                self.rejected(change, lambda f: consumer.check_runtime_consumer(f.runtime(f.loader), expected_count=100))

    def test_cli_refuses_optimized_assertions_and_unsupported_counts(self):
        optimized = subprocess.run([sys.executable, '-I', '-S', '-B', '-O', str(QUALIFIER), '--help'],
            capture_output=True, text=True, timeout=10)
        self.assertNotEqual(optimized.returncode, 0)
        self.assertIn('requires assertions', optimized.stderr)
        invalid = subprocess.run([sys.executable, '-I', '-S', '-B', str(QUALIFIER),
            '--runtime-inventory-only', '--runtime-report', str(QUALIFIER), '--expected-native-objects', '102'],
            capture_output=True, text=True, timeout=10)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn('invalid choice', invalid.stderr)

    def test_cli_selects_the_exact_report_schema_without_a_forced_upgrade(self):
        with RuntimeFixture() as fixture:
            for native in (fixture.loader, fixture.native):
                with self.subTest(schema=native['schema']):
                    receipt = write_json(fixture.root / 'runtime-report.json', fixture.runtime(native))
                    output = io.StringIO()
                    arguments = [str(QUALIFIER), '--runtime-inventory-only', '--runtime-report', receipt['path']]
                    with patch.object(sys, 'argv', arguments), redirect_stdout(output):
                        consumer.check_runtime_consumer_main()
                    result = json.loads(output.getvalue())
                    self.assertEqual(result, dict(status='PASS', native_objects=native['linked_object_count'],
                        assembly_call_sites=25, runtime=receipt, runtime_qualified=False, guest_executions=0))

    def test_all_twelve_workflows_run_the_consumer_and_retain_evidence(self):
        available = {path.name for path in (ROOT / '.github/workflows').glob('*.yml')}
        self.assertTrue(set(WORKFLOWS) <= available, set(WORKFLOWS) - available)
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                source = (ROOT / '.github/workflows' / name).read_text()
                self.assertEqual(source.count('--runtime-inventory-only --runtime-report '), 1)
                self.assertEqual(source.count('run: python3 -I -S -B tests/test_runtime_callback_dispatch_consumers.py'), 1)
                for path in ('tools/qualify_disk_init_descriptor_start.py', 'tests/test_runtime_callback_dispatch_consumers.py',
                             'tests/disk_init_callback_dispatch_build_support.py', 'tests/disk_init_callback_dispatch_runtime_build_support.py',
                             'src/disk_init_callback_dispatch.hepta', 'compatibility/disk-init-callback-dispatch-abi.json',
                             'tools/check_disk_init_callback_dispatch_stack.py', 'arch/x86_64/disk_init_callback_dispatch_boot.S'):
                    self.assertIn('            ' + path + '\n', source)
                self.assertIn('      - arch/x86_64/disk_init_callback_dispatch_boot.S\n', source)
                expected_cancel = 'true' if name == 'native-disk-init-fault-stack.yml' else 'false'
                self.assertEqual(re.search(r'cancel-in-progress: (\w+)', source).group(1), expected_cancel)

    def test_all_sixteen_inline_python_consumers_compile(self):
        total = 0
        for name in WORKFLOWS:
            blocks = python_blocks((ROOT / '.github/workflows' / name).read_text())
            self.assertTrue(blocks, name)
            for index, source in enumerate(blocks):
                with self.subTest(workflow=name, block=index):
                    compile(source, name + ':' + str(index), 'exec')
            total += len(blocks)
        self.assertEqual(total, 16)

    def test_inline_runtime_counts_are_selected_only_by_exact_schema(self):
        selectors = 0
        for name in WORKFLOWS:
            for source in python_blocks((ROOT / '.github/workflows' / name).read_text()):
                tree = ast.parse(source)
                for node in tree.body:
                    if not isinstance(node, ast.Assign) or not any(
                            isinstance(target, ast.Name) and target.id == 'runtime_count' for target in node.targets):
                        continue
                    with self.subTest(workflow=name):
                        self.assertIsInstance(node.value, ast.Subscript)
                        self.assertEqual(ast.literal_eval(node.value.value), {LOADER_SCHEMA: 100, DISPATCH_SCHEMA: 101})
                        self.assertEqual(ast.unparse(node.value.slice), "built['native']['schema']")
                    selectors += 1
        self.assertEqual(selectors, 9)


CURRENT_GUEST_CONSUMERS = (
    'anon_runtime', 'exec_fetch_runtime', 'ioctl_cloexec_runtime',
    'large_directories',
    'mprotect_faults', 'mprotect_runtime', 'owned_fionread_runtime',
    'owned_fstat_runtime', 'owned_iovec_runtime', 'owned_open_runtime',
    'owned_pio_runtime', 'owned_piov2_runtime', 'owned_piov_runtime',
    'owned_stat_runtime', 'pmm_runtime', 'usercopy_runtime',
)


class CampaignCountInventoryTests(unittest.TestCase):
    """Check synthetic receipt counts, without claiming native or guest calls."""

    SCOPES = ('descriptor-start', 'device-prepare', 'import-prepare')

    def manifest(self, scope):
        return json.loads((ROOT / 'compatibility' /
            f'disk-init-{scope}-ci-counts.json').read_bytes())

    def built(self, count):
        schema = LOADER_SCHEMA if count == 100 else DISPATCH_SCHEMA
        return dict(status='BUILT', native_linked_object_count=count,
            native_call_binding={str(index): {} for index in range(25)},
            native=dict(status='COMPILED', schema=schema, linked_object_count=count,
                object_paths=[f'object-{index}' for index in range(count)],
                object_sha256=[f'{index:064x}' for index in range(count)]))

    def reports(self, expected, count):
        reports = {name: dict(report=copy.deepcopy(fields))
                   for name, fields in expected['campaigns'].items()}
        reports['binding']['report']['current_runtime_native_object_count'] = count
        return reports

    def test_published_manifests_preserve_component_and_execution_counts(self):
        # Values from the original three campaigns do not grow when the
        # containing runtime adds its callback dispatcher object.
        fixed = {
            'descriptor-start': (95, 94, 119, 902, 384),
            'device-prepare': (96, 95, 18, 429, 256),
            'import-prepare': (97, 96, 18, 616, 128),
        }
        for scope, values in fixed.items():
            with self.subTest(scope=scope):
                expected = self.manifest(scope)
                self.assertEqual(expected['schema'], f'heptakernel.{scope}-ci-counts.v2')
                campaigns = expected['campaigns']
                binding = campaigns['binding']
                self.assertEqual((binding['native_object_count'],
                    binding['preserved_predecessor_objects'], binding['rejected_controls'],
                    campaigns['host']['total_native_coordinator_calls'],
                    campaigns['transport']['native_entries']), values)
                self.assertEqual(binding['current_runtime_native_object_count'],
                    {LOADER_SCHEMA: 100, DISPATCH_SCHEMA: 101})

    def test_all_three_campaigns_accept_each_exact_containing_runtime(self):
        for scope in self.SCOPES:
            for count in (100, 101):
                with self.subTest(scope=scope, count=count):
                    expected = self.manifest(scope)
                    consumer.check_count_inventory(expected, self.reports(expected, count),
                        scope=scope, built=self.built(count))

    def test_current101_no_longer_inherits_the_runtime100_count(self):
        for scope in self.SCOPES:
            expected = self.manifest(scope)
            for built_count, report_count in ((101, 100), (100, 101), (101, 102)):
                with self.subTest(scope=scope, built=built_count, report=report_count):
                    with self.assertRaises(AssertionError):
                        consumer.check_count_inventory(expected,
                            self.reports(expected, report_count), scope=scope,
                            built=self.built(built_count))

    def test_version2_requires_a_build_and_a_complete_exact_schema_mapping(self):
        expected = self.manifest('descriptor-start')
        reports = self.reports(expected, 101)
        with self.assertRaises(AssertionError):
            consumer.check_count_inventory(expected, reports)
        invalid = (100, 101, [100, 101], {DISPATCH_SCHEMA: 101},
            {LOADER_SCHEMA: 101, DISPATCH_SCHEMA: 100},
            {LOADER_SCHEMA: 100, DISPATCH_SCHEMA: 101.0},
            {LOADER_SCHEMA: 100, DISPATCH_SCHEMA: 101, 'unknown': 102})
        for counts in invalid:
            with self.subTest(counts=counts):
                changed = copy.deepcopy(expected)
                changed['campaigns']['binding']['current_runtime_native_object_count'] = counts
                with self.assertRaises(AssertionError):
                    consumer.check_count_inventory(changed, reports, built=self.built(101))

    def test_build_schema_status_inventory_lengths_and_counts_are_bound(self):
        expected = self.manifest('descriptor-start')
        reports = self.reports(expected, 101)
        mutations = (
            (('status',), 'PASS'), (('native', 'status'), 'BUILT'),
            (('native', 'schema'), LOADER_SCHEMA),
            (('native', 'schema'), 'unknown'),
            (('native_linked_object_count',), 100),
            (('native_linked_object_count',), 101.0),
            (('native', 'linked_object_count'), 100),
            (('native', 'linked_object_count'), 101.0),
            (('native', 'object_paths'), ['object'] * 100),
            (('native', 'object_sha256'), ['0' * 64] * 100),
            (('native_call_binding',), {str(index): {} for index in range(24)}),
        )
        for path, value in mutations:
            with self.subTest(path=path, value=value):
                built = self.built(101)
                set_field(built, path, value)
                with self.assertRaises((AssertionError, KeyError)):
                    consumer.check_count_inventory(expected, reports, built=built)

    def test_each_fixed_count_remains_mandatory(self):
        for scope in self.SCOPES:
            expected = self.manifest(scope)
            for name, fields in expected['campaigns'].items():
                for key, value in fields.items():
                    if isinstance(value, dict):
                        continue
                    with self.subTest(scope=scope, campaign=name, field=key):
                        reports = self.reports(expected, 101)
                        reports[name]['report'][key] = value + 1
                        with self.assertRaises(AssertionError):
                            consumer.check_count_inventory(expected, reports,
                                scope=scope, built=self.built(101))

    def test_reported_counts_require_integers_including_zero(self):
        expected = self.manifest('descriptor-start')
        for key, value in (('guest_executions', False),
                ('current_runtime_native_object_count', 101.0)):
            with self.subTest(key=key, value=value):
                reports = self.reports(expected, 101)
                reports['binding']['report'][key] = value
                with self.assertRaises(AssertionError):
                    consumer.check_count_inventory(expected, reports, built=self.built(101))

    def test_legacy_version1_keeps_its_exact_runtime100_boundary(self):
        for scope in self.SCOPES:
            with self.subTest(scope=scope):
                expected = self.manifest(scope)
                expected['schema'] = f'heptakernel.{scope}-ci-counts.v1'
                expected['campaigns']['binding']['current_runtime_native_object_count'] = 100
                consumer.check_count_inventory(expected, self.reports(expected, 100), scope=scope)
                consumer.check_count_inventory(expected, self.reports(expected, 100),
                    scope=scope, built=self.built(100))
                for report_count in (100, 101):
                    with self.assertRaises(AssertionError):
                        consumer.check_count_inventory(expected, self.reports(expected, report_count),
                            scope=scope, built=self.built(101))

    def test_unknown_or_cross_campaign_manifest_schema_is_rejected(self):
        expected = self.manifest('descriptor-start')
        for schema in ('heptakernel.descriptor-start-ci-counts.v3',
                'heptakernel.device-prepare-ci-counts.v2'):
            with self.subTest(schema=schema):
                changed = copy.deepcopy(expected)
                changed['schema'] = schema
                with self.assertRaises(AssertionError):
                    consumer.check_count_inventory(changed, self.reports(expected, 101),
                        built=self.built(101))


class GuestOutputBoundary(Exception):
    """The real main reached output creation; no guest work has started."""
    def __init__(self, local_values):
        super().__init__('current guest consumer reached output creation')
        self.local_values = local_values


class CurrentGuestConsumerMainTests(unittest.TestCase):
    def load_consumer(self, name):
        path = ROOT / 'tests' / ('test_disk_init_' + name + '.py')
        spec = importlib.util.spec_from_file_location('current_guest_consumer_' + name, path)
        module = importlib.util.module_from_spec(spec)
        with patch.object(sys, 'path', [str(ROOT / 'tests'), str(ROOT / 'tools'), *sys.path]):
            spec.loader.exec_module(module)
        return module

    def verified_fixture(self, module, count):
        """A verified-result fixture covering the existing pre-output contracts."""
        imports = (
            ('vfs_dupfd_syscalls', [6, 7, 7], 3),
            ('vfs_fionread_syscalls', [6, 7, 7], 3),
            ('native_vfs_fstat', [6, 7, 6], 1),
            ('vfs_read_stage', [6, 7, 7], 1),
            ('native_vfs_write_commit', [7, 7, 7], 1),
            ('vfs_open_syscalls', [6, 7, 7], 3),
            ('native_vfs_legacy_open', [7, 7, 7], 3),
            ('native_vfs_open_packet', [6, 6, 7], 3),
            ('native_vfs_newfstatat', [6, 7, 6], 1),
        )
        records = [dict(kind=1, name=name, parameters=parameters, result=result,
                        effects=14, register_words=6) for name, parameters, result in imports]
        symbols = ('native_disk_init_usercopy_frame', 'native_disk_init_usercopy',
                   'native_vfs_fstat', 'vfs_pread_stage', 'vfs_pio_commit',
                   'vfs_pio_preflight', 'native_vfs_open_packet', 'native_vfs_newfstatat')
        first, window = getattr(module, 'VA', 0), getattr(module, 'WINDOW', 0)
        return dict(status='BUILT', runtime_qualified=False, native_linked_object_count=count,
            native=dict(linked_object_count=count,
                preserved_vm_runtime_native=dict(linked_object_count=64),
                vm_frame=dict(exports=['native_disk_init_vm_frame'],
                              binding=dict(contract=dict(vm_numbers=[9, 10, 11]))),
                usercopy_frame=dict(native=dict(contract=dict(records=records)),
                    binding=dict(contract=dict(owned_ioctl_commands=[0x541b, 0x5450, 0x5451],
                        descriptor_cloexec=dict(provider='vfs_dupfd_syscalls', argument_pointer_ignored=True),
                        vectored_syscalls=[19, 20, 295, 296, 327, 328])))),
            native_anonymous_binding=True, anonymous_virtual_window=[first, first + window],
            stop_report_owned_by_hia=True, stop_formatting_in_assembly=False,
            owned_ioctl_syscalls=[16], owned_fionread_contract=dict(
                complete_admission_before_any_user_write=True,
                provider_unsupported_command_errno=-95, unsupported_command_errno=-25),
            owned_usercopy_sequential_vectored_syscalls=[19, 20],
            owned_usercopy_positional_vectored_syscalls=[295, 296],
            owned_usercopy_rwf_vectored_syscalls=[327, 328],
            owned_usercopy_outer_context_bytes=122880, owned_usercopy_open_syscalls=[2, 257],
            native_pmm_binding=True, native_memory_start_binding=dict(
                native_export='native_disk_init_memory_start', root_bytes=[16384, 61504, 32],
                status_bits=64, native_closed_graph_objects=5, assembly_pmm_claim_calls=0),
            physical_binding=dict(symbols={name: {} for name in symbols}),
            executable=dict(image={}), image_frozen_monotonic_ns=1, artifact_manifest={})

    def invoke_to_output(self, module, count):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory(prefix='runtime-current-main-') as directory:
            root = Path(directory).resolve()
            output, runtime_report = root / 'output', root / 'verified-runtime.json'
            reference = root / 'linux-reference.json'
            reference.write_text(json.dumps(dict(
                schema='heptakernel.linux-owned-cloexec-reference.v1', status='PASS')))
            replacements = dict(output=output, runtime_report=runtime_report,
                qemu=root / 'qemu', qemu_binary=root / 'qemu-binary',
                linux_reference_report=reference)
            def parsed(parser, *args, **kwargs):
                values = {action.dest: replacements.get(action.dest, action.default)
                          for action in parser._actions if action.dest != 'help'}
                return module.argparse.Namespace(**values)
            original_mkdir = Path.mkdir
            def stop_at_output(path, *args, **kwargs):
                if path.resolve() == output:
                    raise GuestOutputBoundary(dict(sys._getframe(1).f_locals))
                return original_mkdir(path, *args, **kwargs)
            with ExitStack() as stack:
                verified = stack.enter_context(patch.object(
                    module.support.runtime, 'verify_runtime',
                    return_value=self.verified_fixture(module, count)))
                stack.enter_context(patch.object(module.argparse.ArgumentParser, 'parse_args', parsed))
                stack.enter_context(patch.object(Path, 'mkdir', stop_at_output))
                external = stack.enter_context(patch.object(
                    subprocess, 'Popen', side_effect=AssertionError('unexpected external execution')))
                if hasattr(module, 'linux_reference'):
                    stack.enter_context(patch.object(module.linux_reference, 'verify_saved',
                        return_value={'status': 'PASS', 'fixture_only': True}))
                try:
                    module.main()
                finally:
                    verified.assert_called_once_with(runtime_report)
                    external.assert_not_called()

    def test_current_guest_mains_accept_runtime101_before_output(self):
        for name in CURRENT_GUEST_CONSUMERS:
            with self.subTest(consumer=name):
                with self.assertRaises(GuestOutputBoundary):
                    self.invoke_to_output(self.load_consumer(name), 101)

    def test_current_guest_mains_refuse_runtime100_and102_before_output(self):
        for name in CURRENT_GUEST_CONSUMERS:
            module = self.load_consumer(name)
            for count in (100, 102):
                with self.subTest(consumer=name, count=count):
                    with self.assertRaises(AssertionError):
                        self.invoke_to_output(module, count)

    def test_cloexec_receipt_uses_the_verified_current_count(self):
        module = self.load_consumer('ioctl_cloexec_runtime')
        with self.assertRaises(GuestOutputBoundary) as observed:
            self.invoke_to_output(module, 101)
        # Evaluate the real report expression against the real main's locals at
        # the boundary, including its deliberate pruning of the built record.
        source = Path(module.__file__).read_text()
        main = next(node for node in ast.parse(source).body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        values = [keyword.value for node in ast.walk(main)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and isinstance(node.func.value, ast.Name) and node.func.value.id == 'report'
                  and node.func.attr == 'update'
                  for keyword in node.keywords if keyword.arg == 'native_object_count']
        self.assertEqual(len(values), 1)
        value = eval(compile(ast.Expression(values[0]), module.__file__, 'eval'),
                     module.__dict__, observed.exception.local_values)
        self.assertEqual(value, 101)

    def test_large_directory_late_reread_failure_marks_report_failed(self):
        """A late refusal revokes publication; both cases are mocked, with no subprocess."""
        from contextlib import ExitStack
        module = self.load_consumer('large_directories')
        with tempfile.TemporaryDirectory(prefix='large-directory-late-refusal-') as directory:
            root = Path(directory).resolve()
            output, runtime_report = root / 'output', root / 'runtime-report.json'
            args = module.argparse.Namespace(output=output, runtime_report=runtime_report,
                qemu=root / 'qemu', qemu_binary=root / 'qemu-binary', fixture_only=False)
            built = self.verified_fixture(module, 101)
            case = dict(status='PASS', guest_boots=1,
                        observations=dict(actual_syscalls=66, completed_returns=66))
            with ExitStack() as stack:
                verified = stack.enter_context(patch.object(module.support.runtime, 'verify_runtime', return_value=built))
                stack.enter_context(patch.object(module.argparse.ArgumentParser, 'parse_args', return_value=args))
                stack.enter_context(patch.object(module, 'source_paths', return_value=[]))
                stack.enter_context(patch.object(module, 'executable', side_effect=lambda name: root / name))
                stack.enter_context(patch.object(module.base, 'executable', side_effect=lambda name: root / name))
                stack.enter_context(patch.object(module.support, 'identity', side_effect=lambda path:
                    dict(path=str(path), bytes=0, sha256=module.QEMU_SHA256)))
                stack.enter_context(patch.object(module, 'command', return_value=b'QEMU emulator version 10.0.13\n'))
                cases = stack.enter_context(patch.object(module, 'run_case', side_effect=lambda *args: copy.deepcopy(case)))
                stack.enter_context(patch.object(module, 'artifact_manifest', return_value={}))
                reread = stack.enter_context(patch.object(module, 'verify_sources_and_tools',
                    side_effect=[None, RuntimeError('injected final source reread failure')]))
                stack.enter_context(patch.object(module.original, 'verify_inputs'))
                external = stack.enter_context(patch.object(subprocess, 'Popen',
                    side_effect=AssertionError('unexpected external execution')))
                with self.assertRaisesRegex(RuntimeError, 'injected final source reread failure'):
                    module.main()
                verified.assert_called_once_with(runtime_report)
                self.assertEqual(cases.call_count, 2)
                self.assertEqual(reread.call_count, 2)
                external.assert_not_called()
            saved = json.loads((output / 'report.json').read_bytes())
            self.assertEqual(saved['status'], 'FAIL')
            self.assertFalse(saved['default_large_directory_qualified'])
            self.assertFalse(saved['all_sources_tools_runtime_and_disks_reread'])
            self.assertEqual((saved['guest_boots'], saved['actual_syscalls'], saved['completed_returns']), (2, 132, 132))
            self.assertIn('injected final source reread failure', saved['error'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
