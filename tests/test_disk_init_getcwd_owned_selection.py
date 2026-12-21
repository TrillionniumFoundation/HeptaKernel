"""Synthetic ELF/parser tests with mocked provenance, never native qualification."""
from __future__ import annotations

from contextlib import ExitStack
import copy
import ctypes
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_selection_support as support
from test_disk_init_getcwd_owned_provider_binding import ORDINARY_IMPORTS, encoded_object


binding = support.provider_binding


class OwnedSelectionTests(unittest.TestCase):
    """Keep real object parsers, seals and selection; mock compiler provenance only."""

    @classmethod
    def setUpClass(cls):
        cls.transfer_binding = binding.transfer_owner.binding()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='owned-selection-synthetic-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.execution_guards = []
        for module, name in ((subprocess, 'Popen'), (ctypes, 'CDLL'), (ctypes, 'PyDLL'),
            (support.runtime_owner, 'build'), (support.runtime_owner, 'link_native'),
            (support.original_owner, 'build'), (binding.candidate_owner, 'build'),
            (binding.candidate_owner, 'compile_source'), (binding.ordinary_owner, 'build'),
            (binding.transfer_owner, 'build'), (binding.vm_owner, 'build'),
            (support.runtime_owner, 'verify_build'), (support.runtime_owner.frame_owner, 'verify')):
            self.execution_guards.append(self.patches.enter_context(mock.patch.object(module, name,
                side_effect=AssertionError('Selection must not execute, build or validate the old caller'))))
        self.common_source = self.save('source.hepta', b'x')
        sources = {str(self.common_source): binding.identity(self.common_source)}
        caller_raw = encoded_object(binding.candidate_owner.EXPORTS, binding.candidate_owner.IMPORTS, contract=4)
        caller_path = self.save('owned-caller.o', caller_raw)
        self.candidate = dict(status='COMPILED', source_inputs=copy.deepcopy(sources),
            binding=dict(source=binding.identity(binding.candidate_owner.SOURCE),
                         abi=binding.identity(binding.candidate_owner.ABI)),
            compile=dict(object=binding.identity(caller_path),
                         contract=binding.candidate_owner.inspect_object(caller_raw)))
        ordinary_paths, ordinary_hashes = [], []
        for name in binding.ordinary_owner.EXPORTS:
            exports = {name: (*binding.ordinary_owner.EXPECTED[name], 0)}
            imports = {target: (*binding.ordinary_owner.EXPECTED[target], 1)
                       for target in ORDINARY_IMPORTS.get(name, ())}
            raw = encoded_object(exports, imports)
            path = self.save(name + '.o', raw)
            ordinary_paths.append(str(path))
            ordinary_hashes.append(support.digest(raw))
        newfstatat_source = binding.ordinary_owner.PATH_METADATA['newfstatat']
        newfstatat_path = ordinary_paths[list(binding.ordinary_owner.EXPORTS).index('native_vfs_newfstatat')]
        self.save('newfstatat.hepta', newfstatat_source.read_bytes())
        self.ordinary = dict(status='COMPILED', source_inputs=copy.deepcopy(sources),
            graph=dict(object_paths=ordinary_paths, object_sha256=ordinary_hashes),
            toolchains={'views': {'fixture': 'synthetic qualification, not native evidence'}},
            path_metadata=dict(output=str(self.root), original_sources={'newfstatat': binding.identity(newfstatat_source)},
                objects={'newfstatat': dict(path=newfstatat_path,
                    source_sha256=support.digest(newfstatat_source.read_bytes()),
                    object_sha256=binding.identity(newfstatat_path)['sha256'])}))
        vm_raw = encoded_object(binding.vm_owner.EXPORTS, binding.vm_owner.IMPORTS, contract=3)
        vm_path = self.save('vm-frame.o', vm_raw)
        self.vm_frame = dict(status='COMPILED', source_inputs=copy.deepcopy(sources),
            native=dict(path=str(vm_path), object_sha256=support.digest(vm_raw),
                contract=binding.vm_owner.contract.inspect_object(vm_raw,
                    imports=binding.vm_owner.IMPORTS, exports=binding.vm_owner.EXPORTS)))
        copy_raw = encoded_object({'f0': ([], 1, 30, 0)}, {}, contract=None)
        named_raw = encoded_object({binding.transfer_owner.EXPORT: ([], 1, 30, 0)}, {}, contract=None)
        copy_path = self.save('copy-original.o', copy_raw)
        transfer_path = self.save('copy-renamed.o', named_raw)
        self.transfer = dict(status='COMPILED', source_inputs=copy.deepcopy(sources),
            binding=copy.deepcopy(self.transfer_binding), standalone_object_count=1,
            object_paths=[str(transfer_path)], object_sha256=[support.digest(named_raw)],
            standalone={'usercopy_transfer': dict(native=binding.identity(copy_path),
                native_binding=binding.transfer_owner.standalone.disk.native_binding(
                    copy_raw, named_raw, binding.transfer_owner.EXPORT))})
        retained_paths, retained_hashes = [], []
        for name in sorted(support.runtime_owner.SHARED_EXPORTS):
            provider_path = self.ordinary_path(name)
            raw = provider_path.read_bytes()
            retained_paths.append(str(self.save('retained-' + name + '.o', raw)))
            retained_hashes.append(support.digest(raw))
        retained_paths.append(str(vm_path))
        retained_hashes.append(support.digest(vm_raw))
        for index in range(53):
            raw = encoded_object({'synthetic_vm_' + str(index): ([], 1, 0, 0)}, {}, contract=None)
            retained_paths.append(str(self.save('vm-' + str(index) + '.o', raw)))
            retained_hashes.append(support.digest(raw))
        self.original = dict(status='COMPILED', source_inputs=copy.deepcopy(sources),
            linked_object_count=64, vm_caller_object_count=1,
            object_paths=retained_paths, object_sha256=retained_hashes,
            toolchains=copy.deepcopy(self.ordinary['toolchains']), vm_frame=self.vm_frame)
        self.verifiers = {'original': self.patches.enter_context(
            mock.patch.object(support.original_owner, 'verify_build'))}
        for name, module in (('candidate', binding.candidate_owner), ('ordinary', binding.ordinary_owner),
                             ('vm_frame', binding.vm_owner), ('transfer', binding.transfer_owner)):
            self.verifiers[name] = self.patches.enter_context(mock.patch.object(module, 'verify'))
        self.actual_candidate_identity = binding._candidate_identity
        self.candidate_pin = self.patches.enter_context(mock.patch.object(binding, '_candidate_identity',
            side_effect=lambda report: dict(source=report['binding']['source'], abi=report['binding']['abi'],
                                           object=report['compile']['object'])))
        self.paths = {name: self.root / (name + '.json') for name in support.REPORT_NAMES}
        self.write_reports()

    def save(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        return path

    def write_reports(self):
        self.paths['vm_frame'].write_bytes(support._json_bytes(self.vm_frame))
        self.original['vm_frame_report'] = binding.identity(self.paths['vm_frame'])
        for name in support.REPORT_NAMES[:4]:
            self.paths[name].write_bytes(support._json_bytes(getattr(self, name)))

    def ordinary_path(self, name):
        return Path(self.ordinary['graph']['object_paths'][list(binding.ordinary_owner.EXPORTS).index(name)])

    def select(self, vm_frame_report=None):
        return support.inspect_reports(*(self.paths[name] for name in support.REPORT_NAMES[:4]),
                                       vm_frame_report=vm_frame_report)

    def add_real_boolean_claims(self):
        """Boolean-path projection of fresh candidate/VM/provider reports.

        Retain the fixture's synthetic ELF/provenance status. These are the
        complete nested boolean ``*_count`` paths observed in those reports,
        not permission to treat real integer counts as booleans.
        """
        self.original['schema'] = 'heptakernel.disk-init-vm-runtime-native-build.v1'
        self.ordinary['schema'] = 'heptakernel.disk-init-usercopy-providers-build.v1'
        self.candidate['schema'] = 'heptakernel.disk-init-getcwd-owned-frame-native-build.v1'
        paths = {
            'candidate': (
                'binding.contract.getcwd.caller_capacity_never_used_as_transfer_count',
                'binding.contract.predecessor.all_contract_fields_retained.positional_vectored.negative_offset_rejected_for_zero_count',
                'binding.predecessor.contract.positional_vectored.negative_offset_rejected_for_zero_count',
            ),
            'original': (
                'anon_coordinator.base_pmm.graph.prelink.selected_by_object_count',
                'anon_coordinator.models.graph.prelink.selected_by_object_count',
                'anon_coordinator.ownership.graph.prelink.selected_by_object_count',
                'base_runtime_native.boot_graph.prelink.selected_by_object_count',
                'base_runtime_native.boot_policy.graph.prelink.selected_by_object_count',
                'base_runtime_native.boot_policy.paging_binding.contract.user_memory_claim.each_arena_index_below_arena_count',
                'base_runtime_native.frame_bridge.graph.prelink.selected_by_object_count',
                'base_runtime_native.init_pages.graph.prelink.selected_by_object_count',
                'base_runtime_native.init_stack.graph.prelink.selected_by_object_count',
                'base_runtime_native.ordinary_graph.prelink.selected_by_object_count',
                'base_runtime_native.pmm.graph.prelink.selected_by_object_count',
                'base_runtime_native.pmm_graph.prelink.selected_by_object_count',
                'base_runtime_native.user_memory_claim.base_pmm.graph.prelink.selected_by_object_count',
                'base_runtime_native.user_memory_claim.graph.prelink.selected_by_object_count',
                'boot_graph.prelink.selected_by_object_count',
                'boot_policy.graph.prelink.selected_by_object_count',
                'boot_policy.paging_binding.contract.user_memory_claim.each_arena_index_below_arena_count',
                'frame_bridge.graph.prelink.selected_by_object_count',
                'init_pages.graph.prelink.selected_by_object_count',
                'init_stack.graph.prelink.selected_by_object_count',
                'ordinary_graph.prelink.selected_by_object_count',
                'pmm.graph.prelink.selected_by_object_count',
                'pmm_graph.prelink.selected_by_object_count',
                'user_memory_claim.base_pmm.graph.prelink.selected_by_object_count',
                'user_memory_claim.graph.prelink.selected_by_object_count',
            ),
            'ordinary': (
                'graph.prelink.selected_by_object_count',
                'planner.base_ownership.graph.prelink.selected_by_object_count',
                'planner.binding.contract.request.vfs_preflight_already_admitted_count',
                'planner.graph.prelink.selected_by_object_count',
                'vfs.prelink.selected_by_object_count',
                'vfs.read.prelink.selected_by_object_count',
                'vfs.write.prelink.selected_by_object_count',
                'vfs.write.source_binding.zero_prefix_sparse_hole_semantics.cursor_advances_only_after_positive_written_count',
            ),
        }
        locations = []
        for report_name, names in paths.items():
            for name in names:
                parts = name.split('.')
                parent = getattr(self, report_name)
                for part in parts[:-1]:
                    parent = parent.setdefault(part, {})
                parent[parts[-1]] = True
                locations.append((report_name, name, parent, parts[-1]))
        self.write_reports()
        return locations

    def cli_arguments(self):
        return [argument for name in support.REPORT_NAMES[:4]
                for argument in ('--' + name.replace('_', '-') + '-report', str(self.paths[name]))]

    def add_native_stop_report_records(self):
        """Real activation-record shape with synthetic, never-executed objects."""
        owner = support.original_owner.base.activation_owner
        relative, export, _ = owner.ENTRIES['stop_report']
        source = support.ROOT / relative
        copy_path = self.save('stop-source.hepta', source.read_bytes())
        compiler = self.save('stop-compiler', b'synthetic compiler receipt; never executed')
        native = self.save('stop-native.o', encoded_object({'f0': ([], 1, 30, 0)}, {}, contract=None))
        named = self.save('stop-named.o', encoded_object({export: ([], 1, 30, 0)}, {}, contract=None))
        row = dict(adaptation='public ELF symbol name only', compiler=binding.identity(compiler),
            empty_path_identical_compiles=2, export=export, native=binding.identity(native),
            native_binding=owner.standalone.disk.native_binding(native.read_bytes(), named.read_bytes(), export),
            object_sha256=binding.identity(named)['sha256'], original_source=binding.identity(source),
            original_source_relative=relative, path=str(named), runtime_qualified=False,
            source=binding.identity(copy_path), source_body_unchanged=True)
        self.original['schema'] = 'heptakernel.disk-init-vm-runtime-native-build.v1'
        locations = []
        for prefix in ((), ('activation',), ('base_runtime_native',), ('base_runtime_native', 'activation')):
            parent = self.original
            for part in prefix:
                parent = parent.setdefault(part, {})
            parent.setdefault('standalone', {})['stop_report'] = copy.deepcopy(row)
            locations.append(parent['standalone']['stop_report'])
        for prefix in (('activation',), ('base_runtime_native', 'activation')):
            parent = self.original
            for part in prefix + ('binding', 'sources'):
                parent = parent.setdefault(part, {})
            parent['stop_report'] = binding.identity(source)
        self.write_reports()
        return locations

    def snapshot(self):
        return {str(path): path.read_bytes() for path in self.root.rglob('*') if path.is_file()}

    def reject(self, pattern=None):
        self.write_reports()
        if pattern is None:
            with self.assertRaises((ValueError, AssertionError, RuntimeError, KeyError, OSError)):
                self.select()
        else:
            with self.assertRaisesRegex((ValueError, AssertionError, RuntimeError), pattern):
                self.select()

    def test_synthetic_selection_retains_all_64_and_adds_13_in_order(self):
        observed = self.select()
        self.assertEqual(observed['object_paths'][:64], self.original['object_paths'])
        self.assertEqual(observed['object_sha256'][:64], self.original['object_sha256'])
        self.assertEqual(len(observed['object_paths']), 77)
        self.assertEqual(len(observed['new_object_paths']), 13)
        self.assertEqual(observed['new_object_paths'][-2:],
            [self.candidate['compile']['object']['path'], self.transfer['object_paths'][0]])
        self.assertEqual(observed['sealed_selection_input_count'], 88)
        for name, count in support.COUNTS.items():
            self.assertEqual(observed[name], count)
        self.assertEqual(observed['provider_binding']['sealed_object_count'], 25)
        self.assertEqual(observed['provider_binding']['selected_object_count'], 24)

    def test_deduplication_has_exactly_ten_whole_byte_shared_exports(self):
        observed = self.select()
        shared = observed['shared_ordinary_providers']
        self.assertEqual(len(shared), 10)
        self.assertEqual({name for row in shared for name in row['exports']}, support.runtime_owner.SHARED_EXPORTS)
        for row in shared:
            self.assertEqual(Path(row['provider_path']).read_bytes(), Path(row['retained_path']).read_bytes())
            self.assertTrue(row['complete_object_bytes_identical'])
            self.assertIn(row['retained_path'], self.original['object_paths'])
            self.assertNotIn(row['provider_path'], observed['object_paths'])

    def test_selected_direct_bindings_use_retained_paths_and_37_calls(self):
        observed = self.select()
        providers = observed['selected_candidate_providers']
        self.assertEqual(len(providers), 19)
        self.assertEqual(sum(row['call_count'] for row in providers), 37)
        self.assertEqual(len(observed['provider_binding']['candidate_relocations']), 37)
        for row in providers:
            self.assertIn(row['provider_path'], observed['object_paths'])
            self.assertEqual(binding.identity(row['provider_path'])['sha256'], row['provider_sha256'])
            self.assertEqual(len(row['call_sites']), row['call_count'])

    def test_owned_projection_never_reuses_legacy_35_call_verifier(self):
        original_selection = support.runtime_owner._selection
        with mock.patch.object(support.runtime_owner, '_selection', wraps=original_selection) as selection:
            self.select()
        selection.assert_called_once()
        frame = selection.call_args.args[2]
        self.assertEqual(len(frame['native']['contract']['relocations']), 37)
        for guard in self.execution_guards:
            guard.assert_not_called()

    def test_no_original_bytes_change_or_output_artifacts_are_created(self):
        before = self.snapshot()
        self.select()
        self.assertEqual(self.snapshot(), before)

    def test_original_and_four_provider_verifiers_are_retained(self):
        self.select()
        self.verifiers['original'].assert_called_once_with(self.original)
        for name in ('candidate', 'ordinary', 'vm_frame'):
            self.verifiers[name].assert_called_once_with(getattr(self, name))
        self.assertEqual(self.verifiers['transfer'].call_args_list,
                         [mock.call(self.transfer), mock.call(self.transfer, self.original)])

    def test_mocked_provenance_does_not_claim_native_qualification(self):
        observed = self.select()
        for name in support.FALSE_CLAIMS:
            self.assertIs(observed[name], False)
        for name in support.ZERO_COUNTS:
            self.assertIs(type(observed[name]), int)
            self.assertEqual(observed[name], 0)
        self.assertEqual(observed['full_linux_acceptance'], 'HOLD')

    def test_unmocked_candidate_pin_rejects_synthetic_fixture(self):
        with mock.patch.object(binding, '_candidate_identity', wraps=self.actual_candidate_identity):
            with self.assertRaisesRegex(ValueError, 'Exact owned getcwd object identity differs'):
                self.select()

    def test_explicit_vm_report_matches_implicit_report(self):
        self.assertEqual(self.select(), self.select(self.paths['vm_frame']))

    def test_explicit_copy_of_original_vm_report_is_read_and_bound(self):
        copied = self.save('explicit-vm.json', self.paths['vm_frame'].read_bytes())
        observed = self.select(copied)
        self.assertEqual(observed['reports']['vm_frame'], binding.identity(copied))
        self.assertIn(str(self.paths['vm_frame']), observed['original_input_identities'])
        self.assertIs(support.verify(observed), observed)

    def test_explicit_vm_report_cannot_replace_the_retained_frame(self):
        changed = copy.deepcopy(self.vm_frame)
        changed['native']['object_sha256'] = '0' * 64
        path = self.save('other-vm.json', support._json_bytes(changed))
        with self.assertRaisesRegex(ValueError, 'Explicit VM frame differs'):
            self.select(path)

    def test_verify_rebuilds_by_reading_all_original_reports_again(self):
        observed = self.select()
        self.assertIs(support.verify(observed), observed)
        self.assertEqual(self.verifiers['original'].call_count, 2)
        self.assertEqual(self.verifiers['candidate'].call_count, 2)

    def test_cli_emits_json_only(self):
        with mock.patch('sys.stdout', new_callable=io.StringIO) as stdout:
            support.main(self.cli_arguments())
        observed = json.loads(stdout.getvalue())
        self.assertEqual(observed['schema'], support.SCHEMA)
        self.assertEqual(observed['selected_object_count'], 77)

    def test_cli_verify_reads_and_rebuilds_json(self):
        observed = self.select()
        path = self.save('selection.json', support._json_bytes(observed))
        with mock.patch('sys.stdout', new_callable=io.StringIO) as stdout:
            support.main(['--verify-report', str(path)])
        self.assertEqual(json.loads(stdout.getvalue()), observed)

    def test_cli_requires_four_reports(self):
        with mock.patch('sys.stderr', new_callable=io.StringIO), mock.patch.object(support, 'inspect_reports') as inspect:
            with self.assertRaises(SystemExit):
                support.main(['--original-report', str(self.paths['original'])])
        inspect.assert_not_called()

    def test_cli_disallows_mixed_readback_and_selection(self):
        with mock.patch('sys.stderr', new_callable=io.StringIO), mock.patch.object(support, 'verify') as verify:
            with self.assertRaises(SystemExit):
                support.main(['--verify-report', 'result.json', '--vm-frame-report', 'vm.json'])
        verify.assert_not_called()

    def test_each_original_verifier_refusal_is_fatal(self):
        for name, verifier in self.verifiers.items():
            with self.subTest(verifier=name):
                verifier.side_effect = ValueError('original verifier refused ' + name)
                with self.assertRaisesRegex(ValueError, 'original verifier refused ' + name):
                    self.select()
                verifier.side_effect = None

    def test_transfer_is_also_checked_against_original_kernel_context(self):
        def refuse_context(report, original=None):
            if original is not None:
                raise ValueError('kernel context differs')
        self.verifiers['transfer'].side_effect = refuse_context
        with self.assertRaisesRegex(ValueError, 'kernel context differs'):
            self.select()

    def test_stale_newfstatat_source_is_rejected(self):
        self.ordinary['path_metadata']['original_sources']['newfstatat']['sha256'] = '0' * 64
        self.reject('Stale newfstatat source identity')

    def test_stale_newfstatat_object_source_binding_is_rejected(self):
        self.ordinary['path_metadata']['objects']['newfstatat']['source_sha256'] = '0' * 64
        self.reject('Stale newfstatat source-to-object binding')

    def test_stale_newfstatat_compiler_input_is_rejected(self):
        (self.root / 'newfstatat.hepta').write_bytes(b'stale snapshot')
        self.reject('Captured newfstatat compiler input differs')

    def test_missing_report_is_rejected(self):
        self.paths['candidate'].unlink()
        with self.assertRaises(FileNotFoundError):
            self.select()

    def test_missing_original_object_is_rejected(self):
        Path(self.original['object_paths'][-1]).unlink()
        with self.assertRaises(FileNotFoundError):
            self.select()

    def test_missing_source_is_rejected(self):
        self.common_source.unlink()
        with self.assertRaises(FileNotFoundError):
            self.select()

    def test_candidate_hash_mismatch_is_rejected(self):
        self.candidate['compile']['object']['sha256'] = '0' * 64
        self.reject()

    def test_legacy_caller_cannot_supply_35_call_candidate(self):
        predecessor = support.runtime_owner.frame_owner
        raw = encoded_object(predecessor.EXPORTS, predecessor.IMPORTS, contract=4)
        path = Path(self.candidate['compile']['object']['path'])
        path.write_bytes(raw)
        self.candidate['compile']['object'] = binding.identity(path)
        self.reject()

    def test_original_count_cannot_be_truncated(self):
        self.original['object_paths'].pop()
        self.original['object_sha256'].pop()
        self.reject('complete 64-object')

    def test_original_vm_frame_must_remain_in_64(self):
        raw = encoded_object({'different_vm_object': ([], 1, 0, 0)}, {}, contract=None)
        self.original['object_paths'][10] = str(self.save('replacement-vm.o', raw))
        self.original['object_sha256'][10] = support.digest(raw)
        self.reject('VM frame is not retained')

    def test_duplicate_original_object_path_is_rejected(self):
        self.original['object_paths'][-1] = self.original['object_paths'][-2]
        self.original['object_sha256'][-1] = self.original['object_sha256'][-2]
        self.reject('colliding object input path')

    def test_symlink_alias_of_original_object_is_rejected(self):
        alias = self.root / 'alias.o'
        alias.symlink_to(self.original['object_paths'][-2])
        self.original['object_paths'][-1] = str(alias)
        self.original['object_sha256'][-1] = self.original['object_sha256'][-2]
        self.reject('colliding object input path')

    def test_candidate_path_cannot_collide_with_original(self):
        self.original['object_paths'][-1] = self.candidate['compile']['object']['path']
        self.original['object_sha256'][-1] = self.candidate['compile']['object']['sha256']
        self.reject('colliding object input path')

    def test_duplicate_provider_path_is_rejected(self):
        graph = self.ordinary['graph']
        graph['object_paths'][-1] = graph['object_paths'][-2]
        graph['object_sha256'][-1] = graph['object_sha256'][-2]
        self.reject('path uniqueness')

    def test_duplicate_original_exports_are_rejected(self):
        raw = Path(self.original['object_paths'][-2]).read_bytes()
        path = Path(self.original['object_paths'][-1])
        path.write_bytes(raw)
        self.original['object_sha256'][-1] = support.digest(raw)
        self.reject()

    def test_duplicate_exports_inside_one_object_are_rejected(self):
        raw = bytearray(encoded_object({'synthetic_duplicate_one': ([], 1, 0, 0),
                                        'synthetic_duplicate_two': ([], 1, 0, 0)}, {}, contract=None))
        symbol_offset = binding.elf(raw)['sections']['.symtab']['offset']
        first_name = struct.unpack_from('<I', raw, symbol_offset + 2 * 24)[0]
        struct.pack_into('<I', raw, symbol_offset + 3 * 24, first_name)
        path = Path(self.original['object_paths'][-1])
        path.write_bytes(raw)
        self.original['object_sha256'][-1] = support.digest(raw)
        self.reject('duplicate object export')

    def test_nonshared_export_collision_is_rejected(self):
        raw = encoded_object({'native_vfs_fstat': ([], 1, 0, 0)}, {}, contract=None)
        path = Path(self.original['object_paths'][-1])
        path.write_bytes(raw)
        self.original['object_sha256'][-1] = support.digest(raw)
        self.reject()

    def test_byte_identical_object_outside_shared_allowlist_is_rejected(self):
        raw = self.ordinary_path('native_vfs_fstat').read_bytes()
        path = Path(self.original['object_paths'][-1])
        path.write_bytes(raw)
        self.original['object_sha256'][-1] = support.digest(raw)
        self.reject()

    def test_same_text_but_different_complete_object_is_not_deduplicated(self):
        path = Path(self.original['object_paths'][0])
        raw = path.read_bytes() + b'non-text evidence differs'
        path.write_bytes(raw)
        self.original['object_sha256'][0] = support.digest(raw)
        self.reject()

    def test_shared_object_sha_must_match_complete_bytes(self):
        self.original['object_sha256'][0] = '0' * 64
        self.reject('recorded compiler outputs')

    def test_compiler_qualification_must_match_retained_original(self):
        self.ordinary['toolchains']['views']['fixture'] = 'different qualification'
        self.reject('Ordinary compiler qualification differs')

    def test_real_report_boolean_paths_preserve_selection_and_provenance_checks(self):
        locations = self.add_real_boolean_claims()
        self.assertEqual(len(locations), 36)
        before = self.snapshot()
        observed = self.select()
        self.assertEqual(observed['selected_object_count'], 77)
        self.assertEqual(self.snapshot(), before)
        self.verifiers['original'].assert_called_once_with(self.original)
        for name in ('candidate', 'ordinary', 'vm_frame'):
            self.verifiers[name].assert_called_once_with(getattr(self, name))
        self.assertEqual(self.verifiers['transfer'].call_args_list,
                         [mock.call(self.transfer), mock.call(self.transfer, self.original)])
        for name in support.FALSE_CLAIMS:
            self.assertIs(observed[name], False)

    def test_real_boolean_claims_require_exact_true_not_integer_or_false(self):
        for report_name, name, parent, field in self.add_real_boolean_claims():
            for invalid in (False, 0, 1, 1.0, 'true', None, [], {}):
                with self.subTest(report=report_name, field=name, invalid=invalid):
                    parent[field] = invalid
                    self.reject('Boolean admission claim differs')
                    parent[field] = True

    def test_same_boolean_names_outside_owner_paths_are_rejected(self):
        locations = self.add_real_boolean_claims()
        for field in sorted({row[3] for row in locations}):
            for report_name in ('original', 'ordinary', 'candidate', 'transfer'):
                with self.subTest(report=report_name, field=field):
                    report = getattr(self, report_name)
                    report['unrelated'] = {'prelink': {field: True}}
                    self.reject('Boolean cannot replace an integer')
                    del report['unrelated']

    def test_boolean_path_exception_requires_the_exact_owner_schema(self):
        self.add_real_boolean_claims()
        for name in ('original', 'ordinary', 'candidate'):
            report = getattr(self, name)
            original_schema = report['schema']
            for invalid in (None, 'heptakernel.unrelated-report.v1'):
                with self.subTest(report=name, schema=invalid):
                    report['schema'] = invalid
                    self.reject('Boolean cannot replace an integer')
                    report['schema'] = original_schema

    def test_real_boolean_claims_do_not_allow_other_boolean_counts(self):
        self.add_real_boolean_claims()
        for invalid in (False, True):
            with self.subTest(value=invalid):
                self.original['unrecognized_count'] = invalid
                self.reject('Boolean cannot replace an integer')
        del self.original['unrecognized_count']

    def test_real_boolean_claims_do_not_override_an_original_verifier_refusal(self):
        self.add_real_boolean_claims()
        self.verifiers['original'].side_effect = ValueError('original provenance refused')
        with self.assertRaisesRegex(ValueError, 'original provenance refused'):
            self.select()

    def test_native_stop_report_records_and_same_named_source_receipts_are_bound(self):
        rows = self.add_native_stop_report_records()
        before = self.snapshot()
        observed = self.select()
        self.assertEqual(observed['selected_object_count'], 77)
        self.assertEqual(self.snapshot(), before)
        for row in rows:
            paths = [row['path'], *(row[name]['path'] for name in ('source', 'native', 'compiler', 'original_source'))]
            for path in paths:
                self.assertEqual(observed['original_input_identities'][str(Path(path).resolve())], binding.identity(path))
        self.verifiers['original'].assert_called_once_with(self.original)
        self.assertIs(observed['native_executed'], False)

    def test_native_stop_report_record_requires_exact_owner_schema_and_location(self):
        row = self.add_native_stop_report_records()[0]
        self.original['schema'] = 'heptakernel.unrelated-report.v1'
        self.reject('Native stop-report owner schema differs')
        self.original['schema'] = 'heptakernel.disk-init-vm-runtime-native-build.v1'
        self.original['unrelated'] = {'stop_report': copy.deepcopy(row)}
        self.reject('Report receipt shape differs')

    def test_native_stop_report_identity_and_binding_tampering_is_rejected(self):
        row = self.add_native_stop_report_records()[0]
        original = copy.deepcopy(row)
        for field, value in (
            ('object_sha256', '0' * 64), ('export', 'unrelated_export'),
            ('original_source_relative', 'src/unrelated.hepta'),
            ('runtime_qualified', True), ('runtime_qualified', 0),
            ('source_body_unchanged', 1), ('empty_path_identical_compiles', True),
            ('native_binding', {**row['native_binding'], 'text_sha256': '0' * 64}),
        ):
            with self.subTest(field=field, value=value):
                row[field] = value
                self.reject()
                row.clear(); row.update(copy.deepcopy(original))

    def test_native_stop_report_source_copy_cannot_be_rebound_to_different_bytes(self):
        rows = self.add_native_stop_report_records()
        path = Path(rows[0]['source']['path'])
        path.write_bytes(path.read_bytes() + b'\n')
        for row in rows:
            row['source'] = binding.identity(path)
        self.reject('Native stop-report source body differs')

    def test_native_stop_report_record_cannot_replace_source_or_report_receipt(self):
        row = self.add_native_stop_report_records()[0]
        self.original['activation']['binding']['sources']['stop_report'] = copy.deepcopy(row)
        self.reject('Report receipt shape differs')

    def test_genuine_report_receipts_still_require_exact_hash_and_complete_shape(self):
        self.add_native_stop_report_records()
        receipt = binding.identity(self.common_source)
        for changed in ({**receipt, 'sha256': '0' * 64},
                        {**receipt, 'object_sha256': receipt['sha256']},
                        {key: value for key, value in receipt.items() if key != 'bytes'}):
            with self.subTest(receipt=changed):
                self.original['extra_report'] = changed
                self.reject()

    def test_native_stop_report_capture_cannot_override_original_provenance_refusal(self):
        self.add_native_stop_report_records()
        self.verifiers['original'].side_effect = ValueError('original provenance refused')
        with self.assertRaisesRegex(ValueError, 'original provenance refused'):
            self.select()

    def test_boolean_source_bytes_cannot_equal_one(self):
        self.original['source_inputs'][str(self.common_source)]['bytes'] = True
        self.reject('Boolean cannot replace an integer')

    def test_boolean_original_count_cannot_equal_one(self):
        self.original['vm_caller_object_count'] = True
        self.reject('Boolean cannot replace an integer')

    def test_boolean_transfer_count_cannot_equal_one(self):
        self.transfer['standalone_object_count'] = True
        self.reject('Boolean cannot replace an integer')

    def test_boolean_metadata_call_count_cannot_equal_one(self):
        record = next(row for row in self.candidate['compile']['contract']['records'] if row['calls'] == 1)
        record['calls'] = True
        self.reject('Boolean cannot replace an integer')

    def test_numeric_false_input_claim_is_rejected(self):
        self.original['runtime_qualified'] = 0
        self.reject('Unsupported input qualification claim')

    def test_true_input_qualification_claim_is_rejected(self):
        self.transfer['mixed_profile_prelink_claimed'] = True
        self.reject('Unsupported input qualification claim')

    def test_original_object_change_during_selection_is_rejected(self):
        selection = support.runtime_owner._selection
        path = Path(self.original['object_paths'][-1])
        def change_after_selection(*args):
            result = selection(*args)
            path.write_bytes(path.read_bytes() + b'changed')
            return result
        with mock.patch.object(support.runtime_owner, '_selection', side_effect=change_after_selection):
            with self.assertRaisesRegex(RuntimeError, 'changed during admission'):
                self.select()

    def test_original_source_change_during_selection_is_rejected(self):
        selection = support.runtime_owner._selection
        def change_after_selection(*args):
            result = selection(*args)
            self.common_source.write_bytes(b'changed')
            return result
        with mock.patch.object(support.runtime_owner, '_selection', side_effect=change_after_selection):
            with self.assertRaisesRegex(ValueError, 'Original input changed'):
                self.select()

    def test_newfstatat_snapshot_change_during_selection_is_rejected(self):
        selection = support.runtime_owner._selection
        def change_after_selection(*args):
            result = selection(*args)
            (self.root / 'newfstatat.hepta').write_bytes(b'changed snapshot after binding')
            return result
        with mock.patch.object(support.runtime_owner, '_selection', side_effect=change_after_selection):
            with self.assertRaisesRegex(ValueError, 'Original input changed'):
                self.select()

    def test_captured_source_copy_change_during_selection_is_rejected(self):
        source = binding.candidate_owner.SOURCE
        output = self.root / 'candidate-inputs'
        snapshot = output / 'inputs' / source.relative_to(support.ROOT)
        snapshot.parent.mkdir(parents=True)
        snapshot.write_bytes(source.read_bytes())
        self.candidate['output'] = str(output)
        self.candidate['source_inputs'] = {source.relative_to(support.ROOT).as_posix(): binding.identity(source)}
        self.write_reports()
        selection = support.runtime_owner._selection
        def change_after_selection(*args):
            result = selection(*args)
            snapshot.write_bytes(b'changed captured source')
            return result
        with mock.patch.object(support.runtime_owner, '_selection', side_effect=change_after_selection):
            with self.assertRaisesRegex(ValueError, 'Original input changed'):
                self.select()

    def test_original_report_whitespace_change_during_selection_is_rejected(self):
        selection = support.runtime_owner._selection
        def change_after_selection(*args):
            result = selection(*args)
            path = self.paths['original']
            path.write_bytes(path.read_bytes() + b'\n')
            return result
        with mock.patch.object(support.runtime_owner, '_selection', side_effect=change_after_selection):
            with self.assertRaisesRegex(ValueError, 'Original input changed'):
                self.select()

    def test_verifier_cannot_mutate_in_memory_original(self):
        def mutate_original(report):
            report['toolchains']['extra'] = 'unverified field'
        self.verifiers['original'].side_effect = mutate_original
        with self.assertRaisesRegex(ValueError, 'Verifier changed input report'):
            self.select()

    def test_duplicate_json_keys_are_rejected(self):
        path = self.paths['original']
        path.write_bytes(path.read_bytes()[:-1] + b',"status":"COMPILED"}')
        with self.assertRaisesRegex(ValueError, 'Duplicate JSON field'):
            self.select()

    def test_nonfinite_json_values_are_rejected(self):
        path = self.paths['original']
        path.write_bytes(path.read_bytes()[:-1] + b',"extra":NaN}')
        with self.assertRaisesRegex(ValueError, 'Non-finite JSON value'):
            self.select()

    def test_incomplete_input_report_is_rejected(self):
        self.candidate['status'] = 'COMPILING'
        self.reject('Incomplete input report: candidate')

    def test_false_claims_cannot_be_truthy_or_numeric(self):
        observed = self.select()
        for name in support.FALSE_CLAIMS:
            for value in (True, 0):
                with self.subTest(field=name, value=value), mock.patch.object(support, 'inspect_reports') as inspect:
                    changed = dict(observed, **{name: value})
                    with self.assertRaisesRegex(ValueError, 'qualification claim'):
                        support.verify(changed)
                    inspect.assert_not_called()

    def test_counts_cannot_be_boolean_or_float(self):
        observed = self.select()
        for name in (*support.ZERO_COUNTS, *support.COUNTS):
            for value in (False, True, float(observed[name])):
                with self.subTest(field=name, value=value), mock.patch.object(support, 'inspect_reports') as inspect:
                    changed = dict(observed, **{name: value})
                    with self.assertRaisesRegex(ValueError, 'Integer count differs'):
                        support.verify(changed)
                    inspect.assert_not_called()

    def test_nested_bool_cannot_equal_reconstructed_integer(self):
        observed = self.select()
        changed = copy.deepcopy(observed)
        record = next(row for row in changed['provider_binding']['caller_metadata']['records'] if row['kind'] == 1)
        record['kind'] = True
        with self.assertRaisesRegex(ValueError, 'canonical JSON byte readback differs'):
            support.verify(changed)

    def test_tampered_selected_path_or_unknown_result_field_is_rejected(self):
        observed = self.select()
        changed = copy.deepcopy(observed)
        changed['object_paths'][0], changed['object_paths'][1] = changed['object_paths'][1], changed['object_paths'][0]
        for report in (changed, dict(observed, extra='unverified result')):
            with self.assertRaisesRegex(ValueError, 'canonical JSON byte readback differs'):
                support.verify(report)

    def test_full_linux_acceptance_remains_hold(self):
        observed = self.select()
        observed['full_linux_acceptance'] = 'PASS'
        with mock.patch.object(support, 'inspect_reports') as inspect:
            with self.assertRaisesRegex(ValueError, 'Whole Linux acceptance differs'):
                support.verify(observed)
        inspect.assert_not_called()

    def test_verify_rejects_original_report_changed_after_selection(self):
        observed = self.select()
        path = self.paths['ordinary']
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'canonical JSON byte readback differs'):
            support.verify(observed)

    def test_cli_rejects_result_change_during_readback(self):
        observed = self.select()
        path = self.save('selection.json', support._json_bytes(observed))
        real_verify = support.verify
        def change_after_verify(report):
            result = real_verify(report)
            path.write_bytes(path.read_bytes() + b'\n')
            return result
        with mock.patch.object(support, 'verify', side_effect=change_after_verify):
            with self.assertRaisesRegex(ValueError, 'Selection report changed during readback'):
                support.main(['--verify-report', str(path)])


if __name__ == '__main__':
    unittest.main(verbosity=2)
