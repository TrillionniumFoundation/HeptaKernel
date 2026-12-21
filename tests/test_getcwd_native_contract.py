"""Offline native-harness contract tests; all executable boundaries are mocked."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
import ctypes
import gzip
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_x86_vfs_getcwd as oracle
import test_x86_vfs_getcwd_native as harness
import vfs_getcwd_native_support as support

OBJECT = b'\x7fELF mocked getcwd object; never executable'
LIBRARY = b'\x7fELF mocked getcwd library; never executable'
TEXT = b'opaque text comparison fixture'


class MockBuild:
    def __init__(self, directory):
        self.directory = directory
        self.core = directory / 'core'
        self.core.write_bytes(b'mock core compiler')
        self.views = directory / 'views'
        self.views.mkdir()
        for name in support.VIEWS_FILES:
            target = self.views / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'mock views compiler' if name.startswith('compiler') else name.encode())
        self.compiler = self.views / 'compiler-rebuilt-2'
        self.tool = directory / 'mock-tool'
        self.tool.write_bytes(b'mock host tool')
        self.gate_source = b'mock gate source'
        self.gate_object = b'mock gate object'
        self.lock = directory / 'mock-gate-lock.json'
        support.write_json(self.lock, dict(profile='heptakernel.hia-view-prelink24.v1',
            source_sha256=support.sha(self.gate_source), object_sha256=support.sha(self.gate_object),
            text_sha256=support.sha(b'mock gate text')))
        empty = dict(name='', info=0, other=0, section=0, value=0, size=0)
        exported = dict(name=support.EXPORT, info=18, other=0, section=1, value=3, size=len(TEXT) - 3)
        self.parsed_object = dict(sections={'.text': dict(index=1, address=0, data=TEXT, size=len(TEXT)),
            '.rela.text': dict(size=0, data=b'')}, symbols={support.EXPORT: exported},
            records=[empty, exported])
        final_export = dict(exported, value=4099)
        self.parsed_library = dict(sections={'.text': dict(index=1, address=4096, data=TEXT, size=len(TEXT))},
            symbols={support.EXPORT: final_export}, records=[empty, final_export])
        self.records = [dict(name=support.EXPORT, symbol=1, **support.EXPECTED_RECORD)]
        qualification = dict(directory=str(self.views), compiler_sha256=support.identity(self.compiler)['sha256'])
        metadata = SimpleNamespace(abi_records=mock.Mock(side_effect=lambda path: deepcopy(self.records)),
                                   bundle=lambda payloads: b'HIALVS01' + struct.pack('<3Q', 1, 32, len(payloads[0])) + payloads[0])
        admission = SimpleNamespace(strict=SimpleNamespace(compile_twice=mock.Mock(side_effect=self.compile)),
            admit_and_link=mock.Mock(side_effect=self.admit), UNIFIED_GATE_LOCK=self.lock)
        self.dependencies = SimpleNamespace(admission=admission, metadata=metadata,
            objects=SimpleNamespace(elf=mock.Mock(side_effect=self.parse)),
            views=SimpleNamespace(validate_compiler=mock.Mock(return_value=qualification),
                load_lock=mock.Mock(return_value=dict(compiler_sha256=qualification['compiler_sha256']))))

    def parse(self, raw):
        if raw == OBJECT:
            return deepcopy(self.parsed_object)
        if raw == LIBRARY:
            return deepcopy(self.parsed_library)
        raise ValueError('unexpected mocked ELF bytes')

    def compile(self, compiler, output, name, source):
        (output / f'{name}.hepta').write_bytes(source)
        for index in range(2):
            (output / f'{name}.compile-{index}.stdout').write_bytes(OBJECT)
            (output / f'{name}.compile-{index}.stderr').write_bytes(b'')
        path = output / f'{name}.o'
        path.write_bytes(OBJECT)
        return dict(path=str(path), source_sha256=support.sha(source), object_sha256=support.sha(OBJECT),
            text_sha256=support.sha(TEXT), text_bytes=len(TEXT), compiler_sha256=support.identity(compiler)['sha256'],
            empty_PATH_identical_compiles=2, abi=deepcopy(self.records))

    def admit(self, core, output, paths, exported, *, expected_object_sha256):
        payload = self.dependencies.metadata.bundle([paths[0].read_bytes()])
        answer = b'HIALVO01' + struct.pack('<4Q', 1, 1, 0, 0) + bytes(216)
        workspace = bytes(65536)
        for name, raw in {'bundle.bin': payload, 'gate-output.bin': answer,
                'gate-workspace.bin': workspace, 'gate.hepta': self.gate_source,
                'gate.o': self.gate_object, 'gate.stdout': self.gate_object,
                'gate.stderr': b'', 'gate.so': b'mocked gate library'}.items():
            (output / name).write_bytes(raw)
        linked_directory = output / 'linked'
        linked_directory.mkdir()
        library = linked_directory / f'{exported}.so'
        library.write_bytes(LIBRARY)
        lock = json.loads(self.lock.read_bytes())
        receipt = dict(profile=lock['profile'], object_capacity=24, output_bytes=256, workspace_bytes=65536,
            compiler_sha256=support.identity(core)['sha256'], source_sha256=lock['source_sha256'],
            object_sha256=lock['object_sha256'], loaded_complete_text_sha256=lock['text_sha256'],
            lock_sha256=support.identity(self.lock)['sha256'], loaded_complete_text_unchanged=True,
            undefined_symbols=[])
        return dict(prelink=dict(objects=1, records=1, relocations=0, object_capacity=24, output_bytes=256,
            code=0, profile=lock['profile'], order=[0], admitted_object_sha256=expected_object_sha256,
            immutable_link_inputs=True, complete_readonly_input_unchanged=True,
            selected_by_object_count=True, linux_memfd_seals=15, input_sha256=support.sha(payload),
            output_sha256=support.sha(answer), workspace_sha256=support.sha(workspace), native_gate=receipt),
            linked=dict(path=str(library), shared_sha256=support.sha(LIBRARY),
                bindings=[support.linked_binding(paths[0], library, self.dependencies)],
                complete_loaded_text_unchanged=True, native_observations=[], undefined_symbols=[],
                ctypes_result_bits=64, admitted_objects_match_linked_objects=True))

    def build(self):
        return support.build(self.directory / 'build', self.core, self.views,
                             native=True, dependencies=self.dependencies)


@contextmanager
def mocked_build():
    with tempfile.TemporaryDirectory(prefix='getcwd-offline-') as directory, ExitStack() as patches:
        fixture = MockBuild(Path(directory))
        patches.enter_context(mock.patch.object(support, 'core_lock', return_value=dict(
            compiler_sha256=support.identity(fixture.core)['sha256'])))
        patches.enter_context(mock.patch.object(support, 'source_paths', return_value=sorted([
            support.SOURCE, support.ABI, Path(support.__file__).resolve(), Path(harness.__file__).resolve()])))
        patches.enter_context(mock.patch.object(support.shutil, 'which', return_value=str(fixture.tool)))
        yield fixture


def simulated_transport(owner):
    def invoke(function, before):
        wanted = oracle.expected(*before)
        owner.return_value = wanted.status
        raw = function(0x100000, len(before[0]), 0x200000, len(before[1]))
        return raw, wanted.after, harness.CANARIES, harness.CANARIES
    return SimpleNamespace(invoke=mock.Mock(side_effect=invoke))


@contextmanager
def mocked_loader(owner):
    with ExitStack() as patches:
        loader = patches.enter_context(mock.patch.object(support.ctypes, 'CDLL',
            return_value=SimpleNamespace(**{support.EXPORT: owner})))
        patches.enter_context(mock.patch.object(support.ctypes, 'cast', return_value=SimpleNamespace(value=0x300003)))
        readback = patches.enter_context(mock.patch.object(support.ctypes, 'string_at', return_value=TEXT))
        yield loader, readback


class GetcwdNativeEntryTests(unittest.TestCase):
    def test_default_is_offline_without_files_compiler_loader_or_invoke(self):
        with ExitStack() as patches, redirect_stdout(io.StringIO()):
            for target, name in ((support, 'native_dependencies'), (support, 'build'),
                    (support, 'load_library'), (Path, 'mkdir'), (Path, 'write_bytes'),
                    (Path, 'write_text'), (subprocess, 'run'), (ctypes, 'CDLL')):
                patches.enter_context(mock.patch.object(target, name, side_effect=AssertionError(name)))
            report = harness.main([])
        self.assertEqual(report['fixtures']['cases'], 4651)
        self.assertEqual(report['native_calls'], 0)
        self.assertEqual(report['mode'], 'offline')

    def test_incomplete_native_options_fail_before_effects(self):
        argument_sets = (['--output', '/unused'], ['--core-compiler', '/unused'],
            ['--views-compiler-dir', '/unused'], ['--native'],
            ['--native', '--core-compiler', '/unused', '--output', '/unused'])
        for arguments in argument_sets:
            with self.subTest(arguments=arguments), redirect_stderr(io.StringIO()), \
                    mock.patch.object(harness, 'run_native', side_effect=AssertionError('execution')):
                with self.assertRaises(SystemExit) as rejected:
                    harness.main(arguments)
                self.assertEqual(rejected.exception.code, 2)

    def test_direct_effectful_apis_require_opt_in(self):
        calls = (lambda: support.native_dependencies(),
                 lambda: support.build('/unused', '/unused', '/unused'),
                 lambda: support.load_library('/unused', '/unused', None),
                 lambda: harness.native_campaign(None, None, None, harness.counters()))
        with mock.patch.object(Path, 'mkdir', side_effect=AssertionError('mkdir')):
            for operation in calls:
                with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, 'explicit --native'):
                    operation()

    def test_cli_native_dispatches_only_complete_explicit_request(self):
        response = dict(status='PASS', mode='native', native_calls=4651)
        with mock.patch.object(harness, 'run_native', return_value=response) as execute, \
                redirect_stdout(io.StringIO()):
            harness.main(['--native', '--core-compiler', '/core', '--views-compiler-dir', '/views',
                          '--output', '/result'])
        arguments = execute.call_args.args[0]
        self.assertEqual((arguments.native, arguments.core_compiler, arguments.views_compiler_dir,
                          arguments.output), (True, Path('/core'), Path('/views'), Path('/result')))

    def test_isolated_entrypoints_and_optimized_native_rejection(self):
        for script in (Path(harness.__file__), Path(support.__file__)):
            with self.subTest(script=script):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', str(script)],
                                        capture_output=True, text=True, timeout=30, cwd='/')
                self.assertEqual(result.returncode, 0, result.stderr)
        with tempfile.TemporaryDirectory(prefix='getcwd-optimize-') as directory:
            output = Path(directory) / 'must-not-exist'
            for optimize in ('-O', '-OO'):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', optimize,
                    str(Path(harness.__file__)), '--native', '--core-compiler', '/unused',
                    '--views-compiler-dir', '/unused', '--output', str(output)],
                    capture_output=True, text=True, timeout=30, cwd='/')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('requires Python assertions', result.stderr)
                self.assertFalse(output.exists())
            offline = subprocess.run([sys.executable, '-I', '-S', '-B', '-O', str(Path(harness.__file__))],
                                     capture_output=True, text=True, timeout=30, cwd='/')
            self.assertEqual(offline.returncode, 0, offline.stderr)
            self.assertEqual(json.loads(offline.stdout)['native_calls'], 0)

    def test_source_and_native_record_pins(self):
        original = support.binding()
        for field, value in (('source_sha256', 'changed'), ('export', 'other'),
                             ('result', 'u32'), ('expected_native_record', {}), ('closed_graph', {}),
                             ('machine_arguments', []), ('runtime_qualified', True)):
            changed = deepcopy(original)
            if field == 'source_sha256':
                changed[field] = value
            else:
                changed['contract'][field] = value
            with self.subTest(field=field), mock.patch.object(support.source_support, 'binding', return_value=changed):
                with self.assertRaises(ValueError):
                    support.binding()

    def test_transitive_repository_inputs_include_helpers_and_gate_predecessors(self):
        with mock.patch.object(subprocess, 'run', side_effect=AssertionError('subprocess')), \
                mock.patch.object(ctypes, 'CDLL', side_effect=AssertionError('CDLL')):
            dependencies = support.native_dependencies(native=True)
            paths = set(support.source_paths(dependencies))
        self.assertTrue(set(dependencies.views.input_paths()) <= paths)
        self.assertTrue(set(dependencies.admission.prelink_input_paths()) <= paths)
        for module in (dependencies.transport, dependencies.objects, dependencies.metadata,
                       dependencies.admission.strict, support.source_support.author):
            self.assertIn(Path(module.__file__).resolve(), paths)
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.suffix == '.py' and path.is_file():
                    self.assertIn(path, paths)


class GetcwdNativeBuildTests(unittest.TestCase):
    def test_build_uses_exact_source_one_object_and_unified_gate(self):
        with mocked_build() as fixture:
            built = fixture.build()
            compiler_call = fixture.dependencies.admission.strict.compile_twice.call_args
            self.assertEqual(compiler_call.args, (fixture.compiler, Path(built['output']) / 'objects',
                                                   'getcwd', support.SOURCE.read_bytes()))
            fixture.dependencies.admission.admit_and_link.assert_called_once_with(fixture.core,
                Path(built['output']) / 'admission', [Path(built['object']['path'])],
                exported=support.EXPORT, expected_object_sha256=[support.sha(OBJECT)])
            self.assertEqual((built['status'], built['native_owner_calls'], built['prelink_gate_calls']),
                             ('COMPILED', 0, 1))
            self.assertEqual(support.verify(built, fixture.dependencies), built)

    def test_reused_compile_twice_really_compares_two_mocked_outputs(self):
        import build_hia_vfs_linked_io as compiler_helper
        with mocked_build() as fixture:
            for different in (False, True):
                output = fixture.directory / f'compiler-{different}'
                output.mkdir()
                results = [SimpleNamespace(returncode=0, stdout=OBJECT, stderr=b''),
                    SimpleNamespace(returncode=0, stdout=b'\x7fELF changed' if different else OBJECT, stderr=b'')]
                with mock.patch.object(compiler_helper.subprocess, 'run', side_effect=results) as execute, \
                        mock.patch.object(compiler_helper, 'elf', side_effect=fixture.parse), \
                        mock.patch.object(compiler_helper, 'abi_records', return_value=fixture.records):
                    if different:
                        with self.assertRaises(AssertionError):
                            compiler_helper.compile_twice(fixture.compiler, output, 'getcwd', support.SOURCE.read_bytes())
                    else:
                        row = compiler_helper.compile_twice(fixture.compiler, output, 'getcwd', support.SOURCE.read_bytes())
                        self.assertEqual(row['empty_PATH_identical_compiles'], 2)
                    self.assertEqual(execute.call_count, 2)
                    for invocation in execute.call_args_list:
                        self.assertEqual(invocation.args, ([str(fixture.compiler)],))
                        self.assertEqual(invocation.kwargs['env'], {'PATH': ''})
                        self.assertEqual(invocation.kwargs['input'], support.SOURCE.read_bytes())
                self.assertTrue((output / 'getcwd.compile-1.stdout').is_file())

    def test_wrong_core_or_views_pin_refuses_before_compilation(self):
        for compiler in ('core', 'views'):
            with self.subTest(compiler=compiler), mocked_build() as fixture:
                if compiler == 'core':
                    fixture.core.write_bytes(b'different compiler')
                else:
                    fixture.dependencies.views.load_lock.return_value = dict(compiler_sha256='different')
                with self.assertRaisesRegex(ValueError, 'compiler differs from exact lock'):
                    fixture.build()
                fixture.dependencies.admission.strict.compile_twice.assert_not_called()
                fixture.dependencies.admission.admit_and_link.assert_not_called()
                self.assertEqual(json.loads((fixture.directory / 'build/report.json').read_text())['status'], 'FAIL')

    def test_compiler_output_or_count_tamper_refuses_before_admission(self):
        for change in ('second-output', 'source', 'compiler', 'count'):
            with self.subTest(change=change), mocked_build() as fixture:
                def altered(compiler, output, name, source):
                    row = fixture.compile(compiler, output, name, source)
                    if change == 'second-output':
                        (output / 'getcwd.compile-1.stdout').write_bytes(b'changed')
                    elif change == 'source':
                        row['source_sha256'] = 'changed'
                    elif change == 'compiler':
                        row['compiler_sha256'] = 'changed'
                    else:
                        row['empty_PATH_identical_compiles'] = 1
                    return row
                fixture.dependencies.admission.strict.compile_twice.side_effect = altered
                with self.assertRaises(ValueError):
                    fixture.build()
                fixture.dependencies.admission.admit_and_link.assert_not_called()
                self.assertTrue((fixture.directory / 'build/objects/getcwd.compile-1.stdout').is_file())

    def test_exact_abi_metadata_symbol_export_and_relocation_binding(self):
        with mocked_build() as fixture:
            path = fixture.directory / 'subject.o'
            path.write_bytes(OBJECT)
            for field, value in (('name', 'other'), ('kind', 1), ('parameters', [6, 7, 6]),
                    ('result', 2), ('effects', 6), ('register_words', 6), ('calls', 1),
                    ('contract', 0), ('symbol', 0)):
                original = deepcopy(fixture.records)
                fixture.records[0][field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    support.object_binding(path, fixture.dependencies)
                fixture.records = original
            for change in ('extra-record', 'relocation', 'undefined', 'extra-export', 'entry-outside'):
                original_records, original_object = deepcopy(fixture.records), deepcopy(fixture.parsed_object)
                if change == 'extra-record':
                    fixture.records.append(deepcopy(fixture.records[0]))
                elif change == 'relocation':
                    fixture.parsed_object['sections']['.rela.text'] = dict(size=24, data=bytes(24))
                elif change == 'undefined':
                    fixture.parsed_object['records'].append(dict(name='imported', info=18, section=0))
                elif change == 'extra-export':
                    fixture.parsed_object['symbols']['other'] = dict(info=18, section=1)
                else:
                    fixture.parsed_object['symbols'][support.EXPORT]['value'] = len(TEXT)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    support.object_binding(path, fixture.dependencies)
                fixture.records, fixture.parsed_object = original_records, original_object

    def test_admission_shape_seals_and_observations_are_checked(self):
        changes = (('objects', 2), ('records', 2), ('relocations', 1), ('object_capacity', 32),
                   ('code', 1), ('profile', 'other'), ('order', [1]), ('linux_memfd_seals', 0),
                   ('admitted_object_sha256', ['changed']), ('immutable_link_inputs', False))
        for field, value in changes:
            with self.subTest(field=field), mocked_build() as fixture:
                built = fixture.build()
                built['graph']['prelink'][field] = value
                with self.assertRaises(ValueError):
                    support.verify(built, fixture.dependencies)
        with mocked_build() as fixture:
            built = fixture.build()
            built['graph']['linked']['native_observations'] = [dict(actual=2)]
            with self.assertRaisesRegex(ValueError, 'observation boundary'):
                support.verify(built, fixture.dependencies)

    def test_end_rereads_compilers_objects_gate_tools_snapshots_and_inventory(self):
        members = ('objects/getcwd.o', 'objects/getcwd.compile-0.stdout',
                   'admission/linked/native_vfs_getcwd.so', 'admission/gate.o', 'admission/gate.so',
                   'admission/gate-output.bin', 'admission/gate-workspace.bin',
                   'inputs/src/x86_vfs_getcwd.hepta', 'core', 'views/report.json', 'mock-tool')
        for member in members:
            with self.subTest(member=member), mocked_build() as fixture:
                built = fixture.build()
                base = fixture.directory if member in ('core', 'views/report.json', 'mock-tool') else Path(built['output'])
                path = base / member
                path.write_bytes(path.read_bytes() + b'tampered')
                with self.assertRaises(ValueError):
                    support.verify(built, fixture.dependencies)
        with mocked_build() as fixture:
            built = fixture.build()
            (Path(built['output']) / 'objects/unrecorded').write_bytes(b'extra')
            with self.assertRaisesRegex(ValueError, 'inventory changed'):
                support.verify(built, fixture.dependencies)

    def test_changed_repository_source_is_detected_without_editing_it(self):
        with mocked_build() as fixture:
            built = fixture.build()
            original = Path.read_bytes

            def changed(path):
                payload = original(path)
                return payload + b'changed' if path == support.SOURCE else payload

            with mock.patch.object(Path, 'read_bytes', changed), self.assertRaises(ValueError):
                support.verify(built, fixture.dependencies)

    def test_two_root_loader_and_complete_loaded_text_reread(self):
        with mocked_build() as fixture:
            built = fixture.build()
            owner = mock.Mock(return_value=2)
            with mocked_loader(owner) as (loader, readback):
                function, record = support.load_library(built['graph']['linked']['path'],
                    built['object']['path'], fixture.dependencies, native=True)
                self.assertEqual(function.argtypes, [ctypes.c_void_p, ctypes.c_size_t] * 2)
                self.assertIs(function.restype, ctypes.c_uint64)
                self.assertEqual(function.loaded_text, (0x300000, TEXT))
                self.assertEqual(record['register_words'], 4)
                owner.assert_not_called()
                loader.assert_called_once()
                support.reread_loaded(function, record, fixture.dependencies)
                readback.return_value = TEXT[:-1] + b'!'
                with self.assertRaisesRegex(ValueError, 'loaded text changed'):
                    support.reread_loaded(function, record, fixture.dependencies)

    def test_loader_rejects_extra_or_changed_text_offsets_and_loaded_bytes(self):
        for change in ('tail', 'last-byte', 'offset', 'loaded'):
            with self.subTest(change=change), mocked_build() as fixture:
                built = fixture.build()
                section = fixture.parsed_library['sections']['.text']
                if change == 'tail':
                    section.update(data=TEXT + b'!', size=len(TEXT) + 1)
                elif change == 'last-byte':
                    section['data'] = TEXT[:-1] + b'!'
                elif change == 'offset':
                    fixture.parsed_library['symbols'][support.EXPORT]['value'] += 1
                with mocked_loader(mock.Mock()) as (loader, readback):
                    if change == 'loaded':
                        readback.return_value = TEXT[:-1] + b'!'
                    with self.assertRaises(ValueError):
                        support.load_library(built['graph']['linked']['path'], built['object']['path'],
                                             fixture.dependencies, native=True)
                    if change != 'loaded':
                        loader.assert_not_called()

    def test_build_failure_retains_partial_outputs_report_and_manifest(self):
        for stage in ('compiler', 'admission'):
            with self.subTest(stage=stage), mocked_build() as fixture:
                if stage == 'compiler':
                    def failed_compile(compiler, output, name, source):
                        (output / 'partial.stdout').write_bytes(b'partial compiler output')
                        raise ValueError('mock compiler failed')
                    fixture.dependencies.admission.strict.compile_twice.side_effect = failed_compile
                else:
                    def failed_admit(core, output, paths, exported, **keywords):
                        (output / 'partial.stdout').write_bytes(b'partial gate output')
                        raise ValueError('mock admission failed')
                    fixture.dependencies.admission.admit_and_link.side_effect = failed_admit
                arguments = SimpleNamespace(native=True, core_compiler=fixture.core, views_compiler_dir=fixture.views,
                                            output=fixture.directory / 'run')
                with mock.patch.object(support, 'native_dependencies', return_value=fixture.dependencies), \
                        mock.patch.object(support, 'load_library', side_effect=AssertionError('CDLL')):
                    with self.assertRaisesRegex(ValueError, 'mock .* failed'):
                        harness.run_native(arguments)
                report = json.loads((arguments.output / 'report.json').read_text())
                manifest = json.loads((arguments.output / 'artifact-manifest.json').read_text())
                self.assertEqual((report['status'], report['native_calls']), ('FAIL', 0))
                self.assertTrue(any(name.endswith('partial.stdout') for name in manifest['files']))
                self.assertIn('native/report.json', manifest['files'])


class GetcwdNativeCampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='getcwd-trace-')
        cls.trace_path = Path(cls.temporary.name) / 'calls.jsonl.gz'
        cls.owner = mock.Mock()
        cls.dependencies = SimpleNamespace(transport=simulated_transport(cls.owner))
        cls.counts = harness.counters()
        with gzip.open(cls.trace_path, 'wt', encoding='utf-8') as trace:
            harness.native_campaign(cls.owner, trace, cls.dependencies, cls.counts, native=True)
        with gzip.open(cls.trace_path, 'rt', encoding='utf-8') as trace:
            cls.first_events = [json.loads(trace.readline()), json.loads(trace.readline())]

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_all_fixtures_counts_full_roots_and_zero_call_replay(self):
        before = self.owner.call_count
        with mock.patch.object(support, 'native_dependencies', side_effect=AssertionError('native dependency')), \
                mock.patch.object(ctypes, 'CDLL', side_effect=AssertionError('CDLL')):
            replay = harness.replay_trace(self.trace_path)
        harness.check_totals(self.counts, replay, harness.preflight()['fixtures'])
        self.assertEqual(self.owner.call_count, before)
        self.assertEqual(before, 4651)
        self.assertEqual(self.dependencies.transport.invoke.call_count, 4651)
        self.assertEqual(self.counts['signed_status_counts'], harness.EXPECTED_STATUSES)
        self.assertEqual((self.counts['publications'], self.counts['refusals']), (4281, 370))
        self.assertEqual(self.counts['canary_bytes_compared'], 595328)
        self.assertEqual(self.counts['output_bytes_compared'], 8562)
        self.assertEqual(replay['additional_native_calls'], 0)
        self.assertFalse(replay['independent_semantic_proof'])
        self.assertTrue(all(len(invocation.args) == 4 for invocation in self.owner.call_args_list))

    def test_generic_invoke_transports_exactly_two_live_roots(self):
        with mock.patch.object(ctypes, 'CDLL', side_effect=AssertionError('CDLL')):
            dependencies = support.native_dependencies(native=True)
            for before in ((oracle.request(output=oracle.BASE + 4094), oracle.DIRTY),
                           (oracle.request(size=1), oracle.DIRTY), (b'', b'')):
                arguments_seen = []

                def python_owner(saved_address, saved_length, user_address, user_length):
                    arguments_seen.append((saved_address, saved_length, user_address, user_length))
                    saved = ctypes.string_at(saved_address, saved_length)
                    user = ctypes.string_at(user_address, user_length)
                    wanted = oracle.expected(saved, user)
                    if wanted.signed_status == 2:
                        offset = int.from_bytes(saved[24:32], 'little') - oracle.BASE
                        ctypes.c_ubyte.from_address(user_address + offset).value = 47
                        ctypes.c_ubyte.from_address(user_address + offset + 1).value = 0
                    return wanted.status

                observed = dependencies.transport.invoke(python_owner, before)
                wanted = oracle.expected(*before)
                self.assertEqual(observed, (wanted.status, wanted.after, harness.CANARIES, harness.CANARIES))
                self.assertEqual(len(arguments_seen), 1)
                self.assertEqual(arguments_seen[0][1::2], tuple(map(len, before)))
                self.assertNotEqual(arguments_seen[0][0], arguments_seen[0][2])

    def test_wrong_return_full_root_or_any_canary_is_retained_then_rejected(self):
        changes = ['raw-negative', 'raw-truncated', 'saved-tail', 'user-tail', 'root-count']
        changes += [f'canary-{index}' for index in range(4)] + ['both-canaries']
        for change in changes:
            for refusal in (False, True):
                case = oracle.fixture('trial', 'refusal' if refusal else 'success', size=1 if refusal else 2,
                    known_status=-34 if refusal else 2, known_phase='size' if refusal else 'publish')
                owner = mock.Mock()
                transport = simulated_transport(owner)
                original_invoke = transport.invoke.side_effect

                def altered(function, before):
                    raw, after, before_canaries, after_canaries = original_invoke(function, before)
                    after, after_canaries = list(after), list(after_canaries)
                    if change == 'raw-negative':
                        raw = -34
                    elif change == 'raw-truncated':
                        raw = (1 << 32) - 34
                    elif change in ('saved-tail', 'user-tail'):
                        selected = 0 if change == 'saved-tail' else 1
                        after[selected] = after[selected][:-1] + bytes([after[selected][-1] ^ 1])
                    elif change == 'root-count':
                        after.append(b'extra')
                    else:
                        selected = 0 if change == 'both-canaries' else int(change.split('-')[1])
                        after_canaries[selected] = after_canaries[selected][:-1] + b'!'
                        if change == 'both-canaries':
                            before_canaries = tuple(after_canaries)
                    return raw, tuple(after), before_canaries, tuple(after_canaries)

                transport.invoke.side_effect = altered
                counts, trace = harness.counters(), io.StringIO()
                with self.subTest(change=change, refusal=refusal), \
                        mock.patch.object(oracle, 'cases', return_value=iter([case])):
                    with self.assertRaises(ValueError):
                        harness.native_campaign(owner, trace, SimpleNamespace(transport=transport), counts, native=True)
                records = [json.loads(line) for line in trace.getvalue().splitlines()]
                self.assertEqual([row['event'] for row in records], ['input', 'result'])
                self.assertEqual((counts['native_calls'], counts['returned_native_calls'],
                                  counts['observations'], counts['validated_trials']), (1, 1, 1, 0))

    def test_transport_errors_bad_signature_skipped_and_duplicate_calls_have_exact_counts(self):
        case = next(oracle.cases())
        for change, attempted, returned in (('before-entry', 0, 0), ('bad-shape', 0, 0),
                ('bad-length', 0, 0), ('target-error', 1, 0), ('duplicate', 1, 1), ('skipped', 0, 0)):
            owner = mock.Mock(return_value=2)
            if change == 'target-error':
                owner.side_effect = ValueError('target error')

            def broken(function, before):
                if change == 'before-entry':
                    raise ValueError('transport error')
                arguments = (0x100000, len(before[0]), 0x200000, len(before[1]))
                if change == 'bad-shape':
                    function(*arguments[:3])
                elif change == 'bad-length':
                    function(arguments[0], 129, arguments[2], arguments[3])
                elif change != 'skipped':
                    function(*arguments)
                    if change == 'duplicate':
                        function(*arguments)
                return 2, oracle.expected(*before).after, harness.CANARIES, harness.CANARIES

            counts, trace = harness.counters(), io.StringIO()
            dependencies = SimpleNamespace(transport=SimpleNamespace(invoke=mock.Mock(side_effect=broken)))
            with self.subTest(change=change), mock.patch.object(oracle, 'cases', return_value=iter([case])):
                with self.assertRaises(ValueError):
                    harness.native_campaign(owner, trace, dependencies, counts, native=True)
            self.assertEqual((counts['invoke_attempts'], counts['native_calls'], counts['returned_native_calls']),
                             (1, attempted, returned))
            self.assertEqual(owner.call_count, attempted)
            self.assertEqual(counts['trace_events'], 2)

    def test_replay_rejects_fixture_order_bytes_metadata_outputs_canaries_and_counts(self):
        mutations = ('index', 'label', 'input', 'expectation', 'event', 'raw', 'after',
                     'both-canaries', 'count', 'refusal')
        for mutation in mutations:
            rows = deepcopy(self.first_events)
            if mutation == 'index':
                rows[0]['index'] = 1
            elif mutation == 'label':
                rows[0]['label'] = 'replaced'
            elif mutation == 'input':
                rows[0]['before'][0] = '00' + rows[0]['before'][0][2:]
            elif mutation == 'expectation':
                rows[0]['expected_raw_return'] = 0
            elif mutation == 'event':
                rows[1]['sequence'] = 7
            elif mutation == 'raw':
                rows[1]['raw_return'] = 0
            elif mutation == 'after':
                rows[1]['after'][1] = rows[1]['after'][1][:-2] + '00'
            elif mutation == 'both-canaries':
                rows[1]['canaries_before'][3] = rows[1]['canaries_after'][3] = '00' * 32
            elif mutation == 'count':
                rows[1]['native_calls'] = 2
            else:
                rows[1]['refusal'] = True
            path = Path(self.temporary.name) / 'tampered.jsonl.gz'
            with gzip.open(path, 'wt', encoding='utf-8') as trace:
                for row in rows:
                    trace.write(json.dumps(row) + '\n')
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError,
                    'fixture/order/input|result order|result differs|roots differ|canaries differ|accounting|classification'):
                harness.replay_trace(path)

    def test_replay_rejects_missing_and_extra_records(self):
        path = Path(self.temporary.name) / 'length-tamper.jsonl.gz'
        for rows in ([], self.first_events[:1], self.first_events):
            with gzip.open(path, 'wt', encoding='utf-8') as trace:
                for row in rows:
                    trace.write(json.dumps(row) + '\n')
            with self.assertRaisesRegex(ValueError, 'truncated'):
                harness.replay_trace(path)
        path.write_bytes(self.trace_path.read_bytes())
        with gzip.open(path, 'at', encoding='utf-8') as trace:
            trace.write(json.dumps(self.first_events[0]) + '\n')
        with self.assertRaisesRegex(ValueError, 'extra records'):
            harness.replay_trace(path)

    def test_totals_reject_added_calls_and_shared_false_byte_counts(self):
        replay = harness.replay_trace(self.trace_path)
        fixtures = harness.preflight()['fixtures']
        for name in ('invoke_attempts', 'native_calls', 'returned_native_calls', 'observations',
                     'validated_trials', 'exact_root_bytes_compared'):
            campaign, changed_replay = deepcopy(self.counts), deepcopy(replay)
            campaign[name] += 1
            if name in changed_replay:
                changed_replay[name] += 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                harness.check_totals(campaign, changed_replay, fixtures)

    def test_complete_mocked_entrypoint_manifest_and_final_rereads(self):
        with mocked_build() as fixture:
            owner = mock.Mock()
            fixture.dependencies.transport = simulated_transport(owner)
            arguments = SimpleNamespace(native=True, core_compiler=fixture.core, views_compiler_dir=fixture.views,
                                        output=fixture.directory / 'run')
            with mock.patch.object(support, 'native_dependencies', return_value=fixture.dependencies), \
                    mock.patch.object(support, 'verify', wraps=support.verify) as verify, \
                    mock.patch.object(support, 'reread_loaded', wraps=support.reread_loaded) as reread, \
                    mocked_loader(owner):
                report = harness.run_native(arguments)
            self.assertEqual((report['status'], report['native_calls']), ('PASS', 4651))
            self.assertEqual((verify.call_count, reread.call_count, owner.call_count), (2, 1, 4651))
            self.assertFalse(report['runtime_qualified'])
            self.assertEqual(report['full_linux_acceptance'], 'HOLD')
            manifest = json.loads((arguments.output / 'artifact-manifest.json').read_text())
            self.assertNotIn('report.json', manifest['files'])
            self.assertIn('native/report.json', manifest['files'])
            self.assertIn('calls.jsonl.gz', manifest['files'])
            for name, recorded in manifest['files'].items():
                self.assertEqual(support.identity(arguments.output / name), recorded)
            self.assertEqual(support.identity(arguments.output / 'artifact-manifest.json'), report['artifact_manifest'])

    def test_failed_trial_retains_complete_observation_and_nonzero_failure(self):
        with mocked_build() as fixture:
            owner = mock.Mock()
            transport = simulated_transport(owner)
            original_invoke = transport.invoke.side_effect

            def changed(function, before):
                raw, after, before_canaries, after_canaries = original_invoke(function, before)
                return raw, (after[0], after[1][:-1] + b'!'), before_canaries, after_canaries

            transport.invoke.side_effect = changed
            fixture.dependencies.transport = transport
            arguments = SimpleNamespace(native=True, core_compiler=fixture.core, views_compiler_dir=fixture.views,
                                        output=fixture.directory / 'run')
            with mock.patch.object(support, 'native_dependencies', return_value=fixture.dependencies), mocked_loader(owner):
                with self.assertRaisesRegex(ValueError, 'complete roots differ'):
                    harness.run_native(arguments)
            report = json.loads((arguments.output / 'report.json').read_text())
            with gzip.open(arguments.output / 'calls.jsonl.gz', 'rt', encoding='utf-8') as trace:
                rows = [json.loads(line) for line in trace]
            self.assertEqual((report['status'], report['native_calls']), ('FAIL', 1))
            self.assertEqual((report['campaign']['returned_native_calls'], report['campaign']['validated_trials']), (1, 0))
            self.assertEqual(len(rows), 2)
            self.assertEqual(bytes.fromhex(rows[1]['after'][1])[-1:], b'!')
            self.assertIn('artifact_manifest', report)


if __name__ == '__main__':
    unittest.main()
