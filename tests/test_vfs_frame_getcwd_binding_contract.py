"""Check the installed getcwd frame's build-input closure without native work."""
from __future__ import annotations

from contextlib import ExitStack
import copy
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Frame binding tests require Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_vfs_frame_getcwd as author
import disk_init_memory_build_support as memory


class FrameGetcwdBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = memory.FRAME_SOURCE.read_bytes()
        cls.abi_bytes = memory.FRAME_ABI.read_bytes()
        cls.contract = json.loads(cls.abi_bytes)
        cls.predecessor, cls.previous_abi = author.inverse(cls.source, cls.abi_bytes)
        cls.binding = memory.frame_source_binding()

    def rejected_file(self, attribute, contents):
        with tempfile.TemporaryDirectory(prefix='heptakernel-getcwd-binding-') as directory:
            selected = Path(directory) / attribute
            selected.write_bytes(contents)
            with patch.object(memory, attribute, selected):
                with self.assertRaises((AssertionError, ValueError)):
                    memory.frame_source_binding()

    def test_installed_pair_has_exact_identity_and_schema(self):
        self.assertEqual(self.binding['source']['sha256'], hashlib.sha256(self.source).hexdigest())
        self.assertEqual(self.binding['source']['bytes'], 165429)
        self.assertEqual(self.binding['abi']['sha256'], hashlib.sha256(self.abi_bytes).hexdigest())
        self.assertEqual(self.binding['abi']['bytes'], 24962)
        self.assertEqual(self.binding['contract'], self.contract)
        self.assertEqual(self.contract['schema'], 'heptakernel.x86-vfs-frame-bridge-abi.v4')

    def test_inverse_is_rechecked_by_unchanged_previous_author(self):
        with patch.object(memory.frame_author, 'compose', wraps=memory.frame_author.compose) as compose:
            observed = memory.frame_source_binding()
        compose.assert_called_once_with(self.predecessor)
        self.assertEqual(observed['getcwd_exact_predecessor'], {
            'source_sha256': hashlib.sha256(self.predecessor).hexdigest(),
            'abi_sha256': hashlib.sha256(self.previous_abi).hexdigest(),
            'previous_author_recomposition_byte_identical': True,
        })
        self.assertEqual(observed['previous_author']['sha256'], author.PREVIOUS_AUTHOR_SHA256)

    def test_previous_author_bytes_are_pinned_before_execution(self):
        with patch.object(memory.frame_author, 'compose', side_effect=RuntimeError('must not execute')) as compose:
            self.rejected_file('PREVIOUS_FRAME_AUTHOR', memory.PREVIOUS_FRAME_AUTHOR.read_bytes() + b'\n')
        compose.assert_not_called()

    def test_changed_frame_source_is_rejected(self):
        self.rejected_file('FRAME_SOURCE', self.source + b'\n')

    def test_changed_owner_source_is_rejected(self):
        self.rejected_file('GETCWD_SOURCE', memory.GETCWD_SOURCE.read_bytes() + b'\n')

    def test_changed_owner_abi_is_rejected(self):
        self.rejected_file('GETCWD_ABI', memory.GETCWD_ABI.read_bytes() + b'\n')

    def test_malformed_and_noncanonical_frame_abi_are_rejected(self):
        for malformed in (b'{', b'[]', self.abi_bytes + b'\n'):
            with self.subTest(contents=malformed[:16]):
                self.rejected_file('FRAME_ABI', malformed)

    def test_partial_generation_cannot_enter_build(self):
        self.rejected_file('FRAME_SOURCE', self.predecessor)
        self.rejected_file('FRAME_ABI', self.previous_abi)

    def test_candidate_metadata_drift_is_rejected(self):
        changes = (
            (('schema',), 'heptakernel.x86-vfs-frame-bridge-abi.v3'),
            (('ordinary_graph_objects',), 33),
            (('getcwd_owner', 'syscall_number'), 80),
            (('getcwd_owner', 'full64_component_result_retained'), False),
            (('getcwd_owner', 'same_user_view'), False),
            (('getcwd_owner', 'saved_context_view', 'offset'), 13535),
            (('getcwd_owner', 'saved_context_view', 'bytes'), 127),
            (('getcwd_owner', 'saved_loan_ends_before_prepare_result'), False),
            (('getcwd_authoring', 'pattern_author_sha256'), '0' * 64),
            (('getcwd_authoring', 'guest_boots'), 1),
            (('getcwd_authoring', 'execution_qualified'), True),
        )
        for location, replacement in changes:
            with self.subTest(location=location):
                changed = copy.deepcopy(self.contract)
                target = changed
                for key in location[:-1]:
                    target = target[key]
                target[location[-1]] = replacement
                self.rejected_file('FRAME_ABI', author.encoded(changed))

    def test_complete_author_and_owner_inputs_are_in_build_closure(self):
        required = {
            memory.FRAME_SOURCE, memory.FRAME_ABI, memory.FRAME_AUTHOR,
            memory.PREVIOUS_FRAME_AUTHOR, memory.frame_author.PREVIOUS_AUTHOR,
            memory.GETCWD_SOURCE, memory.GETCWD_ABI,
            Path(memory.getcwd_owner.__file__).resolve(),
            Path(memory.getcwd_owner.author.__file__).resolve(),
        }
        self.assertEqual(memory.frame_source_paths(), required)
        self.assertTrue(required.issubset(set(memory.source_paths())))
        self.assertTrue(all(selected.is_file() for selected in required))

    def test_bound_owner_identities_match_actual_files(self):
        for field, selected in (
            ('author', memory.FRAME_AUTHOR),
            ('previous_author', memory.PREVIOUS_FRAME_AUTHOR),
            ('getcwd_source', memory.GETCWD_SOURCE),
            ('getcwd_abi', memory.GETCWD_ABI),
        ):
            with self.subTest(field=field):
                original = selected.read_bytes()
                self.assertEqual(self.binding[field], {
                    'path': str(selected), 'bytes': len(original),
                    'sha256': hashlib.sha256(original).hexdigest(),
                })
        body = author.component_body(memory.GETCWD_SOURCE.read_bytes(), memory.GETCWD_ABI.read_bytes())
        self.assertEqual(self.binding['getcwd_body_sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(self.binding['getcwd_source_lineage'], self.contract['getcwd_authoring'])

    def test_binding_does_not_execute_compile_or_write(self):
        selected_paths = memory.frame_source_paths()
        original = {selected: selected.read_bytes() for selected in selected_paths}
        with ExitStack() as stack:
            for target in ('run', 'check_output', 'Popen'):
                stack.enter_context(patch.object(subprocess, target, side_effect=AssertionError('external process')))
            stack.enter_context(patch.object(ctypes, 'CDLL', side_effect=AssertionError('native library')))
            stack.enter_context(patch.object(Path, 'write_bytes', side_effect=AssertionError('source write')))
            stack.enter_context(patch.object(Path, 'write_text', side_effect=AssertionError('source write')))
            observed = memory.frame_source_binding()
        self.assertEqual(observed, self.binding)
        self.assertEqual(original, {selected: selected.read_bytes() for selected in selected_paths})

    def test_graph_expectations_do_not_become_execution_credit(self):
        self.assertEqual(tuple(self.contract[key] for key in (
            'ordinary_graph_objects', 'ordinary_abi_records',
            'ordinary_rel32_calls', 'ordinary_prelink_capacity')), (32, 68, 42, 32))
        lineage = self.contract['getcwd_authoring']
        self.assertEqual(tuple(lineage[key] for key in (
            'native_compilations', 'native_calls', 'guest_boots')), (0, 0, 0))
        self.assertFalse(lineage['execution_qualified'])
        self.assertFalse(lineage['runtime_integrated'])
        self.assertFalse(self.contract['getcwd_owner']['usercopy_integrated'])
        self.assertEqual(self.contract['getcwd_owner']['caller_preconditions']['fixed_cwd'], '/')

    def test_memory_qualification_rejects_optimized_python(self):
        program = f'import sys;sys.path[:0]=[{str(ROOT / "tests")!r},{str(ROOT / "tools")!r}];import disk_init_memory_build_support'
        for optimized in ('-O', '-OO'):
            with self.subTest(optimized=optimized):
                result = subprocess.run([sys.executable, optimized, '-I', '-S', '-B', '-c', program],
                                        cwd='/', capture_output=True, text=True, timeout=20, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Native qualification requires Python assertions', result.stderr)

    def test_isolated_entrypoint_works_outside_repository(self):
        result = subprocess.run([
            sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
            'FrameGetcwdBindingTests.test_installed_pair_has_exact_identity_and_schema',
        ], cwd='/', capture_output=True, text=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Ran 1 test', result.stderr)


if __name__ == '__main__':
    unittest.main()
