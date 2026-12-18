#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Progress-channel tests; no native compiler, runtime verifier or guest runs."""
from __future__ import annotations
import ast
from contextlib import redirect_stderr, redirect_stdout
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import disk_init_fionbio_progress as progress
import ensure_disk_init_fionbio_runtime as ensure

BASE_COMMIT = '6010701fcdd646f484066840c5e0c72306907e4c'
BASE_AST = {
    "tools/build_disk_init_fionbio_runtime.py": {
        "git_blob_sha1": "f4d3b333bc8cca927026c66613fe917950862715",
        "ast_sha256": "8a50f3e7c60e3fdac8d51eae44ed145734e22c8e8b96d28219b67f892bb7ded8",
        "assert_count": 641
    },
    "tools/ensure_disk_init_fionbio_runtime.py": {
        "git_blob_sha1": "47b3a698d3e7d0e7eb1972228ee45b49f3ed4d56",
        "ast_sha256": "f86f5a48515ec6b6d0590194e97e4d98f9668830f92c5d3b84ab96c070085cfb",
        "assert_count": 0
    },
    "tests/disk_init_fionbio_usercopy_closure.py": {
        "git_blob_sha1": "c051eb6f6eefab6945aacef7d6e5fc4dd9a0c183",
        "ast_sha256": "56ab546ee2203d69a3728748a94cc18d092d5634ba317b9ad58996d97ce53a7e",
        "assert_count": 111
    }
}
EXPECTED_REMOVALS = {
    'tools/build_disk_init_fionbio_runtime.py': dict(imports=1, calls=83, scopes=6, sources=1, options=0, exits=0),
    'tools/ensure_disk_init_fionbio_runtime.py': dict(imports=1, calls=0, scopes=1, sources=0, options=1, exits=1),
    'tests/disk_init_fionbio_usercopy_closure.py': dict(imports=1, calls=0, scopes=1, sources=0, options=0, exits=1),
}


def structural(node):
    if isinstance(node, bytes):
        return {'bytes': node.hex()}
    if node is Ellipsis:
        return {'constant': 'Ellipsis'}
    if isinstance(node, ast.AST):
        # Empty optional fields differ between Python releases. Preserve every
        # operation and nonempty field, including their order.
        return {'node': type(node).__name__, **{name: structural(value)
            for name, value in ast.iter_fields(node) if value is not None and value != []}}
    if isinstance(node, list):
        return [structural(item) for item in node]
    return node


def fingerprint(node):
    return hashlib.sha256(json.dumps(structural(node), sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class WithoutProgress(ast.NodeTransformer):
    """Remove only declared observational syntax, never original gates."""
    def __init__(self):
        self.counts = dict(imports=0, calls=0, scopes=0, sources=0, options=0, exits=0)

    def visit_Import(self, node):
        if [(item.name, item.asname) for item in node.names] == [('disk_init_fionbio_progress', 'progress_log')]:
            self.counts['imports'] += 1
            return None
        return node

    def visit_With(self, node):
        if len(node.items) == 1:
            call = node.items[0].context_expr
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and \
                    isinstance(call.func.value, ast.Name) and call.func.value.id == 'progress_log':
                assert call.func.attr in ('phase', 'observe', 'command')
                self.counts['scopes'] += 1
                result = []
                for child in node.body:
                    value = self.visit(child)
                    result.extend(value if isinstance(value, list) else [value] if value is not None else [])
                return result
        return self.generic_visit(node)

    def visit_Call(self, node):
        node = self.generic_visit(node)
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and \
                node.func.value.id == 'progress_log' and node.func.attr == 'call':
            assert len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
            self.counts['calls'] += 1
            return ast.Call(func=node.args[1], args=node.args[2:], keywords=node.keywords)
        allowed = ast.parse('progress.subprocess_options()', mode='eval').body
        kept = []
        for item in node.keywords:
            if item.arg is None and structural(item.value) == structural(allowed):
                assert structural(node.func) == structural(ast.parse('subprocess.run', mode='eval').body)
                self.counts['options'] += 1
            else:
                kept.append(item)
        node.keywords = kept
        return node

    def visit_Assign(self, node):
        allowed = [ast.parse(value).body[0] for value in (
            'progress.exit_code = status', 'worker_progress.exit_code = result.returncode')]
        if any(structural(node) == structural(value) for value in allowed):
            self.counts['exits'] += 1
            return None
        return self.generic_visit(node)

    def visit_BinOp(self, node):
        node = self.generic_visit(node)
        allowed = ast.parse('{Path(progress_log.__file__).resolve()}', mode='eval').body
        if isinstance(node.op, ast.BitOr) and structural(node.left) == structural(allowed):
            self.counts['sources'] += 1
            return node.right
        return node


def events(path):
    raw = Path(path).read_bytes()
    complete, _, tail = raw.rpartition(b'\n')
    if not complete and not raw.endswith(b'\n'):
        return [], raw
    return [json.loads(line) for line in complete.splitlines() if line], tail


CHILD = r'''
import json,os,subprocess,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import disk_init_fionbio_progress as progress
output=Path(sys.argv[2]);mode=sys.argv[3]
if mode=='closed-stdin':os.close(0)
with progress.observe(output):
 with progress.phase('fixture.'+mode):
  if mode=='closed-stdin':
   assert progress._CURRENT.get().fd>=3
   try:os.fstat(0)
   except OSError:pass
   else:raise AssertionError('progress occupied stdin')
  if mode=='abort':os._exit(9)
  if mode=='fail':
   sys.stdout.write('before\n');sys.stdout.flush()
   sys.stderr.write('fixture failed\n');sys.stderr.flush()
   raise SystemExit(7)
  if mode=='leak':
   value=json.loads(os.environ[progress.CHANNEL_ENV]);own=progress._CURRENT.get().fd
   original=os.fstat(own)
   probe='import json,os,sys\nleaks=[]\nfor name in sys.argv[1:]:\n try:\n  row=os.fstat(int(name));leaks.append([row.st_dev,row.st_ino])\n except OSError:pass\nprint(json.dumps(leaks))'
   child=subprocess.run([sys.executable,'-c',probe,str(own),str(value['fd'])],capture_output=True,close_fds=False,check=True)
   assert [original.st_dev,original.st_ino] not in json.loads(child.stdout)
  if mode=='partial':os.write(progress._CURRENT.get().fd,b'{"incomplete_record":')
  sys.stdout.write('{"fixture":"done"}\n')
'''


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='hepta-progress-test-')
        self.root = Path(self.directory.name)
        self.output = self.root / 'attempt' / 'build'
        self.output.mkdir(parents=True)
        self.script = self.root / 'protocol.py'
        self.script.write_text(CHILD)

    def tearDown(self):
        self.directory.cleanup()

    def argv(self, mode='ok'):
        return [sys.executable, '-B', str(self.script), str(ROOT / 'tools'), str(self.output), mode]

    def invoke(self, mode='ok', directory=None, stem='build'):
        directory = directory or self.output.parent
        directory.mkdir(parents=True, exist_ok=True)
        command = self.argv(mode)
        status = ensure.run_logged(command, directory, stem)
        self.assertEqual(json.loads((directory / (stem + '.command.json')).read_text()), command)
        self.assertEqual(json.loads((directory / (stem + '.status.json')).read_text()), {'exit_code': status})
        return status, directory

    def test_no_channel_is_inert(self):
        value = object()
        observed = []
        def action(first, *, second):
            observed.append((first, second))
            return value
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), redirect_stdout(stdout), redirect_stderr(stderr):
            with progress.observe(self.output):
                self.assertIs(progress.call('fixture', action, 7, second='x'), value)
        self.assertEqual(observed, [(7, 'x')])
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ('', ''))
        self.assertEqual(list(self.root.rglob('*.progress.jsonl')), [])

    def test_exact_subprocess_protocol_and_nested_phases(self):
        code, directory = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual((directory / 'build.stdout').read_bytes(), b'{"fixture":"done"}\n')
        self.assertEqual((directory / 'build.stderr').read_bytes(), b'')
        rows, tail = events(directory / 'build.progress.jsonl')
        self.assertEqual(tail, b'')
        starts = {row['id']: row for row in rows if row['event'] == 'start'}
        ends = {row['id']: row for row in rows if row['event'] == 'end'}
        self.assertEqual(len(starts), 2)
        self.assertEqual(set(starts), set(ends))
        outer = next(row for row in starts.values() if row['phase'] == 'ensure.build')
        inner = next(row for row in starts.values() if row['phase'] == 'fixture.ok')
        self.assertEqual(inner['parent'], outer['id'])
        self.assertNotEqual(inner['pid'], outer['pid'])
        for key, row in ends.items():
            self.assertEqual(row['schema'], progress.SCHEMA)
            self.assertEqual(row['state'], 'returned')
            self.assertEqual(starts[key]['state'], 'incomplete')
            self.assertGreaterEqual(row['monotonic_ns'], starts[key]['monotonic_ns'])
            self.assertEqual(row['duration_seconds'], (row['monotonic_ns'] - starts[key]['monotonic_ns']) / 1e9)
        self.assertEqual(ends[outer['id']]['exit_code'], 0)
        self.assertEqual(stat.S_IMODE((directory / 'build.progress.jsonl').stat().st_mode), 0o600)

    def test_failed_child_retains_original_code_and_streams(self):
        code, directory = self.invoke('fail')
        self.assertEqual(code, 7)
        self.assertEqual((directory / 'build.stdout').read_bytes(), b'before\n')
        self.assertEqual((directory / 'build.stderr').read_bytes(), b'fixture failed\n')
        rows, tail = events(directory / 'build.progress.jsonl')
        self.assertFalse(tail)
        ends = [row for row in rows if row['event'] == 'end']
        self.assertTrue(ends)
        self.assertTrue(all(row['state'] == 'failed' for row in ends))
        self.assertEqual(next(row for row in ends if row['phase'] == 'ensure.build')['exit_code'], 7)
        self.assertEqual(next(row for row in ends if row['phase'] == 'fixture.fail')['exception_type'], 'SystemExit')

    def test_aborted_child_has_no_manufactured_end(self):
        code, directory = self.invoke('abort')
        self.assertEqual(code, 9)
        rows, tail = events(directory / 'build.progress.jsonl')
        self.assertFalse(tail)
        child = next(row for row in rows if row['phase'] == 'fixture.abort')
        self.assertEqual(child['event'], 'start')
        self.assertEqual(child['state'], 'incomplete')
        self.assertFalse(any(row['event'] == 'end' and row['id'] == child['id'] for row in rows))
        self.assertEqual(rows[-1]['exit_code'], 9)
        self.assertEqual(rows[-1]['state'], 'failed')

    def test_logging_open_failure_does_not_change_command(self):
        with mock.patch.object(progress, '_new_sink', side_effect=PermissionError(errno.EACCES, 'fixture')):
            code, directory = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual((directory / 'build.stdout').read_bytes(), b'{"fixture":"done"}\n')
        self.assertEqual((directory / 'build.stderr').read_bytes(), b'')
        self.assertFalse((directory / 'build.progress.jsonl').exists())

    def test_original_exception_survives_append_failure(self):
        error = RuntimeError('original marker')
        def original_site():
            raise error
        with progress.command(self.output.parent, 'build') as command:
            with mock.patch.dict(os.environ, command.subprocess_options()['env'], clear=True):
                with progress.observe(self.output):
                    patcher = mock.patch.object(progress.os, 'write', side_effect=OSError(errno.ENOSPC, 'fixture'))
                    try:
                        with progress.phase('fixture.error'):
                            patcher.start()
                            original_site()
                    except RuntimeError as actual:
                        self.assertIs(actual, error)
                        names = []
                        tb = actual.__traceback__
                        while tb is not None:
                            names.append(tb.tb_frame.f_code.co_name)
                            tb = tb.tb_next
                        self.assertEqual(names[-1], 'original_site')
                    else:
                        self.fail('original exception suppressed')
                    finally:
                        patcher.stop()
        rows, _ = events(self.output.parent / 'build.progress.jsonl')
        self.assertFalse(any(row['event'] == 'end' and row['phase'] == 'fixture.error' for row in rows))

    def test_logging_fault_during_unwind_cannot_replace_baseexception(self):
        class LoggingFault(BaseException):
            pass
        original = KeyboardInterrupt('original interruption')
        with progress.command(self.output.parent, 'build') as command:
            with mock.patch.dict(os.environ, command.subprocess_options()['env'], clear=True):
                with progress.observe(self.output):
                    patcher = mock.patch.object(progress._Phase, '_finish', side_effect=LoggingFault())
                    try:
                        with progress.phase('fixture.interrupted'):
                            patcher.start()
                            raise original
                    except KeyboardInterrupt as error:
                        self.assertIs(error, original)
                    finally:
                        patcher.stop()

    def test_short_append_leaves_all_writers_disabled(self):
        code, directory = self.invoke('partial')
        self.assertEqual(code, 0)
        rows, tail = events(directory / 'build.progress.jsonl')
        self.assertEqual(tail, b'{"incomplete_record":')
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row['event'] == 'start' and row['state'] == 'incomplete' for row in rows))
        self.assertEqual((directory / 'build.stderr').read_bytes(), b'')

    def test_progress_descriptors_do_not_leak_to_descendants(self):
        code, directory = self.invoke('leak')
        self.assertEqual(code, 0)
        self.assertEqual((directory / 'build.stderr').read_bytes(), b'')

    def test_inherited_descriptor_never_occupies_closed_stdin(self):
        code, directory = self.invoke('closed-stdin')
        self.assertEqual(code, 0, (directory / 'build.stderr').read_text())
        self.assertEqual((directory / 'build.stdout').read_bytes(), b'{"fixture":"done"}\n')
        self.assertEqual((directory / 'build.stderr').read_bytes(), b'')

    def test_interrupted_entry_closes_descriptor_and_restores_parent(self):
        for method in ('_start', '__enter__'):
            with self.subTest(interrupted_method=method):
                command = progress.command(self.output.parent, 'entry-' + method)
                descriptor = command.sink.fd
                original_parent = progress._PARENT.get()
                original_method = getattr(progress._Phase, method)
                interruption = KeyboardInterrupt('entry interrupted')
                def interrupted(instance):
                    original_method(instance)
                    raise interruption
                try:
                    with mock.patch.object(progress._Phase, method, interrupted):
                        with self.assertRaises(KeyboardInterrupt) as caught:
                            with command:
                                self.fail('interrupted context body executed')
                    self.assertIs(caught.exception, interruption)
                    self.assertEqual(progress._PARENT.get(), original_parent)
                    self.assertIsNone(command.sink.fd)
                    with self.assertRaises(OSError) as closed:
                        os.fstat(descriptor)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                    rows, tail = events(self.output.parent / ('entry-' + method + '.progress.jsonl'))
                    self.assertFalse(tail)
                    self.assertEqual(len(rows), 1)
                    self.assertEqual((rows[0]['event'], rows[0]['state']), ('start', 'incomplete'))
                finally:
                    progress._PARENT.set(original_parent)
                    command.sink.close()

    def test_invalid_channels_are_inert(self):
        log = self.root / 'manual.progress.jsonl'
        fd = os.open(log, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        other = self.root / 'other.progress.jsonl'
        other.write_bytes(b'')
        link = self.root / 'link.progress.jsonl'
        link.symlink_to(log)
        try:
            variants = [
                '{', 'x' * 4097,
                json.dumps(dict(fd=True, path=str(log), parent='x')),
                json.dumps(dict(fd=1, path=str(log), parent='x')),
                json.dumps(dict(fd=fd, path=str(other), parent='x')),
                json.dumps(dict(fd=fd, path=str(link), parent='x')),
            ]
            for token in variants:
                with self.subTest(token=token[:80]), mock.patch.dict(os.environ, {progress.CHANNEL_ENV: token}):
                    with progress.observe(self.output):
                        self.assertEqual(progress.call('fixture.invalid', lambda: 31), 31)
                self.assertEqual(log.read_bytes(), b'')
            hard = self.root / 'hard.progress.jsonl'
            os.link(log, hard)
            with mock.patch.dict(os.environ, {progress.CHANNEL_ENV: json.dumps(dict(fd=fd, path=str(log), parent='x'))}):
                with progress.observe(self.output):
                    progress.call('fixture.hardlink', lambda: None)
            self.assertEqual(log.read_bytes(), b'')
        finally:
            os.close(fd)

    def test_channel_inside_build_is_refused(self):
        with progress.command(self.output, 'unsafe') as command:
            path = self.output / 'unsafe.progress.jsonl'
            before = path.read_bytes()
            with mock.patch.dict(os.environ, command.subprocess_options()['env'], clear=True):
                with progress.observe(self.output):
                    progress.call('fixture.inside', lambda: None)
            self.assertEqual(path.read_bytes(), before)

    def test_stdout_alias_is_refused(self):
        script = 'import sys;sys.path.insert(0,sys.argv[1]);import disk_init_fionbio_progress as p\nwith p.observe(sys.argv[2]):p.call("fixture.alias",lambda:None)\n'
        with progress.command(self.output.parent, 'alias') as command:
            path = self.output.parent / 'alias.progress.jsonl'
            before = path.read_bytes()
            result = subprocess.run([sys.executable, '-B', '-c', script, str(ROOT / 'tools'), str(self.output)],
                stdout=command.sink.fd, stderr=subprocess.PIPE, **command.subprocess_options())
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, b'')
            self.assertEqual(path.read_bytes(), before)

    def test_external_progress_cannot_change_original_artifact_manifest(self):
        source = (ROOT / 'tests/test_x86_virtio_blk_legacy.py').read_text()
        function = next(node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == 'artifact_manifest')
        space = {'Path': Path, 'json': json, 'sha': lambda raw: hashlib.sha256(raw).hexdigest()}
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<original-artifact-manifest>', 'exec'), space)
        (self.output / 'object.bin').write_bytes(bytes(range(256)))
        (self.output / 'report.json').write_text('{"fixture":true}\n')
        with progress.command(self.output.parent, 'build') as command:
            with mock.patch.dict(os.environ, command.subprocess_options()['env'], clear=True):
                with progress.observe(self.output):
                    receipt = progress.call('fixture.manifest', space['artifact_manifest'], self.output)
                    before = {str(path.relative_to(self.output)): path.read_bytes() for path in self.output.rglob('*') if path.is_file()}
                    progress.call('fixture.later-readback', lambda: 0)
        after = {str(path.relative_to(self.output)): path.read_bytes() for path in self.output.rglob('*') if path.is_file()}
        self.assertEqual(after, before)
        self.assertEqual(receipt['files'], 1)
        manifest = json.loads((self.output / 'artifact-manifest.json').read_text())
        self.assertEqual(set(manifest), {'object.bin'})
        self.assertEqual(hashlib.sha256((self.output / 'artifact-manifest.json').read_bytes()).hexdigest(), receipt['sha256'])

    def test_verification_log_does_not_change_selected_revision(self):
        for name in ('report.json', 'guest.elf', 'guest32.elf'):
            (self.output / name).write_bytes(name.encode())
        before = {path.name: path.read_bytes() for path in self.output.iterdir()}
        verification = self.root / 'verification' / 'new-attempt'
        code, directory = self.invoke(directory=verification, stem='verify')
        self.assertEqual(code, 0)
        self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, before)
        self.assertTrue((directory / 'verify.progress.jsonl').is_file())
        self.assertFalse(list(self.output.rglob('*.progress.jsonl')))

    def test_timeout_and_spawn_failure_keep_original_mapping(self):
        command = self.argv()
        failures = [(subprocess.TimeoutExpired(command, 7200), 124, b''),
                    (OSError(errno.ENOENT, 'fixture missing executable'), 127, None)]
        for index, (failure, wanted, stderr) in enumerate(failures):
            directory = self.root / ('failure-' + str(index))
            directory.mkdir()
            with mock.patch.object(ensure.subprocess, 'run', side_effect=failure) as run:
                status = ensure.run_logged(command, directory, 'build')
            self.assertEqual(status, wanted)
            self.assertEqual(run.call_args.args, (command,))
            self.assertEqual(run.call_args.kwargs['timeout'], 7200)
            self.assertEqual(run.call_args.kwargs['stdin'], subprocess.DEVNULL)
            self.assertFalse(run.call_args.kwargs['check'])
            self.assertEqual((directory / 'build.stderr').read_bytes(), stderr if stderr is not None else (str(failure)+'\n').encode())
            self.assertEqual((directory / 'build.stdout').read_bytes(), b'')
            rows, tail = events(directory / 'build.progress.jsonl')
            self.assertFalse(tail)
            self.assertEqual(rows[-1]['state'], 'failed')
            self.assertEqual(rows[-1]['exit_code'], wanted)

    def test_closure_direct_cli_import_needs_no_pythonpath(self):
        environment = dict(os.environ)
        environment.pop('PYTHONPATH', None)
        environment.pop(progress.CHANNEL_ENV, None)
        result = subprocess.run([sys.executable, '-B',
            str(ROOT / 'tests/disk_init_fionbio_usercopy_closure.py'), '--help'],
            cwd=self.root, env=environment, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        self.assertIn(b'usage:', result.stdout)

    def test_original_production_operations_are_structurally_unchanged(self):
        self.assertEqual(set(BASE_AST), set(EXPECTED_REMOVALS))
        for name, expected in BASE_AST.items():
            with self.subTest(path=name):
                normalizer = WithoutProgress()
                normalized = normalizer.visit(ast.parse((ROOT / name).read_text()))
                self.assertEqual(normalizer.counts, EXPECTED_REMOVALS[name])
                self.assertEqual(fingerprint(normalized), expected['ast_sha256'])
                self.assertEqual(sum(isinstance(node, ast.Assert) for node in ast.walk(normalized)), expected['assert_count'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
