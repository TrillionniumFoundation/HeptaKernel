#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Filesystem and subprocess publication contracts with explicitly fake tools.

No HIA compiler, native image, transport proof or guest is qualified here.
The temporary drivers exercise process isolation and failure publication.
"""
from __future__ import annotations
import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('owned_current_cache',
    ROOT / 'tools/ensure_disk_init_getcwd_owned_current.py')
cache = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cache)

DRIVER = r'''
import hashlib,json,os,pathlib,sys
args=sys.argv[1:]
def value(name):return args[args.index(name)+1]
def put(path,data):
 path.parent.mkdir(parents=True,exist_ok=True)
 path.write_text(json.dumps(data,sort_keys=True)+"\n")
def ident(path):
 raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
source=pathlib.Path(__file__).name=="source-builder.py"
verify="--verify-only" in args
stage=("source" if source else "transport")+("-verify" if verify else "-build")
state=pathlib.Path(os.environ["OWNED_CACHE_TEST_STATE"])
with state.open("a") as stream:
 stream.write(json.dumps(dict(stage=stage,pid=os.getpid(),isolated=sys.flags.isolated,
    no_site=sys.flags.no_site,dont_write_bytecode=sys.dont_write_bytecode))+"\n")
fail=pathlib.Path(os.environ["OWNED_CACHE_TEST_FAIL"])
if fail.exists() and fail.read_text()==stage:
 print("intentional offline fixture failure",file=sys.stderr)
 sys.exit(17)
if verify:
 assert pathlib.Path(value("--verify-only")).is_file()
else:
 output=pathlib.Path(value("--output"));output.mkdir(parents=True,exist_ok=False)
 claims=dict(runtime_qualified=False,guest_qualified=False,default_runtime_integrated=False,
   unified_mixed_profile_gate_claimed=False,full_linux_acceptance="HOLD")
 if source:
  directory=output/"image";directory.mkdir()
  linked=directory/"guest.elf";image=directory/"guest32.elf"
  linked.write_bytes(b"OFFLINE FAKE ELF64; NEVER EXECUTABLE")
  image.write_bytes(b"OFFLINE FAKE ELF32; NEVER EXECUTABLE")
  linkreport=dict(schema="heptakernel.disk-init-getcwd-owned-current-linked-image.v1",
    status="LINKED",linked=ident(linked),image=ident(image))
  put(directory/"link-report.json",linkreport)
  compiler_args={args[n][2:]:args[n+1] for n in range(0,len(args),2) if args[n]!="--output"}
  report=dict(schema="heptakernel.disk-init-getcwd-owned-current-source-build.v1",
    status="BUILT",stage="complete",output=str(output),built_from_source=True,
    all_sources_and_children_reread=True,linked_object_count=102,compiler_arguments=compiler_args,
    children=dict(image=ident(directory/"link-report.json")),**claims)
  report.update({name:linkreport[name] for name in ("linked","image")})
 else:
  report=dict(schema="heptakernel.disk-init-getcwd-owned-current-transport-proof.v1",
    status="PASS",output=str(output),complete_current_image_verified=True,
    all_sources_and_inputs_reread=True,image_report=ident(pathlib.Path(value("--image-report"))),
    compiler_invocations=0,linker_invocations=0,guest_executions=0,native_executions=0,
    privileged_host_executions=0,**claims)
 put(output/"report.json",report)
 if not source and fail.exists() and fail.read_text()=="rewrite-source-after-verify":
  path=output.parent/"build/report.json"
  path.write_bytes(path.read_bytes()+b" ")
print(json.dumps(dict(offline_synthetic_fixture=True,stage=stage,pid=os.getpid())))
'''


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='owned-current-cache-')
        self.base = Path(self.temp.name).resolve()
        self.builder, self.transport = (self.base / name for name in
            ('source-builder.py', 'transport-checker.py'))
        self.builder.write_text(DRIVER)
        self.transport.write_text(DRIVER)
        self.state, self.fail = self.base / 'processes.jsonl', self.base / 'fail'
        self.context = contextlib.ExitStack()
        self.context.enter_context(patch.object(cache, 'BUILDER', self.builder))
        self.context.enter_context(patch.object(cache, 'TRANSPORT', self.transport))
        self.context.enter_context(patch.dict(os.environ,
            OWNED_CACHE_TEST_STATE=str(self.state), OWNED_CACHE_TEST_FAIL=str(self.fail)))
        values = {}
        for name in cache.COMPILERS:
            directory = self.base / 'compilers' / name
            directory.mkdir(parents=True)
            binary = directory / ('native-compiler' if name == 'core-compiler' else 'compiler-rebuilt-2')
            binary.write_text('#!/bin/sh\nexit 97\n')
            binary.chmod(0o700)
            values[name.replace('-', '_')] = str(binary if name == 'core-compiler' else directory)
        self.args = argparse.Namespace(output=self.base / 'cache', force_rebuild=False, **values)

    def tearDown(self):
        self.context.close()
        self.temp.cleanup()

    def build(self):
        with contextlib.redirect_stderr(io.StringIO()):
            return cache.ensure(self.args)

    def events(self):
        return [json.loads(line) for line in self.state.read_text().splitlines()] if self.state.exists() else []

    def mutate_report(self, path, operation):
        data = cache.read_json(path)
        operation(data)
        cache.write_json(path, data)

    def test_fresh_four_processes_and_correct_artifact_publication(self):
        path = self.build()
        report = cache.check_revision(path)
        events = self.events()
        self.assertEqual([x['stage'] for x in events],
            ['source-build', 'source-verify', 'transport-build', 'transport-verify'])
        self.assertEqual(len({x['pid'] for x in events}), 4)
        self.assertTrue(all(x['isolated'] == 1 and x['no_site'] == 1 and x['dont_write_bytecode'] for x in events))
        self.assertEqual((self.args.output / 'current').resolve(), path.parent)
        self.assertEqual((self.args.output / 'kernel.elf').resolve(), Path(report['children']['linked']['path']))
        self.assertEqual((self.args.output / 'kernel-multiboot.elf').resolve(), Path(report['children']['image']['path']))
        self.assertFalse(report['default_runtime_integrated'])

    def test_cache_hit_reexecutes_both_saved_verifiers_only(self):
        first = self.build()
        second = self.build()
        self.assertEqual(first, second)
        self.assertEqual([x['stage'] for x in self.events()][4:], ['source-verify', 'transport-verify'])
        self.assertEqual(len(list((self.args.output / 'revisions').iterdir())), 1)

    def test_each_failed_stage_leaves_previous_revision_selected(self):
        original = self.build()
        self.args.force_rebuild = True
        for stage in ('source-build', 'source-verify', 'transport-build', 'transport-verify'):
            with self.subTest(stage=stage):
                self.fail.write_text(stage)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertEqual((self.args.output / 'current').resolve(), original.parent)
                attempts = [p for p in (self.args.output / 'revisions').iterdir() if p != original.parent]
                self.assertTrue(all(not (p / 'report.json').exists() for p in attempts))
        self.assertEqual(len(list((self.args.output / 'revisions').iterdir())), 5)

    def test_failed_cache_verification_is_retained_and_cannot_publish(self):
        original = self.build()
        self.fail.write_text('source-verify')
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual((self.args.output / 'current').resolve(), original.parent)
        attempts = list((self.args.output / 'verification').glob('*/report.json'))
        self.assertEqual(len(attempts), 1)
        self.assertEqual(cache.read_json(attempts[0])['status'], 'FAIL')
        self.assertEqual(cache.read_json(attempts[0])['stages'], [])

    def test_source_report_changed_after_verification_cannot_be_published(self):
        self.fail.write_text('rewrite-source-after-verify')
        with self.assertRaisesRegex(ValueError, 'File identity changed'):
            self.build()
        self.assertFalse((self.args.output / 'current').exists())
        revision = next((self.args.output / 'revisions').iterdir())
        self.assertFalse((revision / 'report.json').exists())
        failed = cache.read_json(revision / 'failure.json')
        self.assertFalse(failed['publication_completed'])
        self.assertEqual(failed['stage'], 'build-transport')

    def test_missing_or_malformed_cached_request_is_recorded_and_rebuilt(self):
        for kind in ('missing-request', 'malformed-request', 'missing-revision'):
            with self.subTest(kind=kind):
                original = self.build()
                request = original.parent / 'request.json'
                if kind == 'missing-request':
                    request.unlink()
                elif kind == 'malformed-request':
                    request.write_text('{broken JSON')
                else:
                    cache.link_atomic(self.args.output / 'current', 'revisions/missing-revision')
                before = len(self.events())
                replacement = self.build()
                self.assertNotEqual(replacement, original)
                self.assertEqual((self.args.output / 'current').resolve(), replacement.parent)
                self.assertEqual([row['stage'] for row in self.events()[before:]],
                    ['source-build', 'source-verify', 'transport-build', 'transport-verify'])
        audits = [cache.read_json(path) for path in
                  (self.args.output / 'verification').glob('*/report.json')]
        failures = [row for row in audits if row['status'] == 'FAIL']
        self.assertEqual(len(failures), 3)
        self.assertTrue(all(row['stages'] == [] and
                            row['original_verifiers_reexecuted'] is False for row in failures))

    def test_changed_request_records_a_cache_miss_without_reusing_old_children(self):
        original = self.build()
        self.builder.write_text(DRIVER + '\n# changed producer fixture\n')
        before = len(self.events())
        replacement = self.build()
        self.assertNotEqual(original, replacement)
        self.assertEqual([row['stage'] for row in self.events()[before:]],
            ['source-build', 'source-verify', 'transport-build', 'transport-verify'])
        audit = next((self.args.output / 'verification').glob('*/report.json'))
        self.assertEqual(cache.read_json(audit)['status'], 'MISS')
        self.assertEqual(cache.read_json(audit)['stages'], [])

    def test_interruption_retains_the_actual_direct_child_exit(self):
        logs = self.base / 'interruption-logs'
        logs.mkdir()
        original_wait = cache.wait_without_reaping
        first = True

        def interrupt_once(process, *args, **kwargs):
            nonlocal first
            if first:
                first = False
                raise KeyboardInterrupt('intentional test interruption')
            return original_wait(process, *args, **kwargs)

        with patch.object(cache, 'wait_without_reaping', interrupt_once):
            with self.assertRaises(KeyboardInterrupt):
                cache.run_logged([sys.executable, '-I', '-S', '-B', '-c',
                    'import time; time.sleep(30)'], logs, 'interrupt', 60)
        status = cache.read_json(logs / 'interrupt.status.json')
        self.assertEqual(status['exit_code'], 130)
        self.assertIn(status['child_exit_code'], (-15, -9))
        self.assertTrue(status['process_group_termination_requested'])
        self.assertEqual(status['status'], 'FAIL')
        self.assertEqual(status['stderr'], cache.identity(logs / 'interrupt.stderr'))

    def test_timeout_terminates_a_descendant_that_ignores_sigterm(self):
        logs = self.base / 'timeout-logs'
        logs.mkdir()
        ready, escaped = self.base / 'child-ready', self.base / 'escaped'
        child = ("import pathlib,signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                 f"pathlib.Path({str(ready)!r}).write_text('ready');"
                 f"time.sleep(1.8);pathlib.Path({str(escaped)!r}).write_text('escaped')")
        parent = ("import subprocess,sys,time,pathlib;"
                  f"p=subprocess.Popen([sys.executable,'-I','-S','-B','-c',{child!r}]);"
                  "print(p.pid,flush=True);time.sleep(30)")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
            cache.run_logged([sys.executable, '-I', '-S', '-B', '-c', parent],
                             logs, 'timeout', 0.8)
        self.assertTrue(ready.exists(), 'The descendant must run and install its handler before timeout')
        status = cache.read_json(logs / 'timeout.status.json')
        self.assertEqual(status['exit_code'], 124)
        self.assertTrue(status['process_group_termination_requested'])
        child_pid = int((logs / 'timeout.stdout').read_text().strip())
        state = Path('/proc') / str(child_pid) / 'stat'
        deadline = time.monotonic() + 2
        while state.exists() and state.read_text().split(') ', 1)[1].split()[0] != 'Z' and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(not state.exists() or state.read_text().split(') ', 1)[1].split()[0] == 'Z',
                        'The timed-out compiler descendant remains runnable')
        self.assertFalse(escaped.exists())
        self.assertEqual(status['stdout'], cache.identity(logs / 'timeout.stdout'))

    def test_exited_leader_is_not_reaped_before_interrupted_group_cleanup(self):
        logs = self.base / 'exited-leader-logs'
        logs.mkdir()
        ready = self.base / 'exited-leader-child'
        child = ("import os,pathlib,signal,time;"
                 "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                 f"pathlib.Path({str(ready)!r}).write_text(str(os.getpid()));"
                 "time.sleep(30)")
        parent = ("import subprocess,sys,pathlib,time;"
                  f"subprocess.Popen([sys.executable,'-I','-S','-B','-c',{child!r}]);"
                  f"ready=pathlib.Path({str(ready)!r});"
                  "\nwhile not ready.exists(): time.sleep(0.01)\n")
        original_wait = cache.wait_without_reaping

        def interrupt_after_exit(process, timeout):
            original_wait(process, timeout)
            self.assertIsNone(process.returncode)
            raise KeyboardInterrupt('leader exited before caller cancellation')

        with patch.object(cache, 'wait_without_reaping', interrupt_after_exit):
            with self.assertRaisesRegex(KeyboardInterrupt, 'leader exited'):
                cache.run_logged([sys.executable, '-I', '-S', '-B', '-c', parent],
                                 logs, 'exited-leader', 5)
        status = cache.read_json(logs / 'exited-leader.status.json')
        self.assertEqual(status['exit_code'], 130)
        self.assertEqual(status['child_exit_code'], 0)
        self.assertTrue(status['process_group_termination_requested'])
        state = Path('/proc') / ready.read_text() / 'stat'
        deadline = time.monotonic() + 3
        while state.exists() and state.read_text().split(') ', 1)[1].split()[0] != 'Z':
            self.assertLess(time.monotonic(), deadline, 'descendant escaped group cleanup')
            time.sleep(0.01)

    def test_cleanup_implementation_is_bound_in_cache_source_identity(self):
        self.assertEqual(cache.own_sources()['tools/runtime_build_processes.py'],
                         cache.identity(ROOT / 'tools/runtime_build_processes.py'))

    def completed_leader_cleanup(self, exit_code):
        logs = self.base / 'completed-leader-logs'
        logs.mkdir()
        ready = self.base / 'completed-leader-child'
        child = ("import os,pathlib,signal,time;"
                 "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                 f"pathlib.Path({str(ready)!r}).write_text(str(os.getpid()));"
                 "time.sleep(30)")
        parent = ("import subprocess,sys,pathlib,time,os;"
                  f"subprocess.Popen([sys.executable,'-I','-S','-B','-c',{child!r}]);"
                  f"ready=pathlib.Path({str(ready)!r});"
                  "\nwhile not ready.exists(): time.sleep(0.01)\n"
                  f"os._exit({exit_code})")
        argv = [sys.executable, '-I', '-S', '-B', '-c', parent]
        if exit_code:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
                cache.run_logged(argv, logs, 'completed', 5)
        else:
            self.assertEqual(cache.run_logged(argv, logs, 'completed', 5)['exit_code'], 0)
        status = cache.read_json(logs / 'completed.status.json')
        self.assertEqual(status['exit_code'], exit_code)
        self.assertEqual(status['status'], 'FAIL' if exit_code else 'PASS')
        self.assertEqual(set(status), {'argv', 'cwd', 'status', 'timeout_seconds',
                                      'inputs', 'exit_code', 'seconds', 'stdout', 'stderr'})
        pid = int(ready.read_text())
        state = Path('/proc') / str(pid) / 'stat'
        def alive():
            try:
                return state.read_text().split(') ', 1)[1].split()[0] != 'Z'
            except FileNotFoundError:
                return False
        try:
            deadline = time.monotonic() + 3
            while alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertFalse(alive(), 'completed stage left a runnable descendant')
        finally:
            if alive():
                os.kill(pid, signal.SIGKILL)
        self.assertEqual(status['stdout'], cache.identity(logs / 'completed.stdout'))
        self.assertEqual(status['stderr'], cache.identity(logs / 'completed.stderr'))

    def test_successful_stage_cleans_completed_leaders_descendants(self):
        self.completed_leader_cleanup(0)

    def test_failed_stage_cleans_completed_leaders_descendants(self):
        self.completed_leader_cleanup(17)

    def test_legacy_cache_and_existing_publication_files_are_refused(self):
        self.args.output.mkdir()
        cache.write_json(self.args.output / 'cache-format.json', dict(schema='heptakernel.disk-init-build-cache.v1'))
        with self.assertRaisesRegex(ValueError, 'not an owned-current cache'):
            self.build()
        self.assertEqual(self.events(), [])
        cache.write_json(self.args.output / 'cache-format.json', dict(schema=cache.SCHEMA))
        preserved = self.args.output / 'kernel.elf'
        preserved.write_bytes(b'keep this ordinary file')
        with self.assertRaisesRegex(ValueError, 'unmanaged publication path'):
            self.build()
        self.assertEqual(preserved.read_bytes(), b'keep this ordinary file')
        self.assertEqual(self.events(), [])

    def test_saved_legacy_report_is_refused_before_any_child(self):
        report = self.base / 'legacy/report.json'
        report.parent.mkdir()
        cache.write_json(report, dict(schema='heptakernel.disk-init-runtime.v1', status='BUILT'))
        logs = self.base / 'legacy-check'
        with self.assertRaisesRegex(ValueError, 'legacy runtime report'):
            cache.verify_revision(report, logs)
        self.assertEqual(self.events(), [])
        self.assertEqual(cache.read_json(logs / 'report.json')['status'], 'FAIL')

    def test_actual_stream_mutation_is_rejected(self):
        path = self.build()
        (path.parent / 'verify-transport.stdout').write_bytes(b'changed complete stream')
        with self.assertRaisesRegex(ValueError, 'File identity changed'):
            cache.check_revision(path)

    def test_missing_stage_and_boolean_exit_are_rejected(self):
        path = self.build()
        original = path.read_bytes()
        self.mutate_report(path, lambda d: d['stages'].pop())
        with self.assertRaisesRegex(ValueError, 'Four actual subprocess'):
            cache.check_revision(path)
        path.write_bytes(original)
        self.mutate_report(path, lambda d: d['stages'][0].update(exit_code=False))
        with self.assertRaisesRegex(ValueError, 'Subprocess stage result'):
            cache.check_revision(path)

    def test_compiler_request_cannot_name_another_producer(self):
        path = self.build()
        request = path.parent / 'request.json'
        self.mutate_report(request, lambda d: d['compiler_arguments'].__setitem__(1, str(self.builder)))
        self.mutate_report(path, lambda d: d.update(request=cache.identity(request)))
        with self.assertRaisesRegex(ValueError, 'different compiler arguments'):
            cache.check_revision(path)

    def test_transport_cannot_reference_another_source_image(self):
        path = self.build()
        proof = path.parent / 'transport/report.json'
        self.mutate_report(proof, lambda d: d['image_report'].update(path=str(self.builder)))
        with self.assertRaisesRegex(ValueError, 'different image report'):
            cache.child_chain(path.parent)

    def test_wrong_build_output_and_boolean_object_count_are_rejected(self):
        path = self.build()
        build = path.parent / 'build/report.json'
        original = build.read_bytes()
        self.mutate_report(build, lambda d: d.update(output=str(self.base)))
        with self.assertRaisesRegex(ValueError, 'another revision'):
            cache.child_chain(path.parent)
        build.write_bytes(original)
        self.mutate_report(build, lambda d: d.update(linked_object_count=True))
        with self.assertRaisesRegex(ValueError, '102-object image'):
            cache.child_chain(path.parent)

    def test_source_changes_and_unearned_qualification_are_rejected(self):
        path = self.build()
        self.builder.write_text(DRIVER + '\n# changed source\n')
        with self.assertRaisesRegex(ValueError, 'implementation or interpreter changed'):
            cache.check_revision(path)
        self.builder.write_text(DRIVER)
        self.mutate_report(path, lambda d: d.update(guest_qualified=True))
        with self.assertRaisesRegex(ValueError, 'Unsupported revision qualification'):
            cache.check_revision(path)

    def test_duplicate_and_nonfinite_json_are_refused(self):
        path = self.base / 'bad.json'
        for raw in ('{"status":"PASS","status":"FAIL"}', '{"value":NaN}', '{"value":Infinity}'):
            with self.subTest(raw=raw):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    cache.read_json(path)

    def test_optimized_cli_is_refused(self):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-O',
            str(ROOT / 'tools/ensure_disk_init_getcwd_owned_current.py'), '--help'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'requires Python assertions', result.stderr)


if __name__ == '__main__':
    unittest.main()
