#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise default-runtime process cleanup with real, bounded host children.

These checks execute Python process fixtures, not HIA code or a kernel guest.
The assertions cover process-group ownership, complete logs and interruption
records independently of the thirteen native compiler qualifications.
"""
from __future__ import annotations

import importlib.util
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
SPEC = importlib.util.spec_from_file_location(
    'runtime_cache_processes', ROOT / 'tools/ensure_disk_init_runtime.py')
cache = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cache)


def argv(source):
    return [sys.executable, '-I', '-S', '-B', '-c', source]


def running(pid):
    path = Path('/proc') / str(pid) / 'stat'
    try:
        return path.read_text().split(') ', 1)[1].split()[0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):
        # procfs can lose the task before open (ENOENT) or before read (ESRCH).
        return False


class RuntimeProcesses(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='runtime-processes-')
        self.base = Path(self.temporary.name).resolve()
        self.children = []

    def tearDown(self):
        for process in self.children:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
        self.temporary.cleanup()

    def child(self, source):
        process = subprocess.Popen(argv(source), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.children.append(process)
        return process

    def result(self, name='run'):
        return json.loads((self.base / (name + '.status.json')).read_bytes())

    def wait_file(self, path, *, timeout=5):
        deadline = time.monotonic() + timeout
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists(), 'process fixture did not become ready')

    def timeout_after_ready(self, ready):
        original = cache.wait_without_reaping

        def wait(process, timeout):
            # Starting two interpreters can exceed the intentionally short
            # timeout on a busy runner. Start that clock only once the fixture
            # has published its PID and installed its SIGTERM handler.
            self.wait_file(ready)
            return original(process, timeout)

        return patch.object(cache, 'wait_without_reaping', wait)

    def assert_dead(self, pid):
        deadline = time.monotonic() + 3
        while running(pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(running(pid), 'abandoned process is still runnable')

    def test_process_exiting_after_stat_open_is_not_runnable(self):
        process = self.child('import time;time.sleep(30)')
        stat = Path('/proc') / str(process.pid) / 'stat'
        open_original = Path.open

        def open_then_exit(path, *args, **kwargs):
            stream = open_original(path, *args, **kwargs)
            if path == stat:
                # Leave a real procfs handle open across exit and reap. Linux
                # then reports ESRCH at read(), rather than ENOENT at open().
                process.kill()
                process.wait(timeout=5)
            return stream

        with patch.object(Path, 'open', open_then_exit):
            self.assertFalse(running(process.pid))

    def test_process_stat_observer_preserves_unrelated_errors(self):
        for error in (PermissionError('unreadable stat'), OSError('I/O failure')):
            with self.subTest(error=type(error).__name__):
                with patch.object(Path, 'read_text', side_effect=error):
                    with self.assertRaises(type(error)):
                        running(os.getpid())

    def family(self, *, exited_leader=False, detached=False, exit_code=0):
        ready = self.base / 'descendant.json'
        finished = self.base / 'detached-finished'
        release = self.base / 'detached-release'
        lifetime = (
            f'release=pathlib.Path({str(release)!r});deadline=time.monotonic()+30\n'
            'while not release.exists() and time.monotonic()<deadline: time.sleep(0.01)\n'
            if detached else 'time.sleep(30)\n')
        descendant = (
            'import json,os,pathlib,signal,time;'
            'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
            f'ready=pathlib.Path({str(ready)!r});pending=ready.with_suffix(".tmp");'
            'pending.write_text(json.dumps(dict('
            'pid=os.getpid(),sid=os.getsid(0),pgid=os.getpgrp())));'
            'pending.replace(ready)\n'
            + lifetime +
            f'pathlib.Path({str(finished)!r}).write_text("done")')
        parent = (
            'import subprocess,sys,time,os,pathlib;'
            f'p=subprocess.Popen({argv(descendant)!r},start_new_session={detached!r});'
            f'path=pathlib.Path({str(ready)!r});'
            '\nwhile not path.exists(): time.sleep(0.01)\n'
            + (f'os._exit({exit_code})' if exited_leader else 'time.sleep(30)'))
        return parent, ready, finished

    def completed_family(self, exit_code, *, saved=False):
        source, ready, _ = self.family(exited_leader=True, exit_code=exit_code)
        if saved:
            self.assertEqual(cache.run_saved_verifier(argv(source)), exit_code)
            self.assertEqual([p.name for p in self.base.iterdir()], [ready.name])
        else:
            self.assertEqual(cache.run_logged(argv(source), self.base, 'run'), exit_code)
            self.assertEqual(self.result(), {'exit_code': exit_code})
        self.wait_file(ready)
        pid = json.loads(ready.read_bytes())['pid']
        try:
            self.assert_dead(pid)
        finally:
            if running(pid):
                os.kill(pid, signal.SIGKILL)

    def test_successful_stage_cleans_completed_leaders_descendants(self):
        self.completed_family(0)

    def test_failed_stage_cleans_completed_leaders_descendants(self):
        self.completed_family(17)

    def test_successful_saved_verifier_cleans_completed_leaders_descendants(self):
        self.completed_family(0, saved=True)

    def test_failed_saved_verifier_cleans_completed_leaders_descendants(self):
        self.completed_family(17, saved=True)

    def test_success_preserves_complete_binary_streams_and_command(self):
        command = argv('import sys;sys.stdout.buffer.write(b"out\\x00\\n");'
                       'sys.stderr.buffer.write(b"err\\xff\\n")')
        self.assertEqual(cache.run_logged(command, self.base, 'run'), 0)
        self.assertEqual(self.result(), {'exit_code': 0})
        self.assertEqual((self.base / 'run.stdout').read_bytes(), b'out\x00\n')
        self.assertEqual((self.base / 'run.stderr').read_bytes(), b'err\xff\n')
        self.assertEqual(json.loads((self.base / 'run.command.json').read_bytes()), command)

    def test_failure_preserves_actual_exit_code(self):
        self.assertEqual(cache.run_logged(argv('raise SystemExit(17)'), self.base, 'run'), 17)
        self.assertEqual(self.result(), {'exit_code': 17})

    def test_missing_executable_retains_failure_without_signalling(self):
        with patch.object(cache.os, 'killpg', side_effect=AssertionError('must not signal')):
            self.assertEqual(cache.run_logged([str(self.base / 'missing')], self.base, 'run'), 127)
        self.assertEqual(self.result(), {'exit_code': 127})
        self.assertTrue((self.base / 'run.stderr').read_bytes())

    def test_timeout_retains_timeout_and_actual_child_exit(self):
        result = cache.run_logged(argv('import time;time.sleep(30)'), self.base, 'run', timeout=0.2)
        self.assertEqual(result, 124)
        record = self.result()
        self.assertEqual(record['exit_code'], 124)
        self.assertEqual(record['timeout_seconds'], 0.2)
        self.assertIn(record['child_exit_code'], (-signal.SIGTERM, -signal.SIGKILL))
        self.assertTrue(record['process_group_termination_requested'])

    def test_timeout_kills_descendant_ignoring_sigterm(self):
        source, ready, _ = self.family()
        with self.timeout_after_ready(ready):
            self.assertEqual(cache.run_logged(argv(source), self.base, 'run', timeout=0.8), 124)
        self.wait_file(ready)
        row = json.loads(ready.read_bytes())
        self.assertNotEqual(row['pgid'], os.getpgrp())
        self.assert_dead(row['pid'])
        self.assertTrue(self.result()['process_group_termination_requested'])

    def test_interruption_cleans_group_records_result_and_reraises(self):
        source, ready, _ = self.family()
        wait_original = cache.wait_without_reaping
        first = True

        def interrupt(process, timeout):
            nonlocal first
            if first:
                first = False
                self.wait_file(ready)
                raise KeyboardInterrupt('intentional host fixture interruption')
            return wait_original(process, timeout)

        with patch.object(cache, 'wait_without_reaping', interrupt):
            with self.assertRaisesRegex(KeyboardInterrupt, 'intentional host fixture'):
                cache.run_logged(argv(source), self.base, 'run')
        record = self.result()
        self.assertEqual(record['exit_code'], 130)
        self.assertIn(record['child_exit_code'], (-signal.SIGTERM, -signal.SIGKILL))
        self.assertTrue(record['process_group_termination_requested'])
        self.assertIn('KeyboardInterrupt', record['interruption'])
        self.assert_dead(json.loads(ready.read_bytes())['pid'])

    def test_exited_unreaped_leader_keeps_group_identity_until_cleanup(self):
        source, ready, _ = self.family(exited_leader=True)
        process = self.child(source)
        cache.wait_without_reaping(process, 5)
        self.assertIsNone(process.returncode)
        self.assertEqual(os.waitid(os.P_PID, process.pid,
            os.WEXITED | os.WNOHANG | os.WNOWAIT).si_pid, process.pid)
        self.assertTrue(cache.stop_process_group(process))
        self.assertEqual(process.returncode, 0)
        self.assert_dead(json.loads(ready.read_bytes())['pid'])

    def test_reaped_leader_is_never_authority_to_signal_an_old_group(self):
        process = self.child('pass')
        self.assertEqual(process.wait(timeout=5), 0)
        with patch.object(cache.os, 'killpg', side_effect=AssertionError('must not signal')):
            self.assertFalse(cache.stop_process_group(process))
            self.assertFalse(cache.stop_process_group(None))

    def test_external_reap_is_detected_before_signalling(self):
        process = self.child('pass')
        os.waitpid(process.pid, 0)
        with patch.object(cache.os, 'killpg', side_effect=AssertionError('must not signal')):
            self.assertFalse(cache.stop_process_group(process))
        process.returncode = 0

    def test_unrelated_session_is_unchanged(self):
        unrelated = self.child('import time;time.sleep(30)')
        self.assertEqual(cache.run_logged(argv('import time;time.sleep(30)'),
            self.base, 'run', timeout=0.2), 124)
        self.assertIsNone(unrelated.poll())
        self.assertEqual(os.getsid(unrelated.pid), unrelated.pid)

    def test_detached_descendant_is_outside_cleanup_scope(self):
        source, ready, finished = self.family(detached=True)
        try:
            with self.timeout_after_ready(ready):
                self.assertEqual(cache.run_logged(argv(source), self.base, 'run', timeout=0.4), 124)
            self.wait_file(ready)
            row = json.loads(ready.read_bytes())
            self.assertEqual(row['sid'], row['pid'])
            self.assertEqual(row['pgid'], row['pid'])
            self.assertTrue(running(row['pid']))
        finally:
            # Release only after observing survival. The wrapper must leave
            # this separate session alone; fixture exit is explicitly owned
            # by the test and has a bounded fallback if the test is interrupted.
            (self.base / 'detached-release').touch()
        self.wait_file(finished)
        self.assert_dead(row['pid'])

    def test_saved_verifier_preserves_success_and_failure_returncodes(self):
        self.assertEqual(cache.run_saved_verifier(argv('pass')), 0)
        self.assertEqual(cache.run_saved_verifier(argv('raise SystemExit(19)')), 19)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_saved_verifier_timeout_cleans_group_without_cache_writes(self):
        source, ready, _ = self.family()
        with self.timeout_after_ready(ready):
            with self.assertRaises(subprocess.TimeoutExpired):
                cache.run_saved_verifier(argv(source), timeout=0.8)
        self.wait_file(ready)
        self.assert_dead(json.loads(ready.read_bytes())['pid'])
        self.assertEqual([path.name for path in self.base.iterdir()], [ready.name])

    def test_saved_verifier_interruption_cleans_group_and_reraises(self):
        source, ready, _ = self.family()
        original = cache.wait_without_reaping
        first = True

        def interrupt(process, timeout):
            nonlocal first
            if first:
                first = False
                self.wait_file(ready)
                raise KeyboardInterrupt('intentional saved verifier interruption')
            return original(process, timeout)

        with patch.object(cache, 'wait_without_reaping', interrupt):
            with self.assertRaisesRegex(KeyboardInterrupt, 'saved verifier interruption'):
                cache.run_saved_verifier(argv(source))
        self.assert_dead(json.loads(ready.read_bytes())['pid'])
        self.assertEqual([path.name for path in self.base.iterdir()], [ready.name])


if __name__ == '__main__':
    unittest.main()
