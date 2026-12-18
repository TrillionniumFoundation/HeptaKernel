#!/usr/bin/env python3
"""Local, source-only calls to the published CI controller's component API.

This is not a GitHub Actions run and does not call the controller's CI main.
All project sources are fresh-byte bound to the previously read complete Git
tree; the local directory is explicitly a hydrated source subset.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / 'source-manifest.json'
OUT = HERE / 'attempt01'
DEADLINE = 300


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()


def main():
    assert sys.implementation.name == 'cpython' and sys.version_info[:2] == (3, 12)
    assert __debug__ and not sys.flags.optimize
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    manifest_raw = MANIFEST.read_bytes()
    manifest = json.loads(manifest_raw)
    root = Path(manifest['source_root']).resolve()
    controller_path = Path(manifest['controller_path']).resolve()
    controller_raw = controller_path.read_bytes()
    assert len(controller_raw) == 35996
    assert sha(controller_raw) == manifest['controller_sha256']
    assert blob(controller_raw) == manifest['controller_blob']
    entries = {row['path']: row['git_entry'] for row in manifest['files']}
    assert len(entries) == manifest['available_source_count'] == 214
    assert not OUT.exists() and not OUT.is_relative_to(root)
    OUT.mkdir()
    started_wall = time.perf_counter()
    started_cpu = time.process_time()
    report = dict(
        schema='heptakernel.local-source-acceptance138.v1', status='STARTED',
        local_run=True, github_actions_run=False, github_context_claimed=False,
        source_root=str(root), whole_git_checkout_claimed=False,
        source_commit=manifest['source_commit'], source_tree=manifest['source_tree'],
        controller_blob=manifest['controller_blob'], controller_sha256=sha(controller_raw),
        controller_API='run_component; unchanged published function',
        controller_CI_main_called=False, manifest_sha256=sha(manifest_raw),
        driver_sha256=sha(Path(__file__).read_bytes()), source_only=True,
        HIA_compiler_invocations=0, C_compiler_invocations=0, native_component_entries=0,
        host_qualified=False, runtime_qualified=False, full_linux_acceptance='HOLD',
        local_execution126_started=False, local_formatter_UNKNOWN_resolved=False,
        actual_GitHub_CI_results_claimed=False, deadline_seconds=DEADLINE,
        source_timing_alone_qualifies_native_budget=False, active_component=None,
        components={'composition': {'status': 'NOT_RUN'}, 'wait4': {'status': 'NOT_RUN'}},
        available_source_count=len(entries), prepared_and_check_only=True)
    controller = None
    snapshots = {}
    python_before = Path(sys.executable).resolve().read_bytes()
    def persist():
        if controller is not None:
            report['audit_denials'] = list(controller.DENIALS)
        raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        temporary = OUT / 'report.json.writing'
        with temporary.open('wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, OUT / 'report.json')
        assert (OUT / 'report.json').read_bytes() == raw
    def check_available():
        assert MANIFEST.read_bytes() == manifest_raw
        assert controller_path.read_bytes() == controller_raw
        for row in manifest['files']:
            path = root / row['path']
            assert path.resolve().is_relative_to(root) and not path.is_symlink()
            raw = path.read_bytes()
            assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], row['path']
            assert blob(raw) == row['git_blob'] == entries[row['path']]['sha'], row['path']
        return dict(status='PASS', files=len(entries), bytes=sum(x['bytes'] for x in manifest['files']))
    def deadline(signum, frame):
        raise TimeoutError('local source-only deadline exceeded')
    try:
        persist()
        report['free_bytes_before'] = shutil.disk_usage(HERE).free
        assert report['free_bytes_before'] >= 24 * 1024**2, 'insufficient disk for retained source evidence'
        report['initial_complete_available_source_binding'] = check_available()
        allowed = sorted(os.sched_getaffinity(0))
        assert allowed
        os.sched_setaffinity(0, {allowed[0]})
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024**2,) * 2)
        signal.signal(signal.SIGALRM, deadline)
        signal.setitimer(signal.ITIMER_REAL, DEADLINE)
        report['runtime'] = dict(
            python=str(Path(sys.executable).resolve()), python_bytes=len(python_before),
            python_sha256=sha(python_before), version=sys.version, uname=list(os.uname()),
            os_release_sha256=sha(Path('/etc/os-release').read_bytes()),
            allowed_CPUs_before=allowed, selected_CPU=allowed[0],
            effective_CPUs=sorted(os.sched_getaffinity(0)),
            address_space_limit_bytes=2 * 1024**3,
            individual_file_limit_bytes=32 * 1024**2)
        (OUT / 'os-release.raw').write_bytes(Path('/etc/os-release').read_bytes())
        spec = importlib.util.spec_from_file_location('published_source_only_controller_138', controller_path)
        assert spec and spec.loader
        controller = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = controller
        # This loads standard-library ctypes before the denial hook, as the
        # published controller explicitly documents. No project module is loaded.
        spec.loader.exec_module(controller)
        assert not controller.loaded_project_names(root)
        assert not controller.DENIALS and not controller.EXPECTED_PROBES
        assert controller.COMPONENTS == (
            ('composition', 'tests/test_task_waitid_normal_siginfo_step.py',
             'tests/task_waitid_normal_siginfo_step_build_support.py', 994),
            ('wait4', 'tests/test_task_wait4_normal_step.py',
             'tests/task_wait4_normal_step_build_support.py', 1680))
        assert all(entries[name]['sha'] == value for name, value in controller.PINS.items())
        controller.PROJECT_ROOT = root
        controller.POLICY_PHASE = 'local-source-only-boundary'
        sys.addaudithook(controller.audit_hook)
        report['stdlib_ctypes_bootstrapped_before_hook'] = True
        report['denial_only_audit_hook_active_before_project_import'] = True
        report['active_open_or_compile_event_counters'] = False
        persist()
        for component_spec in controller.COMPONENTS:
            report['active_component'] = component_spec[0]
            controller.run_component(root, OUT, entries, snapshots, component_spec,
                                     report['components'][component_spec[0]], persist)
        report['active_component'] = None
        assert not controller.DENIALS
        assert all(row['status'] == 'SOURCE_ONLY_PASS' for row in report['components'].values())
        report['status'] = 'LOCAL_FULL_MODULE_SOURCE_ONLY_PASS'
    except BaseException as error:
        terminal = 'TIMEOUT' if isinstance(error, TimeoutError) else 'FAIL'
        report.update(status=terminal, error=repr(error), traceback=traceback.format_exc())
        active = report['active_component']
        if active is not None and report['components'][active]['status'] != 'SOURCE_ONLY_PASS':
            report['components'][active]['state_before_failure'] = report['components'][active]['status']
            report['components'][active]['status'] = terminal
        traceback.print_exc(file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            report['final_complete_available_source_binding'] = check_available()
            assert Path(sys.executable).resolve().read_bytes() == python_before
            report['python_bytes_unchanged'] = True
            if controller is not None and snapshots:
                controller.verify_snapshots(root, OUT, entries, snapshots)
                report['final_source_snapshot_readback'] = dict(status='PASS', files=len(snapshots))
            if controller is not None:
                report['artifact_budget_before_final_report'] = controller.check_artifact_budget(OUT)
        except BaseException as error:
            report['final_preservation_error'] = repr(error)
            if report['status'] == 'LOCAL_FULL_MODULE_SOURCE_ONLY_PASS':
                report['status'] = 'FAIL'
        report.update(wall_seconds=time.perf_counter()-started_wall,
                      cpu_seconds=time.process_time()-started_cpu,
                      process_peak_rss_bytes=int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)*1024)
        try:
            persist()
        except BaseException as error:
            print(json.dumps(dict(status='EVIDENCE_WRITE_FAILURE', error=repr(error),
                                  prior_status=report['status'])), file=sys.stderr, flush=True)
            return 2
    print(json.dumps(dict(status=report['status'], report=str(OUT/'report.json'),
                          HIA_compiler_invocations=0, C_compiler_invocations=0,
                          native_component_entries=0)), flush=True)
    return 0 if report['status'] == 'LOCAL_FULL_MODULE_SOURCE_ONLY_PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
