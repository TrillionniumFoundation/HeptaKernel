#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the reviewed accounting observer once and retain its original bytes.

This parent starts one Python observer. Only that unchanged observer starts
the four fixed original compiler processes. The resulting objects are data.
"""
from pathlib import Path
import hashlib
import json
import shutil
import stat
import subprocess
import sys
import time

WORKSPACE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
SOURCE = Path('/tmp/heptakernel-8180-analysis/vm-stat-account-compile-work/source')
OUTPUT = Path('/tmp/heptakernel-8180-analysis/vm-stat-account-original-compile-01')
RETAINED = WORKSPACE / 'vm-stat-account-compile-run-01'
OBSERVER = SOURCE / 'tools/check_linux_vm_stat_account_objects.py'
COMPILER = WORKSPACE / 'mm-policy-payload-compile-toolchain/link-views-compiler'
OBSERVER_SHA = 'e4b03527a883b26fa79d11f4dec3d6ddd7c93e9beb4462da2e7a7e749e3be967'


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def inventory(root):
    rows = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('unexpected output symlink')
        if path.is_file():
            rows[path.relative_to(root).as_posix()] = {
                **identity(path.read_bytes()), 'mode': stat.S_IMODE(path.stat().st_mode)}
        elif not path.is_dir():
            raise ValueError('unexpected output file type')
    return rows


def write_new(path, raw):
    created = False
    try:
        with path.open('xb') as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        if path.read_bytes() != raw or stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise ValueError('retained parent output changed')
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__):
        raise ValueError('invoke Python -I -S -B')
    raw = OBSERVER.read_bytes()
    if identity(raw)['sha256'] != OBSERVER_SHA or OBSERVER.is_symlink():
        raise ValueError('reviewed original observer identity')
    if OUTPUT.exists() or OUTPUT.is_symlink() or RETAINED.exists():
        raise ValueError('new output and retention directories required')
    RETAINED.mkdir()
    write_new(RETAINED / 'parent.py', Path(__file__).read_bytes())
    argv = [sys.executable, '-I', '-S', '-B', str(OBSERVER),
            '--source-root', str(SOURCE), '--views-compiler-dir', str(COMPILER),
            '--output', str(OUTPUT)]
    receipt = {'schema': 'heptakernel.vm-stat-account-original-parent.v1',
               'status': 'STARTED', 'argv': argv, 'cwd': str(WORKSPACE),
               'environment': {'PATH': '', 'LC_ALL': 'C'}, 'python': sys.version,
               'observer': identity(raw), 'parent': identity(Path(__file__).read_bytes()),
               'python_observer_processes_started': 0, 'timeout_seconds': 600,
               'subject_entries': 0, 'provider_entries': 0, 'linker_invocations': 0,
               'source_model_invocations': 0, 'runtime_activation': False}
    started = time.monotonic()
    failure = None
    try:
        with (RETAINED / 'observer.stdout').open('xb') as out, (RETAINED / 'observer.stderr').open('xb') as err:
            process = subprocess.Popen(argv, cwd=WORKSPACE, env=receipt['environment'],
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       close_fds=True)
            receipt['python_observer_processes_started'] = 1
            try:
                process.wait(timeout=600)
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                receipt['exit_code'] = process.returncode
                receipt['wall_seconds'] = round(time.monotonic() - started, 9)
        if process.returncode != 0:
            raise ValueError('original observer returned nonzero')
    except BaseException as exc:
        failure = {'type': type(exc).__name__, 'error': str(exc)}
    try:
        for stream in ('stdout', 'stderr'):
            path = RETAINED / ('observer.' + stream)
            if path.is_file():
                path.chmod(0o600)
                receipt[stream] = identity(path.read_bytes())
        if OUTPUT.is_dir() and not OUTPUT.is_symlink():
            before = inventory(OUTPUT)
            shutil.copytree(OUTPUT, RETAINED / 'original-run', copy_function=shutil.copy2)
            copied = inventory(RETAINED / 'original-run')
            after = inventory(OUTPUT)
            if before != copied or copied != after:
                raise ValueError('whole original output retention mismatch')
            receipt['retained_original_files'] = copied
            receipt['all_original_bytes_and_modes_preserved'] = True
            receipt['original_output_path'] = str(OUTPUT)
            receipt['retained_output_path'] = str(RETAINED / 'original-run')
            report_path = OUTPUT / 'report.json'
            report_regular = (report_path.is_file() and not report_path.is_symlink()
                              and stat.S_ISREG(report_path.lstat().st_mode))
            if failure is None and not report_regular:
                raise ValueError('original completion report is missing or nonregular')
            if report_regular:
                report_raw = report_path.read_bytes()
                receipt['original_report'] = identity(report_raw)
                report = json.loads(report_raw)
                receipt['observed_original_status'] = report.get('status')
                receipt['observed_original_compiler_calls'] = report.get('actual_original_compiler_calls')
                receipt['observed_original_artifact_count'] = len(report.get('artifacts', {}))
                if failure is None and not (report.get('status') == 'PASS'
                        and report.get('actual_original_compiler_calls') == 4
                        and len(report.get('artifacts', {})) == 101 and len(copied) == 102):
                    raise ValueError('unexpected original completion receipt')
        elif failure is None:
            raise ValueError('missing original output directory')
    except BaseException as exc:
        receipt['retention_failure'] = {'type': type(exc).__name__, 'error': str(exc)}
        if failure is None:
            failure = receipt['retention_failure']
    receipt['status'] = 'PASS' if failure is None else 'FAILED'
    if failure is not None:
        receipt['failure'] = failure
    write_new(RETAINED / 'parent-observation.json',
              (json.dumps(receipt, sort_keys=True, indent=2) + '\n').encode('utf-8'))
    print(json.dumps({k: receipt.get(k) for k in
                     ('status', 'exit_code', 'wall_seconds', 'original_report',
                      'observed_original_compiler_calls', 'observed_original_artifact_count',
                      'all_original_bytes_and_modes_preserved', 'failure', 'retention_failure')}), flush=True)
    return 0 if failure is None else 1


if __name__ == '__main__':
    raise SystemExit(main())
