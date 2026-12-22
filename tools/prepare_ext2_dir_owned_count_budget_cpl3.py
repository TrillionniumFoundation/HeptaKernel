#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare the original three CPL3 terminals with explicit qualified toolchains.

Run with Python -I -S -B. Example:
  python3 -I -S -B tools/prepare_ext2_dir_owned_count_budget_cpl3.py \
    --kernel-compiler-dir /qualified/kernel \
    --capture-compiler-dir /qualified/capture --output /private/entry-build

Then pass entry-build/report.json to the EXISTING
tests/ext2_dir_owned_count_budget_cpl3_build.py --entry-report option, together
with that CLI's explicit Core, Views, Kernel, Disjoint and User-view paths.

The original syscall-start builder contributes six compiler invocations; Capture
and initial IRET contribute two each. Original validators are called unchanged.
No privileged host entry, native gate or guest is executed by this preparation.
A fresh mode-0700 directory inside output supplies the Python private TMPDIR.
The original compiler subprocess environment remains exactly PATH=''.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.ext2-directory-cpl3-entry-preparation.v1'
ORIGINAL_SCRIPT_SHA256 = 'bb1a4a967c9ba59f86d0f15e87e69f344ef9dc5ab03b7d1ef7c637019f127157'
ORIGINAL_SCRIPT_GIT_BLOB = '95938adc08815040446ea5abad911961e5a82ed2'


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def require_isolation():
    if (not __debug__ or sys.flags.optimize or not sys.flags.isolated
            or not sys.flags.no_site or not sys.dont_write_bytecode):
        raise RuntimeError('entry preparation requires Python -I -S -B with assertions')


def make_terminal_compiler(root, output, compiler_dirs, common, existing):
    # All original compile/check/rename/binding statements remain unchanged.
    # Only the compiler directory expression is parameterized.
    ROOT, out = root, output
    def compile_terminal(name,relative,profile,export):
     d=out/name;d.mkdir();source=(ROOT/relative).read_bytes()
     (d/'source.hepta').write_bytes(source)
     compiler=compiler_dirs[profile]/'compiler-rebuilt-2'
     results=[]
     for i in range(2):
      results.append(common.run_logged(d,'compile-'+str(i),[compiler],stdin=source,env={'PATH':''},timeout=120))
     assert results[0]==results[1] and results[0].startswith(b'\x7fELF')
     raw=d/'native.o';raw.write_bytes(results[0]);linked=d/(name+'.o')
     common.run_logged(d,'rename',[existing.fd_runner.executable('objcopy'),'--redefine-sym','f0='+export,raw,linked],timeout=60)
     binding=existing.fd_guest.original.original_guest.native_binding(raw.read_bytes(),linked.read_bytes(),export)
     return dict(source=common.identity(ROOT/relative),source_snapshot=common.identity(d/'source.hepta'),
      compiler=common.identity(compiler),object=common.identity(raw),linked_object=common.identity(linked),
      compile_outputs=[common.identity(d/('compile-'+str(i)+'.stdout')) for i in range(2)],binding=binding,export=export,actual_compiler_invocations=2)

    return compile_terminal


def source_inventory(builder, start, capture, existing):
    paths = set(builder.source_paths()) | set(start.source_paths()) | set(existing.source_paths())
    paths |= {Path(__file__).resolve(), Path(capture.__file__).resolve(),
              capture.LOCK, capture.OVERLAY, capture.BASE_LOCK,
              ROOT/'src/x86_native_syscall_dispatch.hepta',
              ROOT/'src/x86_iret_user.hepta',
              ROOT/'tests/test_ext2_dir_owned_count_budget_preparation.py'}
    return sorted(Path(p).resolve() for p in paths)


def snapshot_sources(paths, output):
    rows = {}
    for path in paths:
        relative = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        destination = output/'source-inputs'/relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        row = dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        assert path.read_bytes() == raw == destination.read_bytes()
        rows[str(path)] = row
    return rows


def verify_sources(rows, output):
    for path, expected in rows.items():
        source = Path(path)
        snapshot = output/'source-inputs'/source.relative_to(ROOT)
        assert identity(source) == expected
        assert source.read_bytes() == snapshot.read_bytes()


def command_records(output, report):
    statuses = {}
    for path in sorted(output.rglob('compile-*.status.json')):
        statuses[str(path.relative_to(output))] = json.loads(path.read_bytes())
    report['retained_command_statuses'] = statuses
    report['retained_compiler_stdout_files'] = [
        str(path.relative_to(output)) for path in sorted(output.rglob('compile-*.stdout'))]
    report['logged_terminal_compiler_starts'] = sum(
        row.get('process_started') is True for row in statuses.values())
    start_passed = report.get('syscall_start', {}).get('status') == 'PASS'
    report['syscall_start_compile_invocations'] = 6 if start_passed else (
        0 if not report.get('syscall_start_build_entered') else None)
    report['actual_new_compiler_invocations'] = (
        report['logged_terminal_compiler_starts'] + report['syscall_start_compile_invocations']
        if report['syscall_start_compile_invocations'] is not None else None)
    report['compiler_invocation_count_complete'] = report['actual_new_compiler_invocations'] is not None


def retain_exception(output, report, error):
    report['error'] = dict(type=type(error).__name__, module=type(error).__module__, message=str(error))
    (output/'failure-traceback.txt').write_text(traceback.format_exc())
    for attribute, name in (('output', 'failure-subprocess.stdout'), ('stderr', 'failure-subprocess.stderr')):
        raw = getattr(error, attribute, None)
        if isinstance(raw, bytes):
            (output/name).write_bytes(raw)
        elif isinstance(raw, str):
            (output/name).write_text(raw)
    for attribute in ('returncode', 'timeout'):
        value = getattr(error, attribute, None)
        if value is not None:
            report['error'][attribute] = value
    command = getattr(error, 'cmd', None)
    if command is not None:
        report['error']['command'] = [str(x) for x in command] if isinstance(command, (tuple, list)) else str(command)
    # Original syscall-start subprocess.run writes its completed stdout/stderr
    # before its assertions. Preserve a CompletedProcess still in its traceback
    # as observed data; never infer that a stale local is the failing attempt.
    import subprocess
    observations = []
    tb = error.__traceback__
    while tb is not None:
        frame = tb.tb_frame
        result = frame.f_locals.get('result')
        if isinstance(result, subprocess.CompletedProcess):
            index = len(observations)
            row = dict(frame_file=frame.f_code.co_filename, frame_function=frame.f_code.co_name,
                       frame_line=tb.tb_lineno, returncode=result.returncode,
                       command=[str(x) for x in result.args] if isinstance(result.args, (tuple, list)) else str(result.args),
                       assignment_to_failing_attempt_claimed=False)
            for attribute in ('stdout', 'stderr'):
                raw = getattr(result, attribute)
                if isinstance(raw, bytes):
                    path = output/('failure-observed-process-%d.%s' % (index, attribute))
                    path.write_bytes(raw)
                    row[attribute] = identity(path)
            observations.append(row)
        tb = tb.tb_next
    report['exception_completed_process_observations'] = observations


def prepare(output, *, kernel_compiler_dir, capture_compiler_dir):
    require_isolation()
    output = Path(output).resolve()
    compilers = dict(kernel=Path(kernel_compiler_dir).resolve(),
                     capture=Path(capture_compiler_dir).resolve())
    if any(output == path or output.is_relative_to(path) for path in compilers.values()):
        raise ValueError('output must be separate from both compiler directories')
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', phase='private-temporary',
                  output=str(output), objects={}, new_privileged_host_entries=0,
                  new_native_gate_calls=0, new_guest_boots=0,
                  original_script=dict(sha256=ORIGINAL_SCRIPT_SHA256, git_blob=ORIGINAL_SCRIPT_GIT_BLOB),
                  compiler_directories={k:str(v) for k,v in compilers.items()},
                  python=dict(executable=identity(sys.executable), version=sys.version,
                              isolated=bool(sys.flags.isolated), no_site=bool(sys.flags.no_site),
                              dont_write_bytecode=bool(sys.dont_write_bytecode)),
                  argv=list(sys.argv))
    old_tmpdir = os.environ.get('TMPDIR')
    try:
        private = output/'temporary'
        private.mkdir(mode=0o700, exist_ok=False)
        assert stat.S_IMODE(private.stat().st_mode) == 0o700
        os.environ['TMPDIR'] = str(private)
        import tempfile
        assert Path(tempfile.gettempdir()).resolve() == private
        report['private_tmpdir'] = dict(path=str(private), mode=0o700)
        sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
        existing = importlib.import_module('ext2_dir_owned_copyout_guest_support')
        start = importlib.import_module('disk_init_syscall_start_build_support')
        capture = importlib.import_module('bootstrap_hia_syscall_capture')
        builder = importlib.import_module('ext2_dir_owned_count_budget_cpl3_build')
        common = existing.common
        report['phase'] = 'source-snapshot'
        report['source_inputs'] = snapshot_sources(source_inventory(builder, start, capture, existing), output)
        report['phase'] = 'capture-qualification'
        report['capture_qualification'] = capture.validate_compiler(compilers['capture'])
        report['phase'] = 'syscall-start'
        report['syscall_start_build_entered'] = True
        report['syscall_start'] = start.build(output/'syscall-start', kernel_compiler_dir=compilers['kernel'])
        compile_terminal = make_terminal_compiler(ROOT, output, compilers, common, existing)
        report['phase'] = 'capture'
        report['objects']['capture'] = compile_terminal(
            'capture', 'src/x86_native_syscall_dispatch.hepta', 'capture', 'native_dir_cpl3_capture')
        report['phase'] = 'iret'
        report['objects']['iret'] = compile_terminal(
            'iret', 'src/x86_iret_user.hepta', 'kernel', 'native_dir_cpl3_iret')
        report['phase'] = 'original-entry-readback'
        verify_sources(report['source_inputs'], output)
        command_records(output, report)
        assert report['actual_new_compiler_invocations'] == 10
        report['artifacts'] = {str(p.relative_to(output)):identity(p)
                               for p in sorted(output.rglob('*')) if p.is_file()}
        # The original reader requires PASS input. Keep that exact input separate
        # from the final report until the unmodified reader has accepted it.
        candidate = dict(report, status='PASS')
        admission = output/'original-entry-reader-input.json'
        write_json(admission, candidate)
        entries, receipt = builder.entry_objects(admission)
        assert set(entries) == {'syscall_start', 'capture', 'iret'}
        assert receipt['report'] == identity(admission)
        verify_sources(report['source_inputs'], output)
        report.update(status='PASS', phase='complete', original_entry_reader_passed=True)
    except BaseException as error:
        report['status'] = 'FAIL'
        retain_exception(output, report, error)
        raise
    finally:
        command_records(output, report)
        report['artifacts'] = {str(p.relative_to(output)):identity(p)
                               for p in sorted(output.rglob('*'))
                               if p.is_file() and p != output/'report.json'}
        write_json(output/'report.json', report)
        if old_tmpdir is None:
            os.environ.pop('TMPDIR', None)
        else:
            os.environ['TMPDIR'] = old_tmpdir
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--kernel-compiler-dir', type=Path, required=True)
    parser.add_argument('--capture-compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = prepare(args.output, kernel_compiler_dir=args.kernel_compiler_dir,
                     capture_compiler_dir=args.capture_compiler_dir)
    print(json.dumps(dict(status=report['status'], output=report['output'],
                          actual_new_compiler_invocations=report['actual_new_compiler_invocations'],
                          original_entry_reader_passed=report['original_entry_reader_passed'],
                          new_privileged_host_entries=0, new_native_gate_calls=0, new_guest_boots=0),
                     sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
