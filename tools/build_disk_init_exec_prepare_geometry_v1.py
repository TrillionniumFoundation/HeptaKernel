#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the scalar exec-prepare geometry predicate with admitted HIA Core.

This builder reuses the complete original five-profile receipt verification.
It retains both compiler streams, source stdin, original policy inputs, ELF
inspection and linkage. Launch attempts and started compiler processes are
recorded separately. Native execution belongs to the separate test driver.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Geometry verification requires Python assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_exec_prepare_geometry_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-exec-prepare-geometry-v1-abi.json'
TEST = ROOT / 'tests/test_disk_init_exec_prepare_geometry_v1.py'
EXPORT = 'native_disk_init_exec_prepare_geometry_v1'
POLICIES = (
    'compatibility/disk-init-resource-layout-abi.json',
    'compatibility/disk-init-exec-path-prepare-v1-abi.json',
    'compatibility/disk-init-syscall-exit-stack-abi.json',
    'arch/x86_64/disk_init_boot.ld',
    'arch/x86_64/disk_init_callback_dispatch_boot.S',
)
CONTROLS = {
    'omit-frame-binding': (
        '  branch frames_ok separate(frame_context,frame_workspace,frame_top) invalid()',
        '  jump separate(frame_context,frame_workspace,frame_top)'),
    'omit-owner-separation': ('  branch disjoint good() invalid()', '  jump good()'),
}


def identity(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_policy():
    abi = json.loads(ABI.read_bytes())
    layout, joined, stack = [json.loads((ROOT / name).read_bytes()) for name in POLICIES[:3]]
    require(abi['export'] == EXPORT and abi['machine_argument_words'] == 5,
            'Unexpected scalar export or machine argument count')
    require(abi['arguments'] == ['raw', 'context', 'workspace', 'stack_top', 'callback_rsp']
            and abi['argument_type'] == abi['result_type'] == 'u64', 'Scalar ABI changed')
    require(abi['writable_floor'] == layout['geometry']['writable_load_floor'] == 4194304
            and abi['kernel_limit'] == layout['geometry']['kernel_end_maximum'] == 6156288,
            'Writable arena differs from the original layout')
    require([abi[name] for name in ('raw_bytes', 'context_bytes', 'workspace_bytes')]
            == joined['exact_root_bytes'] == [160, 122880, 522800], 'Joined owner extents changed')
    derived_frame = 8 * (len(stack['capture_synthesized_push_order'])
                         + len(stack['capture_gpr_push_order']))
    derived_callback = derived_frame + 8 + 8 * len(stack['callback_gpr_push_order'])
    derived_callback += stack['callback_alignment_bytes']
    require(abi['raw_is_stack_top_minus'] == abi['raw_bytes'] == derived_frame
            and abi['callback_rsp_is_stack_top_minus'] == abi['callback_debt']
            == stack['expected_derived_callback_debt'] == derived_callback == 224,
            'Capture frame or callback saved-frame debt changed')
    require(abi['syscall_stack_bytes'] == stack['syscall_stack_bytes'] == 262144
            and abi['alignment'] == stack['stack_alignment'] == 16, 'Stack geometry changed')
    require(abi['accepted'] == 0 and abi['invalid'] == (1 << 64) - 22, 'Result contract changed')
    require(abi['source_sha256'] == identity(SOURCE)['sha256'], 'Canonical HIA source changed')
    return abi


def run_retained(output, report, label, argv, *, input_bytes=None, environment=None, timeout=30):
    """Retain command streams and distinguish an attempted launch from a started process."""
    row = dict(label=label, argv=[str(v) for v in argv], environment=environment,
               timeout_seconds=timeout, exitcode=None, timed_out=False,
               launch_attempted=False, started=False, pid=None, launch_error=None,
               stdout_captured=False, stderr_captured=False)
    if input_bytes is not None:
        row['stdin'] = identity(output / 'compile.stdin.hepta')
        require(row['stdin']['sha256'] == hashlib.sha256(input_bytes).hexdigest(),
                'Compiler stdin differs from the retained source')
    report['commands'].append(row)
    is_compiler = label.startswith('compile-')
    row['launch_attempted'] = True
    if is_compiler:
        report['hia_compiler_launch_attempts'] += 1
    try:
        try:
            process = subprocess.Popen(
                row['argv'], stdin=subprocess.PIPE if input_bytes is not None else None,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, cwd=ROOT)
        except OSError as error:
            row['launch_error'] = repr(error)
            raise
        # Popen returns only after successful process creation; a missing
        # executable raises above and never increments the started-call count.
        row['started'] = True
        row['pid'] = process.pid
        if is_compiler:
            report['hia_compiler_calls'] += 1
        with process:
            try:
                stdout, stderr = process.communicate(input_bytes, timeout=timeout)
            except subprocess.TimeoutExpired:
                row['timed_out'] = True
                process.kill()
                stdout, stderr = process.communicate()
                row['exitcode'] = process.returncode
                row['stdout_captured'] = row['stderr_captured'] = True
                raise
            except BaseException:
                process.kill()
                process.wait()
                raise
            else:
                row['exitcode'] = process.returncode
                row['stdout_captured'] = row['stderr_captured'] = True
    finally:
        if 'stdout' in locals():
            for stream, data in (('stdout', stdout), ('stderr', stderr)):
                path = output / (label + '.' + stream)
                path.write_bytes(data)
                row[stream] = identity(path)
    require(row['exitcode'] == 0,
            label + ' failed: ' + stderr.decode(errors='replace'))
    return stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--negative-control', choices=tuple(CONTROLS))
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-exec-prepare-geometry-build.v1',
                  status='FAIL', commands=[], hia_compiler_calls=0, hia_compiler_launch_attempts=0,
                  native_subject_calls=0, guest_executions=0, caller_connected=False,
                  live_image_changed=False, negative_control=args.negative_control,
                  builder=identity(Path(__file__)))

    def run(label, argv, *, input_bytes=None, environment=None, timeout=30):
        return run_retained(output, report, label, argv, input_bytes=input_bytes,
                            environment=environment, timeout=timeout)

    try:
        abi = validate_policy()
        sys.path.insert(0, str(ROOT / 'tools'))
        import build_disk_init_exec_path_static_v1 as original

        qualification, _, _ = original.qualify(args.toolchain_root.resolve(strict=True))
        compiler = Path(qualification['compilers']['core']['path'])
        report['compiler_qualification'] = qualification
        report['compiler'] = identity(compiler)
        report['abi'] = abi
        paths = [SOURCE, ABI, TEST, Path(__file__).resolve(), *[ROOT / n for n in POLICIES]]
        paths.append(Path(original.__file__).resolve())
        before = {str(p): identity(p) for p in paths}
        report['source_inputs'] = before
        for path in paths:
            retained = output / 'inputs' / path.relative_to(ROOT)
            retained.parent.mkdir(parents=True, exist_ok=True)
            retained.write_bytes(path.read_bytes())
            require(identity(retained)['sha256'] == before[str(path)]['sha256'], 'Input copy changed')

        source = SOURCE.read_text()
        if args.negative_control:
            old, new = CONTROLS[args.negative_control]
            require(source.count(old) == 1, 'Negative-control mutation is not unique')
            source = source.replace(old, new)
        source = source.encode()
        (output / 'compile.stdin.hepta').write_bytes(source)
        report['compiler_stdin'] = identity(output / 'compile.stdin.hepta')
        objects = [run('compile-' + str(i), [compiler], input_bytes=source,
                       environment={'PATH': ''}) for i in range(2)]
        require(objects[0] == objects[1] and objects[0].startswith(b'\x7fELF'),
                'The paired HIA compiler outputs differ or are not ELF')
        obj = output / 'geometry.o'
        obj.write_bytes(objects[0])
        report['object'] = identity(obj)
        host_tools = {name: Path(shutil.which(name)).resolve(strict=True)
                      for name in ('nm', 'objdump', 'objcopy', 'ld')}
        report['host_tools'] = {name: identity(path) for name, path in host_tools.items()}
        require(not run('undefined', [host_tools['nm'], '-u', obj]).strip(), 'Undefined HIA symbol')
        names = run('exports', [host_tools['nm'], '-g', '--defined-only', obj]).decode().splitlines()
        require(len(names) == 1 and names[0].split()[-2:] == ['T', EXPORT], 'Unexpected exported symbols')
        run('object-disassembly', [host_tools['objdump'], '-d', '-w', '-M', 'intel', obj])
        library = output / 'geometry.so'
        run('link', [host_tools['ld'], '-shared', '-Bsymbolic', '--no-undefined',
                     '-z', 'noexecstack', '-o', library, obj])
        report['library'] = identity(library)
        for label, binary in (('object', obj), ('library', library)):
            run(label + '-text', [host_tools['objcopy'], '--only-section=.text', '-O', 'binary',
                                  binary, output / (label + '.text')])
        text_bytes = (output / 'object.text').read_bytes()
        require(text_bytes and text_bytes == (output / 'library.text').read_bytes(),
                'Linked native text differs from the exact HIA object')
        report['object_library_text_sha256'] = hashlib.sha256(text_bytes).hexdigest()
        require({path: identity(path) for path in before} == before, 'An input changed while building')
        require(original.qualify(args.toolchain_root.resolve())[0] == qualification,
                'Original compiler qualification changed')
        require(identity(compiler) == report['compiler'] and identity(library) == report['library'],
                'Compiler or library changed')
        report['status'] = 'BUILT'
    except Exception as error:
        report['error'] = repr(error)
    finally:
        path = output / 'report.json'
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], report=str(path),
                         hia_compiler_calls=report['hia_compiler_calls'],
                         hia_compiler_launch_attempts=report['hia_compiler_launch_attempts']), sort_keys=True))
    return 0 if report['status'] == 'BUILT' else 1


if __name__ == '__main__':
    raise SystemExit(main())
