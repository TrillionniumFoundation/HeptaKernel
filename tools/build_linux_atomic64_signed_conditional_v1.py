#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the three signed conditional atomic64 helpers with the qualified HIA kernel compiler.

The compiler must already have its complete original kernel qualification in
the same directory. This command retains paired empty-PATH compilations, ELF
checks and all command streams. It never executes the produced helper library;
tests/test_linux_atomic64_signed_conditional_v1.py is the separate native comparison entry.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_atomic64_signed_conditional_v1.hepta'
TEST = ROOT / 'tests/test_linux_atomic64_signed_conditional_v1.py'
SCALAR_SUPPORT = ROOT / 'tests/test_linux_atomic64_unless_v1.py'
ORIGINAL = ROOT / 'tests/linux_reference/atomic64_unless_v1_locked/atomic-arch-fallback.h'


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def executable(name):
    return Path(shutil.which(str(name)) or name).resolve(strict=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--ld', default='ld')
    parser.add_argument('--nm', default='nm')
    parser.add_argument('--objdump', default='objdump')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.atomic64-signed-conditional-build.v1', status='FAIL',
                  hia_compiler_calls=0, native_subject_calls=0,
                  commands=[], builder=identity(Path(__file__)))

    def run(label, argv, *, input_bytes=None, input_identity=None, environment=None, timeout=30):
        command = dict(label=label, argv=[str(v) for v in argv], timeout_seconds=timeout,
                       environment=environment, stdin=input_identity, exitcode=None,
                       timed_out=False, stdout_captured=False, stderr_captured=False)
        report['commands'].append(command)
        if input_bytes is not None and (input_identity is None
                or input_identity['bytes'] != len(input_bytes)
                or input_identity['sha256'] != hashlib.sha256(input_bytes).hexdigest()):
            raise ValueError('command stdin does not match its retained identity')
        try:
            result = subprocess.run(command['argv'], input=input_bytes,
                                    capture_output=True, env=environment,
                                    cwd=ROOT, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            command['timed_out'] = True
            command['stdout_captured'] = error.stdout is not None
            command['stderr_captured'] = error.stderr is not None
            stdout, stderr = error.stdout or b'', error.stderr or b''
            if label.startswith('compile-'):
                report['hia_compiler_calls'] += 1
            raise
        else:
            command['exitcode'] = result.returncode
            command['stdout_captured'] = command['stderr_captured'] = True
            stdout, stderr = result.stdout, result.stderr
            if label.startswith('compile-'):
                report['hia_compiler_calls'] += 1
        finally:
            if 'stdout' in locals():
                for suffix, raw in (('stdout', stdout), ('stderr', stderr)):
                    path = output / (label + '.' + suffix)
                    path.write_bytes(raw)
                    command[suffix] = identity(path)
        if result.returncode:
            raise RuntimeError(label + ' failed: ' + stderr.decode(errors='replace'))
        return stdout

    try:
        # Reuse the repository's original complete admission. Do not substitute
        # a compiler-path or single-file hash check for its retained qualification.
        sys.path.insert(0, str(ROOT / 'tools'))
        import bootstrap_hia_kernel

        compiler = (args.compiler_dir / 'compiler-rebuilt-2').resolve(strict=True)
        qualification = bootstrap_hia_kernel.validate_compiler(compiler.parent)
        report['compiler_qualification'] = qualification
        report['compiler'] = identity(compiler)
        if report['compiler']['sha256'] != qualification['artifacts']['compiler-rebuilt-2']:
            raise ValueError('selected compiler does not match the qualified kernel compiler')
        report['original_validator'] = identity(Path(bootstrap_hia_kernel.__file__))
        report['source'] = identity(SOURCE)
        report['test_driver'] = identity(TEST)
        report['scalar_transport'] = identity(SCALAR_SUPPORT)
        report['original_linux'] = identity(ORIGINAL)
        before = {path: identity(path) for path in (SOURCE, TEST, SCALAR_SUPPORT, ORIGINAL, Path(__file__))}
        source = SOURCE.read_bytes()
        if hashlib.sha256(source).hexdigest() != report['source']['sha256']:
            raise ValueError('HIA source changed before compilation')
        stdin = output / 'compile.stdin.hepta'
        stdin.write_bytes(source)
        report['compiler_stdin'] = identity(stdin)
        before[stdin] = report['compiler_stdin']

        objects = [run('compile-' + str(index), [compiler], input_bytes=source,
                       input_identity=report['compiler_stdin'],
                       environment={'PATH': ''}) for index in range(2)]
        if objects[0] != objects[1] or not objects[0].startswith(b'\x7fELF'):
            raise ValueError('paired native HIA objects differ or are not ELF')
        obj = output / 'linux-atomic64-signed-conditional.o'
        obj.write_bytes(objects[0])
        report['object'] = identity(obj)

        host_tools = {name: executable(getattr(args, name)) for name in ('nm', 'objdump', 'ld')}
        report['host_tools'] = {name: identity(path) for name, path in host_tools.items()}
        if run('undefined', [host_tools['nm'], '-u', obj]).strip():
            raise ValueError('HIA object contains undefined symbols')
        disassembly = run('objdump', [host_tools['objdump'], '-d', '-M', 'intel', obj])
        report['locked_cmpxchg_sites'] = len(re.findall(rb'\block\s+cmpxchg\b', disassembly))
        if report['locked_cmpxchg_sites'] != 6:
            raise ValueError('expected six locked compare-and-exchange instruction sites')
        library = output / 'linux-atomic64-signed-conditional.so'
        run('link', [host_tools['ld'], '-shared', '-Bsymbolic', '--no-undefined',
                     '-z', 'noexecstack', '-o', library, obj])
        report['hia_library'] = identity(library)
        if any(identity(path) != expected for path, expected in before.items()):
            raise ValueError('an input changed during compilation')
        if (bootstrap_hia_kernel.validate_compiler(compiler.parent) != qualification
                or identity(compiler) != report['compiler']
                or identity(library) != report['hia_library']):
            raise ValueError('compiler qualification or native library changed')
        report.update(status='PASS', native_subject_calls=0, guest_executions=0,
                      default_runtime_adopted=False)
    except Exception as error:
        report['error'] = repr(error)
    finally:
        destination = output / 'report.json'
        destination.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], report=str(destination),
                          hia_compiler_calls=report['hia_compiler_calls'],
                          native_subject_calls=report['native_subject_calls']), sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
