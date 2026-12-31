#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the atomic64 derived component with the original HIA kernel validator.

The produced library is not executed here. Its separate native comparison
retains the original Linux atomic64 bodies and ordinary owned buffers.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic64 derived qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
PUBLIC = tuple('f' + str(index) for index in range(6))


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--qualification-root', type=Path, default=ROOT)
    parser.add_argument('--source', type=Path, default=ROOT / 'src/linux_atomic64_derived_v1.hepta')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.linux-atomic64-derived-build.v1', status='FAIL',
                  commands=[], hia_compiler_invocations=0, native_subject_calls=0,
                  guest_executions=0, default_runtime_adopted=False, full_linux_acceptance='HOLD')
    frozen = {}

    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    def freeze(path, relative):
        path = Path(path).resolve(strict=True)
        row = identity(path)
        destination = output / 'inputs' / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        raw = path.read_bytes()
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
        with destination.open('xb') as stream:
            stream.write(raw)
        destination.chmod(path.stat().st_mode & 0o777)
        retained = identity(destination)
        frozen[path] = row
        frozen[destination] = retained
        return dict(original=row, retained=retained)

    def run(label, argv, data=None, environment=None, compiler=False):
        row = dict(label=label, argv=list(map(str, argv)), started=False, exit_code=None,
                   timeout_seconds=60, timed_out=False, environment=environment,
                   stdin=report.get('compiler_stdin') if data is not None else None)
        report['commands'].append(row)
        save()
        try:
            process = subprocess.Popen(row['argv'], stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env=environment, cwd=ROOT)
            row['started'] = True
            if compiler:
                report['hia_compiler_invocations'] += 1
            save()
            try:
                stdout, stderr = process.communicate(data, timeout=60)
            except subprocess.TimeoutExpired:
                row['timed_out'] = True
                process.kill()
                stdout, stderr = process.communicate()
            row['exit_code'] = process.returncode
            for name, raw in (('stdout', stdout), ('stderr', stderr)):
                path = output / (label + '.' + name)
                path.write_bytes(raw)
                row[name] = identity(path)
            save()
            assert not row['timed_out'] and process.returncode == 0, (label, row)
            return stdout
        except OSError as error:
            row['launch_error'] = repr(error)
            save()
            raise

    try:
        qualification_root = args.qualification_root.resolve(strict=True)
        sys.path.insert(0, str(qualification_root / 'tools'))
        validator = importlib.import_module('bootstrap_hia_kernel')
        assert Path(validator.__file__).resolve() == qualification_root / 'tools/bootstrap_hia_kernel.py'
        compiler_dir = args.compiler_dir.resolve(strict=True)
        qualification = validator.validate_compiler(compiler_dir)
        report['compiler_qualification'] = qualification
        report['original_validator'] = freeze(validator.__file__, 'qualification/bootstrap_hia_kernel.py')
        report['original_lock'] = freeze(validator.LOCK, 'qualification/hia-kernel-toolchain-lock.json')
        report['qualification_report'] = freeze(compiler_dir / 'report.json', 'compiler/report.json')
        report['qualification_artifacts'] = {
            name: freeze(compiler_dir / name, 'compiler/' + name)
            for name in sorted(qualification['artifacts'])
        }
        report['source_input'] = freeze(args.source, 'source/linux_atomic64_derived_v1.hepta')
        report['builder_input'] = freeze(__file__, 'source/build_linux_atomic64_derived_v1.py')
        report['source'] = report['source_input']['original']
        compiler = compiler_dir / 'compiler-rebuilt-2'
        report['compiler'] = identity(compiler)
        assert report['compiler']['sha256'] == qualification['artifacts']['compiler-rebuilt-2']
        source = Path(report['source_input']['retained']['path']).read_bytes()
        stdin = output / 'compile.stdin.hepta'
        stdin.write_bytes(source)
        report['compiler_stdin'] = identity(stdin)
        frozen[stdin] = report['compiler_stdin']
        objects = [run('compile-' + str(index), [compiler], data=source,
                       environment={'PATH': ''}, compiler=True) for index in range(2)]
        assert objects[0] == objects[1] and objects[0].startswith(b'\x7fELF')
        obj = output / 'linux-atomic64-derived.o'
        obj.write_bytes(objects[0])
        report['object'] = identity(obj)
        tools = {name: identity(shutil.which(name)) for name in ('nm', 'objdump', 'ld', 'objcopy')}
        report['tools'] = tools
        assert run('undefined', [tools['nm']['path'], '-u', obj]) == b''
        assembly = run('object-disassembly', [tools['objdump']['path'], '-d', '-M', 'intel', obj])
        sites = len(re.findall(rb'\block\s+cmpxchg\b', assembly))
        assert sites == 6, ('Expected six locked compare-and-exchange sites', sites)
        report['locked_cmpxchg_sites'] = sites
        library = output / 'linux-atomic64-derived.so'
        run('link', [tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined',
                     '-z', 'noexecstack', '-o', library, obj])
        report['library'] = identity(library)
        exports = run('library-exports', [tools['nm']['path'], '-D', '--defined-only', '--format=posix', library])
        rows = [line.split()[:2] for line in exports.decode().splitlines() if line.split()]
        assert sorted(rows) == sorted([[name, 'T'] for name in PUBLIC]), rows
        report['public_exports'] = list(PUBLIC)
        text = output / 'library.text'
        run('library-text', [tools['objcopy']['path'], '--only-section=.text', '-O', 'binary', library, text])
        assert text.stat().st_size
        report['library_text'] = identity(text)
        assert validator.validate_compiler(compiler_dir) == qualification
        assert all(identity(path) == row for path, row in frozen.items())
        assert all(identity(row['path']) == row for row in tools.values())
        assert identity(obj) == report['object'] and identity(library) == report['library']
        report['status'] = 'PASS'
    except BaseException as error:
        report['error'] = repr(error)
    finally:
        save()
    print(json.dumps({key: report[key] for key in
                      ('status', 'hia_compiler_invocations', 'native_subject_calls', 'guest_executions')},
                     sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
