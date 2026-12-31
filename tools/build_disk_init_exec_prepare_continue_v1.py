#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary exec errno/READY continuation with the original validator."""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Continuation qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
EXPORT = 'native_disk_init_exec_prepare_continue_v1'


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--qualification-root', type=Path, default=ROOT,
                        help='Unchanged repository containing the original compiler validator')
    parser.add_argument('--source', type=Path, default=ROOT / 'src/disk_init_exec_prepare_continue_v1.hepta',
                        help='Explicit source override is recorded, including negative controls')
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.exec-prepare-continue-build.v1', status='FAIL',
                  hia_compiler_invocations=0, native_subject_calls=0, guest_executions=0,
                  default_runtime_adopted=False, runtime_qualified=False,
                  full_linux_acceptance='HOLD', commands=[])
    frozen = {}

    def freeze(path, relative):
        path = Path(path).resolve(strict=True)
        row = identity(path)
        frozen[path] = row
        target = output / 'inputs' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == row['sha256']
        with target.open('xb') as stream:
            stream.write(raw)
        return row

    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')

    def run(label, argv, *, data=None, environment=None, compiler=False):
        row = dict(label=label, argv=list(map(str, argv)), exit_code=None,
                   environment=environment, timeout_seconds=60, timed_out=False,
                   started=False, stdin=report.get('compiler_stdin') if data is not None else None)
        report['commands'].append(row)
        save()
        try:
            process = subprocess.Popen(row['argv'], stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
            row['started'] = True
            if compiler:
                report['hia_compiler_invocations'] += 1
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
        sys.path[:0] = [str(qualification_root / 'tools'), str(qualification_root / 'tests')]
        validator = importlib.import_module('bootstrap_hia_link_disjoint')
        reader = importlib.import_module('hia_link_views_support')
        assert Path(validator.__file__).resolve() == qualification_root / 'tools/bootstrap_hia_link_disjoint.py'
        qualification = validator.validate_compiler(args.compiler_dir)
        report['compiler_qualification'] = qualification
        paths = set(validator.input_paths())
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(qualification_root):
                    paths.add(path)
        report['qualification_inputs'] = {str(path.relative_to(qualification_root)):
            freeze(path, 'qualification/' + str(path.relative_to(qualification_root))) for path in sorted(paths)}
        report['source'] = freeze(args.source, 'source.hepta')
        report['builder'] = freeze(__file__, 'build.py')
        compiler = args.compiler_dir.resolve(strict=True) / 'compiler-rebuilt-2'
        report['compiler'] = identity(compiler)
        assert report['compiler']['sha256'] == qualification['compiler_sha256']
        source = (output / 'inputs/source.hepta').read_bytes()
        stdin = output / 'compile.stdin.hepta'
        stdin.write_bytes(source)
        report['compiler_stdin'] = identity(stdin)
        frozen[stdin] = report['compiler_stdin']
        results = [run('compile-' + str(index), [compiler], data=source, environment={'PATH': ''}, compiler=True)
                   for index in range(2)]
        assert results[0] == results[1]
        obj = output / 'exec-prepare-continue.o'
        obj.write_bytes(results[0])
        report['object'] = identity(obj)
        records = reader.abi_records(obj)
        assert len(records) == 1
        record = records[0]
        for key, expected in dict(kind=2, name=EXPORT, parameters=[1, 7, 6], result=1,
                                  effects=14, contract=1, register_words=5, calls=0).items():
            assert record[key] == expected, (key, record)
        report['abi_records'] = records
        tools = {name: identity(shutil.which(name)) for name in ('nm', 'ld', 'objcopy')}
        report['tools'] = tools
        assert run('undefined', [tools['nm']['path'], '-u', obj]) == b''
        library = output / 'exec-prepare-continue.so'
        run('link', [tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                     '-o', library, obj])
        report['library'] = identity(library)
        for label, path, flags in (('object', obj, ['-g']), ('library', library, ['-D'])):
            symbols = run(label + '-exports', [tools['nm']['path'], *flags, '--defined-only', '--format=posix', path])
            rows = [line.split()[:2] for line in symbols.decode().splitlines() if line.split()]
            assert rows == [[EXPORT, 'T']], rows
            run(label + '-text', [tools['objcopy']['path'], '--only-section=.text', '-O', 'binary', path,
                                 output / (label + '.text')])
        raw_text = (output / 'object.text').read_bytes()
        assert raw_text and raw_text == (output / 'library.text').read_bytes()
        report['text_readback'] = dict(bytes=len(raw_text), sha256=hashlib.sha256(raw_text).hexdigest(),
                                      object_and_library_equal=True)
        assert validator.validate_compiler(args.compiler_dir) == qualification
        assert identity(compiler) == report['compiler']
        assert all(identity(path) == row for path, row in frozen.items())
        assert all(identity(row['path']) == row for row in tools.values())
        assert identity(obj) == report['object'] and identity(library) == report['library']
        report['status'] = 'PASS'
    except BaseException as error:
        report['error'] = repr(error)
    finally:
        save()
    print(json.dumps(dict(status=report['status'], report=str(output / 'report.json'),
                          hia_compiler_invocations=report['hia_compiler_invocations'])))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
