#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the atomic32 conditional component using an independently qualified CAS32 provider.

The produced library is not executed here. Its separate native comparison
retains the original Linux atomic32 bodies and ordinary owned buffers.
"""
from __future__ import annotations
import argparse
import hashlib
import os
import stat
import types
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 conditional qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
PUBLIC = tuple('f' + str(index) for index in range(6))
PROFILE = 'hepta.hia.program.kcas32.v1'


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--qualification-root', type=Path, default=ROOT)
    parser.add_argument('--source', type=Path, default=ROOT / 'src/linux_atomic32_conditional_v1.hepta')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    report = dict(schema='heptakernel.linux-atomic32-conditional-build.v1', status='FAIL',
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
        compiler_dir = args.compiler_dir.resolve(strict=True)
        assert not output.is_relative_to(compiler_dir) and not compiler_dir.is_relative_to(output)
        assert not output.is_relative_to(qualification_root)
        validator_path = qualification_root / 'tools/qualify_hia_kernel_cas32_v1.py'
        report['original_validator'] = freeze(validator_path, 'qualification/qualify_hia_kernel_cas32_v1.py')
        validator_raw = Path(report['original_validator']['retained']['path']).read_bytes()
        validator = types.ModuleType('heptakernel_atomic32_provider')
        validator.__file__ = str(validator_path)
        exec(compile(validator_raw, str(validator_path), 'exec', dont_inherit=True),
             validator.__dict__)
        assert callable(getattr(validator, 'validate_compiler', None))
        qualification = validator.validate_compiler(compiler_dir)
        assert qualification['status'] == 'PASS' and qualification['profile'] == PROFILE
        report['compiler_directory'] = str(compiler_dir)
        report['compiler_admission'] = qualification
        report['compiler_qualification'] = qualification
        report['profile'] = PROFILE
        # Preserve every admitted provider byte, including the actual machine
        # observations. The provider uses relative identities so its read-only
        # validation must return the same admission for this retained copy.
        report['provider_inputs'] = {}
        provider_files = []
        provider_directories = []
        for path in sorted(compiler_dir.rglob('*')):
            mode = path.lstat().st_mode
            assert not stat.S_ISLNK(mode), ('Provider symlink', str(path))
            if stat.S_ISDIR(mode):
                provider_directories.append(path.relative_to(compiler_dir).as_posix())
            else:
                assert stat.S_ISREG(mode), ('Provider non-regular input', str(path))
                provider_files.append(path.relative_to(compiler_dir).as_posix())
        provider_files.sort()
        provider_directories.sort()
        provider_copy = output / 'inputs/compiler-provider'
        provider_copy.mkdir(parents=True, mode=0o700, exist_ok=False)
        for name in provider_directories:
            destination = provider_copy / name
            destination.mkdir(parents=True, exist_ok=True)
            destination.chmod((compiler_dir / name).stat().st_mode & 0o777)
        for name in provider_files:
            report['provider_inputs'][name] = freeze(compiler_dir / name, 'compiler-provider/' + name)
        report['provider_file_inventory'] = provider_files
        report['provider_directory_inventory'] = provider_directories
        report['qualification_report'] = report['provider_inputs']['qualification.json']
        report['evidence_index'] = report['provider_inputs']['evidence-index.json']
        for key, required in (('compiler', 'compiler'), ('qualification_report', 'qualification.json'),
                              ('evidence_index', 'evidence-index.json')):
            admission_row = qualification[key]
            assert admission_row['path'] == required
            original_row = report['provider_inputs'][required]['original']
            assert original_row['bytes'] == admission_row['bytes']
            assert original_row['sha256'] == admission_row['sha256']
        assert validator.validate_compiler(provider_copy) == qualification
        report['retained_provider_admission_equal'] = True
        report['source_input'] = freeze(args.source, 'source/linux_atomic32_conditional_v1.hepta')
        report['builder_input'] = freeze(__file__, 'source/build_linux_atomic32_conditional_v1.py')
        report['source'] = report['source_input']['original']
        compiler = compiler_dir / qualification['compiler']['path']
        report['compiler'] = identity(compiler)
        assert report['compiler']['sha256'] == qualification['compiler_sha256']
        assert os.access(compiler, os.X_OK)
        source = Path(report['source_input']['retained']['path']).read_bytes()
        stdin = output / 'compile.stdin.hepta'
        stdin.write_bytes(source)
        report['compiler_stdin'] = identity(stdin)
        frozen[stdin] = report['compiler_stdin']
        objects = [run('compile-' + str(index), [compiler], data=source,
                       environment={'PATH': ''}, compiler=True) for index in range(2)]
        assert objects[0] == objects[1] and objects[0].startswith(b'\x7fELF')
        assert (output / 'compile-0.stderr').read_bytes() == b''
        assert (output / 'compile-1.stderr').read_bytes() == b''
        obj = output / 'linux-atomic32-conditional.o'
        obj.write_bytes(objects[0])
        report['object'] = identity(obj)
        tools = {name: identity(shutil.which(name)) for name in ('nm', 'objdump', 'ld', 'objcopy')}
        report['tools'] = tools
        assert run('undefined', [tools['nm']['path'], '-u', obj]) == b''
        assembly = run('object-disassembly', [tools['objdump']['path'], '-d', '--no-show-raw-insn', '-M', 'intel', obj])
        instructions = []
        for line in assembly.decode('ascii').splitlines():
            match = re.match(r'^\s*[0-9a-f]+:\s+(.+)$', line)
            if match:
                instructions.append(re.sub(r'\s+', ' ', match.group(1).strip()))
        sites = [index for index, instruction in enumerate(instructions)
                 if re.match(r'lock cmpxchg\b', instruction)]
        assert len(sites) == 8, ('Expected eight locked compare-and-exchange sites', sites)
        assert all(instructions[index] == 'lock cmpxchg DWORD PTR [rdx],ecx' for index in sites)
        assert all(index + 1 < len(instructions) and instructions[index + 1] == 'mov eax,eax'
                   for index in sites), 'Every CAS32 return must explicitly zero extend'
        report['locked_cmpxchg_sites'] = len(sites)
        report['locked_cmpxchg_operand_bits'] = 32
        report['cas_return_normalization_sites'] = len(sites)
        library = output / 'linux-atomic32-conditional.so'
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
        assert validator.validate_compiler(provider_copy) == qualification
        assert sorted(p.relative_to(compiler_dir).as_posix() for p in compiler_dir.rglob('*') if p.is_file()) == provider_files
        assert sorted(p.relative_to(compiler_dir).as_posix() for p in compiler_dir.rglob('*') if p.is_dir()) == provider_directories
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
