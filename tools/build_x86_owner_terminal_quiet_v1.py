#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the HIA terminal interrupt-state observer with the locked compiler."""
from __future__ import annotations
import argparse, hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as bootstrap
import build_x86_owner_current_frame_v1 as owner
SCHEMA = 'heptakernel.owner-terminal-quiet-native.v1'
SOURCE = ROOT / 'src/x86_owner_terminal_quiet_v1.hepta'
SOURCE_SHA256 = 'ad8c11a1206803d068e09a4b397617bf8b1424f2e18fed09f0aff823ab323bf7'
ALIAS = 'hia_owner_terminal_quiet'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'},
            'Malformed artifact identity')
    path = Path(row['path']).resolve()
    raw = path.read_bytes()
    require(dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == row,
            'Artifact changed: ' + str(path))
    return raw


def sources():
    result = {name: identity(path) for name, path in {
        'builder': Path(__file__), 'source': SOURCE,
        'bootstrap': Path(bootstrap.__file__),
        'elf_reader': Path(owner.__file__), 'toolchain_lock': bootstrap.LOCK,
    }.items()}
    require(result['source']['sha256'] == SOURCE_SHA256, 'Terminal HIA source changed')
    return result


def compiler(directory):
    directory = Path(directory).resolve()
    return dict(directory=str(directory), qualification=bootstrap.validate_compiler(directory),
                executable=identity(directory / 'compiler-rebuilt-2'))


def object_binding(raw, aliased):
    before, after = owner.elf_object(raw), owner.elf_object(aliased)
    exports = []
    for parsed, name in ((before, 'f0'), (after, ALIAS)):
        sections, symbols = parsed['sections'], parsed['symbols']
        require(not any(key.startswith('.hia.') for key in sections), 'Unexpected HIA metadata')
        text = sections['.text']
        public = {key: row for key, row in symbols.items() if row['info'] >> 4 in (1, 2)}
        require(set(public) == {name} and public[name]['info'] == 18,
                'Expected exactly the terminal observer export')
        entry = public[name]
        require(entry['section'] == text['index'] and entry['size'] > 0 and
                entry['value'] + entry['size'] <= text['size'], 'Invalid observer export')
        require(all(row['section'] != 0 for row in symbols.values()), 'Undefined import')
        require(not any(row['size'] for row in sections.values() if row['type'] in (4, 9)),
                'Unexpected relocation')
        require(all(not row['size'] for key, row in sections.items()
                    if row['flags'] & 2 and key != '.text'), 'Unexpected allocated state')
        exports.append(entry)
    text = before['sections']['.text']['data']
    require(text == after['sections']['.text']['data'] and exports[0] == exports[1],
            'Aliasing changed machine text or ABI')
    return dict(text_bytes=len(text), text_sha256=hashlib.sha256(text).hexdigest(),
                export=ALIAS, entry=exports[1], external_imports=0,
                relocations=0, allocated_state_bytes=0)


def build(compiler_dir, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  actual_compiler_executions=0, guest_executions=0,
                  privileged_host_calls=0, runtime_qualified=False,
                  default_profile_changed=False, full_linux_acceptance='HOLD')
    try:
        report.update(source_inputs=sources(), compiler=compiler(compiler_dir))
        source = read(report['source_inputs']['source'])
        saved_source = output / 'compiler.hepta'
        saved_source.write_bytes(source)
        report['compiler_input'] = identity(saved_source)
        records = []
        for number in (1, 2):
            command = [report['compiler']['executable']['path']]
            result = subprocess.run(command, input=source, capture_output=True,
                                    env={'PATH': ''}, cwd=output, timeout=60)
            obj, err = output / f'raw-{number}.o', output / f'compile-{number}.stderr'
            obj.write_bytes(result.stdout)
            err.write_bytes(result.stderr)
            records.append(dict(command=command, environment={'PATH': ''}, cwd=str(output),
                                returncode=result.returncode, object=identity(obj), stderr=identity(err)))
            report['compilations'] = records
            report['actual_compiler_executions'] += 1
            require(result.returncode == 0 and not result.stderr, 'Locked compiler refused terminal observer')
        require(read(records[0]['object']) == read(records[1]['object']), 'Compilation is not reproducible')
        tool = shutil.which('objcopy')
        require(tool is not None, 'objcopy is required')
        report['objcopy'] = identity(tool)
        obj = output / 'terminal-quiet.o'
        command = [report['objcopy']['path'], '--redefine-sym', 'f0=' + ALIAS,
                   records[0]['object']['path'], str(obj)]
        result = subprocess.run(command, capture_output=True, cwd=output, timeout=60)
        stdout, stderr = output / 'alias.stdout', output / 'alias.stderr'
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        report['alias_command'] = dict(command=command, cwd=str(output), returncode=result.returncode,
                                       stdout=identity(stdout), stderr=identity(stderr))
        require(result.returncode == 0 and not result.stdout and not result.stderr, 'Object alias failed')
        report['object'] = identity(obj)
        report['object_binding'] = object_binding(read(records[0]['object']), obj.read_bytes())
        report['status'] = 'COMPILED'
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify(report):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'COMPILED', 'Expected compiled terminal observer')
    require(report['actual_compiler_executions'] == 2 and report['guest_executions'] == 0 and
            report['privileged_host_calls'] == 0 and report['runtime_qualified'] is False and
            report['default_profile_changed'] is False and report['full_linux_acceptance'] == 'HOLD',
            'Unsupported observer scope')
    require(report['source_inputs'] == sources(), 'Source inputs changed')
    require(report['compiler'] == compiler(report['compiler']['directory']), 'Compiler qualification changed')
    require(read(report['compiler_input']) == read(report['source_inputs']['source']), 'Compiler input changed')
    records = report['compilations']
    require(len(records) == 2, 'Expected two native compiler invocations')
    for row in records:
        require(row['command'] == [report['compiler']['executable']['path']] and
                row['environment'] == {'PATH': ''} and row['cwd'] == report['output'] and
                row['returncode'] == 0 and not read(row['stderr']), 'Compiler observation changed')
    raw = [read(row['object']) for row in records]
    require(raw[0] == raw[1], 'Native object copies differ')
    read(report['objcopy'])
    command = [report['objcopy']['path'], '--redefine-sym', 'f0=' + ALIAS,
               records[0]['object']['path'], report['object']['path']]
    row = report['alias_command']
    require(row['command'] == command and row['cwd'] == report['output'] and row['returncode'] == 0
            and not read(row['stdout']) and not read(row['stderr']), 'Alias observation changed')
    require(report['object_binding'] == object_binding(raw[0], read(report['object'])), 'Native binding changed')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify:
        if args.compiler_dir or args.output:
            parser.error('--verify cannot be combined with build options')
        value = verify(args.verify)
    else:
        if not args.compiler_dir or not args.output:
            parser.error('--compiler-dir and --output are required')
        value = build(args.compiler_dir, args.output)
    print(json.dumps(dict(status=value['status'], object=value['object'],
                          object_binding=value['object_binding']), sort_keys=True))


if __name__ == '__main__':
    main()
