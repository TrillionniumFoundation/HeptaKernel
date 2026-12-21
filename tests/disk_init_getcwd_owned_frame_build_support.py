"""Compile and reread the fixed-root User-view caller without executing it."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getcwd build binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

import author_disk_init_getcwd_owned_frame as author
import disk_init_usercopy_frame_build_support as predecessor
import bootstrap_hia_user_views as compiler_support
import userviews_contract as object_contract


SOURCE = author.SOURCE
ABI = author.ABI
EXPORTS = {author.EXPORT: ([7, 7, 7], 3, 30, 0)}
EXTRA_CALLS = frozenset(('native_disk_init_usercopy_plan', 'native_disk_init_usercopy'))
IMPORTS = {
    name: (list(parameters), result, effects, calls + (1 if name in EXTRA_CALLS else 0))
    for name, (parameters, result, effects, calls) in predecessor.IMPORTS.items()
}
SCHEMA = 'heptakernel.disk-init-getcwd-owned-frame-native-build.v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(content):
    return hashlib.sha256(content).hexdigest()


def identity(path):
    path = Path(path).resolve()
    content = path.read_bytes()
    return dict(path=str(path), bytes=len(content), sha256=digest(content))


def write_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.new')
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
    temporary.replace(path)


def source_paths():
    paths = set(predecessor.source_paths())
    paths.update(ROOT / relative for relative in author.PINS)
    paths.update((SOURCE, ABI, Path(__file__).resolve(), Path(author.__file__).resolve(),
                  Path(author.getcwd.__file__).resolve(), author.getcwd.ABI,
                  ROOT / 'compatibility/disk-init-usercopy-transfer-abi.json'))
    return sorted(paths)


def source_binding():
    contract = author.check()
    retained = predecessor.source_binding()
    source = SOURCE.read_bytes()
    require(contract['profile'] == object_contract.PROFILE, 'User-view source profile differs')
    require(contract['export'] == author.EXPORT, 'Owned getcwd export differs')
    require(contract['parameters'] == ['mutbuf', 'mutbuf', 'mutbuf'], 'Root types differ')
    require(contract['result'] == 'u32' and contract['root_bytes'] == [160, 4096, 122880],
            'Root extents or result type differ')
    require(contract['regions'] == retained['contract']['regions'], 'Predecessor regions differ')
    require(len(IMPORTS) == 19 and sum(row[3] for row in IMPORTS.values()) == 37,
            'Expected external call inventory differs')
    for name, signature in IMPORTS.items():
        occurrence = ('"function":"' + name + '"').encode()
        require(source.count(occurrence) == signature[3], 'External call count differs: ' + name)
    require(not any(token in source for token in (b'x86.', b'buffer.address', b'borrow.address')),
            'Ordinary caller contains a privileged intrinsic')
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                predecessor=retained, complete_recomposition_byte_identical=True,
                expected_metadata_records=20, expected_external_relocations=37)


def inspect_object(content):
    observed = object_contract.inspect_object(content, imports=IMPORTS, exports=EXPORTS)
    require(len(observed['records']) == 20, 'User-view metadata record count differs')
    require(len(observed['relocations']) == 37, 'External relocation count differs')
    return observed


def require_unexecuted_scope(report):
    for name in ('runtime_qualified', 'native_prelink_gate', 'unified_mixed_profile_gate_claimed',
                 'default_runtime_integrated'):
        require(report.get(name) is False, 'Unsupported execution claim: ' + name)
    for name in ('native_calls', 'actual_privileged_calls', 'guest_executions'):
        require(type(report.get(name)) is int and report[name] == 0,
                'Unsupported execution count: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Whole Linux acceptance differs')


def compile_source(output, compiler):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = SOURCE.read_bytes()
    source_path = output / 'source.hepta'
    source_path.write_bytes(source)
    compiler = Path(compiler).resolve()
    receipt = dict(schema='heptakernel.owned-getcwd-compile-attempt.v1', status='FAIL',
                   source=identity(source_path), original_source=identity(SOURCE),
                   compiler=identity(compiler), runs=[], native_calls=0,
                   actual_privileged_calls=0, guest_executions=0)
    outputs = []
    try:
        for index in range(2):
            started = time.monotonic()
            timed_out = False
            try:
                process = subprocess.run([str(compiler)], input=source, capture_output=True,
                                         cwd=output, env={'PATH': ''}, timeout=90)
                stdout, stderr, exit_code = process.stdout, process.stderr, process.returncode
            except subprocess.TimeoutExpired as error:
                stdout, stderr, exit_code = error.stdout or b'', error.stderr or b'', None
                timed_out = True
            stream_receipts = {}
            for stream, content in (('stdout', stdout), ('stderr', stderr)):
                stream_path = output / ('compile-%d.%s' % (index, stream))
                stream_path.write_bytes(content)
                stream_receipts[stream] = identity(stream_path)
            receipt['runs'].append(dict(index=index, command=[str(compiler)], cwd=str(output),
                                        environment={'PATH': ''}, timeout_seconds=90,
                                        elapsed_seconds=time.monotonic() - started,
                                        exit_code=exit_code, timed_out=timed_out, **stream_receipts))
            write_json(output / 'compile-report.json', receipt)
            require(not timed_out, 'Native compiler timed out; the attempt is retained')
            require(exit_code == 0, 'Native compiler failed with exit ' + str(exit_code))
            require(stdout.startswith(b'\x7fELF'), 'Native compiler did not produce an ELF object')
            outputs.append(stdout)
        require(outputs[0] == outputs[1], 'Repeated native compiler outputs differ')
        observed = inspect_object(outputs[0])
        object_path = output / 'getcwd-owned-frame.o'
        object_path.write_bytes(outputs[0])
        require(source == SOURCE.read_bytes(), 'Candidate changed while compiling')
        require(identity(compiler) == receipt['compiler'], 'Compiler changed while compiling')
        receipt.update(status='COMPILED', object=identity(object_path), contract=observed,
                       identical_native_compiles=2)
    except BaseException as error:
        receipt.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'compile-report.json', receipt)
    return receipt


def build(output, compiler_directory):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler_directory = Path(compiler_directory).resolve()
    compiler = compiler_directory / 'compiler-rebuilt-2'
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
                  native_prelink_gate=False, unified_mixed_profile_gate_claimed=False,
                  default_runtime_integrated=False, native_calls=0, actual_privileged_calls=0,
                  guest_executions=0, full_linux_acceptance='HOLD')
    try:
        report['binding'] = source_binding()
        report['compiler_qualification'] = compiler_support.validate_compiler(compiler_directory)
        report['compiler'] = identity(compiler)
        report['source_inputs'] = {}
        for path in source_paths():
            relative = path.relative_to(ROOT).as_posix()
            original = identity(path)
            content = path.read_bytes()
            require(digest(content) == original['sha256'], 'Input changed during capture: ' + relative)
            target = output / 'inputs' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            report['source_inputs'][relative] = original
        report['compile'] = compile_source(output / 'objects', compiler)
        report.update(status='COMPILED', identical_native_compiles=2)
        verify(report)
        report['every_source_tool_compiler_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(report):
    require(report.get('schema') == SCHEMA and report.get('status') == 'COMPILED',
            'Expected a completed owned getcwd compile report')
    require_unexecuted_scope(report)
    require(report['binding'] == source_binding(), 'Source binding differs')
    compiler = Path(report['compiler']['path'])
    require(report['compiler_qualification'] == compiler_support.validate_compiler(compiler.parent),
            'User-view compiler qualification differs')
    require(identity(compiler) == report['compiler'], 'Native compiler identity differs')
    output = Path(report['output']).resolve()
    expected_paths = {path.relative_to(ROOT).as_posix(): path for path in source_paths()}
    require(set(report['source_inputs']) == set(expected_paths), 'Complete input closure differs')
    for relative, path in expected_paths.items():
        original = report['source_inputs'][relative]
        require(identity(path) == original, 'Current input differs: ' + relative)
        snapshot = (output / 'inputs' / relative).read_bytes()
        require(len(snapshot) == original['bytes'] and digest(snapshot) == original['sha256'],
                'Captured input differs: ' + relative)
    compiled = report['compile']
    require(compiled == json.loads((output / 'objects/compile-report.json').read_bytes()),
            'Original compile receipt differs')
    require(compiled['status'] == 'COMPILED' and compiled['compiler'] == report['compiler'],
            'Compile status or producer differs')
    require(compiled['original_source'] == identity(SOURCE), 'Compiler input source differs')
    source_path = output / 'objects/source.hepta'
    require(compiled['source'] == identity(source_path) and source_path.read_bytes() == SOURCE.read_bytes(),
            'Captured compiler input differs')
    object_path = output / 'objects/getcwd-owned-frame.o'
    require(compiled['object'] == identity(object_path), 'Native caller object differs')
    content = object_path.read_bytes()
    require(inspect_object(content) == compiled['contract'], 'Observed User-view contract differs')
    require(compiled['identical_native_compiles'] == report['identical_native_compiles'] == 2,
            'Identical compilation count differs')
    require(len(compiled['runs']) == 2, 'Compiler execution count differs')
    for index, run in enumerate(compiled['runs']):
        require(run['index'] == index and run['command'] == [str(compiler)] and
                run['cwd'] == str(output / 'objects') and run['environment'] == {'PATH': ''} and
                run['timeout_seconds'] == 90 and run['exit_code'] == 0 and run['timed_out'] is False,
                'Recorded native compiler invocation differs')
        for stream in ('stdout', 'stderr'):
            stream_path = output / 'objects' / ('compile-%d.%s' % (index, stream))
            require(identity(stream_path) == run[stream], 'Original compiler output differs')
        require(Path(run['stdout']['path']).read_bytes() == content, 'Compiler outputs are not identical')
    for name in ('native_calls', 'actual_privileged_calls', 'guest_executions'):
        require(type(compiled[name]) is int and compiled[name] == 0, 'Compile receipt claims execution')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-views-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args(argv)
    if args.verify_report is not None:
        if args.output is not None or args.user_views_compiler_dir is not None:
            parser.error('--verify-report cannot be combined with build arguments')
        report = verify(json.loads(args.verify_report.read_bytes()))
        mode = 'readback'
    else:
        if args.output is None or args.user_views_compiler_dir is None:
            parser.error('build requires --output and --user-views-compiler-dir')
        report = build(args.output, args.user_views_compiler_dir)
        mode = 'compile'
    print(json.dumps(dict(mode=mode, status=report['status'], output=report['output'],
                          object=report['compile']['object'], native_calls=0, guest_executions=0,
                          native_prelink_gate=False, runtime_qualified=False)))


if __name__ == '__main__':
    main()
