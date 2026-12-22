#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the full User-view/NONBLOCK caller without privileged host calls."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Full bridge native binding requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_usercopy_nonblock_v1 as author
import disk_init_usercopy_frame_build_support as predecessor
import disk_init_nonblock_build_support as nonblock
import bootstrap_hia_user_views as compiler_support
import userviews_contract as object_contract

SOURCE, ABI = author.SOURCE, author.ABI
EXPORTS = {author.EXPORT: ([7, 7, 7], 1, 30, 0)}
IMPORTS = dict(predecessor.IMPORTS)
IMPORTS.update({author.BEGIN: ([7, 7], 1, 14, 1), author.END: ([7, 7, 3], 1, 14, 1)})
SCHEMA = 'heptakernel.disk-init-usercopy-nonblock-native.v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def identity(path):
    path = Path(path).resolve()
    content = path.read_bytes()
    return dict(path=str(path), bytes=len(content), sha256=sha(content))


def write_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.new')
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n')
    temporary.replace(path)


def source_paths():
    return sorted(set(predecessor.source_paths()) | set(nonblock.source_paths()) |
                  {SOURCE, ABI, Path(__file__).resolve(), Path(author.__file__).resolve(),
                   *(ROOT / name for name in author.PINS)})


def source_binding():
    contract = author.check()
    prior, nb = predecessor.source_binding(), nonblock.source_binding()
    require(contract['profile'] == object_contract.PROFILE and contract['export'] == author.EXPORT,
            'Caller profile or entry differs')
    require(contract['parameters'] == ['mutbuf'] * 3 and contract['result'] == 'u64' and
            contract['machine_argument_words'] == 6 and contract['root_bytes'] == [160, 4096, 122880],
            'Caller root extents or return type differs')
    require(prior['contract']['root_bytes'] == contract['root_bytes'], 'Full bridge roots differ')
    require(len(IMPORTS) == 21 and sum(row[3] for row in IMPORTS.values()) == 37,
            'External import or call inventory differs')
    expected = {name: dict(parameters=list(row[0]), result=row[1], effects=row[2], calls=row[3])
                for name, row in IMPORTS.items()}
    require(contract['external_imports'] == expected, 'Source imports differ from independent object contract')
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                predecessor=prior, nonblock=nb, complete_recomposition_byte_identical=True,
                expected_user_view_metadata_records=22, expected_external_relocations=37,
                preserved_original_functions=28, additional_function_count=1)


def inspect_object(content):
    observed = object_contract.inspect_object(content, imports=IMPORTS, exports=EXPORTS)
    require(len(observed['records']) == 22 and len(observed['relocations']) == 37,
            'Complete object metadata or external call count differs')
    return observed


def compile_source(output, compiler):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler = Path(compiler).resolve()
    source = SOURCE.read_bytes()
    source_path = output / 'source.hepta'
    source_path.write_bytes(source)
    receipt = dict(schema='heptakernel.usercopy-nonblock-compile-attempt.v1', status='FAIL',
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
                                         cwd=output, env={'PATH': ''}, timeout=120)
                stdout, stderr, exit_code = process.stdout, process.stderr, process.returncode
            except subprocess.TimeoutExpired as error:
                stdout, stderr, exit_code = error.stdout or b'', error.stderr or b'', None
                timed_out = True
            streams = {}
            for name, content in (('stdout', stdout), ('stderr', stderr)):
                path = output / ('compile-%d.%s' % (index, name))
                path.write_bytes(content)
                streams[name] = identity(path)
            receipt['runs'].append(dict(index=index, command=[str(compiler)], cwd=str(output),
                                        environment={'PATH': ''}, timeout_seconds=120,
                                        elapsed_seconds=time.monotonic() - started,
                                        exit_code=exit_code, timed_out=timed_out, **streams))
            write_json(output / 'compile-report.json', receipt)
            require(not timed_out, 'User-view compiler timed out; original attempt retained')
            require(exit_code == 0, 'User-view compiler failed with exit ' + str(exit_code))
            require(stdout.startswith(b'\x7fELF'), 'User-view compiler produced no ELF')
            outputs.append(stdout)
        require(outputs[0] == outputs[1], 'Repeated User-view compiler outputs differ')
        observed = inspect_object(outputs[0])
        path = output / 'usercopy-nonblock.o'
        path.write_bytes(outputs[0])
        require(source == SOURCE.read_bytes() and identity(compiler) == receipt['compiler'],
                'Source or compiler changed during compilation')
        receipt.update(status='COMPILED', object=identity(path), contract=observed,
                       identical_native_compiles=2)
    except BaseException as error:
        receipt.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'compile-report.json', receipt)
    return receipt


def unexecuted(report):
    for name in ('runtime_qualified', 'native_prelink_gate', 'unified_mixed_profile_gate_claimed',
                 'default_runtime_integrated'):
        require(report.get(name) is False, 'Unsupported execution or gate claim: ' + name)
    for name in ('native_calls', 'actual_privileged_calls', 'guest_executions'):
        require(type(report.get(name)) is int and report[name] == 0, 'Unsupported execution count: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Whole Linux acceptance differs')


def build(output, compiler_directory, nonblock_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler_directory = Path(compiler_directory).resolve()
    compiler = compiler_directory / 'compiler-rebuilt-2'
    nonblock_report = Path(nonblock_report).resolve()
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
                  native_prelink_gate=False, unified_mixed_profile_gate_claimed=False,
                  default_runtime_integrated=False, native_calls=0, actual_privileged_calls=0,
                  guest_executions=0, full_linux_acceptance='HOLD')
    try:
        report['binding'] = source_binding()
        report['compiler_qualification'] = compiler_support.validate_compiler(compiler_directory)
        report['compiler'] = identity(compiler)
        nb = nonblock.verify(json.loads(nonblock_report.read_bytes()))
        report['nonblock_report'] = identity(nonblock_report)
        report['nonblock_object'] = identity(nb['caller']['path'])
        report['nonblock_native_gate'] = nb['graph']['prelink']
        report['source_inputs'] = {}
        for path in source_paths():
            relative = path.relative_to(ROOT).as_posix()
            content = path.read_bytes()
            row = identity(path)
            require(sha(content) == row['sha256'], 'Input changed during capture: ' + relative)
            target = output / 'inputs' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            report['source_inputs'][relative] = row
        report['compile'] = compile_source(output / 'objects', compiler)
        report.update(status='COMPILED', identical_native_compiles=2,
                      whole_new_objects=2, complete_user_view_object_retained=True,
                      complete_nonblock_object_retained=True)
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
            'Expected a complete User-view/NONBLOCK native report')
    unexecuted(report)
    require(report['binding'] == source_binding(), 'Source binding differs')
    compiler = Path(report['compiler']['path'])
    require(identity(compiler) == report['compiler'] and report['compiler_qualification'] ==
            compiler_support.validate_compiler(compiler.parent), 'User-view compiler qualification differs')
    nb_path = Path(report['nonblock_report']['path'])
    require(identity(nb_path) == report['nonblock_report'], 'Original NONBLOCK report differs')
    nb = nonblock.verify(json.loads(nb_path.read_bytes()))
    require(identity(nb['caller']['path']) == report['nonblock_object'] and
            nb['graph']['prelink'] == report['nonblock_native_gate'], 'Whole NONBLOCK object or ordinary gate differs')
    output = Path(report['output']).resolve()
    expected = {path.relative_to(ROOT).as_posix(): path for path in source_paths()}
    require(set(report['source_inputs']) == set(expected), 'Complete input closure differs')
    for name, path in expected.items():
        row = report['source_inputs'][name]
        require(identity(path) == row, 'Current input differs: ' + name)
        content = (output / 'inputs' / name).read_bytes()
        require(len(content) == row['bytes'] and sha(content) == row['sha256'], 'Captured input differs: ' + name)
    compiled = report['compile']
    require(compiled == json.loads((output / 'objects/compile-report.json').read_bytes()),
            'Original compile receipt differs')
    require(compiled['status'] == 'COMPILED' and compiled['compiler'] == report['compiler'],
            'Compile status or producer differs')
    require(compiled['original_source'] == identity(SOURCE), 'Compiler source differs')
    source = output / 'objects/source.hepta'
    require(compiled['source'] == identity(source) and source.read_bytes() == SOURCE.read_bytes(),
            'Captured compiler input differs')
    path = output / 'objects/usercopy-nonblock.o'
    require(compiled['object'] == identity(path), 'Complete caller object differs')
    content = path.read_bytes()
    require(compiled['contract'] == inspect_object(content), 'Native User-view contract differs')
    require(compiled['identical_native_compiles'] == report['identical_native_compiles'] == 2 and
            len(compiled['runs']) == 2, 'Compiler invocation count differs')
    for index, run in enumerate(compiled['runs']):
        require(run['index'] == index and run['command'] == [str(compiler)] and
                run['cwd'] == str(output / 'objects') and run['environment'] == {'PATH': ''} and
                run['timeout_seconds'] == 120 and run['exit_code'] == 0 and run['timed_out'] is False,
                'Recorded compiler invocation differs')
        for name in ('stdout', 'stderr'):
            stream = output / 'objects' / ('compile-%d.%s' % (index, name))
            require(identity(stream) == run[name], 'Original compiler output differs')
        require(Path(run['stdout']['path']).read_bytes() == content, 'Compiler outputs differ')
    require(report['whole_new_objects'] == 2 and report['complete_user_view_object_retained'] is True and
            report['complete_nonblock_object_retained'] is True, 'Whole-object scope differs')
    for name in ('native_calls', 'actual_privileged_calls', 'guest_executions'):
        require(type(compiled[name]) is int and compiled[name] == 0, 'Compile receipt claims execution')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-views-compiler-dir', type=Path)
    parser.add_argument('--nonblock-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args(argv)
    if args.verify_report is not None:
        require(args.output is None and args.user_views_compiler_dir is None and args.nonblock_report is None,
                'Saved verification cannot be combined with build arguments')
        report = verify(json.loads(args.verify_report.read_bytes()))
        mode = 'readback'
    else:
        require(all(value is not None for value in
                    (args.output, args.user_views_compiler_dir, args.nonblock_report)), 'Missing build argument')
        report = build(args.output, args.user_views_compiler_dir, args.nonblock_report)
        mode = 'compile'
    print(json.dumps(dict(mode=mode, status=report['status'], output=report['output'],
                          object=report['compile']['object'], nonblock_object=report['nonblock_object'],
                          user_view_metadata_records=22, external_calls=37, native_calls=0,
                          actual_privileged_calls=0, guest_executions=0)))


if __name__ == '__main__':
    main()
