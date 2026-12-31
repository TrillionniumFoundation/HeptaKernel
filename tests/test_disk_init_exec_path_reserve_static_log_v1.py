#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check complete process-result retention using synthetic process results only."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'tools/build_disk_init_exec_path_reserve_static_v1.py'


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_function():
    raw = SOURCE.read_bytes()
    tree = ast.parse(raw, filename=str(SOURCE))
    nodes = [node for node in tree.body
             if isinstance(node, ast.FunctionDef) and node.name == 'retain_process_results']
    require(len(nodes) == 1, 'One complete original recorder definition required')
    return raw, ast.Module(body=nodes, type_ignores=[])


def case(output, name, *, returncode=None, error=None, keyword=False):
    directory = output / name
    directory.mkdir()
    argv = ['/synthetic-selected-compiler']
    payload = bytes(range(256)) + b'\x00\xffstdin'
    stdout = b'\x7fELF\x00\xffcomplete-output'
    stderr = b'\x00\xfecomplete-stderr'
    observed = []
    result = SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    def original(*args, **options):
        actual = options['args'] if keyword else args[0]
        require(actual is argv and options['input'] is payload, 'Original arguments were changed')
        require(options['env'] == {'PATH': ''} and options['timeout'] == 60, 'Original options changed')
        observed.append(dict(argv=list(actual), input_bytes=len(options['input'])))
        if error is not None:
            raise error
        return result

    process_module = SimpleNamespace(run=original, TimeoutExpired=subprocess.TimeoutExpired)
    raw, node = source_function()
    namespace = dict(require=require, identity=identity, write_json=write_json,
                     subprocess=process_module, os=os)
    exec(compile(node, str(SOURCE), 'exec'), namespace)
    records, restore = namespace['retain_process_results'](directory)
    caught = None
    try:
        options = dict(input=payload, env={'PATH': ''}, capture_output=True, timeout=60)
        if keyword:
            actual = process_module.run(args=argv, **options)
        else:
            actual = process_module.run(argv, **options)
        require(error is None and actual is result, 'Original result object was replaced')
    except BaseException as found:
        require(found is error, 'Original exception object was replaced')
        caught = found
    finally:
        restore()
    require(process_module.run is original and len(observed) == 1, 'Original run was not restored')
    require(len(records) == 1, 'One process observation required')
    record = records[0]
    require(json.loads((directory / 'processes/command-0001.json').read_bytes()) == record,
            'Persisted record differs from actual record')
    require(Path(record['stdin']['path']).read_bytes() == payload, 'Complete stdin was lost')
    require(record['argv'] == argv and record['timeout_seconds'] == 60, 'Command provenance was lost')
    if error is None:
        require(record['command_completed'] and record['returncode'] == returncode and
                record['status'] == 'COMPLETED', 'Completed return code was changed')
        require(Path(record['stdout']['path']).read_bytes() == stdout, 'Complete binary stdout lost')
        require(Path(record['stderr']['path']).read_bytes() == stderr, 'Complete binary stderr lost')
    else:
        require(caught is error and not record['command_completed'] and record['returncode'] is None,
                'Incomplete command was promoted to a completed command')
        if isinstance(error, subprocess.TimeoutExpired):
            require(record['status'] == 'TIMEOUT' and record['available_captured_output_only'],
                    'Timeout scope was lost')
            for label, content in (('stdout', error.output), ('stderr', error.stderr)):
                if content is None:
                    require(record[label] == {'captured': False}, 'Absent stream was fabricated')
                else:
                    require(Path(record[label]['path']).read_bytes() == content, 'Partial binary stream lost')
        else:
            require(record['status'] == 'ERROR' and 'stdout' not in record and 'stderr' not in record,
                    'Launch error gained fabricated output')
    write_json(directory / 'expected.json', dict(case=name, returncode=returncode,
        exception=None if error is None else repr(error), keyword_argv=keyword,
        observed_synthetic_calls=observed, actual_process_executions=0,
        builder_source_sha256=hashlib.sha256(raw).hexdigest()))
    return dict(case=name, status='PASS', actual_process_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)

    def forbid(event, arguments):
        if event in ('subprocess.Popen', 'ctypes.dlopen', 'ctypes.dlsym',
                     'os.system', 'os.exec', 'os.posix_spawn', 'os.posix_spawnp') or event.startswith('socket.'):
            raise RuntimeError('This test permits synthetic process results only: ' + event)
    sys.addaudithook(forbid)
    cases = [
        case(output, 'completed-zero', returncode=0),
        case(output, 'completed-nonzero-keyword', returncode=17, keyword=True),
        case(output, 'timeout-binary', error=subprocess.TimeoutExpired(
            ['/synthetic-selected-compiler'], 60, output=b'\x00\xffpartial-out', stderr=b'\x80\x00partial-err')),
        case(output, 'timeout-absent', error=subprocess.TimeoutExpired(
            ['/synthetic-selected-compiler'], 60)),
        case(output, 'launch-exception', error=RuntimeError('synthetic launch failure')),
    ]
    report = dict(schema='heptakernel.disk-init-exec-path-reserve-static-log-source.v1',
        status='PASS', cases=cases, complete_binary_stream_retention=True,
        original_return_and_exception_preserved=True, original_process_function_restored=True,
        source=identity(SOURCE), compiler_executions=0, subject_executions=0, guest_executions=0)
    write_json(output / 'report.json', report)
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
