#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise r2 admission and journal closure using retained data, never subjects.

Mutation journals retain correct JSONL sequence/hash chains. A rejection must
therefore come from source/compiler identity or journal semantics. Original
reports, observations, and all source files are read-only throughout this run.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 extension saved-data controls require assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_linux_atomic32_extensions_v1 as native


def forbid_execution(event, arguments):
    if event in ('ctypes.dlopen', 'ctypes.dlsym', 'ctypes.dlsym/handle',
                 'subprocess.Popen', 'os.fork', 'os.forkpty', 'os.exec',
                 'os.posix_spawn', 'os.system'):
        raise AssertionError(('Saved-data control execution refused', event))


def journal_mutation(source, target, mutation):
    """Rewrite the complete chain while changing only the requested semantics."""
    previous, sequence = None, 0
    failure = dict(kind='worker_failure', status='FAIL', native_call_counts_known=False,
                   error='Deliberately inserted saved-data worker failure')
    last = None
    with source.open('rb') as stream:
        for raw in stream:
            last = json.loads(raw)
    assert last is not None and last['kind'] == 'terminal'
    first = None
    pending_header = None
    with source.open('rb') as src, target.open('xb') as dst:
        def emit(event):
            nonlocal sequence, previous
            event = dict(event, sequence=sequence, previous_sha256=previous)
            raw = (json.dumps(event, sort_keys=True, separators=(',', ':')) + '\n').encode()
            dst.write(raw)
            sequence += 1
            previous = hashlib.sha256(raw).hexdigest()
        for raw in src:
            event = json.loads(raw)
            if first is None:
                first = event
                assert first['kind'] == 'header'
                if mutation == 'missing-header':
                    continue
                if mutation == 'reordered-header':
                    pending_header = event
                    continue
                emit(event)
                if mutation == 'duplicate-header':
                    emit(event)
                if mutation == 'terminal-before-observations':
                    emit(last)
                continue
            if pending_header is not None:
                emit(event)
                emit(pending_header)
                pending_header = None
                continue
            if event['kind'] == 'terminal':
                if mutation in ('terminal-before-observations', 'missing-terminal'):
                    continue
                if mutation == 'failure-before-terminal':
                    emit(failure)
            emit(event)
        if mutation == 'failure-after-terminal':
            emit(failure)
    return native.identity(target)


def run(report_path, output):
    report_path, output = report_path.resolve(strict=True), output.resolve()
    assert not output.exists()
    output.mkdir(parents=True)
    sys.addaudithook(forbid_execution)
    original = native.identity(report_path)
    report = native.core.read(report_path)
    assert report['status'] == 'PASS' and report['revision'] == native.REVISION == 'r2'
    kind = report['component']
    journal = report_path.parent / 'worker/observations.jsonl'
    original_journal = native.identity(journal)
    original_build = native.checked(report['build_report'])
    abi = native.abi_path(kind)
    original_abi = native.identity(abi)
    source_identity = native.identity(__file__)
    original_read = native.core.read
    result = dict(schema='heptakernel.atomic32-extensions-saved-controls.v1',
        status='FAIL', component=kind, source=source_identity, report=original,
        original_journal=original_journal, controls=[],
        native_subject_calls=0, native_reference_calls=0, hia_compiler_invocations=0,
        c_compiler_invocations=0, guest_executions=0, subject_library_loads=0)

    def retain():
        native.save(output / 'report.json', result)

    def refused(name, action, input_record):
        row = dict(name=name, input=input_record, detected=False)
        result['controls'].append(row)
        retain()
        try:
            outcome = action()
        except AssertionError as error:
            row.update(detected=True, rejection='AssertionError', error=str(error),
                       traceback=traceback.format_exc())
        else:
            assert isinstance(outcome, dict) and outcome['status'] != 'PASS'
            assert outcome['native_call_counts_known'] is False
            row.update(detected=True, rejection=outcome['status'], reconciliation=outcome)
        retain()

    def mutated_json(name, original_path, mutate, action):
        payload = copy.deepcopy(original_read(original_path))
        mutate(payload)
        target = output / (name + '.json')
        native.save(target, payload)
        def substitution(path):
            if Path(path).resolve(strict=True) == original_path.resolve(strict=True):
                return original_read(target)
            return original_read(path)
        native.core.read = substitution
        try:
            refused(name, action, native.identity(target))
        finally:
            native.core.read = original_read

    retain()
    try:
        # Establish admission of the unmodified inputs before individual mutations.
        native.admit(kind, original_build, report['compiler_directory'])
        assert native.plan_admission(kind) == report['plan_admission']
        assert native.reconcile(journal, kind) == report['accounting']
        build_action = lambda: native.admit(kind, original_build, report['compiler_directory'])
        mutated_json('relative-compiler-directory', original_build,
            lambda row: row.update(compiler_directory='relative-provider'), build_action)
        mutated_json('wrong-compiler-path', original_build,
            lambda row: row['compiler'].update(path=row['compiler']['path'] + '-other'), build_action)
        mutated_json('wrong-compiler-identity', original_build,
            lambda row: row['compiler'].update(sha256='0' * 64), build_action)
        def wrong_source_pin(row):
            pin = row['finite_plan']['source_identity'] if kind == 'derived' else row['validation_plan']
            pin['sha256'] = '0' * 64
        mutated_json('wrong-abi-plan-source-pin', abi, wrong_source_pin,
                     lambda: native.plan_admission(kind))
        if kind == 'derived':
            mutated_json('wrong-abi-expanded-plan-pin', abi,
                lambda row: row['finite_plan']['expanded_plan'].update(sha256='0' * 64),
                lambda: native.plan_admission(kind))
        for name in ('missing-header', 'duplicate-header', 'reordered-header',
                     'terminal-before-observations', 'failure-after-terminal',
                     'failure-before-terminal', 'missing-terminal'):
            target = output / (name + '.jsonl')
            input_record = journal_mutation(journal, target, name)
            refused(name, lambda: native.reconcile(target, kind), input_record)
        assert native.identity(report_path) == original
        assert native.identity(journal) == original_journal
        assert native.identity(abi) == original_abi
        assert native.identity(__file__) == source_identity
        assert all(row['detected'] for row in result['controls'])
        assert len(result['controls']) == (12 if kind == 'derived' else 11)
        result.update(status='PASS', original_inputs_unchanged=True,
                      rejected_mutations=len(result['controls']))
    except BaseException as error:
        result.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        native.core.read = original_read
        retain()
    print(json.dumps({key: result.get(key) for key in
        ('status', 'component', 'rejected_mutations', 'native_subject_calls', 'error')}, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    return run(args.report, args.output)


if __name__ == '__main__':
    raise SystemExit(main())
