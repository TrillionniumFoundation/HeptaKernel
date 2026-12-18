#!/usr/bin/env python3
"""Explicit new witness297 pure-byte campaign; execution needs separate review.

Only this new reference and the exact old294 observe byte-model definition
are called. No old selftest/capture/account, HIA, compiler, decoder, DSO,
scheduler, EOI, native or guest entry is part of this command.
"""
from pathlib import Path
import argparse
import collections
import dataclasses
import hashlib
import importlib.util
import json
import os
import resource
import signal
import stat
import sys
import time
import traceback
import typing

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
FREEZE = BASE / 'source-model-preparation.json'
ORACLE = ROOT / 'source/tests/task_accounting_dispatch_witness_oracle.py'
PROVIDER = ROOT.parent / 'local-dispatch-receipt-build295-preparation/source-root/tests/task_accounting_dispatch_receipt_oracle.py'
CONTRACT = ROOT / 'contract/revision1.md'
ORACLE_SHA = '2e66f0ebfa4c9c6da71c953313b11ec3e2294cdf8653661b3af752f976fc8a74'
PROVIDER_SHA = '3251c2cd89968ce56a503384de8d80cac7d727208070f96969024eb029f4beff'
CONTRACT_SHA = '661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045'
REJECTED = []


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('wb') as stream:
        os.fchmod(stream.fileno(), 0o644)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == raw, 'saved bytes differ: ' + str(path))


def write_json(path, obj):
    write(path, (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode())


def reject_event(event, args):
    forbidden = (event in ('os.system', 'os.fork', 'os.forkpty', 'os.posix_spawn',
                          'os.posix_spawnp', 'ctypes.dlopen', 'ctypes.dlsym')
                 or event.startswith('subprocess.') or event.startswith('socket.'))
    if forbidden:
        REJECTED.append(dict(event=event, argument_types=[type(x).__name__ for x in args]))
        raise RuntimeError('forbidden pure-model operation: ' + event)


def timeout(signum, frame):
    raise TimeoutError('new pure-byte campaign exceeded120s')


def load_definition(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, 'module specification')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            'use python3 -I -S -B')
    require(sys.version_info[:2] == (3, 12), 'Python3.12 required')
    output = args.output.resolve()
    require(output.parent == ROOT / 'model-attempts', 'new output must be directly under model-attempts')
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    counters = dict(attempts=0, returns=0, raw_records=0, verified=0,
                    verified_success=0, verified_refusal=0, journal_records=0,
                    new_inventory_materializations=0, old_observe_model_attempts=0,
                    old_observe_model_returns=0, fixture_provider_attempts=0,
                    fixture_provider_returns=0, verified_local_refusals=0,
                    verified_real_observe_calls=0, verified_fixture_calls=0,
                    verified_shape_only=0, full_source_checks=0, entry_source_checks=0)
    sources, source_before, source_after, records, histories = {}, {}, None, [], {}
    pending = None
    status, error = 'FAIL', None
    finalization_errors = []
    inventory = None
    expected_bytes_saved = False
    active_case = None
    journal = raw_stream = None
    scope = dict(kind='NEW_PURE_BYTE_MODEL_CAMPAIGN', actual_dispatcher_calls=0,
                 actual_EOI_calls=0, actual_clock_calls=0, true_producer=False,
                 HIA_interpretations=0, HIA_compiler_calls=0, decoder_calls=0,
                 DSO_loads=0, native_calls=0, guest_calls=0, CI_calls=0,
                 old_selftests=0, old_capture_or_account_calls=0,
                 all_capsules_supplied_numeric_data=True,
                 wrong_shapes_are_bytes_only=True,
                 old_composed_report_rerun=False,
                 indirect_model_helper_entry_counts=None,
                 full_linux_acceptance='HOLD')

    def source_check():
        current = {}
        for label, (path, original) in sources.items():
            require(path.is_file() and not path.is_symlink(), 'current source path')
            require(stat.S_IMODE(path.stat().st_mode) == 0o644, 'current source mode')
            raw = path.read_bytes()
            require(raw == original, 'current source changed: ' + label)
            saved = output / 'inputs' / label
            require(saved.is_file() and not saved.is_symlink(), 'saved source path')
            require(stat.S_IMODE(saved.stat().st_mode) == 0o644, 'saved source mode')
            require(saved.read_bytes() == original, 'saved source changed: ' + label)
            current[label] = identity(raw)
        counters['full_source_checks'] += 1
        return current

    def emit(phase, index, data=None):
        row = dict(phase=phase, index=index, counters=dict(counters))
        if data is not None:
            row['data'] = data
        journal.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
        journal.flush()
        os.fsync(journal.fileno())
        counters['journal_records'] += 1

    try:
        resource.setrlimit(resource.RLIMIT_AS, (768 << 20, 768 << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (90, 100))
        signal.signal(signal.SIGALRM, timeout)
        signal.alarm(120)
        frozen_raw = FREEZE.read_bytes()
        frozen = json.loads(frozen_raw)
        require(frozen['schema'] == 'heptakernel.witness297.source-model-preparation.v1', 'freeze schema')
        require(frozen['status'] == 'SOURCE_ONLY_MODEL_NOT_EXECUTED', 'freeze status')
        require(identity(Path(sys.executable).read_bytes()) == frozen['python'], 'Python executable pin')
        for label, path, digest in (
            ('oracle.py', ORACLE, ORACLE_SHA), ('provider294.py', PROVIDER, PROVIDER_SHA),
            ('contract.md', CONTRACT, CONTRACT_SHA), ('driver.py', Path(__file__).resolve(),
                                                     frozen['driver']['sha256'])):
            require(path.is_file() and not path.is_symlink(), 'source file')
            raw = path.read_bytes()
            require(hashlib.sha256(raw).hexdigest() == digest, 'source pin: ' + label)
            sources[label] = path, raw
            write(output / 'inputs' / label, raw)
        sources['preparation.json'] = FREEZE, frozen_raw
        write(output / 'inputs/preparation.json', frozen_raw)
        source_before = source_check()
        write_json(output / 'source-before.json', source_before)
        write_json(output / 'execution-request.json', dict(argv=sys.argv, stdin_read=False,
            python_executable=sys.executable, python_version=sys.version,
            python_identity=identity(Path(sys.executable).read_bytes()),
            limits=dict(address_space_bytes=768 << 20, cpu_soft_seconds=90,
                        cpu_hard_seconds=100, alarm_seconds=120), scope=scope))
        sys.addaudithook(reject_event)  # before either project module is imported
        oracle = load_definition('witness297_new_model', ORACLE)
        old = load_definition('receipt294_fixed_observe_model', PROVIDER)
        require(oracle.CONTRACT_SHA256 == CONTRACT_SHA, 'oracle contract pin')
        require(oracle.RECEIPT_MODEL_SHA256 == PROVIDER_SHA, 'oracle provider pin')
        cases = oracle.cases()
        counters['new_inventory_materializations'] += 1
        require(len(cases) == len({case.name for case in cases}), 'duplicate case labels')
        inventory = dict(entries=len(cases), names=[case.name for case in cases],
            categories=dict(collections.Counter(case.category for case in cases)),
            shape_only=sum(case.model_only_shape for case in cases),
            fixture_cases=sum(case.synthetic_provider_status is not None for case in cases),
            histories={name: sum(case.history == name for case in cases)
                       for name in sorted({case.history for case in cases if case.history is not None})},
            expected_status_counts=dict(collections.Counter(str(case.expected_status) for case in cases)),
            planned_observe_reaches=sum(case.expected_provider_calls for case in cases),
            actual_subject_calls=0)
        write_json(output / 'inventory-before-model.json', inventory)
        journal = (output / 'journal.jsonl').open('x', encoding='utf-8')
        raw_stream = (output / 'raw.jsonl').open('x', encoding='utf-8')

        def provider(payload, public, tail):
            require(active_case is not None, 'provider outside a case')
            if active_case.synthetic_provider_status is not None:
                counters['fixture_provider_attempts'] += 1
                reply = oracle.ProviderReply(active_case.synthetic_provider_status, public, tail)
                counters['fixture_provider_returns'] += 1
                return reply
            counters['old_observe_model_attempts'] += 1
            reply = old.observe(payload, public, tail)
            counters['old_observe_model_returns'] += 1
            require(not reply.accounting_event_committed, 'observe unexpectedly accounted')
            require(reply.reference_provider_entries == (), 'observe invoked another provider')
            return oracle.ProviderReply(reply.status, reply.record800, reply.work2216)

        write_json(output / 'case-inputs-before-model.json', [dict(
            index=index, name=case.name, category=case.category, history=case.history,
            capsule_hex=case.capsule256.hex(), public_before_hex=case.public800.hex(),
            work_before_hex=case.work2328.hex(), expected_status=case.expected_status,
            expected_public_hex=case.expected_public800.hex(),
            expected_work_hex=case.expected_work2328.hex(),
            expected_provider_calls=case.expected_provider_calls,
            shape_only=case.model_only_shape,
            synthetic_provider_status=case.synthetic_provider_status)
            for index, case in enumerate(cases)])
        expected_bytes_saved = True

        for index, case in enumerate(cases):
            active_case = case
            public, work = case.public800, case.work2328
            if case.history in histories:
                previous = histories[case.history]
                public, work = bytes.fromhex(previous['public_hex']), bytes.fromhex(previous['work_hex'])
                require((public, work) == (case.public800, case.work2328),
                        'declared history does not continue actual previous output')
            source_check()
            counters['entry_source_checks'] += 1
            before_counts = dict(counters)
            pending = dict(index=index, name=case.name, category=case.category,
                history=case.history, capsule_hex=case.capsule256.hex(),
                public_before_hex=public.hex(), work_before_hex=work.hex(),
                expected_status=case.expected_status, expected_provider_calls=case.expected_provider_calls,
                expected_public_hex=case.expected_public800.hex(),
                expected_work_hex=case.expected_work2328.hex(),
                shape_only=case.model_only_shape,
                synthetic_provider_status=case.synthetic_provider_status,
                reference_return_observed=False)
            emit('ATTEMPT', index, dict(name=case.name))
            counters['attempts'] += 1
            outcome = oracle.witness_observe(case.capsule256, public, work, provider)
            counters['returns'] += 1
            pending.update(reference_return_observed=True, actual_status=outcome.status,
                public_after_hex=outcome.public800.hex(), work_after_hex=outcome.work2328.hex(),
                returned_provider_calls=outcome.provider_calls, reason=outcome.reason)
            emit('RETURN', index, dict(actual_status=outcome.status))
            old_attempts = counters['old_observe_model_attempts'] - before_counts['old_observe_model_attempts']
            old_returns = counters['old_observe_model_returns'] - before_counts['old_observe_model_returns']
            fixture_attempts = counters['fixture_provider_attempts'] - before_counts['fixture_provider_attempts']
            fixture_returns = counters['fixture_provider_returns'] - before_counts['fixture_provider_returns']
            row = dict(pending, observation_hex=(None if outcome.observation112 is None
                                                 else outcome.observation112.hex()),
                capsule_after_hex=case.capsule256.hex(),
                real_observe_attempts=old_attempts, real_observe_returns=old_returns,
                fixture_attempts=fixture_attempts, fixture_returns=fixture_returns,
                actual_accounting_commit=outcome.accounting_event_committed,
                public_changed=outcome.public800 != public,
                work_changed=outcome.work2328 != work, verified=False)
            raw_stream.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
            raw_stream.flush()
            os.fsync(raw_stream.fileno())
            counters['raw_records'] += 1
            records.append(row)
            emit('RAW', index, dict(raw_records=counters['raw_records']))
            require(type(outcome.status) is int and 0 <= outcome.status < (1 << 64), 'full-u64 result')
            require(outcome.status == case.expected_status, 'status differs: ' + case.name)
            require(outcome.public800 == case.expected_public800, 'complete public differs: ' + case.name)
            require(outcome.work2328 == case.expected_work2328, 'complete private work differs: ' + case.name)
            require(outcome.provider_calls == case.expected_provider_calls, 'reported provider calls differ')
            require(old_attempts == old_returns and fixture_attempts == fixture_returns, 'provider did not return')
            require(old_returns + fixture_returns == case.expected_provider_calls, 'actual provider reach differs')
            require(old_returns == 0 if case.synthetic_provider_status is not None else fixture_returns == 0,
                    'synthetic/real provider domains crossed')
            require(not outcome.accounting_event_committed, 'adapter accounted an event')
            require(case.capsule256.hex() == row['capsule_hex'], 'input bytes changed')
            if outcome.status:
                require(outcome.public800 == public, 'normal nonzero changed public')
            if outcome.provider_calls == 0:
                require(outcome.work2328 == work, 'local refusal changed private work')
            else:
                require(outcome.work2328[112:] == work[112:], 'old observe changed private tail')
                require(outcome.public800[160:] == public[160:], 'retained request or owner changed')
                require(outcome.work2328[:112] == outcome.observation112, 'observation stage differs')
            source_check()
            counters['entry_source_checks'] += 1
            counters['verified'] += 1
            counters['verified_success' if outcome.status == 0 else 'verified_refusal'] += 1
            counters['verified_local_refusals'] += int(outcome.status != 0 and outcome.provider_calls == 0)
            counters['verified_real_observe_calls'] += old_returns
            counters['verified_fixture_calls'] += fixture_returns
            counters['verified_shape_only'] += int(case.model_only_shape)
            row['verified'] = True
            if case.history is not None:
                previous_indices = histories.get(case.history, {}).get('indices', [])
                histories[case.history] = dict(indices=previous_indices + [index],
                    public_hex=outcome.public800.hex(), work_hex=outcome.work2328.hex())
            emit('VERIFIED', index, dict(verified=counters['verified']))
            pending = None
        active_case = None
        source_after = source_check()
        require(not REJECTED, 'forbidden event attempted')
        require(counters['attempts'] == counters['returns'] == counters['raw_records'] ==
                counters['verified'] == len(cases), 'incomplete new campaign')
        require(counters['journal_records'] == 4 * len(cases), 'incomplete phase journal')
        require(counters['entry_source_checks'] == 2 * len(cases), 'incomplete entry source checks')
        status = 'PURE_BYTE_MODEL_PASS'
    except BaseException:
        error = traceback.format_exc()
        status = 'FAIL'
    finally:
        signal.alarm(0)
        for label, stream in (('journal', journal), ('raw', raw_stream)):
            if stream is None:
                continue
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except BaseException:
                finalization_errors.append(dict(stage='close-' + label, error=traceback.format_exc()))
                status = 'FAIL'
        if sources:
            try:
                source_after = source_check()
                write_json(output / 'source-after.json', source_after)
            except BaseException:
                finalization_errors.append(dict(stage='final-source-check', error=traceback.format_exc()))
                status = 'FAIL'
        report = dict(schema='heptakernel.witness297.pure-byte-model-report.v1',
            status=status, scope=scope, counters=dict(counters), records=records,
            inventory=inventory, pending=pending, histories=histories,
            source_before=source_before, source_after=source_after,
            source_original_paths={label: str(path) for label, (path, raw) in sources.items()},
            before_and_after_source_identities_equal=(source_after == source_before and bool(source_before)),
            audit_rejected_events=list(REJECTED), error=error,
            finalization_errors=finalization_errors,
            elapsed_seconds=time.monotonic() - started,
            argv=sys.argv, python_executable=sys.executable, python_version=sys.version,
            reference_revision=3, old_provider_entry='observe only',
            expected_case_bytes_frozen_before_first_transition=expected_bytes_saved,
            histories_continue_actual_public_and_work_without_refresh=True,
            synthetic_provider_cases_separate=True, shape_cases_only_ordinary_bytes=True,
            old_model_selftests_were_not_rerun=True,
            report_does_not_replace_any_previous_model_attempt=True,
            terminal_process_exit_status='RECORDED_BY_OUTER_TOOL_NOT_THIS_REPORT')
        try:
            write_json(output / 'pure-byte-model-report.json', report)
        except BaseException:
            finalization_errors.append(dict(stage='write-final-report', error=traceback.format_exc()))
            status = 'FAIL'
        summary = dict(status=status, counters=dict(counters), scope=scope,
                       error=error, finalization_errors=finalization_errors,
                       pending=pending, output=str(output),
                       elapsed_seconds=time.monotonic() - started)
        print(json.dumps(summary, sort_keys=True), flush=True)
    return 0 if status == 'PURE_BYTE_MODEL_PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
