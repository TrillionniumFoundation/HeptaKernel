"""Bounded getcwd native campaign; no arguments performs only offline checks."""
from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_x86_vfs_getcwd as oracle
import vfs_getcwd_native_support as support

FIXTURE_SHA256 = '85d258c916294beb31a078289bbc3f498a0424dfdeb8b3427f6bfe91f899487a'
EXPECTED_STATUSES = {'2': 4281, '-14': 58, '-34': 108, '-38': 144, '-22': 60}
CANARIES = tuple(value for root_index in range(2)
                 for value in (bytes([0x91 + root_index]) * 32, bytes([0xa1 + root_index]) * 32))
require = support.require


def preflight():
    checked = support.binding()
    summary = oracle.pure_preflight()
    require(summary['cases'] == 4651 and summary['fixture_sha256'] == FIXTURE_SHA256 and
            summary['statuses'] == EXPECTED_STATUSES and summary['groups'] == oracle.EXPECTED_GROUPS,
            'independent fixture inventory differs')
    require(summary['native_owner_calls'] == 0, 'offline oracle reports native calls')
    return dict(status='PASS', mode='offline', binding=checked, fixtures=summary,
                native_calls=0, runtime_qualified=False, full_linux_acceptance='HOLD')


def counters():
    return dict(invoke_attempts=0, native_calls=0, returned_native_calls=0, observations=0,
                validated_trials=0, trace_events=0, publications=0, refusals=0,
                groups={}, signed_status_counts={}, phases={}, exact_root_bytes_compared=0,
                canary_bytes_compared=0, output_bytes_compared=0)


def input_record(index, case, wanted):
    require((wanted.signed_status, wanted.phase) == (case.known_status, case.known_phase),
            'fixture known outcome differs before invocation')
    return dict(event='input', sequence=2 * index, index=index, group=case.group, label=case.label,
                before=[root.hex() for root in case.before], expected_raw_return=wanted.status,
                expected_signed_return=wanted.signed_status, expected_phase=wanted.phase,
                expected_refusal=wanted.signed_status < 0)


def write_event(trace, record, counts):
    require(record['sequence'] == counts['trace_events'], 'trace sequence differs')
    trace.write(json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n')
    trace.flush()
    counts['trace_events'] += 1


def check_observation(index, case, wanted, observed):
    require(observed['event'] == 'result' and observed['sequence'] == 2 * index + 1 and
            observed['index'] == index, 'result order differs')
    require(observed['native_calls'] == observed['returned_native_calls'] == index + 1,
            'native call accounting differs')
    raw = observed['raw_return']
    require(type(raw) is int and 0 <= raw < 1 << 64 and raw == wanted.status,
            f'raw u64 result differs: {case.group}/{case.label}')
    require(observed['refusal'] == (wanted.signed_status < 0), 'refusal classification differs')
    after = tuple(bytes.fromhex(root) for root in observed['after'])
    require(after == wanted.after, f'complete roots differ: {case.group}/{case.label}')
    require(after[0] == case.before[0], 'saved root changed')
    if wanted.signed_status < 0:
        require(after == case.before, 'refusal changed complete roots')
    before_canaries = tuple(bytes.fromhex(value) for value in observed['canaries_before'])
    after_canaries = tuple(bytes.fromhex(value) for value in observed['canaries_after'])
    require(before_canaries == after_canaries == CANARIES, 'complete 32-byte root canaries differ')


def accumulate(counts, case, wanted):
    counts['validated_trials'] += 1
    counts['publications'] += wanted.signed_status == 2
    counts['refusals'] += wanted.signed_status < 0
    counts['exact_root_bytes_compared'] += sum(map(len, case.before))
    counts['canary_bytes_compared'] += 128
    counts['output_bytes_compared'] += 2 if wanted.signed_status == 2 else 0
    for field, name in (('groups', case.group), ('signed_status_counts', str(wanted.signed_status)),
                        ('phases', wanted.phase)):
        counts[field][name] = counts[field].get(name, 0) + 1


def native_campaign(function, trace, dependencies, counts, *, native=False):
    support.require_native(native)
    require(counts == counters(), 'campaign requires fresh accounting')
    for index, case in enumerate(oracle.cases()):
        wanted = oracle.expected(*case.before)
        started = input_record(index, case, wanted)
        write_event(trace, started, counts)
        entries = 0

        def counted(*arguments):
            nonlocal entries
            require(entries == 0 and len(arguments) == 4, 'trial must enter exactly one four-word call')
            require(all(type(value) is int and 0 <= value < 1 << 64 for value in arguments),
                    'machine arguments must be four unsigned words')
            require(arguments[0] > 0 and arguments[2] > 0 and
                    (arguments[1], arguments[3]) == tuple(map(len, case.before)),
                    'pointer/length argument order differs')
            entries += 1
            counts['native_calls'] += 1
            result = function(*arguments)
            counts['returned_native_calls'] += 1
            return result

        counts['invoke_attempts'] += 1
        try:
            raw, after, before_canaries, after_canaries = dependencies.transport.invoke(counted, case.before)
            observed = dict(event='result', sequence=2 * index + 1, index=index, raw_return=raw,
                refusal=raw >= 1 << 63, after=[root.hex() for root in after],
                canaries_before=[value.hex() for value in before_canaries],
                canaries_after=[value.hex() for value in after_canaries],
                native_calls=counts['native_calls'], returned_native_calls=counts['returned_native_calls'])
        except BaseException as error:
            write_event(trace, dict(event='error', sequence=2 * index + 1, index=index,
                error=repr(error), native_calls=counts['native_calls'],
                returned_native_calls=counts['returned_native_calls'], output_roots_available=False), counts)
            raise
        write_event(trace, observed, counts)
        counts['observations'] += 1
        require(entries == 1, 'invoke returned without entering the owner')
        check_observation(index, case, wanted, observed)
        accumulate(counts, case, wanted)
    return counts


def replay_trace(path):
    """Replay saved bytes with the same a priori oracle, without native calls."""
    fixtures = preflight()['fixtures']
    counts = counters()
    with gzip.open(path, 'rt', encoding='utf-8') as trace:
        for index, case in enumerate(oracle.cases()):
            started_line, result_line = trace.readline(), trace.readline()
            require(started_line and result_line, 'trace is truncated')
            started, observed = json.loads(started_line), json.loads(result_line)
            wanted = oracle.expected(*case.before)
            require(started == input_record(index, case, wanted), 'trace fixture/order/input differs')
            saved_before = tuple(bytes.fromhex(value) for value in started['before'])
            require(oracle.expected(*saved_before) == wanted, 'saved-input oracle differs')
            check_observation(index, case, wanted, observed)
            accumulate(counts, case, wanted)
            counts['trace_events'] += 2
        require(trace.readline() == '', 'trace contains extra records')
    require(counts['validated_trials'] == fixtures['cases'] and
            counts['groups'] == fixtures['groups'] and counts['signed_status_counts'] == fixtures['statuses'],
            'replay fixture coverage differs')
    return dict(status='PASS', records=counts['validated_trials'],
                **{name: counts[name] for name in ('groups', 'signed_status_counts', 'phases',
                    'publications', 'refusals', 'exact_root_bytes_compared', 'canary_bytes_compared',
                    'output_bytes_compared', 'trace_events')},
                same_oracle_saved_trace_replay=True, independent_semantic_proof=False,
                additional_native_calls=0)


def check_totals(campaign, replay, fixtures):
    total = fixtures['cases']
    require(all(campaign[name] == total for name in ('invoke_attempts', 'native_calls',
            'returned_native_calls', 'observations', 'validated_trials')) and replay['records'] == total,
            'complete native trial counts differ')
    require(campaign['trace_events'] == 2 * total and campaign['publications'] == 4281 and
            campaign['refusals'] == 370 and campaign['canary_bytes_compared'] == total * 128 and
            campaign['output_bytes_compared'] == 4281 * 2, 'campaign coverage totals differ')
    for name in ('groups', 'signed_status_counts', 'phases', 'publications', 'refusals',
                 'exact_root_bytes_compared', 'canary_bytes_compared', 'output_bytes_compared', 'trace_events'):
        require(campaign[name] == replay[name], f'campaign/replay totals differ: {name}')
    require(campaign['groups'] == fixtures['groups'] and
            campaign['signed_status_counts'] == fixtures['statuses'], 'fixture outcome coverage differs')
    require(campaign['exact_root_bytes_compared'] ==
            sum(sum(map(len, case.before)) for case in oracle.cases()), 'complete root byte total differs')
    require(replay['additional_native_calls'] == 0 and replay['same_oracle_saved_trace_replay'] and
            not replay['independent_semantic_proof'], 'replay scope differs')


def run_native(args):
    support.require_native(args.native)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-getcwd-execution.v1', status='FAIL', mode='native',
        output=str(output), campaign=counters(), native_calls=0, runtime_qualified=False,
        full_linux_acceptance='HOLD', scope=dict(caller_owned_accessible_disjoint_arrays=True,
            fixed_cwd='/', root_bytes=[128, 4096], register_words=4, result_bits=64,
            integration=False, guest_calls=0, raw_linux_reference_calls=0, privileged_executions=0,
            faultable_pointers=False, chdir=False, mounts=False))
    trace_path = output / 'calls.jsonl.gz'
    try:
        report['preflight'] = preflight()
        dependencies = support.native_dependencies(native=True)
        report['build'] = support.build(output / 'native', args.core_compiler, args.views_compiler_dir,
                                        native=True, dependencies=dependencies)
        built = report['build']
        report['build_report'] = support.identity(output / 'native/report.json')
        function, report['executed_native'] = support.load_library(built['graph']['linked']['path'],
            built['object']['path'], dependencies, native=True)
        support.write_json(output / 'report.json', report)
        with gzip.open(trace_path, 'wt', encoding='utf-8', compresslevel=6) as trace:
            native_campaign(function, trace, dependencies, report['campaign'], native=True)
        report['trace_replay'] = replay_trace(trace_path)
        check_totals(report['campaign'], report['trace_replay'], report['preflight']['fixtures'])
        support.reread_loaded(function, report['executed_native'], dependencies)
        support.verify(built, dependencies)
        require(support.identity(output / 'native/report.json') == report['build_report'],
                'build report changed during trials')
        report.update(status='PASS', complete_loaded_text_reread=True,
                      all_sources_compilers_objects_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report['native_calls'] = report['campaign']['native_calls']
        try:
            if trace_path.exists():
                report['trace'] = support.identity(trace_path)
            report['artifact_manifest'] = support.artifact_manifest(output)
        except BaseException as error:
            report.update(status='FAIL', artifact_error=repr(error))
            raise
        finally:
            support.write_json(output / 'report.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', action='store_true')
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    options = (args.core_compiler, args.views_compiler_dir, args.output)
    if not args.native and any(option is not None for option in options):
        parser.error('compiler and output options require explicit --native')
    if args.native and not all(option is not None for option in options):
        parser.error('--native requires --core-compiler, --views-compiler-dir and a fresh --output')
    report = run_native(args) if args.native else preflight()
    summary = dict(status=report['status'], mode=report['mode'], native_calls=report['native_calls'],
                   runtime_qualified=False, full_linux_acceptance='HOLD')
    if args.native:
        summary['report'] = str(args.output.resolve() / 'report.json')
    else:
        summary['fixtures'] = report['fixtures']
    print(json.dumps(summary, sort_keys=True))
    return report


if __name__ == '__main__':
    main()
