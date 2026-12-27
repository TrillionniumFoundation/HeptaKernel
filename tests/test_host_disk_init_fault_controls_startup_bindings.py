#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete eight preserved startup cohorts on the admitted runtime102 image."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Startup binding checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import disk_init_fault_controls_startup_binding_support as support

require, identity, read = support.require, support.identity, support.read


def verify(report_path):
    report_path = Path(report_path).resolve()
    report = support.roles.strict_json(report_path.read_bytes())
    require(report['schema'] == support.SCHEMA and report['status'] == 'PASS' and
            report['rejected_controls'] == sum(x[1] for x in support.PINS.values()) == 370 and
            report['candidate_image_objects'] == 102 and report['preserved_component_graph_objects'] == 101 and
            report['derived_observer_mains_executed'] is True and
            report['full_linux_acceptance'] == 'HOLD' and
            all(report[k] is False for k in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'original_consumer_mains_executed',
                'validator_functions_replaced', 'historical_reports_rewritten')) and
            all(type(report[k]) is int and report[k] == 0 for k in
                ('native_executions', 'guest_executions', 'compiler_executions')),
            'Startup report scope or cohort completeness differs')
    selected = support.select(report['runtime_report']['path'])
    require(selected['binding'] == report['selection'] and selected['recipes'] == report['original_target_recipes'] and
            selected['built']['executable']['image'] == report['runtime_image'], 'Startup image selection differs')
    output = Path(report['output'])
    require(output == report_path.parent and report['selected_targets'] == list(support.TARGETS) and
            [x['kind'] for x in report['results']] == list(support.KINDS), 'Startup output or result roles differ')
    sources = support.sources(Path(__file__))
    read(report['python'])
    require(sources == report['source_inputs'] and set(sources) == set(report['input_snapshots']),
            'Startup source closure differs')
    for path, row in sources.items():
        require(read(row) == read(report['input_snapshots'][path]), 'Startup source snapshot differs')
    require(report['artifacts'] == support.native.census(output, ('report.json',)),
            'Startup retained complete artifact bytes changed')
    replays = []
    # Re-execute static checks only. Every original image and report is read-only.
    with tempfile.TemporaryDirectory(prefix='startup102-readback-', dir=output.parent) as temporary:
        replay_root = Path(temporary)
        for saved, kind in zip(report['results'], support.KINDS, strict=True):
            require(saved['generated_source'] == identity(output/'observers'/(kind+'.py')),
                    'Startup generated source path differs')
            actual = support.execute(kind, replay_root/kind, saved['generated_source']['path'])
            require(actual['original_source'] == saved['original_source'] and
                    actual['generated_source'] == saved['generated_source'] and
                    actual['inverse_edits'] == saved['inverse_edits'] and
                    actual['stdout'] == saved['stdout'] and
                    actual['rejected_controls'] == saved['rejected_controls'], 'Startup derivation or outcomes changed')
            replays.append(dict(kind=kind, **support.compare_replay(output/kind, replay_root/kind)))
            actual['report'] = identity(output/kind/'report.json')
            require(actual == saved, 'Startup complete result envelope changed')
    require(support.sources(Path(__file__)) == sources and
            support.native.census(output, ('report.json',)) == report['artifacts'],
            'Startup replay changed its input corpus')
    return dict(status='PASS', original_control_catalog=370, static_refusals_repeated=370,
                groups=replays, new_native_executions=0, new_guest_executions=0,
                new_compiler_executions=0, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--runtime-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output, 'Conflicting startup replay arguments')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.output, 'Runtime report and new output directory are required')
    selected = support.select(args.runtime_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output/'observers').mkdir()
    report = dict(schema=support.SCHEMA, status='FAIL', output=str(output),
        runtime_report=selected['binding']['runtime_report'], runtime_image=selected['built']['executable']['image'],
        selection=selected['binding'], original_target_recipes=selected['recipes'],
        selected_targets=list(support.TARGETS), candidate_image_objects=102,
        preserved_component_graph_objects=101, native_executions=0, guest_executions=0,
        compiler_executions=0, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, original_consumer_mains_executed=False,
        derived_observer_mains_executed=True, validator_functions_replaced=False,
        historical_reports_rewritten=False, full_linux_acceptance='HOLD', results=[])
    def save():
        selected['candidate'].write_json(output/'report.json', report)
    try:
        source_inputs = support.sources(Path(__file__))
        report.update(source_inputs=source_inputs,
            input_snapshots=selected['candidate'].save_inputs(output, source_inputs),
            inputs_frozen_monotonic_ns=time.monotonic_ns(), python=identity(sys.executable))
        save()
        for kind in support.KINDS:
            code, _ = support.derive(kind, support.source_path(kind, support.original_root()).read_bytes())
            generated = output/'observers'/(kind+'.py')
            generated.write_bytes(code)
            result = support.execute(kind, output/kind, generated)
            report['results'].append(result)
            save()
            print(kind + ': ' + str(result['rejected_controls']) + ' original static refusals PASS', flush=True)
        require(support.sources(Path(__file__)) == source_inputs, 'Startup inputs changed during execution')
        report.update(status='PASS', rejected_controls=sum(x['rejected_controls'] for x in report['results']),
                      artifacts=support.native.census(output, ('report.json',)))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifacts=support.native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({k: report[k] for k in ('status', 'rejected_controls', 'native_executions',
                                            'guest_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()
