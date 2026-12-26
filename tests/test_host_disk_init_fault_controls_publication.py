#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three runtime102 publication bindings and the complete 134 static refusals."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Publication binding controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_publication_support as support
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

SCHEMA = 'heptakernel.disk-init-fault-controls-publication3.v1'
require = roles.require


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
            report['candidate_native_objects'] == 102 and report['rejected_controls'] == 134 and
            report['full_linux_acceptance'] == 'HOLD' and report['selected_targets'] == support.TARGETS and
            all(report[key] is False for key in ('original_consumer_mains_executed', 'runtime_qualified',
                'default_profile_changed', 'full_runtime_consumer_matrix_qualified', 'validator_functions_replaced')) and
            report['all_changed_images_unexecuted'] is True and
            all(type(report[key]) is int and report[key] == 0 for key in
                ('guest_executions', 'native_executions', 'privileged_host_calls', 'compiler_executions')),
            'Publication campaign scope differs')
    candidate, matrix, built, modules, selection = support.select(report['runtime_report']['path'])
    require(report['selection'] == selection and report['runtime_report'] ==
            selection['native_selection']['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'], 'Publication candidate selection changed')
    sources = support.source_inputs(candidate, matrix, built, selection, Path(__file__))
    require(sources == report['source_inputs'],
            'Publication source inventory differs')
    support.input_snapshots(sources, report['input_snapshots'], report['output'])
    require(set(report['tools']) == {'python'}, 'Publication tool inventory differs')
    roles.read_receipt(report['tools']['python'])
    output = Path(report['output'])
    require(output.is_absolute() and report['artifact_files'] == native.census(output, ('report.json',)) and
            type(report['inputs_frozen_monotonic_ns']) is int and
            report['inputs_frozen_monotonic_ns'] > built['image_frozen_monotonic_ns'] and
            [row['kind'] for row in report['results']] == list(support.KINDS),
            'Publication artifact or result inventory differs')
    for saved, kind in zip(report['results'], support.KINDS, strict=True):
        layer, images, graph, observation = support.positive(kind, modules[kind], built)
        replay = support.controls(kind, modules[kind], built, layer, images, graph,
                                  output / kind, create=False)
        require(saved == dict(kind=kind, positive=observation, controls=replay,
                              rejected_controls=len(replay)), 'Publication saved semantic replay differs')
    require(support.source_inputs(candidate, matrix, built, selection, Path(__file__)) == sources and
            native.census(output, ('report.json',)) == report['artifact_files'],
            'Publication readback changed retained evidence')
    return dict(status='PASS', publication_bindings_reread=3, original_control_catalog=134,
        static_refusals_reread=134, original_elf_images_unchanged=True, complete_mutated_files_reread=True,
        original_consumer_mains_added=0, new_guest_executions=0, new_native_calls=0,
        new_compiler_executions=0, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output, 'Publication readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.output, 'Publication runtime report and new output are required')
    candidate, matrix, built, modules, selection = support.select(args.runtime_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), selection=selection,
        runtime_report=selection['native_selection']['runtime_selection']['runtime_report'],
        runtime_image=built['executable']['image'], selected_targets=support.TARGETS, results=[],
        candidate_native_objects=102, original_consumer_mains_executed=False, runtime_qualified=False,
        default_profile_changed=False, full_runtime_consumer_matrix_qualified=False,
        validator_functions_replaced=False, all_changed_images_unexecuted=True,
        guest_executions=0, native_executions=0, privileged_host_calls=0, compiler_executions=0,
        full_linux_acceptance='HOLD')
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        sources = support.source_inputs(candidate, matrix, built, selection, Path(__file__))
        report.update(source_inputs=sources, input_snapshots=candidate.save_inputs(output, sources),
            tools={'python': roles.identity(sys.executable)}, inputs_frozen_monotonic_ns=time.monotonic_ns())
        save()
        for kind in support.KINDS:
            layer, images, graph, positive = support.positive(kind, modules[kind], built)
            controls = support.controls(kind, modules[kind], built, layer, images, graph, output / kind, create=True)
            report['results'].append(dict(kind=kind, positive=positive, controls=controls, rejected_controls=len(controls)))
            save()
            print(kind + ' ' + str(len(controls)) + ' static refusals PASS', flush=True)
        report.update(status='PASS', rejected_controls=sum(row['rejected_controls'] for row in report['results']),
                      artifact_files=native.census(output, ('report.json',)))
        report['saved_semantic_replay'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'rejected_controls', 'guest_executions',
                                                 'native_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()
