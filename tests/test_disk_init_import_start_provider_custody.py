#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check saved provider-report custody using the observed runtime101 R3 shape.

The fixture retains the actual two provider rows and report schemas. Test reports
project those fields into temporary files; other inventory entries are explicit
test data, and no full native report, object, image or execution is claimed.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Provider custody checks require Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_import_start_runtime_build_support as owner

FIXTURE = ROOT / 'tests/fixtures/disk_init_import_start_provider_schema_r3.json'


def observed_projection(path):
    raw = Path(path).read_bytes()
    observed = json.loads(raw)
    return dict(
        schema='heptakernel.import-start-observed-provider-schema.v1',
        source_observation=dict(bytes=len(raw), sha256=owner.sha(raw)),
        scope='Report-shape projection from the actual failed runtime101 R3; not original full reports or native execution evidence.',
        original_report=observed['original'], baseline_report=observed['baseline'],
        original_summary={name: observed['original_summary'][name]
                          for name in ('schema', 'status', 'linked_object_count')},
        original_has_ordinary=observed['original_has_ordinary'],
        baseline_summary=observed['baseline_summary'],
        provider_rows=dict(prepare=observed['retained_prepare'], importer=observed['retained_importer']),
        provider_indices={name: observed['preserved_objects'].index(
            [observed[key]['path'], observed[key]['object_sha256']])
            for name, key in (('prepare', 'retained_prepare'), ('importer', 'retained_importer'))})


def write_json(path, value, *, sorted_keys=True):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=sorted_keys) + '\n')


def fixture_reports(directory, fixture):
    directory.mkdir(parents=True, exist_ok=False)
    baseline_dir = directory / 'disk-exec'
    baseline_dir.mkdir()
    prepare, importer = copy.deepcopy(fixture['provider_rows']['prepare']), copy.deepcopy(fixture['provider_rows']['importer'])
    baseline = dict(fixture['baseline_summary'], output=str(baseline_dir),
        exports=dict(importer=owner.IMPORT), ordinary=dict(importer=importer),
        object_paths=[str(baseline_dir / f'fixture-object-{index:03d}.o') for index in range(38)],
        object_sha256=[owner.sha(f'baseline-test-object-{index}'.encode()) for index in range(38)])
    original = dict(fixture['original_summary'], output=str(directory),
        exports=dict(importer=owner.IMPORT, import_prepare=owner.PREPARE),
        import_prepare=dict(caller=prepare),
        object_paths=[str(directory / f'fixture-object-{index:03d}.o') for index in range(100)],
        object_sha256=[owner.sha(f'predecessor-test-object-{index}'.encode()) for index in range(100)])
    for report in (baseline, original):
        index = fixture['provider_indices']['importer']
        report['object_paths'][index] = importer['path']
        report['object_sha256'][index] = importer['object_sha256']
    index = fixture['provider_indices']['prepare']
    original['object_paths'][index] = prepare['path']
    original['object_sha256'][index] = prepare['object_sha256']
    return original, baseline, baseline_dir / 'report.json'


def run(output, schema_observation=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    fixture = json.loads(FIXTURE.read_bytes())
    assert fixture['schema'] == 'heptakernel.import-start-observed-provider-schema.v1'
    assert fixture['original_has_ordinary'] is False
    assert fixture['original_summary'] == dict(schema=owner.base.SCHEMA, status='COMPILED', linked_object_count=100)
    assert fixture['baseline_summary'] == dict(schema='heptakernel.ext2-vfs-disk-exec-native-build.v1',
                                              status='COMPILED', linked_object_count=38)
    assert fixture['provider_indices'] == dict(importer=25, prepare=96)
    observed_identity = None
    if schema_observation is not None:
        assert observed_projection(schema_observation) == fixture
        observed_identity = owner.identity(schema_observation)
    expected = {owner.PREPARE: fixture['provider_rows']['prepare'], owner.IMPORT: fixture['provider_rows']['importer']}
    cases = []

    def case(name, mutate=None, *, accepted=False, after_write=None, sorted_keys=True):
        original, baseline, path = fixture_reports(output / name, fixture)
        if mutate is not None:
            mutate(original, baseline)
        write_json(path, baseline, sorted_keys=sorted_keys)
        original['baseline_report'] = owner.identity(path)
        if after_write is not None:
            after_write(original, baseline, path)
        saved_original = output / name / 'saved-predecessor.json'
        write_json(saved_original, original, sorted_keys=sorted_keys)
        before = owner.identity(saved_original)
        try:
            selected = owner.retained_provider_rows(json.loads(saved_original.read_bytes()))
        except (AssertionError, KeyError, ValueError, OSError) as error:
            assert not accepted, (name, repr(error))
            cases.append(dict(name=name, result='REJECT', exception=type(error).__name__))
        else:
            assert accepted, ('invalid report accepted', name)
            assert selected == expected
            cases.append(dict(name=name, result='ACCEPT'))
        assert owner.identity(saved_original) == before

    case('observed-no-top-level-ordinary', accepted=True)
    case('saved-unsorted-json', accepted=True, sorted_keys=False)
    case('top-level-decoy-is-not-selected',
         lambda original, baseline: original.update(ordinary=dict(importer={'decoy': True})), accepted=True)
    case('predecessor-schema', lambda original, baseline: original.update(schema='unknown'))
    case('predecessor-status', lambda original, baseline: original.update(status='FAIL'))
    case('predecessor-count', lambda original, baseline: original.update(linked_object_count=99))
    case('baseline-schema', lambda original, baseline: baseline.update(schema='unknown'))
    case('baseline-status', lambda original, baseline: baseline.update(status='FAIL'))
    case('baseline-count', lambda original, baseline: baseline.update(linked_object_count=37))
    case('baseline-output', lambda original, baseline: baseline.update(output=original['output']))
    case('baseline-export', lambda original, baseline: baseline['exports'].update(importer='wrong_export'))
    case('predecessor-export', lambda original, baseline: original['exports'].update(importer='wrong_export'))
    case('missing-baseline-ordinary', lambda original, baseline: baseline.pop('ordinary'))

    def inventory_change(report, action):
        at = fixture['provider_indices']['importer']
        if action == 'omitted':
            report['object_paths'][at] = report['object_paths'][at + 1]
        elif action == 'duplicated':
            report['object_paths'][at + 1] = report['object_paths'][at]
            report['object_sha256'][at + 1] = report['object_sha256'][at]
        elif action == 'digest':
            report['object_sha256'][at] = '0' * 64
        elif action == 'position':
            for key in ('object_paths', 'object_sha256'):
                report[key][at], report[key][at + 1] = report[key][at + 1], report[key][at]
        else:
            raise AssertionError(action)

    for target in ('baseline', 'predecessor'):
        for action in ('omitted', 'duplicated', 'digest', 'position'):
            case(target + '-importer-' + action,
                 lambda original, baseline, target=target, action=action:
                 inventory_change(baseline if target == 'baseline' else original, action))

    case('changed-baseline-bytes', after_write=lambda original, baseline, path:
         path.write_bytes(path.read_bytes() + b'\n'))
    case('wrong-baseline-size', after_write=lambda original, baseline, path:
         original['baseline_report'].update(bytes=original['baseline_report']['bytes'] + 1))
    case('wrong-baseline-digest', after_write=lambda original, baseline, path:
         original['baseline_report'].update(sha256='0' * 64))
    case('missing-baseline-file', after_write=lambda original, baseline, path: path.unlink())

    def outside_output(original, baseline, path):
        target = output / 'outside-report.json'
        target.write_bytes(path.read_bytes())
        original['baseline_report'] = owner.identity(target)

    case('baseline-outside-predecessor-output', after_write=outside_output)

    def forbidden_fallback(original, baseline, path):
        original.pop('baseline_report')
        original['ordinary'] = dict(importer=expected[owner.IMPORT])

    case('missing-receipt-with-top-level-fallback', after_write=forbidden_fallback)
    assert len(cases) == 27
    assert sum(row['result'] == 'ACCEPT' for row in cases) == 3
    report = dict(schema='heptakernel.import-start-provider-custody-controls.v1',
        status='PASS_SAVED_REPORT_CUSTODY', cases=cases, accepted_cases=3, rejected_cases=24,
        fixture=owner.identity(FIXTURE), actual_schema_observation=observed_identity,
        sources=[owner.identity(Path(__file__).resolve()), owner.identity(Path(owner.__file__).resolve())],
        full_native_reports_reproduced=False, provider_objects_loaded=False,
        native_compilations=0, native_entries=0, guest_executions=0, runtime_qualified=False)
    write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--schema-observation', type=Path)
    args = parser.parse_args()
    report = run(args.output, args.schema_observation)
    print(json.dumps({name: report[name] for name in (
        'status', 'accepted_cases', 'rejected_cases', 'native_entries', 'guest_executions', 'runtime_qualified')}))


if __name__ == '__main__':
    main()
