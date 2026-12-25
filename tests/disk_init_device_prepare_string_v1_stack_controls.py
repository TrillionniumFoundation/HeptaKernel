#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse complete mutation cohorts after independent admission of runtime103.

Boot uses its unchanged entry point. Three explicit new wrappers preserve the
original mutation bodies and proof functions. Original files and the original
100/101-object verifier remain untouched; altered executables are never run.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import importlib
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stack controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.runtime103-device-string-stack-controls.v1'
BUILDER_NAME = 'tools/build_disk_init_device_prepare_string_v1_runtime.py'
BUILDER_SHA256 = '3a13ae8e68dfaf2ea9ee03ca7d6241b5c9581d6c16f739cea4f4b3b8170cc1bc'
COHORTS = {
    'boot': dict(module='test_disk_init_boot_stack', expected=48,
        sha256='84ead6c52edc48ccfa2c3457051d811ce39f3d8a0ad54efbf8285827109bab6b'),
    'fault': dict(module='test_disk_init_fault_stack', expected=40,
        sha256='8fd04da196f9fbbfc4fd921bb09abe046a090aec32294203c3bce0acf973fc33'),
    'syscall': dict(module='test_disk_init_syscall_exit_stack', expected=57,
        sha256='b219e6f4ca8acd5709950dda8d96210677cf2b1da672af15738b4c159cfadc89'),
    'callback': dict(module='test_disk_init_callback_finish_stack', expected=19,
        sha256='3569af6939f747de24be8d5f41933ee317c42fabdc6b19c9cc22daa3218c4a3d'),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n')


def read_receipt(row):
    require(identity(row['path']) == row, 'Recorded file changed: ' + row['path'])
    return Path(row['path']).read_bytes()


def wrapper_edits(cohort):
    if cohort == 'boot':
        return []
    if cohort == 'fault':
        return [('baseline_runtime = runtime.verify_runtime(runtime_report)',
                 'baseline_runtime = verified_runtime103(runtime_report)'),
                ('original_runtime_verified=True', 'candidate_runtime103_verified=True')]
    if cohort == 'syscall':
        return [(
            "built=runtime.verify_runtime(runtime_report)\n"
            "        native=built['native']\n"
            "        runtime_count,required_callback_kind={loader_owner.SCHEMA:(100,'legacy'),\n"
            "            dispatch_owner.SCHEMA:(101,'native-dispatch')}[native['schema']]\n"
            "        assert built['native_linked_object_count']==native['linked_object_count']==runtime_count\n"
            "        assert callback_kind==required_callback_kind",
            "built=verified_runtime103(runtime_report)\n"
            "        assert built['native_linked_object_count']==103\n"
            "        assert built['original_native_objects']==101 and built['new_whole_native_objects']==2\n"
            "        assert callback_kind=='native-dispatch'"),
            ('original_runtime_verified=True', 'candidate_runtime103_verified=True')]
    require(cohort == 'callback', 'Unknown control cohort')
    return [
        ('built = runtime.verify_runtime(runtime_report)', 'built = verified_runtime103(runtime_report)'),
        ("dispatch = built['native']['schema'] == 'heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'",
         "dispatch = (built['physical_transport']['all_actual_direct_calls']['callback_dispatch']['target'] ==\n"
         "                    'native_disk_init_callback_dispatch')\n"
         "        assert dispatch and built['native_linked_object_count'] == 103"),
        ("built['callback_finish_stack_proof']", "built['stack_proofs']['callback']"),
        ("schema='heptakernel.disk-init-callback-finish-stack-controls.v1'",
         "schema='heptakernel.runtime103-callback-stack-controls.v1'"),
        ('complete_original_proof_passes=1', 'complete_original_proof_functions_on_runtime103=1')]


def derive(cohort, original_file):
    """Pin the whole original file and invert every wrapper-only substitution."""
    spec = COHORTS[cohort]
    require(sha(original_file) == spec['sha256'], 'Original control source identity changed: ' + cohort)
    text = original_file.decode()
    nodes = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == 'run_controls']
    require(len(nodes) == 1, 'Control entry-point inventory changed')
    original = ast.get_source_segment(text, nodes[0])
    derived, edits = original, []
    for before, after in wrapper_edits(cohort):
        require(derived.count(before) == 1, 'Wrapper substitution is not unique: ' + cohort)
        at = derived.index(before)
        derived = derived[:at] + after + derived[at + len(before):]
        edits.append(dict(offset=at, before=before, after=after))
    inverse = derived
    for edit in reversed(edits):
        at = edit['offset']
        require(inverse[at:at + len(edit['after'])] == edit['after'], 'Wrapper inverse span differs')
        inverse = inverse[:at] + edit['before'] + inverse[at + len(edit['after']):]
    require(inverse == original, 'Complete original wrapper inverse differs')
    ast.parse(derived)
    return derived, dict(cohort=cohort, original_file_sha256=spec['sha256'],
        original_function_sha256=sha(original.encode()), derived_function_sha256=sha(derived.encode()),
        edits=edits, complete_original_function_inverse=True, original_oracle_functions_changed=False,
        mutation_body_changed=False, original_entrypoint_reused_unchanged=cohort == 'boot',
        original101_entrypoint_pass_claimed=False,
        new_schema_global=None if cohort in ('boot', 'callback') else
            'heptakernel.runtime103-' + cohort + '-stack-controls.v1')


def configure(runtime_report, *, admit=True):
    global candidate
    runtime_report = Path(runtime_report).resolve()
    raw = runtime_report.read_bytes()
    built = json.loads(raw)
    require(built['schema'] == 'heptakernel.disk-init-device-prepare-string-runtime.v1' and
            built['status'] == 'BUILT' and built['native_linked_object_count'] == 103,
            'Controls require the explicit runtime103 candidate')
    sources = [row for row in built['source_inputs'].values()
               if Path(row['path']).as_posix().endswith('/' + BUILDER_NAME)]
    require(len(sources) == 1 and sources[0]['sha256'] == BUILDER_SHA256,
            'Controls require the independently qualified r2 builder')
    builder = Path(sources[0]['path']).resolve()
    read_receipt(sources[0])
    frozen_root = builder.parents[1]
    sys.path[:0] = [str(frozen_root / 'tools'), str(frozen_root / 'tests')]
    candidate = importlib.import_module('build_disk_init_device_prepare_string_v1_runtime')
    require(Path(candidate.__file__).resolve() == builder, 'Frozen candidate verifier was rebound')
    if admit:
        candidate.verify(built)
    else:
        candidate.configure(built['baseline']['report']['path'])
    require(runtime_report.read_bytes() == raw, 'Candidate report changed during admission')
    return built


def original_module(cohort):
    spec = COHORTS[cohort]
    module = importlib.import_module(spec['module'])
    path = Path(module.__file__).resolve()
    require(path == candidate.BASELINE_ROOT / 'tests' / (spec['module'] + '.py') and
            sha(path.read_bytes()) == spec['sha256'], 'Original control module was rebound')
    return module


def artifact_files(output):
    output = Path(output).resolve()
    return {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob('*'))
            if p.is_file() and p != output / 'report.json'}


def source_inputs(built, modules):
    paths = {Path(__file__).resolve(), ROOT / 'tests/test_disk_init_device_prepare_string_v1_stack_controls.py',
             ROOT / 'docs/native-disk-init-device-prepare-string-v1-stack-controls.md'}
    paths.update(Path(module.__file__).resolve() for module in modules.values())
    result = dict(built['source_inputs'])
    result.update({str(path): identity(path) for path in sorted(paths)})
    return dict(sorted(result.items()))


def run(runtime_report, output, selected=None):
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    selected = list(COHORTS) if selected is None else list(selected)
    require(selected and len(selected) == len(set(selected)) and set(selected) <= set(COHORTS),
            'Unknown, duplicate or empty control cohort')
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_report=identity(runtime_report),
        selected_cohorts=selected, full_cohort_qualified=False, results={}, runtime_qualified=False,
        guest_executions=0, altered_image_executions=0, native_subject_calls=0,
        original101_entrypoint_pass_claimed=False, original_oracle_functions_changed=False,
        full_linux_acceptance='HOLD')
    try:
        built = configure(runtime_report)
        modules = {name: original_module(name) for name in selected}
        sources = source_inputs(built, modules)
        snapshots = candidate.save_inputs(output, sources)
        report.update(candidate_image=built['executable']['image'], candidate_native_objects=103,
            independent_runtime103_admission_completed=True, source_inputs=sources, input_snapshots=snapshots,
            inputs_frozen_monotonic_ns=time.monotonic_ns())
        write_json(output / 'report.json', report)

        def verified_runtime103(path):
            require(identity(path) == report['runtime_report'], 'Control wrapper selected another report')
            for key in ('linked', 'image', 'observer', 'linker'):
                read_receipt(built['executable'][key])
            require(built['native_linked_object_count'] == 103 and
                    built['original_native_objects'] == 101 and built['new_whole_native_objects'] == 2,
                    'Control input inventory changed after independent admission')
            return copy.deepcopy(built)

        derivations = output / 'derivations'
        derivations.mkdir()
        for name in selected:
            module = modules[name]
            source, derivation = derive(name, Path(module.__file__).read_bytes())
            derived_file = derivations / (name + '.py')
            derived_file.write_text(source + '\n')
            derivation_file = derivations / (name + '.json')
            write_json(derivation_file, derivation)
            if name == 'boot':
                entry = module.run_controls
            else:
                scope = dict(vars(module), verified_runtime103=verified_runtime103)
                if derivation['new_schema_global']:
                    scope['SCHEMA'] = derivation['new_schema_global']
                exec(compile(source, str(derived_file), 'exec'), scope)
                entry = scope['run_controls']
            options = {'capture_kind': 'hia-fault-publish-v1'} if name == 'fault' else \
                dict(expected_exit_kind='hia-exit-publish-v1', expected_callback_kind='hia-callback-observe-v1',
                     callback_kind='native-dispatch') if name == 'syscall' else {}
            phase = entry(runtime_report, output / name, **options)
            require(phase['status'] == 'PASS' and phase['rejection_controls'] == COHORTS[name]['expected'],
                    'Original mutation cohort is incomplete: ' + name)
            if name == 'boot':
                require(len(phase['positive_controls']) == 5, 'Original boot positive controls omitted')
            require(json.loads((output / name / 'report.json').read_bytes()) == phase,
                    'Actual control terminal report differs')
            report['results'][name] = dict(report=identity(output / name / 'report.json'),
                derivation=identity(derivation_file), derived_source=identity(derived_file),
                rejection_controls=phase['rejection_controls'], original_oracle_functions_changed=False)
            write_json(output / 'report.json', report)
            print(name + ' mutation cohort PASS', flush=True)
        require(source_inputs(built, modules) == sources, 'Control source changed during execution')
        candidate.verify(built)
        report.update(status='PASS', full_cohort_qualified=selected == list(COHORTS),
            rejection_controls=sum(row['rejection_controls'] for row in report['results'].values()),
            positive_assembled_controls=5 if 'boot' in selected else 0,
            artifact_files=artifact_files(output))
        report['retained_artifact_readback'] = verify(report, verify_candidate=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(report, *, verify_candidate=True):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'PASS', 'Expected completed control report')
    built = configure(report['runtime_report']['path'], admit=verify_candidate)
    read_receipt(report['runtime_report'])
    require(report['candidate_image'] == built['executable']['image'] and report['candidate_native_objects'] == 103 and
            report['independent_runtime103_admission_completed'] is True, 'Candidate admission binding changed')
    selected = report['selected_cohorts']
    require(selected and len(selected) == len(set(selected)) and set(selected) <= set(COHORTS) and
            set(report['results']) == set(selected), 'Control cohort inventory changed')
    modules = {name: original_module(name) for name in selected}
    require(report['source_inputs'] == source_inputs(built, modules), 'Control source inventory changed')
    require(set(report['input_snapshots']) == set(report['source_inputs']), 'Source snapshot inventory changed')
    for name, row in report['source_inputs'].items():
        require(read_receipt(row) == read_receipt(report['input_snapshots'][name]), 'Control source snapshot differs')
    output = Path(report['output'])
    require(report['artifact_files'] == artifact_files(output), 'Complete control artifact inventory changed')
    for name, row in report['results'].items():
        phase = json.loads(read_receipt(row['report']))
        source, derivation = derive(name, Path(modules[name].__file__).read_bytes())
        require(read_receipt(row['derived_source']) == (source + '\n').encode() and
                json.loads(read_receipt(row['derivation'])) == derivation, 'Complete wrapper inverse changed')
        require(phase['status'] == 'PASS' and phase['rejection_controls'] ==
                row['rejection_controls'] == COHORTS[name]['expected'], 'Control count changed')
        if name == 'boot':
            require(len(phase['positive_controls']) == 5 and phase['qemu_boots'] == 0, 'Boot control scope changed')
        else:
            require(all(control['status'] == 'REJECT' and control['changed_images_executed'] == 0
                        for control in phase['controls']), 'Mutation control claims execution or acceptance')
    require(report['rejection_controls'] == sum(COHORTS[name]['expected'] for name in selected) and
            report['full_cohort_qualified'] == (selected == list(COHORTS)), 'Aggregate control scope changed')
    require(report['guest_executions'] == report['altered_image_executions'] == report['native_subject_calls'] == 0 and
            report['original101_entrypoint_pass_claimed'] is False and
            report['original_oracle_functions_changed'] is False and report['runtime_qualified'] is False and
            report['full_linux_acceptance'] == 'HOLD', 'Unsupported control qualification claim')
    return dict(status='PASS', complete_control_artifacts_rehashed=True, complete_wrapper_inverses_rechecked=True,
        positive_runtime103_verifier_reexecuted=verify_candidate, negative_control_oracles_reexecuted=False,
        new_guest_executions=0, new_altered_image_executions=0, new_native_subject_calls=0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--cohort', choices=list(COHORTS), action='append')
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.output, args.cohort)), 'Build/readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.output, 'Missing runtime report or fresh output')
    report = run(args.runtime_report, args.output, args.cohort)
    print(json.dumps({key: report[key] for key in
        ('status', 'rejection_controls', 'positive_assembled_controls', 'full_cohort_qualified', 'guest_executions')}))


if __name__ == '__main__':
    main()
