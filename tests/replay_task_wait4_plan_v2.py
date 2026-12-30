#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify original wait4-v2 artifacts without compiling or loading target code."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import task_wait4_plan_v2_cases as model


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def replay(report_file):
    if not __debug__ or sys.flags.optimize:
        raise RuntimeError('Saved verification requires assertions')
    root = Path(report_file).resolve().parent
    report = json.loads(Path(report_file).read_text())
    assert report['schema'] == 'heptakernel.task-wait4-plan-native.v2' and report['status'] == 'PASS'
    original = Path(report['caller']['path']).parent.parent

    def relocate(path):
        relative = Path(path).relative_to(original)
        assert '..' not in relative.parts
        return root / relative

    def check(row):
        path = relocate(row['path'])
        raw = path.read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], str(path)
        return path

    for name, row in report['source_inputs'].items():
        relative = Path(name)
        assert not relative.is_absolute() and '..' not in relative.parts
        raw = (root / 'inputs' / relative).read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], name
    assert sha(Path(model.__file__).read_bytes()) == report['source_inputs']['tests/task_wait4_plan_v2_cases.py']['sha256']
    source = (root / 'inputs/src/task_wait4_plan_v2.hepta').read_bytes()
    contract = json.loads((root / 'inputs/compatibility/task-wait4-plan-v2-abi.json').read_text())
    assert sha(source) == report['source']['sha256'] == contract['source_sha256']
    assert contract['normalization']['supported_options'] == list(model.OPTIONS)
    assert report['core']['sha256'] == '87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    assert report['disjoint']['sha256'] == 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
    sys.path[:0] = [str(root / 'inputs/tests'), str(root / 'inputs/tools')]
    import task_terminal_wait_build_support as owner
    spec = importlib.util.spec_from_file_location('retained_wait4_static', root / 'inputs/tests/test_task_wait4_plan_v2.py')
    static = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(static)
    decoder = Path(shutil.which('objdump')).resolve()
    assert sha(decoder.read_bytes()) == report['stack']['decoder']['sha256']
    assert owner.source_binding()['source']['sha256'] == contract['provider']['source_sha256']

    def object_at(row):
        path = relocate(row['path'])
        raw = path.read_bytes()
        assert sha(raw) == row['object_sha256']
        assert sha(path.with_suffix('.hepta').read_bytes()) == row['source_sha256']
        for generation in range(2):
            assert path.with_name(path.stem + f'.compile-{generation}.stdout').read_bytes() == raw
            assert path.with_name(path.stem + f'.compile-{generation}.stderr').read_bytes() == b''
        assert row['empty_PATH_identical_compiles'] == 2
        return dict(row, path=str(path))

    provider = object_at(report['provider'])
    assert provider['object_sha256'] == contract['provider']['object_sha256'] == static.PROVIDER_OBJECT_SHA256
    owner.inspect_object(provider)
    graphs = [(report['caller'], report['graph'], report['complete_binding'], report['stack'])]
    graphs += [(row['caller'], row['graph'], row['binding'], row['stack']) for row in report['incorrect_variants']]
    for caller_row, graph, old_binding, old_stack in graphs:
        caller = object_at(caller_row)
        static.inspect_caller(owner, caller)
        gate = graph['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 6, 1, 24, 0)
        assert gate['admitted_object_sha256'] == [caller['object_sha256'], provider['object_sha256']]
        assert gate['immutable_link_inputs'] is True and gate['linux_memfd_seals'] == 15
        shared = relocate(graph['linked']['path'])
        assert sha(shared.read_bytes()) == graph['linked']['shared_sha256']
        for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'), ('gate-workspace.bin', 'workspace_sha256')):
            assert sha((shared.parent.parent / name).read_bytes()) == gate[field]
        binding = static.bind_complete_graph(owner, [caller, provider], shared)
        for previous, current in zip(old_binding['objects'], binding['objects'], strict=True):
            assert previous['object']['sha256'] == current['object']['sha256']
            assert {k: v for k, v in previous.items() if k != 'object'} == {k: v for k, v in current.items() if k != 'object'}
        assert old_binding['complete_metadata_sha256'] == binding['complete_metadata_sha256']
        assert old_binding['complete_metadata_bytes'] == binding['complete_metadata_bytes'] == 1984
        stack = static.stack_bound(owner, shared)
        for field in ('exports', 'capacity', 'minimum_capacity_multiple', 'reserve_bytes', 'maximum_required_bytes'):
            assert old_stack[field] == stack[field]
        assert stack['capacity'] == 65536 and stack['maximum_required_bytes'] <= 65536

    linux = json.loads(check(report['Linux_report']).read_text())
    assert linux['status'] == 'PASS' and linux['schema'] == 'heptakernel.task-wait4-options-linux.v2'
    for field in ('source', 'library'):
        recorded = linux[field]
        retained = root / 'linux-original' / Path(recorded['path']).name
        path = retained if retained.is_file() else Path(recorded['path'])
        raw = path.read_bytes()
        assert len(raw) == recorded['bytes'] and sha(raw) == recorded['sha256']
    expected_keys = {(state, selection, option, high) for state in ('waitable', 'live')
        for selection in ('any', 'exact', 'unmatched') for option in model.OPTIONS
        if state == 'waitable' or option & 1 for high in (0, 0xFFFFFFFF00000000)}
    keys = set()
    cases = model.cases()
    for index, row in enumerate(linux['rows']):
        raw, current = bytes.fromhex(row['raw_hex']), bytes.fromhex(row['ledger_hex'])
        high = row['raw_options'] & 0xFFFFFFFF00000000
        key = (row['state'], row['selection'], row['options'], high)
        assert key in expected_keys and key not in keys
        keys.add(key)
        assert row['raw_pid'] == model.word(raw, 32) and row['raw_options'] == model.word(raw, 40)
        assert row['options'] == row['raw_options'] & 0xFFFFFFFF
        assert (model.word(current, 24), model.word(current, 48)) == (row['parent_pid'], row['child_pid'])
        assert model.word(current, 80) == (2 if row['state'] == 'waitable' else 1)
        target = 0xFFFFFFFF if row['selection'] == 'any' else row['child_pid'] if row['selection'] == 'exact' else row['parent_pid']
        assert row['raw_pid'] == high | target
        assert row['normal_child_created_by_fork'] is True
        assert row['child_observed_waitable_without_consumption'] == (row['state'] == 'waitable')
        case = dict(name=f'linux/{index}', before=(raw, current, bytes([0xA5]) * 352), lengths=model.SHAPES)
        status, after = model.predict(case['before'])
        assert status == 0 and after[2].hex() == row['planned_workspace_hex']
        plan = after[2][64:]
        assert model.word(plan, 264) == 1 and model.word(plan, 48) == row['result'] & model.MASK
        assert (model.word(plan, 56) if model.word(plan, 272) else row['status_before']) == row['status_after']
        cases.append(case)
    assert keys == expected_keys and len(keys) == 576
    assert linux['actual_forks'] == linux['actual_wait4_subject_calls'] == 576
    assert linux['actual_waitid_observations'] == 384
    assert linux['actual_waitpid_cleanup_calls'] == sum(row['result'] != row['child_pid'] for row in linux['rows']) == 384
    with gzip.open(check(report['native_observations']), 'rt') as stream:
        for case in cases:
            observation = json.loads(next(stream))
            status, after = model.predict(case['before'], case['lengths'])
            assert observation['name'] == case['name']
            assert observation['before'] == [raw.hex() for raw in case['before']]
            assert observation['lengths'] == list(case['lengths'])
            assert observation['status'] == observation['expected_status'] == status
            assert observation['after'] == [raw.hex() for raw in after]
            assert observation['incorrect_variant_detected'] is False
            assert observation['readonly_inputs'] is observation['all_mapping_canaries_unchanged'] is True
        assert stream.read() == ''
    shapes = []
    for index, size in enumerate(model.SHAPES):
        for length in (0, size - 1, size + 1, 1 << 63, model.MASK):
            lengths = list(model.SHAPES)
            lengths[index] = length
            shapes.append(dict(lengths=lengths, status=(-22) & model.MASK, all_payloads_inaccessible=True))
    assert report['protected_shapes'] == shapes
    controls = list(static.controls(source))
    assert len(controls) == len(report['incorrect_variants']) == 4
    for (name, variant, case), row in zip(controls, report['incorrect_variants'], strict=True):
        assert row['name'] == name and row['caller']['source_sha256'] == sha(variant)
        observation = row['observation']
        status, after = model.predict(case['before'], case['lengths'])
        assert observation['before'] == [raw.hex() for raw in case['before']]
        assert observation['expected_status'] == status
        assert observation['status'] != status or observation['after'] != [raw.hex() for raw in after]
        assert observation['incorrect_variant_detected'] is observation['all_mapping_canaries_unchanged'] is True
    assert report['ordinary_native_calls'] == len(model.cases()) == 4548
    assert report['Linux_comparison_native_calls'] == report['actual_Linux_wait4_calls'] == 576
    assert report['protected_shape_native_calls'] == 15
    assert report['production_native_calls'] == 5139 and report['incorrect_variant_native_calls'] == 4
    assert report['loaded_text_before'] == report['loaded_text_after']
    assert report['default_runtime_changed'] is False and report['whole_Linux_acceptance'] == 'HOLD'
    assert report['privileged_calls'] == report['guest_executions'] == 0
    return dict(status='PASS', saved_production_native_calls=5139, saved_control_calls=4,
                saved_Linux_wait4_calls=576, static_objdump_decoders=len(graphs),
                new_HIA_compilations=0, new_HIA_calls=0, target_library_loads=0,
                new_Linux_wait4_calls=0, new_guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = replay(args.report)
    if args.output:
        with args.output.open('x') as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write('\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
