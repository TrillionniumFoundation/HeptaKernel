#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-byte replay of the complete range-CLOEXEC exec campaign."""
from __future__ import annotations
import argparse
import copy
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT)]
import test_guest_native_vfs_reexec_close_range_v1 as campaign


def canonical(value):
    return json.loads(json.dumps(value, sort_keys=True))


def prepared_from(record):
    payloads = {}
    for stage in ('parent', 'child'):
        candidates = [path for path in record['fixtures'] if path.endswith('-' + stage + '.bin')]
        assert len(candidates) == 1
        path = Path(candidates[0])
        data = path.read_bytes()
        assert campaign.sha(data) == record['fixtures'][str(path)]
        payloads[stage] = data
    state, rows = campaign.scenario.expected_state(payloads['parent'], payloads['child'], record['refusal_generation'])
    return dict(profile='repeat', case=record['case'], payloads=payloads, tables=record['tables'],
        rows=rows, old_calls=24, calls=len(rows), refusal_generation=record['refusal_generation'], expected_state=state)


def verify_build(record, prepared, workspace):
    elf, image = Path(record['elf']), Path(record['image'])
    assert campaign.sha(elf.read_bytes()) == record['elf_sha256']
    assert campaign.sha(image.read_bytes()) == record['image_sha256']
    for path, digest in record['fixtures'].items():
        assert campaign.sha(Path(path).read_bytes()) == digest
    for item in record['objects'].values():
        path = Path(item['source'])
        if not path.is_absolute():
            path = workspace / path
        assert campaign.sha(path.read_bytes()) == item['source_sha256']
        assert campaign.sha(Path(item['object']).read_bytes()) == item['object_sha256']
        assert campaign.sha(campaign.text_section(item['object'])[1]) == item['native_text_sha256']
        assert item['empty_path_identical_compiles'] == 2
    binding = campaign.raw.repeat_build.verify_linked(elf, image, record['objects'],
        prepared['payloads'], prepared['tables'], prepared['old_calls'])
    assert canonical(binding) == record['binding']
    assert record['calls'] == prepared['calls'] and record['full_register_user_checks'] is True
    assert record['raw_terminal_unchanged'] is True and record['original_guard_unchanged'] is True
    assert record['default_runtime_adopted'] is False
    table = campaign.symbols(elf)
    spans = sorted(record['owned_spans'] + [[table[name], table[name] + size, name] for name, size in (
        ('reexec_range_before', 9152), ('reexec_range_after', 9264), ('reexec_range_reply', 96))])
    assert spans == record['range_owned_spans']
    assert all(0x100000 <= start < end <= 0x400000 for start, end, _ in spans)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))


def read_execution(observed, record, tools):
    files = observed['files']
    assert set(files) == {'frames', 'trace', 'log', 'stderr', 'process'}
    values = {name: campaign.reread(item) for name, item in files.items()}
    assert not values['stderr']
    process = json.loads(values['process'])
    expected = [tools['qemu-launcher']['path'], '-accel', 'tcg', '-machine', observed['board'],
        '-cpu', 'max', '-m', '128M', '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', record['image'], '-d', 'int',
        '-D', files['trace']['path'], '-debugcon', 'file:' + files['frames']['path'], '-global', 'isa-debugcon.iobase=0xe9']
    assert process == dict(command=expected, returncode=observed['exit_code'])
    events = campaign.raw.trace_events(Path(files['trace']['path']))
    assert canonical(events) == observed['events']
    table = campaign.symbols(record['elf'])
    msrs = campaign.raw.raw_capture.msr_snapshot(
        {'expected_lstar': table['native_vfs_syscall_dispatch'] + campaign.raw.raw_capture.HIGH}, values['log'].decode())
    assert canonical(msrs) == observed['msrs']
    assert values['log'].splitlines().count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    return values, events


def verify(report):
    assert report['schema'] == campaign.SCHEMA and report['status'] == 'PASS'
    assert report['full_linux_acceptance'] == 'HOLD'
    for key in ('all_target_code_hia', 'default_runtime_adopted'):
        assert report[key] is False
    for key in ('all_inputs_reread', 'range_and_exec_owners_unchanged'):
        assert report[key] is True
    workspace = Path(report['workspace'])
    altered = {row['path']: row['after_sha256'] for row in report['fixture_derivations']}
    for name, digest in report['inputs'].items():
        assert campaign.sha((workspace / name).read_bytes()) == altered.get(name, digest), name
    for row in report['fixture_derivations']:
        assert campaign.sha(Path(row['original']).read_bytes()) == row['before_sha256']
        assert campaign.sha(Path(row['derived']).read_bytes()) == row['after_sha256']
    for item in report['execution_tools'].values():
        assert campaign.sha(Path(item['path']).read_bytes()) == item['sha256']
    assert [row['case'] for row in report['builds']] == list(campaign.CASES)
    expected_pairs = [(case, board) for case in campaign.CASES for board in ('pc', 'q35')]
    assert [(row['case'], row['board']) for row in report['observations']] == expected_pairs
    assert set(report['independent_models']) == set(campaign.CASES)
    metrics = dict(positive_guest_runs=0, compiled_control_guests=0, successful_exec_publications=0,
        native_range_calls=0, raw_captures=0, selected_returns=0, new_path_failed_execs=0)
    for record in report['builds']:
        prepared = prepared_from(record)
        verify_build(record, prepared, workspace)
        rows = campaign.scenario.history(prepared['payloads']['parent'], prepared['payloads']['child'], prepared['refusal_generation'])
        model = report['independent_models'][record['case']]
        assert model['calls'] == len(rows) and model['state_bytes'] == 9024 and model['generated_before_guest_execution'] is True
        assert campaign.reread(model['file']) == b''.join(row['before'] + row['after'] for row in rows)
        for observed in [row for row in report['observations'] if row['case'] == record['case']]:
            values, events = read_execution(observed, record, report['execution_tools'])
            evidence = campaign.check_records(values['frames'], record, prepared)
            assert canonical(evidence) == observed['evidence']
            lines = values['log'].splitlines()
            assert observed['status'] == 'PASS' and observed['exit_code'] == 45 and not events
            assert lines.count(campaign.raw.old_single.SUCCESS) == 1 and lines.count(campaign.raw.old_single.PUBLISH) == 3
            assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == evidence['raw_captures']
            assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == sum(row[1] == 59 and row[6] < 0 for row in prepared['rows'])
            metrics['positive_guest_runs'] += 1
            metrics['successful_exec_publications'] += len(evidence['publications'])
            metrics['native_range_calls'] += len(evidence['ranges'])
            for key in ('raw_captures', 'selected_returns', 'new_path_failed_execs'):
                metrics[key] += evidence[key]
    assert [row['mutation']['name'] for row in report['controls']] == list(campaign.CONTROLS)
    for row in report['controls']:
        name, record = row['mutation']['name'], row['build']
        assert record['case'] == name
        prepared = prepared_from(record)
        verify_build(record, prepared, workspace)
        assert campaign.sha((workspace / row['mutation']['original_source']).read_bytes()) == row['mutation']['original_sha256']
        campaign.reread(row['mutation']['changed'])
        assert row['mutation']['original_text_sha256'] != row['mutation']['changed_text_sha256']
        assert [(item['case'], item['board']) for item in row['observations']] == [(name, 'pc'), (name, 'q35')]
        for observed in row['observations']:
            values, events = read_execution(observed, record, report['execution_tools'])
            assert observed['status'] == 'DETECTED' and observed['control'] == name and observed['exit_code'] == 35
            assert campaign.raw.old_single.SUCCESS not in values['log'].splitlines()
            try:
                campaign.check_records(values['frames'], record, prepared)
            except AssertionError as failure:
                assert str(failure) == observed['reader_rejection']
            else:
                raise AssertionError('incorrect graph accepted by saved reader')
            captured = campaign.parse(values['frames'])
            if name == 'range-omits-cloexec':
                assert len(events) == 1 and (events[0]['vector'], events[0]['cpl'], events[0]['rip']) == (6, 3, prepared['tables']['parent']['rex_bad'])
                before = next(data for kind, data in captured if kind == 'E')
                after = next(data for kind, data in captured if kind == 'F')
                assert before[128:] == after[240:] and after[144:240] == bytes(96)
                assert observed['reader_rejection'] == "(31, 'range after')"
            else:
                assert sum(kind == 'X' for kind, _ in captured) == 2 and sum(kind == 'E' for kind, _ in captured) == 1
            metrics['compiled_control_guests'] += 1
    linux = report['linux_reference']
    assert linux['status'] == 'PASS' and linux['pinned_kernel_executed'] is False
    assert linux['identical_elf_sequence'] == ['alpha', 'beta', 'alpha'] and linux['exit_status'] == 0
    assert (linux['total_syscalls'], linux['real_range_syscalls'], linux['new_failed_execs'], linux['actual_successful_execs']) == (68, 3, 2, 3)
    for key in ('parent', 'child', 'raw_child_output'):
        campaign.reread(linux[key])
    assert linux['final_parent_sha256'] == linux['parent']['sha256'] and linux['final_child_sha256'] == linux['child']['sha256']
    assert json.loads(campaign.reread(linux['raw_child_output'])) == dict(status='READY_FOR_EXEC', rows=linux['prefix_observations'])
    for key, value in metrics.items():
        assert type(report[key]) is int and report[key] == value, key
    return dict(status='PASS', complete_saved_native_replay=True, new_guest_executions=0,
        new_hia_compilations=0, new_subject_calls=0, **metrics)


def controls(report):
    changes = [
        ('status', lambda r: r.update(status='FAIL')),
        ('scope', lambda r: r.update(default_runtime_adopted=True)),
        ('missing-board', lambda r: r['observations'].pop()),
        ('duplicate-case', lambda r: r['builds'].__setitem__(1, r['builds'][0])),
        ('changed-model-count', lambda r: r['independent_models']['ok'].update(calls=0)),
        ('changed-native-result', lambda r: r['observations'][0]['evidence']['calls'][31].update(result=1)),
        ('missing-compiled-control', lambda r: r['controls'].pop()),
        ('inflated-total', lambda r: r.update(raw_captures=r['raw_captures'] + 1)),
    ]
    detected = []
    for name, change in changes:
        altered = copy.deepcopy(report)
        change(altered)
        try:
            verify(altered)
        except (AssertionError, KeyError, ValueError):
            detected.append(name)
        else:
            raise AssertionError('saved-data control accepted: ' + name)
    return detected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    assert not args.output.exists()
    report = json.loads(args.report.read_bytes())
    result = verify(report)
    if args.controls:
        result['saved_report_controls'] = controls(report)
    result['source_report'] = campaign.identity(args.report)
    result['reader'] = campaign.identity(__file__)
    campaign.write_json(args.output, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
