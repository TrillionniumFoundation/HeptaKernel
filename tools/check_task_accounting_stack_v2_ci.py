#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind exact CI sources and require complete owner and stack-v2 campaigns.

The workflow executes all native campaigns and three separate saved replays.
This gate checks their complete expected coverage, unchanged stack policy and
source identity against the receipt taken before any producer was bootstrapped.
Reading reports here adds no native subject entries.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Accounting/stack-v2 CI requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = '.github/workflows/native-task-accounting-stack-v2.yml'
CI_SOURCES = (WORKFLOW, 'tools/check_task_accounting_stack_v2_ci.py',
              'tools/bootstrap_hia.py', 'tools/task_getrusage_stack_v2.mk',
              'docs/native-task-getrusage-stack-v2.md')
PRODUCER_COMMITS = dict(core='f33d8da316de8fdf27b504371f1a5310997ff548',
                       kernel='565ee9bb13c06e6aaf748611747617379b76c4c2')
ACTION_COMMITS = {'actions/checkout': 'd23441a48e516b6c34aea4fa41551a30e30af803',
                  'actions/upload-artifact': 'ea165f8d65b6e75b540449e92b4886f43607fa02'}
OWNER_COUNTS = dict(init=360, publish=291, snapshot=364, getrusage=1179)
STACK_COUNTS = {'copyout:ordinary': 116, 'copyout:planner-double': 13,
                'frame:ordinary': 104, 'frame:planner-double': 13,
                'frame:values-double': 11}
REQUIRED_STACK = dict(copyout=62416, frame=65344)
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_task_accounting_owner as owner
import task_getrusage_stack_v2_build_support as native


def identity(path):
    raw = Path(path).read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def source_groups():
    return {label: sorted(str(p.relative_to(ROOT)) for p in paths) for label, paths in
            (('owner', owner.source_paths()), ('stack_v2', native.source_paths()))}


def source_names(groups):
    paths = {ROOT / name for rows in groups.values() for name in rows}
    paths.update(ROOT / name for name in CI_SOURCES)
    pending, seen = list(paths), set()
    while pending:
        path = pending.pop()
        assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT), path
        if path in seen or path.suffix != '.py':
            continue
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module, *(node.module + '.' + item.name for item in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for child in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if child.is_file() and child not in paths:
                        paths.add(child)
                        pending.append(child)
    names = sorted(str(path.relative_to(ROOT)) for path in paths)
    assert all(not Path(n).is_absolute() and '..' not in Path(n).parts for n in names)
    return names


def source_contract():
    groups = source_groups()
    assert {label: len(rows) for label, rows in groups.items()} == dict(owner=76, stack_v2=192)
    names = source_names(groups)
    workflow = (ROOT / WORKFLOW).read_text()
    block = '    paths:\n' + ''.join('    - ' + name + '\n' for name in names)
    assert workflow.count(block) == workflow.count('\n    paths:\n') == 2
    assert "'on':\n  workflow_dispatch: null\n  push:\n" in workflow
    triggers = workflow.split("'on':\n", 1)[1].split('\npermissions:\n', 1)[0].rstrip('\n') + '\n'
    assert triggers.count('  push:\n') == triggers.count('  pull_request:\n') == 1
    assert block in triggers.split('  push:\n', 1)[1].split('  pull_request:\n', 1)[0]
    assert block in triggers.split('  pull_request:\n', 1)[1]
    assert 'pull_request_target' not in workflow and 'continue-on-error' not in workflow
    assert '\npermissions:\n  contents: read\n' in workflow
    assert workflow.count('        persist-credentials: false\n') == 3
    for profile, lock in (('core', 'hia-toolchain-lock.json'),
                          ('kernel', 'hia-kernel-toolchain-lock.json')):
        commit = json.loads((ROOT / 'compatibility' / lock).read_bytes())['commit']
        assert commit == PRODUCER_COMMITS[profile]
        assert workflow.count('        ref: ' + commit + '\n') == 1
    for action, count in (('actions/checkout', 3), ('actions/upload-artifact', 1)):
        assert workflow.count('uses: ' + action + '@' + ACTION_COMMITS[action] + '\n') == count
        assert workflow.count('uses: ' + action + '@') == count
    assert '      if: always()\n      uses: actions/upload-artifact@' in workflow
    for command in (
        'tools/author_task_accounting_owner.py --check src/task_accounting_owner.hepta',
        'make -f tools/task_getrusage_stack_v2.mk stack-v2-source',
        'tools/check_task_accounting_stack_v2_ci.py --receipt ',
        'tests/test_task_accounting_owner.py --core-compiler ',
        'make -f tools/task_getrusage_stack_v2.mk stack-v2-native',
        'make -f tools/task_getrusage_stack_v2.mk stack-v2-host',
        'tests/test_task_accounting_owner.py --verify-saved ',
        'tests/task_getrusage_stack_v2_build_support.py --verify-only ',
        'tests/test_task_getrusage_stack_v2.py --verify-only ',
        'tools/check_task_accounting_stack_v2_ci.py --verify-reports-root ',
    ):
        assert workflow.count(command) == 1, command
    for script in ('bootstrap_hia.py', 'bootstrap_hia_kernel.py', 'bootstrap_hia_link_views.py',
                   'bootstrap_hia_link_subviews.py', 'bootstrap_hia_link_disjoint.py',
                   'bootstrap_hia_user_views.py'):
        assert workflow.count('tools/' + script + ' --root ') == 1
    return groups, names


def commit_receipt(groups, names):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    if os.environ.get('GITHUB_SHA'):
        assert commit == os.environ['GITHUB_SHA']
    raw = subprocess.check_output(['git', 'ls-tree', '-rz', commit, '--', *names], cwd=ROOT)
    blobs = {}
    for row in raw.split(b'\0'):
        if row:
            header, name = row.split(b'\t', 1)
            mode, kind, blob = header.decode().split()
            assert kind == 'blob' and mode in ('100644', '100755')
            blobs[name.decode()] = blob
    assert set(blobs) == set(names), 'Every CI input must be committed in the selected HEAD'
    files = {}
    for name in names:
        path = ROOT / name
        assert not path.is_symlink() and path.resolve().is_relative_to(ROOT)
        files[name] = identity(path)
        assert files[name]['git_blob'] == blobs[name], name
    return dict(schema='heptakernel.task-accounting-stack-v2-ci-source.v1',
                status='PASS_EXACT_COMMIT_INPUTS', commit=commit, files=files,
                source_groups=groups, native_subject_entries_added=0, guest_executions_added=0)


def check_campaigns(reports, replays, groups, files):
    accounting, compiled, executed = (reports[key] for key in ('owner', 'native', 'host'))
    assert accounting['schema'] == 'heptakernel.task-accounting-owner-native.v1'
    assert accounting['status'] == 'PASS'
    assert accounting['native_calls_by_operation'] == OWNER_COUNTS
    assert accounting['native_subject_entries'] == sum(OWNER_COUNTS.values()) == 2194
    assert accounting['graph']['prelink']['objects'] == 3
    assert accounting['graph']['prelink']['object_capacity'] == 24
    assert accounting['campaign']['native_composed_getrusage_calls'] == 1176
    assert accounting['campaign']['consecutive_publications'] == 192
    assert accounting['loaded_before'] == accounting['loaded_after']
    assert accounting['loaded_before']['complete_loaded_text_equal'] is True
    bounds = accounting['stack']
    assert (bounds['capacity_bytes'], bounds['multiple'], bounds['reserve_bytes']) == (65536, 3, 4096)
    assert len(bounds['exports']) == 7 and bounds['maximum_required_bytes'] == 23824
    assert bounds['full_runtime_stack_proved'] is False
    for row in bounds['exports'].values():
        assert row['required_bytes'] == 3 * (row['stack_bytes'] + 8) + 4096 <= 65536
    assert compiled['schema'] == native.SCHEMA and compiled['status'] == 'COMPILED'
    assert compiled['unique_objects_total'] == 7 and compiled['completed_source_compiles'] == 14
    assert set(compiled['graphs']) == set(REQUIRED_STACK)
    for role, graph in compiled['graphs'].items():
        assert graph['objects_total'] == 6 and graph['original_terminal_linked'] is True
        assert graph['production_library_loaded'] is False
        assert graph['native_subject_calls'] == graph['privileged_calls'] == graph['guest_executions'] == 0
        bounds = graph['stack']
        assert (bounds['capacity_bytes'], bounds['minimum_capacity_multiple'],
                bounds['additional_reserve_bytes']) == (65536, 3, 4096)
        assert bounds['formula'] == '3 * (reachable_stack_bytes + 8) + 4096'
        assert len(bounds['exports']) == 8 and bounds['all_export_graphs_fit'] is True
        assert bounds['maximum_required_stack_bytes'] == REQUIRED_STACK[role]
        assert bounds['integrated_caller_stack_proved'] is bounds['actual_runtime_image_bound'] is False
        for row in bounds['exports'].values():
            assert row['required_stack_bytes'] == 3 * (row['export_stack_bytes'] + 8) + 4096 <= 65536
    assert executed['schema'] == 'heptakernel.task-getrusage-stack-v2-host.v1' and executed['status'] == 'PASS'
    assert executed['getrusage']['counts'] == STACK_COUNTS
    assert executed['getrusage']['cases'] == dict(copyout=127, frame=125)
    assert executed['planner']['counts']['native_entry_calls'] == 834
    assert executed['native_subject_calls'] == sum(STACK_COUNTS.values()) + 834 == 1091
    assert executed['compiled_control_calls'] == len(executed['controls']) == 3
    assert all(row['detected'] and row['native_calls'] == 1 for row in executed['controls'].values())
    assert accounting['guest_executions'] == accounting['live_scheduler_samples'] == accounting['physical_usercopy_calls'] == 0
    assert compiled['native_subject_calls'] == compiled['privileged_host_calls'] == compiled['guest_executions'] == 0
    assert executed['privileged_host_calls'] == executed['guest_executions'] == executed['actual_user_bytes_copied'] == 0
    assert executed['production_library_loaded'] is False
    assert compiled['default_runtime_qualified'] is compiled['live_accounting_acquired'] is False
    assert executed['default_runtime_qualified'] is False
    assert accounting['full_linux_acceptance'] == compiled['full_linux_acceptance'] == executed['full_linux_acceptance'] == 'HOLD'
    for label, report in (('owner', accounting), ('stack_v2', compiled)):
        assert set(report['source_inputs']) == set(groups[label])
        for name, row in report['source_inputs'].items():
            assert {key: row[key] for key in ('bytes', 'sha256')} == {
                key: files[name][key] for key in ('bytes', 'sha256')}, name
    assert replays['owner'] == dict(status='SAVED_REPLAY_PASS', rechecked_observations=2194,
                                    native_subject_entries=0, guest_executions=0,
                                    stack_recomputed=True, source_inputs_checked=76)
    assert replays['native'] == dict(status='COMPILED', stack_bytes=REQUIRED_STACK, capacity_bytes=65536,
                                     native_subject_calls=0, privileged_host_calls=0, guest_executions=0)
    assert replays['host'] == dict(status='PASS_SAVED_READBACK', verified_subject_calls=1091,
                                   verified_compiled_control_calls=3, native_entries_added=0)
    return dict(recorded_subject_entries=3285, recorded_compiled_control_entries=3,
                owner_subject_entries=2194, stack_v2_subject_entries=1091,
                owner_stack_bytes=23824, stack_v2_required_bytes=REQUIRED_STACK,
                stack_capacity_bytes=65536, native_subject_entries_added=0,
                guest_executions_added=0, full_linux_acceptance='HOLD')


def completed_reports(directory, receipt):
    paths = dict(owner=directory / 'accounting-owner/report.json',
                 native=directory / 'getrusage-stack-v2/native/report.json',
                 host=directory / 'getrusage-stack-v2/host/report.json')
    replay_paths = {name: directory / (name + '-replay.json') for name in paths}
    reports = {name: json.loads(path.read_bytes()) for name, path in paths.items()}
    replays = {name: json.loads(path.read_bytes()) for name, path in replay_paths.items()}
    compiled = reports['host']['native_report']
    assert Path(compiled['path']).resolve() == paths['native'].resolve()
    assert {key: compiled[key] for key in ('bytes', 'sha256')} == {
        key: identity(paths['native'])[key] for key in ('bytes', 'sha256')}
    checked = check_campaigns(reports, replays, receipt['source_groups'], receipt['files'])
    return dict(schema='heptakernel.task-accounting-stack-v2-ci-results.v1',
                status='PASS_COMPLETE_COMPONENT_REPORTS', source_commit=receipt['commit'],
                source_receipt=identity(directory / 'source-receipt.json'),
                reports={name: identity(path) for name, path in paths.items()},
                saved_replays={name: identity(path) for name, path in replay_paths.items()}, **checked)


def save_new(path, result):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as stream:
        stream.write(json.dumps(result, sort_keys=True, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--static-only', action='store_true')
    mode.add_argument('--receipt', type=Path)
    mode.add_argument('--verify-reports-root', type=Path)
    args = parser.parse_args()
    groups, names = source_contract()
    if args.static_only:
        result = dict(status='PASS_STATIC_SOURCE_CONTRACT', paths=len(names),
                      groups={label: len(rows) for label, rows in groups.items()},
                      native_subject_entries_added=0, guest_executions_added=0)
    elif args.receipt:
        result = commit_receipt(groups, names)
        save_new(args.receipt, result)
    else:
        directory = args.verify_reports_root.resolve()
        receipt = json.loads((directory / 'source-receipt.json').read_bytes())
        assert receipt == commit_receipt(groups, names), 'CI sources changed during execution'
        result = completed_reports(directory, receipt)
        save_new(directory / 'ci-report.json', result)
    print(json.dumps({key: value for key, value in result.items()
                      if key not in ('files', 'source_groups', 'reports', 'saved_replays')}, sort_keys=True))


if __name__ == '__main__':
    main()
