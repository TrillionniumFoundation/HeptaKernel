#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the owned getrusage CI inputs and check completed component reports."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned component CI requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'compatibility/task-getrusage-owned-ci-v1.json'
WORKFLOW = '.github/workflows/native-getrusage-owned-components-v1.yml'
CI_SOURCES = sorted((WORKFLOW, 'tools/check_task_getrusage_owned_ci_v1.py',
                     'tools/task_getrusage_owned_v1.mk', 'tools/bootstrap_hia.py',
                     'compatibility/task-getrusage-owned-ci-v1.json',
                     'docs/native-task-getrusage-owned-ci-v1.md'))
PRODUCER_COMMITS = dict(core='f33d8da316de8fdf27b504371f1a5310997ff548',
                       kernel='565ee9bb13c06e6aaf748611747617379b76c4c2')
ACTION_COMMITS = {'actions/checkout': 'd23441a48e516b6c34aea4fa41551a30e30af803',
                  'actions/upload-artifact': 'ea165f8d65b6e75b540449e92b4886f43607fa02'}
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import task_getrusage_owned_copyout_build_support as owned
import task_getrusage_owned_frame_build_support as frame


def identity(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def source_contract():
    config = json.loads(CONFIG.read_bytes())
    assert config['schema'] == 'heptakernel.getrusage-owned-ci.v1'
    actual = dict(owned=sorted(str(p.relative_to(ROOT)) for p in owned.source_paths()),
                  frame=sorted(str(p.relative_to(ROOT)) for p in frame.source_paths()))
    assert len(actual['owned']) == 175 and len(actual['frame']) == 185
    assert set(actual['owned']) <= set(actual['frame'])
    assert actual == config['native_source_paths']
    assert config['ci_source_paths'] == CI_SOURCES
    assert config['producer_commits'] == PRODUCER_COMMITS
    assert config['action_commits'] == ACTION_COMMITS
    names = sorted(set(actual['frame']) | set(config['ci_source_paths']))
    assert names == config['all_source_paths'] and len(names) == 191
    assert all(not Path(n).is_absolute() and '..' not in Path(n).parts for n in names)
    workflow = (ROOT / WORKFLOW).read_text()
    paths_block = '    paths:\n' + ''.join('    - ' + name + '\n' for name in names)
    assert workflow.count(paths_block) == 2
    assert workflow.count('\n    paths:\n') == 2
    assert "'on':\n  workflow_dispatch: null\n  push:\n" in workflow
    assert '\n  pull_request:\n' in workflow
    trigger_section = workflow.split("'on':\n", 1)[1].split('\npermissions:\n', 1)[0]
    assert trigger_section.count('  push:\n') == trigger_section.count('  pull_request:\n') == 1
    assert paths_block in trigger_section.split('  push:\n', 1)[1].split('  pull_request:\n', 1)[0]
    assert paths_block in trigger_section.split('  pull_request:\n', 1)[1]
    for producer, lock in [('core', 'hia-toolchain-lock.json'),
                           ('kernel', 'hia-kernel-toolchain-lock.json')]:
        commit = json.loads((ROOT / 'compatibility' / lock).read_bytes())['commit']
        assert commit == config['producer_commits'][producer]
        assert workflow.count('        ref: ' + commit + '\n') == 1
    for action, count in (('actions/checkout', 3), ('actions/upload-artifact', 1)):
        commit = config['action_commits'][action]
        assert workflow.count('uses: ' + action + '@' + commit + '\n') == count
    assert workflow.count('uses: actions/checkout@') == 3
    assert workflow.count('uses: actions/upload-artifact@') == 1
    assert '      if: always()\n      uses: actions/upload-artifact@' in workflow
    assert config['production_privileged_library_host_execution'] is False
    assert config['guest_executions'] == 0 and config['full_linux_acceptance'] == 'HOLD'
    return config, names


def commit_receipt(names):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    if os.environ.get('GITHUB_SHA'):
        assert commit == os.environ['GITHUB_SHA']
    raw = subprocess.check_output(['git', 'ls-tree', '-rz', commit, '--', *names], cwd=ROOT)
    blobs = {}
    for row in raw.split(b'\0'):
        if not row:
            continue
        header, name = row.split(b'\t', 1)
        mode, kind, blob = header.decode().split()
        assert kind == 'blob' and mode in ('100644', '100755')
        blobs[name.decode()] = blob
    assert set(blobs) == set(names)
    files = {}
    for name in names:
        path = ROOT / name
        assert not path.is_symlink() and path.resolve().is_relative_to(ROOT)
        files[name] = identity(path)
        assert files[name]['git_blob'] == blobs[name], name
    return dict(schema='heptakernel.getrusage-owned-ci-source-receipt.v1',
                status='PASS_EXACT_COMMIT_INPUTS', commit=commit, files=files,
                native_subject_calls_added=0, guest_executions_added=0)


def completed_reports(directory, config):
    result = {}
    for label, profile in config['campaigns'].items():
        native_path = directory / (label + '-native') / 'report.json'
        host_path = directory / (label + '-host') / 'report.json'
        native = json.loads(native_path.read_bytes())
        host = json.loads(host_path.read_bytes())
        assert native['status'] == 'COMPILED' and native['objects_total'] == 6
        assert native['source_check']['source_count'] == profile['source_inputs']
        assert len(native['production_stack']['exports']) == 8
        assert native['production_stack']['maximum_required_stack_bytes'] == profile['required_stack_bytes']
        assert native['native_subject_calls'] == native['privileged_host_calls'] == native['guest_executions'] == 0
        assert host['status'] == 'PASS' and host['cases'] == profile['cases']
        assert host['native_subject_entry_calls'] == host['planned_entries'] == profile['entries']
        assert host['simulated_terminal_native_entries'] == profile['terminal_double_entries']
        assert host['original_caller_object_byte_identical'] is True
        assert host['host_linux_getrusage_calls'] == host['original_privileged_terminal_calls'] == 0
        assert host['privileged_host_calls'] == host['guest_executions'] == host['actual_user_bytes_copied'] == 0
        for report in (native, host):
            for key in ('production_library_loaded', 'integrated_caller_stack_proved',
                        'default_runtime_qualified', 'real_production_memory_copy',
                        'standalone_65536_qualified'):
                assert report[key] is False, (label, key)
            assert report['standalone_65536_status'] == report['full_linux_acceptance'] == 'HOLD'
        result[label] = dict(native=identity(native_path), host=identity(host_path),
                             recorded_host_entries=profile['entries'])
    return dict(schema='heptakernel.getrusage-owned-ci-results.v1',
                status='PASS_COMPLETE_COMPONENT_REPORTS', reports=result,
                recorded_host_entries=257, native_subject_calls_added=0,
                guest_executions_added=0, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--static-only', action='store_true')
    parser.add_argument('--receipt', type=Path)
    parser.add_argument('--reports-root', type=Path)
    args = parser.parse_args()
    config, names = source_contract()
    if args.static_only:
        assert args.receipt is args.reports_root is None
        result = dict(status='PASS_STATIC_SOURCE_CONTRACT', paths=len(names),
                      native_subject_calls_added=0, guest_executions_added=0)
    elif args.reports_root:
        assert args.receipt is None
        result = completed_reports(args.reports_root.resolve(), config)
    else:
        assert args.receipt is not None
        result = commit_receipt(names)
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        assert not args.receipt.exists(), 'Use a fresh output directory for exact source receipts'
        args.receipt.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k not in ('files', 'reports')}, sort_keys=True))


if __name__ == '__main__':
    main()
