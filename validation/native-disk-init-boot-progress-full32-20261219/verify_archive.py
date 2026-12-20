#!/usr/bin/env python3
"""Verify retained runtime99 qualification bytes without executing subject code."""
import argparse
import ast
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile

SOURCE = '1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51'
TREE = 'e9d9c5a8b0bdd327bcb27ae4f367e4bcf1fb5691'
ARCHIVE_SHA = '2561f440350564771201bb835ff66c48016ed5fd4c9a02a4ddcb7eb2b405b0e5'
MANIFEST_SHA = '9d5148449e238afcfa765582807097b35522780acaa32c2f75c137f8d29803e7'
REPORT_SHA = '68d7f13290502ebd43e30fa04cdeaaeedaffb37a6cf6fda46142297a0a9f5b0b'
DRIVER_SHA = '00e9ecb3c818fcb376cc6694d4998df415ae477e2a8bb52b667b88d727100be2'


def identity(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def expected_identity(row):
    return {key: row[key] for key in ('bytes', 'sha256')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--git-root', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    archive = (root / 'qualification-and-source-evidence.tar.gz').read_bytes()
    manifest_bytes = (root / 'archive-manifest.json').read_bytes()
    assert identity(archive) == {'bytes': 5628717, 'sha256': ARCHIVE_SHA}
    assert identity(manifest_bytes) == {'bytes': 145976, 'sha256': MANIFEST_SHA}
    manifest = json.loads(manifest_bytes)
    assert manifest['source_commit'] == SOURCE and manifest['source_tree'] == TREE
    raw = gzip.decompress(archive)
    assert identity(raw) == {'bytes': 65361920, 'sha256': 'c42f7047a6d8178299fb109b172d08432c9f599dce92f9cc8a64678316c17193'}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
        for member in tar:
            name = member.name
            parts = PurePosixPath(name)
            assert member.isfile() and not parts.is_absolute() and '..' not in parts.parts
            assert name not in files and name in manifest['files']
            data = tar.extractfile(member).read()
            assert identity(data) == expected_identity(manifest['files'][name])
            files[name] = data
    assert set(files) == set(manifest['files']) and len(files) == manifest['file_count'] == 542
    report_bytes = files['qualification/full32-report.json']
    assert identity(report_bytes) == {'bytes': 54109061, 'sha256': REPORT_SHA}
    qualification = json.loads(report_bytes)
    for key, value in {'status': 'PASS', 'source_commit': SOURCE, 'campaign_count': 32,
                       'native_objects': 99, 'assembly_call_sites': 29, 'actual_guest_boots': 42,
                       'boot_progress_runtime_qualified': True, 'progress_call_sites': 3,
                       'retained_phase4_calls': 1, 'new_phase4_progress_calls': 0,
                       'complete_runtime_matrix_qualified': False,
                       'full_hia_rewrite_complete': False, 'full_linux_acceptance': 'HOLD'}.items():
        assert qualification[key] == value, key
    embedded = []
    for name, item in sorted(qualification['reports'].items()):
        data = (json.dumps(item['report'], sort_keys=True, indent=2) + '\n').encode()
        assert identity(data) == expected_identity(item['receipt'])
        assert item['report']['status'] == 'PASS'
        embedded.append({'campaign': name, **identity(data)})
    assert len(embedded) == 32
    readback = json.loads(files['readback.json'])
    inventory = json.loads(files['run/source-inventory.json'])
    assert len(readback['source_inputs']) == len(inventory) == 522
    for name, row in readback['source_inputs'].items():
        data = files['source/' + name]
        assert identity(data) == expected_identity(row) == expected_identity(inventory[name])
        assert hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == row['git_blob']
    before = json.loads(files['run/producer-snapshot-before.json'])
    after = json.loads(files['run/producer-snapshot-after.json'])
    assert before == after and len(before) == 103
    assert readback['producers_before_after_and_now_equal'] is True
    driver = files['orchestration/original-driver.py']
    assert hashlib.sha256(driver).hexdigest() == DRIVER_SHA
    plan_nodes = [node.value for node in ast.parse(driver).body
                  if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'PLAN' for t in node.targets)]
    assert len(plan_nodes) == 1
    plan_node = plan_nodes[0]
    assert isinstance(plan_node, ast.Call) and isinstance(plan_node.func, ast.Attribute)
    assert isinstance(plan_node.func.value, ast.Name) and plan_node.func.value.id == 'json'
    assert plan_node.func.attr == 'loads' and len(plan_node.args) == 1 and not plan_node.keywords
    plans = [json.loads(ast.literal_eval(plan_node.args[0]))]
    plan = json.loads(files['run/plan.json'])
    status = json.loads(files['run/status.json'])
    assert plans == [plan] and plan['source_commit'] == SOURCE and plan['tree'] == TREE
    assert status['status'] == 'PASS' and status['source_commit'] == SOURCE and status['tree'] == TREE
    assert status['source_unchanged'] and status['original_thresholds_unchanged']
    terminal_wrapper = json.loads((root / 'terminal-status.json').read_bytes())
    terminal = terminal_wrapper.get('structuredContent') or json.loads(terminal_wrapper['content'][0]['text'])
    assert terminal['job_id'] == '1a290eac417-774e-a5a1'
    assert terminal['state'] == 'succeeded' and terminal['exit_code'] == 0
    assert terminal['output_complete'] and terminal['output_durable'] and terminal['terminal_publication_confirmed']
    assert not terminal['timed_out'] and not terminal['cancelled']
    assert hashlib.sha256((root / 'root-independent-review.json').read_bytes()).hexdigest() == 'afdfd4480fa5d12aff4b44c79851cbd1215c1069eb4099535b17935655ddfcf9'
    assert len(plan['stages']) == len(status['stages']) == 4
    for number, (planned, actual) in enumerate(zip(plan['stages'], status['stages']), 1):
        prefix = f'run/stage-{number:02d}'
        assert files[prefix + '.sh'] == b'set -euo pipefail\n' + planned['actual_shell'].encode()
        for suffix, key in (('.sh', 'script'), ('.stdout', 'stdout_identity'), ('.stderr', 'stderr_identity')):
            assert identity(files[prefix + suffix]) == expected_identity(actual[key])
        assert actual['status'] == 'PASS' and actual['exit_code'] == 0 and files[prefix + '.stderr'] == b''
    elapsed = status['finished_unix'] - status['started_unix']
    assert 0 < elapsed < 180 * 60
    git_verified = False
    if args.git_root:
        tree = subprocess.check_output(['git', 'rev-parse', SOURCE + '^{tree}'], cwd=args.git_root, text=True).strip()
        assert tree == TREE
        rows = subprocess.check_output(['git', 'ls-tree', '-r', '-z', SOURCE], cwd=args.git_root)
        git_paths = {}
        for line in rows.split(b'\0'):
            if line:
                meta, path = line.split(b'\t', 1)
                mode, kind, oid = meta.decode().split()
                if kind == 'blob':
                    git_paths[path.decode()] = oid
        assert all(git_paths[name] == row['git_blob'] for name, row in readback['source_inputs'].items())
        git_verified = True
    result = {'schema': 'heptakernel.runtime99-full32-offline-archive-readback.v1', 'status': 'PASS',
              'source_commit': SOURCE, 'source_tree': TREE, 'archive': identity(archive),
              'manifest': identity(manifest_bytes), 'original_archive_members': len(files),
              'complete_qualification': identity(report_bytes), 'exact_original_campaign_reports': embedded,
              'canonical_source_blobs': 522, 'git_path_tree_rechecked': git_verified,
              'producer_before_after_rows': 103, 'original_steps_exit_zero': 4,
              'authoritative_terminal_succeeded': True,
              'original_elapsed_seconds': elapsed, 'native_objects': 99, 'assembly_call_sites': 29,
              'original_actual_guest_boots': 42, 'new_compiler_invocations': 0,
              'new_native_entries': 0, 'new_guest_boots': 0,
              'archived_subject_code_executed': False, 'complete_runtime_matrix_qualified': False,
              'full_hia_rewrite_complete': False, 'full_linux_acceptance': 'HOLD'}
    output = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    if args.output:
        args.output.write_bytes(output)
    print(output.decode(), end='')


if __name__ == '__main__':
    main()
