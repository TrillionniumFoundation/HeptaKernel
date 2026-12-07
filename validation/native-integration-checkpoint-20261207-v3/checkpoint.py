#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check only exact published Git inputs plus a progress-only ledger override."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

BASE = '3cb9859b9a576dd2a44244b4ce8167988db90453'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', type=Path, required=True)
    ap.add_argument('--manifest', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    root, out = args.root.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)

    def git(*parts, **kw):
        return subprocess.check_output(['git', '-C', str(root), *parts], **kw)

    current_bytes = args.manifest.read_bytes()
    current = json.loads(current_bytes)
    baseline = json.loads(git('show', BASE + ':compatibility/coverage.json'))
    for key in ('schema', 'scope', 'baseline', 'full_rewrite_complete', 'inventory_complete', 'completion_rule', 'source_family_obligations'):
        assert current[key] == baseline[key], key
    assert [(g['id'], g['status']) for g in current['gates']] == [(g['id'], g['status']) for g in baseline['gates']]
    for a, b in zip(current['x86_64_syscall_table'], baseline['x86_64_syscall_table']):
        ignored = {'implementation_paths', 'evidence', 'verified_subset'}
        assert {k: v for k, v in a.items() if k not in ignored} == {k: v for k, v in b.items() if k not in ignored}
    assert len(current['x86_64_syscall_table']) == len(baseline['x86_64_syscall_table']) == 422
    tree = {}
    for raw in git('ls-tree', '-r', '-z', BASE).split(b'\0'):
        if not raw:
            continue
        meta, path = raw.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        tree[path.decode()] = (mode, kind, oid)
    selected = {p for p in tree if p.startswith(('src/', 'arch/'))}
    selected |= {'tools/check_closure.py', 'tests/test_closure.py'}

    def collect(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == 'implementation_paths':
                    selected.update(value)
                elif key in ('evidence', 'baseline_evidence'):
                    values = value if isinstance(value, list) else [value]
                    selected.update(v if isinstance(v, str) else v['path'] for v in values)
                else:
                    collect(value)
        elif isinstance(node, list):
            for child in node:
                collect(child)

    collect(current)
    selected.discard('compatibility/coverage.json')
    assert selected <= set(tree), sorted(selected - set(tree))
    assert all(tree[p][1] == 'blob' for p in selected)
    ordered = sorted(selected)
    stream = subprocess.run(['git', '-C', str(root), 'cat-file', '--batch'],
                            input=('\n'.join(tree[p][2] for p in ordered) + '\n').encode(),
                            capture_output=True, check=True).stdout
    records, offset = [], 0
    with tempfile.TemporaryDirectory(prefix='published-closure-3cb9859-', dir=str(root.parent)) as name:
        snapshot = Path(name)
        for path in ordered:
            end = stream.index(b'\n', offset)
            oid, kind, size = stream[offset:end].decode().split()
            length = int(size)
            raw = stream[end + 1:end + 1 + length]
            assert kind == 'blob' and oid == tree[path][2]
            assert hashlib.sha1(b'blob ' + str(length).encode() + b'\0' + raw).hexdigest() == oid
            assert stream[end + 1 + length] == 10
            offset = end + 2 + length
            target = snapshot / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            records.append({'path': path, 'origin': 'git', 'git_oid': oid, 'mode': tree[path][0], 'bytes': length, 'sha256': sha(raw)})
        assert offset == len(stream)
        target = snapshot / 'compatibility/coverage.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(current_bytes)
        records.append({'path': 'compatibility/coverage.json', 'origin': 'progress-only-override', 'git_oid': None,
                        'bytes': len(current_bytes), 'sha256': sha(current_bytes)})
        command = ['python3', '-B', str(snapshot / 'tools/check_closure.py'), '--root', str(snapshot), '--manifest', str(target)]
        checked = subprocess.run(command, capture_output=True, text=True)
        assert checked.returncode == 2 and not checked.stderr, (checked.returncode, checked.stderr)
        closure = json.loads(checked.stdout)
        assert closure['status'] == 'HOLD'
        regression_command = ['python3', '-B', str(snapshot / 'tests/test_closure.py')]
        tested = subprocess.run(regression_command, capture_output=True, text=True)
        assert tested.returncode == 0 and not tested.stderr
        negative = json.loads(tested.stdout)
        assert negative['malformed_manifests_rejected'] == 12 and negative['false_completion_claims_held'] == 1
    manifest_bytes = (json.dumps(records, indent=2, sort_keys=True) + '\n').encode()
    (out / 'snapshot-files.json').write_bytes(manifest_bytes)
    (out / 'closure-report.json').write_text(json.dumps(closure, indent=2, sort_keys=True) + '\n')
    (out / 'negative-controls.json').write_text(json.dumps(negative, indent=2, sort_keys=True) + '\n')
    receipt = {'schema': 'heptakernel.native-integration-checkpoint.v3', 'status': 'HOLD',
               'source_commit': BASE, 'source_tree': git('rev-parse', BASE + '^{tree}', text=True).strip(),
               'updated_manifest_sha256': sha(current_bytes), 'snapshot_files': len(records),
               'published_git_files': len(ordered), 'progress_only_overrides': 1,
               'snapshot_bytes': sum(r['bytes'] for r in records), 'snapshot_manifest_sha256': sha(manifest_bytes),
               'gate_statuses_unchanged': True, 'all_422_syscall_statuses_unchanged': True,
               'source_family_obligations_unchanged': True, 'full_completion_flags_unchanged': True,
               'command': command, 'exit_code': checked.returncode, 'closure_regression_command': regression_command,
               'closure_regression_exit_code': tested.returncode, 'malformed_manifests_rejected': 12,
               'false_completion_claims_held': 1, 'additional_native_or_vm_execution_credit': 0,
               'remote_ci_passing_claim': False, 'temporary_snapshot_removed': True,
               'closure_sha256': sha((out / 'closure-report.json').read_bytes()),
               'checkpoint_script_sha256': sha(Path(__file__).read_bytes())}
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'receipt': receipt, 'closure': closure}, sort_keys=True))


if __name__ == '__main__':
    main()
