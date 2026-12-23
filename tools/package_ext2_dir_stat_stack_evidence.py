#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain original stack/host/replay bytes without rewriting their identities."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import stat
import tarfile
from pathlib import Path


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('graph', 'host', 'saved', 'source', 'failed', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    reports = {key: getattr(args, key).resolve() for key in ('graph', 'host', 'saved', 'source', 'failed')}
    values = {key: json.loads(path.read_bytes()) for key, path in reports.items()}
    graph, host, saved = (values[key] for key in ('graph', 'host', 'saved'))
    assert graph['status'] == 'COMPILED' and graph['stack']['status'] == 'PASS'
    assert graph['actual_hia_compiler_processes'] == 13 and graph['actual_native_gate_calls'] == 1
    assert host['status'] == 'PASS' and host['mode'] == 'native'
    assert host['calls']['attempted'] == host['calls']['returned'] == 509
    assert saved['status'] == 'PASS' and saved['mode'] == 'saved'
    assert saved['calls']['attempted'] == saved['calls']['returned'] == saved['new_library_loads'] == 0
    assert saved['replay']['original_returns'] == 509
    assert values['source']['status'] == 'PASS' and values['source']['mode'] == 'source-only'
    assert values['failed']['status'] == 'FAIL' and values['failed']['calls']['attempted'] == 0
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    entries = {}

    def add(name, path, expected=None):
        path = Path(path)
        assert path.is_absolute() and not path.is_symlink() and path.is_file(), str(path)
        assert name and not name.startswith('/') and '..' not in Path(name).parts and name not in entries
        raw = path.read_bytes()
        row = {'original_path': str(path), 'bytes': len(raw), 'sha256': sha(raw),
               'mode': stat.S_IMODE(path.stat().st_mode)}
        if expected is not None:
            assert row['bytes'] == expected['bytes'] and row['sha256'] == expected['sha256'], str(path)
        entries[name] = row

    for label, report in reports.items():
        for path in sorted(report.parent.rglob('*')):
            if path.is_dir():
                continue
            add('runs/' + label + '/' + path.relative_to(report.parent).as_posix(), path)
    aliases = {}
    for report in values.values():
        for name, row in report.get('source_inputs', {}).items():
            original = row['path']
            if original in aliases:
                assert aliases[original]['sha256'] == row['sha256']
            else:
                member = 'original-source/%05d/' % len(aliases) + name
                add(member, Path(original), row)
                aliases[original] = {'member': member, 'sha256': row['sha256']}
    for label, compiler in graph['compilers'].items():
        directory = Path(compiler['path']).parent
        for path in sorted(directory.rglob('*')):
            if path.is_dir():
                continue
            add('qualified-tools/' + label + '/' + path.relative_to(directory).as_posix(), path)
    # A fresh reproduction may use different paths; saved records are never edited.
    manifest = {'schema': 'heptakernel.dirfd-stat-stack-evidence.v1',
                'scope': 'original source, graph, host, saved, failed setup and qualified compiler files',
                'reports': {name: str(path) for name, path in reports.items()},
                'original_source_aliases': aliases, 'members': entries,
                'new_execution_by_packager': 0,
                'runtime_dependencies': 'Python and the original recorded system binutils remain external.'}
    raw_manifest = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    (output / 'manifest.json').write_bytes(raw_manifest)
    archive = output / 'raw-evidence.tar.xz'
    with tarfile.open(archive, 'x:xz', preset=3) as target:
        info = tarfile.TarInfo('manifest.json')
        info.size, info.mode = len(raw_manifest), 0o644
        target.addfile(info, io.BytesIO(raw_manifest))
        for name, row in entries.items():
            path = Path(row['original_path'])
            assert sha(path.read_bytes()) == row['sha256'], str(path)
            target.add(path, arcname=name, recursive=False)
    checked = set()
    with tarfile.open(archive, 'r:xz') as source:
        for item in source:
            assert item.isfile() and item.name not in checked
            checked.add(item.name)
            raw = source.extractfile(item).read()
            if item.name == 'manifest.json':
                assert raw == raw_manifest
            else:
                row = entries[item.name]
                assert len(raw) == item.size == row['bytes'] and item.mode == row['mode']
                assert sha(raw) == row['sha256']
                assert raw == Path(row['original_path']).read_bytes()
    assert checked == set(entries) | {'manifest.json'}
    archive_raw = archive.read_bytes()
    receipt = {'schema': 'heptakernel.dirfd-stat-stack-evidence-receipt.v1', 'status': 'PASS',
               'archive': {'name': archive.name, 'bytes': len(archive_raw), 'sha256': sha(archive_raw)},
               'payload_files': len(entries), 'payload_bytes': sum(r['bytes'] for r in entries.values()),
               'original_graph_compiler_processes': 13, 'original_graph_gate_calls': 1,
               'host_calls': 509, 'saved_observations': 509, 'saved_new_subject_calls': 0,
               'required_stack_bytes': graph['stack']['required_stack_bytes'],
               'stack_exports': {name: row['required_stack_bytes'] for name, row in graph['stack']['exports'].items()},
               'new_guest_boots': 0, 'new_privileged_operations': 0,
               'complete_member_readback': True, 'original_reports_rewritten': False,
               'default_runtime_adopted': False, 'full_linux_acceptance': 'HOLD'}
    (output / 'receipt.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    for label, path in reports.items():
        (output / (label + '-report.json')).write_bytes(path.read_bytes())
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
