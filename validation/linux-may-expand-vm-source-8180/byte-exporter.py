#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve existing files as bytes; this exporter executes no subject/toolchain.

The specification selects already-created files, exact required identities and
repository destinations. It cannot run a compiler, linker, interpreter, ELF or
guest. Original JSON is copied without parsing or serializing it. The generated
custody metadata is new and does not stand in for the preserved original files.
"""
from pathlib import Path, PurePosixPath
import argparse
import base64
import gzip
import hashlib
import io
import json
import tarfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def regular(path):
    require(path.is_file() and not path.is_symlink(), 'not a regular file: ' + str(path))
    return path.read_bytes()


def repo_path(name):
    p = PurePosixPath(name)
    require(name and not p.is_absolute() and '..' not in p.parts and '\\' not in name,
            'unsafe repository path')
    return name


def serialize(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(raw)
    path.chmod(0o600)
    require(path.read_bytes() == raw, 'saved bytes changed: ' + str(path))


def entry(path, name):
    ident = identity(regular(path))
    return {'path': repo_path(name), 'local_path': str(path.resolve()),
            'mode': '100644', 'type': 'blob', 'sha': ident['git_blob'],
            'sha256': ident['sha256'], 'bytes': ident['bytes']}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--spec', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    spec_raw = regular(args.spec)
    spec = json.loads(spec_raw)
    require(not args.output.exists(), 'output must be new')
    args.output.mkdir(parents=True)
    prefix = repo_path(spec['repository_prefix'])
    rows, unique = [], {}
    for item in spec['bundle_files']:
        path = Path(item['local_path'])
        raw = regular(path)
        ident = identity(raw)
        for key, value in item.get('required_identity', {}).items():
            require(ident[key] == value, 'fixed input changed: ' + str(path))
        name = 'raw/' + ident['sha256']
        if name in unique:
            require(regular(unique[name]) == raw, 'digest collision')
        else:
            unique[name] = path
        rows.append({'original_path': str(path.resolve()), 'logical_path': item['logical_path'],
                     'original_mode': oct(path.stat().st_mode & 0o777),
                     'archive_member': name, **ident})
    require(len({r['logical_path'] for r in rows}) == len(rows), 'duplicate logical path')
    custody = {'schema': 'heptakernel.offline-byte-custody.v1', 'spec': identity(spec_raw),
               'original_files': rows, 'original_json_reserialized': False,
               'compiler_calls': 0, 'linker_calls': 0, 'subject_entries': 0,
               'provider_entries': 0, 'library_loads': 0, 'guest_executions': 0}
    custody_raw = serialize(custody)
    archive = args.output / 'originals.tar.gz'
    with archive.open('xb') as target:
        with gzip.GzipFile(fileobj=target, mode='wb', filename='', mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode='w|', format=tarfile.USTAR_FORMAT) as tar:
                for name, path in sorted(unique.items()):
                    raw = regular(path)
                    require('raw/' + identity(raw)['sha256'] == name, 'input changed during export')
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = len(raw), 0o600, 0
                    tar.addfile(info, io.BytesIO(raw))
                info = tarfile.TarInfo('custody.json')
                info.size, info.mode, info.mtime = len(custody_raw), 0o600, 0
                tar.addfile(info, io.BytesIO(custody_raw))
    archive.chmod(0o600)
    archive_raw = regular(archive)
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode='r:gz') as tar:
        members = tar.getmembers()
        require(len(members) == len(unique) + 1 and all(m.isfile() for m in members),
                'archive member inventory differs')
        require(tar.extractfile('custody.json').read() == custody_raw, 'custody changed')
        for row in rows:
            raw = tar.extractfile(row['archive_member']).read()
            require(raw == regular(Path(row['original_path'])), 'archive file differs')
            require(identity(raw) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')},
                    'archive identity differs')
    parts, chunk_size = [], 384 * 1024
    for i, offset in enumerate(range(0, len(archive_raw), chunk_size)):
        raw = archive_raw[offset:offset + chunk_size]
        name = 'parts/originals.tar.gz.part-' + str(i).zfill(4) + '.b64'
        path = args.output / name
        save(path, base64.b64encode(raw) + b'\n')
        parts.append({**entry(path, prefix + '/' + name), 'raw_offset': offset,
                      'raw_chunk': identity(raw), 'encoding': 'base64 with final LF'})
    require(b''.join(base64.b64decode(regular(Path(p['local_path']))) for p in parts) == archive_raw,
            'transport readback differs')
    archive_manifest = {'schema': 'heptakernel.offline-original-archive.v1', 'status': 'PASS',
                        'archive': identity(archive_raw), 'archive_members': len(unique) + 1,
                        'original_file_count': len(rows), 'files': rows, 'parts': parts,
                        'custody': identity(custody_raw), 'original_json_reserialized': False,
                        'all_archive_members_compared_full_bytes': True,
                        'all_original_files_reread': True,
                        'restore': 'Sort parts by raw_offset; decode each base64 file; concatenate; verify archive identity; read the regular tar members and custody.json. Copy raw JSON without serializing it.'}
    mp = args.output / 'archive-manifest.json'
    save(mp, serialize(archive_manifest))
    entries = [entry(Path(i['local_path']), i['path']) for i in spec['repository_files']]
    entries += [{k: p[k] for k in ('path', 'local_path', 'mode', 'type', 'sha', 'sha256', 'bytes')}
                for p in parts]
    entries.append(entry(mp, prefix + '/archive-manifest.json'))
    entries.append(entry(args.spec, prefix + '/export-specification.json'))
    require(len({e['path'] for e in entries}) == len(entries), 'duplicate repository path')
    manifest = {'schema': 'heptakernel.offline-component-delivery.v1', 'status': 'LOCAL_BYTES_VERIFIED',
                'manifest_repository_path': prefix + '/delivery-manifest.json',
                'entries': entries, 'archive': identity(archive_raw),
                'archive_members': len(unique) + 1, 'original_file_count': len(rows),
                'claims': spec['claims'], 'exporter_execution': custody | {'original_files': len(rows)}}
    save(args.output / 'delivery-manifest.json', serialize(manifest))
    print(json.dumps({'status': 'PASS', 'manifest': identity(regular(args.output / 'delivery-manifest.json')),
                      'entries_plus_manifest': len(entries) + 1, 'original_files': len(rows),
                      'archive': identity(archive_raw), 'archive_members': len(unique) + 1,
                      'export_subject_entries': 0}))


if __name__ == '__main__':
    main()
