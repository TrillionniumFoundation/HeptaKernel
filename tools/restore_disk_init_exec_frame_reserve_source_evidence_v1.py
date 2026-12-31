#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore complete six-frame source/data evidence without executing a subject."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'validation/exec-frame-reserve-source-v1-20261231'
SCHEMA = 'heptakernel.disk-init-exec-frame-reserve-source-capsule.v1'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key: '+key)
        result[key] = value
    return result


def relative_name(value):
    if not isinstance(value, str) or not value or '\\' in value:
        raise ValueError('invalid member name')
    parsed = PurePosixPath(value)
    if parsed.is_absolute() or value != parsed.as_posix() or any(p in ('', '.', '..') for p in parsed.parts):
        raise ValueError('unsafe member name: '+value)
    return value


def restore(archive, manifest, output):
    document = json.loads(manifest.read_text(), object_pairs_hook=no_duplicate_keys)
    if document.get('schema') != SCHEMA:
        raise ValueError('capsule schema mismatch')
    archive_bytes = archive.read_bytes()
    if len(archive_bytes) != document['archive']['bytes'] or digest(archive_bytes) != document['archive']['sha256']:
        raise ValueError('compressed archive identity mismatch')
    indexed = {}
    for row in document['members']:
        name = relative_name(row['path'])
        if name in indexed or row['kind'] != 'file' or row['mode'] not in (0o600, 0o644, 0o755):
            raise ValueError('invalid or duplicate manifest member: '+name)
        if not isinstance(row['bytes'], int) or row['bytes'] < 0:
            raise ValueError('invalid member size')
        indexed[name] = row
    if len(indexed) != document['member_count'] or sum(r['bytes'] for r in indexed.values()) != document['uncompressed_file_bytes']:
        raise ValueError('manifest totals mismatch')
    names = set()
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r:xz') as handle:
        for member in handle:
            name = relative_name(member.name)
            if name not in indexed or name in names or not member.isfile():
                raise ValueError('extra, duplicate, or nonregular tar member: '+name)
            row = indexed[name]
            if member.mode != row['mode'] or member.size != row['bytes']:
                raise ValueError('tar metadata mismatch: '+name)
            raw = handle.extractfile(member).read()
            if len(raw) != row['bytes'] or digest(raw) != row['sha256']:
                raise ValueError('member identity mismatch: '+name)
            names.add(name)
    if names != set(indexed):
        raise ValueError('missing tar members')
    output.mkdir(parents=True, exist_ok=False)
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r:xz') as handle:
        for member in handle:
            destination = output.joinpath(*PurePosixPath(member.name).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open('xb') as stream:
                stream.write(handle.extractfile(member).read())
            destination.chmod(indexed[member.name]['mode'])
    actual = sorted(p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file())
    if actual != sorted(indexed):
        raise ValueError('restored member set mismatch')
    for name, row in indexed.items():
        path = output / name
        metadata = path.lstat()
        raw = path.read_bytes()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != row['mode']:
            raise ValueError('restored mode mismatch: '+name)
        if len(raw) != row['bytes'] or digest(raw) != row['sha256']:
            raise ValueError('restored bytes mismatch: '+name)
    result = dict(schema='heptakernel.disk-init-exec-frame-reserve-source-restore.v1',
                  status='PASS', complete_member_readback=True,
                  archive_sha256=digest(archive_bytes), manifest_sha256=digest(manifest.read_bytes()),
                  member_count=len(indexed), uncompressed_file_bytes=document['uncompressed_file_bytes'],
                  new_native_subject_executions=0, new_guest_executions=0,
                  output=str(output), members=[dict(path=name, **{k: row[k] for k in ('bytes','sha256','mode')})
                                             for name,row in sorted(indexed.items())])
    (output/'restore-readback.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,default=BASE/'evidence.tar.xz')
    parser.add_argument('--manifest',type=Path,default=BASE/'manifest.json')
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    result = restore(args.archive.resolve(),args.manifest.resolve(),args.output.absolute())
    print(json.dumps({k:v for k,v in result.items() if k!='members'},sort_keys=True))


if __name__ == '__main__':
    main()
