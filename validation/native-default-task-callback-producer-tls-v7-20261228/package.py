#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal and byte-verify the retained callback-producer attempts; run explicitly."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
ATTEMPTS = {
    'preflight': Path('/tmp/hk34130-producer7-preflight'),
    'r1/native': Path('/tmp/hk34130-producer7-native-r1'),
    'r1/host': Path('/tmp/hk34130-producer7-host-r1'),
    'r2/native': Path('/tmp/hk34130-producer7-native-r2'),
    'r2/host': Path('/tmp/hk34130-producer7-host-r2'),
    'r3/native': Path('/tmp/hk34130-producer7-native-r3'),
    'r3/host': Path('/tmp/hk34130-producer7-host-r3'),
}
TOOLCHAINS = ROOT.parent / 'toolchain13/profiles'
sha = lambda data: hashlib.sha256(data).hexdigest()


def read(path):
    path = Path(path)
    before = path.stat(follow_symlinks=False)
    assert stat.S_ISREG(before.st_mode), path
    data = path.read_bytes()
    after = path.stat(follow_symlinks=False)
    assert (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), path
    assert len(data) == before.st_size
    return data, stat.S_IMODE(before.st_mode)


def selection():
    paths = {}
    for label, directory in ATTEMPTS.items():
        for path in sorted(directory.rglob('*')):
            if path.is_file(): paths['attempts/' + label + '/' + str(path.relative_to(directory))] = path
    native = json.loads((ATTEMPTS['r3/native'] / 'report.json').read_bytes())
    for name in native['source_inputs']:
        paths['current-source/' + name] = ROOT / name
    for name in ('docs/native-default-task-callback-producer-tls-v7.md',):
        paths['current-source/' + name] = ROOT / name
    for path in sorted((TOOLCHAINS / 'disjoint').rglob('*')):
        if path.is_file(): paths['dependencies/disjoint/' + str(path.relative_to(TOOLCHAINS / 'disjoint'))] = path
    paths['dependencies/core/native-compiler-rebuilt-2'] = TOOLCHAINS / 'core/native-compiler-rebuilt-2'
    decoder = Path(native['stack']['decoder']['path'])
    paths['dependencies/tools/' + decoder.name] = decoder
    for name in ('package.py', 'README.md', 'summary.json'):
        paths['publication/' + name] = HERE / name
    assert len(paths) == len(set(paths))
    return paths


def build():
    archive = HERE / 'raw-records.tar.xz'
    manifest = HERE / 'manifest.json'
    assert not archive.exists() and not manifest.exists()
    paths = selection()
    rows = {}
    with tarfile.open(archive, mode='w:xz', preset=6) as out:
        for name, path in sorted(paths.items()):
            data, mode = read(path)
            assert not name.startswith('/') and '..' not in Path(name).parts
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = mode
            info.uid = info.gid = 0; info.uname = info.gname = ''; info.mtime = 0
            out.addfile(info, io.BytesIO(data))
            rows[name] = dict(original_path=str(path.resolve()), bytes=len(data), mode=mode, sha256=sha(data))
    raw, mode = read(archive)
    value = dict(schema='heptakernel.callback-producer-tls-v7-capsule.v1',
                 archive=dict(path=archive.name, bytes=len(raw), sha256=sha(raw)),
                 member_count=len(rows), payload_bytes=sum(r['bytes'] for r in rows.values()),
                 final_attempt='r3', members=rows)
    manifest.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    verify(compare_originals=True)


def verify(compare_originals=False):
    value = json.loads((HERE / 'manifest.json').read_bytes())
    archive = HERE / value['archive']['path']; raw, mode = read(archive)
    assert len(raw) == value['archive']['bytes'] and sha(raw) == value['archive']['sha256']
    seen, total = set(), 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as stream:
        for item in stream:
            assert item.isreg() and item.name not in seen and item.name in value['members']
            expected = value['members'][item.name]; data = stream.extractfile(item).read()
            assert (item.size, item.mode, len(data), sha(data)) == (
                expected['bytes'], expected['mode'], expected['bytes'], expected['sha256'])
            if compare_originals:
                original, mode = read(Path(expected['original_path']))
                assert (data, item.mode) == (original, mode), item.name
            seen.add(item.name); total += len(data)
    assert seen == set(value['members']) and len(seen) == value['member_count']
    assert total == value['payload_bytes']
    print(json.dumps(dict(status='PASS', archive=value['archive'], members=len(seen), payload_bytes=total,
                         compared_original_files=compare_originals, new_subject_calls=0, new_compiler_invocations=0,
                         new_guest_executions=0), sort_keys=True))


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--build', action='store_true'); p.add_argument('--compare-originals', action='store_true')
    a = p.parse_args()
    if a.build: build()
    else: verify(a.compare_originals)


if __name__ == '__main__': main()
