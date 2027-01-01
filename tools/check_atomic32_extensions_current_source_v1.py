#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind current atomic32 extension sources to the complete retained r2 campaign.

The default mode reads sources and the pinned archive member index. The optional
archive mode also streams every original capsule payload through its published
checker. Neither mode loads a subject or executes a compiler or guest.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 current-source binding requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
CAPSULE = ROOT / 'validation/native-linux-atomic32-extensions-v1-20270101'
ARCHIVE_SHA256 = '7c6230e1cbd575e3e03dad21b466d014e793ebdb6d8035be6ccb0644e82f0e08'
MANIFEST_SHA256 = '28d553acc586ceace4f7331cde2ce85dc743e5fc9267ada78c31d75f2994c5b0'
CHECKER_SHA256 = '2641716783aff00734f8131d014f7ca2e8ded528a9df62f60869923c121ddaf8'
PREFIX = 'campaign/source-r2/'
HISTORICAL_CHECKER = 'validation/native-linux-atomic32-extensions-v1-20270101/check-evidence.py'


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def regular(path):
    path = Path(path)
    assert path.is_file() and not path.is_symlink(), str(path)
    assert path.resolve().is_relative_to(ROOT), str(path)
    return path.read_bytes()


def check(verify_archive=False):
    manifest_path = CAPSULE / 'archive-manifest.json'
    manifest_raw = regular(manifest_path)
    assert identity(manifest_raw)['sha256'] == MANIFEST_SHA256
    manifest = json.loads(manifest_raw)
    assert manifest['schema'] == 'heptakernel.atomic32-extensions-capsule.v1'
    assert manifest['archive']['sha256'] == ARCHIVE_SHA256
    assert manifest['archive']['bytes'] == 32213624
    index = manifest['member_index']
    assert Path(index['file']).name == index['file']
    compressed = regular(CAPSULE / index['file'])
    assert identity(compressed) == {key: index[key] for key in ('bytes', 'sha256')}
    raw = gzip.decompress(compressed)
    assert identity(raw) == index['uncompressed']
    members = json.loads(raw)
    assert len(members) == manifest['member_count'] == 24003
    names = [row['member'] for row in members]
    assert len(set(names)) == len(names)
    rows = []
    historical_checker = None
    for member in members:
        name = member['member']
        if not name.startswith(PREFIX):
            continue
        relative = PurePosixPath(name.removeprefix(PREFIX))
        assert not relative.is_absolute() and '..' not in relative.parts
        if str(relative) == HISTORICAL_CHECKER:
            historical_checker = member
            continue
        current = regular(ROOT / relative)
        assert identity(current) == {key: member[key] for key in ('bytes', 'sha256')}, str(relative)
        rows.append(dict(path=str(relative), **identity(current)))
    assert len(rows) == 24 and historical_checker is not None
    assert {'src/linux_atomic32_derived_v1.hepta',
            'src/linux_atomic32_conditional_v1.hepta',
            'tests/test_linux_atomic32_extensions_v1.py',
            'tests/test_linux_atomic32_extensions_saved_v1.py',
            'tests/linux_atomic32_extensions_native_transport_v1.c'} <= {r['path'] for r in rows}
    checker_path = CAPSULE / 'check-evidence.py'
    checker = identity(regular(checker_path))
    assert checker['sha256'] == CHECKER_SHA256
    recorded = json.loads(regular(CAPSULE / 'archive-check.json'))
    assert recorded['status'] == 'PASS' and recorded['checker'] == checker
    assert recorded['all_member_payloads_and_modes_verified'] is True
    assert recorded['revision_specific_immutable_source_closures_verified'] is True
    result = dict(schema='heptakernel.atomic32-extensions-current-source.v1',
        status='SOURCE_BINDING_PASS',
        archive_sha256=ARCHIVE_SHA256,
        source_files=sorted(rows, key=lambda row: row['path']),
        source_file_count=len(rows),
        published_checker=checker,
        archived_prepublication_checker=dict(bytes=historical_checker['bytes'],
                                            sha256=historical_checker['sha256']),
        archive_payloads_rechecked=False,
        new_native_subject_calls=0, new_reference_calls=0,
        new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
        new_guest_executions=0, default_runtime_adopted=False,
        full_linux_acceptance='HOLD')
    if verify_archive:
        spec = importlib.util.spec_from_file_location('atomic32_retained_capsule_checker', checker_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        checked = module.check(manifest_path, CAPSULE / 'raw-evidence.tar.xz')
        assert checked['status'] == 'PASS' and checked['checker'] == checker
        result['archive_payloads_rechecked'] = True
        result['archive_check'] = checked
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-archive', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.output:
        assert not args.output.exists(), str(args.output)
    result = check(args.verify_archive)
    raw = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x') as stream:
            stream.write(raw)
    print(raw, end='')


if __name__ == '__main__':
    main()
