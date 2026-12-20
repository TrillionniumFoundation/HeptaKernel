#!/usr/bin/env python3
"""Authenticate this source checkpoint without executing a compiler or native subject."""
from pathlib import Path
import hashlib
import json
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Source verification requires assertions')
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = 'abb9aba42939795edef1c40ddd8d0313c665e1d6'
TREE = '04f4bcfab99211da630dbd4eb64d726454035c21'
NEW = {'tests/disk_init_import_start_model.py',
       'tests/test_disk_init_import_start.py',
       'tests/fixtures/disk_init_import_start_double.c'}


def check(path, row):
    assert path.is_file() and not path.is_symlink()
    raw = path.read_bytes()
    assert len(raw) == row['bytes']
    assert hashlib.sha256(raw).hexdigest() == row['sha256']
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == row['git_blob']


def main():
    manifest = json.loads((HERE / 'manifest.json').read_bytes())
    assert manifest['schema'] == 'heptakernel.import-start-host-source-checkpoint-files.v1'
    assert manifest['base_source_commit'] == BASE and manifest['base_source_tree'] == TREE
    assert len(manifest['files']) == manifest['file_count'] == 7
    for name, row in manifest['files'].items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        check(ROOT / name, row)
    report = json.loads((HERE / 'source-preflight.json').read_bytes())
    assert report['schema'] == 'heptakernel.import-start-host-source-preflight.v1'
    assert report['status'] == 'PASS_SOURCE_ONLY'
    assert report['base_source_commit'] == BASE and report['base_source_tree'] == TREE
    assert report['source_mode'] == 'exact-base-Git-blobs-plus-three-unpublished-host-files'
    assert set(report['new_source_paths']) == NEW
    assert len(report['source_inputs']) == report['host_source_files'] == 192
    assert report['native_source_files'] == 186 and report['native_source_binding_pass'] is True
    for name, row in report['source_inputs'].items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        check(ROOT / name, row)
        assert row['source_commit'] == ('UNPUBLISHED_HOST_DRAFT' if name in NEW else BASE)
    assert report['case_categories'] == dict(boundary=40, carry=64, **{
        'preserved-byte':496, 'random':24, 'shape':24, 'busy':34, 'request':123, 'disk-refusal':4})
    assert sum(report['case_categories'].values()) == report['ordinary_cases_per_geometry'] == 809
    assert report['geometries'] == 3 and report['ordinary_root_reuse_calls'] == 24
    assert report['planned_ordinary_calls'] == 3 * 809 + 24 == 2451
    assert report['planned_controlled_calls'] == 124
    assert report['planned_protected_returns'] == 24 and report['planned_expected_faults'] == 1
    assert report['planned_subject_attempts'] == 2451 + 124 + 24 + 1 == 2600
    assert report['planned_subject_returns'] == 2599 and report['planned_high_word_prepare_refusals'] == 40
    assert report['new_native_entries'] == report['new_guest_boots'] == report['subject_object_compiles'] == 0
    assert report['actual_native_graph'] == report['actual_host_campaign'] == 'PENDING'
    assert report['full_linux_acceptance'] == 'HOLD'
    syntax = json.loads((HERE / 'c-syntax.json').read_bytes())
    assert syntax['status'] == 'PASS_SYNTAX_ONLY' and syntax['exit_code'] == 0
    assert syntax['stdout_hex'] == syntax['stderr_hex'] == ''
    assert syntax['fixture_sha256'] == report['source_inputs']['tests/fixtures/disk_init_import_start_double.c']['sha256']
    assert syntax['object_files_emitted'] == syntax['subject_native_entries'] == syntax['guest_boots'] == 0
    assert '-fsyntax-only' in syntax['command']
    print(json.dumps(dict(status='PASS_SOURCE_ONLY', native_source_files=186,
        host_source_files=192, source_checkpoint_files=8, planned_attempts=2600,
        actual_native_entries=0, actual_guest_boots=0, consumer_native_gate='PENDING',
        actual_host_campaign='PENDING', full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()
