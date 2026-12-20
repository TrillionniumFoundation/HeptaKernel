#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read every archived byte and verify the complete declared R2/C1 evidence scope.

This program never extracts archive members, imports archived Python modules,
launches a guest, compiles a subject, or executes an archived binary. It only
parses JSON and TAR metadata and hashes the original stored bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Archive validation requires Python assertions')

ARCHIVE_BYTES = 11351692
ARCHIVE_SHA256 = '8602e957722a5088bdec362be5b9633bbfa0be77b73d49212b7290098d3fb6f6'
INVENTORY_SHA256 = '1ee891179f4d7b84d1ea252d498df4c0fcd35f69d7b9fba81f07673fe54941ce'
MANIFEST_SHA256 = 'd129abfb3e0378afbc37e1c7134025c8cf0e6b2e846e40eb256ef09c9f1c4e09'
SOURCE_COMMIT = '76d5bff7ae9b88777f05f87364de033e93112ea8'
SOURCE_TREE = '83a0b66e1ae83e708b22f750502a4c7ff89d8654'


def identity(path):
    digest = hashlib.sha256()
    count = 0
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1048576), b''):
            digest.update(raw)
            count += len(raw)
    return dict(bytes=count, sha256=digest.hexdigest())


def verify(archive):
    archive_before = identity(archive)
    assert archive_before == dict(bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA256)
    selected = {
        'archive-manifest.json', 'evidence/complete-file-inventory.json',
        'r2/native101/report.json', 'r2/image101/report.json',
        'r2/run/failure.json', 'c1/run/failure.json',
        'r2/normal101/report.json', 'c1/normal101/report.json',
        'c1/normal101/metadata/report.json',
        'evidence/broker/r2/status.json', 'evidence/broker/c1/status.json',
    }
    documents = {}
    observed = {}
    with tarfile.open(archive, mode='r|xz') as bundle:
        for member in bundle:
            name = member.name
            assert name not in observed
            relative = PurePosixPath(name)
            assert not relative.is_absolute() and '..' not in relative.parts
            kind = 'file' if member.isfile() else 'directory' if member.isdir() else 'symlink' if member.issym() else None
            assert kind is not None, (name, member.type)
            row = dict(type=kind, mode=member.mode)
            if kind == 'file':
                digest = hashlib.sha256()
                count = 0
                parts = [] if name in selected else None
                with bundle.extractfile(member) as stream:
                    for raw in iter(lambda: stream.read(1048576), b''):
                        digest.update(raw)
                        count += len(raw)
                        if parts is not None:
                            parts.append(raw)
                assert count == member.size
                row.update(bytes=count, sha256=digest.hexdigest())
                if parts is not None:
                    documents[name] = json.loads(b''.join(parts))
            elif kind == 'symlink':
                row['target'] = member.linkname
            observed[name] = row
    assert set(documents) == selected
    assert observed['archive-manifest.json']['sha256'] == MANIFEST_SHA256
    assert observed['evidence/complete-file-inventory.json']['sha256'] == INVENTORY_SHA256
    manifest = documents['archive-manifest.json']
    inventory = documents['evidence/complete-file-inventory.json']
    assert manifest['schema'] == 'heptakernel.runtime101-complete-listed-prior-run-archive.v1'
    assert manifest['bundle_kind'] == 'complete-listed-run-roots-and-broker-evidence'
    assert manifest['complete_raw_archive_for_declared_roots'] is True
    assert manifest['source_commit'] == SOURCE_COMMIT and manifest['source_tree'] == SOURCE_TREE
    assert manifest['new_native_entries'] == manifest['new_guest_executions'] == 0
    assert manifest['original_guest_executions'] == dict(r2=0, c1=0)
    assert manifest['full_linux_acceptance'] == 'HOLD'
    assert inventory['status'] == 'PASS_COMPLETE_RETAINED_FILE_INVENTORY'
    entries = inventory['entries']
    capacity = inventory['capacity']
    assert manifest['scope'] == capacity['scope']
    assert capacity['source_commit'] == SOURCE_COMMIT and capacity['source_tree'] == SOURCE_TREE
    originals = {name: row for name, row in entries.items() if row['type'] == 'file'}
    assert len(originals) == capacity['files'] == manifest['original_files'] == 24179
    assert sum(row['bytes'] for row in originals.values()) == capacity['logical_bytes'] == manifest['original_logical_bytes'] == 1299041603
    assert capacity['allocated_unique_inode_bytes'] == manifest['original_allocated_unique_inode_bytes'] == 1355522048
    for name, wanted in entries.items():
        actual = observed[name]
        assert actual['type'] == wanted['type'] and actual['mode'] == wanted['mode'], name
        if actual['type'] == 'file':
            assert (actual['bytes'], actual['sha256']) == (wanted['bytes'], wanted['sha256']), name
        elif actual['type'] == 'symlink':
            assert actual['target'] == wanted['target'], name
    extras = manifest['additional_evidence_files']
    for name, wanted in extras.items():
        actual = observed[name]
        assert actual['type'] == 'file' and actual['mode'] == 0o444, name
        assert (actual['bytes'], actual['sha256']) == (wanted['bytes'], wanted['sha256']), name
    assert observed['archive-manifest.json']['mode'] == 0o444
    assert set(observed) == set(entries) | set(extras) | {'archive-manifest.json'}
    regular_files = sum(row['type'] == 'file' for row in observed.values())
    assert regular_files == 24192

    def archive_path(path, tag):
        base = PurePosixPath(capacity['scope'][tag]['base'])
        relative = PurePosixPath(path).relative_to(base)
        assert '..' not in relative.parts
        return tag + '/' + str(relative)

    def bound_identity(wanted, tag):
        name = archive_path(wanted['path'], tag)
        actual = observed[name]
        assert actual['type'] == 'file'
        assert (actual['bytes'], actual['sha256']) == (wanted['bytes'], wanted['sha256']), name
        return name

    native = documents['r2/native101/report.json']
    image = documents['r2/image101/report.json']
    assert native['linked_object_count'] == image['native_linked_object_count'] == 101
    assert image['schema'] == 'heptakernel.disk-init-import-start-runtime-build.v1'
    assert image['status'] == 'BUILT' and image['runtime_qualified'] is False
    assert image['native'] == native
    assert image['production_assembly_call_sites'] == len(image['native_call_binding']) == 33
    assert len(native['object_paths']) == len(native['object_sha256']) == 101
    for original, path, digest in zip(manifest['original_native_objects'], native['object_paths'], native['object_sha256'], strict=True):
        assert original['path'] == path and original['sha256'] == digest
        assert bound_identity(original, 'r2') == original['archive_path']
    for kind in ('linked', 'image'):
        original = manifest['original_final_images'][kind]
        assert {name: original[name] for name in ('path', 'bytes', 'sha256')} == image['executable'][kind]
        assert bound_identity(original, 'r2') == original['archive_path']
    stacks = {}
    for name in ('boot_stack_proof', 'fault_stack_proof', 'syscall_exit_stack_proof', 'callback_finish_stack_proof'):
        proof = image[name]
        assert proof['status'] == 'PASS'
        stacks[name] = hashlib.sha256(json.dumps(proof, sort_keys=True).encode()).hexdigest()

    execution_evidence = {}
    for tag in ('r2', 'c1'):
        terminal = documents['evidence/broker/' + tag + '/status.json']
        assert terminal['state'] == 'failed' and terminal['exit_code'] == 1
        assert terminal['timed_out'] is terminal['cancelled'] is False
        assert terminal['output_complete'] is terminal['output_durable'] is terminal['terminal_publication_confirmed'] is True
        for stream in ('stdout', 'stderr'):
            row = observed['evidence/broker/' + tag + '/process.' + stream]
            assert row['bytes'] == terminal['log_bytes'][stream]['seen'] == terminal['log_bytes'][stream]['stored']
            assert terminal['log_synced'][stream] is True and terminal['log_truncated'][stream] is False
        failure = documents[tag + '/run/failure.json']
        assert failure['status'] == 'FAIL'
        commands = failure['commands']
        assert commands and commands[-1]['name'] == 'normal101-guests' and commands[-1]['exit_code'] == 1
        assert all(row['exit_code'] == 0 for row in commands[:-1])
        completed_names = {row['name'] for row in commands[:-1]}
        assert {'native101-saved-verify', 'image101-saved-verify'} <= completed_names
        if tag == 'r2':
            assert {'native101-build', 'image101-build'} <= completed_names
        for command in commands:
            for stream in ('stdout', 'stderr'):
                bound_identity(command[stream], tag)
        guest = documents[tag + '/normal101/report.json']
        assert guest['status'] == 'FAIL' and guest['results'] == []
        assert guest['prerequisite_reports'] == {} and guest['changed_runtime_image_executions'] == 0
        assert guest['runtime_qualified'] is guest['full_runtime_matrix_qualified'] is False
        execution_evidence[tag] = dict(terminal_exit_code=terminal['exit_code'],
            completed_original_commands=[row['name'] for row in commands[:-1]],
            failed_original_command=commands[-1]['name'], guest_results=0,
            original_guest_report_sha256=observed[tag + '/normal101/report.json']['sha256'])
    metadata = documents['c1/normal101/metadata/report.json']
    assert metadata['status'] == 'FAIL' and metadata['error'] == 'AssertionError()'
    assert metadata['guest_executions'] == metadata['native_executions'] == metadata['changed_image_executions'] == 0
    assert metadata['runtime_qualified'] is metadata['complete_runtime_matrix_qualified'] is False
    assert 'rejected_controls' not in metadata and 'controls' not in metadata
    assert bound_identity(metadata['runtime_report'], 'r2') == 'r2/image101/report.json'
    assert identity(archive) == archive_before
    return dict(schema='heptakernel.runtime101-complete-prior-archive-zero-execution-readback.v1',
        status='PASS_COMPLETE_DECLARED_SCOPE_ARCHIVE_READBACK',
        archive=dict(path=str(archive), **archive_before), source_commit=SOURCE_COMMIT, source_tree=SOURCE_TREE,
        archive_manifest_sha256=MANIFEST_SHA256, complete_file_inventory_sha256=INVENTORY_SHA256,
        bundle_kind=manifest['bundle_kind'], complete_raw_archive_for_declared_roots=True,
        original_files=24179, original_logical_bytes=1299041603,
        original_allocated_unique_inode_bytes=1355522048,
        all_archived_regular_files_reread=regular_files, all_archived_file_hashes_equal=True,
        original_native_objects_verified=101, original_assembly_calls=33,
        original_four_stack_proof_sha256=stacks, original_execution_evidence=execution_evidence,
        original_failed_attempts_preserved=True, archive_bytes_unchanged=True,
        archive_members_extracted=0, archived_code_executed=False,
        new_native_entries=0, new_guest_executions=0, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    archive = args.archive.resolve(strict=True)
    output = args.output.resolve()
    assert output != archive and not output.exists()
    result = verify(archive)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
