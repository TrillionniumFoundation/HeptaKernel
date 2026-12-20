#!/usr/bin/env python3
"""Verify archived original bytes without executing any native code or compiler."""
from pathlib import Path
import argparse
import hashlib
import json
import lzma
import tarfile

EXPECTED_SOURCES = {
    'r1': ('abb9aba42939795edef1c40ddd8d0313c665e1d6', '04f4bcfab99211da630dbd4eb64d726454035c21', 186),
    'r2': ('554f4d422a6a73053266709e293ca5ebbd61c413', '5098166b0845df0cb99ec001dc7460f091f98b83', 192),
    'r3': ('504b3ec9ead0dab4409fd79b713c9d28b57a6758', 'c955a4c235b494cc62aa302c8ccfc5bf25e0d2d7', 192),
}


def digest_file(path):
    digest, count = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1048576), b''):
            digest.update(raw)
            count += len(raw)
    return count, digest.hexdigest()


def verify(directory, use_full=False, archive_path=None):
    assert __debug__, 'Assertions must be enabled'
    envelope = json.loads((directory/'download-receipt.json').read_bytes())
    manifest_path = directory/'transfer-manifest.json.xz'
    compressed = manifest_path.read_bytes()
    expected = envelope['transfer']['compressed_manifest']
    assert (len(compressed), hashlib.sha256(compressed).hexdigest()) == (expected['bytes'], expected['sha256'])
    raw = lzma.decompress(compressed)
    expected = envelope['transfer']['manifest']
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == (expected['bytes'], expected['sha256'])
    manifest = json.loads(raw)
    assert manifest['status'] == 'PASS' and manifest['original_file_count'] == 2633
    assert manifest['all_original_files_and_sources_unchanged'] is True
    assert manifest['all_archive_members_independently_reread'] is True
    assert manifest['r1_whole_job'] == manifest['r2_whole_job'] == 'FAILED'
    assert manifest['r3_whole_job'] == 'PASS'
    assert (manifest['r3_actual_subject_attempts'], manifest['r3_actual_subject_returns'], manifest['r3_expected_faults']) == (2600,2599,1)
    assert manifest['r2_partial_counters']['value'] == dict(attempted=732,returned=732,verified=731,records=2927,phase='STARTED')
    for label,(commit,tree,count) in EXPECTED_SOURCES.items():
        attempt = manifest['attempts'][label]
        assert attempt['source'] == commit and attempt['tree'] == tree and attempt['source_count'] == count
        assert len(manifest['source_maps'][label]) == count
    row = manifest['archives']['full'] if use_full else manifest['transfer_archive']
    path = archive_path or directory/('full-originals.tar.xz' if use_full else 'priority-with-reports.tar.xz')
    assert digest_file(path) == (row['bytes'], row['sha256'])
    names = set(row['member_names'])
    assert len(names) == row['members']
    if use_full:
        assert names == set(manifest['files'])
    else:
        omitted = manifest['omitted_from_transfer']
        assert set(omitted) == set(manifest['files'])-names
        assert all(omitted[name] == manifest['files'][name] for name in omitted)
        assert {'r2/host/report.json','r3/host/report.json','r2/host/journal.jsonl','r3/host/journal.jsonl'} <= names
        assert all('/host/' in name and value['bytes']>131072 and not name.endswith(('.json','.jsonl'))
                   for name,value in omitted.items())
    seen, source_counts, byte_count = set(), {key:0 for key in EXPECTED_SOURCES}, 0
    reports = {}
    report_names = {f'{label}/native/report.json' for label in EXPECTED_SOURCES} | {
        'r2/host/report.json','r3/host/report.json','r2/host/counters.json','r3/host/counters.json',
        'revised-saved-r1/artifacts/report.json'}
    with tarfile.open(path, 'r|xz') as packed:
        for item in packed:
            name = item.name
            assert name in names and name not in seen
            assert not Path(name).is_absolute() and '..' not in Path(name).parts
            original = manifest['files'][name]
            assert item.mode == original['mode'] and item.uid == item.gid == item.mtime == 0
            if original['kind'] == 'symlink':
                assert item.issym() and item.linkname == original['target']
                assert hashlib.sha256(item.linkname.encode()).hexdigest() == original['target_bytes_sha256']
            else:
                assert original['kind'] == 'file' and item.isfile() and item.size == original['bytes']
                digest, count, chunks = hashlib.sha256(), 0, []
                is_source = any(name.startswith(label+'/source/') for label in EXPECTED_SOURCES)
                content = packed.extractfile(item)
                for block in iter(lambda: content.read(1048576), b''):
                    digest.update(block); count += len(block)
                    if is_source or name in report_names:
                        chunks.append(block)
                assert (count,digest.hexdigest()) == (original['bytes'],original['sha256']), name
                byte_count += count
                if is_source:
                    label,relative = name.split('/source/',1)
                    wanted = manifest['source_maps'][label][relative]
                    blob = b''.join(chunks)
                    assert (len(blob),hashlib.sha256(blob).hexdigest()) == (wanted['bytes'],wanted['sha256'])
                    assert hashlib.sha1(b'blob '+str(len(blob)).encode()+b'\0'+blob).hexdigest() == wanted['git_blob']
                    source_counts[label] += 1
                if name in report_names:
                    reports[name] = json.loads(b''.join(chunks))
            seen.add(name)
    assert seen == names and byte_count == row['member_bytes']
    assert source_counts == {key:triple[2] for key,triple in EXPECTED_SOURCES.items()}
    digest, count = hashlib.sha256(), 0
    with lzma.open(path,'rb') as stream:
        for block in iter(lambda: stream.read(1048576),b''):
            digest.update(block);count += len(block)
    assert (count,digest.hexdigest()) == (row['uncompressed_tar_bytes'],row['uncompressed_tar_sha256'])
    assert set(reports) == report_names
    for label in EXPECTED_SOURCES:
        native = reports[f'{label}/native/report.json']
        assert native['status'] == 'COMPILED' and native['subject_object_compiles'] == 10
        assert native['native_gate_calls_with_subject_objects'] == native['native_object_count'] == native['ordinary_export_count'] == 3
        assert native['original_provider_objects_byte_identical'] is True
        assert native['stack']['fixed_stack_bytes'] == 65536 and native['stack']['all_exports_measured'] is True
        assert {name:value['required_stack_bytes'] for name,value in native['stack']['exports'].items()} == {
            'native_disk_init_import_start':65440,'native_disk_init_import_prepare':10000,'ext2_vfs_import':64192}
    assert reports['r2/host/report.json']['status'] == 'FAIL'
    assert 'request-bit-41' in reports['r2/host/report.json']['error']
    assert reports['r2/host/counters.json'] == manifest['r2_partial_counters']['value']
    host = reports['r3/host/report.json']
    assert host['status'] == 'PASS' and host['actual_component_attempts'] == 2600 and host['actual_component_returns'] == 2599
    assert host['ordinary']['calls'] == 2451 and host['ordinary']['history_calls'] == 24
    assert host['controlled'] == dict(calls=124,prepare_calls=100,import_calls=10,high_word_prepare_refusals=40)
    assert host['protected']['attempted'] == host['protected']['returned'] == 24 and host['protected']['expected_faults'] == 1
    assert host['complete_readback']['additional_native_entries'] == 0
    assert host['runtime_qualified'] is False and host['guest_executions'] == 0
    revised = reports['revised-saved-r1/artifacts/report.json']
    assert revised['status'] == 'PASS' and revised['report_source_inputs_not_rewritten'] is True
    assert revised['positive_saved_reads'] == 2 and len(revised['graph_order_controls_rejected']) == 2
    assert revised['native_subject_entries'] == revised['subject_object_compiles'] == revised['new_native_gate_calls'] == revised['guest_boots'] == 0
    return dict(status='PASS_ARCHIVE_BYTES',archive=path.name,files=len(seen),member_bytes=byte_count,
        sources=source_counts,all_members_and_uncompressed_tar_sha_verified=True,
        archive_scope='complete original regular files and symlinks' if use_full else 'reports/native/source/run and small host files; larger binary host payloads retained in full archive',
        empty_directory_metadata_archived=False,new_native_entries=0,new_compiles=0,new_guests=0,
        r3_subject_attempts_recorded=2600,r3_subject_returns_recorded=2599,r3_expected_faults_recorded=1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory',type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument('--full',action='store_true')
    parser.add_argument('--archive',type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.directory.resolve(),args.full,args.archive),sort_keys=True))
