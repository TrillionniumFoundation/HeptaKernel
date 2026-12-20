#!/usr/bin/env python3
"""Verify complete retained failed-attempt archives without extracting or executing them."""
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Archive verification requires Python assertions')

ROOT = Path(__file__).resolve().parent

def digest(stream):
    h, size = hashlib.sha256(), 0
    for block in iter(lambda: stream.read(1048576), b''):
        h.update(block)
        size += len(block)
    return dict(bytes=size, sha256=h.hexdigest())

def file_identity(path):
    with path.open('rb') as stream:
        return digest(stream)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', required=True, type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    catalog = json.loads((ROOT/'archive-catalog.json').read_bytes())
    assert catalog['schema'] == 'heptakernel.failed-native-archive-catalog.v1'
    results = []
    for row in catalog['archives']:
        assert row['archive_filename'] == Path(row['archive_filename']).name
        archive_path = args.archive_dir/row['archive_filename']
        assert file_identity(archive_path) == row['archive']
        manifest_path = ROOT/row['manifest']['path']
        assert file_identity(manifest_path) == {k:row['manifest'][k] for k in ('bytes','sha256')}
        raw = gzip.decompress(manifest_path.read_bytes())
        assert dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) == row['manifest']['uncompressed']
        manifest = json.loads(raw)
        assert manifest['attempt'] == row['attempt']
        assert manifest['source_commit'] == row['source_commit']
        assert manifest['original_status'] == row['original_status'] == 'FAIL'
        assert len(manifest['members']) == row['verified_file_members']
        seen = set()
        with tarfile.open(archive_path, 'r|gz') as archive:
            for member in archive:
                assert member.isfile() and member.name not in seen
                seen.add(member.name)
                stream = archive.extractfile(member)
                assert stream is not None
                with stream:
                    if member.name == 'MANIFEST.json':
                        assert stream.read() == raw
                    else:
                        expected = manifest['members'][member.name]
                        assert digest(stream) == {k:expected[k] for k in ('bytes','sha256')},member.name
        assert seen == set(manifest['members']) | {'MANIFEST.json'}
        assert sum(x['bytes'] for x in manifest['members'].values()) == row['original_payload_bytes']
        result = dict(attempt=row['attempt'],source_commit=row['source_commit'],
            original_status='FAIL',archive_filename=row['archive_filename'],
            archive=row['archive'],verified_file_members=row['verified_file_members'],
            original_payload_bytes=row['original_payload_bytes'],status='PASS_ARCHIVE_CUSTODY_ONLY')
        results.append(result)
        print(json.dumps(result,sort_keys=True),flush=True)
    report = dict(schema='heptakernel.failed-native-archive-independent-verification.v1',
        status='PASS_ARCHIVE_CUSTODY_ONLY',attempts=results,original_build_outcomes_preserved=True,
        new_compilations=0,new_native_entries=0,new_guest_executions=0,
        runtime_qualified=False,full_runtime_matrix_qualified=False,full_linux_acceptance='HOLD')
    if args.output is not None:
        args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

if __name__ == '__main__':
    main()
