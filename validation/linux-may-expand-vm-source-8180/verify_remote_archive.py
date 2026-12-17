#!/usr/bin/env python3
"""Read complete previously fetched bytes; execute no archived content."""
from pathlib import Path
import base64
import hashlib
import io
import json
import tarfile

HERE = Path(__file__).resolve().parent
MANIFEST_BLOB = 'a9082ca25c7471790904e058a9a288c4ca4db961'


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    require(path.is_file() and not path.is_symlink(), 'not a regular file: ' + str(path))
    return path.read_bytes()


def main():
    manifest_raw = regular(HERE / 'archive-manifest.json')
    require(identity(manifest_raw)['git_blob'] == MANIFEST_BLOB, 'fixed manifest changed')
    manifest = json.loads(manifest_raw)
    chunks, part_rows, offset = [], [], 0
    for index, row in enumerate(manifest['parts']):
        require(row['raw_offset'] == offset, 'noncontiguous archive parts')
        path = HERE / 'remote-readback' / ('part-' + str(index).zfill(4) + '.b64')
        raw = regular(path)
        observed = identity(raw)
        require(observed == {'bytes': row['bytes'], 'sha256': row['sha256'], 'git_blob': row['sha']},
                'remote transport bytes changed')
        require(raw.endswith(b'\n') and raw.count(b'\n') == 1, 'noncanonical transport LF')
        decoded = base64.b64decode(raw[:-1], validate=True)
        require(identity(decoded) == row['raw_chunk'], 'decoded part differs')
        chunks.append(decoded)
        part_rows.append({'path': str(path), **observed, 'raw_offset': offset,
                          'raw_chunk': identity(decoded)})
        offset += len(decoded)
    archive_raw = b''.join(chunks)
    require(identity(archive_raw) == manifest['archive'], 'full archive identity differs')
    require(archive_raw == regular(HERE / 'originals.tar.gz'), 'remote archive differs from original')
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode='r:gz') as archive:
        members = archive.getmembers()
        expected = {'custody.json'} | {row['archive_member'] for row in manifest['files']}
        require(len(members) == manifest['archive_members'] == len(expected), 'archive member count')
        require(len({m.name for m in members}) == len(members), 'duplicate tar member')
        require(all(m.isfile() and m.name in expected for m in members), 'unexpected tar member')
        custody_raw = archive.extractfile('custody.json').read()
        require(identity(custody_raw) == manifest['custody'], 'custody identity differs')
        custody = json.loads(custody_raw)
        require(custody['original_files'] == manifest['files'], 'custody path inventory differs')
        for row in manifest['files']:
            raw = archive.extractfile(row['archive_member']).read()
            require(identity(raw) == {key: row[key] for key in ('bytes', 'sha256', 'git_blob')},
                    'archived original identity differs')
            require(raw == regular(Path(row['original_path'])), 'archived original bytes differ')
    result = {'schema': 'heptakernel.vm-expand-source-remote-archive-readback.v1',
              'status': 'PASS', 'manifest': identity(manifest_raw),
              'archive': identity(archive_raw), 'parts': part_rows,
              'archive_members': len(members), 'original_files_compared': len(manifest['files']),
              'archive_reassembled_from_actual_fetched_part_files': True,
              'all_original_files_compared_full_bytes': True,
              'original_json_reserialized': False, 'archive_extracted': False,
              'compiler_calls': 0, 'linker_calls': 0, 'objdump_calls': 0,
              'subject_entries': 0, 'provider_entries': 0, 'library_loads': 0,
              'source_model_entries': 0, 'guest_executions': 0}
    encoded = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    target = HERE / 'remote-readback.json'
    with target.open('xb') as stream:
        stream.write(encoded)
    require(regular(target) == encoded, 'readback receipt write changed')
    print(json.dumps({'status': 'PASS', 'report': identity(encoded),
                      'archive': result['archive'], 'parts': len(part_rows),
                      'members': len(members), 'original_files': len(manifest['files'])}, sort_keys=True))


if __name__ == '__main__':
    main()
