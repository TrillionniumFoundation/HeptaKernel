#!/usr/bin/env python3
"""Read every saved artifact member; compute identities without executing content."""
from pathlib import Path
import collections
import hashlib
import json
import stat
import zipfile
import zlib

ROOT = Path('/workspace/scratch/284970d60e09/local-toolchain113/ci-audit115')
ARCHIVE = Path('/workspace/scratch/284970d60e09/ci-reference115/normal-waitid-reference-4a215107.zip')
expected = {'bytes': 15588242, 'sha256': 'db36af82b68464d633ce3ab250cf5ad7d84aa0838a85851dacf629d50c70e7f7'}
h = hashlib.sha256()
with ARCHIVE.open('rb') as source:
    while chunk := source.read(1048576):
        h.update(chunk)
assert {'bytes': ARCHIVE.stat().st_size, 'sha256': h.hexdigest()} == expected
members = []
with zipfile.ZipFile(ARCHIVE) as archive:
    infos = archive.infolist()
    names = [i.filename for i in infos]
    assert len(names) == len(set(names)) == 3677
    for info in infos:
        digest = hashlib.sha256()
        git = hashlib.sha1(b'blob ' + str(info.file_size).encode() + b'\0')
        length = 0
        crc = 0
        with archive.open(info) as member:
            while chunk := member.read(1048576):
                length += len(chunk)
                digest.update(chunk)
                git.update(chunk)
                crc = zlib.crc32(chunk, crc)
        assert length == info.file_size and crc == info.CRC, info.filename
        mode = info.external_attr >> 16
        kind = 'directory' if info.is_dir() else 'regular' if stat.S_ISREG(mode) else 'symlink' if stat.S_ISLNK(mode) else 'other'
        members.append({'zip_member': info.filename, 'kind': kind, 'mode': mode,
                        'bytes': length, 'compressed_bytes': info.compress_size,
                        'sha256': digest.hexdigest(), 'git_blob_sha1': git.hexdigest(),
                        'crc32': f'{crc:08x}', 'crc_verified': True})
receipt = {'schema': 'heptakernel.ci-artifact115-full-member-readback.v1', 'status': 'PASS',
           'artifact_id': 17207530102, 'workflow_run_id': 50247011571, 'archive': expected,
           'member_count': len(members), 'decoded_member_bytes': sum(m['bytes'] for m in members),
           'kinds': dict(collections.Counter(m['kind'] for m in members)),
           'all_members_fully_read': True, 'all_crc32_recomputed': True,
           'all_sha256_recomputed': True, 'all_git_blob_sha1_recomputed': True,
           'duplicate_member_names': False, 'whole_artifact_extracted': False,
           'archived_code_executed': False, 'new_linux_waitid_reference_calls_or_hia_entries': 0,
           'new_saved_verifier_executions': 0, 'members': members}
(ROOT / 'zip-member-readback.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps({k: v for k, v in receipt.items() if k != 'members'}))
