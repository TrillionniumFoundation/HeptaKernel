#!/usr/bin/env python3
"""Read every retained byte without extracting or executing the native objects."""
import hashlib
import io
import json
import tarfile
from pathlib import Path, PurePosixPath

if not __debug__:
    raise SystemExit('Assertions required')
root = Path(__file__).resolve().parent
manifest = json.loads((root / 'archive-manifest.json').read_bytes())
raw = (root / manifest['archive']['file']).read_bytes()
assert len(raw) == manifest['archive']['bytes']
assert hashlib.sha256(raw).hexdigest() == manifest['archive']['sha256']
seen = set()
with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
    for entry in archive:
        path = PurePosixPath(entry.name)
        assert entry.isfile() and not path.is_absolute() and '..' not in path.parts
        assert entry.name in manifest['members'] and entry.name not in seen
        expected = manifest['members'][entry.name]
        assert entry.size == expected['bytes'] and entry.size <= 1048576
        payload = archive.extractfile(entry).read()
        assert len(payload) == expected['bytes']
        assert hashlib.sha256(payload).hexdigest() == expected['sha256']
        seen.add(entry.name)
assert seen == set(manifest['members']) and len(seen) == 9
assert manifest['actual_linker_invocations'] == 4
assert manifest['additional_native_entries'] == manifest['additional_guest_executions'] == 0
print(json.dumps(dict(status='PASS', complete_members=len(seen), archive_bytes=len(raw),
                      additional_native_entries=0, additional_guest_executions=0)))
