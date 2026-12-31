#!/usr/bin/env python3
"""Verify and restore this selected evidence archive; never execute its files."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import stat
import tarfile

ARCHIVE_BYTES = 3248228
ARCHIVE_SHA256 = '2e57ab4782f040c029736d77b019ae64df7b6f6524ba91ebd965e6632685afb8'
PACKAGE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
output = args.output.absolute()
assert output == output.resolve() and not output.exists() and not output.is_relative_to(PACKAGE)
index = json.loads((PACKAGE / 'original-evidence.index.json').read_bytes())
assert index['schema'] == 'heptakernel.exec-path-prepare-static-selected-index.v1'
assert (index['archive_bytes'], index['archive_sha256']) == (ARCHIVE_BYTES, ARCHIVE_SHA256)
parts = []
for number, row in enumerate(index['parts']):
    name = 'original-evidence.tar.xz.part' + str(number).zfill(4)
    assert row['path'] == name
    path = PACKAGE / name
    assert path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode)
    raw = path.read_bytes()
    assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
    parts.append(raw)
packed = b''.join(parts)
assert len(packed) == ARCHIVE_BYTES and hashlib.sha256(packed).hexdigest() == ARCHIVE_SHA256
decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
decoded = decoder.decompress(packed, max_length=128 * 1024 * 1024)
assert decoder.eof and not decoder.unused_data
output.mkdir(parents=True)
seen = set()
files = total = 0
with tarfile.open(fileobj=io.BytesIO(decoded), mode='r:') as archive:
    for member in archive:
        name = member.name
        path = PurePosixPath(name)
        assert str(path) == name and not path.is_absolute() and '..' not in path.parts and name not in seen
        row = index['members'][name]
        seen.add(name)
        assert member.mode == row['mode'] and 0 <= member.mode <= 0o777
        target = output.joinpath(*path.parts)
        if row['kind'] == 'directory':
            assert member.isdir()
            target.mkdir(parents=True, exist_ok=True)
            target.chmod(member.mode)
        else:
            assert row['kind'] == 'file' and member.isfile()
            raw = archive.extractfile(member).read()
            assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as sink:
                sink.write(raw)
            target.chmod(member.mode)
            assert target.read_bytes() == raw
            files += 1
            total += len(raw)
assert seen == set(index['members']) and len(seen) == index['archive_members'] == 668
for name, row in index['members'].items():
    assert stat.S_IMODE((output / name).stat().st_mode) == row['mode']
result = dict(status='SELECTED_EVIDENCE_RESTORED', archive_sha256=ARCHIVE_SHA256,
    members=len(seen), files=files, bytes=total, all_bytes_and_modes_verified=True,
    included_original_ci_members=647, excluded_original_ci_members=10592,
    original_stack_result='FAIL', original_stack_failure_preserved=True,
    compiler_invocations=0, generated_library_loads=0, native_subject_calls=0, guest_executions=0)
receipt = output.parent / (output.name + '.restore.json')
with receipt.open('x') as sink:
    sink.write(json.dumps(result, sort_keys=True, indent=2) + '\n')
print(json.dumps(result, sort_keys=True))
