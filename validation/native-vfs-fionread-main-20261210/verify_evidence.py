#!/usr/bin/env python3
"""Independently verify every retained FIONREAD Make evidence member."""
import gzip,hashlib,json,tarfile,tempfile
from pathlib import Path,PurePosixPath
root=Path(__file__).resolve().parent
index=json.loads((root/'archive-parts.json').read_bytes())
manifest=json.loads(gzip.decompress((root/'manifest.json.gz').read_bytes()))
receipt=json.loads((root/'archive-readback.json').read_bytes())
assert index['schema']=='heptakernel.exact-archive-parts.v1'
assert manifest['schema']=='heptakernel.exact-files.v1'
expected={}
for row in manifest['paths']:
    path=PurePosixPath(row['path'])
    assert not path.is_absolute() and path.parts and all(p not in ('','..','.') for p in path.parts)
    assert str(path)==row['path'] and row['path'] not in expected
    expected[row['path']]=row
with tempfile.TemporaryFile() as archive:
    overall=hashlib.sha256(); length=0
    for number,row in enumerate(index['parts']):
        assert row['path']=='evidence.tar.xz.part'+str(number).zfill(3)
        raw=(root/row['path']).read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
        assert 0<len(raw)<=index['maximum_part_bytes']==2*1024*1024
        archive.write(raw); overall.update(raw); length+=len(raw)
    assert length==index['bytes']==receipt['archive_bytes']
    assert overall.hexdigest()==index['sha256']==receipt['archive_sha256']
    archive.seek(0); seen=set()
    with tarfile.open(fileobj=archive,mode='r:xz') as tar:
        for member in tar:
            assert member.isfile() and member.name in expected and member.name not in seen
            row=expected[member.name]; h=hashlib.sha256(); count=0
            with tar.extractfile(member) as source:
                for chunk in iter(lambda:source.read(1024*1024),b''): h.update(chunk); count+=len(chunk)
            assert count==row['bytes']==member.size and h.hexdigest()==row['sha256'] and member.mode==row['mode']
            seen.add(member.name)
    assert seen==set(expected) and len(seen)==receipt['complete_file_count']
    assert sum(r['bytes'] for r in expected.values())==receipt['logical_bytes']
print(json.dumps(dict(status='PASS',files=len(seen),archive_sha256=index['sha256'],all_member_bytes_and_modes_verified=True)))
