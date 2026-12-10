#!/usr/bin/env python3
"""Read back all original FIONREAD qualification evidence from retained parts."""
import gzip,hashlib,json,tarfile,tempfile
from pathlib import Path,PurePosixPath
root=Path(__file__).resolve().parent
manifest=json.loads(gzip.decompress((root/'complete-evidence-manifest.json.gz').read_bytes()))
summary=json.loads((root/'summary.json').read_bytes())
index=json.loads((root/'archive-parts.json').read_bytes())
assert manifest['schema']=='heptakernel.native-vfs-fionread-integration-evidence.v1'
expected=manifest['files'];seen=set()
for name in expected:
    p=PurePosixPath(name)
    assert not p.is_absolute() and p.parts and all(x not in ('','..','.') for x in p.parts) and str(p)==name
with tempfile.TemporaryFile() as archive:
    h=hashlib.sha256();total=0
    for number,row in enumerate(index['parts']):
        assert row['path']=='complete-evidence.tar.xz.part'+str(number).zfill(3)
        raw=(root/row['path']).read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
        assert 0<len(raw)<=index['maximum_part_bytes']==2*1024*1024
        archive.write(raw);h.update(raw);total+=len(raw)
    assert total==index['bytes']==manifest['archive_bytes']==summary['archive_bytes']
    assert h.hexdigest()==index['sha256']==manifest['archive_sha256']==summary['archive_sha256']
    archive.seek(0)
    with tarfile.open(fileobj=archive,mode='r:xz') as tar:
        for member in tar:
            if member.isdir():continue
            assert member.isfile() and member.name in expected and member.name not in seen
            row=expected[member.name];sha=hashlib.sha256();size=0
            with tar.extractfile(member) as source:
                for chunk in iter(lambda:source.read(1024*1024),b''):sha.update(chunk);size+=len(chunk)
            assert size==member.size==row['bytes'] and member.mode==row['mode'] and sha.hexdigest()==row['sha256']
            seen.add(member.name)
    assert seen==set(expected) and len(seen)==manifest['file_count']==summary['archive_file_count']
    assert sum(r['bytes'] for r in expected.values())==manifest['uncompressed_file_bytes']
for name,wanted in [('host',summary['host_report_sha256']),('guest',summary['guest_report_sha256'])]:
    assert hashlib.sha256(gzip.decompress((root/(name+'-report.json.gz')).read_bytes())).hexdigest()==wanted
print(json.dumps(dict(status='PASS',archive_sha256=index['sha256'],files=len(seen),all_member_bytes_and_modes_verified=True)))
