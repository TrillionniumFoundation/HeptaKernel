#!/usr/bin/env python3
"""Verify retained evidence bytes and modes without executing archived code."""
from pathlib import Path
from hashlib import sha256
import gzip,json,stat,tarfile

def main():
    root=Path(__file__).resolve().parent
    manifest=json.loads(gzip.decompress((root/'complete-evidence-manifest.json.gz').read_bytes()))
    archive=root/manifest['archive']['file']
    raw=archive.read_bytes()
    assert len(raw)==manifest['archive']['bytes']
    assert sha256(raw).hexdigest()==manifest['archive']['sha256']
    rows=manifest['members'];wanted={r['path']:r for r in rows}
    assert len(rows)==len(wanted)==manifest['archive']['regular_members']
    total=0
    with tarfile.open(archive,'r:xz') as tar:
        members=tar.getmembers()
        assert len(members)==len(wanted) and {m.name for m in members}==set(wanted)
        for m in members:
            assert m.isfile() and not m.name.startswith('/') and '..' not in Path(m.name).parts
            r=wanted[m.name];data=tar.extractfile(m).read()
            assert len(data)==r['bytes'] and sha256(data).hexdigest()==r['sha256']
            assert f'{stat.S_IMODE(m.mode):04o}'==r['mode']
            total+=len(data)
    assert total==manifest['archive']['uncompressed_member_bytes']
    final=gzip.decompress((root/'final-report.json.gz').read_bytes())
    assert sha256(final).hexdigest()==wanted['native-vfs-write-commit-host-r3/report.json']['sha256']
    print(json.dumps({'status':'PASS','regular_members':len(wanted),'uncompressed_bytes':total,'archive_sha256':sha256(raw).hexdigest(),'executed_archived_code':False},sort_keys=True))

if __name__=='__main__':
    main()
