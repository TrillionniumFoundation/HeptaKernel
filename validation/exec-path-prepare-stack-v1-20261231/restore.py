#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore and verify every byte and mode; never execute archived subjects."""
import argparse,hashlib,io,json,stat,tarfile
from pathlib import Path,PurePosixPath
def digest(raw):return hashlib.sha256(raw).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    package=Path(__file__).resolve().parent
    index=json.loads((package/'original-evidence.index.json').read_bytes())
    assert index['schema']=='heptakernel.exec-path-prepare-stack-archive.v1'
    chunks=[]
    for row in index['parts']:
        name=PurePosixPath(row['name'])
        assert not name.is_absolute() and name.name==str(name)
        raw=(package/str(name)).read_bytes()
        assert len(raw)==row['bytes'] and digest(raw)==row['sha256']
        chunks.append(raw)
    raw=b''.join(chunks)
    assert len(raw)==index['archive']['bytes'] and digest(raw)==index['archive']['sha256']
    output=a.output.absolute()
    assert output==output.resolve() and not output.exists() and not output.is_relative_to(package)
    output.mkdir(parents=True)
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as archive:
        for item in archive:
            name=PurePosixPath(item.name)
            assert item.isfile() and str(name)==item.name and not name.is_absolute()
            assert name.parts and not any(p in ('.','..') for p in name.parts)
            assert item.name in index['files'] and item.name not in seen
            seen.add(item.name);row=index['files'][item.name]
            value=archive.extractfile(item).read()
            assert item.size==len(value)==row['bytes'] and digest(value)==row['sha256']
            assert item.mode==row['mode'] and item.mode&~0o777==0
            path=output/Path(*name.parts);path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as sink:sink.write(value)
            path.chmod(row['mode'])
            assert path.read_bytes()==value and stat.S_IMODE(path.stat().st_mode)==row['mode']
    assert seen==set(index['files']) and len(seen)==index['members']
    assert {str(p.relative_to(output)) for p in output.rglob('*') if p.is_file()}==seen
    receipt=dict(status='COMPLETE_BYTE_AND_MODE_READBACK',members=len(seen),payload_bytes=index['payload_bytes'],archive=index['archive'],runtime_qualified=False,executed_archived_subjects=0)
    output.with_name(output.name+'.restore-readback.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
