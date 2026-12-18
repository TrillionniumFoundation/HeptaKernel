#!/usr/bin/env python3
"""Restore exact recorded files from a HeptaKernel chunk archive."""
import argparse,hashlib,json,os,tarfile
from pathlib import Path,PurePosixPath
p=argparse.ArgumentParser();p.add_argument('archive',type=Path);p.add_argument('output',type=Path)
a=p.parse_args();root=a.output.resolve();root.mkdir(parents=True,exist_ok=False)
chunks={};index=None;seen=set()
with tarfile.open(a.archive,'r|gz') as archive:
    for member in archive:
        assert member.isfile() and member.name not in seen
        seen.add(member.name);raw=archive.extractfile(member).read();assert len(raw)==member.size
        if member.name=='files.json':index=json.loads(raw)
        elif member.name=='restore.py':continue
        else:
            assert member.name.startswith('chunks/')
            digest=member.name[7:];assert len(digest)==64
            assert hashlib.sha256(raw).hexdigest()==digest;chunks[digest]=raw
assert index is not None and index['schema']=='heptakernel.lossless-raw-artifact-chunks.v1'
expected={digest for row in index['files'].values() for digest in row['chunks']}
assert set(chunks)==expected and seen=={'files.json','restore.py'}|{'chunks/'+d for d in expected}
for name,row in index['files'].items():
    relative=PurePosixPath(name);assert not relative.is_absolute() and '..' not in relative.parts
    target=root.joinpath(*relative.parts);assert target.is_relative_to(root)
    target.parent.mkdir(parents=True,exist_ok=True)
    digest=hashlib.sha256();git=hashlib.sha1(b'blob '+str(row['bytes']).encode()+b'\0');total=0
    with target.open('xb') as output:
        for key in row['chunks']:
            data=chunks[key];output.write(data);digest.update(data);git.update(data);total+=len(data)
    assert total==row['bytes'] and digest.hexdigest()==row['sha256'] and git.hexdigest()==row['git_blob_sha1']
    os.chmod(target,row['mode'])
(root/'archive-file-index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='RESTORED',files=len(index['files']),
    bytes=sum(r['bytes'] for r in index['files'].values()),kernel_executions=0,guest_executions=0)))
