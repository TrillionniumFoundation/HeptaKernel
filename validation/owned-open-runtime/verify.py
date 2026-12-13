#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify retained evidence bytes and reported identity; execute no guest."""
import argparse,gzip,hashlib,json,tarfile,tempfile
from pathlib import Path
if not __debug__:raise SystemExit('Assertions are required')
def match(raw,row):
    assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--repo',type=Path);p.add_argument('--bundle',type=Path,default=Path(__file__).resolve().parent);a=p.parse_args()
    r=json.loads((a.bundle/'report.json').read_bytes());assert r['status']=='PASS'
    raw=(a.bundle/r['index']['file']).read_bytes();match(raw,r['index']);index=json.loads(gzip.decompress(raw));seen=set();reports={}
    with tempfile.TemporaryFile() as archive:
        parts=[(a.bundle/row['file']).read_bytes() for row in r['archive']['parts']]
        for raw,row in zip(parts,r['archive']['parts'],strict=True):match(raw,row);archive.write(raw)
        match(b''.join(parts),r['archive']);del parts;archive.seek(0)
        with tarfile.open(fileobj=archive,mode='r:xz') as tar:
            for member in tar:
                assert member.isfile() and member.name in index and member.name not in seen
                raw=tar.extractfile(member).read();match(raw,index[member.name]);seen.add(member.name)
                if member.name.count('/')==1 and member.name.endswith('/report.json'):reports[member.name]=json.loads(raw)
                if member.name=='runtime/guest32.elf':match(raw,r['image'])
    assert seen==set(index) and len(seen)==r['archived_files']
    assert sum(row['bytes'] for row in index.values())==r['original_bytes']
    build=reports['runtime/report.json'];assert build['status']=='BUILT' and build['runtime_qualified'] is False
    assert build['native']['linked_object_count']==r['native_objects']==77
    assert build['executable']['image']==r['image']
    names={'owned-open-host':'native-open-caller','owned-open-guest':'owned-open-guests','owned-path-regression':'owned-path-regression'}
    for label,name in names.items():
        report=reports[name+'/report.json'];assert report['status']=='PASS' and not report.get('error')
        for key,value in r['campaigns'][label].items():assert report[key]==value,(label,key)
    guests=[reports[n+'/report.json'] for n in ('owned-open-guests','owned-path-regression')]
    assert all(v['runtime_qualified'] and v['runtime_image']==r['image'] for v in guests)
    for field,wanted in (('boots',8),('actual_syscalls',234),('completed_returns',234)):assert sum(v[field] for v in guests)==r[field]==wanted
    for name,row in r['changed_sources'].items():
        old=index['candidate-source/'+name];assert (old['bytes'],old['sha256'])==(row['bytes'],row['sha256'])
        if a.repo:match((a.repo/name).read_bytes(),row)
    assert r['full_linux_acceptance']=='HOLD' and not r['general_usercopy_qualified']
    print(json.dumps(dict(status='PASS',archived_files=len(seen),original_bytes=r['original_bytes'],boots=8,actual_syscalls=234,native_caller_calls=270,source_checkout_checked=bool(a.repo),full_linux_acceptance='HOLD')))
if __name__=='__main__':main()
