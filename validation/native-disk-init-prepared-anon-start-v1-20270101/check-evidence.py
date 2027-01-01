#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify complete archive bytes and modes, optionally extracting a fresh copy."""
import argparse, hashlib, json, sys, tarfile
from pathlib import Path, PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence verification requires assertions')
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--extract-fresh',type=Path)
a=p.parse_args();root=Path(__file__).resolve().parent
m=json.loads((root/'manifest.json').read_bytes())
assert m['schema']=='heptakernel.prepared-anon-start-complete-evidence.v1'
f=root/m['archive']['path'];assert f.parent==root and f.is_file() and not f.is_symlink()
b=f.read_bytes();assert len(b)==m['archive']['bytes'] and hashlib.sha256(b).hexdigest()==m['archive']['sha256']
expected={r['path']:r for r in m['members']}
assert len(expected)==len(m['members'])==m['verified_members']
target=a.extract_fresh.resolve() if a.extract_fresh else None
if target:target.mkdir(parents=True,exist_ok=False)
with tarfile.open(f) as t:
    members=t.getmembers();assert len(members)==len(expected) and {e.name for e in members}==set(expected)
    for e in members:
        name=PurePosixPath(e.name)
        assert not name.is_absolute() and str(name)==e.name and all(s not in ('','.','..') for s in name.parts)
        assert e.isfile() and not e.issym() and not e.islnk()
        r=expected[e.name];data=t.extractfile(e).read()
        assert e.mode==r['mode'] and len(data)==r['bytes'] and hashlib.sha256(data).hexdigest()==r['sha256']
        if target:
            path=target/e.name;path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as out:out.write(data)
            path.chmod(r['mode'])
print(json.dumps(dict(status='PASS',members=len(expected),payload_bytes=sum(r['bytes'] for r in expected.values()),extracted_to=str(target) if target else None,new_native_calls=0,new_guests=0),sort_keys=True))
