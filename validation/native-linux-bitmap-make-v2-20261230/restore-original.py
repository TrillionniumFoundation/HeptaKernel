#!/usr/bin/env python3
"""Restore one pinned ordinary bitmap campaign at its original absolute paths."""
from pathlib import Path
import hashlib
import json
import stat
import tarfile

ROOT=Path('/tmp/heptakernel-0095-review')
CAPSULE=ROOT/'validation/native-linux-bitmap-word-access-v1-20261230'
OUTPUT=Path(__file__).resolve().parent
ARCHIVE_SHA='88aa4d79220c94443bb75cea7645c03c7245f09f95163901af2398c2bdff1c15'


def identity(raw,mode):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=mode)


def parents_are_plain(path):
    for parent in (path,*path.parents):
        assert not parent.is_symlink(), 'Symlink in restoration path: '+str(parent)


def main():
    archive=CAPSULE/'raw-evidence.tar.xz';data=archive.read_bytes()
    assert len(data)==6517936 and hashlib.sha256(data).hexdigest()==ARCHIVE_SHA
    manifest=json.loads((CAPSULE/'manifest.json').read_text())
    assert manifest['archive']==identity(data,0o644)
    assert manifest['members']==706 and manifest['logical_bytes']==34950136
    roots={name.replace('_','-'):Path(path) for name,path in manifest['original_roots'].items()}
    assert all(str(path).startswith('/tmp/heptakernel-0095-') for path in roots.values())
    assert roots['repo']==ROOT
    roots.update({'bound-source':ROOT,'delivery-source':ROOT,
        'original-toolchain-capsule':ROOT/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3',
        'retention':OUTPUT/'original-retention'})
    seen=set();planned={};logical=0
    with tarfile.open(archive,'r:xz') as source:
        for member in source:
            assert member.isfile() and not member.linkname and not member.issparse()
            name=member.name
            assert name not in seen and not Path(name).is_absolute() and '..' not in Path(name).parts
            seen.add(name);raw=source.extractfile(member).read()
            assert identity(raw,member.mode)==manifest['files'][name]
            prefix,relative=name.split('/',1);assert prefix in roots,prefix
            target=roots[prefix]/relative;parents_are_plain(target)
            logical+=len(raw)
            if target in planned:assert planned[target]==(raw,member.mode)
            planned[target]=(raw,member.mode)
    assert seen==set(manifest['files']) and len(seen)==706 and logical==34950136
    existing=[];absent=[]
    for target,(raw,mode) in planned.items():
        if target.exists():
            info=target.stat();assert stat.S_ISREG(info.st_mode) and target.read_bytes()==raw,str(target)
            assert stat.S_IMODE(info.st_mode)==mode,str(target)
            existing.append(str(target))
        else:absent.append(target)
    created=[]
    for target in absent:
        raw,mode=planned[target];target.parent.mkdir(parents=True,exist_ok=True);parents_are_plain(target)
        with target.open('xb') as handle:handle.write(raw)
        target.chmod(mode);created.append(str(target))
    for target,(raw,mode) in planned.items():
        assert target.read_bytes()==raw and stat.S_IMODE(target.stat().st_mode)==mode
    result=dict(schema='heptakernel.bitmap-original-path-recovery.v1',status='PASS',
        archive=manifest['archive'],archive_members=len(seen),logical_bytes=logical,
        unique_destinations=len(planned),existing_unchanged=len(existing),created=len(created),
        created_paths=created,existing_paths=existing,original_paths_preserved=True,
        fresh_worker=True,path_relocation_tested=False,external_tools_bundled=False,
        new_native_calls=0,new_library_loads=0,new_compilers=0,new_decoders=0,new_guests=0)
    (OUTPUT/'restore-original.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('created_paths','existing_paths')},sort_keys=True))


if __name__=='__main__':main()
