#!/usr/bin/env python3
from pathlib import Path
import hashlib,io,json,stat,tarfile
source=Path('/dev/shm/HeptaKernel-combined-padding-replay-532aafcf')
original=Path('/dev/shm/HeptaKernel-exec-prepare-ci-52937462963-532aafcf/original')
package=Path('/dev/shm/HeptaKernel-combined-padding-package-532aafcf')
package.mkdir(exist_ok=False);files={}
def add_tree(root,prefix):
    for p in sorted(root.rglob('*')):
        assert not p.is_symlink()
        if p.is_file():files[prefix+'/'+str(p.relative_to(root))]=p
        else:assert p.is_dir()
add_tree(source,'replays');add_tree(original/'build','static-build');add_tree(original/'stack-65536','original-ci/stack-65536')
for name in ('build.stdout','build.stderr','build.exitcode','build.argv.json','build.resources.txt','build-readback.json','stack-65536.stdout','stack-65536.stderr','stack-65536.exitcode','stack-65536.argv.json','context.json','source-git-head.stdout','source-handoff.json'):files['original-ci/'+name]=original/name
inventory={};archive=package/'original-evidence.tar.xz'
with tarfile.open(archive,'w:xz',preset=6) as bundle:
    for name,p in sorted(files.items()):
        raw=p.read_bytes();mode=stat.S_IMODE(p.stat().st_mode);assert mode&~0o777==0
        item=tarfile.TarInfo(name);item.size=len(raw);item.mode=mode;item.mtime=0;item.uid=item.gid=0
        bundle.addfile(item,io.BytesIO(raw));inventory[name]=dict(bytes=len(raw),mode=mode,sha256=hashlib.sha256(raw).hexdigest(),original_path=str(p))
seen=set()
with tarfile.open(archive,'r:xz') as bundle:
    for item in bundle:
        assert item.isfile() and item.name in inventory and item.name not in seen
        seen.add(item.name);raw=bundle.extractfile(item).read();row=inventory[item.name]
        assert item.size==len(raw)==row['bytes'] and item.mode==row['mode'] and hashlib.sha256(raw).hexdigest()==row['sha256']
assert seen==set(inventory)
raw=archive.read_bytes();parts=[]
for i,start in enumerate(range(0,len(raw),196608)):
    value=raw[start:start+196608];p=package/('original-evidence.tar.xz.part-'+str(i).zfill(3));p.write_bytes(value);parts.append(dict(name=p.name,bytes=len(value),sha256=hashlib.sha256(value).hexdigest()))
index=dict(schema='heptakernel.exec-path-prepare-stack-archive.v1',source_run=52937462963,source_head='d603d4ef82362035030e9e1e0c90d8851acbb446',members=len(inventory),payload_bytes=sum(r['bytes'] for r in inventory.values()),file_members_only=True,archive=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),parts=parts,files=inventory,complete_archive_readback=True,runtime_qualified=False)
(package/'original-evidence.index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:index[k] for k in ('members','payload_bytes','archive','parts','complete_archive_readback')},sort_keys=True))
