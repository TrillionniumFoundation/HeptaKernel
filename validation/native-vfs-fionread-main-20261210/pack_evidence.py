#!/usr/bin/env python3
"""Retain actual Make entry-point FIONREAD campaigns and their frozen inputs."""
import gzip,hashlib,io,json,stat,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
OUT=Path(__file__).resolve().parent
sources={}; entries=[]; originals={}
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def admit(p,name):
    assert p.is_file() and not p.is_symlink(),str(p)
    r=dict(path=name,bytes=p.stat().st_size,mode=stat.S_IMODE(p.stat().st_mode),sha256=digest(p))
    assert name not in originals
    entries.append(r);originals[name]=p
reports={};commands={}
for name in ('host','guest'):
    directory=Path('/tmp/heptakernel-6ae-main-fionread-'+name)
    logs=ROOT.parent/('fionread-main-'+name+'-run')
    report=json.loads((directory/'report.json').read_bytes()); assert report['status']=='PASS' and report['all_inputs_reread']
    if name=='guest':assert report['live_inputs_reread'] and report['worker_exit']==0
    execution=json.loads((logs/'execution.json').read_bytes());assert execution['returncode']==0
    commands[name]=execution
    for key,value in execution['logs'].items():assert digest(logs/key)==value
    for key,value in report['inputs'].items():
        assert digest(ROOT/key)==value,key
        assert sources.setdefault(key,value)==value,key
    for prefix,base in [('campaign/'+name,directory),('commands/'+name,logs)]:
        for path in sorted(base.rglob('*')):
            if path.is_dir():continue
            admit(path,prefix+'/'+str(path.relative_to(base)))
    reports[name]=dict(report_sha256=digest(directory/'report.json'),inputs=len(report['inputs']),status=report['status'])
    if name=='host':reports[name].update(calls=report['campaign']['calls'],original_calls=report['unchanged_original_routes']['calls'],compiled_controls=len(report['controls']))
    else:reports[name].update({k:report[k] for k in ('guest_runs','positive_raw_captures','positive_unified_routes','positive_query_calls','normally_returning_wrong_provider_detected')})
for name in sorted(sources):admit(ROOT/name,'frozen-sources/'+name)
for name in ('Makefile','.github/workflows/native-linux-vfs-preadv2.yml'):
    admit(ROOT/name,'entrypoint-sources/'+name)
summary=dict(schema='heptakernel.fionread-main-make-qualification.v1',status='PASS',
    base_commit='613c945ca909795d776364f0290b5f0935638161',
    source_scope='Base plus the exact FIONREAD route, new test/Make fragments and four legacy-count updates. Frozen source bytes are retained and rechecked; whole Linux remains HOLD.',
    full_linux_acceptance='HOLD',reports=reports,commands=commands,frozen_source_files=sources,
    scenario_ioctl_calls=40,actual_fionread_command_calls=36,invalid_fd_unknown_command_checks=4)
(OUT/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
admit(OUT/'summary.json','receipt/summary.json');admit(OUT/'pack_evidence.py','receipt/pack_evidence.py')
manifest=(json.dumps(dict(schema='heptakernel.exact-files.v1',paths=entries),sort_keys=True,separators=(',',':'))+'\n').encode()
(OUT/'manifest.json.gz').write_bytes(gzip.compress(manifest,mtime=0))
archive=Path('/tmp/heptakernel-fionread-main-evidence.tar.xz');assert not archive.exists()
with tarfile.open(archive,'w:xz',preset=6) as tar:
    for row in entries:
        p=originals[row['path']];assert digest(p)==row['sha256']
        item=tarfile.TarInfo(row['path']);item.size=row['bytes'];item.mode=row['mode'];item.mtime=0
        with p.open('rb') as f:tar.addfile(item,f)
        assert digest(p)==row['sha256'] and stat.S_IMODE(p.stat().st_mode)==row['mode']
expected={r['path']:r for r in entries};seen=set()
with tarfile.open(archive,'r:xz') as tar:
    for member in tar:
        assert member.isfile() and member.name not in seen and member.name in expected
        row=expected[member.name];h=hashlib.sha256();size=0
        with tar.extractfile(member) as stream:
            for chunk in iter(lambda:stream.read(1024*1024),b''):h.update(chunk);size+=len(chunk)
        assert size==row['bytes']==member.size and h.hexdigest()==row['sha256'] and member.mode==row['mode']
        seen.add(member.name)
assert seen==set(expected)
parts=[]
with archive.open('rb') as f:
    while b:=f.read(2*1024*1024):
        name='evidence.tar.xz.part'+str(len(parts)).zfill(3);p=OUT/name;assert not p.exists();p.write_bytes(b)
        assert p.read_bytes()==b
        parts.append(dict(path=name,bytes=len(b),sha256=hashlib.sha256(b).hexdigest()))
index=dict(schema='heptakernel.exact-archive-parts.v1',archive='evidence.tar.xz',bytes=archive.stat().st_size,sha256=digest(archive),maximum_part_bytes=2*1024*1024,parts=parts)
(OUT/'archive-parts.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
readback=dict(status='PASS',archive_sha256=index['sha256'],archive_bytes=index['bytes'],complete_file_count=len(entries),logical_bytes=sum(r['bytes'] for r in entries),all_original_bytes_verified=True,all_archive_members_verified=True)
(OUT/'archive-readback.json').write_text(json.dumps(readback,indent=2,sort_keys=True)+'\n')
archive.unlink();print(json.dumps(readback),flush=True)
