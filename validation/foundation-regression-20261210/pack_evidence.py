#!/usr/bin/env python3
"""Preserve completed default make-test observations without broadening their scope."""
import gzip, hashlib, io, json, os, re, stat, subprocess, tarfile, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
OUT=Path(__file__).resolve().parent
BUILD=Path('/tmp/heptakernel-6ae941-build')
RUN=ROOT.parent/'foundation-run'
BASE='6ae923a6a451fb4d2a150358d002448ee59facde'
END='613c945ca909795d776364f0290b5f0935638161'
def digest(raw): return hashlib.sha256(raw).hexdigest()
def file_digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()
def git(*args): return subprocess.check_output(['git','-C',str(ROOT),*args])
receipt=json.loads((RUN/'execution.json').read_bytes())
assert receipt['returncode']==0 and receipt['source_head_at_start']==BASE
for name,want in receipt['logs'].items(): assert file_digest(RUN/name)==want
commands=[s for s in (RUN/'stdout').read_text().splitlines() if re.match(r'^(?:timeout \d+ )?(?:python3|python)(?:\s+-[^ ]+)*\s+(?:tests/|tools/|\-m )',s)]
changed=git('diff','--name-only',BASE+'..'+END,'--','Makefile','src','tests','tools','compatibility','docs/patches').decode().splitlines()
metadata=dict(schema='heptakernel.default-foundation-run.v1',execution=receipt,
    source_at_run_start=BASE,source_at_packaging=END,
    clean_whole_candidate_qualification=False,full_linux_acceptance='HOLD',
    source_scope='The starting committed sources are retained. Optional VFS harness changes were pending during this default target run; no claim is made that the full later candidate was frozen or qualified by this invocation.',
    makefile_during_run=BASE+':Makefile',
    python_command_lines=len(commands),python_commands=commands,
    changed_source_paths_after_start=changed,
    directly_executed_changed_scripts=[p for p in changed if p!='Makefile' and any(p in c for c in commands)],
    build_artifact_scope='Every regular file remaining in the task build directory after the completed run. File count is an artifact count, not a test count.')
(OUT/'receipt.json').write_text(json.dumps(metadata,indent=2,sort_keys=True)+'\n')
manifest=[]
archive=Path('/tmp/heptakernel-foundation-evidence.tar.xz')
assert not archive.exists()
def add_bytes(tar,name,raw,mode=0o444):
    item=tarfile.TarInfo(name); item.mode=mode; item.mtime=0; item.size=len(raw)
    tar.addfile(item,io.BytesIO(raw)); manifest.append(dict(path=name,bytes=len(raw),mode=mode,sha256=digest(raw)))
with tarfile.open(archive,'w:xz',preset=6) as tar:
    for prefix,directory in [('build',BUILD),('run',RUN)]:
        for path in sorted(directory.rglob('*')):
            if path.is_dir(): continue
            assert path.is_file() and not path.is_symlink(),str(path)
            before=path.stat(); checksum=file_digest(path)
            info=tarfile.TarInfo(prefix+'/'+str(path.relative_to(directory)))
            info.mode=stat.S_IMODE(before.st_mode); info.mtime=0; info.size=before.st_size
            with path.open('rb') as f: tar.addfile(info,f)
            assert file_digest(path)==checksum and path.stat().st_size==before.st_size,str(path)
            manifest.append(dict(path=info.name,bytes=info.size,mode=info.mode,sha256=checksum))
    wanted=['Makefile','src','tests','tools','compatibility','arch','linker','docs/patches']
    rows=git('ls-tree','-r','-z',BASE,'--',*wanted).split(b'\0')
    process=subprocess.Popen(['git','-C',str(ROOT),'cat-file','--batch'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    for row in rows:
        if not row: continue
        header,name=row.split(b'\t',1); mode,kind,oid=header.split()
        assert kind==b'blob' and mode in (b'100644',b'100755')
        process.stdin.write(oid+b'\n'); process.stdin.flush()
        reply=process.stdout.readline().split(); size=int(reply[2])
        raw=process.stdout.read(size); assert len(raw)==size and process.stdout.read(1)==b'\n'
        add_bytes(tar,'starting-committed-sources/'+name.decode(),raw,int(mode,8)&0o777)
    process.stdin.close(); assert process.wait()==0
    add_bytes(tar,'source-changes-after-start.patch',git('diff','--binary',BASE,END,'--',*wanted))
    for p in sorted(OUT.iterdir()):
        if p.name in ('receipt.json','pack_evidence.py'): add_bytes(tar,'receipt/'+p.name,p.read_bytes(),p.stat().st_mode&0o777)
manifest_raw=(json.dumps(dict(schema='heptakernel.exact-files.v1',paths=manifest),sort_keys=True,separators=(',',':'))+'\n').encode()
(OUT/'manifest.json.gz').write_bytes(gzip.compress(manifest_raw,mtime=0))
expected={r['path']:r for r in manifest}; seen=set()
with tarfile.open(archive,'r:xz') as tar:
    for member in tar:
        assert member.isfile() and member.name not in seen and member.name in expected
        row=expected[member.name]; h=hashlib.sha256(); n=0
        with tar.extractfile(member) as stream:
            for chunk in iter(lambda:stream.read(1024*1024),b''): h.update(chunk); n+=len(chunk)
        assert n==row['bytes']==member.size and h.hexdigest()==row['sha256'] and member.mode==row['mode']
        seen.add(member.name)
assert seen==set(expected)
parts=[]; full_sha=file_digest(archive); full_bytes=archive.stat().st_size
with archive.open('rb') as source:
    while raw:=source.read(2*1024*1024):
        name='evidence.tar.xz.part'+str(len(parts)).zfill(3)
        target=OUT/name; assert not target.exists(); target.write_bytes(raw)
        assert target.read_bytes()==raw
        parts.append(dict(path=name,bytes=len(raw),sha256=digest(raw)))
index=dict(schema='heptakernel.exact-archive-parts.v1',archive='evidence.tar.xz',sha256=full_sha,bytes=full_bytes,maximum_part_bytes=2*1024*1024,parts=parts)
(OUT/'archive-parts.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
readback=dict(status='PASS',complete_file_count=len(manifest),logical_bytes=sum(r['bytes'] for r in manifest),archive_sha256=full_sha,archive_bytes=full_bytes,all_original_bytes_verified=True,all_archive_members_verified=True)
(OUT/'archive-readback.json').write_text(json.dumps(readback,indent=2,sort_keys=True)+'\n')
archive.unlink()
print(json.dumps(readback),flush=True)
