#!/usr/bin/env python3
"""Seal fixed atomic64 core build inputs and original build products."""
import hashlib,json,lzma,stat,tarfile
from pathlib import Path
ROOT=Path('/tmp/heptakernel-a10c-linux-atomic64-core-local-v1')
OUT=Path('/tmp/heptakernel-a10c-atomic64-core-build-publication-v1')
OUT.mkdir(exist_ok=False)
inputs=json.loads(Path('/tmp/heptakernel-a10c-atomic64-core-inputs.json').read_bytes())
selected={'source/'+name:ROOT/'source'/name for name in inputs['files']}
selected['source/compatibility/linux-atomic64-core-v1-abi.json']=ROOT/'source/compatibility/linux-atomic64-core-v1-abi.json'
for folder in ('controls','build-records-v1','build-correct','build-control-fetch-add-returns-new','build-control-try-cmpxchg-drops-expected'):
    for path in sorted((ROOT/folder).rglob('*')):
        if path.is_file():selected[str(path.relative_to(ROOT))]=path
selected['build-operation-v1.py']=Path('/tmp/heptakernel-a10c-atomic64-core-build-operation-v1.py')
selected['qualification-restore-r2-report.json']=Path('/tmp/heptakernel-a10c-kernel-restore-local-r2/restored/report.json')
def row(name,path):
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode):raise ValueError('Nonregular input')
    raw=path.read_bytes()
    return {'path':name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mode':stat.S_IMODE(st.st_mode),'mtime_ns':st.st_mtime_ns}
rows=[row(name,path) for name,path in sorted(selected.items())]
for name in ('build-correct','build-control-fetch-add-returns-new','build-control-try-cmpxchg-drops-expected'):
    data=json.loads((ROOT/name/'report.json').read_bytes())
    if data['status']!='PASS' or data['hia_compiler_invocations']!=2 or data['native_subject_calls']!=0:raise ValueError('Build not admitted')
    for key in ('source','object','library','library_text','compiler'):
        expected=data[key]
        raw=Path(expected['path']).read_bytes()
        if len(raw)!=expected['bytes'] or hashlib.sha256(raw).hexdigest()!=expected['sha256']:raise ValueError('Build identity changed')
archive=OUT/'build-complete.tar.xz'
with tarfile.open(archive,'w:xz',preset=6,format=tarfile.PAX_FORMAT) as tar:
    for name,path in sorted(selected.items()):tar.add(path,arcname=name,recursive=False)
for expected in rows:
    if row(expected['path'],selected[expected['path']])!=expected:raise ValueError('Input changed while sealing')
index_path=OUT/'build-complete.index.json'
index_path.write_text(json.dumps({'schema':'heptakernel.fixed-build-capsule-index.v1','members':rows},sort_keys=True,indent=2)+'\n')
seen=[]
with tarfile.open(archive,'r:xz') as tar:
    for member in tar:
        expected=rows[len(seen)]
        if not member.isfile() or member.name!=expected['path'] or member.size!=expected['bytes'] or member.mode!=expected['mode']:raise ValueError('Archive metadata differs')
        raw=tar.extractfile(member).read()
        if hashlib.sha256(raw).hexdigest()!=expected['sha256']:raise ValueError('Archive payload differs')
        seen.append(member.name)
if len(seen)!=len(rows):raise ValueError('Archive cardinality differs')
with lzma.open(archive,'rb') as stream:
    unpacked=0
    while True:
        block=stream.read(1048576)
        if not block:break
        unpacked+=len(block)
def identity(path):
    raw=path.read_bytes()
    return {'name':path.name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
report={'schema':'heptakernel.atomic64-core-build-seal.v1','status':'COMPLETE_BUILD_ARCHIVE_READBACK_PASS','archive':identity(archive),'index':identity(index_path),'members':len(rows),'raw_file_bytes':sum(r['bytes'] for r in rows),'complete_xz_stream_bytes':unpacked,'all_member_names_modes_sizes_digests_verified':True,'source_identity_unchanged':True,'build_campaign_hia_compiler_invocations':6,'new_seal_compiler_invocations':0,'native_subject_calls':0,'guest_executions':0,'native_qualification':'PENDING','full_linux_acceptance':'HOLD'}
(OUT/'seal-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
