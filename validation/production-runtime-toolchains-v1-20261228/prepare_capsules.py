#!/usr/bin/env python3
"""Curate exact released bytes for a portable production-runtime toolchain restore."""
import contextlib,ctypes,hashlib,importlib,io,json,os,stat,sys,tarfile
from pathlib import Path
WORK=Path('/home/qq/heptakernel-work-01986b2a9987')
ROOT=WORK/'production-config-recovery-v1/HeptaKernel'
BASE=WORK/'production-profile-restoration-v1'
DEST=ROOT/'validation/production-runtime-toolchains-v1-20261228'
OLD=Path('/home/qq/.heptakernel-active-6caa/cold-main-r6/toolchains-reused')
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
ORDER=('core','kernel','views','subviews','disjoint','capture','user-frame','irq','vm-views','user-views','anoncall','bootcall','timercall')
MODS=dict(kernel='bootstrap_hia_kernel',views='bootstrap_hia_link_views',subviews='bootstrap_hia_link_subviews',
    disjoint='bootstrap_hia_link_disjoint',capture='bootstrap_hia_syscall_capture',**{'user-frame':'bootstrap_hia_user_frame',
    'irq':'bootstrap_hia_irq_user','vm-views':'bootstrap_hia_vm_views','user-views':'bootstrap_hia_user_views',
    'anoncall':'bootstrap_hia_anoncall','bootcall':'bootstrap_hia_bootcall','timercall':'bootstrap_hia_timercall'})
mods={name:importlib.import_module(module) for name,module in MODS.items()}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def ident(path):
    path=Path(path);st=path.lstat();assert stat.S_ISREG(st.st_mode)
    raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(st.st_mode))
def localid(path):
    result=ident(path);result['path']=path.relative_to(ROOT).as_posix();return result
def write(path,raw,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:stream.write(raw)
    path.chmod(mode)
def jsonbytes(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
assert not DEST.exists();DEST.mkdir(parents=True)
ordinary=ROOT/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'
kernel=ROOT/'validation/qualified-kernel-vmviews-compilers-20261227'
assert ident(ordinary/'raw-evidence.tar.xz')['sha256']=='faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f'
assert git_blob((ordinary/'manifest.json').read_bytes())=='92bbe207a968bea69c968d68a54f0bc8a2675d80'
assert ident(kernel/'qualified-kernel-vmviews.tar.xz')['sha256']=='036e9f85bc276cbdaeba65db0759bedef51bce4a2ddb936df605477f789584bd'
assert ident(kernel/'manifest.json')['sha256']=='fee0a7ca6734dd29fa4526ff934a7806711a97f511f653baacd0dc33c8e02f43'
six_archive=BASE/'delivery/complete-profile-qualification-restoration.tar.xz'
six_index=BASE/'delivery/complete-profile-qualification-archive-index.json'
assert ident(six_archive)['sha256']=='a874dc05b5c80cc996e721d811f81da903fe97f43b643b33b073b8fe72aa8e8e'
assert ident(six_index)['sha256']=='22f1d60e857999045d6775884b6de78a4382bdf4ae4871d801574194b9e3bcd5'
write(DEST/'six-profile-qualified-trees.tar.xz',six_archive.read_bytes())
write(DEST/'six-profile-archive-index.json',six_index.read_bytes())
extra_files={};extra_origins={}
for name in ('subviews','capture','user-frame'):
    module=mods[name]
    if name=='subviews':
        required=['report.json','compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2',
                  'candidate/candidate-seed.hepta','candidate/candidate-self.hepta']
    else:
        lock=json.loads(module.LOCK.read_bytes())
        required=['report.json',lock['compiler_source'],'compiler','compiler-rebuilt-1','compiler-rebuilt-2',
                  'B1.image.bin','B2.image.bin','B3.image.bin']
    extra_origins[name]=dict(directory=str(OLD/name),classification='release-admitted closure',
        validator=localid(Path(module.__file__).resolve()),required_files=required)
    for relative in required:
        source=OLD/name/relative
        extra_files['profiles/'+name+'/'+relative]=(source,ident(source))
extra_archive=DEST/'additional-profile-closures.tar.xz'
with tarfile.open(extra_archive,'w:xz',format=tarfile.PAX_FORMAT,preset=6) as stream:
    for name,(path,expected) in sorted(extra_files.items()):
        raw=path.read_bytes();assert (len(raw),sha(raw))==(expected['bytes'],expected['sha256'])
        info=tarfile.TarInfo(name);info.size=len(raw);info.mode=expected['mode'];info.mtime=0
        stream.addfile(info,io.BytesIO(raw))
seen=set()
with tarfile.open(extra_archive,'r:xz') as stream:
    for member in stream:
        assert member.isfile() and member.name in extra_files and member.name not in seen
        path,expected=extra_files[member.name];raw=stream.extractfile(member).read()
        assert raw==path.read_bytes() and member.size==expected['bytes'] and member.mode==expected['mode']
        seen.add(member.name)
assert seen==set(extra_files) and len(seen)==23
extra_manifest=dict(schema='heptakernel.production-runtime-additional-profile-closures.v1',status='INTEGRITY_VERIFIED',
    archive=localid(extra_archive),profiles=extra_origins,
    files={name:{k:row[k] for k in ('bytes','sha256','mode')} for name,(_,row) in sorted(extra_files.items())},
    original_reports_unchanged=True,complete_historical_trees_claimed=False,
    new_compiler_invocations=0,new_subject_calls=0,new_guest_executions=0)
write(DEST/'additional-profile-closures.json',jsonbytes(extra_manifest))
sources=set()
for module in mods.values():sources.add(Path(module.__file__).resolve())
active=[False];blocked=[]
def audit(event,args):
    if not active[0]:return
    if event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn','ctypes.dlopen','ctypes.dlsym','ctypes.call_function'):
        blocked.append(dict(event=event,arguments=repr(args)))
        raise AssertionError('Qualification curation must remain data-only: '+event)
    if event=='open' and args and isinstance(args[0],(str,bytes,os.PathLike)):
        p=Path(os.fsdecode(args[0]))
        if not p.is_absolute():p=Path.cwd()/p
        p=p.resolve()
        if p.is_relative_to(ROOT) and p.suffix!='.pyc' and p.is_file():sources.add(p)
sys.addaudithook(audit)
qualified={}
directories={name:OLD/name for name in MODS}
for name in ('irq','user-views','anoncall','bootcall','timercall'):directories[name]=BASE/name
directories['vm-views']=WORK/'production-config-recovery-v1/kernel-vmviews-tools/vmviews'
directories['kernel']=WORK/'production-config-recovery-v1/kernel-vmviews-tools/kernel'
directories['views']=WORK/'production-config-recovery-v1/ordinary-tools/qualified-tools/views'
directories['disjoint']=WORK/'production-config-recovery-v1/ordinary-tools/qualified-tools/disjoint'
active[0]=True
try:
    for name in ORDER:
        if name=='core':
            lock_path=ROOT/'compatibility/hia-toolchain-lock.json'
            lock=json.loads(lock_path.read_bytes())
            p=WORK/'production-config-recovery-v1/ordinary-tools/qualified-tools/core/native-compiler-rebuilt-2'
            assert sha(p.read_bytes())==lock['compiler_sha256']
            qualified[name]=dict(kind='original pinned Core identity gate',compiler_sha256=lock['compiler_sha256'],lock_sha256=sha(lock_path.read_bytes()))
        else:qualified[name]=mods[name].validate_compiler(directories[name])
        print(json.dumps(dict(profile=name,source_gate='PASS')),flush=True)
finally:active[0]=False
assert not blocked
capsules={}
def capsule(name,archive,manifest,field,embedded=None):
    row=json.loads(manifest.read_bytes());expected=dict(row[field])
    if embedded:expected[embedded]=dict(bytes=manifest.stat().st_size,sha256=sha(manifest.read_bytes()),mode=0o644)
    capsules[name]=dict(archive=localid(archive),manifest=localid(manifest),members_field=field,
        manifest_schema=row['schema'],embedded_manifest=embedded,member_count=len(expected),
        payload_bytes=sum(x['bytes'] for x in expected.values()))
    return expected
members={}
members['ordinary']=capsule('ordinary',ordinary/'raw-evidence.tar.xz',ordinary/'manifest.json','members')
members['kernel_vmviews']=capsule('kernel_vmviews',kernel/'qualified-kernel-vmviews.tar.xz',kernel/'manifest.json','files')
members['six']=capsule('six',DEST/'six-profile-qualified-trees.tar.xz',DEST/'six-profile-archive-index.json','files','archive-index.json')
members['additional']=capsule('additional',extra_archive,DEST/'additional-profile-closures.json','files')
profiles={}
ordinary_names=['report.json','compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2','candidate/candidate-seed.hepta','candidate/candidate-self.hepta']
for name in ORDER:
    compiler='native-compiler-rebuilt-2' if name=='core' else 'compiler-rebuilt-2'
    classification='release-admitted closure'
    if name in ('core','views','disjoint'):
        cap='ordinary';prefix='qualified-tools/'+name+'/'
        selected=['native-compiler-rebuilt-2'] if name=='core' else ordinary_names
    elif name=='kernel':
        cap='kernel_vmviews';prefix='kernel/'
        lock=json.loads(mods[name].LOCK.read_bytes())
        selected=['report.json',lock['compiler_source'],'compiler','compiler-rebuilt-1','compiler-rebuilt-2','B1.image.bin','B2.image.bin','B3.image.bin']
    elif name in ('subviews','capture','user-frame'):
        cap='additional';prefix='profiles/'+name+'/';selected=extra_origins[name]['required_files']
    else:
        cap='six';prefix='profiles/'+name+'/';selected=None
        if name!='irq':classification='complete manifest-bound qualification tree'
    keys=sorted(key for key in members[cap] if key.startswith(prefix)) if selected is None else [prefix+rel for rel in selected]
    assert keys and all(key in members[cap] for key in keys)
    assert prefix+compiler in keys
    profiles[name]=dict(capsule=cap,source_prefix=prefix,required_files=selected,classification=classification,
        output_directory='profiles/'+name,compiler=compiler,files=len(keys),
        payload_bytes=sum(members[cap][key]['bytes'] for key in keys),compiler_sha256=members[cap][prefix+compiler]['sha256'],
        validator_module=None if name=='core' else MODS[name],
        runtime_flag='--core-compiler' if name=='core' else '--'+name+'-compiler-dir')
catalog=dict(schema='heptakernel.production-runtime-toolchain-capsules.v1',status='INTEGRITY_VERIFIED',
    profile_order=list(ORDER),capsules=capsules,profiles=profiles,
    validator_inputs={p.relative_to(ROOT).as_posix():{k:v for k,v in localid(p).items() if k in ('bytes','sha256')} for p in sorted(sources)},
    original_reports_unchanged=True,original_locks_unchanged=True,
    new_compiler_invocations=0,new_subject_calls=0,new_guest_executions=0,
    all_profile_historical_trees_available=False)
write(DEST/'capsules.json',jsonbytes(catalog))
curation=dict(schema='heptakernel.production-runtime-toolchain-curation.v1',status='PASS',
    catalog=localid(DEST/'capsules.json'),profile_order=list(ORDER),source_qualifications=qualified,
    profile_source_directories={k:str(v) for k,v in directories.items()},source_gate_count=13,
    additional_closure_files=23,reused_six_archive=ident(six_archive),
    new_compiler_invocations=0,new_subject_calls=0,new_guest_executions=0,prohibited_events=blocked,
    profile_files={name:row['files'] for name,row in profiles.items()},
    profile_bytes={name:row['payload_bytes'] for name,row in profiles.items()},
    selection_uses_original_validator_required_bytes=True)
write(DEST/'curation-report.json',jsonbytes(curation))
print(json.dumps(dict(status='CAPSULES_PREPARED',catalog=curation['catalog'],
    additional_archive=localid(extra_archive),profile_files=curation['profile_files'],
    validator_inputs=len(sources),selected_files=sum(x['files'] for x in profiles.values())),sort_keys=True))
