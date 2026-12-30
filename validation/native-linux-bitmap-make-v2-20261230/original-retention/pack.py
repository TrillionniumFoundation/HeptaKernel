import argparse, hashlib, io, json, stat, tarfile
from pathlib import Path

def identity(path):
    raw=path.read_bytes()
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=stat.S_IMODE(path.stat().st_mode))

parser=argparse.ArgumentParser()
roles=('repo','build','native','replay','tools','cases_preflight','reference_preflight','harness_preflight','reference_preflight_build','independent_preflight')
for name in (*roles,'output'):parser.add_argument('--'+name.replace('_','-'),required=True)
args=parser.parse_args()
roots={name:Path(getattr(args,name)).resolve() for name in roles}
build=json.loads((roots['build']/'report.json').read_bytes())
native=json.loads((roots['native']/'report.json').read_bytes())
replay=json.loads((roots['replay']/'report.json').read_bytes())
assert build['status']=='COMPILED' and build['hia_compiler_processes']==18 and build['native_prelink_calls']==6
assert native['status']=='PASS' and native['hia_calls']==native['hia_attempts']==native['hia_returns']==19026
assert native['original_c_calls']==native['original_c_attempts']==native['original_c_returns']==18301
assert native['protected_hia_calls']==361 and native['protected_original_c_calls']==106
assert native['raw_pointer_calls']==137 and native['persistent_calls']==12 and native['incorrect_calls']==5
assert replay['status']=='PASS' and replay['replayed_hia_calls']==19026 and replay['replayed_original_c_calls']==18301
audit=replay['execution_audit']
assert audit['static_decoder_subprocess_attempts']==18 and audit['rejected_attempts']==0
assert audit['scope_completed'] is True and audit['active'] is False
assert len(build['source_inputs'])==89
for role in ('ordinary_report','protected_report'):
    part=json.loads(Path(native[role]['path']).read_bytes())
    assert part['status']=='PASS' and part['source_inputs']==build['source_inputs']
for relative,row in build['source_inputs'].items():
    actual=identity(roots['repo']/relative)
    assert actual['bytes']==row['bytes'] and actual['sha256']==row['sha256'],relative
reference=json.loads(Path(native['reference_report']['path']).read_bytes())
preliminary=json.loads((roots['reference_preflight_build']/'report.json').read_bytes())
assert reference['status']==preliminary['status']=='BUILT'
assert reference['original_c_compilations']==preliminary['original_c_compilations']==2
assert reference['library']['sha256']==preliminary['library']['sha256']
files={}
for role,root in roots.items():
    if role=='repo':continue
    for path in sorted(root.rglob('*')):
        if path.is_dir():continue
        assert stat.S_ISREG(path.lstat().st_mode),str(path)
        files[role.replace('_','-')+'/'+path.relative_to(root).as_posix()]=path
delivery=['.github/workflows/native-linux-bitmap-word-access-v1.yml','docs/native-linux-bitmap-word-access-v1.md',
 'src/linux_bitmap_word_access_v1.hepta','tools/author_linux_bitmap_word_access_v1.py','compatibility/native-linux-bitmap-word-access-v1-abi.json',
 'tests/linux_bitmap_word_access_v1_cases.py','tests/test_linux_bitmap_word_access_v1_cases.py',
 'tests/linux_bitmap_value_v1_reference.py','tests/test_linux_bitmap_value_v1_reference.py','tests/test_linux_bitmap_word_access_v1_native.py']
for relative in delivery:files['delivery-source/'+relative]=roots['repo']/relative
for relative in sorted(build['source_inputs']):files['bound-source/'+relative]=roots['repo']/relative
capsule=roots['repo']/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'
for name in ('raw-evidence.tar.xz','manifest.json'):files['original-toolchain-capsule/'+name]=capsule/name
files['retention/pack.py']=Path(__file__).resolve()
output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
archive=output/'raw-evidence.tar.xz';index={name:identity(path) for name,path in files.items()}
with archive.open('xb') as sink:
    with tarfile.open(fileobj=sink,mode='w:xz',format=tarfile.PAX_FORMAT,preset=1) as target:
        for name,path in sorted(files.items()):
            raw=path.read_bytes();assert identity(path)==index[name]
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=index[name]['mode'];info.mtime=0
            target.addfile(info,io.BytesIO(raw))
seen=set()
with tarfile.open(archive,'r:xz') as source:
    for member in source:
        assert member.name in index and member.name not in seen and member.isfile() and not member.linkname and not member.issparse()
        wanted=index[member.name];raw=source.extractfile(member).read(member.size+1)
        assert len(raw)==member.size==wanted['bytes'] and member.mode==wanted['mode']
        assert hashlib.sha256(raw).hexdigest()==wanted['sha256'] and raw==files[member.name].read_bytes()
        seen.add(member.name)
assert seen==set(index)
manifest=dict(schema='heptakernel.bitmap-word-access-native-retention.v1',status='ARCHIVE_READBACK_PASS',archive=identity(archive),
 members=len(index),logical_bytes=sum(row['bytes'] for row in index.values()),files=index,
 build_report=identity(roots['build']/'report.json'),native_report=identity(roots['native']/'report.json'),
 replay_report=identity(roots['replay']/'report.json'),original_roots={key:str(path) for key,path in roots.items()},
 bound_source_inputs=89,qualified_campaign_c_compilations=2,separate_reference_preflight_c_compilations=2,
 preliminary_reference_is_campaign_proof=False,independent_preflight_is_native_qualification=False,new_compiler_calls=0,new_subject_calls=0,
 new_original_c_calls=0,new_guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD',
 self_contained_restoration=False,fresh_location_restoration_tested=False)
(output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
print(json.dumps({key:value for key,value in manifest.items() if key!='files'},sort_keys=True))
