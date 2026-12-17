from __future__ import annotations
import hashlib,json,os,sys,tarfile,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent;SOURCE=TASK/'source'
OUTPUT=TASK/'output';OUTPUT.mkdir()
PREFLIGHT=Path('/data/heptakernel-284970-build/fionbio-runtime-preflight19')
PREVIOUS=Path('/data/heptakernel-284970-build/fionbio106-inventory-eba0b32-components-v2')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def save(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def freeze(directory,manifest,aliases=()):
    actual={str(path.relative_to(directory)) for path in directory.rglob('*') if path.is_file() or path.is_symlink()}
    assert actual==set(manifest),(len(actual),len(manifest),sorted(actual-set(manifest))[:10],sorted(set(manifest)-actual)[:10])
    for relative,row in manifest.items():
        path=directory/relative
        if row['mode']=='120000':
            assert path.is_symlink();raw=os.readlink(path).encode()
        else:
            assert row['mode'] in ('100644','100755')
            assert not path.is_symlink() or relative in aliases
            raw=path.read_bytes()
            if relative not in aliases:assert bool(path.stat().st_mode&0o111)==(row['mode']=='100755')
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and git_blob(raw)==row['git_blob_sha1'],relative
    return len(actual)
steps=[]
report=dict(schema='heptakernel.fionbio106-real-stack-physical-components.v1',status='FAIL',
    source=str(SOURCE),preflight_source=str(PREFLIGHT/'source'),input_component=str(PREVIOUS),
    source_constant_overrides=False,original_reports_rewritten=False,source_policy_assertions_relaxed=False,
    original_ELF_files_unchanged=True,original_105_checkers_unchanged=True,
    native_compiler_executions=0,linked_images_generated=0,guest_executions=0,privileged_host_executions=0,
    runtime_qualified=False,full_linux_acceptance='HOLD',
    scope='Original actual106 ELF64/ELF32 pair; fresh full physical/syscall/boot/fault proof execution')
try:
    source_freeze_raw=(PREFLIGHT/'source-freeze.json').read_bytes()
    source_manifest=json.loads(source_freeze_raw)['all_files'];assert len(source_manifest)==3023
    candidate_manifest=json.loads((TASK/'candidate-source-freeze.json').read_bytes())['all_files']
    assert set(candidate_manifest)==set(source_manifest)
    assert {name for name in source_manifest if source_manifest[name]!=candidate_manifest[name]}=={'tools/check_disk_init_fionbio_syscall_exit_stack.py'}
    assert candidate_manifest['tools/check_disk_init_fionbio_syscall_exit_stack.py']['git_blob_sha1']=='1e1105a791092847df55065f7d2059f2fb065333'
    source_freeze=identity(PREFLIGHT/'source-freeze.json')
    assert (TASK/'preflight-source-freeze.json').read_bytes()==source_freeze_raw
    aliases=json.loads((TASK/'source-aliases.json').read_bytes())
    assert set(aliases)=={'src/disk_init_nonblock.hepta','compatibility/disk-init-nonblock-abi.json',
        'src/disk_init_fionbio.hepta','compatibility/disk-init-fionbio-abi.json'}
    assert freeze(PREFLIGHT/'source',source_manifest)==freeze(SOURCE,candidate_manifest,aliases)==3023
    for relative,row in aliases.items():
        path=SOURCE/relative
        assert path.is_symlink() and os.readlink(path)==row['target'] and identity(path)==row['identity']
    report['candidate_source_freeze']=identity(TASK/'candidate-source-freeze.json');report['new106_checker_only_overlay']=True
    report['source_freeze']=source_freeze;report['source_files']=3023;report['source_aliases']=aliases
    report['overlay']=identity(PREFLIGHT/'overlay.json')
    assert (TASK/'preflight-overlay.json').read_bytes()==(PREFLIGHT/'overlay.json').read_bytes()
    original_report_raw=(PREVIOUS/'output/report.json').read_bytes()
    assert sha(original_report_raw)=='107a1e6df2ce9c69eed304599c9f8203ce84d4c1484e7c627cd7080eb8484459'
    previous=json.loads(original_report_raw);assert previous['status']=='PASS'
    original_manifest=json.loads((PREVIOUS/'artifact-manifest.json').read_bytes())['files']
    for relative,row in original_manifest.items():assert identity(PREVIOUS/relative)==row
    executable_raw=(PREVIOUS/'output/executable-binding.json').read_bytes()
    executable=json.loads(executable_raw)
    assert executable['linked']==previous['links']['fionbio106']['elf']
    assert executable['image']==previous['links']['fionbio106']['elf32']
    assert [row['bits'] for row in executable['executable_binding']['images']]==[64,32]
    assert all(len(row['native'])==106 for row in executable['executable_binding']['images'])
    assert executable['executable_binding']['images'][0]['native']==executable['executable_binding']['images'][1]['native']
    inputs={name:identity(PREVIOUS/'output'/name) for name in
        ('report.json','executable-binding.json','fionbio106.elf','fionbio10632.elf',
         'fionbio106-boot.o','inventory106.json','complete-native-rows-64.json','complete-native-rows-32.json')}
    report['input_files']=inputs
    for name in ('report.json','executable-binding.json','inventory106.json'):
        (OUTPUT/('input-'+name)).write_bytes((PREVIOUS/'output'/name).read_bytes())
    sys.path[:0]=[str(SOURCE/'tools'),str(SOURCE/'tests')]
    import build_disk_init_fionbio_runtime as outer
    import check_disk_init_fionbio_syscall_exit_stack as syscall_stack
    import check_disk_init_boot_stack as boot_stack
    import check_disk_init_fault_stack as fault_stack
    critical={'tools/build_disk_init_fionbio_runtime.py':'63baea61975574b9fd1a7ba3cfb5833a7c863282',
        'tools/check_disk_init_fionbio_syscall_exit_stack.py':'1e1105a791092847df55065f7d2059f2fb065333',
        'tools/check_disk_init_boot_stack.py':'b41dfd874958eb763d0dcfe1b45080534fabd930',
        'tools/check_disk_init_fault_stack.py':'a554079d9d1dd54ebfb1746bae0e07279d617fb4',
        'tools/check_disk_init_nonblock_syscall_exit_stack.py':'8687d543d04766728703786df24ae3bc3d3fdfd2',
        'tools/check_disk_init_syscall_exit_stack.py':'df6eeb0099c4bf3e771e319ea084678502f9dcec'}
    for relative,blob in critical.items():assert git_blob((SOURCE/relative).read_bytes())==blob,relative
    report['critical_source_blobs']=critical
    for relative in critical:
        target=OUTPUT/'source-proofs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((SOURCE/relative).read_bytes())
    def phase(name,operation):
        step=dict(name=name,status='RUNNING',started_ns=time.monotonic_ns());steps.append(step)
        save(OUTPUT/'steps.json',steps)
        try:
            value=operation();save(OUTPUT/(name+'.json'),value)
            assert json.loads((OUTPUT/(name+'.json')).read_bytes())==value
            step.update(status='PASS',finished_ns=time.monotonic_ns(),output=identity(OUTPUT/(name+'.json')))
            return value
        except BaseException as error:
            step.update(status='FAIL',finished_ns=time.monotonic_ns(),error=repr(error),traceback=traceback.format_exc())
            raise
        finally:save(OUTPUT/'steps.json',steps)
    physical=phase('physical',lambda:outer.physical_binding(executable['linked']['path']))
    syscall=phase('syscall-exit-stack',lambda:syscall_stack.prove(executable,physical,
        expected_exit_kind='hia-exit-publish-v1',expected_callback_kind='hia-callback-observe-v1',
        expected_finish_kind='hia-callback-finish-v1',expected_stop_kind='hia-stop-start-v1',
        expected_tls_kind='hia-tls-get-frame-v1'))
    boot=phase('boot-stack',lambda:boot_stack.prove(executable,physical['symbols'],
        expected_stop_kind='hia-stop-start-v1'))
    fault=phase('fault-stack',lambda:fault_stack.prove(executable,physical,
        expected_capture_kind='hia-fault-publish-v1',expected_stop_kind='hia-stop-start-v1'))
    assert syscall['status']==boot['status']==fault['status']=='PASS'
    assert syscall['schema']=='heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'
    assert freeze(PREFLIGHT/'source',source_manifest)==freeze(SOURCE,candidate_manifest,aliases)==3023
    assert (PREFLIGHT/'source-freeze.json').read_bytes()==source_freeze_raw
    assert identity(PREFLIGHT/'source-freeze.json')==source_freeze
    assert (PREVIOUS/'output/report.json').read_bytes()==original_report_raw
    assert (PREVIOUS/'output/executable-binding.json').read_bytes()==executable_raw
    for name,row in inputs.items():assert identity(PREVIOUS/'output'/name)==row
    for relative,row in aliases.items():
        assert os.readlink(SOURCE/relative)==row['target'] and identity(SOURCE/relative)==row['identity']
    for relative,row in original_manifest.items():assert identity(PREVIOUS/relative)==row
    report.update(status='PASS',steps=steps,complete106_rows_retained=True,
        all_source_and_input_files_reread=True,source_aliases_reread=True,
        original_component_files_reread=len(original_manifest),actual_proof_components=4)
except BaseException as error:
    report.update(status='FAIL',steps=steps,error=repr(error),traceback=traceback.format_exc())
    raise
finally:
    save(OUTPUT/'report.json',report)
    evidence=[path for path in TASK.iterdir() if path.is_file()]
    evidence.extend(path for path in OUTPUT.rglob('*') if path.is_file())
    entries={str(path.relative_to(TASK)):identity(path) for path in sorted(set(evidence))
        if path.name not in ('artifact-manifest.json','artifacts.tar.gz','archive-index.json')}
    save(TASK/'artifact-manifest.json',dict(schema='heptakernel.fionbio106-stack-component-artifacts.v1',files=entries))
    archive=TASK/'artifacts.tar.gz'
    with tarfile.open(archive,'w:gz') as tar:
        for relative in entries:tar.add(TASK/relative,arcname=relative,recursive=False)
        tar.add(TASK/'artifact-manifest.json',arcname='artifact-manifest.json',recursive=False)
    index=dict(status=report['status'],report=identity(OUTPUT/'report.json'),
        manifest=identity(TASK/'artifact-manifest.json'),archive=identity(archive),
        files=len(entries),steps=[dict(name=row['name'],status=row['status']) for row in steps],
        guest_executions=0,runtime_qualified=False)
    save(TASK/'archive-index.json',index)
    print(json.dumps(index,sort_keys=True),flush=True)
