#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain exact inputs, fresh compilation and whole-entry modeled materialization.

The emitted Kernel ELF is compiled but never called here. Register/MMIO traces
are explicitly modeled. Actual provider composition and guest/default admission
remain separate obligations.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, os, re, stat, struct, subprocess, sys, time, traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('CI requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_exec_materialize_v1 as author
import bootstrap_hia_kernel as kernel
import restore_hia_production_runtime_toolchains_v1 as restoration
WORKFLOW='.github/workflows/native-disk-init-exec-materialize-v1.yml'
SOURCE='src/disk_init_exec_materialize_v1.hepta'
TEST='tests/test_disk_init_exec_materialize_source_v1.py'
SELF='tools/exec_materialize_v1_ci.py'
SOURCE_SHA='b8cbd6cefdfe22b1ae2ed115a341f0b91ed77392817ba84ee94a4c5b9850e7b8'
OBJECT_SHA='47de3f88eb6d5f941bf152a449656b125305b793348f0fdff54bd379ad5723f0'
SCHEMA='heptakernel.exec-materialize-ci.v1'
sha=lambda b:hashlib.sha256(b).hexdigest()
def write(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def regular(path):
    mode=path.lstat().st_mode
    assert stat.S_ISREG(mode) and not path.is_symlink(),str(path)
    return path.read_bytes()
def identity(path):
    raw=regular(path)
    return dict(bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(path.stat().st_mode))
def git(*args):
    return subprocess.run(['git','-C',str(ROOT),*args],check=True,capture_output=True,timeout=30).stdout
def paths():
    catalog,_=restoration.load_catalog()
    result=set(author.PINS)|{
        WORKFLOW,SELF,SOURCE,TEST,'compatibility/disk-init-exec-materialize-v1-abi.json',
        'tools/author_disk_init_exec_materialize_v1.py',
        'tools/author_disk_init_exec_joint_frames_v1.py',
        'tests/test_disk_init_exec_joint_frames_source_v1.py',
        'src/pmm_multi_arena.hepta','tools/bootstrap_hia_kernel.py',
        'tools/restore_hia_production_runtime_toolchains_v1.py',
        'tools/ext2_dir_whole_call_dispatch_v1_cpl3_ci.py',
        str(restoration.CATALOG.relative_to(ROOT)),
    }|set(catalog['validator_inputs'])
    for item in catalog['capsules'].values():
        result.update((item['archive']['path'],item['manifest']['path']))
    for name in result:
        restoration.safe_name(name)
    return sorted(result)
def freeze(out):
    commit=git('rev-parse','HEAD').decode().strip()
    assert commit==os.environ['GITHUB_SHA']
    git('diff','--exit-code','HEAD')
    assert Path(git('rev-parse','--show-toplevel').decode().strip()).resolve()==ROOT
    manifest={}
    for name in paths():
        path=ROOT/name
        raw=regular(path)
        assert raw==git('show','HEAD:'+name),('input differs from checkout',name)
        target=out/'inputs'/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw);target.chmod(stat.S_IMODE(path.stat().st_mode))
        manifest[name]=identity(path)
    write(out/'inputs.json',manifest)
    write(out/'environment.json',dict(commit=commit,tree=git('rev-parse','HEAD^{tree}').decode().strip(),
        python=sys.version,executable=str(Path(sys.executable).resolve()),
        run_id=os.environ.get('GITHUB_RUN_ID'),run_attempt=os.environ.get('GITHUB_RUN_ATTEMPT'),
        original_profiles_and_consumers_changed=False))
    return manifest
def verify_inputs(out,manifest):
    assert sorted(manifest)==paths()
    for name,wanted in manifest.items():
        assert identity(ROOT/name)==identity(out/'inputs'/name)==wanted,('input readback',name)
    git('diff','--exit-code','HEAD')
def check_workflow(out):
    raw=regular(ROOT/WORKFLOW);data=json.loads(raw)
    assert data['permissions']=={'contents':'read'}
    assert data['on']['push']['branches']==['main']
    assert set(paths())<=set(data['on']['push']['paths'])
    assert all('*' not in p for p in data['on']['push']['paths'])
    scripts=0
    for i,step in enumerate(data['jobs']['materialize']['steps']):
        if 'run' in step:
            body=step['run']
            (out/('workflow-step-%02d.sh'%i)).write_text(body)
            subprocess.run(['/usr/bin/bash','-n'],input=body,text=True,check=True,timeout=10)
            scripts+=1
    for name in paths():
        if name.endswith('.py'):ast.parse(regular(ROOT/name),filename=name)
    source,abi=author.compose()
    assert source==regular(ROOT/SOURCE) and sha(source)==SOURCE_SHA and len(source)==59398
    assert abi==json.loads(regular(author.ABI))
    write(out/'static.json',dict(status='STATIC_PASS',scripts=scripts,source_bytes=len(source),
        source_sha256=sha(source),input_count=len(paths())))
def capture(out,label,argv,*,input_bytes=None,timeout=1800):
    log=out/'commands'/label;log.mkdir(parents=True,exist_ok=False)
    record=dict(label=label,argv=[str(a) for a in argv],cwd=str(ROOT),returncode=None,
        stdin_bytes=0 if input_bytes is None else len(input_bytes),
        stdin_sha256=None if input_bytes is None else sha(input_bytes))
    if input_bytes is not None:(log/'stdin').write_bytes(input_bytes)
    started=time.monotonic()
    try:
        with (log/'stdout').open('wb') as stdout,(log/'stderr').open('wb') as stderr:
            result=subprocess.run(record['argv'],input=input_bytes,stdout=stdout,stderr=stderr,cwd=ROOT,
                env={**os.environ,'LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'},timeout=timeout)
        record['returncode']=result.returncode
    except BaseException:
        record['failure']=traceback.format_exc()
        raise
    finally:
        record['elapsed_seconds']=time.monotonic()-started
        for name in ('stdout','stderr'):
            if (log/name).is_file():record[name]=identity(log/name)
        write(log/'command.json',record)
    assert result.returncode==0,('command failed',label,result.returncode)
    return log
def compile_twice(out):
    directory=out/'toolchains/profiles/kernel'
    before=kernel.validate_compiler(directory)
    write(out/'kernel-qualification-before.json',before)
    source=regular(ROOT/SOURCE)
    assert sha(source)==SOURCE_SHA
    objects=[]
    for i in range(2):
        log=capture(out,'compile-'+str(i),[directory/'compiler-rebuilt-2'],input_bytes=source,timeout=60)
        raw=regular(log/'stdout');objects.append(raw)
        assert regular(log/'stderr')==b''
        assert raw.startswith(b'\x7fELF') and len(raw)==41704 and sha(raw)==OBJECT_SHA
    after=kernel.validate_compiler(directory)
    write(out/'kernel-qualification-after.json',after)
    assert before==after and objects[0]==objects[1]
    write(out/'native-compilation.json',dict(status='FRESH_DOUBLE_COMPILE_PASS',
        compiler_invocations=2,object_bytes=len(objects[0]),object_sha256=sha(objects[0]),
        source_sha256=sha(source),complete_original_qualification_unchanged=True,
        generated_subject_calls=0,guest_executions=0))
def check_saved(out):
    campaign=out/'source-model'
    raw=regular(campaign/'report.json');report=json.loads(raw)
    assert report['status']=='MATERIALIZER_SOURCE_MODEL_PASS'
    assert report['fixed_cases']==51 and report['rejected_controls']==4 and len(report['cases'])==55
    assert report['source_sha256']==SOURCE_SHA
    assert report['original_model_sha256']=='08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796'
    assert report['guest_executions']==report['native_calls']==report['actual_hardware_stores']==0
    assert report['actual_provider_composition_qualified'] is False
    assert report['default_runtime_integrated'] is False and report['full_linux_acceptance']=='HOLD'
    controls={'skip-last-pt-word','skip-last-word','truncate-handoff-status','skip-eighth-page'}
    observed_controls=set();seen=set();positives=refusals=0
    names={'context','work','root'}|{'old'+str(i) for i in range(6)}|{'new'+str(i) for i in range(8)}
    for row in report['cases']:
        key=(row['control'],row['name']);assert key not in seen;seen.add(key)
        directory=campaign/((row['control']+'-') if row['control'] else '')/row['name']
        assert row==json.loads(regular(directory/'trace.json'))
        assert row['helper_counter_resets']==0 and row['entry_instructions']<20000000
        assert row['native_calls']==row['guest_executions']==0
        assert row['actual_provider_composition_qualified'] is False
        assert len(row['arguments'])==6 and set(row['modeled_registers'])=={'cr0','cr3','cr4','efer','rflags'}
        layout=row['modeled_region_layout']
        assert len(layout)==17 and {r['name'] for r in layout}==names
        if row['expected_no_payload'] and row['control'] is None:
            assert row['modeled_payload_reads']==row['modeled_word_stores']==0
        if row['control'] is None and (row['arguments'][3]!=122880 or row['arguments'][5]!=522800 or row['arguments'][0] or row['arguments'][1]):
            assert not row['modeled_privileged_reads']
        assert {p.stem for p in directory.glob('*.before')}==names
        assert {p.stem for p in directory.glob('*.after')}==names
        before={n:regular(directory/(n+'.before')) for n in names}
        after={n:regular(directory/(n+'.after')) for n in names}
        assert len(before['context'])==122880 and len(before['work'])==522800 and len(before['root'])==24576
        assert all(len(before[n])==4096 for n in names if n.startswith(('new','old')))
        reads=json.loads(regular(directory/'reads.json'));writes=json.loads(regular(directory/'writes.json'))
        assert len(reads)==row['modeled_payload_reads'] and len(writes)==row['modeled_word_stores']
        # Input and translation bytes are never destinations, so every recorded
        # read can be independently matched to the retained pre-entry arrays.
        for name,offset,value in reads:
            assert name in names and not name.startswith('new') and offset%4==0
            assert struct.unpack_from('<I',before[name],offset)[0]==value
        replay={n:bytearray(v) for n,v in before.items()}
        for name,offset,old,value in writes:
            assert name.startswith('new') and name in names and offset%4==0 and 0<=offset<4096
            assert struct.unpack_from('<I',replay[name],offset)[0]==old
            struct.pack_into('<I',replay[name],offset,value)
        assert {n:bytes(v) for n,v in replay.items()}==after
        if row['control']:
            assert row['control'] in controls and row['failure'] is not None
            observed_controls.add(row['control'])
            changed=regular(campaign/(row['control']+'.hepta'))
            assert sha(changed)==row['source_sha256'] and sha(changed)!=SOURCE_SHA
        else:
            assert row['failure'] is None and row['status']==row['expected']
            assert row['source_sha256']==SOURCE_SHA
            if row['status']:
                refusals+=1
                assert not writes and before==after
            else:
                positives+=1;assert len(writes)==8192
                for i in range(8):
                    start=24576+4096*i if i<6 else 86080+4096*(i-6)
                    assert after['new'+str(i)]==before['work'][start:start+4096]
                    assert [x[1] for x in writes if x[0]=='new'+str(i)]==list(range(0,4096,4))
                assert all(after[n]==before[n] for n in names if not n.startswith('new'))
    assert observed_controls==controls and positives==4 and refusals==47
    result=dict(status='SAVED_MODELED_ARRAY_READBACK_PASS',fixed_cases=51,rejected_controls=4,
        positive_cases=4,zero_store_refusals=47,complete_input_and_output_replay=True,
        report_sha256=sha(raw),native_subject_calls=0,guest_executions=0,actual_hardware_stores=0)
    write(out/'saved-readback.json',result)
    return result
def run(out):
    assert not out.exists() and out.is_absolute() and out==out.resolve()
    assert out!=ROOT and not out.is_relative_to(ROOT)
    assert not any(k.startswith('HEPTA_HIA_') for k in os.environ)
    out.mkdir(parents=True,mode=0o700)
    receipt=dict(schema=SCHEMA,status='FAIL',native_subject_calls=0,guest_executions=0,
        actual_hardware_stores=0,hardware_publications=0,actual_provider_composition_qualified=False,
        default_runtime_integrated=False,full_linux_acceptance='HOLD')
    try:
        manifest=freeze(out);check_workflow(out)
        py=[sys.executable,'-I','-S','-B']
        capture(out,'restore-toolchains',py+[ROOT/'tools/restore_hia_production_runtime_toolchains_v1.py',
            '--output',out/'toolchains'])
        restored=json.loads(regular(out/'toolchains/report.json'))
        assert restored['status']=='PASS' and restored['restored_files']==3422
        assert len(restored['qualifications'])==13
        compile_twice(out)
        capture(out,'source-model',py+[ROOT/TEST,'--output',out/'source-model'])
        saved=check_saved(out)
        capture(out,'verify-toolchains',py+[ROOT/'tools/restore_hia_production_runtime_toolchains_v1.py',
            '--verify-only',out/'toolchains'])
        verify_inputs(out,manifest)
        assert kernel.validate_compiler(out/'toolchains/profiles/kernel')==json.loads(regular(out/'kernel-qualification-before.json'))
        receipt.update(status='MATERIALIZER_CI_PASS',compiler_invocations=2,fixed_cases=51,rejected_controls=4,
            complete_input_readback=True,source_input_count=len(manifest),saved_readback=saved,
            source_sha256=SOURCE_SHA,object_sha256=OBJECT_SHA,object_bytes=41704)
    except BaseException:
        receipt['failure']=traceback.format_exc()
        raise
    finally:
        write(out/'report.json',receipt)
    return receipt
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    result=run(args.output)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
