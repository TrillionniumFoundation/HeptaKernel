#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile an anon-init caller without executing the privileged provider.

The contract-five caller imports the complete unchanged contract-three VM
owner. These two objects are not a closed graph: the VM owner retains seven
imports and its original dependencies. No ordinary gate is substituted.
"""
from __future__ import annotations
import argparse,json,re,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Anon-start qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootstrap_hia_anoncall as compiler_support
import anoncall_contract as contract
import disk_init_vm_frame_build_support as vm_owner
import vm_views_contract as vm_contract
sha,identity,write_json=vm_owner.sha,vm_owner.identity,vm_owner.write_json
SOURCE=ROOT/'src/disk_init_anon_start.hepta'
ABI=ROOT/'compatibility/disk-init-anon-start-abi.json'
EXPORT='native_disk_init_anon_start'
PROVIDER='native_disk_init_anon_init'
IMPORTS={PROVIDER:([6,6,7],1,30,1)}
EXPORTS={EXPORT:([7,7],1,30,0)}
SCHEMA='heptakernel.disk-init-anon-start-native.v1'

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),Path(contract.__file__).resolve(),
        Path(compiler_support.__file__).resolve(),compiler_support.LOCK,*vm_owner.source_paths()}

def source_paths():
    return sorted(own_source_paths()|set(compiler_support.input_paths())|
        set(vm_owner.compiler_support.input_paths()))

def source_binding():
    raw=SOURCE.read_bytes();c=json.loads(ABI.read_bytes())
    assert c['schema']=='heptakernel.disk-init-anon-start-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']==contract.PROFILE=='hepta.hia.program.anoncall.v1' and c['export']==EXPORT
    assert c['parameters']==['mutbuf','mutbuf'] and c['result']=='u64'
    assert c['effects']==['privilege','read','write','trap'] and c['exact_root_bytes']==[65600,16]
    assert c['system_regions']==dict(context=[0,40960],pool=[40960,12288],
        paging_header=[53248,64],claim=[53312,12288])
    assert c['observation_fields']==dict(calls=0,status=8)
    assert c['provider']==PROVIDER and c['provider_parameters']==['readbuf','readbuf','mutbuf']
    assert c['provider_root_bytes']==[12288,12288,40960]
    assert c['provider_result']=='full u64 preserved without truncation or remapping'
    assert c['shape_refusal']==-22 and c['counter_increment']=='u64 wrap immediately before provider'
    assert c['metadata']==dict(section='.hia.aabi',magic='HIAACW01',contract=5,abi_records=2,rel32_calls=1)
    assert (contract.SECTION,contract.MAGIC,contract.CONTRACT)==('.hia.aabi',b'HIAACW01',5)
    assert contract.TERMINALS=={PROVIDER:([6,6,7],1,30)}
    original=vm_owner.source_binding()
    provider=dict(source=str(vm_owner.SOURCE.relative_to(ROOT)),
        source_sha256=sha(vm_owner.SOURCE.read_bytes()),profile=vm_contract.PROFILE,
        section=vm_contract.SECTION,magic=vm_contract.MAGIC.decode(),contract=vm_contract.CONTRACT,
        exports=list(vm_owner.EXPORTS),imports=7,abi_records=10,rel32_calls=11,whole_object_preserved=True)
    assert c['provider_object']==provider
    assert provider['source_sha256']=='58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774'
    assert c['dependency_custody']==dict(preserved_vm_runtime_objects=64,preserved_predecessor_objects=85,
        added_caller_objects=1,final_native_objects=86,ordinary_gate_groups_unchanged=True,
        new_closed_ordinary_graph=False,mixed_profile_native_prelink_gate_claimed=False,
        cross_contract_binding='exact caller contract 5 import to unchanged provider contract 3 export')
    for name in ('shape_refusal_before_any_write','previous_status_preserved_until_provider_returns',
        'read_provider_roots_unchanged','paging_header_untouched','no_outer_zeroing_or_rollback',
        'privileged_success_requires_qemu'):
        assert c[name] is True
    assert c['root_contains_active_stack'] is False
    assert c['host_execution_policy']=='controlled C import only; transport credit and no privileged success claim'
    assert c['runtime_qualified'] is False and c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.anoncall.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[EXPORT.encode(),b'anon_start_read_word',b'anon_start_write_word']
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[PROVIDER.encode()]
    assert raw.count(b'"function":"'+PROVIDER.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,
        complete_provider_source_binding=original,provider_source=provider)

def compile_source(output,compiler,source,*,name='anon-start'):
    """Emit native compiler output; never call the resulting entrypoint."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();compiler_id=identity(compiler);source=bytes(source)
    source_path=output/(name+'.hepta');source_path.write_bytes(source);runs=[]
    for index in range(2):
        run=subprocess.run([str(compiler)],input=source,capture_output=True,env={'PATH':''},timeout=60)
        (output/f'compile-{index}.stdout').write_bytes(run.stdout)
        (output/f'compile-{index}.stderr').write_bytes(run.stderr)
        assert run.returncode==0 and not run.stderr and run.stdout.startswith(b'\x7fELF'),(run.returncode,run.stderr)
        runs.append(run.stdout)
    assert runs[0]==runs[1] and identity(compiler)==compiler_id
    path=output/(name+'.o');path.write_bytes(runs[0])
    observed=contract.inspect_object(runs[0],imports=IMPORTS,exports=EXPORTS)
    assert len(observed['records'])==2 and len(observed['relocations'])==1
    return dict(path=str(path),object_sha256=sha(runs[0]),source=identity(source_path),
        source_sha256=sha(source),compiler=compiler_id,empty_PATH_identical_compiles=2,
        contract=observed,text_bytes=observed['text_bytes'],text_sha256=observed['text_sha256'],
        actual_privileged_executions=0)

def bind_provider(caller,provider):
    """Observe exact contract 5 -> 3 custody, without claiming a native gate."""
    caller_raw=Path(caller['path']).read_bytes();provider_raw=Path(provider['path']).read_bytes()
    assert sha(caller_raw)==caller['object_sha256'] and sha(provider_raw)==provider['object_sha256']
    incoming=contract.inspect_object(caller_raw,imports=IMPORTS,exports=EXPORTS)
    original=vm_contract.inspect_object(provider_raw,imports=vm_owner.IMPORTS,exports=vm_owner.EXPORTS)
    assert incoming==caller['contract'] and original==provider['contract']
    source=[r for r in incoming['records'] if r['kind']==1 and r['name']==PROVIDER]
    target=[r for r in original['records'] if r['kind']==2 and r['name']==PROVIDER]
    assert len(source)==len(target)==1
    source,target=source[0],target[0]
    assert source['contract']==5 and target['contract']==3
    for field in ('parameters','result','effects','register_words'):
        assert source[field]==target[field]
    assert (source['parameters'],source['result'],source['effects'],source['register_words'])==([6,6,7],1,30,6)
    assert len(incoming['records'])==2 and len(incoming['relocations'])==1
    assert len(original['records'])==10 and len(original['relocations'])==11
    return dict(name=PROVIDER,caller_contract=5,provider_contract=3,
        parameters=source['parameters'],result=source['result'],effects=source['effects'],register_words=6,
        caller_object_sha256=sha(caller_raw),provider_object_sha256=sha(provider_raw),
        caller_text_sha256=incoming['text_sha256'],provider_text_sha256=original['text_sha256'],
        caller_metadata_section=contract.SECTION,provider_metadata_section=vm_contract.SECTION,
        complete_provider_exports=list(vm_owner.EXPORTS),provider_import_names=list(vm_owner.IMPORTS),
        provider_abi_records=10,provider_relocations=11,provider_imports=7,
        ordinary_gate_groups_unchanged=True,new_closed_ordinary_graph=False,
        mixed_profile_native_prelink_gate_claimed=False,
        structural_binding_only=True,actual_privileged_executions=0)

def build(output,*,anoncall_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,actual_privileged_executions=0,native_prelink_gate=False,
        unified_mixed_profile_gate_claimed=False,full_linux_acceptance='HOLD')
    try:
        directory=Path(anoncall_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
        qualification=compiler_support.validate_compiler(directory)
        binding=source_binding();inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        caller=compile_source(output/'objects',compiler,SOURCE.read_bytes())
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,
            compiler=identity(compiler),compiler_qualification=qualification,caller=caller,
            compile_files={p.name:identity(p) for p in sorted((output/'objects').iterdir()) if p.is_file()},
            new_native_object_count=1,complete_runtime_native_objects_required=86,
            original_provider_not_executed=True,provider_binding_requires_preserved_runtime=True)
        verify(result)
        result['every_source_compiler_and_output_reread']=True
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(p.relative_to(ROOT)) for p in own_source_paths()}<=set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert identity(result['compiler']['path'])==result['compiler']
    assert result['compiler_qualification']==compiler_support.validate_compiler(Path(result['compiler']['path']).parent)
    row=result['caller'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['compiler']==result['compiler']
    assert row['empty_PATH_identical_compiles']==2 and row['actual_privileged_executions']==0
    assert row['source_sha256']==sha(SOURCE.read_bytes())
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    observed=contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert observed==row['contract'] and len(observed['records'])==2 and len(observed['relocations'])==1
    assert (row['text_bytes'],row['text_sha256'])==(observed['text_bytes'],observed['text_sha256'])
    assert set(result['compile_files'])=={'anon-start.hepta','anon-start.o',
        'compile-0.stdout','compile-0.stderr','compile-1.stdout','compile-1.stderr'}
    for name,receipt in result['compile_files'].items():
        assert identity(receipt['path'])==receipt
        if name.endswith('.stdout'):assert Path(receipt['path']).read_bytes()==raw
        if name.endswith('.stderr'):assert receipt['bytes']==0
    assert result['new_native_object_count']==1 and result['complete_runtime_native_objects_required']==86
    assert result['original_provider_not_executed'] and result['provider_binding_requires_preserved_runtime']
    assert not result['runtime_qualified'] and not result['native_prelink_gate']
    assert not result['unified_mixed_profile_gate_claimed']
    assert result['guest_executions']==result['actual_privileged_executions']==0
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--anoncall-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=build(args.output,anoncall_compiler_dir=args.anoncall_compiler_dir)
    print(json.dumps(dict(status=result['status'],new_objects=result['new_native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],actual_privileged_executions=0)))
if __name__=='__main__':main()
