#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit owner v2 binding; preserve v1 and its native verification algorithms."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_domain_owner_build_support as legacy
sha,identity,elf=legacy.sha,legacy.identity,legacy.elf
disjoint,stack,unified=legacy.disjoint,legacy.stack,legacy.unified
write_json=legacy.write_json
SOURCE=ROOT/'src/default_task_domain_owner_v2.hepta'
ABI=ROOT/'compatibility/default-task-domain-owner-v2-abi.json'
DOC=ROOT/'docs/native-default-task-domain-owner-v2.md'
SCHEMA='heptakernel.default-task-domain-owner-native.v2'
SOURCE_SHA256='393f2ec0923032c30679b03d4ed69e4aff86f5eeab73721b116f532066d4b18a'
ABI_SHA256='8d70a02b18e9a5b53288d94de9fe867960b551b298c66336cb322be838dcefdb'
EXPORTS,LINK_ORDER,RECORDS=legacy.EXPORTS,legacy.LINK_ORDER,legacy.RECORDS
compile_source=legacy.compile_source
inspect_object=legacy.inspect_object
text_bindings=legacy.text_bindings
admit_and_link_static=legacy.admit_and_link_static
measure_stack=legacy.measure_stack


def source_paths():
    contract=json.loads(ABI.read_bytes())
    return sorted(set(legacy.source_paths())|{ROOT/name for name in contract['original_owner']}|
        {SOURCE,ABI,DOC,Path(__file__).resolve()})


def python_function_bytes(raw,name):
    lines=raw.splitlines(keepends=True)
    node=next(x for x in ast.parse(raw).body if isinstance(x,ast.FunctionDef) and x.name==name)
    return b''.join(lines[node.lineno-1:node.end_lineno])


def split_source(original):
    """Two sequential splits with reversible captured-parameter alpha names."""
    def alpha(raw,rename):
        pattern=rb'\b(?:'+b'|'.join(re.escape(name) for name in rename)+rb')\b'
        result=re.sub(pattern,lambda match:rename[match[0]],raw)
        inverse={value:key for key,value in rename.items()}
        assert len(inverse)==len(rename)
        reverse_pattern=rb'\b(?:'+b'|'.join(re.escape(name) for name in inverse)+rb')\b'
        assert re.sub(reverse_pattern,lambda match:inverse[match[0]],result)==raw
        return result
    claimed=legacy.function_bytes(original,'do_claimed_ok')
    claimed_mark=b'  v5:u64 = const() {"value":4992}\n'
    assert claimed.count(claimed_mark)==1
    claimed_head,claimed_tail=claimed.split(claimed_mark,1)
    claimed_prefix=(claimed_head+
        b'  v5:bool = call(v0,v2,v4) {"function":"do_claimed_after_metadata"}\n'
        b'  ret(v5)\nend')
    claimed_helper=(b'fn do_claimed_after_metadata(v0:readbuf,v1:u64,v2:u64) -> (bool) effects(read,trap) entry(start)\n'
        b'block start(v0:readbuf,v1:u64,v2:u64)\n'+
        alpha(claimed_mark+claimed_tail,{b'v2':b'v1',b'v4':b'v2'}))
    pristine=legacy.function_bytes(original,'do_pristine_ok')
    pristine_mark=b'  v19:u64 = const() {"value":4992}\n'
    assert pristine.count(pristine_mark)==1
    pristine_head,pristine_tail=pristine.split(pristine_mark,1)
    no_block=pristine[pristine.index(b'block no()\n'):]
    assert no_block==b'block no()\n  v82:bool = const() {"value":false}\n  ret(v82)\nend'
    pristine_prefix=(pristine_head+
        b'  v19:bool = call(v15,v16,v18) {"function":"do_pristine_after_metadata"}\n'
        b'  ret(v19)\n'+alpha(no_block,{b'v82':b'v20'}))
    pristine_helper=(b'fn do_pristine_after_metadata(v0:readbuf,v1:u64,v2:u64) -> (bool) effects(read,trap) entry(start)\n'
        b'block start(v0:readbuf,v1:u64,v2:u64)\n'+
        alpha(pristine_mark+pristine_tail,{b'v15':b'v0',b'v16':b'v1',b'v18':b'v2'}))
    result=original
    for old,prefix,helper in ((claimed,claimed_prefix,claimed_helper),(pristine,pristine_prefix,pristine_helper)):
        assert result.count(old)==1
        result=result.replace(old,prefix+b'\n'+helper,1)
    restored=result
    for old,prefix,helper in ((claimed,claimed_prefix,claimed_helper),(pristine,pristine_prefix,pristine_helper)):
        assert restored.count(prefix+b'\n'+helper)==1
        restored=restored.replace(prefix+b'\n'+helper,old,1)
    assert restored==original
    return result

def source_binding():
    original_binding=legacy.source_binding()
    raw=SOURCE.read_bytes();contract_raw=ABI.read_bytes();contract=json.loads(contract_raw)
    assert sha(raw)==SOURCE_SHA256 and sha(contract_raw)==ABI_SHA256
    assert contract['schema']=='heptakernel.default-task-domain-owner-abi.v2'
    assert contract['source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=len(raw),sha256=sha(raw))
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    for name,row in contract['original_owner'].items():
        old=(ROOT/name).read_bytes()
        assert row==dict(path=name,bytes=len(old),sha256=sha(old))
    original=legacy.SOURCE.read_bytes();assert raw==split_source(original)
    assert b'\n\n' not in raw
    names=lambda data:re.findall(rb'(?m)^fn ([A-Za-z0-9_]+)\(',data)
    old_names=names(original);new_names=names(raw)
    assert len(old_names)==len(set(old_names))==32
    assert len(new_names)==len(set(new_names))==34
    changed={'do_claimed_ok','do_pristine_ok'}
    assert set(map(bytes.decode,new_names))-set(map(bytes.decode,old_names))=={'do_claimed_after_metadata','do_pristine_after_metadata'}
    unchanged=[]
    for name in map(bytes.decode,old_names):
        if name not in changed:
            assert legacy.function_bytes(raw,name)==legacy.function_bytes(original,name)
            unchanged.append(name)
    assert len(unchanged)==30
    assert sha(legacy.function_bytes(raw,'do_metadata_valid'))==contract['rewrite']['metadata_body_sha256']
    assert contract['exports']==json.loads(legacy.ABI.read_bytes())['exports']
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS).encode()+b')\n')
    assert not re.search(rb'(?m)^import ',raw)
    assert not re.search(rb'\b(?:privilege|atomic)\b|\bx86\.|buffer\.address',raw)
    here=Path(__file__).read_bytes();base=Path(legacy.__file__).read_bytes()
    copied={}
    for name,pin in contract['copied_builder_functions'].items():
        left=python_function_bytes(here,name);right=python_function_bytes(base,name)
        assert left==right and pin==dict(bytes=len(right),sha256=sha(right))
        copied[name]=pin
    assert set(copied)=={'build','verify','main'}
    assert contract['native_policy']==dict(fixed_stack_bytes=65536,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,external_call_return_bytes=8,complete_exports=3,prelink_capacity=24)
    assert contract['scope']==dict(versioned_provider=True,original_provider_replaced_in_place=False,
        original_locks_changed=False,ordinary_metadata_only=True,runtime_qualified=False,
        physical_ownership_qualified=False,full_linux_acceptance='HOLD')
    return dict(source=identity(SOURCE),abi=identity(ABI),version='owner-v2',original_owner_binding=original_binding,
        original_owner_source_preserved=True,original_owner_object_is_not_v2=True,
        source_revision_explicit=True,all_original_instructions_preserved_in_order=True,
        exact_reversible_two_helper_projection=True,unchanged_original_functions=unchanged,
        metadata_body_unchanged=True,original_call_checks_not_short_circuited=True,
        preserved_original_exports=list(EXPORTS),copied_builder_functions=copied,
        original_admission_and_stack_algorithms=identity(Path(legacy.__file__)),
        standalone_only=True,runtime_qualified=False,full_linux_acceptance='HOLD')


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        hardware_firmware_provenance_qualified=False,exclusive_bootstrap_authority_qualified=False,
        old_vm_consumers_compatible=False,task_activation_qualified=False,
        component_entry_calls=0,original_provider_entry_calls=0,physical_page_accesses=0,
        privileged_subject_operations=0,guest_executions=0,
        subject_library_loaded=False,subject_entry_calls=0,full_linux_acceptance='HOLD')
    write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        core=Path(core_compiler).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        directory=Path(disjoint_compiler_dir).resolve()
        qualifications=dict(disjoint=disjoint.validate_compiler(directory))
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        tool_paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;tool_paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in tool_paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,tools=tools)
        write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,directory/'compiler-rebuilt-2',SOURCE.read_bytes(),name='domain-owner-caller')
        inspect_object(caller);rows=[caller]
        result['completed_object_compiles']=rows;write_json(output/'report.json',result)
        admission=output/'admission';admission.mkdir()
        paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        graph=admit_and_link_static(core,admission,rows)
        result.update(status='COMPILED',caller=caller,
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=1,preserved_original_objects=0,new_caller_count=1,
            ordinary_export_count=3,preserved_original_exports=0,
            shared_library=identity(graph['linked']['path']),
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
            native_text_binding=text_bindings(caller,graph['linked']['path']))
        result['stack']=measure_stack(graph['linked']['path'],receipt_path=output/'standalone-stack.json')
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    output=Path(result['output']).resolve()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualifications']==dict(
        disjoint=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent))
    row=result['caller'];rows=[row];parent=Path(row['path']).parent
    inspect_object(row);expected=SOURCE.read_bytes();path=Path(row['path']);raw=path.read_bytes()
    assert row['source_sha256']==sha(expected) and path.with_suffix('.hepta').read_bytes()==expected
    assert row['compiler_sha256']==result['compilers']['disjoint']['sha256'] and row['empty_PATH_identical_compiles']==2
    for generation in range(2):
        assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
        assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert result['completed_object_compiles']==rows
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,3,0,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    admission=parent.parent/'admission';gate_lock=json.loads(unified.UNIFIED_GATE_LOCK.read_bytes())
    native_gate=gate['native_gate']
    assert native_gate['lock_sha256']==sha(unified.UNIFIED_GATE_LOCK.read_bytes())
    assert native_gate['profile']==gate_lock['profile']==gate['profile']
    assert (native_gate['object_capacity'],native_gate['abi_record_capacity'],native_gate['output_bytes'],native_gate['workspace_bytes'])==(24,1024,256,65536)
    assert native_gate['original_16_object_gate_and_locks_unchanged'] is native_gate['loaded_complete_text_unchanged'] is True
    assert native_gate['compiler_sha256']==result['compilers']['core']['sha256']==gate_lock['compiler_sha256']
    assert (admission/'gate.hepta').read_bytes()==unified.UNIFIED_GATE_SOURCE.read_bytes()
    assert sha((admission/'gate.hepta').read_bytes())==native_gate['source_sha256']==gate_lock['source_sha256']
    gate_object=(admission/'gate.o').read_bytes();assert (admission/'gate.stdout').read_bytes()==gate_object
    assert sha(gate_object)==native_gate['object_sha256']==gate_lock['object_sha256']
    gate_text=elf(gate_object)['sections']['.text']['data']
    assert elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==gate_text
    assert sha(gate_text)==native_gate['loaded_complete_text_sha256']==gate_lock['text_sha256']
    assert (admission/'bundle.bin').read_bytes()==unified.bundle([Path(row['path']).read_bytes() for row in rows])
    answer=(admission/'gate-output.bin').read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(1,3,0)
    assert list(struct.unpack_from('<1Q',answer,32))==gate['order'] and gate['order']==[0]
    assert answer[40:]==bytes(216) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']=='heptakernel.default-task-domain-owner-static-link.v1' and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(result['caller'],linked['path']) and result['stack']==measure_stack(linked['path'])
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in LINK_ORDER]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(EXPORTS) and result['stack']['required_stack_bytes']<=65536
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],result['ordinary_export_count'],result['preserved_original_exports'])==(1,0,1,3,0)
    for name in ('runtime_qualified','hardware_firmware_provenance_qualified','exclusive_bootstrap_authority_qualified','old_vm_consumers_compatible','task_activation_qualified'):assert result[name] is False
    for name in ('component_entry_calls','original_provider_entry_calls','physical_page_accesses','privileged_subject_operations','guest_executions'):assert result[name]==0
    assert result['subject_library_loaded'] is False and result['subject_entry_calls']==0
    assert result['full_linux_acceptance']=='HOLD'
    assert json.loads((output/'standalone-stack.json').read_bytes())==result['stack']
    assert set(result['output_files'])=={str(path.relative_to(output)) for path in output.rglob('*') if path.is_file() and path!=output/'report.json'}
    for row in result['output_files'].values():assert identity(row['path'])==row
    return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output')
    parser.add_argument('--core-compiler')
    parser.add_argument('--disjoint-compiler-dir')
    parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        if any((args.output,args.core_compiler,args.disjoint_compiler_dir)):
            parser.error('--verify-report cannot be combined with build arguments')
        result=verify(json.loads(Path(args.verify_report).read_bytes()))
    else:
        if not all((args.output,args.core_compiler,args.disjoint_compiler_dir)):
            parser.error('build requires output, core compiler and disjoint compiler')
        result=build(args.output,core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(schema=result['schema'],status=result['status'],
        source_sha256=SOURCE_SHA256,objects=result['native_object_count'],
        preserved_original_objects=result['preserved_original_objects'],
        records=result['graph']['prelink']['records'],relocations=result['graph']['prelink']['relocations'],
        object_capacity=result['graph']['prelink']['object_capacity'],
        complete_exports=result['ordinary_export_count'],metadata_bytes=result['native_text_binding']['metadata']['bytes'],
        maximum_export=result['stack']['maximum_export'],required_stack_bytes=result['stack']['required_stack_bytes'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        physical_page_accesses=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
