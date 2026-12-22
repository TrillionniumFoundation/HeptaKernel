#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the additive syscall32 pair while preserving both wait objects.

This produces a sealed ordinary library and standalone stack measurements.
It does not execute any exported subject or qualify architectural ownership.
"""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_wait4_plan_build_support as raw_wait
import generate_task_pair_syscall32 as generation
owner=raw_wait.owner
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_pair_syscall32_authority.hepta'
ABI=ROOT/'compatibility/task-pair-syscall32-authority-abi.json'
DOC=ROOT/'docs/native-task-pair-syscall32.md'
SCHEMA='heptakernel.task-pair-syscall32-native.v1'
SOURCE_SHA256='265dd0f2b83a9e42c93fa2c03a9a72a22c36726118401d71bf8e4c647f2ccbee'
ABI_SHA256='560e465e78db1e0e1c9feccec555c9eb6b8121bc6cf9fc3bf422863410f37e78'
RAW_OBJECT_SHA256='f557704e5670b4948b1383f26308d6e42bf80cb60e1c2918e82f83b0d7e68450'
CALLER_EXPORTS=('native_task_pair_init','native_task_pair_pit_capture','native_task_pair_syscall')
IMPORTS=('native_task_wait4_plan','native_task_normal_terminal_publish','native_task_wait_consume')
EXPORTS=CALLER_EXPORTS+raw_wait.EXPORTS
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,6,7],1,14,6,0,1],
 [CALLER_EXPORTS[1],2,[6,7],1,14,4,0,1],
 [CALLER_EXPORTS[2],2,[6,7,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,6,7],1,14,6,1,1],
 [IMPORTS[1],1,[6,7,7],1,14,6,1,1],
 [IMPORTS[2],1,[6,7,7],1,14,6,1,1]]
LINK_ORDER=('caller','raw_wait','terminal')
ORIGINAL_BUILDER=ROOT/'tests/task_pair_authority_build_support.py'
ORIGINAL_BUILDER_SHA256='c54d1b20068e1b12f771ee60c1354a161e5e19e5d00c951b0f826f977d6840e6'
PRESERVED_ALGORITHMS=('inspect_caller','text_bindings','measure_stack','verify')

def source_paths():
    return sorted(set(raw_wait.source_paths())|set(generation.source_paths())|{SOURCE,ABI,DOC,ORIGINAL_BUILDER,Path(__file__).resolve(),ROOT/'tools/task_pair_syscall32.mk'})

def source_binding():
    original=ORIGINAL_BUILDER.read_bytes();assert sha(original)==ORIGINAL_BUILDER_SHA256
    own=Path(__file__).read_bytes()
    def function_bytes(raw,name):
        lines=raw.splitlines(keepends=True)
        nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name]
        assert len(nodes)==1;node=nodes[0]
        return b''.join(lines[node.lineno-1:node.end_lineno])
    algorithms={}
    for name in PRESERVED_ALGORITHMS:
        before=function_bytes(original,name);assert function_bytes(own,name)==before,name
        algorithms[name]=sha(before)
    source=SOURCE.read_bytes();abi=ABI.read_bytes();contract=json.loads(abi)
    assert generation.ROOT==ROOT
    assert generation.render()==(source,abi)
    assert sha(source)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert contract['schema']=='heptakernel.task-pair-syscall32-authority-abi.v1' and contract['version']==1
    assert contract['syscall_number']==generation.NUMBER_CONTRACT
    assert contract['source']==str(SOURCE.relative_to(ROOT)) and contract['source_sha256']==SOURCE_SHA256
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert [row['name'] for row in contract['exports']]==list(CALLER_EXPORTS)
    assert [row['parameters'] for row in contract['exports']]==[['readbuf','readbuf','mutbuf'],['readbuf','mutbuf'],['readbuf','mutbuf','mutbuf']]
    assert [row['root_bytes'] for row in contract['exports']]==[[128,320,1280],[160,1280],[160,1280,4096]]
    assert all(row['result']=='u64' and row['effects']==['read','write','trap'] for row in contract['exports'])
    assert [row['name'] for row in contract['imports']]==list(IMPORTS)
    assert [row['parameters'] for row in contract['imports']]==[['readbuf','readbuf','mutbuf'],['readbuf','mutbuf','mutbuf'],['readbuf','mutbuf','mutbuf']]
    assert [row['root_bytes'] for row in contract['imports']]==[[64,128,352],[64,128,32],[288,128,32]]
    assert all(row['result']=='u64' and row['effects']==['read','write','trap'] for row in contract['imports'])
    graph=contract['planned_graph']
    assert (graph['objects'],graph['records'],graph['external_relocations'],graph['object_capacity'])==(3,12,4,24)
    assert graph['ordinary_graph_does_not_admit_privileged_boot_providers'] is True
    assert graph['preserved_complete_objects'][0]['object_sha256']==RAW_OBJECT_SHA256
    assert graph['preserved_complete_objects'][1]['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256
    assert graph['preserved_complete_objects'][0]['exports']==[raw_wait.EXPORT]
    assert graph['preserved_complete_objects'][1]['exports']==list(owner.EXPORTS)
    expected=[('header',0,64),('immutable_config_copy',64,128),('parent_record',192,64),('child_record',256,64),
        ('parent_frame',320,160),('child_frame',480,160),('terminal_ledger',640,128),('raw_wait_request',768,64),
        ('raw_wait_workspace',832,352),('terminal_request',1184,64),('provider_reply',1248,32)]
    assert contract['authority']['regions']==[dict(name=n,offset=a,bytes=b) for n,a,b in expected]
    assert all(a+b==c for (_,a,b),(_,c,_) in zip(expected,expected[1:])) and expected[-1][1]+expected[-1][2]==1280
    assert contract['frame']['register_word_order']==['r15','r14','r13','r12','r11','r10','r9','r8','rdi','rsi','rbp','rbx','rdx','rcx','rax','rip','cs','rflags','rsp','ss']
    assert contract['frame']['selectors']==dict(cs=0x33,ss=0x3b)
    policy=contract['stack_policy'];assert [policy[n] for n in ('boot','fault','syscall','irq')]==[65536,16384,262144,262144]
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    assert policy['old_APIC_16376_byte_task_windows_not_reused'] is True
    assert source.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',source,re.M)==[name.encode() for name in IMPORTS]
    assert all(source.count(b'"function":"'+name.encode()+b'"')==1 for name in IMPORTS)
    assert all(token not in source for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.',b'atomic.'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=contract,original_graph=raw_wait.source_binding(),
        original_builder=identity(ORIGINAL_BUILDER),identical_algorithms=algorithms)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert set(exports)==set(CALLER_EXPORTS)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==set(IMPORTS) and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,1952)
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections']['.rela.text'];assert relocation['size']==72
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,72,24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in IMPORTS
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(IMPORTS) and len(set(sites))==3
    return raw,parsed,exports,records

def text_bindings(caller,raw_caller,terminal,library):
    inspected=[inspect_caller(caller),raw_wait.inspect_caller(raw_caller),owner.inspect_object(terminal)]
    assert raw_caller['object_sha256']==RAW_OBJECT_SHA256
    assert terminal['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256 and terminal['text_sha256']==raw_wait.PROVIDER_TEXT_SHA256
    final=elf(Path(library).read_bytes());results={};intervals=[];metadata=[]
    permitted=[set(IMPORTS),{raw_wait.PROVIDER},set()]
    for role,row,(raw,parsed,exports,records),wanted,count in zip(LINK_ORDER,(caller,raw_caller,terminal),inspected,permitted,(3,1,0),strict=True):
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert set(names)==wanted and len(names)==count
        assert owner.prior.fetch.disk.block.section_bytes_at(final,base,len(expected))==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,3936)
    assert section['data']==b''.join(metadata)
    assert results['terminal']['original_text_sha256']==results['terminal']['loaded_text_sha256']==raw_wait.PROVIDER_TEXT_SHA256
    return dict(objects=results,nonoverlapping_whole_texts=True,both_original_whole_objects_preserved=True,
        all_five_original_exports_preserved=True,only_declared_rel32_changed=True,
        metadata=dict(bytes=3936,sha256=sha(section['data']),alignment=8,explicit_link_order=list(LINK_ORDER),
            record_counts=[6,2,4],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes());section=parsed['sections']['.text']
    symbols={name:r['value'] for name,r in parsed['symbols'].items()};decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);bounds={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096;assert required<=65536,(name,required)
        bounds[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,required_stack_bytes=required,
            reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:bounds[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,exports=bounds,
        maximum_export=worst,required_stack_bytes=bounds[worst]['required_stack_bytes'],fixed_stack_bytes=65536,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,all_eight_complete_export_graphs_analyzed=True,
        standalone_only=True,full_image_four_stack_proofs_required=True,actual_task_transfer_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='task-pair-syscall32-authority'):
    return owner.compile_source(output,compiler,source,name=name)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,default_wait4_qualified=False,
        fork_qualified=False,resource_reclamation_qualified=False,component_entry_calls=0,original_owner_entry_calls=0,
        actual_task_terminations=0,actual_wait_syscalls=0,privileged_operations_executed=0,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding();inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification=disjoint.validate_compiler(directory);compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir();rows=[]
        for name,source in [('task-pair-syscall32-authority',SOURCE),('raw-wait4-original',raw_wait.SOURCE),('terminal-wait-original',owner.SOURCE)]:
            rows.append(compile_source(objects,directory/'compiler-rebuilt-2',source.read_bytes(),name=name))
        caller,raw_caller,terminal=rows;inspect_caller(caller);raw_wait.inspect_caller(raw_caller);owner.inspect_object(terminal)
        assert raw_caller['object_sha256']==RAW_OBJECT_SHA256 and terminal['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256
        admission=output/'admission';admission.mkdir();paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        graph=unified.admit_and_link(core,admission,paths,exported=CALLER_EXPORTS[2],expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualification=qualification,
            caller=caller,raw_wait=raw_caller,terminal=terminal,graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=3,preserved_original_objects=2,new_caller_count=1,ordinary_export_count=8,preserved_original_exports=5,
            shared_library=identity(graph['linked']['path']),
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=text_bindings(caller,raw_caller,terminal,graph['linked']['path']),stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(Path(result['output'])/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    rows=[result[name] for name in LINK_ORDER];caller,raw_caller,terminal=rows
    inspect_caller(caller);raw_wait.inspect_caller(raw_caller);owner.inspect_object(terminal)
    assert raw_caller['object_sha256']==RAW_OBJECT_SHA256 and terminal['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256
    parent=Path(caller['path']).parent
    for row,source in zip(rows,(SOURCE,raw_wait.SOURCE,owner.SOURCE),strict=True):
        path=Path(row['path']);raw=path.read_bytes();assert path.parent==parent
        assert row['source_sha256']==sha(source.read_bytes()) and path.with_suffix('.hepta').read_bytes()==source.read_bytes()
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256'] and row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,12,4,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[] and linked['native_observations']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(*rows,linked['path']) and result['stack']==measure_stack(linked['path'])
    assert set(result['stack']['exports'])==set(EXPORTS) and result['stack']['required_stack_bytes']<=65536
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],result['ordinary_export_count'],result['preserved_original_exports'])==(3,2,1,8,5)
    for name in ('runtime_qualified','default_wait4_qualified','fork_qualified','resource_reclamation_qualified'):assert result[name] is False
    for name in ('component_entry_calls','original_owner_entry_calls','actual_task_terminations','actual_wait_syscalls','privileged_operations_executed','guest_executions'):assert result[name]==0
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output');p.add_argument('--core-compiler');p.add_argument('--disjoint-compiler-dir');p.add_argument('--verify')
    a=p.parse_args()
    if a.verify:r=verify(json.loads(Path(a.verify).read_bytes()))
    else:
        assert a.output and a.core_compiler and a.disjoint_compiler_dir
        r=build(a.output,core_compiler=a.core_compiler,disjoint_compiler_dir=a.disjoint_compiler_dir)
    print(json.dumps(dict(schema=r['schema'],status=r['status'],native_objects=r['native_object_count'],preserved_objects=r['preserved_original_objects'],required_stack_bytes=r['stack']['required_stack_bytes'],subject_entry_calls=0,guest_executions=0,runtime_qualified=False)))
if __name__=='__main__':main()
