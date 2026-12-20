#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict raw wait4 planner composition with the unchanged ordinary owner."""
from __future__ import annotations
import argparse,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_v1_build_support as owner
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'tests/fixtures/task_wait4_rusage_v1/task_wait4_plan.hepta'
ABI=ROOT/'tests/fixtures/task_wait4_rusage_v1/task-wait4-plan-abi.json'
DOC=ROOT/'docs/native-task-wait4-rusage-v1-providers.md'
EXPORT='native_task_wait4_plan'
PROVIDER='native_task_wait_plan'
SCHEMA='heptakernel.task-wait4-plan-native.v1'
SOURCE_SHA256='33b4038fd566b8e9ea2111796ee91c4f508b553cdfc3ba7f62248ad6c9150efa'
ABI_SHA256='8c80f76b51c09f7f7e2947b77a7cd5b2ab5aa8daf62fbef3ca6511177f07989d'
PROVIDER_OBJECT_SHA256='dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb'
PROVIDER_TEXT_SHA256='c1fa0cb97397a9eb9b29bff65b22eeb02527214de5add02ba84ef7f5d153c35e'
EXPORTS=(EXPORT,)+owner.EXPORTS
FUNCTIONS=(EXPORT,'wait4_raw_check','wait4_stage','wait4_read','wait4_write')
RECORDS=[
 [EXPORT,2,[6,6,7],1,14,6,0,1],
 [PROVIDER,1,[6,6,7],1,14,6,1,1]]

def source_paths():
    return sorted(set(owner.source_paths())|{SOURCE,ABI,DOC,Path(__file__).resolve()})

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();contract=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert contract['schema']=='heptakernel.task-wait4-plan-abi.v1' and contract['version']==1
    assert contract['source']=='src/task_wait4_plan.hepta' and contract['source_sha256']==SOURCE_SHA256
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['exports']==[dict(name=EXPORT,parameters=['readbuf','readbuf','mutbuf'],
        root_bytes=[64,128,352],result='u64',effects=['read','write','trap'])]
    assert contract['imports']==[dict(name=PROVIDER,parameters=['readbuf','readbuf','mutbuf'],
        root_bytes=[64,128,288],result='u64',effects=['read','write','trap'])]
    assert contract['graph']==dict(objects=2,abi_records=6,external_relocations=1,
        object_capacity=24,new_caller_objects=1,preserved_complete_provider_objects=1)
    assert contract['workspace']==dict(bytes=352,canonical_request=[0,64],original_plan=[64,288],
        plan_ready_offset=64,plan_ready_bytes=8)
    assert contract['normalization']['linux_allowed_options_mask_hex']=='0xe000000b'
    assert contract['normalization']['linux_invalid_options_mask_hex']=='0x1ffffff4'
    assert contract['normalization']['supported_options']==[0,1]
    assert contract['check_order']==['all_three_exact_shapes','raw_version_and_two_reserved_words',
        'options_low32_illegal_bits','pid_low32_INT_MIN','valid_but_unsupported_options',
        'valid_but_unsupported_PID_selector','private_stage_and_original_wait_plan']
    assert contract['scope']['standalone_stack_reservation']==65536
    assert (contract['scope']['minimum_capacity_multiple'],contract['scope']['additional_reserve_bytes'])==(3,4096)
    for name,value in contract['scope'].items():
        if name not in ('standalone_stack_reservation','minimum_capacity_multiple','additional_reserve_bytes'):
            assert value is False,name
    original=owner.source_binding();provider=contract['provider']
    assert original['source']==identity(owner.SOURCE) and original['abi']==identity(owner.ABI)
    assert provider['source_sha256']==original['source']['sha256']==owner.SOURCE_SHA256
    assert provider['abi_sha256']==original['abi']['sha256']==owner.ABI_SHA256
    assert provider['object_sha256']==PROVIDER_OBJECT_SHA256 and provider['text_sha256']==PROVIDER_TEXT_SHA256
    assert provider['complete_exports']==list(owner.EXPORTS) and provider['exported_record_count']==4
    assert provider['only_imported_export']==PROVIDER
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert tuple(name.decode() for name in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M))==FUNCTIONS
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[PROVIDER.encode()]
    assert raw.count(b'"function":"'+PROVIDER.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=contract,original_owner=original)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    symbol=exports[EXPORT];assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)=={PROVIDER} and undefined[PROVIDER]['info']==18
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,672)
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections']['.rela.text'];assert relocation['size']==24
    assert all(not row['size'] or name=='.rela.text' for name,row in parsed['sections'].items() if row['type'] in (4,9))
    offset,info,addend=struct.unpack('<QQq',relocation['data'])
    assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
    assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
    assert parsed['records'][info>>32]['name']==PROVIDER
    assert parsed['records'][info>>32]['section']==0
    return raw,parsed,exports,records

def text_bindings(caller,provider,library):
    """Bind both complete objects and the exact two-section ordinary ABI concatenation."""
    original=owner.inspect_object(provider)
    assert provider['object_sha256']==PROVIDER_OBJECT_SHA256 and provider['text_sha256']==PROVIDER_TEXT_SHA256
    inspected=[inspect_caller(caller),original]
    final=elf(Path(library).read_bytes());results={};intervals=[];metadata=[]
    for role,row,(raw,parsed,exports,records) in zip(('caller','original_owner'),
            (caller,provider),inspected,strict=True):
        section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop()
        expected=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocation['size']==(24 if role=='caller' else 0)
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8
            assert expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target==PROVIDER
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert owner.prior.fetch.disk.block.section_bytes_at(final,base,len(expected))==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name]
            assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0
        metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=symbol['value'],
                bytes=symbol['size']) for name,symbol in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi']
    assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,1984)
    assert section['data']==b''.join(metadata)
    assert results['original_owner']['original_text_sha256']==results['original_owner']['loaded_text_sha256']==PROVIDER_TEXT_SHA256
    assert set(results['original_owner']['exports'])==set(owner.EXPORTS)
    return dict(objects=results,nonoverlapping_whole_texts=True,original_owner_whole_bytes_preserved=True,
        all_four_original_exports_preserved=True,only_declared_rel32_changed=True,
        metadata=dict(bytes=1984,sha256=sha(section['data']),alignment=8,
            explicit_link_order=['caller','original_owner'],record_counts=[2,4],
            complete_original_sections_concatenated=True,extra_padding_bytes=0),
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);bounds={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096;assert required<=65536,(name,required)
        bounds[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:bounds[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=bounds,maximum_export=worst,required_stack_bytes=bounds[worst]['required_stack_bytes'],
        caller_required_stack_bytes=bounds[EXPORT]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        all_five_complete_export_graphs_analyzed=True,standalone_only=True,
        full_runtime_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='wait4-plan'):
    return owner.compile_source(output,compiler,source,name=name)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        default_wait4_qualified=False,component_entry_calls=0,original_owner_entry_calls=0,
        actual_task_terminations=0,actual_wait_syscalls=0,
        privileged_operations_executed=0,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification=disjoint.validate_compiler(directory)
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,directory/'compiler-rebuilt-2',SOURCE.read_bytes())
        provider=compile_source(objects,directory/'compiler-rebuilt-2',owner.SOURCE.read_bytes(),name='terminal-wait-provider')
        inspect_caller(caller);owner.inspect_object(provider)
        assert provider['object_sha256']==PROVIDER_OBJECT_SHA256 and provider['text_sha256']==PROVIDER_TEXT_SHA256
        rows=[caller,provider];paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,
            compilers=compilers,compiler_qualification=qualification,caller=caller,provider=provider,
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=2,original_provider_count=1,new_caller_count=1,
            ordinary_export_count=5,original_provider_exports=4,
            shared_library=identity(graph['linked']['path']),
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=text_bindings(caller,provider,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        owner.write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        raw=(Path(result['output'])/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    caller,provider=result['caller'],result['provider']
    inspect_caller(caller);owner.inspect_object(provider)
    assert provider['object_sha256']==PROVIDER_OBJECT_SHA256 and provider['text_sha256']==PROVIDER_TEXT_SHA256
    for row,source in ((caller,SOURCE),(provider,owner.SOURCE)):
        path=Path(row['path']);raw=path.read_bytes()
        assert row['source_sha256']==sha(source.read_bytes())
        assert path.with_suffix('.hepta').read_bytes()==source.read_bytes()
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    files=result['compile_files'];parent=Path(caller['path']).parent
    assert Path(provider['path']).parent==parent
    assert set(files)=={path.name for path in parent.iterdir() if path.is_file()}
    for row in files.values():assert identity(row['path'])==row
    graph=result['graph']
    assert graph['object_paths']==[caller['path'],provider['path']]
    assert graph['object_sha256']==[caller['object_sha256'],provider['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,6,1,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1'
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert graph['linked']['admitted_objects_match_linked_objects'] is True
    assert graph['linked']['complete_loaded_text_unchanged'] is True
    assert graph['linked']['ctypes_result_bits']==64 and graph['linked']['undefined_symbols']==[]
    assert graph['linked']['native_observations']==[]
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings(caller,provider,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert (result['native_object_count'],result['original_provider_count'],result['new_caller_count'],
        result['ordinary_export_count'],result['original_provider_exports'])==(2,1,1,5,4)
    for name in ('component_entry_calls','original_owner_entry_calls','actual_task_terminations',
            'actual_wait_syscalls','privileged_operations_executed','guest_executions'):
        assert result[name]==0
    assert result['runtime_qualified'] is result['default_wait4_qualified'] is False
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],records=result['graph']['prelink']['records'],
        external_relocations=result['graph']['prelink']['relocations'],
        required_stack_bytes=result['stack']['required_stack_bytes'],
        caller_required_stack_bytes=result['stack']['caller_required_stack_bytes'],
        component_entry_calls=0,runtime_qualified=False)))
if __name__=='__main__':main()
