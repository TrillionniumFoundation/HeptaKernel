#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary HIA waitid scalar admission component."""
from __future__ import annotations
import argparse, hashlib, json, shutil, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Waitid admission qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as owner
prior=owner.prior
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_waitid_admit.hepta'
ABI=ROOT/'compatibility/task-waitid-admit-abi.json'
DOC=ROOT/'docs/native-task-waitid-admit.md'
EXPORT='native_task_waitid_admit'
EXPORTS=(EXPORT,)
SCHEMA='heptakernel.task-waitid-admission-native.v1'
SOURCE_SHA256='a4e93090823cbc9863747d485e7afd39c4b1be54722d28e8580f6d2ed4ace8f4'
RECORDS=[[EXPORT,2,[6,7],1,14,4,0,1]]

def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def source_paths():
    return sorted(set(owner.source_paths())|{SOURCE,ABI,DOC,Path(__file__).resolve(),
        ROOT/'tests/test_task_waitid_admit.py'})

def source_binding():
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_text())
    assert sha(raw)==SOURCE_SHA256==contract['source_sha256']
    assert contract['schema']=='heptakernel.task-waitid-admission-abi.v1'
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['exports']==[dict(name=EXPORT,parameters=['readbuf','mutbuf'],
        root_bytes=[24,32],result='u64',effects=['read','write','trap'])]
    assert contract['imports']==[]
    assert contract['linux']['allowed_options_mask_hex']=='0xe100000f'
    assert contract['linux']['invalid_options_mask_hex']=='0x1efffff0'
    assert contract['linux']['required_event_mask_hex']=='0x0000000e'
    assert contract['scope']['full_linux_acceptance']=='HOLD'
    assert contract['scope']['default_syscall_247'] is False
    assert contract['scope']['default_x32_syscall_529'] is False
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert b'\nimport ' not in raw and b'x86.' not in raw
    return dict(source=identity(SOURCE),abi=identity(ABI),document=identity(DOC))

def inspect_object(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)==set(EXPORTS)
    intervals=[]
    for symbol in exports.values():
        assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
        intervals.append((symbol['value'],symbol['value']+symbol['size']))
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,352)
    assert metadata['data'][:8]==b'HIALVW01'
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    assert parsed['sections'].get('.rela.text',dict(size=0))['size']==0
    return raw,parsed,exports,records

def text_binding(row,library):
    raw,parsed,exports,records=inspect_object(row)
    final=elf(Path(library).read_bytes());section=parsed['sections']['.text']
    bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
    assert len(bases)==1
    base=bases.pop()
    assert prior.fetch.disk.block.section_bytes_at(final,base,section['size'])==section['data']
    for name,symbol in exports.items():
        linked=final['symbols'][name]
        assert linked['info']==18 and linked['size']==symbol['size']
    final_metadata=final['sections']['.hia.abi'];metadata=parsed['sections']['.hia.abi']
    assert (final_metadata['type'],final_metadata['flags'],final_metadata['alignment'])==(1,0,8)
    assert final_metadata['data']==metadata['data'] and final_metadata['size']==352
    return dict(object_sha256=sha(raw),text_base=base,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        relocations=[],exports={name:dict(address=final['symbols'][name]['value'],
            object_offset=symbol['value'],bytes=symbol['size']) for name,symbol in exports.items()},
        abi_records=records,sole_export_bound_to_complete_object=True,
        metadata=dict(bytes=352,sha256=sha(metadata['data']),alignment=8,exact_complete_section=True),
        original_provider_count=0,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],
            symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096
        assert required<=65536
        measured[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:measured[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,complete_export_graph_analyzed=True,
        full_runtime_callback_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        default_waitid_route_changed=False,component_entry_calls=0,
        privileged_operations_executed=0,guest_executions=0,actual_wait_syscalls=0,
        full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve();dd=Path(disjoint_compiler_dir).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_text())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        qualification=disjoint.validate_compiler(dd)
        compilers=dict(core=identity(core),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=owner.compile_source(objects,dd/'compiler-rebuilt-2',SOURCE.read_bytes(),name='waitid-admit')
        inspect_object(caller)
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,[Path(caller['path'])],exported=EXPORT,
            expected_object_sha256=[caller['object_sha256']])
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=[caller['path']],object_sha256=[caller['object_sha256']],**graph),
            native_object_count=1,external_provider_count=0,ordinary_export_count=1,
            shared_library=identity(graph['linked']['path']),
            gate_files={name:identity(admission/name) for name in
                ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_binding(caller,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads(
        (ROOT/'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(
        Path(result['compilers']['disjoint']['path']).parent)
    caller=result['caller'];raw,parsed,exports,records=inspect_object(caller)
    assert caller['source_sha256']==SOURCE_SHA256
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    assert caller['empty_PATH_identical_compiles']==2
    obj=Path(caller['path']);assert obj.with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert set(result['compile_files'])=={p.name for p in obj.parent.iterdir() if p.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    for generation in range(2):
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stdout').read_bytes()==raw
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stderr').read_bytes()==b''
    graph=result['graph'];gate=graph['prelink']
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['admitted_objects_match_linked_objects'] is True
    assert result['native_text_binding']==text_binding(caller,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=65536
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert (result['native_object_count'],result['external_provider_count'],result['ordinary_export_count'])==(1,0,1)
    assert result['runtime_qualified'] is result['default_waitid_route_changed'] is False
    assert result['component_entry_calls']==result['privileged_operations_executed']==result['guest_executions']==0
    assert result['actual_wait_syscalls']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only',type=Path)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    if args.verify_only:
        result=verify(json.loads(args.verify_only.read_text()))
    else:
        if not all((args.core_compiler,args.disjoint_compiler_dir,args.output)):
            parser.error('build requires --core-compiler, --disjoint-compiler-dir and --output')
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=1,exports=1,
        caller_text_bytes=result['caller']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
