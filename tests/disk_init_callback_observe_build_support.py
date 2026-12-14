#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary syscall callback-observation owner with an exact one-object graph."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-observation qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_callback_observe.hepta'
ABI=ROOT/'compatibility/disk-init-callback-observe-abi.json'
EXPORT='native_disk_init_callback_observe'
CALL_TARGETS={EXPORT:[]}
SCHEMA='heptakernel.disk-init-callback-observe-native.v1'

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),
        ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(disjoint.input_paths())|set(unified.prelink_input_paths())
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def source_binding():
    raw=SOURCE.read_bytes();c=json.loads(ABI.read_bytes())
    assert c['schema']=='heptakernel.disk-init-callback-observe-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT
    assert c['parameters']==['mutbuf','mutbuf','u64','u64'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[512,8]
    assert c['machine_argument_words']==6 and c['scalar_parameters']==['frame','callback_rsp']
    assert c['runtime_fields']==dict(phase=16,callback_count=32,callback_rsp=184,frame=192)
    assert c['captured_slot_fields']==dict(frame=0)
    assert c['publication_order']==['captured_slot_frame','runtime_frame','runtime_callback_rsp','wrapped_callback_count','publish_phase12']
    assert c['runtime_preserved_regions']==[[0,16],[24,8],[40,144],[200,312]]
    assert c['preserved_runtime_bytes']==480
    assert (c['success'],c['shape_refusal'],c['callback_phase'])==(0,-22,12)
    assert c['counter_bits']==c['scalar_bits']==64 and c['counter_wrap'] is True
    assert c['closed_graph']==dict(objects=1,abi_records=1,rel32_calls=0,native_gate_capacity=24)
    for name in ('shape_refusal_before_any_read_or_write','runtime_outside_named_fields_unchanged',
                 'complete_captured_slot_written','full_u64_observations',
                 'pointer_and_rsp_scalars_recorded_without_dereference',
                 'original_architectural_entry_unchanged','physical_provenance_requires_runtime_binding',
                 'callback_stack_proof_required','actual_runtime_rsp_must_be_derived',
                 'original_frame_and_rsp_supplied_by_assembly'):
        assert c[name] is True
    for name in ('scalar_values_revalidated','address_extraction','privileged_operations',
                 'architecture_entry_qualified','user_return_qualified','runtime_qualified'):
        assert c[name] is False
    assert c['admitted_entry']=='original native SYSCALL capture has transferred to the callback, whose six callee-save pushes and 8-byte alignment adjustment are complete'
    assert c['callback_stack_proof_scope']=='current single-BSP legacy CPL3 SYSCALL callback prefix, then terminal-exit or fail-stop branches'
    assert c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[EXPORT.encode(),b'callback_observe_read_word',b'callback_observe_write_word']
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c)

def text_bindings(rows,library):
    final=elf(Path(library).read_bytes());result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=elf(raw);section=parsed['sections']['.text']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)=={name}
        address=final['symbols'][name]['value']-exports[name]['value']
        wanted=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocation['size']==24*len(CALL_TARGETS[name])
        assert all(not v['size'] or n=='.rela.text' for n,v in parsed['sections'].items() if v['type'] in (4,9))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in CALL_TARGETS[name]
            destination=final['symbols'][target]['value'];displacement=destination+addend-address-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert [row['target'] for row in calls]==CALL_TARGETS[name]
        assert prior.fetch.disk.block.section_bytes_at(final,address,len(wanted))==wanted
        intervals.append((address,address+len(wanted)))
        result[name]=dict(object_sha256=sha(raw),text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result


def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]);policy=stack.load_policy()
    standalone=measured['bytes']+8
    required=standalone*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        export_stack_bytes=measured['bytes'],with_one_call_return_bytes=standalone,
        required_stack_bytes=required,fixed_stack_bytes=65536,standalone_only=True,
        full_runtime_stack_proof_required=True,callback_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])


def compile_source(output,compiler,source,*,name='callback-observe'):
    """Two identical empty-PATH compiles; semantic controls use separate names."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        dd=Path(disjoint_compiler_dir).resolve()
        qualification=disjoint.validate_compiler(dd)
        compilers=dict(core=identity(core),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,dd/'compiler-rebuilt-2',SOURCE.read_bytes())
        paths=[caller['path']];hashes=[caller['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=1,
            external_provider_count=0,shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller},graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    caller,graph=result['caller'],result['graph']
    raw=Path(caller['path']).read_bytes();assert sha(raw)==caller['object_sha256']
    assert caller['empty_PATH_identical_compiles']==2
    text=elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(caller['text_bytes'],caller['text_sha256'])
    assert abi_records(Path(caller['path']))==caller['abi']
    assert caller['source_sha256']==sha(SOURCE.read_bytes())
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'callback-observe.compile-{generation}.stdout']
        stderr=result['compile_files'][f'callback-observe.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1 and result['external_provider_count']==0
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
