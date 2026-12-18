#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary device-preparation owner with an exact one-object graph."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Device-preparation qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_device_prepare.hepta'
ABI=ROOT/'compatibility/disk-init-device-prepare-abi.json'
EXPORT='native_disk_init_device_prepare'
PROFILE='hepta.hia.program.disjoint.v1'
ROOT_BYTES=(512,256)
CALL_TARGETS={EXPORT:[]}
SCHEMA='heptakernel.disk-init-device-prepare-native.v1'

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),ROOT/'tests/test_disk_init_device_prepare.py',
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
    assert c['schema']=='heptakernel.disk-init-device-prepare-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']==PROFILE and c['export']==EXPORT
    assert c['parameters']==['mutbuf','mutbuf'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[512,256]
    assert c['machine_argument_words']==4 and c['imports']==[]
    assert c['runtime_fields']==dict(phase=16,snapshot_count=48,device_admitted=144)
    assert c['publication_order']==['zero_device_context_256','publish_device_admitted_1',
        'publish_phase3','wrapped_snapshot_count']
    assert c['runtime_preserved_regions']==[[0,16],[24,24],[56,88],[152,360]]
    assert c['preserved_runtime_bytes']==488 and c['device_bytes_zeroed']==256
    assert (c['success'],c['shape_refusal'],c['device_phase'],c['device_admitted_value'])==(0,-22,3,1)
    assert c['counter_bits']==c['status_bits']==64 and c['counter_wrap'] is True
    assert c['closed_graph']==dict(objects=1,abi_records=1,rel32_calls=0,native_gate_capacity=24)
    assert c['runtime_root']==dict(symbol='runtime_state',alias='exec_fetch_context',
        bytes=512,kind='existing mutable resident root')
    assert c['device_root']==dict(address=0x5f0000,bytes=256,reservation_name='device-context',
        reservation_start=0x5ef000,reservation_end=0x5f1000,
        kind='exclusive ordinary RAM view inside the existing external reservation; not an ELF PT_LOAD resident root')
    assert c['admitted_entry']=='successful native memory admission, page publication, CR3 reload and PIC masking; one BSP with IF clear; before the first snapshot call'
    assert c['call_order']==['memory_admit_zero','paging_publication_zero','paging_activate_zero',
        'device_prepare_zero','unchanged_native_vfs_snapshot']
    assert len(c['caller_preconditions'])==8 and all(isinstance(s,str) and s for s in c['caller_preconditions'])
    for name in ('shape_refusal_before_any_read_or_write','invalid_shapes_preserve_both_roots',
                 'runtime_outside_named_fields_unchanged','complete_device_context_zeroed',
                 'no_access_outside_two_declared_roots','roots_must_be_pairwise_disjoint',
                 'physical_provenance_requires_runtime_binding','external_reservation_requires_memory_admission',
                 'sequential_publication','boot_stack_proof_required'):
        assert c[name] is True
    for name in ('address_extraction','privileged_operations','device_io_performed',
                 'snapshot_called_by_component','new_resident_root_required','atomic_multiword_publication',
                 'identical_intermediate_instruction_timing_claimed','host_physical_authority_claimed',
                 'runtime_qualified'):
        assert c[name] is False
    assert c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[EXPORT.encode(),b'device_prepare_read_word',b'device_prepare_write_word']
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
        full_runtime_stack_proof_required=True,boot_stack_proof_required=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])


def compile_source(output,compiler,source,*,name='device-prepare'):
    """Compile the exact component twice with an empty PATH."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,privileged_operations=0,host_physical_authority_claimed=False,full_linux_acceptance='HOLD')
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
            compilers=compilers,compiler_qualifications=dict(disjoint=qualification),providers={},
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
    assert result['compiler_qualifications']==dict(disjoint=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent))
    assert result['providers']=={}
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
        stdout=result['compile_files'][f'device-prepare.compile-{generation}.stdout']
        stderr=result['compile_files'][f'device-prepare.compile-{generation}.stderr']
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
    assert result['runtime_qualified'] is False and result['guest_executions']==result['privileged_operations']==0
    assert result['host_physical_authority_claimed'] is False and result['full_linux_acceptance']=='HOLD'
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
