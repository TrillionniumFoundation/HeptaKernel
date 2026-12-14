#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary bounded heap plan/finish object without a physical backend."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('brk plan/finish qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_brk_plan.hepta'
ABI=ROOT/'compatibility/disk-init-brk-plan-abi.json'
EXPORTS=('native_disk_init_brk_plan','native_disk_init_brk_finish')
EXPORT=EXPORTS[0]
SCHEMA='heptakernel.disk-init-brk-plan-native.v1'
SOURCE_SHA256='009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29'
ABI_SHA256='22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1'
FUNCTIONS=["native_disk_init_brk_plan","native_disk_init_brk_finish","brk_valid_state","brk_decision","brk_target","brk_page_end","brk_span","brk_plan_word","brk_emit_plan","brk_match_plan","brk_commit","brk_read_word","brk_write_word"]

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),
        ROOT/'compatibility/hia-toolchain-lock.json',
        ROOT/'compatibility/linux-source-lock.json',
        ROOT/'tests/linux_reference/brk_locked/mm/mmap.c',
        ROOT/'tests/linux_reference/brk_locked/arch/x86/include/asm/page_64.h',*stack.source_paths()}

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
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.disk-init-brk-plan-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['profile']=='hepta.hia.program.disjoint.v1' and list(c['exports'])==list(EXPORTS)
    for name,parameters in zip(EXPORTS,(['readbuf','mutbuf','u64'],['mutbuf','readbuf','u64'])):
        assert c['exports'][name]==dict(parameters=parameters,result='u64',machine_argument_words=5)
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[64,128]
    assert (c['page_bytes'],c['maximum_arena_pages'],c['maximum_arena_bytes'])==(4096,64,262144)
    assert c['x86_64_four_level_task_size_max']==0x7ffffffff000
    assert c['state']['magic']==int.from_bytes(b'HIABRK01','little')
    assert c['state']['fields']==dict(magic=0,version=8,epoch=16,minimum_break=24,current_break=32,
        resource_byte_limit=40,heap_arena_start=48,heap_arena_end=56)
    assert c['state']['preserved_on_changed_success']==[[0,16],[24,8],[40,24]]
    assert c['state']['epoch_wrap_allowed'] is False
    assert c['plan']['magic']==int.from_bytes(b'HIABRP01','little')
    assert c['plan']['decisions']==dict(query=0,same_page=1,grow=2,shrink=3,refused=4)
    assert c['plan']['matched_words']==16 and c['plan']['bounds_before_page_alignment'] is True
    assert c['transaction']['trusted_coordinator_must_commit_matching_backend_before_outcome_zero'] is True
    assert c['transaction']['outcome_scalar_is_not_a_commit_receipt'] is True
    assert c['transaction']['concurrent_or_reentrant_commit'] is False
    assert c['results']['backend_outcome_bits']==64
    assert c['results']['shape_error_u64']=='18446744073709551594'
    assert c['results']['integrity_error_u64']=='18446744073709551611'
    reference=json.loads((ROOT/'compatibility/linux-source-lock.json').read_bytes())
    assert reference['linux']['version']==c['baseline']['version']=='7.3.4'
    assert reference['linux']['commit']==c['baseline']['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert c['baseline']['local_root']=='tests/linux_reference/brk_locked'
    assert set(c['baseline']['files'])=={'mm/mmap.c','arch/x86/include/asm/page_64.h'}
    primary={}
    for name,expected in c['baseline']['files'].items():
        path=ROOT/c['baseline']['local_root']/name
        payload=path.read_bytes()
        git_blob=hashlib.sha1(b'blob '+str(len(payload)).encode()+b'\0'+payload).hexdigest()
        assert (len(payload),sha(payload),git_blob)==(expected['bytes'],expected['sha256'],expected['git_blob'])
        primary[name]=identity(path)
    assert c['source_functions']==FUNCTIONS
    assert raw.startswith(('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n').encode())
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[name.encode() for name in FUNCTIONS]
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    assert c['closed_graph']==dict(objects=1,abi_records=2,rel32_calls=0,native_gate_capacity=24)
    assert c['reuse']['new_syscall_12_route_installed'] is False
    assert c['reuse']['existing_provider_sources_or_objects_modified'] is False
    assert c['scope']['heap_backend'] is False
    assert c['scope']['syscall_12'] is False and c['scope']['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,
        baseline_lock=identity(ROOT/'compatibility/linux-source-lock.json'),primary_sources=primary,
        logical_state_transaction_only=True,physical_ownership_not_authenticated=True,
        backend_outcome_not_a_commit_receipt=True,existing_vm_providers_not_recompiled=True)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert len(raw)>=64 and raw[:7]==b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HH',raw,16)==(1,62)
    parsed=elf(raw);section=parsed['sections']['.text']
    exports={name:r for name,r in parsed['symbols'].items() if r['info']==18 and r['section']==section['index']}
    assert set(exports)==set(EXPORTS)
    assert all(0<=r['value']<r['value']+r['size']<=section['size'] for r in exports.values())
    assert all(not r['size'] for r in parsed['sections'].values() if r['type'] in (4,9))
    records=abi_records(Path(row['path']));by_name={r['name']:r for r in records}
    assert len(records)==2 and set(by_name)==set(EXPORTS)
    for name,params in zip(EXPORTS,([6,7,1],[7,6,1])):
        record=by_name[name]
        assert (record['kind'],record['parameters'],record['result'],record['effects'],
                record['register_words'],record['calls'],record['contract'])==(2,params,1,14,5,0,1)
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'])==(1,0,8)
    assert metadata['size']==32+2*320
    return raw,parsed,exports,records

def text_binding(caller,library):
    """Bind both exports and every byte of their single original native object."""
    raw,parsed,exports,records=inspect_caller(caller);final=elf(Path(library).read_bytes())
    section=parsed['sections']['.text']
    bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()}
    assert len(bases)==1
    address=bases.pop()
    assert prior.fetch.disk.block.section_bytes_at(final,address,section['size'])==section['data']
    return dict(object_sha256=sha(raw),text_base=address,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        relocations=[],exports={name:dict(address=final['symbols'][name]['value'],
            object_offset=row['value'],bytes=row['size']) for name,row in exports.items()},
        abi_records=records,both_exports_bound_to_same_whole_object=True)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured={name:analyzer.function(symbols[name]) for name in EXPORTS};policy=stack.load_policy()
    worst=max(EXPORTS,key=lambda name:measured[name]['bytes'])
    standalone=measured[worst]['bytes']+8
    required=standalone*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports={name:dict(export_stack_bytes=row['bytes'],with_one_call_return_bytes=row['bytes']+8,
            critical_chain=row['chain']) for name,row in measured.items()},
        maximum_export=worst,maximum_with_one_call_return_bytes=standalone,
        required_stack_bytes=required,fixed_stack_bytes=65536,standalone_only=True,
        full_runtime_stack_proof_required=True,callback_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True,heap_backend_stack_not_proved_here=True,reachable_functions=len(analyzer.functions))

def compile_source(output,compiler,source,*,name='brk-plan'):
    """Two identical empty-PATH compiles, including separate semantic controls."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        original_privileged_provider_host_calls=0,physical_backend_calls=0,linux_brk_calls=0,
        physical_commit_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')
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
        inspect_caller(caller)
        paths=[caller['path']];hashes=[caller['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=1,
            external_provider_count=0,shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_binding(caller,graph['linked']['path']),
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
    raw,parsed,exports,records=inspect_caller(caller)
    assert caller['empty_PATH_identical_compiles']==2 and caller['abi']==records
    text=parsed['sections']['.text']['data']
    assert (len(text),sha(text))==(caller['text_bytes'],caller['text_sha256'])
    assert caller['source_sha256']==SOURCE_SHA256
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'brk-plan.compile-{generation}.stdout']
        stderr=result['compile_files'][f'brk-plan.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,2,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_binding(caller,graph['linked']['path'])
    assert elf(Path(graph['linked']['path']).read_bytes())['sections']['.hia.abi']['data']==parsed['sections']['.hia.abi']['data']
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1 and result['external_provider_count']==0
    assert result['runtime_qualified'] is False and result['original_privileged_provider_host_calls']==0
    assert result['physical_backend_calls']==result['linux_brk_calls']==result['guest_executions']==0
    assert result['physical_commit_qualified'] is False and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],exports=list(EXPORTS),
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
