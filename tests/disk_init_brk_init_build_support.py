#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary current-profile ELF heap-state initializer."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('brk initialization qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_brk_init.hepta'
ABI=ROOT/'compatibility/disk-init-brk-init-abi.json'
EXPORTS=('native_disk_init_brk_init',)
EXPORT=EXPORTS[0]
SCHEMA='heptakernel.disk-init-brk-init-native.v1'
SOURCE_SHA256='0fea32fde69df97b44509bba692397e95bf6c92c6e89bde75d73655cbfb89a82'
ABI_SHA256='206444255633e4a37ee6eb6e54d23f7febda053b228042438b2b40fa1d74a27b'
FUNCTIONS=['native_disk_init_brk_init','brk_init_ranges_valid','brk_init_max_end',
    'brk_init_publish','brk_init_read_word','brk_init_write_word']

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),
        ROOT/'tests/test_disk_init_brk_init.py',ROOT/'docs/native-disk-init-brk-init.md',
        ROOT/'compatibility/hia-toolchain-lock.json',ROOT/'compatibility/linux-source-lock.json',
        ROOT/'src/disk_init_elf_layout.hepta',ROOT/'compatibility/disk-init-elf-layout-abi.json',
        ROOT/'src/disk_init_brk_plan.hepta',ROOT/'compatibility/disk-init-brk-plan-abi.json',
        ROOT/'tests/linux_reference/brk_locked/fs/binfmt_elf.c',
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
    assert c['schema']=='heptakernel.disk-init-brk-init-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT
    assert (c['parameters'],c['result'],c['machine_argument_words'])==(['readbuf','mutbuf','u64'],'u64',5)
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[32,64]
    ranges=c['ranges'];profile=c['elf_profile'];state=c['state'];scope=c['scope']
    assert ranges['fields']==dict(code_start=0,code_end_exclusive=8,data_start=16,data_end_exclusive=24)
    assert ranges['admitted_words']==[0x40000000,0x40001000,0x40004000,0x40008000]
    assert ranges['complete_elf_admission_required'] and ranges['same_immutable_accepted_image_required']
    assert ranges['range_provenance_authenticated_by_this_component'] is False
    assert (profile['elf_type'],profile['load_bias'],profile['brk_randomization'],
        profile['pt_load_count'],profile['page_bytes'])==(2,0,False,2,4096)
    assert profile['fixed_initial_break']==0x40008000
    assert profile['initial_break_expression']=='PAGE_ALIGN(max(code_end_exclusive, data_end_exclusive))'
    layout=ROOT/profile['layout_source'];layout_abi=ROOT/profile['layout_abi']
    assert sha(layout.read_bytes())==profile['layout_source_sha256']=='8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6'
    layout_contract=json.loads(layout_abi.read_bytes())
    assert layout_contract['source_sha256']==profile['layout_source_sha256']
    assert layout_contract['input_metadata_must_follow_complete_elf_admission'] is True
    plan_source=ROOT/state['compatible_plan_source'];plan_abi=ROOT/state['compatible_plan_abi']
    plan_contract=json.loads(plan_abi.read_bytes())
    assert sha(plan_source.read_bytes())==state['compatible_plan_source_sha256']==plan_contract['source_sha256']
    assert (state['magic'],state['version'],state['epoch'])==(int.from_bytes(b'HIABRK01','little'),1,1)
    assert state['fields']==plan_contract['state']['fields']
    assert state['minimum_equals_current_equals_arena_start'] is True
    assert (state['heap_arena_start'],state['heap_arena_end_exclusive'],state['maximum_arena_pages'],
        state['maximum_arena_bytes'])==(0x40008000,0x40048000,64,262144)
    assert state['resource_limit_bits']==64
    assert state['resource_limit_inclusive_bounds']==[0x40008000,0x40048000]
    assert state['fresh_unpublished_destination_required'] is True
    assert state['live_state_reinitialization_admitted'] is False
    assert c['results']==dict(success=0,shape_error_u64='18446744073709551594',
        integrity_error_u64='18446744073709551611',shape_checks_before_payload_access=True,
        range_or_limit_refusal_preserves_every_root_byte=True,successful_call_preserves_all_range_bytes=True,
        successful_call_writes_all_64_state_bytes=True,private_protocol_status_not_linux_errno=True)
    reference=json.loads((ROOT/'compatibility/linux-source-lock.json').read_bytes())
    assert reference['linux']['version']==c['baseline']['version']=='7.3.4'
    assert reference['linux']['commit']==c['baseline']['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert c['baseline']['local_root']=='tests/linux_reference/brk_locked'
    assert set(c['baseline']['files'])=={'fs/binfmt_elf.c','mm/mmap.c','arch/x86/include/asm/page_64.h'}
    primary={}
    for name,expected in c['baseline']['files'].items():
        path=ROOT/c['baseline']['local_root']/name;payload=path.read_bytes()
        git_blob=hashlib.sha1(b'blob '+str(len(payload)).encode()+b'\0'+payload).hexdigest()
        assert (len(payload),sha(payload),git_blob)==(expected['bytes'],expected['sha256'],expected['git_blob'])
        primary[name]=identity(path)
    assert c['source_functions']==FUNCTIONS
    assert raw.startswith(('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT+')\n').encode())
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[name.encode() for name in FUNCTIONS]
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    assert c['closed_graph']==dict(objects=1,abi_records=1,external_providers=0,rel32_calls=0,native_gate_capacity=24)
    assert scope['ordinary_allocated_buffer_only'] and scope['geometry_is_not_physical_ownership']
    assert all(scope[name] is False for name in ('virtual_arena_reserved','physical_ownership_qualified',
        'physical_commit_qualified','brk_backend_installed','syscall_12_qualified','privileged_operations',
        'guest_execution','linux_reference_execution','whole_state_atomic_publication','full_runtime_stack_qualified'))
    assert scope['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,
        baseline_lock=identity(ROOT/'compatibility/linux-source-lock.json'),primary_sources=primary,
        elf_layout_source=identity(layout),elf_layout_abi=identity(layout_abi),
        retained_plan_source=identity(plan_source),retained_plan_abi=identity(plan_abi),
        logical_initial_state_only=True,physical_ownership_not_authenticated=True,
        range_provenance_requires_same_accepted_elf_owner=True,existing_vm_providers_not_recompiled=True)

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
    assert len(records)==1 and set(by_name)==set(EXPORTS)
    for name,params in zip(EXPORTS,([6,7,1],)):
        record=by_name[name]
        assert (record['kind'],record['parameters'],record['result'],record['effects'],
                record['register_words'],record['calls'],record['contract'])==(2,params,1,14,5,0,1)
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'])==(1,0,8)
    assert metadata['size']==32+320
    return raw,parsed,exports,records

def text_binding(caller,library):
    """Bind the sole export and every byte of the original native object."""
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
        abi_records=records,whole_original_object_bound=True)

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

def compile_source(output,compiler,source,*,name='brk-init'):
    """Two identical empty-PATH compiles, without changing the HIA subject."""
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
        stdout=result['compile_files'][f'brk-init.compile-{generation}.stdout']
        stderr=result['compile_files'][f'brk-init.compile-{generation}.stderr']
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
