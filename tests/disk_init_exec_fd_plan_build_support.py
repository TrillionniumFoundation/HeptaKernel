#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary private FD exec plan; neither entry commits a live image."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec FD transaction qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_exec_fd_plan.hepta'
ABI=ROOT/'compatibility/disk-init-exec-fd-plan-abi.json'
PROVIDER=ROOT/'src/vfs_fd_exec_close.hepta'
PREDICATE_SOURCE=ROOT/'src/x86_vfs_exec_io_syscalls.hepta'
EXPORT='native_disk_init_exec_fd_plan'
VALIDATE='native_disk_init_exec_fd_plan_validate'
EXPORTS=(EXPORT,VALIDATE)
PROVIDER_EXPORT='fd_exec_close'
SCHEMA='heptakernel.disk-init-exec-fd-plan-native.v1'
SOURCE_SHA256='8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134'
ABI_SHA256='dbd3a0fcd40539ac0797b7fce18ebcc9119e6ffd85fa16f35b219d1cf977cc89'
PROVIDER_SOURCE_SHA256='354516391617eeffa0c31a639b93c47c691c8ba9dfd318e8e332eacc8d787798'
PROVIDER_BODY_SHA256='aa1c521c4a2d114a0819c0668ef7344e48a56d2472db2ce09e31135c164bdcf8'
PROVIDER_DERIVED_SHA256='7789f716b5e3292d775e355185546a358c98274d3f5fc69d91ed9bc7fde9ba8b'
PROVIDER_OBJECT_SHA256='2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4'
PREDICATE_SOURCE_SHA256='30465219ce1de1771fed7c0b3b9687874236e929eae91195b549df1951efcbe2'
PREDICATES=('lc_state_valid','lc_fd_valid','lc_ofd_valid','lc_count_refs','lc_ofd_base',
    'lc_inode_base','lc_state_at','lc_field','lc_read_table_u64',
    'eio_pin_valid','eio_writable','io_inode_base')
OWN_FUNCTIONS=(EXPORT,VALIDATE,'xp_write_word','xp_mut_word','xp_zero','xp_copy','xp_equal',
    'xp_selected','xp_release_count','xp_headroom','xp_preflight','xp_expected_fd_word',
    'xp_expected_ofd_word','xp_stage_ofds','xp_verify_ofds','xp_verify_staged',
    'xp_reply_zero_tail','xp_verify_releases','xp_header_valid')
FUNCTIONS=(*OWN_FUNCTIONS,*('xp_'+name for name in PREDICATES))
PROFILE=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'

def own_source_paths():
    return {SOURCE,ABI,PROVIDER,PREDICATE_SOURCE,Path(__file__).resolve(),
        ROOT/'docs/native-disk-init-exec-fd-plan.md',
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

def functions(raw):
    found=list(re.finditer(rb'^fn ([A-Za-z_0-9]+)\([^\n]*\n.*?^end\n',raw,re.M|re.S))
    names=[match[1].decode() for match in found]
    assert len(names)==len(set(names))
    assert names==[name.decode() for name in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)]
    return {match[1].decode():match[0] for match in found}

def provider_source():
    raw=PROVIDER.read_bytes();assert sha(raw)==PROVIDER_SOURCE_SHA256
    header,body=raw.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert body.startswith(b'fn fd_exec_close(') and sha(body)==PROVIDER_BODY_SHA256
    derived=PROFILE+b'exports(fd_exec_close)\n'+body
    assert derived.split(b'\n',2)[2]==body and sha(derived)==PROVIDER_DERIVED_SHA256
    return derived

def predicate_binding(raw):
    original=PREDICATE_SOURCE.read_bytes();assert sha(original)==PREDICATE_SOURCE_SHA256
    source=functions(original);target=functions(raw);rows={}
    for name in PREDICATES:
        body=source[name]
        calls={value.decode() for value in re.findall(rb'"function":"([A-Za-z_0-9]+)"',body)}
        assert calls<=set(PREDICATES),(name,calls-set(PREDICATES))
        adapted=body.replace(b'mutbuf',b'readbuf')
        for selected in PREDICATES:
            adapted=re.sub(rb'(?<![A-Za-z_0-9])'+selected.encode()+rb'(?![A-Za-z_0-9])',
                ('xp_'+selected).encode(),adapted)
        assert target['xp_'+name]==adapted,name
        rows[name]=dict(original_sha256=sha(body),readonly_derived_sha256=sha(adapted),
            complete_internal_calls=sorted(calls),operations_constants_and_order_preserved=True)
    return dict(original_source=identity(PREDICATE_SOURCE),functions=rows,
        only_private_names_and_readonly_capabilities_changed=True,complete_call_closure=True)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.disk-init-exec-fd-plan-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['profile']=='hepta.hia.program.disjoint.v1'
    assert c['exports']==[
        dict(name=EXPORT,parameters=['readbuf','readbuf','mutbuf'],result='u64',
             effects=['read','write','trap'],exact_root_bytes=[48,9024,18384],machine_argument_words=6),
        dict(name=VALIDATE,parameters=['readbuf','readbuf','readbuf'],result='u64',
             effects=['read','trap'],exact_root_bytes=[48,9024,18384],machine_argument_words=6)]
    imported=c['import']
    assert imported['name']==PROVIDER_EXPORT and imported['parameters']==['readbuf','mutbuf','mutbuf']
    assert imported['result']=='u32' and imported['effects']==['read','write','trap']
    assert (imported['original_source_sha256'],imported['original_body_sha256'],imported['derived_source_sha256'])==(
        PROVIDER_SOURCE_SHA256,PROVIDER_BODY_SHA256,PROVIDER_DERIVED_SHA256)
    assert imported['whole_body_preserved'] is imported['same_released_disjoint_compiler'] is True
    assert c['readonly_predicates']['functions']==list(PREDICATES)
    assert c['readonly_predicates']['source_sha256']==PREDICATE_SOURCE_SHA256
    assert c['request']['bytes']==48 and c['request']['syscall_number']==59 and c['request']['word_bits']==64
    assert c['canonical']['bytes']==9024 and c['canonical']['complete_fd_ofd_graph_and_exec_pin_required'] is True
    assert int(c['canonical']['exec_pin_magic_hex'],16)==3544385981132393288
    assert c['transaction']['regions']==[
        dict(name='header',offset=0,bytes=64),dict(name='request_snapshot',offset=64,bytes=48),
        dict(name='live_snapshot',offset=112,bytes=9024),dict(name='staged_canonical',offset=9136,bytes=9024),
        dict(name='fd_request',offset=18160,bytes=8),dict(name='fd_reply',offset=18168,bytes=216)]
    assert c['transaction']['fd_import_views']==dict(request=[18160,8],reply=[18168,216],state=[9136,384])
    assert int(c['transaction']['ready_magic_hex'],16)==3550039751207766344
    assert c['transaction']['staged_changes']['staged_inode_and_pin_bytes_preserved']==[768,8256]
    assert c['transaction']['staged_changes']['no_ofd_allocation_or_slot_reuse'] is True
    assert c['preflight_refusal_preserves_transaction'] is c['preflight_refusal_preserves_existing_ready_word'] is True
    assert c['failed_after_private_staging_ready_word']==0
    assert c['request_always_readonly'] is c['live_canonical_always_readonly'] is True
    assert c['read_only_validation_preserves_all_roots'] is True
    assert c['commit_not_implemented'] is c['ready_word_is_not_mapping_or_process_commit'] is True
    assert c['ordinary_graph']==dict(objects=2,abi_records=4,rel32_import_calls=1,native_gate_capacity=24,privileged_imports=0)
    assert (c['standalone_stack']['fixed_bytes'],c['standalone_stack']['minimum_capacity_multiple'],
        c['standalone_stack']['additional_reserve_bytes'])==(65536,3,4096)
    assert c['buffer_ownership']['exclusive_nonreentrant_owner_required'] is True
    assert c['buffer_ownership']['ready_publication_atomic'] is False
    assert c['buffer_ownership']['validate_is_not_a_lock_or_commit'] is True
    assert c['nonblock_contract']['persistent_sidecar_in_canonical_root'] is False
    assert c['nonblock_contract']['freshness_claim_includes_sidecar'] is False
    assert c['runtime_qualified'] is c['execve_supported_by_default_runtime'] is False
    assert c['guest_executions']==c['actual_image_replacements']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(PROFILE+('exports('+','.join(EXPORTS)+')\n').encode())
    assert re.findall(rb'^import ([^\n]+)',raw,re.M)==[
        b'fd_exec_close(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)']
    assert list(functions(raw))==list(FUNCTIONS)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    provider=provider_source()
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,
        readonly_predicates=predicate_binding(raw),provider_source=identity(PROVIDER),
        provider_body_sha256=PROVIDER_BODY_SHA256,provider_derived_source_sha256=sha(provider))

def inspect_object(row,role):
    """Inspect complete ordinary objects, including normally returning source controls."""
    assert role in ('caller','provider')
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
             if value['info']==18 and value['section']==section['index']}
    names=set(EXPORTS) if role=='caller' else {PROVIDER_EXPORT}
    assert set(exports)==names
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    records=abi_records(Path(row['path']))
    assert records==row['abi']
    expected=(
        [(EXPORT,2,[6,6,7],1,14,6,0,1),(VALIDATE,2,[6,6,6],1,10,6,0,1),
         (PROVIDER_EXPORT,1,[6,7,7],3,14,6,1,1)] if role=='caller' else
        [(PROVIDER_EXPORT,2,[6,7,7],3,14,6,0,1)])
    assert [(r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
             r['register_words'],r['calls'],r['contract']) for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(records))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==(24 if role=='caller' else 0)
    assert all(not value['size'] or name=='.rela.text'
        for name,value in parsed['sections'].items() if value['type'] in (4,9))
    if role=='caller':
        offset,info,addend=struct.unpack('<QQq',relocation['data'])
        assert info&0xffffffff==4 and addend==-4
        assert parsed['records'][info>>32]['name']==PROVIDER_EXPORT
        assert 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1:offset+4]==b'\xe8'+bytes(4)
    return raw,parsed,exports,records

def inspect_caller(row):
    return inspect_object(row,'caller')

def text_bindings(caller,provider,library):
    """Bind both caller exports, the unchanged full provider and exact metadata order."""
    final=elf(Path(library).read_bytes());result={};intervals=[];metadata=bytearray()
    for role,row in (('caller',caller),('provider',provider)):
        raw,parsed,exports,records=inspect_object(row,role)
        section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1
        base=bases.pop();wanted=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            target=parsed['records'][info>>32]['name'];assert target==PROVIDER_EXPORT
            address=final['symbols'][target]['value'];displacement=address+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=address,displacement=displacement))
        assert prior.fetch.disk.block.section_bytes_at(final,base,len(wanted))==wanted
        intervals.append((base,base+len(wanted)))
        result[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=symbol['value'],
                bytes=symbol['size']) for name,symbol in exports.items()},abi_records=records)
        original_metadata=parsed['sections']['.hia.abi']
        metadata.extend(bytes((-len(metadata))%original_metadata['alignment']))
        metadata.extend(original_metadata['data'])
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    final_metadata=final['sections']['.hia.abi']
    assert (final_metadata['type'],final_metadata['flags'],final_metadata['alignment'])==(1,0,8)
    assert final_metadata['data']==metadata and len(metadata)==1344
    return dict(objects=result,complete_text_intervals_disjoint=True,
        both_exports_bound_to_same_whole_caller=True,complete_supplied_provider_text_bound=True,
        metadata=dict(bytes=len(metadata),sha256=sha(metadata),object_order=['caller','provider'],
            alignment=8,exact_complete_sections_concatenated=True),
        mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder)
    measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096
        assert required<=65536
        measured[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:measured[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,
        required_stack_bytes=measured[worst]['required_stack_bytes'],fixed_stack_bytes=65536,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,full_runtime_callback_stack_proof_required=True,
        complete_transitive_provider_analyzed=True,actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='exec-fd-plan'):
    """Compile production or bounded normal-return source controls twice."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        live_image_commit_implemented=False,component_entry_calls=0,privileged_operations_executed=0,
        guest_executions=0,actual_image_replacements=0,default_execve_route_changed=False,
        full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        dd=Path(disjoint_compiler_dir).resolve();qualification=disjoint.validate_compiler(dd)
        compilers=dict(core=identity(core),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,dd/'compiler-rebuilt-2',SOURCE.read_bytes())
        provider=compile_source(objects,dd/'compiler-rebuilt-2',provider_source(),name='fd-exec-close')
        inspect_object(caller,'caller');inspect_object(provider,'provider')
        assert provider['object_sha256']==PROVIDER_OBJECT_SHA256
        paths=[caller['path'],provider['path']];hashes=[caller['object_sha256'],provider['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,provider=provider,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=2,
            external_provider_count=1,unchanged_whole_provider_objects=1,privileged_provider_count=0,
            shared_library=identity(graph['linked']['path']),
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            native_text_binding=text_bindings(caller,provider,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify_compiled(row,source,name,result,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert row['empty_PATH_identical_compiles']==2
    assert row['source_sha256']==sha(source)
    assert Path(row['path']).with_suffix('.hepta').read_bytes()==source
    assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
    inspect_object(row,role)
    for generation in range(2):
        stdout=result['compile_files'][f'{name}.compile-{generation}.stdout']
        stderr=result['compile_files'][f'{name}.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    caller,provider,graph=result['caller'],result['provider'],result['graph']
    verify_compiled(caller,SOURCE.read_bytes(),'exec-fd-plan',result,'caller')
    verify_compiled(provider,provider_source(),'fd-exec-close',result,'provider')
    assert provider['object_sha256']==PROVIDER_OBJECT_SHA256
    assert graph['object_paths']==[caller['path'],provider['path']]
    assert graph['object_sha256']==[caller['object_sha256'],provider['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,4,1,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['admitted_objects_match_linked_objects'] is True
    assert result['native_text_binding']==text_bindings(caller,provider,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert (result['native_object_count'],result['external_provider_count'],
        result['unchanged_whole_provider_objects'],result['privileged_provider_count'])==(2,1,1,0)
    assert result['runtime_qualified'] is result['live_image_commit_implemented'] is False
    assert result['default_execve_route_changed'] is False
    assert result['component_entry_calls']==result['privileged_operations_executed']==0
    assert result['guest_executions']==result['actual_image_replacements']==0
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        exports=list(EXPORTS),caller_text_bytes=result['caller']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'],
        component_entry_calls=result['component_entry_calls'],runtime_qualified=False)))
if __name__=='__main__':main()
