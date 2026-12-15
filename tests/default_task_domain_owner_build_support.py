#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the versioned domain owner and statically bind its closed ordinary object."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_start_build_support as foundation
from hia_link_views_support import abi_records
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,stack,unified=foundation.disjoint,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_domain_owner.hepta'
ABI=ROOT/'compatibility/default-task-domain-owner-abi.json'
DOC=ROOT/'docs/native-default-task-domain-owner.md'
SCHEMA='heptakernel.default-task-domain-owner-native.v1'
SOURCE_SHA256='7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415'
ABI_SHA256='cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971'
EXPORTS=('native_default_task_domain_owner_init','native_default_task_domain_owner_check','native_default_task_pair_owner_check')
LINK_ORDER=('caller',)
RECORDS=[
 [EXPORTS[0],2,[6,7],1,14,4,0,1],
 [EXPORTS[1],2,[6,6],1,10,4,0,1],
 [EXPORTS[2],2,[6,6,6],1,10,6,0,1]]
PRESERVED_OLD={
 "src/disk_init_user_memory_claim.hepta": "5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7",
 "src/disk_init_user_paging.hepta": "22efab6661f476b02b8b217e8c2de32f528c8ad42cf5844b7531b8d5b8097a9a",
 "src/disk_init_vm_frame.hepta": "58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774",
 "src/disk_init_usercopy_plan.hepta": "0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe",
 "src/disk_init_usercopy_frame.hepta": "d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e",
 "src/disk_init_anon_ownership.hepta": "31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf"
}

def source_paths():
    paths={SOURCE,ABI,DOC,Path(__file__).resolve(),
        ROOT/'src/default_task_pool_pair.hepta',ROOT/'compatibility/default-task-pool-pair-abi.json',
        *(ROOT/name for name in PRESERVED_OLD),
        ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths(),
        *disjoint.input_paths(),*unified.prelink_input_paths()}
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


def function_bytes(raw,name):
    start=re.search(rb'(?m)^fn '+re.escape(name.encode())+rb'\(',raw)
    assert start is not None,name
    end=raw.find(b'\nfn ',start.start()+1)
    return raw[start.start():len(raw) if end<0 else end].rstrip()


def compile_source(output,compiler,source,*,name='default-task-domain-owner'):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.default-task-domain-owner-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['source_bytes']==len(raw) and c['profile']=='hepta.hia.program.disjoint.v1'
    expected=[
        dict(arguments=['domain:readbuf','owner:mutbuf'],root_bytes=[16384,4640],result='u64',effects=['read','write','trap'],register_words=4),
        dict(arguments=['domain:readbuf','owner:readbuf'],root_bytes=[16384,4640],result='u64',effects=['read','trap'],register_words=4),
        dict(arguments=['pair:readbuf','owner0:readbuf','owner1:readbuf'],root_bytes=[49408,4640,4640],result='u64',effects=['read','trap'],register_words=6)]
    assert c['exports']==dict(zip(EXPORTS,expected,strict=True))
    assert c['graph']==dict(objects=1,abi_records=3,external_rel32_calls=0,imports=0,exports=3,native_gate_capacity=24,measured=False)
    assert c['domains']==[
        dict(slot=0,physical_window=[12587008,33554432],maximum_pages=5119,maximum_arenas=32,maximum_metadata_bytes=3003),
        dict(slot=1,physical_window=[33554432,67108864],maximum_pages=8192,maximum_arenas=32,maximum_metadata_bytes=3388)]
    assert (c['owner']['bytes'],c['owner']['metadata'],c['owner']['book'],c['owner']['anonymous_frames'])==(4640,[0,4096],[4096,544],[4128,512])
    assert c['owner']['metadata_capacity_tail_zero'] is True and c['owner']['physical_page_contents_accessed'] is False
    assert c['owner']['book_magic_u64']=='3544385890754644808'
    upstream=c['upstream_pair'];pair_source=ROOT/upstream['source'];pair_abi=ROOT/upstream['abi']
    assert sha(pair_source.read_bytes())==upstream['source_sha256']
    assert sha(pair_abi.read_bytes())==upstream['abi_sha256']
    assert (upstream['pair_bytes'],upstream['domain_bytes'],upstream['domain_offsets'])==(49408,16384,[16640,33024])
    pair_contract=json.loads(pair_abi.read_bytes())
    assert c['domain_record']==pair_contract['domain_record'] and c['domains']==pair_contract['domains']
    assert upstream['caller_retains_complete_original_pair_identity'] is True
    derived=[]
    for item in c['derived_functions']:
        original=(ROOT/item['source']).read_bytes()
        assert sha(original)==item['source_sha256']
        before=function_bytes(original,item['original_function']);after=function_bytes(raw,item['derived_function'])
        assert len(before)==item['original_bytes'] and sha(before)==item['original_sha256']
        expected=before.replace(b'fn '+item['original_function'].encode()+b'(',
            b'fn '+item['derived_function'].encode()+b'(',1)
        for old,new in c['rename_map'].items():
            expected=expected.replace(b'"function":"'+old.encode()+b'"',b'"function":"'+new.encode()+b'"')
        assert after==expected and len(after)==item['derived_bytes'] and sha(after)==item['derived_sha256']
        derived.append(dict(original_source=item['source'],original_function=item['original_function'],
            derived_function=item['derived_function'],original_sha256=sha(before),derived_sha256=sha(after),
            only_exact_definition_and_call_renames=True))
    assert len(derived)==18 and len({row['derived_function'] for row in derived})==18
    assert sum(row['original_source']=='src/disk_init_anon_ownership.hepta' for row in derived)==11
    assert sum(row['original_source']=='src/default_task_pool_pair.hepta' for row in derived)==7
    preserved={}
    for name,expected_hash in PRESERVED_OLD.items():
        path=ROOT/name;assert sha(path.read_bytes())==expected_hash
        preserved[name]=identity(path)
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS).encode()+b')\n')
    assert not re.search(rb'(?m)^import ',raw)
    assert len(re.findall(rb'(?m)^fn ',raw))==32
    assert not re.search(rb'\b(?:privilege|atomic)\b|\bx86\.|buffer\.address',raw)
    assert c['initialization']['all_refusals_preserve_complete_domain_and_owner'] is True
    assert c['initialization']['physical_allocation_performed'] is c['initialization']['atomic_or_release_publication_claim'] is False
    policy=c['standalone_stack']
    assert (policy['reservation_bytes'],policy['safety_factor'],policy['margin_bytes'])==(65536,3,4096)
    assert policy['all_three_exports_require_measurement'] is True and policy['measured'] is False
    assert c['scope']['old_providers_or_guards_changed'] is c['scope']['old_pool_claim_format_emitted'] is False
    assert c['scope']['old_vm_consumers_compatible'] is c['scope']['runtime_qualified'] is False
    return dict(source=identity(SOURCE),abi=identity(ABI),exports=list(EXPORTS),profile=c['profile'],
        derived_functions=derived,upstream_pair_source=identity(pair_source),upstream_pair_abi=identity(pair_abi),
        preserved_old_consumers=preserved,old_consumer_sources_unchanged=True,
        ordinary_metadata_initialization_only=True,physical_ownership_grant=False,
        original_firmware_and_unique_bootstrap_provenance_required=True,source_contract_rechecked=True)

def inspect_object(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert set(exports)==set(EXPORTS)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    assert not {name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,992)
    assert metadata['data'][:8]==b'HIALVW01'
    assert all(r['size']==0 for r in parsed['sections'].values() if r['type'] in (4,9))
    return raw,parsed,exports,records

def text_bindings(caller,library):
    raw,parsed,exports,records=inspect_object(caller)
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw)
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(EXPORTS)
    original=parsed['sections']['.text'];complete=final['sections']['.text']
    bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
    assert len(bases)==1;base=bases.pop()
    assert base==complete['address'] and complete['data']==original['data'] and complete['size']==original['size']
    for name,symbol in exports.items():
        linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
    section=final['sections']['.hia.abi']
    assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,992)
    assert section['data']==parsed['sections']['.hia.abi']['data']
    bound=dict(object_sha256=sha(raw),text_base=base,text_bytes=original['size'],
        original_text_sha256=sha(original['data']),linked_text_sha256=sha(complete['data']),
        relocations=[],exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},
        abi_records=records)
    return dict(objects=dict(caller=bound),complete_original_object_preserved=True,
        all_three_exports_bound=True,complete_text_unchanged=True,zero_external_relocations=True,
        metadata=dict(bytes=992,sha256=sha(section['data']),alignment=8,record_counts=[3],
            explicit_link_order=['caller'],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the new subject object uses this static-only link; no CDLL is constructed
    for its library and no subject export is exposed to a host caller.
    """
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==1
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema='heptakernel.default-task-domain-owner-static-link.v1',status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(1,len(records),relocations)==(1,3,0)
            order=list(struct.unpack_from('<1Q',answer,32));assert order==[0]
            assert len(answer)==256 and answer[40:]==bytes(216)
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(EXPORTS[0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows[0],shared)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in LINK_ORDER])
            prelink=dict(code=code,objects=1,records=3,relocations=0,order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,receipt_path=None):
    library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-domain-owner-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_context_stack_not_proved_here=True,subject_entry_calls=0)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in EXPORTS:
            analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
            bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
            complete=bound['bytes']+8;required=3*complete+4096
            result['exports'][name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
            if receipt_path is not None:write_json(receipt_path,result)
        worst=max(EXPORTS,key=lambda name:result['exports'][name]['required_stack_bytes'])
        result.update(maximum_export=worst,required_stack_bytes=result['exports'][worst]['required_stack_bytes'],
            all_three_complete_export_graphs_analyzed=True)
        failures={name:row for name,row in result['exports'].items() if row['required_stack_bytes']>65536}
        assert not failures,dict(fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            failing_complete_export_bounds=failures)
        assert identity(library)==before and identity(decoder)==decoder_id
        result['status']='PASS'
        return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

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
