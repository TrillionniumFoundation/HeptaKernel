#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict ordinary waitid admission/owner composition, separate from syscall dispatch."""
from __future__ import annotations
import argparse, json, re, shutil, struct, sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Waitid normal-step qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as owner
import task_waitid_admit_build_support as admission
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_waitid_normal_step.hepta'
ABI=ROOT/'compatibility/task-waitid-normal-step-abi.json'
DOC=ROOT/'docs/native-task-waitid-normal-step.md'
AUTHOR=ROOT/'tools/author_task_waitid_normal_step.py'
EXPORT='native_task_waitid_normal_step'
IMPORTS=('native_task_waitid_admit','native_task_wait_plan',
    'native_task_wait_consume','native_task_wait_observe')
EXPORTS=(EXPORT,admission.EXPORT)+owner.EXPORTS
SCHEMA='heptakernel.task-waitid-normal-step-native.v1'
SOURCE_SHA256='ed8241250a392f968d0b5d9b6123ff629d21d800a9e0ab569d84655d367e8a1a'
ABI_SHA256='d1035b28befe229e08999bf3e56f435f2e2b4eae33a8b209f3d42045eec41bcb'
FUNCTIONS=('native_task_waitid_normal_step','wid_step_raw_check','wid_step_profile_check','wid_step_stage','wid_step_publish','wid_step_read','wid_step_mut_word','wid_step_write',)
PROVIDERS={
    'admission':dict(
        source_sha256='167b7ecd6947926a0de50e2c55d3462fd6dac10bb6a23115f7c1d78bf63a10c8',
        abi_sha256='d1eb145d1fce3a2e98e4ccb6aa7ab5d77853cbaf17b6913fc74128596599efe8',
        object_sha256='774f11b73ec8e7f52f477ec625e268c0b6b9e97b7aba4bfe7ed569248cae78c7',
        text_sha256='51458d324e22f335d66314d8adb21c7cbb867d73bd667a6453efebe95a3a0a6d',
        text_bytes=4641,metadata_bytes=352,records=1,complete_exports=[admission.EXPORT]),
    'owner':dict(
        source_sha256='324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c',
        abi_sha256='e731e551d1b429972f4e4ecdbd69120c72e1869a5074f59a8d106fae04d14298',
        object_sha256='3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19',
        text_sha256='030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28',
        text_bytes=37143,metadata_bytes=1632,records=5,complete_exports=list(owner.EXPORTS))}
RECORDS=[
    [EXPORT,2,[6,7,7],1,14,6,0,1],
    [IMPORTS[0],1,[6,7],1,14,4,1,1],
    [IMPORTS[1],1,[6,6,7],1,14,6,1,1],
    [IMPORTS[2],1,[6,7,7],1,14,6,1,1],
    [IMPORTS[3],1,[6,6,7],1,14,6,1,1]]
PUBLIC_WORDS=('ready_magic','version_1','bytes_128','owner_disposition','return_result_present',
    'planned_linux_result_u64','event_present','normal_event_code','child_pid',
    'exit_code','encoded_wait_status','event_consumed','observation_only',
    'registry_epoch_after','event_epoch','reserved_0')

def source_paths():
    return sorted(set(owner.source_paths())|set(admission.source_paths())|{
        SOURCE,ABI,DOC,AUTHOR,Path(__file__).resolve(),
        ROOT/'tests/test_task_waitid_normal_step.py',
        ROOT/'tests/test_task_wait_observe.py',
        ROOT/'tests/test_task_waitid_admit.py'})

def source_binding():
    raw=SOURCE.read_bytes();abi_raw=ABI.read_bytes();contract=json.loads(abi_raw)
    assert re.fullmatch(r'[0-9a-f]{64}',SOURCE_SHA256)
    assert re.fullmatch(r'[0-9a-f]{64}',ABI_SHA256)
    assert sha(raw)==SOURCE_SHA256 and sha(abi_raw)==ABI_SHA256
    assert contract['schema']=='heptakernel.task-waitid-normal-step-abi.v1'
    assert contract['version']==1 and contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['source']==str(SOURCE.relative_to(ROOT))
    assert contract['source_sha256']==SOURCE_SHA256
    assert contract['exports']==[dict(name=EXPORT,parameters=['readbuf','mutbuf','mutbuf'],
        root_bytes=[64,128,544],register_words=6,result='u64',effects=['read','write','trap'])]
    assert contract['imports']==[
        dict(name=IMPORTS[0],parameters=['readbuf','mutbuf'],root_bytes=[24,32],
            result='u64',effects=['read','write','trap'],direct_call_sites=1),
        dict(name=IMPORTS[1],parameters=['readbuf','readbuf','mutbuf'],root_bytes=[64,128,288],
            result='u64',effects=['read','write','trap'],direct_call_sites=1),
        dict(name=IMPORTS[2],parameters=['readbuf','mutbuf','mutbuf'],root_bytes=[288,128,32],
            result='u64',effects=['read','write','trap'],direct_call_sites=1),
        dict(name=IMPORTS[3],parameters=['readbuf','readbuf','mutbuf'],root_bytes=[64,128,32],
            result='u64',effects=['read','write','trap'],direct_call_sites=1)]
    assert contract['graph']==dict(objects=3,abi_records=11,external_relocations=4,
        object_capacity=24,new_caller_objects=1,preserved_complete_provider_objects=2,
        caller_abi_records=5,provider_abi_records=[1,5],metadata_bytes_by_object=[1632,352,1632],
        complete_metadata_bytes=3616,complete_export_count=7)
    raw_words=('raw_which','raw_upid','raw_options','version_1','expected_registry_epoch',
        'parent_pid','parent_incarnation','reserved_0')
    assert contract['raw_request']['bytes']==64
    assert contract['raw_request']['words']==list(raw_words)
    assert contract['raw_request']['word_bytes']==8 and contract['raw_request']['byte_order']=='little'
    assert contract['raw_request']['offsets']=={name:8*index for index,name in enumerate(raw_words)}
    assert contract['workspace']==dict(bytes=544,public_result=[0,128],private_admission=[128,32],
        private_canonical_request=[160,64],private_plan=[224,288],private_owner_reply=[512,32],
        private_scratch_bytes=416,private_plan_ready_offset=224)
    public=contract['public_result']
    assert public['bytes']==128 and public['word_bytes']==8 and public['byte_order']=='little'
    assert public['magic_ascii']=='HIAWID01' and public['magic_hex']=='0x3130444957414948'
    assert public['words']==list(PUBLIC_WORDS)
    assert public['offsets']=={name:8*index for index,name in enumerate(PUBLIC_WORDS)}
    assert public['dispositions']==dict(BLOCK_PENDING=0,NOHANG_NO_EVENT=1,
        NO_ELIGIBLE_CHILD=2,NORMAL_CHILD_RESULT=3)
    assert public['is_linux_siginfo'] is False and public['uid_not_in_result'] is True
    assert public['ready_written_last'] is public['current_zero_component_return_required'] is True
    subset=contract['supported_subset']
    assert subset['which_low32']==[0,1]
    assert subset['options_low32']==[4,5,16777220,16777221]
    assert subset['canonical_owner_options_mask_hex']=='0x01000001'
    assert subset['WNOWAIT_preserved'] is subset['P_ALL_uses_normalized_zero_pid'] is True
    assert contract['check_order']==[
        'all_three_exact_full_width_shapes','raw_full_width_version_and_reserved',
        'unchanged_waitid_scalar_admission_on_first_24_bytes',
        'valid_but_unsupported_selector_or_options',
        'stage_complete_canonical_request_and_invalidate_private_plan_READY',
        'WNOWAIT_observe_OR_original_plan_then_consume',
        'infallible_fixed_bound_normalization_and_publication']
    assert contract['source_author']==str(AUTHOR.relative_to(ROOT))
    scope=contract['scope']
    assert scope['full_linux_acceptance']=='HOLD'
    positive={'ordinary_typed_buffer_component','normal_terminal_events_only',
        'canonical_WNOWAIT_observation','logical_event_consumption_via_existing_owner'}
    limits={'standalone_stack_reservation':65536,'minimum_capacity_multiple':3,'additional_reserve_bytes':4096}
    for name,value in scope.items():
        if name in positive:assert value is True
        elif name in limits:assert value==limits[name]
        elif name!='full_linux_acceptance':assert value is False,name
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert raw.endswith(b'end\n') and b'\n\n' not in raw
    assert tuple(x.decode() for x in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M))==FUNCTIONS
    assert tuple(x.decode() for x in re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M))==IMPORTS
    for name in IMPORTS:assert raw.count(b'"function":"'+name.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    bindings=dict(admission=admission.source_binding(),owner=owner.source_binding())
    for name,module in (('admission',admission),('owner',owner)):
        pin=PROVIDERS[name];binding=bindings[name];declared=contract['providers'][name]
        assert re.fullmatch(r'[0-9a-f]{64}',pin['object_sha256'])
        assert re.fullmatch(r'[0-9a-f]{64}',pin['text_sha256'])
        assert isinstance(pin['text_bytes'],int) and pin['text_bytes']>0
        assert identity(module.SOURCE)==binding['source']
        assert identity(module.ABI)==binding['abi']
        assert binding['source']['sha256']==pin['source_sha256']
        assert binding['abi']['sha256']==pin['abi_sha256']
        assert list(module.EXPORTS)==pin['complete_exports']
        assert declared['source']==str(module.SOURCE.relative_to(ROOT))
        assert declared['abi']==str(module.ABI.relative_to(ROOT))
        assert declared['source_sha256']==pin['source_sha256']
        assert declared['abi_sha256']==pin['abi_sha256']
        assert declared['complete_exports']==pin['complete_exports']
        assert declared['exported_record_count']==pin['records']
        assert declared['metadata_bytes']==pin['metadata_bytes']
    assert contract['providers']['owner']['interface_revision']==2
    return dict(source=identity(SOURCE),abi=identity(ABI),document=identity(DOC),
        author=identity(AUTHOR),contract=contract,providers=bindings,provider_pins=PROVIDERS)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    symbol=exports[EXPORT]
    assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==set(IMPORTS)
    assert all(row['info']==18 for row in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,1632)
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections']['.rela.text'];assert relocation['size']==96
    assert all(not value['size'] or name=='.rela.text'
        for name,value in parsed['sections'].items() if value['type'] in (4,9))
    targets=[];offsets=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32]
        assert symbol['name'] in IMPORTS and symbol['section']==0 and symbol['info']==18
        targets.append(symbol['name']);offsets.append(offset)
    assert Counter(targets)==Counter(IMPORTS) and len(set(offsets))==4
    assert all(a+4<=b for a,b in zip(sorted(offsets),sorted(offsets)[1:]))
    return raw,parsed,exports,records

def inspect_provider(role,row):
    module={'admission':admission,'owner':owner}[role]
    inspected=module.inspect_object(row);raw,parsed,exports,records=inspected
    pin=PROVIDERS[role]
    assert row['object_sha256']==pin['object_sha256']
    assert row['text_sha256']==pin['text_sha256'] and row['text_bytes']==pin['text_bytes']
    assert set(exports)==set(pin['complete_exports']) and len(records)==pin['records']
    metadata=parsed['sections']['.hia.abi'];assert metadata['size']==pin['metadata_bytes']
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    return inspected

def text_bindings(caller,admit,terminal,library):
    inspected=[inspect_caller(caller),inspect_provider('admission',admit),
        inspect_provider('owner',terminal)]
    final=elf(Path(library).read_bytes());results={};intervals=[];metadata=[]
    for role,row,(raw,parsed,exports,records) in zip(('caller','admission','owner'),
            (caller,admit,terminal),inspected,strict=True):
        section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop()
        expected=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocation['size']==(96 if role=='caller' else 0)
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8
            assert expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in IMPORTS
            destination=final['symbols'][target]['value']
            displacement=destination+addend-base-offset;assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert Counter(x['target'] for x in calls)==(Counter(IMPORTS) if role=='caller' else Counter())
        assert owner.prior.fetch.disk.block.section_bytes_at(final,base,len(expected))==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name]
            assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0
        metadata.append(raw_meta['data'])
        if role!='caller':
            assert sha(expected)==PROVIDERS[role]['text_sha256']
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(expected),
            relocations=calls,exports={name:dict(address=final['symbols'][name]['value'],
                object_offset=symbol['value'],bytes=symbol['size']) for name,symbol in exports.items()},
            abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi']
    assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,3616)
    assert section['data']==b''.join(metadata)
    assert set(results['owner']['exports'])==set(owner.EXPORTS)
    assert set(results['admission']['exports'])=={admission.EXPORT}
    return dict(objects=results,nonoverlapping_whole_texts=True,
        complete_provider_texts_preserved=True,all_five_owner_exports_preserved=True,
        only_declared_rel32_changed=True,
        metadata=dict(bytes=3616,sha256=sha(section['data']),alignment=8,
            explicit_link_order=['caller','admission','owner'],record_counts=[5,1,5],
            complete_original_sections_concatenated=True,extra_padding_bytes=0),
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text']
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);bounds={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],
            symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096;assert required<=65536,(name,required)
        bounds[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:bounds[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        decoder=decoder_id,exports=bounds,maximum_export=worst,
        required_stack_bytes=bounds[worst]['required_stack_bytes'],
        caller_required_stack_bytes=bounds[EXPORT]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        all_seven_complete_export_graphs_analyzed=True,standalone_only=True,
        full_runtime_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='waitid-normal-step'):
    return owner.compile_source(output,compiler,source,name=name)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        default_waitid_qualified=False,component_entry_calls=0,provider_entry_calls=0,
        actual_task_terminations=0,actual_wait_syscalls=0,privileged_operations_executed=0,
        guest_executions=0,full_linux_acceptance='HOLD',completed_compilations={})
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
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,
            compiler_qualification=qualification)
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,directory/'compiler-rebuilt-2',SOURCE.read_bytes(),name='waitid-normal-step')
        inspect_caller(caller)
        result['completed_compilations']['caller']=caller
        result['provider_reports']={}
        providers={}
        for role,module in (('admission',admission),('owner',owner)):
            fresh=module.build(output/'providers'/role,core_compiler=core,disjoint_compiler_dir=directory)
            module.verify(fresh)
            assert fresh['compilers']==compilers
            assert fresh['binding']==binding['providers'][role]
            provider_report=output/'providers'/role/'report.json'
            assert json.loads(provider_report.read_bytes())==fresh
            result['provider_reports'][role]=identity(provider_report)
            row=fresh['caller'];inspect_provider(role,row)
            providers[role]=row;result['completed_compilations'][role]=row
        admit,terminal=providers['admission'],providers['owner']
        rows=[caller,admit,terminal]
        paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        gate_dir=output/'admission';gate_dir.mkdir()
        graph=unified.admit_and_link(core,gate_dir,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',caller=caller,providers=dict(admission=admit,owner=terminal),
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=3,complete_provider_count=2,new_caller_count=1,
            ordinary_export_count=7,owner_exports=5,admission_exports=1,
            shared_library=identity(graph['linked']['path']),
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            gate_files={name:identity(gate_dir/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=text_bindings(caller,admit,terminal,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        try:owner.write_json(output/'report.json',result)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise
    owner.write_json(output/'report.json',result)
    return result

def verify_provider_reports(result):
    assert set(result['provider_reports'])=={'admission','owner'}
    for role,module in (('admission',admission),('owner',owner)):
        report_id=result['provider_reports'][role]
        path=(Path(result['output'])/'providers'/role/'report.json').resolve()
        assert report_id==identity(path) and Path(report_id['path'])==path
        fresh=json.loads(path.read_bytes());module.verify(fresh)
        assert identity(path)==report_id
        assert fresh['caller']==result['providers'][role]
        assert fresh['compilers']==result['compilers']
        assert fresh['binding']==result['binding']['providers'][role]
        assert fresh['native_object_count']==1 and fresh['external_provider_count']==0
        assert fresh['ordinary_export_count']==PROVIDERS[role]['records']
        assert fresh['component_entry_calls']==0
        inspect_provider(role,fresh['caller'])
    return result['provider_reports']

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
    caller=result['caller'];admit=result['providers']['admission'];terminal=result['providers']['owner']
    assert set(result['providers'])=={'admission','owner'}
    verify_provider_reports(result)
    inspect_caller(caller);inspect_provider('admission',admit);inspect_provider('owner',terminal)
    rows=[caller,admit,terminal]
    assert result['completed_compilations']==dict(caller=caller,admission=admit,owner=terminal)
    for row,source in zip(rows,(SOURCE,admission.SOURCE,owner.SOURCE),strict=True):
        path=Path(row['path']);raw=path.read_bytes()
        assert row['source_sha256']==sha(source.read_bytes())
        assert path.with_suffix('.hepta').read_bytes()==source.read_bytes()
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    files=result['compile_files'];parent=Path(caller['path']).parent
    assert parent==(Path(result['output'])/'objects').resolve()
    assert set(files)=={path.name for path in parent.iterdir() if path.is_file()}
    for row in files.values():assert identity(row['path'])==row
    graph=result['graph']
    assert graph['object_paths']==[row['path'] for row in rows]
    assert graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,11,4,24,0)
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
    assert result['native_text_binding']==text_bindings(caller,admit,terminal,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert (result['native_object_count'],result['complete_provider_count'],result['new_caller_count'],
        result['ordinary_export_count'],result['owner_exports'],result['admission_exports'])==(3,2,1,7,5,1)
    for name in ('component_entry_calls','provider_entry_calls','actual_task_terminations',
            'actual_wait_syscalls','privileged_operations_executed','guest_executions'):
        assert result[name]==0
    assert result['runtime_qualified'] is result['default_waitid_qualified'] is False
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
