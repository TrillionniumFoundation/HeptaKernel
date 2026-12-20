#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete seven-object retirement graph with an explicitly selected owner v2.

This is a static composition experiment. The unchanged v1 retirement source is
custodied as a fixture; its legacy source contract is not reissued for v2.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_workspace_mapping_build_support as mapping
import default_task_domain_owner_v2_build_support as owner_v2
import disk_init_exec_start_build_support as foundation
from hia_link_views_support import abi_records
ram,paging,owner=mapping.ram,mapping.paging,mapping.owner
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,views,stack,unified=foundation.disjoint,foundation.views,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'tests/fixtures/default_task_workspace_retirement_a441.hepta'
LEGACY_ABI=ROOT/'tests/fixtures/default_task_workspace_retirement_a441_abi.json'
LEGACY_BUILDER=ROOT/'tests/fixtures/default_task_workspace_retirement_a441_build_support.py'
ABI=ROOT/'compatibility/default-task-workspace-retirement-owner-v2-experiment.json'
DOC=ROOT/'docs/native-default-task-workspace-retirement-owner-v2.md'
SCHEMA='heptakernel.default-task-workspace-retirement-owner-v2-native.v1'
LINK_SCHEMA='heptakernel.default-task-workspace-retirement-owner-v2-static-link.v1'
ABI_SHA256='9985fb98840a43c961706acaf1a70dc4faed8176ede9803ae0aa7564c8897e53'
CALLER_EXPORTS=('native_default_task_workspace_retirement_check','native_default_task_workspace_retirement_prepare','native_default_task_workspace_retirement_validate')
IMPORTS=('native_default_task_workspace_mapping_check',)
LINK_ORDER=('caller','workspace_mapping','workspace_ram','initial_paging','domain_owner','e820','reservation')
ROLE_EXPORTS=dict(caller=CALLER_EXPORTS,workspace_mapping=mapping.CALLER_EXPORTS,
    **{role:mapping.ROLE_EXPORTS[role] for role in mapping.LINK_ORDER if role!='caller'})
EXPORTS=tuple(name for role in LINK_ORDER for name in ROLE_EXPORTS[role])
ROLE_SOURCES=dict(caller=SOURCE,workspace_mapping=mapping.SOURCE,
    **{role:mapping.ROLE_SOURCES[role] for role in mapping.LINK_ORDER if role!='caller'})
ROLE_COMPILERS=dict(caller='disjoint',workspace_mapping='disjoint',
    **{role:mapping.ROLE_COMPILERS[role] for role in mapping.LINK_ORDER if role!='caller'})
ROLE_IMPORT_SITES=dict(caller=list(IMPORTS),workspace_mapping=list(mapping.ROLE_IMPORT_SITES['caller']),
    **{role:list(mapping.ROLE_IMPORT_SITES[role]) for role in mapping.LINK_ORDER if role!='caller'})
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,7],1,14,4,0,1],
 [CALLER_EXPORTS[1],2,[6,7,7],1,14,6,0,1],
 [CALLER_EXPORTS[2],2,[6,6,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,6,7],1,14,6,1,1]]
ROLE_RECORDS=dict(caller=RECORDS,workspace_mapping=mapping.RECORDS,
    **{role:mapping.ROLE_RECORDS[role] for role in mapping.LINK_ORDER if role!='caller'})
ROLE_SOURCES={**ROLE_SOURCES,'domain_owner':owner_v2.SOURCE}
FALSE_SCOPE=('runtime_qualified','hardware_firmware_provenance_qualified',
    'exclusive_bootstrap_authority_qualified','physical_RAM_ownership_qualified',
    'exclusive_workspace_lease_qualified','mapping_activated','retirement_qualified',
    'old_vm_consumers_compatible','resident_fit_proved','full_image_four_stack_proofs_done',
    'subject_library_loaded','ordinary_data_admission_behavior_qualified',
    'hardware_guard_pages_qualified','both_actual_CR3_roots_bound',
    'task_current_authority_qualified','physical_zero_before_retain_qualified',
    'monotonic_phase_authority_qualified','actual_loader_alias_retirement_qualified')
ZERO_SCOPE=('component_entry_calls','original_provider_entry_calls','subject_entry_calls',
    'physical_page_accesses','physical_zero_completions','physical_publications','live_commits',
    'privileged_subject_operations','guest_executions','new_deliberate_faults',
    'new_protected_memory_probes','modified_machine_code_executions','syscall_completions',
    'actual_cr3_writes','actual_tlb_invalidations','actual_table_installs','workspace_leases',
    'hardware_retirement_completions','actual_protected_stage_transitions')



def composition(roles):
    roles=tuple(roles);assert roles==LINK_ORDER,roles
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    assert len(roles)==7 and len(exports)==len(set(exports))==14
    assert sum(len(ROLE_RECORDS[role]) for role in roles)==20
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles)==7
    assert sum(32+320*len(ROLE_RECORDS[role]) for role in roles)==6624
    return dict(roles=roles,exports=exports,objects=7,records=20,relocations=7,export_count=14,metadata_bytes=6624)

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def compile_source(output,compiler,source,*,name='default-task-workspace-retirement'):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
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
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the complete seven-object subject graph uses this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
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
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-retirement-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def snapshot_sources(output):
    inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in inputs.items():
        destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        destination.write_bytes(raw)
    return inputs

def verify_sources(result):
    output=Path(result['output']).resolve()
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']

def output_files(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
        if path.is_file() and path!=output/'report.json'}

def verify_outputs(result):
    output=Path(result['output']).resolve()
    assert set(result['output_files'])=={str(path.relative_to(output)) for path in output.rglob('*')
        if path.is_file() and path!=output/'report.json'}
    for row in result['output_files'].values():assert identity(row['path'])==row

def verify_environment(result,names):
    assert set(result['compilers'])==set(names)
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    qualifications={}
    if 'disjoint' in names:qualifications['disjoint']=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    if 'views' in names:qualifications['views']=views.validate_compiler(Path(result['compilers']['views']['path']).parent)
    assert result['compiler_qualifications']==qualifications

def static_report(schema,output):
    return dict(schema=schema,status='FAIL',output=str(output),
        **{name:False for name in FALSE_SCOPE},**{name:0 for name in ZERO_SCOPE},
        original_gate_own_fixed_native_loader_allowed=True,full_linux_acceptance='HOLD')

def verify_scope(result):
    assert all(result[name] is False for name in FALSE_SCOPE)
    assert all(result[name]==0 for name in ZERO_SCOPE)
    assert result['original_gate_own_fixed_native_loader_allowed'] is True
    assert result['full_linux_acceptance']=='HOLD'

def verify_compiles(rows,roles,compilers):
    spec=composition(roles);assert len(rows)==spec['objects']
    parent=Path(rows[0]['path']).parent
    for role,row in zip(spec['roles'],rows,strict=True):
        inspect_object(row,role)
        expected=role_source(role);path=Path(row['path']);raw=path.read_bytes()
        assert path.parent==parent and row['source_sha256']==sha(expected)
        assert path.with_suffix('.hepta').read_bytes()==expected
        assert row['compiler_sha256']==compilers[ROLE_COMPILERS[role]]['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    return parent

def bind_graph(result,output,rows,roles,core):
    spec=composition(roles);output=Path(output).resolve()
    admission=output/'admission';admission.mkdir()
    graph=admit_and_link_static(core,admission,rows,roles=roles)
    objects=Path(rows[0]['path']).parent
    result.update(graph=dict(object_paths=[row['path'] for row in rows],
        object_sha256=[row['object_sha256'] for row in rows],**graph),
        shared_library=identity(graph['linked']['path']),
        compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
        gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
        native_text_binding=text_bindings(rows,graph['linked']['path'],roles=roles))
    write_json(output/'report.json',result)
    try:
        result['stack']=measure_stack(graph['linked']['path'],roles=roles,receipt_path=output/'standalone-stack.json')
    finally:
        if (output/'standalone-stack.json').is_file():
            result['stack']=json.loads((output/'standalone-stack.json').read_bytes())
            write_json(output/'report.json',result)
    result['declared_composition']=dict(roles=list(spec['roles']),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])

def verify_graph(result,rows,roles):
    spec=composition(roles);roles=spec['roles']
    parent=verify_compiles(rows,roles,result['compilers'])
    assert result['completed_object_compiles']==rows
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(spec['objects'],spec['records'],spec['relocations'],24,0)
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
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(spec['objects'],spec['records'],spec['relocations'])
    assert list(struct.unpack_from('<'+'Q'*spec['objects'],answer,32))==gate['order'] and sorted(gate['order'])==list(range(spec['objects']))
    assert answer[32+8*spec['objects']:]==bytes(256-32-8*spec['objects']) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']==LINK_SCHEMA and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(rows,linked['path'],roles=roles) and result['stack']==measure_stack(linked['path'],roles=roles)
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in spec['roles']]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(spec['exports']) and result['stack']['required_stack_bytes']<=65536
    assert result['stack']['all_declared_complete_export_graphs_analyzed'] is True
    assert result['stack']['complete_export_count']==result['stack']['export_analysis_attempts']==spec['export_count']
    assert result['stack']['all_declared_export_analyses_attempted'] is True
    assert result['stack']['aggregate_rejection_after_all_export_attempts'] is True
    assert result['stack']['analysis_failures']==result['stack']['policy_failures']=={}
    assert result['stack']['external_call_return_bytes']==8
    assert all(row['status']=='PASS' and row['complete_graph_analyzed'] is True and row['policy_passed'] is True
        for row in result['stack']['exports'].values())
    assert result['declared_composition']==dict(roles=list(roles),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])
    assert json.loads((parent.parent/'standalone-stack.json').read_bytes())==result['stack']
    return result


def role_source(role):
    assert role in LINK_ORDER
    return ram.role_source(role) if role in ('e820','reservation') else ROLE_SOURCES[role].read_bytes()


def source_paths():
    return sorted(set(mapping.source_paths())|set(owner_v2.source_paths())|
        {SOURCE,LEGACY_ABI,LEGACY_BUILDER,ABI,DOC,Path(__file__).resolve()})


def source_binding():
    original_mapping=mapping.source_binding();v2=owner_v2.source_binding()
    raw=ABI.read_bytes();c=json.loads(raw);assert sha(raw)==ABI_SHA256
    assert c['schema']=='heptakernel.workspace-retirement-owner-v2-experiment.v1'
    assert c['legacy_commit']=='a441d2622c8bdc4dbcb205b586625e2907665c5a'
    for original,row in c['legacy_fixtures'].items():
        payload=(ROOT/row['path']).read_bytes()
        assert (len(payload),sha(payload))==(row['bytes'],row['sha256'])
    assert sha(SOURCE.read_bytes())=='5b95fc8ff2612325bb38ef5326920eda65f053fe6c15287d0b398383aa8d0c1b'
    assert sha(LEGACY_ABI.read_bytes())=='350e51cdf6c4ee1456181c3e8a0a18bbceaf32742bc3a183814c13eb32cfe7be'
    assert sha(LEGACY_BUILDER.read_bytes())=='e2c8383436f0bc98ee0419bc691492fe3f7d622636af10d15fa852990391d8d8'
    for path,key in ((owner_v2.SOURCE,'owner_v2_source'),(owner_v2.ABI,'owner_v2_abi')):
        payload=path.read_bytes();assert c[key]==dict(path=str(path.relative_to(ROOT)),bytes=len(payload),sha256=sha(payload))
    assert c['changed_provider_role']=='domain_owner'
    assert c['graph']==dict(roles=list(LINK_ORDER),objects=7,records=20,external_rel32_calls=7,
        exports=14,metadata_bytes=6624,gate_capacity=24)
    assert c['policy']==dict(fixed_stack_bytes=65536,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,external_call_return_bytes=8)
    gate_lock=unified.UNIFIED_GATE_LOCK.read_bytes()
    assert c['original_gate_lock']==dict(path=str(unified.UNIFIED_GATE_LOCK.relative_to(ROOT)),
        bytes=len(gate_lock),sha256=sha(gate_lock))
    assert set(c['original_object_pins'])==set(LINK_ORDER)
    for role in LINK_ORDER:
        original=owner.SOURCE.read_bytes() if role=='domain_owner' else role_source(role)
        assert sha(original)==c['original_object_pins'][role]['source_sha256']
    assert c['original_failed_required_stack_bytes']==dict(native_default_task_workspace_retirement_check=70336,
        native_default_task_workspace_retirement_prepare=70576,native_default_task_workspace_retirement_validate=70576)
    legacy=LEGACY_BUILDER.read_bytes();here=Path(__file__).read_bytes();copied={}
    for name,pin in c['copied_static_algorithms'].items():
        before=owner_v2.python_function_bytes(legacy,name);after=owner_v2.python_function_bytes(here,name)
        assert before==after and pin==dict(bytes=len(before),sha256=sha(before))
        copied[name]=pin
    assert set(copied)=={'composition','inspect_object','compile_source','text_bindings','admit_and_link_static',
        'measure_stack','snapshot_sources','verify_sources','output_files','verify_outputs','verify_environment',
        'static_report','verify_scope','verify_compiles','bind_graph','verify_graph'}
    assert c['scope']==dict(original_owner_provider_rewritten_in_place=False,original_owner_object_is_not_v2=True,
        retirement_legacy_contract_reissued=False,boot_source_changed=False,guest_executions=0,subject_entry_calls=0,
        retirement_behavior_qualified=False,whole_image_stack_qualified=False,resident_fit_qualified=False,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    return dict(contract=c,contract_identity=identity(ABI),original_retirement_source=identity(SOURCE),
        original_mapping_binding=original_mapping,owner_v2_binding=v2,copied_static_algorithms=copied,
        changed_provider_role='domain_owner',original_other_six_object_pins_retained=True,
        original_owner_source_and_locks_preserved=True,retirement_legacy_contract_reissued=False,
        original_provider_text_preservation_means_complete_admitted_inputs=True,
        static_composition_only=True,subject_entry_calls=0,runtime_qualified=False)


def reference_reports(result):
    ref=result['original_component_references']['mapping'];row=ref['report']
    assert identity(row['path'])==row
    mapping_report=mapping.verify(json.loads(Path(row['path']).read_bytes()))
    assert ref['source_binding']==mapping_report['binding']
    original_refs=dict(workspace_mapping=mapping_report['caller'],
        **{role:mapping_report[role] for role in mapping.LINK_ORDER if role!='caller'})
    assert ref['complete_objects']==original_refs
    row=result['owner_v2_reference']['report'];assert identity(row['path'])==row
    v2_report=owner_v2.verify(json.loads(Path(row['path']).read_bytes()))
    assert result['owner_v2_reference']['source_binding']==v2_report['binding']
    assert result['owner_v2_reference']['complete_object']==v2_report['caller']
    assert result['owner_v2_reference']['original_owner_object_is_not_v2'] is True
    assert mapping_report['total_subject_object_compiles']==28
    assert mapping_report['original_native_gate_calls_with_subject_inputs']==6
    assert v2_report['caller']['empty_PATH_identical_compiles']==2
    assert v2_report['graph']['prelink']['objects']==1
    return mapping_report,v2_report,original_refs


def count_inventory(result):
    before,v2,refs=reference_reports(result)
    return dict(original_mapping_inventory=before['count_inventory'],
        original_mapping_subject_compilations=before['total_subject_object_compiles'],
        original_mapping_native_gates=before['original_native_gate_calls_with_subject_inputs'],
        owner_v2_subject_compilations=v2['caller']['empty_PATH_identical_compiles'],
        owner_v2_native_gates=1,complete_combination_subject_compilations=sum(result[role]['empty_PATH_identical_compiles'] for role in LINK_ORDER),
        complete_combination_native_gates=1,total_subject_compilations=44,total_native_gates=8,
        original_seven_gate_structure_retained=True,extra_owner_v2_standalone_gate=1,
        subject_entry_calls=0,guest_executions=0)


def build(output,*,core_compiler,disjoint_compiler_dir,views_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(SCHEMA,output);write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs=snapshot_sources(output)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        views_directory=Path(views_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualifications=dict(disjoint=disjoint.validate_compiler(directory),views=views.validate_compiler(views_directory))
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'),views=identity(views_directory/'compiler-rebuilt-2'))
        paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,
            tools=tools,original_component_references={},original_owner_object_preserved=False,
            versioned_provider='domain-owner-v2',retirement_legacy_contract_reissued=False)
        write_json(output/'report.json',result)
        references=mapping.build(output/'mapping-reference',core_compiler=core,
            disjoint_compiler_dir=directory,views_compiler_dir=views_directory)
        mapping.verify(references)
        path=output/'mapping-reference'/'report.json';assert json.loads(path.read_bytes())==references
        result['original_component_references']['mapping']=dict(report=identity(path),source_binding=references['binding'],
            complete_objects=dict(workspace_mapping=references['caller'],
                **{role:references[role] for role in mapping.LINK_ORDER if role!='caller'}),
            subject_entry_calls=0,subject_library_loaded=False,
            preservation_basis='fresh original graphs with unchanged standalone verifiers')
        write_json(output/'report.json',result)
        v2=owner_v2.build(output/'owner-v2-reference',core_compiler=core,disjoint_compiler_dir=directory)
        owner_v2.verify(v2)
        path=output/'owner-v2-reference'/'report.json';assert json.loads(path.read_bytes())==v2
        result['owner_v2_reference']=dict(report=identity(path),source_binding=v2['binding'],complete_object=v2['caller'],
            original_owner_object_is_not_v2=True,subject_entry_calls=0,subject_library_loaded=False)
        write_json(output/'report.json',result)
        mapping_report,v2_report,original_refs=reference_reports(result)
        pins=binding['contract']['original_object_pins'];objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            row=compile_source(objects,Path(compilers[ROLE_COMPILERS[role]]['path']),role_source(role),
                name='workspace-retirement-owner-v2-'+role.replace('_','-'))
            inspect_object(row,role)
            if role=='domain_owner':
                assert row['object_sha256']==v2_report['caller']['object_sha256']
                assert Path(row['path']).read_bytes()==Path(v2_report['caller']['path']).read_bytes()
                assert row['object_sha256']!=pins[role]['object_sha256']
            else:
                assert {key:row[key] for key in pins[role]}==pins[role]
                if role!='caller':
                    assert Path(row['path']).read_bytes()==Path(original_refs[role]['path']).read_bytes()
            rows.append(row);result[role]=row;result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        bind_graph(result,output,rows,LINK_ORDER,core)
        result.update(status='COMPILED',native_object_count=7,preserved_original_objects=6,
            new_versioned_provider_objects=1,ordinary_export_count=14,preserved_original_export_signatures=14,
            component_empty_PATH_compiles=14,reference_empty_PATH_compiles=30,total_subject_object_compiles=44,
            original_native_gate_calls_with_subject_inputs=8,
            reference_compile_breakdown=dict(mapping=28,owner_v2=2),
            reference_gate_breakdown=dict(mapping=6,owner_v2=1,combined=1))
        result['count_inventory']=count_inventory(result)
        result['output_files']=output_files(output);verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    verify_sources(result);verify_environment(result,('core','disjoint','views'));verify_scope(result)
    old,v2,refs=reference_reports(result);pins=result['binding']['contract']['original_object_pins']
    for role in LINK_ORDER:
        row=result[role]
        if role=='domain_owner':
            assert row['object_sha256']==v2['caller']['object_sha256']!=pins[role]['object_sha256']
            assert Path(row['path']).read_bytes()==Path(v2['caller']['path']).read_bytes()
        else:
            assert {key:row[key] for key in pins[role]}==pins[role]
            if role!='caller':assert Path(row['path']).read_bytes()==Path(refs[role]['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(14,30,44,8)
    assert result['reference_compile_breakdown']==dict(mapping=28,owner_v2=2)
    assert result['reference_gate_breakdown']==dict(mapping=6,owner_v2=1,combined=1)
    assert result['reference_empty_PATH_compiles']==old['total_subject_object_compiles']+v2['caller']['empty_PATH_identical_compiles']
    assert result['total_subject_object_compiles']==2*len(LINK_ORDER)+result['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==old['original_native_gate_calls_with_subject_inputs']+2
    verify_graph(result,[result[role] for role in LINK_ORDER],LINK_ORDER)
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_versioned_provider_objects'],
        result['ordinary_export_count'],result['preserved_original_export_signatures'])==(7,6,1,14,14)
    assert result['versioned_provider']=='domain-owner-v2'
    assert result['original_owner_object_preserved'] is result['retirement_legacy_contract_reissued'] is False
    assert result['count_inventory']==count_inventory(result)
    verify_outputs(result);return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args()
    if args.verify_report:
        assert not any((args.output,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir))
        result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert all((args.output,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir))
        result=build(args.output,core_compiler=args.core_compiler,views_compiler_dir=args.views_compiler_dir,
            disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],schema=result['schema'],objects=7,exports=14,
        subject_compilations=result['total_subject_object_compiles'],native_gates=result['original_native_gate_calls_with_subject_inputs'],
        required_stack_bytes=result['stack']['required_stack_bytes'],fixed_stack_bytes=65536,
        all_export_bounds={name:dict(C=row['export_stack_bytes'],required=row['required_stack_bytes']) for name,row in result['stack']['exports'].items()},
        subject_entry_calls=0,runtime_qualified=False),sort_keys=True))


if __name__=='__main__':main()
