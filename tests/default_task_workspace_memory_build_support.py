#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce whole RAM-admission providers and statically bind the three-object graph."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_start_build_support as foundation
import disk_init_memory_build_support as live_memory_builder
import default_task_workspace_builder_basis as builder_basis
from hia_link_views_support import abi_records
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,views,stack,unified=foundation.disjoint,foundation.views,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_workspace_memory.hepta'
ABI=ROOT/'compatibility/default-task-workspace-memory-abi.json'
DOC=ROOT/'docs/native-default-task-workspace-memory.md'
WORKFLOW=ROOT/'.github/workflows/native-default-task-workspace-memory-compile.yml'
COMPILE_DOC=ROOT/'docs/native-default-task-workspace-memory-compile.md'
ORIGINAL_MEMORY_BUILDER=ROOT/'tests/disk_init_memory_build_support.py'
ORIGINAL_MEMORY_SOURCE=ROOT/'src/disk_boot_memory.hepta'
DERIVATION_SOURCE=ROOT/'src/default_task_pool_pair.hepta'
SCHEMA='heptakernel.default-task-workspace-memory-native.v1'
PROVIDER_SCHEMA='heptakernel.default-task-workspace-memory-provider-reference.v1'
LINK_SCHEMA='heptakernel.default-task-workspace-memory-static-link.v1'
SOURCE_SHA256='5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b'
ABI_SHA256='0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c'
PROFILE=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
CALLER_EXPORTS=('native_default_task_workspace_admit','native_default_task_workspace_check')
IMPORTS=('boot_native_e820','boot_native_reservation')
LINK_ORDER=('caller','e820','reservation')
PROVIDER_ORDERS=(('e820',),('reservation',))
ROLE_EXPORTS={'caller':CALLER_EXPORTS,'e820':(IMPORTS[0],),'reservation':(IMPORTS[1],)}
EXPORTS=CALLER_EXPORTS+IMPORTS
ROLE_SOURCES={'caller':SOURCE,'e820':ROOT/'src/e820_region.hepta',
    'reservation':ROOT/'src/reservation_gate.hepta'}
ROLE_COMPILERS={'caller':'disjoint','e820':'views','reservation':'views'}
ROLE_IMPORT_SITES={'caller':list(IMPORTS),'e820':[],'reservation':[]}
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,7],1,14,4,0,1],
 [CALLER_EXPORTS[1],2,[6,6,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,7,7],3,14,6,1,1],
 [IMPORTS[1],1,[6,7,7],3,14,6,1,1]]
ROLE_RECORDS={'caller':RECORDS,
    'e820':[[IMPORTS[0],2,[6,7,7],3,14,6,0,1]],
    'reservation':[[IMPORTS[1],2,[6,7,7],3,14,6,0,1]]}
FALSE_SCOPE=('runtime_qualified','hardware_firmware_provenance_qualified',
    'exclusive_bootstrap_authority_qualified','physical_RAM_ownership_qualified',
    'exclusive_workspace_lease_qualified','mapping_activated','retirement_qualified',
    'old_vm_consumers_compatible','resident_fit_proved','full_image_four_stack_proofs_done',
    'subject_library_loaded','ordinary_data_admission_behavior_qualified')
ZERO_SCOPE=('component_entry_calls','original_provider_entry_calls','subject_entry_calls',
    'physical_page_accesses','physical_zero_completions','physical_publications','live_commits',
    'privileged_subject_operations','guest_executions','new_deliberate_faults',
    'new_protected_memory_probes','modified_machine_code_executions','syscall_completions')

def composition(roles):
    roles=tuple(roles);assert roles==LINK_ORDER or roles in PROVIDER_ORDERS,roles
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    n=([3,6,2,4,2016] if roles==LINK_ORDER else [1,1,0,1,352])
    assert len(roles)==n[0] and len(exports)==len(set(exports))==n[3]
    assert sum(len(ROLE_RECORDS[role]) for role in roles)==n[1]
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles)==n[2]
    assert sum(32+320*len(ROLE_RECORDS[role]) for role in roles)==n[4]
    return dict(roles=roles,exports=exports,objects=n[0],records=n[1],relocations=n[2],export_count=n[3],metadata_bytes=n[4])

def source_paths():
    paths={SOURCE,ABI,DOC,WORKFLOW,COMPILE_DOC,Path(__file__).resolve(),
        *builder_basis.source_paths(ROOT),ORIGINAL_MEMORY_BUILDER,ORIGINAL_MEMORY_SOURCE,DERIVATION_SOURCE,*ROLE_SOURCES.values(),
        ROOT/'compatibility/hia-toolchain-lock.json',
        *views.input_paths(),*stack.source_paths(),*disjoint.input_paths(),*unified.prelink_input_paths()}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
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

def python_function_bytes(raw,name):
    start=re.search(rb'(?m)^def '+re.escape(name.encode())+rb'\(',raw)
    assert start is not None,name
    end=raw.find(b'\ndef ',start.start()+1)
    return raw[start.start():len(raw) if end<0 else end].rstrip()

def bytes_identity(raw):
    return dict(bytes=len(raw),sha256=sha(raw),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def source_row(row):
    path=ROOT/row['path'];assert path.resolve().is_relative_to(ROOT) and path.is_file()
    assert bytes_identity(path.read_bytes())=={k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
    return dict(identity(path),git_blob_sha1=row['git_blob_sha1'])

def adapted_source(name,raw):
    header,body=raw.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    found=re.match(rb'fn ([A-Za-z_0-9]+)\(',body);assert found
    original=found.group(1);public=('boot_native_'+name).encode()
    assert not re.search(rb'"function"\s*:\s*"'+original+rb'"',body)
    changed=body.replace(b'fn '+original+b'(',b'fn '+public+b'(',1)
    assert changed.replace(b'fn '+public+b'(',b'fn '+original+b'(',1)==body
    return PROFILE+b'exports('+public+b')\n'+changed

def role_source(role):
    assert role in LINK_ORDER
    return SOURCE.read_bytes() if role=='caller' else adapted_source(role,ROLE_SOURCES[role].read_bytes())

def provider_source_binding(role):
    assert role in ('e820','reservation')
    abi=ABI.read_bytes();assert sha(abi)==ABI_SHA256
    contract=json.loads(abi);items={r['role']:r for r in contract['imports']}
    item=items[role];path=ROLE_SOURCES[role];original=path.read_bytes();adapted=role_source(role)
    assert item['source']==str(path.relative_to(ROOT))
    assert item['ref']=='4ae54efdf34ccb95401f1f1810d31331fe3efb00'
    assert bytes_identity(original)==item['original'] and bytes_identity(adapted)==item['adapted_source']
    assert item['public_export']==ROLE_EXPORTS[role][0]
    assert item['arguments']==['readbuf','mutbuf','mutbuf'] and item['result']=='u32'
    assert item['effects']==['read','write','trap']
    assert item['whole_reference_object_required'] is True
    assert item['native_object_sha256']=='PENDING_REPRODUCTION'
    original_name=item['original_export'].encode();export=item['public_export'].encode()
    old_header,old_body=original.split(b'\n',1)
    assert old_header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert old_body.startswith(b'fn '+original_name+b'(')
    assert old_body.count(b'fn '+original_name+b'(')==1
    assert not re.search(rb'"function"\s*:\s*"'+re.escape(original_name)+rb'"',old_body)
    new_header=PROFILE+b'exports('+export+b')\n'
    assert adapted.startswith(new_header)
    assert adapted[len(new_header):].replace(b'fn '+export+b'(',b'fn '+original_name+b'(',1)==old_body
    assert old_header+b'\n'+adapted[len(new_header):].replace(b'fn '+export+b'(',b'fn '+original_name+b'(',1)==original
    assert not re.findall(rb'(?m)^import ',adapted)
    original_functions=re.findall(rb'(?m)^fn (\w+)\(',original)
    adapted_functions=re.findall(rb'(?m)^fn (\w+)\(',adapted)
    assert adapted_functions==[export,*original_functions[1:]]
    return dict(role=role,source=identity(path),source_git_blob_sha1=item['original']['git_blob_sha1'],
        original_export=item['original_export'],export=item['public_export'],
        original_whole_source_bytes=len(original),original_function_count=len(original_functions),
        compiled_source_bytes=len(adapted),compiled_source_sha256=sha(adapted),
        compiled_source_git_blob_sha1=item['adapted_source']['git_blob_sha1'],
        only_header_export_and_first_definition_adapted=True,inverse_complete_original_source_equal=True,
        complete_original_function_inventory_preserved=True,reference_native_pin='PENDING_REPRODUCTION',
        subject_library_loaded=False,subject_entry_calls=0)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert Path(live_memory_builder.__file__).resolve()==ORIGINAL_MEMORY_BUILDER
    provenance=builder_basis.binding(ROOT,live_memory_builder=Path(live_memory_builder.__file__),
        live_workspace_builder=Path(__file__))
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.default-task-workspace-memory-abi.v1'
    assert c['status']=='AUTHORED_UNCOMPILED_UNEXECUTED'
    assert (c['source'],c['source_bytes'],c['source_sha256'],c['source_git_blob_sha1'])==(
        str(SOURCE.relative_to(ROOT)),38130,SOURCE_SHA256,'364a969234f02b7b1ad8afad8406e64f5214bc42')
    assert c['source_checkpoint']=='5259fec60fb57cf0ad609446f34ac7308419d79f'
    assert c['profile']=='hepta.hia.program.disjoint.v1'
    assert c['exports']==[
        dict(name=CALLER_EXPORTS[0],arguments=['boot:readbuf','record:mutbuf'],
            root_bytes=[16384,24576],machine_argument_words=4,result='u64',effects=['read','write','trap']),
        dict(name=CALLER_EXPORTS[1],arguments=['boot:readbuf','record:readbuf','work:mutbuf'],
            root_bytes=[16384,24576,24576],machine_argument_words=6,result='u64',effects=['read','write','trap'])]
    assert c['planned_graph']==dict(objects=3,caller_export_records=2,caller_import_records=2,
        provider_export_records=2,total_abi_records=6,external_call_sites=2,
        expected_external_relocations=2,total_exports=4,original_object_capacity=24,
        native_counts_measured=False,full_provider_reproduction_and_whole_object_equality_required=True)
    interval=c['fixed_interval']
    assert [interval[name] for name in ('payload_base','payload_end','payload_bytes',
        'reservation_base','reservation_end','reservation_bytes','pages','guard_bytes_each')]==[
        6422528,7471104,1048576,6418432,7475200,1056768,258,4096]
    assert interval['reservation_bytes']==interval['pages']*4096
    assert interval['reservation_end']-interval['reservation_base']==interval['reservation_bytes']
    assert interval['payload_base']-interval['reservation_base']==interval['reservation_end']-interval['payload_end']==4096
    for name in ('source_uses_numbers_only','physical_payload_is_not_an_argument_or_dereferenced',
            'ordinary_roots_do_not_include_the_physical_candidate_range'):
        assert interval[name] is True
    boot=c['boot']
    assert [boot[name] for name in ('bytes','schema_version','canonical_count_offset',
        'canonical_records_offset','canonical_record_bytes','module_count_offset',
        'reservation_count_in_boot_offset','low_reservation_offset','module_rows_offset',
        'module_record_bytes','retained_original_kernel_end_limit')]==[
        16384,2,48,3800,24,56,10008,10016,10032,16,6156288]
    assert boot['complete_snapshot']==[256,16384]
    assert boot['canonical_count_range']==[1,128] and boot['module_count_range']==[0,64]
    assert boot['required_low_reservation']==[0,1048576]
    assert boot['original_PMMPrefix_not_substituted'] is True
    assert boot['raw_multiboot_or_hardware_origin_authenticated'] is False
    assert boot['boot_snapshot_equal_does_not_prove_real_boot_provenance'] is True
    record=c['record'];assert record['bytes']==24576
    assert record['magic_ascii']=='HKDWRM01' and record['magic_u64']=='3544417922787330888' and record['version']==1
    expected_regions=[(0,256),(256,16384),(16640,3096),(19736,16),(19752,16),
        (19768,1072),(20840,16),(20856,16),(20872,3704)]
    assert [(r['offset'],r['bytes']) for r in record['regions']]==expected_regions
    cursor=0
    for row in record['regions']:
        assert row['offset']==cursor and row['end']==row['offset']+row['bytes'];cursor=row['end']
    assert cursor==24576 and [row[0] for row in record['header_words']]==list(range(0,256,8))
    assert record['valid_header_fixed_words']=={'0':'3544417922787330888','8':1,'112':0,'120':1,'192':24576}
    assert record['zero_required_success_ranges']==[[128,64],[208,48],[20872,3704]]
    for name in ('complete_buffer_cleared_before_staging','all_other_header_and_payload_bytes_still_compared_after_recompute',
            'no_atomic_or_release_semantics_claim'):
        assert record[name] is True
    packets=c['provider_packets']
    assert (packets['E820']['root_offset'],packets['E820']['capacity'],packets['E820']['actual_length'])==(16640,3096,'24+24*M')
    assert packets['E820']['header']==['reservation_base6418432','pages258','M']
    assert packets['E820']['reply']==[19736,16] and packets['E820']['unused']==[19752,16]
    assert packets['E820']['complete_success_reply']==['0','258']
    assert (packets['reservation']['root_offset'],packets['reservation']['capacity'],
        packets['reservation']['actual_length'])==(19768,1072,'32+16*(module_count+1)')
    assert packets['reservation']['header']==['reservation_base6418432','pages258','reserved_prefix_pages0','module_count+1']
    assert packets['reservation']['reply']==[20840,16] and packets['reservation']['unused']==[20856,16]
    assert packets['reservation']['complete_success_reply']==['0','258']
    assert packets['fixed_sibling_capacities']==dict(e820=3096,reservation=1072,reply=16,unused=16)
    for name in ('all_dynamic_lengths_derived_after_exact_original_boot_admission',
            'all_sibling_views_nonoverlapping','all_loans_ended_before_parent_return_status_writes',
            'no_read_of_reply_before_u32_status_check','unused_and_capacity_tails_retained_in_full_record',
            'exact_length_borrow_in_separate_provider_helper'):
        assert packets[name] is True
    assert packets['dynamic_same_parent_sibling_range_claimed'] is False
    for name in ('no_mutation_before_shapes_and_boot_header_admission',
            'record_need_not_be_initially_zero','early_failure_preserves_entire_record_including_any_old_READY',
            'early_failure_old_READY_not_new_authorization','late_failure_keeps_complete_private_partial_state',
            'E820_failure_leaves_entire_reservation_packet_reply_unused_and_call_count_zero',
            'original_boot_readonly_and_immutable_throughout_call_required'):
        assert c['prepare'][name] is True
    for name in ('all_early_rejections_preserve_entire_work','late_mismatch_may_leave_a_READY_work_record',
            'record_and_boot_never_written','no_header_only_validation',
            'every_successful_check_invokes_original_E820_and_reservation_again',
            'check_does_not_grant_physical_or_runtime_authority'):
        assert c['check'][name] is True
    returns=c['returns']
    assert returns['full_u64'] is returns['original_raw_u32_and_reply_retained_even_when_mapped'] is True
    assert [returns[name] for name in ('success','bad_shape_or_boot_header','original_E820_u32_5',
        'original_reservation_u32_5','other_nonzero_original_u32','original_u32_zero_with_bad_complete_reply',
        'malformed_ready_header_or_full_recomputed_mismatch','stale_complete_boot_snapshot')]==[
        '0','18446744073709551594','18446744073709551604','18446744073709551600',
        '18446744073709551594','18446744073709551611','18446744073709551611','18446744073709551605']
    derivation=c['derivation'];origin=source_row(derivation['source'])
    assert derivation['source']['path']==str(DERIVATION_SOURCE.relative_to(ROOT))
    assert len(derivation['names'])==len(derivation['functions'])==8
    original=DERIVATION_SOURCE.read_bytes();renames=derivation['names']
    assert len(set(renames.values()))==8
    pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in renames)+rb')\b'
    inverse={value:key for key,value in renames.items()}
    inverse_pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in inverse)+rb')\b'
    derived=[]
    for item in derivation['functions']:
        before=function_bytes(original,item['original']);after=function_bytes(raw,item['new'])
        assert item['new']==renames[item['original']] and item['inverse_exact'] is True
        assert bytes_identity(before)==item['original_body'] and bytes_identity(after)==item['derived_body']
        assert re.sub(pattern,lambda m:renames[m.group().decode()].encode(),before)==after
        assert re.sub(inverse_pattern,lambda m:inverse[m.group().decode()].encode(),after)==before
        derived.append(dict(original=item['original'],derived=item['new'],
            original_identity=bytes_identity(before),derived_identity=bytes_identity(after),
            complete_forward_and_inverse_equal=True))
    basis={row['path']:(builder_basis.basis_row(row,provenance,workspace=False)
        if row['path']==builder_basis.DISK_PATH else source_row(row))
        for row in derivation['source_basis']};assert len(basis)==4
    names=[name.decode() for name in re.findall(rb'(?m)^fn (\w+)\(',raw)]
    assert len(names)==len(set(names))==26
    functions=derivation['all_function_identities']
    assert [row['name'] for row in functions]==names
    for row in functions:
        body=function_bytes(raw,row['name'])
        assert bytes_identity(body)=={k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
        assert row['derived']==(row['name'] in renames.values())
    adapter=python_function_bytes(Path(__file__).read_bytes(),'adapted_source')
    original_adapter=python_function_bytes(ORIGINAL_MEMORY_BUILDER.read_bytes(),'adapted_source')
    assert adapter==original_adapter
    assert bytes_identity(adapter)==dict(bytes=526,
        sha256='b3302ad1fef5908a60b7a7d9d4091241d4341e4cedb5d976346c24907afb52b7',
        git_blob_sha1='b73bc67d7d19f7a1d6c6c18670858ffa2852b03b')
    assert PROFILE==b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
    providers={role:provider_source_binding(role) for role in ('e820','reservation')}
    assert [row['role'] for row in c['imports']]==['e820','reservation']
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'(?m)^import (\w+)\(',raw)==[name.encode() for name in IMPORTS]
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[1,1]
    refactor=c['borrow_refactor']
    assert refactor['previous_candidate']=='267a07a1875687ca5a3a8bda1480d2cd7e62c72e'
    assert refactor['previous_source']==dict(bytes=37300,
        sha256='a601fc8c921a3ca4979d674cc4e5bd432f3f257ce8f2bc65025b8a7da30dcdf6',
        git_blob_sha1='24326944274a84cd02e7d17b7d3ebd0bb0aecadc')
    assert refactor['preserved_complete_functions']==22 and refactor['new_compilation_or_subject_execution']==0
    assert builder_basis.basis_row(refactor['original_pattern_source'],provenance,workspace=False)==basis[str(ORIGINAL_MEMORY_BUILDER.relative_to(ROOT))]
    assert source_row(refactor['original_control_flow_source'])==basis[str(ORIGINAL_MEMORY_SOURCE.relative_to(ROOT))]
    for row in refactor['original_control_flow_functions']:
        assert bytes_identity(function_bytes(ORIGINAL_MEMORY_SOURCE.read_bytes(),row['name']))=={
            k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
    assert len(refactor['original_control_flow_functions'])==4
    for name in ('length_reads_move_after_attempt_flag_only','moved_read_is_from_unchanged_exclusive_request_count',
            'count_words_disjoint_from_attempt_fields','no_new_branch_or_error_classification_before_provider',
            'exact_provider_request_lengths_unchanged','first_parent_write_sequence_unchanged',
            'all_original_providers_and_full_replies_unchanged','compiler_and_original_negative_controls_unchanged'):
        assert refactor[name] is True
    assert [row['function'] for row in refactor['changes']]==['wm_e820_run','wm_reservation_run']
    for row,role,capacity,request_at,reply_at,unused_at,count_at,width,fixed in zip(refactor['changes'],
            ('e820','reservation'),(3096,1072),(16640,19768),(19736,20840),(19752,20856),
            (16,24),(24,16),(24,32),strict=True):
        run=function_bytes(raw,'wm_'+role+'_run');invoke=function_bytes(raw,'wm_'+role+'_invoke')
        assert bytes_identity(run)==row['after'] and bytes_identity(invoke)==row['added_identity']
        assert row['added']=='wm_'+role+'_invoke' and row['fixed_request_capacity']==capacity
        for literal,name in ((request_at,'request_at'),(capacity,'capacity'),(reply_at,'reply_at'),(unused_at,'unused_at')):
            assert ('  '+name+':usize = const() {"value":'+str(literal)+'}').encode() in run
        assert b'  reply_bytes:usize = const() {"value":16}' in run
        assert b'request:readbuf = borrow.read_range(record,request_at,capacity)' in run
        assert b'reply:mutbuf = borrow.mut_range(record,reply_at,reply_bytes)' in run
        assert b'unused:mutbuf = borrow.mut_range(record,unused_at,reply_bytes)' in run
        assert b'_ = loan.end(unused)\n  _ = loan.end(reply)\n  _ = loan.end(request)' in run
        assert re.findall(rb'\{"function":"(\w+)"\}',run)==[
            b'wm_put',('wm_'+role+'_invoke').encode(),b'wm_put',b'wm_protocol_result']
        for literal,name in ((count_at,'count_at'),(width,'width'),(fixed,'fixed')):
            assert ('  '+name+':u64 = const() {"value":'+str(literal)+'}').encode() in invoke
        assert b'exact:readbuf = borrow.read_range(request,origin,length)' in invoke
        assert re.findall(rb'\{"function":"(\w+)"\}',invoke)==[b'wm_word',('boot_native_'+role).encode()]
        assert invoke.endswith(b'  _ = loan.end(exact)\n  ret(result)\nend')
    qualification=c['qualification'];inventory=qualification['authoring_only']
    assert (inventory['functions'],inventory['blocks'],inventory['calls'],inventory['loans'])==(26,67,110,16)
    assert inventory['all_reachable'] is inventory['acyclic'] is inventory['block_local_operands_checked'] is True
    assert inventory['block_scope_errors']==[]
    assert inventory['constant_inventory']==dict(integer=255,boolean=2,total=257,
        range_checked_from_exact_lexical_decimal=True)
    assert len(re.findall(rb'(?m)^block ',raw))==67
    assert len(re.findall(rb' = call\(',raw))==110
    assert len(re.findall(rb' = borrow\.(?:read|read_range|mut_range)\(',raw))==16
    assert raw.count(b'loan.end(')==16
    assert qualification['required_future_stack']==dict(capacity=65536,safety_factor=3,headroom=4096,
        call_return_bytes=8,all_four_whole_graph_exports_required=True,actual_bounds='UNMEASURED')
    assert qualification['original_gate_object_capacity']==24
    assert qualification['original_objects_native_pins']=='PENDING_REPRODUCTION'
    for name in ('native_compiles','subject_entries','provider_entries','guest_executions',
            'Python_or_repository_program_execution','deliberate_fault_or_invalid_memory_or_modified_code_experiments'):
        assert qualification[name]==0
    assert qualification['no_subject_library_load_or_execution_in_this_checkpoint'] is True
    requirements=c['caller_requirements'];assert all(value is True for value in requirements.values())
    limits=c['unchanged_and_open'];assert limits['original_linker_resident_limit']==6156288
    assert limits['original_stack_capacities']==[65536,16384,262144,262144]
    for name in ('original_3072_entry_paging_checks_unchanged','original_immutable_4MiB_snapshot_unchanged',
            'original_retirement_unchanged','no_PTE_write'):
        assert limits[name] is True
    for name in ('mapping_lease_IF_both_CR3_and_current_authority','zero_before_retain_and_real_publish_commit',
            'resident_fit_or_physical_normal_guest'):
        assert limits[name]=='OPEN'
    assert limits['full_rewrite']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),doc=identity(DOC),contract=c,
        exact_derived_functions=derived,derivation_source=origin,complete_source_basis=basis,
        builder_source_provenance=provenance,
        all_function_identities=functions,original_adaptation_function=bytes_identity(adapter),
        original_adaptation_function_preserved=True,providers=providers,borrow_refactor=refactor,
        complete_original_provider_sources_preserved=True,whole_reference_object_comparison_required=True,
        current_native_hashes_not_fabricated=True,original_provider_native_hashes_pending_reproduction=True,
        fixed_interval=dict(interval),complete_boot_snapshot_bytes=16384,complete_record_bytes=24576,
        physical_RAM_ownership_qualified=False,hardware_firmware_provenance_qualified=False,
        exclusive_workspace_lease_qualified=False,mapping_activated=False,
        old_paging_snapshot_retirement_guards_unchanged=True,old_vm_consumers_compatible=False,
        resident_fit_proved=False,full_image_four_stack_proofs_done=False,
        planned_counts=dict(subject_object_compiles=10,original_gate_calls=3,
            reference_object_compiles=4,final_graph_object_compiles=6,
            objects=3,records=6,relocations=2,exports=4,metadata_bytes=2016))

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

def compile_source(output,compiler,source,*,name='default-task-workspace-memory'):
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
    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed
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
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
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

def build_provider_reference(output,*,role,compilers,compiler_qualification,tools):
    """Fresh complete E820 or reservation object; original subject loaders are not invoked."""
    assert role in ('e820','reservation')
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(PROVIDER_SCHEMA,output);result['role']=role;write_json(output/'report.json',result)
    try:
        result.update(binding=provider_source_binding(role),source_inputs=snapshot_sources(output),
            compilers={name:compilers[name] for name in ('core','views')},
            compiler_qualifications=dict(views=compiler_qualification),tools=dict(tools))
        verify_environment(result,('core','views'));write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir()
        row=compile_source(objects,Path(compilers['views']['path']),role_source(role),
            name='workspace-memory-'+role+'-reference')
        inspect_object(row,role);result.update(object=row,completed_object_compiles=[row])
        write_json(output/'report.json',result)
        bind_graph(result,output,[row],(role,),Path(compilers['core']['path']))
        result.update(status='COMPILED',native_object_count=1,ordinary_export_count=1,
            component_empty_PATH_compiles=2,reference_empty_PATH_compiles=0,
            total_subject_object_compiles=2,original_native_gate_calls_with_subject_inputs=1)
        result['output_files']=output_files(output);verify_provider_reference(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result

def verify_provider_reference(result):
    assert result['schema']==PROVIDER_SCHEMA and result['status']=='COMPILED'
    role=result['role'];assert role in ('e820','reservation')
    assert result['binding']==provider_source_binding(role)
    verify_sources(result);verify_environment(result,('core','views'));verify_scope(result)
    assert (result['native_object_count'],result['ordinary_export_count'])==(1,1)
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(2,0,2,1)
    verify_graph(result,[result['object']],(role,));verify_outputs(result);return result

def count_inventory(result):
    """Enumerate both whole provider references and the complete final graph."""
    output=Path(result['output']).resolve()
    providers={role:json.loads(Path(result['original_provider_references'][role]['report']['path']).read_bytes())
        for role in ('e820','reservation')}
    stages=[('e820',providers['e820'],['object'],(1,1,0)),
        ('reservation',providers['reservation'],['object'],(1,1,0)),
        ('combined',result,list(LINK_ORDER),(3,6,2))]
    graphs=[];compiles=[];object_paths=[]
    for label,report,keys,expected in stages:
        rows=[report[key] for key in keys];gate=report['graph']['prelink']
        assert [row['path'] for row in rows]==report['graph']['object_paths']
        assert (gate['objects'],gate['records'],gate['relocations'])==expected
        assert gate['code']==0 and gate['object_capacity']==24
        assert report['subject_library_loaded'] is False and report['subject_entry_calls']==0
        assert gate['admitted_object_sha256']==[row['object_sha256'] for row in rows]
        graphs.append(dict(label=label,objects=expected[0],records=expected[1],relocations=expected[2],
            object_paths=[row['path'] for row in rows],gate_input=report['gate_files']['bundle.bin'],
            gate_output=report['gate_files']['gate-output.bin'],
            native_gate_object_sha256=gate['native_gate']['object_sha256']))
        for field in ('bundle.bin','gate-output.bin','gate-workspace.bin'):
            evidence=report['gate_files'][field];assert identity(evidence['path'])==evidence
        for row in rows:
            path=Path(row['path']);raw=path.read_bytes();assert sha(raw)==row['object_sha256']
            assert path.is_relative_to(output) and row['empty_PATH_identical_compiles']==2
            source=path.with_suffix('.hepta');assert sha(source.read_bytes())==row['source_sha256']
            object_paths.append(str(path))
            for generation in range(2):
                stdout=path.with_name(f'{path.stem}.compile-{generation}.stdout')
                stderr=path.with_name(f'{path.stem}.compile-{generation}.stderr')
                assert stdout.read_bytes()==raw and stderr.read_bytes()==b''
                compiles.append(dict(graph=label,generation=generation,source=identity(source),
                    object=identity(path),stdout=identity(stdout),stderr=identity(stderr),
                    compiler_sha256=row['compiler_sha256'],environment=dict(PATH='')))
    assert len(graphs)==3 and len(object_paths)==len(set(object_paths))==5
    assert len(compiles)==len({row['stdout']['path'] for row in compiles})==10
    assert len({row['gate_input']['path'] for row in graphs})==3
    assert [len(row['object_paths'])*2 for row in graphs]==[2,2,6]
    return dict(graphs=graphs,compiles=compiles,total_fresh_objects=5,
        total_subject_object_compiles=10,original_native_gate_calls_with_subject_inputs=3,
        independent_e820_reference_compiles=2,independent_reservation_reference_compiles=2,
        final_graph_compiles=6,
        source_of_counts='three explicit report graphs and all ten distinct empty-PATH stdout/stderr pairs reread',
        excludes_producer_bootstraps_and_native_gate_own_compilation=True,
        subject_library_loads=0,subject_entry_calls=0)

def build(output,*,core_compiler,disjoint_compiler_dir,views_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(SCHEMA,output);write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs=snapshot_sources(output)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        views_directory=Path(views_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualifications=dict(disjoint=disjoint.validate_compiler(directory),views=views.validate_compiler(views_directory))
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'),
            views=identity(views_directory/'compiler-rebuilt-2'))
        tool_paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;tool_paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in tool_paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,tools=tools,
            original_provider_references={})
        write_json(output/'report.json',result);refs={}
        for role in ('e820','reservation'):
            provider=build_provider_reference(output/(role+'-reference'),role=role,compilers=compilers,
                compiler_qualification=qualifications['views'],tools=tools)
            verify_provider_reference(provider)
            path=output/(role+'-reference')/'report.json';assert json.loads(path.read_bytes())==provider
            refs[role]=provider['object']
            result['original_provider_references'][role]=dict(report=identity(path),object=provider['object'],
                source_binding=provider['binding'],compiled_source_sha256=provider['object']['source_sha256'],
                complete_original_object_sha256=provider['object']['object_sha256'],
                subject_entry_calls=0,subject_library_loaded=False,
                preservation_basis='fresh complete original provider at the fixed source and released compiler')
            write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            row=compile_source(objects,Path(compilers[ROLE_COMPILERS[role]]['path']),role_source(role),
                name='workspace-memory-'+role)
            inspect_object(row,role)
            if role!='caller':
                assert row['object_sha256']==refs[role]['object_sha256']
                assert Path(row['path']).read_bytes()==Path(refs[role]['path']).read_bytes()
            rows.append(row);result[role]=row;result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        bind_graph(result,output,rows,LINK_ORDER,core)
        result.update(status='COMPILED',native_object_count=3,preserved_original_objects=2,new_caller_count=1,
            ordinary_export_count=4,preserved_original_exports=2,
            component_empty_PATH_compiles=6,reference_empty_PATH_compiles=4,total_subject_object_compiles=10,
            original_native_gate_calls_with_subject_inputs=3,
            reference_compile_breakdown=dict(e820=2,reservation=2),
            reference_gate_breakdown=dict(e820=1,reservation=1,combined=1))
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
    output=Path(result['output']).resolve()
    providers=result['original_provider_references'];assert set(providers)=={'e820','reservation'}
    refs={};provider_reports={}
    for role in ('e820','reservation'):
        ref=providers[role];assert identity(ref['report']['path'])==ref['report']
        other=verify_provider_reference(json.loads(Path(ref['report']['path']).read_bytes()))
        assert other['role']==role and Path(ref['report']['path'])==output/(role+'-reference')/'report.json'
        assert other['compilers']=={name:result['compilers'][name] for name in ('core','views')}
        assert other['compiler_qualifications']==dict(views=result['compiler_qualifications']['views'])
        assert other['tools']==result['tools'] and ref['object']==other['object']
        assert ref['compiled_source_sha256']==sha(role_source(role))==other['object']['source_sha256']
        assert ref['complete_original_object_sha256']==other['object']['object_sha256']
        assert ref['source_binding']==other['binding']
        assert ref['subject_entry_calls']==0 and ref['subject_library_loaded'] is False
        assert ref['preservation_basis']=='fresh complete original provider at the fixed source and released compiler'
        refs[role]=other['object'];provider_reports[role]=other
    assert set(refs)==set(LINK_ORDER)-{'caller'}
    for role,row in refs.items():
        assert result[role]['object_sha256']==row['object_sha256']
        assert Path(result[role]['path']).read_bytes()==Path(row['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(6,4,10,3)
    assert result['reference_compile_breakdown']==dict(e820=2,reservation=2)
    assert result['reference_gate_breakdown']==dict(e820=1,reservation=1,combined=1)
    assert result['reference_empty_PATH_compiles']==sum(r['total_subject_object_compiles'] for r in provider_reports.values())
    assert result['total_subject_object_compiles']==2*len(LINK_ORDER)+result['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==sum(
        r['original_native_gate_calls_with_subject_inputs'] for r in provider_reports.values())+1
    verify_graph(result,[result[role] for role in LINK_ORDER],LINK_ORDER)
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],
        result['ordinary_export_count'],result['preserved_original_exports'])==(3,2,1,4,2)
    assert result['count_inventory']==count_inventory(result)
    verify_outputs(result);return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output')
    parser.add_argument('--core-compiler')
    parser.add_argument('--views-compiler-dir')
    parser.add_argument('--disjoint-compiler-dir')
    parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        if any((args.output,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)):
            parser.error('--verify-report cannot be combined with build arguments')
        result=verify(json.loads(Path(args.verify_report).read_bytes()))
    else:
        if not all((args.output,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)):
            parser.error('build requires output, core compiler, views compiler and disjoint compiler')
        result=build(args.output,core_compiler=args.core_compiler,
            views_compiler_dir=args.views_compiler_dir,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(schema=result['schema'],status=result['status'],source_sha256=SOURCE_SHA256,
        objects=result['native_object_count'],preserved_original_objects=result['preserved_original_objects'],
        records=result['graph']['prelink']['records'],relocations=result['graph']['prelink']['relocations'],
        object_capacity=result['graph']['prelink']['object_capacity'],complete_exports=result['ordinary_export_count'],
        metadata_bytes=result['native_text_binding']['metadata']['bytes'],
        total_subject_object_compiles=result['total_subject_object_compiles'],
        original_native_gate_calls_with_subject_inputs=result['original_native_gate_calls_with_subject_inputs'],
        maximum_export=result['stack']['maximum_export'],required_stack_bytes=result['stack']['required_stack_bytes'],
        all_four_complete_export_graphs_analyzed=result['stack']['all_declared_complete_export_graphs_analyzed'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,call_return_bytes=8,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        physical_page_accesses=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
