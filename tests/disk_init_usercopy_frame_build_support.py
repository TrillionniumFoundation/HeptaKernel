#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the native owned-buffer frame caller without executing privileges."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned-buffer frame binding requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_usercopy_frame as author
SOURCE,ABI,ADAPTER=author.SOURCE,author.ABI,author.ADAPTER
AUTHOR=ROOT/'tools/author_disk_init_usercopy_frame.py'
EXPORT='native_disk_init_usercopy_frame'
EXPORTS={EXPORT:([7,7,7],3,30,0)}
IMPORTS={
 'native_disk_init_vm_frame':([7,7,7],3,30,1),
 'native_disk_init_usercopy_plan':([6,6,7],1,14,5),
 'vfs_write_preflight':([6,7],1,10,2),
 'vfs_read_stage':([6,7,7],1,14,2),
 'native_vfs_write_commit':([7,7,7],1,14,2),
 'vfs_read_commit':([7,7,7],1,14,2),
 'native_vfs_fstat':([6,7,6],1,14,1),
 'native_vfs_open_packet':([6,6,7],3,14,1),
 'native_vfs_newfstatat':([6,7,6],1,14,1),
 'vfs_open_syscalls':([6,7,7],3,14,1),
 'native_vfs_legacy_open':([7,7,7],3,14,1),
 'vfs_fionread_syscalls':([6,7,7],3,14,1),
 'vfs_dupfd_syscalls':([6,7,7],3,14,1),
 'vfs_pio_preflight':([6,7],1,10,2),
 'vfs_pread_stage':([6,7,7],1,14,2),
 'vfs_pio_commit':([7,7,7],1,14,2),
 'open_owner_rwf':([6,7,7],3,14,2),
 'ram_file_positional':([6,7,7],3,14,1),
 'native_disk_init_usercopy':([6,6,7],1,30,5)}
REGIONS={
 'owners':dict(offset=0,bytes=65600),'namespace':dict(offset=65600,bytes=96),
 'packet':dict(offset=65696,bytes=224),'stage':dict(offset=66016,bytes=4096),
 'vfs_state':dict(offset=70112,bytes=9024),'saved':dict(offset=79136,bytes=128),
 'adapter_request':dict(offset=79264,bytes=16),'process_state':dict(offset=79280,bytes=32),
 'request':dict(offset=79312,bytes=136),'plan_request':dict(offset=79448,bytes=64),
 'plan':dict(offset=79512,bytes=192),'path_request':dict(offset=79704,bytes=64),
 'path_plan':dict(offset=79768,bytes=192),**author.iovec.REGIONS}
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def write_json(path,value):
    path=Path(path);temporary=path.with_suffix(path.suffix+'.new')
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n');temporary.replace(path)

def _compiler_modules():
    import bootstrap_hia_user_views as compiler_support
    import userviews_contract as contract
    return compiler_support,contract

def source_paths():
    compiler_support,contract=_compiler_modules()
    paths={SOURCE,ABI,ADAPTER,AUTHOR,Path(__file__).resolve(),Path(author.iovec.__file__).resolve(),
           Path(author.iovec.piov2.__file__).resolve(),
           ROOT/'tools/author_disk_init_vm_frame.py',Path(contract.__file__).resolve(),
           Path(compiler_support.__file__).resolve(),compiler_support.LOCK,
           ROOT/'src/disk_init_vm_frame.hepta',ROOT/'compatibility/disk-init-vm-frame-abi.json',
           ROOT/'src/disk_init_usercopy_plan.hepta',ROOT/'compatibility/disk-init-usercopy-plan-abi.json'}
    paths.update(ROOT/path for path in author.PROVIDERS.values())
    paths.update(compiler_support.input_paths())
    return sorted(paths)

def source_binding():
    source=SOURCE.read_bytes();abi=json.loads(ABI.read_bytes());authored,declared=author.compose()
    assert source==authored and abi==declared
    assert source.startswith(b'hia-asm.v1 hepta.hia.program.userviews.v1 selfhost_elf\n')
    assert abi['schema']=='heptakernel.disk-init-usercopy-frame-abi.v1'
    assert abi['profile']=='hepta.hia.program.userviews.v1' and abi['export']==EXPORT
    assert abi['source']==str(SOURCE.relative_to(ROOT)) and abi['source_sha256']==sha(source)
    assert abi['parameters']==['mutbuf','mutbuf','mutbuf'] and abi['result']=='u32'
    assert abi['effects']==['privilege','read','write','trap'] and abi['root_bytes']==[160,4096,122880]
    assert abi['regions']==REGIONS
    ordered=sorted(REGIONS.values(),key=lambda row:row['offset'])
    assert all(a['offset']+a['bytes']<=b['offset'] for a,b in zip(ordered,ordered[1:]))
    assert ordered[-1]['offset']+ordered[-1]['bytes']<=122880
    assert abi['vectored_syscalls']==[19,20,295,296,327,328]
    assert abi['sequential_vectored_syscalls']==[19,20] and abi['positional_vectored_syscalls']==[295,296]
    assert abi['rwf_vectored_syscalls']==[327,328]
    assert abi['vectored']==dict(iov_max=1024,table_bytes=16384,import_chunk_bytes=4096,maximum_logical_count=0x7ffff000,
        low32_count_and_fd=True,fd_and_mode_before_import=True,zero_count_never_reads_table=True,
        complete_import_before_payload=True,negative_lengths_before_data_range_pass=True,
        earlier_negative_length_before_later_mapping_fault=True,missing_base_before_same_entry_negative=True,
        single_length_clamped_before_range=True,multi_original_ranges_checked_before_total_cap=True,
        zero_length_data_ranges_checked=True,zero_total_before_position_plus_count_check=True,
        sequential_total_checked_against_original_shared_cursor=True,positional_total_checked_against_explicit_offset=True,
        logical_total_checked_before_scalar_bound=True,scalar_request_count_at_most=4096,
        stable_table_during_output_alias=True,one_file_commit_per_syscall=True,partial_prefix_returned=True,
        sequential_and_positional_sparse_zero_prefix_use_retained_scalar_commit=True,
        rwf_sparse_zero_prefix_publishes_only_admitted_gap=True,legacy_and_owned_tables_and_buffers=True,
        independent_scalar_request=True,original_saved_and_private_request_unchanged=True,
        copy_plan_prefix_checked_before_terminal=True,terminal_must_complete_planned_prefix=True,
        legacy_vm_prefix_bytes=81920,additional_unique_runtime_objects=0)
    assert abi['positional_vectored']==dict(preflight='vfs_pio_preflight',read_stage='vfs_pread_stage',commit='vfs_pio_commit',
        explicit_offset_saved_byte=64,full_width_r10_preserved=True,raw_r8_high_argument_ignored_on_x86_64=True,
        negative_offset_before_fd_mode_and_import=True,negative_offset_rejected_for_zero_count=True,
        full_logical_total_checked_against_explicit_offset=True,shared_cursor_unchanged=True,
        preadv_ignores_append=True,pwritev_append_uses_inode_size_after_offset_validation=True,
        complete_import_and_alias_rules_shared_with_sequential_vectors=True,
        original_saved_and_private_request_unchanged=True,additional_unique_runtime_objects=0)
    assert abi['rwf_vectored']==dict(owner='open_owner_rwf',ram='ram_file_positional',
        owner_request_bytes=48,owner_plan_bytes=4232,transaction_bytes=8408,
        ram_request_bytes=4128,ram_reply_bytes=4128,ram_work_bytes=4120,
        offset_saved_byte=64,flags_saved_byte=56,full_width_r10_preserved=True,
        raw_r8_high_argument_ignored_on_x86_64=True,flags_low32=True,
        current_position_value=(1<<64)-1,other_negative_offsets_before_fd_mode_and_import=True,
        zero_total_bypasses_flags=True,complete_import_and_logical_total_check_before_flags=True,
        supported_flag_mask=0x137,known_flag_mask=0x1ff,unavailable_ram_flag_mask=0xc8,
        unknown_flags_errno=-95,append_noappend_conflict_errno=-22,unavailable_ram_flags_errno=-95,
        unknown_flags_before_conflict_before_capabilities=True,
        positive_total_flags_checked_before_eof_and_capacity=True,
        per_call_append_and_noappend=True,ofd_flags_never_stored=True,
        explicit_position_preserves_shared_cursor=True,current_position_advances_successful_prefix=True,
        sparse_zero_prefix_effect_uses_admitted_effective_position=True,
        zero_prefix_fault_preserves_shared_cursor=True,one_owner_commit_for_positive_prefix=True,
        original_saved_and_private_request_unchanged=True,retained_provider_bodies_unchanged=True,
        legacy_vm_prefix_bytes=81920,additional_unique_runtime_objects=0)
    assert abi['sequential_syscalls']==[0,1] and abi['syscall_number_mask']==0xffffffff
    assert abi['owned_ioctl_syscalls']==[16]
    assert abi['owned_ioctl_commands']==[21531,21584,21585]
    assert abi['descriptor_cloexec']==dict(syscall=16,commands={'FIONCLEX':21584,'FIOCLEX':21585},provider='vfs_dupfd_syscalls',
        provider_root_bytes=[128,96,8992],provider_parameters=['readbuf','mutbuf','mutbuf'],
        provider_result='u32',provider_effect_mask=14,structural_success_status=0,structural_failure_errno=-5,
        reply_result_offset=0,reply_result_bytes=8,reply_result_preserved_full_width=True,
        low32_fd_and_command=True,argument_pointer_ignored=True,planner_calls=0,transfer_calls=0,
        private_number_normalized_to=72,private_command_normalized_to=2,private_argument_by_command={'21584':0,'21585':1},
        normalized_private_offsets=[0,32,40],private_words_restored_before_result=True,
        original_saved_and_private_request_unchanged=True,selected_descriptor_flag_offset_base=264,descriptor_flag_stride=16,
        target_cloexec_only=True,alias_descriptor_flags_unchanged=True,ofd_cursor_and_flags_unchanged=True,
        file_bytes_unchanged=True,pin_tail_not_borrowed_or_validated=True,user_bytes_unchanged=True,
        reply_bytes=96,stage_tail_unchanged=True,provider_body_unchanged=True,additional_unique_runtime_objects=0)
    assert abi['fionread']==dict(syscall=16,command=21531,provider='vfs_fionread_syscalls',
        provider_root_bytes=[128,4096,8992],provider_parameters=['readbuf','mutbuf','mutbuf'],
        provider_result='u32',provider_effect_mask=14,output_bytes=4,direction=1,
        pointer_saved_offset=40,pointer_raw_offset=88,pointer_full_width=True,
        private_number_normalized_to=16,private_pointer_normalized_to=0x600000,
        private_number_and_pointer_restored_before_output=True,original_saved_and_private_request_unchanged=True,
        full_u32_errno_sign_extension=True,owner_fd_graph_and_command_errors_before_output_admission=True,
        signed32_remaining_modulo=True,canonical_state_unchanged=True,ofd_cursor_and_flags_unchanged=True,
        no_read_mode_precondition=True,pin_tail_not_borrowed_or_validated=True,
        provider_unsupported_command_errno=-95,unsupported_command_errno=-25,linux_regular_unknown_command_errno=-25,
        unsupported_owner_result_mapped_before_sign_extension=True,other_owner_results_unchanged=True,
        legacy_full_interval=[0x600000,0x600ffc],legacy_partial_or_outside_no_write=True,
        incomplete_owned_plan_errno=-14,incomplete_owned_plan_skips_transfer=True,
        oversized_owned_plan_errno=-5,complete_admission_before_any_user_write=True,
        terminal_must_return=4,unexpected_transfer_result=-5,stage_tail_unchanged=True,
        provider_body_unchanged=True,additional_unique_runtime_objects=0)
    assert abi['positional_syscalls']==[17,18]
    assert abi['positional']==dict(preflight='vfs_pio_preflight',read_stage='vfs_pread_stage',commit='vfs_pio_commit',
        explicit_offset_saved_byte=64,original_offset_preserved=True,shared_cursor_unchanged=True,
        original_full_count_admitted_before_copy=True,pread_ignores_append=True,pwrite_append_uses_inode_size=True)
    assert abi['owned_metadata_syscalls']==[4,5,6,262]
    assert abi['pathname_metadata']==dict(syscalls=[4,6,262],packet_provider='native_vfs_open_packet',
        provider='native_vfs_newfstatat',provider_parameters=['readbuf','mutbuf','readbuf'],provider_result='u64',provider_effect_mask=14,
        packet_root_bytes=[128,96,224],provider_root_bytes=[224,4096,9024],record_bytes=144,
        output_saved_offsets={'4':32,'6':32,'262':40},output_raw_offsets={'4':80,'6':80,'262':88},
        full_legacy_page_snapshot_bytes=4096,stage_prefix_offset=0,stage_tail_equals_legacy_snapshot=True,
        original_legacy_user_unchanged=False,fixed_pathname_window=[0x600000,0x601000],
        stat_lstat_normalization=dict(number=262,dirfd=(1<<64)-100,pathname_saved_offset=24,output=0x600000,
            flags={'4':0,'6':0x100}),newfstatat_only_output_value_normalized=False,
        normalized_packet_word_offsets=[0,24,32,40,64],complete_packet_restored_before_planner=True,
        original_saved_snapshot_unchanged=True,original_private_request_unchanged=True,
        packet_error_maps_to=-5,metadata_errors_precede_output_plan_and_copy=True,
        canonical_state_readonly=True,no_vfs_commit=True,owned_pathname_copy_qualified=False)
    assert abi['owned_open_syscalls']==[2,257]
    assert abi['owned_open']==dict(syscalls=[2,257],providers={'2':'native_vfs_legacy_open','257':'vfs_open_syscalls'},
        provider_parameters={'2':['mutbuf','mutbuf','mutbuf'],'257':['readbuf','mutbuf','mutbuf']},
        provider_result='u32',provider_effect_mask=14,provider_root_bytes=[224,4096,9024],
        original_provider_bodies_unchanged=True,owned_start_required=True,other_pathnames_delegate=True,
        path_saved_offsets={'2':24,'257':32},path_raw_offsets={'2':72,'257':80},
        private_number_normalized_to_low32=True,private_number_and_path_restored=True,
        complete_saved_snapshot_and_private_request_unchanged=True,full_u32_errno_sign_extension=True,
        owner_controls_descriptor_allocation_and_error_order=True,
        capture_fault_preserves_original_pathname_for_owner=True,additional_unique_runtime_objects=0)
    assert abi['pathname_input']==dict(syscalls=[2,4,6,257,262],direction=0,maximum_capture_bytes=64,
        saved_offsets={'2':24,'4':24,'6':24,'257':32,'262':32},raw_offsets={'2':72,'4':72,'6':72,'257':80,'262':80},
        owned_start_windows=[[0x40000000,0x40008000],[0x40200000,0x40240000]],full_width_start_admission=True,
        metadata_intercept_if_output_owned_or_pathname_start_owned=True,both_legacy_delegate=True,
        full_legacy_snapshot_before_packet_provider=True,capture_before_packet_normalization=True,
        independent_input_request_and_plan=True,metadata_errors_retain_prior_output_plan=True,
        planner_efault_retains_original_pathname_for_owner=True,other_planner_errors_map_to=-5,
        planned_prefix_bound_checked_before_terminal=True,terminal_must_equal_planned_prefix=True,
        unexpected_terminal_result=-5,nul_scan_only_copied_prefix=True,
        normalized_address=0x600000,normalize_on_nul_in_prefix_or_full_64=True,
        incomplete_unterminated_prefix_retains_original_pathname=True,
        null_and_other_outside_pathnames_preserved=True,original_saved_and_private_request_unchanged=True,
        legacy_output_bytes=144,legacy_output_address_inclusive=[0x600000,0x600f70],
        legacy_output_bounds_checked_after_metadata=True,legacy_output_no_partial_write=True,
        legacy_output_only_complete_record_copied=True,legacy_output_other_bytes_preserved=True,
        source_output_alias_captured_before_metadata=True,additional_providers=2)
    assert abi['fstat']==dict(provider='native_vfs_fstat',saved_bytes=128,record_bytes=144,
        provider_parameters=['readbuf','mutbuf','readbuf'],provider_result='u64',provider_effect_mask=14,
        private_address_normalized_to=0x600000,private_address_offset=32,
        private_address_restored_before_planner=True,original_saved_snapshot_unchanged=True,
        original_count_ignored_and_preserved=True,canonical_state_readonly=True,
        stage_prefix_offset=0,stage_tail_unchanged=True,metadata_errors_precede_copy=True,
        direction=1,full_copy_result=0,partial_or_zero_copy_result=-14,
        transfer_not_exact_planned_prefix_result=-5,planned_prefix_must_not_exceed=144,
        private_copied_count_remains_zero=True,no_vfs_commit=True)
    assert abi['legacy_address_interval']==[0x600000,0x601000]
    assert abi['legacy_and_other_syscall_provider']=='native_disk_init_vm_frame'
    assert (abi['original_request_register_bytes'],abi['copied_prefix_offset'])==(128,128)
    assert (abi['full_result_bits'],abi['result_frame_offset'])==(64,112)
    assert abi['transfer']=='native_disk_init_usercopy' and abi['transfer_errno']==[-22,-5,-16]
    assert abi['planner_errno']==[-22,-5,-14] and abi['unexpected_planner_result']==-5
    assert abi['transfer_must_complete_planned_prefix']
    assert (abi['unexpected_transfer_result'],abi['shape_status'],abi['stopped_status'])==(-5,1,17)
    for key in ('zero_admission_skips_plan_transfer_commit','eof_admission_skips_plan_transfer_commit',
                'zero_prefix_after_positive_admission_calls_commit','original_request_count_preserved',
                'full_original_frame_adapter_retained','physically_disjoint_stable_resident_roots_required',
                'exclusive_single_bsp_without_mapping_changes_required','ordinary_providers_unchanged'):
        assert abi[key]
    assert not abi['runtime_qualified'] and not abi['native_prelink_gate'] and abi['full_linux_acceptance']=='HOLD'
    adapter=author.adapter_body();restored=adapter
    for old,new in author.PRIVATE_NAMES.items():
        restored=restored.replace(('fn '+new+'(').encode(),('fn '+old+'(').encode())
        restored=restored.replace(('"function":"'+new+'"').encode(),('"function":"'+old+'"').encode())
    assert restored==ADAPTER.read_bytes().split(b'\n',1)[1]
    assert abi['retained_adapter']['source_sha256']==sha(ADAPTER.read_bytes())
    assert abi['retained_adapter']['body_sha256']==sha(adapter) and source.count(adapter)==1
    functions=re.findall(rb'^fn ([A-Za-z0-9_]+)\(',source,re.M)
    assert len(functions)==len(set(functions))==28
    assert set(functions)=={name.encode() for name in author.PRIVATE_NAMES.values()}|{
        EXPORT.encode(),b'uc_frame_adapter_apply',b'uc_frame_snapshot',b'uc_frame_copy_legacy',
        b'uc_frame_owned_path',b'uc_frame_path_ready',b'uc_frame_store_legacy'}|{name.encode() for name in author.iovec.FUNCTIONS}
    wrapper=author.wrapper_body()
    assert abi['wrapper_sha256']==sha(wrapper) and source.endswith(wrapper)
    for name,row in IMPORTS.items():assert wrapper.count(('"function":"'+name+'"').encode())==row[3],name
    assert not any(token in source for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=abi,
                original_adapter=identity(ADAPTER),inverse_adapter_byte_identical=True,
                ordinary_provider_sources={name:identity(ROOT/path) for name,path in author.PROVIDERS.items()},
                complete_recomposition_byte_identical=True)

def compile_source(output,compiler):
    _,contract=_compiler_modules()
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();source=SOURCE.read_bytes()
    source_path=output/'usercopy-frame.hepta';source_path.write_bytes(source)
    runs=[];outputs={}
    for index in range(2):
        process=subprocess.run([str(compiler)],input=source,capture_output=True,env={'PATH':''},timeout=90)
        for stream in ('stdout','stderr'):
            path=output/f'compile-{index}.{stream}';path.write_bytes(getattr(process,stream));outputs[path.name]=identity(path)
        assert process.returncode==0 and process.stdout.startswith(b'\x7fELF'),(process.returncode,process.stderr)
        runs.append(process.stdout)
    assert runs[0]==runs[1]
    path=output/'usercopy-frame.o';path.write_bytes(runs[0])
    observed=contract.inspect_object(runs[0],imports=IMPORTS,exports=EXPORTS)
    assert len(observed['records'])==20 and len(observed['relocations'])==35
    return dict(path=str(path),object_sha256=sha(runs[0]),source=identity(source_path),
        original_source=identity(SOURCE),source_sha256=sha(source),compiler=identity(compiler),
        empty_PATH_identical_compiles=2,contract=observed,text_bytes=observed['text_bytes'],
        text_sha256=observed['text_sha256'],actual_privileged_executions=0,compile_outputs=outputs)

def build(output,args):
    compiler_support,_=_compiler_modules()
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(args.user_views_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
    report=dict(schema='heptakernel.disk-init-usercopy-frame-native-build.v1',status='FAIL',
        output=str(output),runtime_qualified=False,actual_privileged_calls=0,guest_executions=0,
        native_prelink_gate=False,unified_mixed_profile_gate_claimed=False,full_linux_acceptance='HOLD')
    try:
        report['binding']=source_binding()
        report['compiler_qualification']=compiler_support.validate_compiler(directory)
        report['compiler']=identity(compiler)
        report['source_inputs']={str(path):identity(path) for path in source_paths()}
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['native']=compile_source(output/'objects',compiler)
        report.update(status='COMPILED',exports=list(EXPORTS),imports=list(IMPORTS),identical_native_compiles=2)
        verify(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def verify(built):
    compiler_support,contract=_compiler_modules()
    assert built['schema']=='heptakernel.disk-init-usercopy-frame-native-build.v1'
    assert built['status']=='COMPILED' and built['binding']==source_binding()
    assert built['compiler_qualification']==compiler_support.validate_compiler(Path(built['compiler']['path']).parent)
    assert identity(built['compiler']['path'])==built['compiler']
    assert set(built['source_inputs'])=={str(path) for path in source_paths()}
    for name,row in built['source_inputs'].items():
        assert identity(name)==row
        snapshot=Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)
        assert sha(snapshot.read_bytes())==row['sha256']
    row=built['native'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['original_source']==identity(SOURCE)
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert row['source_sha256']==sha(SOURCE.read_bytes()) and row['compiler']==built['compiler']
    assert row['empty_PATH_identical_compiles']==built['identical_native_compiles']==2
    assert row['actual_privileged_executions']==0
    assert set(row['compile_outputs'])=={f'compile-{index}.{stream}' for index in range(2) for stream in ('stdout','stderr')}
    for name,receipt in row['compile_outputs'].items():
        assert identity(receipt['path'])==receipt
        if name.endswith('.stdout'):assert Path(receipt['path']).read_bytes()==raw
    observed=contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS);assert observed==row['contract']
    assert (row['text_bytes'],row['text_sha256'])==(observed['text_bytes'],observed['text_sha256'])
    assert len(observed['records'])==20 and len(observed['relocations'])==35
    assert built['exports']==list(EXPORTS) and built['imports']==list(IMPORTS)
    assert not built['runtime_qualified'] and not built['native_prelink_gate']
    assert built['actual_privileged_calls']==built['guest_executions']==0
    assert not built['unified_mixed_profile_gate_claimed'] and built['full_linux_acceptance']=='HOLD'
    return built

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-views-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=build(args.output,args)
    print(json.dumps(dict(status=result['status'],report=str(args.output/'report.json'),
        object=result['native']['path'],runtime_qualified=False)))
