#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent observations of the real full bridge and its NONBLOCK boundary."""
from __future__ import annotations
import importlib, struct
from pathlib import Path
MASK=(1<<64)-1
MAGIC=int.from_bytes(b'UCNBTR01','little')
RECORD, SIDE, ACTIVE = 122816, 119040, 119104

def configure():
    global support, process
    support=importlib.import_module('disk_init_runtime_support')
    process=importlib.import_module('test_disk_init_process')

def saved(row):
    assert support.identity(row['file']['path'])==row['file']
    raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'];return raw

def extract(machine,built):
    s=built['physical_binding']['symbols'];row=machine['dumps']['kernel-memory'];raw=saved(row)
    def get(name,size):
        at=s[name]-row['address'];assert 0<=at and at+size<=len(raw);return raw[at:at+size]
    return s,get

def positive(output,built,fixture,machine,mode,baseline_built,baseline_machine):
    configure();assert mode in ('normal','exit60','exit231')
    if mode=='normal':old=support.observe(output,built,fixture,machine,'positive')
    else:old=process.observe(output,built,fixture,machine)
    s,get=extract(machine,built);context=get('system_context',122880);program=fixture['program']
    nr=program['plan'][(program['actual_syscall_goal']-1)%len(program['plan'])]['nr']
    bridge=0 if mode=='normal' else 16
    expected=struct.pack('<8Q',MAGIC,1,3,nr&MASK,0,bridge,bridge,bridge)
    assert context[RECORD:]==expected,'actual NONBLOCK begin/full bridge/end receipt differs'
    # A nonlegacy fstat pointer can leave an old captured request in scratch,
    # even when the operation refuses. Use an actual unchanged predecessor
    # execution of the exact same disk, board, and program for every old byte.
    assert all((r['nr']&0xffffffff) not in (9,10,11) for r in program['plan'])
    prior_symbols,prior_get=extract(baseline_machine,baseline_built)
    assert all(s[n]==prior_symbols[n] for n in ('system_context','runtime_state','user_first','syscall_top','pml4'))
    prior_context=prior_get('system_context',122880)
    assert prior_context[SIDE:]==bytes(122880-SIDE),'original provider wrote outside its retained scratch'
    wanted=bytearray(prior_context);wanted[RECORD:]=expected
    assert context==wanted,'complete original context changed outside the declared observation record'
    assert context[SIDE:119200]==bytes(160),'NONBLOCK sidecar did not return idle'
    runtime=get('runtime_state',512)
    assert runtime==prior_get('runtime_state',512),'original callback runtime differs'
    assert get('user_first',4096)==prior_get('user_first',4096),'complete original user-copy page differs'
    calls,returns=struct.unpack_from('<2Q',runtime,32)
    assert calls==old['actual_syscalls'] and returns==old['completed_returns']
    assert calls==program['actual_syscall_goal'] and returns==calls-(mode!='normal')
    assert struct.unpack_from('<Q',runtime,16)[0]==(11 if mode=='normal' else 16)
    return dict(status='PASS',mode=mode,original_full_runtime_observer=old,
        actual_syscalls=calls,completed_returns=returns,full_bridge_root_bytes=[160,4096,122880],
        final_begin_return=0,final_bridge_u32=bridge,final_nonblock_end_u64=bridge,
        final_transport_u64=bridge,actual_receipt_hex=expected.hex(),receipt_bytes_compared=64,
        matched_predecessor_context_bytes_compared=122880,
        matched_predecessor_runtime_bytes_compared=512,matched_predecessor_user_bytes_compared=4096,
        only_declared_context_difference=dict(offset=RECORD,bytes=64),
        original_private_scratch_compared_to_actual_predecessor=True,
        matched_predecessor_context_sha256=support.sha(prior_context),
        matched_predecessor_image=baseline_built['executable']['image'],
        idle_nonblock_bytes_compared=160,
        full_system_context_dump_sha256=support.sha(context),full_system_context_dump_bytes=122880,
        private_anon_staging_not_independently_reconstructed=True,
        callback_completion_counted_once=True,exit_callback_finish_called=0 if mode!='normal' else None,
        actual_cleanup=mode!='normal',all_descriptors_and_ofds_closed=(mode!='normal'),
        internal_begin_end_counts_inferred_from_complete_bound_native_controlflow=True,
        independently_counted_internal_call_trace=False,
        task_pair_completion_integrated=False,full_linux_acceptance='HOLD')

def begin_refusal(output,built,fixture,machine):
    configure();s,get=extract(machine,built);before=machine['before_bridge']
    cpu=before['cpu'];raw=saved(before['raw']);context=saved(before['context']);user=saved(before['user']);pending=saved(before['runtime'])
    assert cpu['rip']==s['bridge_call_site'] and cpu['cpl']==0 and cpu['cr3']==s['pml4']
    assert (cpu['rdi'],cpu['rsi'],cpu['rdx'],cpu['rcx'],cpu['r8'],cpu['r9'])==(
        s['syscall_top']-160,160,0x600000,4096,s['system_context'],122880)
    assert cpu['rsp']==s['syscall_top']-224
    assert context[SIDE:]==bytes(122880-SIDE)
    assert len(raw)==160 and len(context)==122880 and len(user)==4096 and len(pending)==512
    first=fixture['program']['plan'][0]
    assert struct.unpack_from('<Q',raw,112)[0]==first['nr']&MASK
    assert struct.unpack_from('<Q',pending,16)[0]==12 and struct.unpack_from('<2Q',pending,32)==(1,0)
    assert machine['control_data_writes']==1 and machine['software_breakpoints']==machine['register_writes']==0
    assert machine['all_hardware_breakpoints_removed'] is True
    poisoned=bytearray(context);poisoned[ACTIVE]=1
    assert saved(machine['after_injection_context'])==poisoned
    refusal=(-5)&MASK;uncalled=(-115)&MASK
    expected_record=struct.pack('<8Q',MAGIC,1,1,first['nr']&MASK,refusal,uncalled,uncalled,refusal)
    poisoned[RECORD:]=expected_record
    assert get('system_context',122880)==poisoned,'begin refusal changed a full context byte outside receipt/control'
    memory=saved(machine['dumps']['kernel-memory']);offset=s['syscall_top']-160-machine['dumps']['kernel-memory']['address']
    assert memory[offset:offset+160]==raw,'begin refusal changed the actual captured raw frame'
    assert get('user_first',4096)==user,'begin refusal reached a user-copy mutation'
    final=bytearray(pending);struct.pack_into('<Q',final,24,refusal);struct.pack_into('<Q',final,120,1)
    assert get('runtime_state',512)==final,'begin refusal changed callback completion or unrelated runtime fields'
    assert get('process_state',32)==bytes(32)
    assert machine['stopped_reason']=='runtime-fail-stop'
    after=machine['cpu'];assert after['cpl']==0 and after['hlt']==1 and not after['smm']
    assert after['cr3']==s['pml4'] and after['rsp']==s['syscall_top']-224
    assert s['halt_forever']<=after['rip']<=s['halt_forever']+4
    assert (Path(output)/'debug.log').read_text()=='disk-init stop phase=0x000000000000000c status=0xfffffffffffffffb\n'
    image=Path(built['executable']['image']['path']).read_bytes();parsed=support.elf(image)
    for segment in parsed['segments']:
        if segment['type']==1 and segment['flags']==5:
            at=segment['physical']-machine['dumps']['kernel-memory']['address']
            assert memory[at:at+segment['file_bytes']]==image[segment['offset']:segment['offset']+segment['file_bytes']]
    return dict(status='PASS',mode='busy-control',actual_syscalls=1,completed_returns=0,
        actual_begin_return=refusal,bridge_uncalled_status=uncalled,end_uncalled_status=uncalled,
        observed_stage=1,privileged_full_bridge_reached=False,callback_finish_reached=False,
        all_122880_context_bytes_compared=True,all_160_raw_bytes_compared=True,
        all_4096_user_bytes_compared=True,all_512_runtime_bytes_compared=True,
        fd_ofd_and_process_state_unchanged=True,production_text_unchanged=True,
        control_write=dict(address=s['system_context']+ACTIVE,bytes=1,before=0,after=1),
        one_real_hardware_breakpoint=True,normal_runtime_qualified=False,full_linux_acceptance='HOLD')
