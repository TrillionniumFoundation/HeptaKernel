#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit legacy-capture observer for initial-task identity runtime109."""
from __future__ import annotations
from test_disk_init_mprotect_runtime import *


def expected(fixture,initial,claimed):
    program=fixture['program'];vm=VirtualMemory(initial,claimed)
    contents=[Path(fixture['files'][name]['payload_path']).read_bytes()
        for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    vfs=support.host.imported_model(*contents);canonical=support.host.canonical(vfs)
    namespace=support.host.namespace();packet=bytes(224);arena=bytes(4192)
    rip=program['symbols']['user_return'];rows=[]
    for index,call in enumerate(program['plan']):
        registers=dict(support.raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],
            rdx=call['rdx'],r10=call['r10'],r8=call['r8'],r9=call['r9'],
            rcx=rip,r11=0x202,rsp=support.USER_RSP)
        before=words(*(registers[name] for name in support.raw.RAW_ORDER),
            rip,0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[name] for name in support.raw.SAVED_ORDER))
        copy=bytearray(bytes([call['fill']])*PAGE)
        copy[32:40]=b'alpha\0\0\0';copy[64:72]=b'beta\0\0\0\0'
        number=call['nr']&0xffffffff
        if number in (9,10,11):value=vm.call(call)
        elif number==39:value=1
        else:
            assert number in (0,2,3)
            value,packet,arena,canonical=support.unified.model_result(
                vfs,saved+namespace,bytes(copy)+arena[4096:],canonical)
            copy=bytearray(arena[:4096])
        observed=vm.inspect(call['action'])
        after=dict(registers,rax=value)
        returned=words(*(after[name] for name in support.raw.RAW_ORDER),
            support.USER_RSP,0x202,0x43,0x3b,0x3b)
        rows.append(dict(index=index,label=call['label'],number=number,full_number=call['nr'],
            result=value,signed_result=support.host.signed(value),registers=returned,saved=saved,
            frame=before[:112]+words(value)+before[120:],copy=bytes(copy),checks=observed,
            copy_hash=support.page_digest(bytes(copy),index)))
    assert not any(vm.frames) and vm.allocations==vm.frees and vm.rezeroed_dirty_pages>=6
    assert vm.metadata()==claimed['metadata']
    assert all(row[1] is None for row in vfs.fds+vfs.ofds)
    final=next(row for row in reversed(rows) if row['number'] not in (39,110,186))
    context=namespace+packet+arena+canonical+final['saved']+words(1,final['result'])+bytes(32)
    assert len(context)==13712
    return dict(rows=rows,vm=vm,anonymous=vm.official(),context=context,canonical=canonical,legacy_capture=final)


def observe(output,built,fixture,machine,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];start=symbols['__kernel_start']
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    for row in machine['dumps'].values():
        data=Path(row['file']['path']).read_bytes()
        assert len(data)==row['bytes'] and sha(data)==row['file']['sha256']
    def at(address,size):
        assert start<=address and address+size<=start+len(memory)
        return memory[address-start:address-start+size]
    def get(name,size):return at(symbols[name],size)
    def external(name,address,size):
        row=machine['dumps'][name];data=Path(row['file']['path']).read_bytes();offset=address-row['address']
        assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    compare=support.compare;program=fixture['program'];image=Path(program['path']).read_bytes()
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff=support.handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    assert handoff['result']==0
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    wanted=expected(fixture,initial,claimed);rows=wanted['rows'];last=rows[-1];vm=wanted['vm'];legacy=wanted['legacy_capture']
    # The end-empty boundary permits the existing independent six-frame PMM
    # observation to compare all bytes without accepting extra anonymous bits.
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    assert pmm['physical_pages']==claimed['physical_pages']
    compare(get('pmm_metadata',4096),wanted['anonymous']['metadata'],'complete final independent PMM image')
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],
        loader_alias_retired=True,anonymous_initialized=True,anonymous_expected=wanted['anonymous'])
    anonymous=paging['anonymous_memory']
    assert anonymous['live_pages']==0 and anonymous['generation']==vm.generation
    assert anonymous['published_transitions']==vm.generation-1
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    diagnostic=[0]*32
    diagnostic[0]=MAGIC('HDKINIT1');diagnostic[1]=1;diagnostic[2]=11
    diagnostic[4]=diagnostic[5]=len(rows);diagnostic[6]=diagnostic[7]=1
    diagnostic[8]=2;diagnostic[9]=1;diagnostic[10]=diagnostic[11]=5
    diagnostic[12]=diagnostic[13]=1;diagnostic[14]=last['result']
    diagnostic[16]=diagnostic[18]=1;diagnostic[20]=len(image)
    diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224
    diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160;diagnostic[26]=5
    diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime diagnostics')
    compare(get('frame_bridge_context',13712),wanted['context'],'complete retained ordinary frame/VFS context')
    compare(get('process_state',32),bytes(32),'active process retained')
    compare(get('saved',128),legacy['saved'],'last complete saved syscall packet')
    compare(get('adapter_request',16),words(1,legacy['result']),'last full-width return adapter request')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'last captured frame pointer')
    compare(at(symbols['syscall_top']-160,160),last['frame'],'complete last native raw frame')
    compare(get('user_first',4096),last['copy'],'complete final user copy window')
    compare(get('user_second',4096),bytes(4096),'copy neighbour retained')
    data=bytearray(support.DATA_BYTES);data[:256]=image[4096:4352]
    data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],
        support.CODE+64,0,program['token'])
    data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
    for row in rows:
        index=row['index'];begin=support.RESULT_OFFSET+index*160
        data[begin:begin+160]=row['registers']
        begin=OBSERVATIONS_AT+index*OBSERVATION_BYTES
        data[begin:begin+OBSERVATION_BYTES]=words(*row['checks'])
        begin=support.HASH_OFFSET+index*8;data[begin:begin+8]=words(row['copy_hash'])
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=last['registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET+8]=words(len(rows))
    data[support.DONE_OFFSET:support.DONE_OFFSET+8]=words(program['token'])
    stack=bytearray(support.expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
    allocated=support.observe_allocated_user_memory(machine,pmm,
        expected_stack=stack,expected_code=image[:4096],expected_data=data)
    compare(get('load_scratch',64),bytes(64),'native ELF scratch')
    compare(get('plan_status',40),bytes(40),'five native plan results')
    compare(get('fill_status',40),bytes(40),'five native fill results')
    plans=words(0,program['code_file_bytes'],4096,0,0)+b''.join(
        words(4096,256,support.DATA_BYTES,0,i) for i in range(4))
    compare(get('load_plans',200),plans,'complete five native page plans')
    compare(get('load_reply',32),words(program['entry'],64,56,2),'native ELF admission metadata')
    compare(get('fill_receipts',80),(b'\xa5'+bytes(15))*5,'native ELF fill receipts')
    compare(get('elf_envelope',support.ELF_MAX+40),
        plans[-40:]+image+bytes(support.ELF_MAX-len(image)),'whole retained ELF envelope')
    compare(get('file_stat',48),words(*fixture['metadata']['/bin/init']),'disk init stat')
    user_context=support.observe_user_context(get,symbols,program,True)
    elf_pages=support.observe_elf_pages(get,program,True)
    descriptors=support.observe_descriptors(get,symbols,True)
    activation=support.observe_activation(get,symbols,machine['cpu'])
    reload=support.observe_cr3_reload(get,symbols,True,machine['cpu'])
    pic=support.observe_pic_mask(get,symbols,True,machine)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu'])
    stop=support.observe_stop_report(get,False)
    boot=Path(built['executable']['image']['path']).read_bytes();readonly=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),
                boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable runtime code and readonly data')
            readonly+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes()
    compare(external('snapshot-reservation',support.IMAGE,support.IMAGE_BYTES),disk,
        'complete retained disk snapshot')
    device=dict(zip(support.disk.block.CONTEXT_FIELDS,
        struct.unpack('<32Q',external('context-reservation',support.CTX,256))))
    assert device['submissions']==device['completions']==8192
    assert device['phase']==1 and device['queue_pfn']==support.DMA>>12
    assert device['failure_code']==0 and device['last_result']==1
    assert device['request_sector']==8191 and device['device_status']==7
    support.disk.block.dma_expected(external('dma-reservation',support.DMA,0x9000),
        dict(ordinal=8192,operation=1,sector=8191,payload=disk[-512:]),[513]*1024, dma_base=support.DMA)
    module_rows=[]
    if module is not None:
        assert len(handoff['modules'])==1
        loaded=Path(machine['dumps']['module-0']['file']['path']).read_bytes()
        compare(loaded,Path(module).read_bytes(),'complete loader module retained')
        module_rows.append(dict(**handoff['modules'][0],sha256=sha(loaded)))
    else:assert not handoff['modules']
    cpu=machine['cpu']
    assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(
        3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20
    assert not cpu['cr4']&0x211000 and cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    summaries=[dict(index=row['index'],label=row['label'],number=row['number'],
        full_number=row['full_number'],result=row['signed_result'],registers_hex=row['registers'].hex(),
        zero_or=row['checks'][0],pattern_mismatch_or=row['checks'][1],
        zero_qwords=row['checks'][2],written_qwords=row['checks'][3],pattern_qwords=row['checks'][4],
        copy_window_digest=row['copy_hash']) for row in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-vm.json',dict(
        state=wanted['anonymous']['state'],book=wanted['anonymous']['book'],
        tables=wanted['anonymous']['tables'],metadata_hex=wanted['anonymous']['metadata'].hex(),
        actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],transactions=vm.history))
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        vm_syscalls=sum(row['number'] in (9,10,11) for row in rows),
        mprotect_calls=vm.protect_calls,protection_transactions=vm.protect_transactions,
        protected_pages=vm.protected_pages,committed_prefix_enomem=vm.committed_prefix_errors,
        early_protect_errors=vm.early_protect_errors,empty_protect_successes=vm.empty_protect_successes,
        mmap_calls=sum(row['number']==9 for row in rows),munmap_calls=sum(row['number']==11 for row in rows),
        errno_returns=sum(row['signed_result']<0 for row in rows),
        errno_counts=dict(collections.Counter(str(row['signed_result']) for row in rows if row['signed_result']<0)),
        low32_number_calls=sum(row['full_number']!=row['number'] for row in rows),
        getpid_calls=sum(row['number']==39 for row in rows),
        vfs_calls=sum(row['number'] in (0,2,3) for row in rows),
        published_transitions=vm.generation-1,anonymous_allocations=vm.allocations,
        anonymous_frees=vm.frees,anonymous_final_live_pages=0,
        independently_predicted_dirty_pages_rezeroed=vm.rezeroed_dirty_pages,
        full_pages_zero_checked=sum(row['checks'][2] for row in rows)//512,
        full_pages_pattern_written=sum(row['checks'][3] for row in rows)//512,
        full_pages_pattern_checked=sum(row['checks'][4] for row in rows)//512,
        exact_zero_qwords_read=sum(row['checks'][2] for row in rows),
        exact_pattern_qwords_compared=sum(row['checks'][4] for row in rows),
        non_cancelling_bitwise_or_zero_and_mismatch_checks=True,
        full_return_register_bytes_compared=160*len(rows),
        whole_user_frames_bytes_compared=24576,whole_vm_publication_bytes_compared=128+544+8192+4096,
        complete_runtime_state_bytes_compared=256,whole_vfs_context_bytes_compared=13712,
        immutable_runtime_bytes_compared=readonly,whole_disk_snapshot_bytes_compared=support.IMAGE_BYTES,
        initial_six_frames_retained=True,physical_allocations_from_loader_model=True,
        physical_expectations_from_native_results=False,final_metadata_equals_initial_six_frame_claim=True,
        final_active_anonymous_table_empty=True,both_anonymous_tables_compared=True,
        intermediate_kernel_roots_observed=False,private_vm_scratch_compared=False,
        protection_expectations_from_independent_request_history=True,
        nonpresent_owned_ad_from_normal_access_history=True,
        hardware_permission_faults_executed=0,permission_fault_recovery_qualified=False,
        final_inactive_permission_counts=dict(collections.Counter(
            'empty' if not value else 'none' if value&3==0 else 'read' if value&3==1 else 'read-write'
            for value in wanted['anonymous']['tables'][vm.active^1][:64])),
        memory_admission=handoff,native_pmm=pmm,anonymous=anonymous,physical_mapping=mapping,
        native_user_paging=paging,native_loader_alias_retire=retirement,
        native_user_context=user_context,native_elf_pages=elf_pages,allocated_user_memory=allocated,
        descriptor_tables=descriptors,native_descriptor_activation=activation,
        native_cr3_reload=reload,native_pic_mask=pic,native_timer=timer,native_stop_report=stop,
        modules=module_rows,live_guest_memory_modified=False,full_linux_acceptance='HOLD')
    support.write_json(output/'observations.json',result);return result


def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',report)
    try:
        program=user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        report.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_runtime_and_observer_freeze=True)
        save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,
            fixture,module=module,timeout=300)
        report['machine']=machine;save()
        observations=observe(output,built,fixture,machine,module)
        after=Path(fixture['image']).read_bytes();assert after==before
        image=Path(program['path']).read_bytes()
        assert len(image)==program['bytes'] and sha(image)==program['sha256']
        for name in ('source','object','linked','syscall_plan'):
            assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,
            disk_after_sha256=sha(after),backing_disk_bytes_compared=len(before),
            external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def source_binding():
    import author_disk_init_initial_task_identity_retained_v1 as author
    return author.adapter_binding('mprotect')
