# SPDX-License-Identifier: GPL-2.0-only
"""Independent real-syscall61 plans and complete retained guest observations.

Only negative wait4 returns are in this workload. The initial canonical VFS
state comes from the ordinary disk fixture. Every call's returned registers,
page digest, final owned memory and persistent kernel context are checked by
the pinned original observer body, with an explicit new expected-call oracle.
"""
from __future__ import annotations
import collections
import struct
from pathlib import Path
import disk_init_runtime_support as original
from disk_init_runtime_support import *
import disk_init_wait4_nochild_oracle as byte_oracle

SCHEMA='heptakernel.disk-init-wait4-nochild-guest-oracle.v1'
CHOICES=tuple(sum(1<<bit for i,bit in enumerate((0,1,3,29,30,31)) if n>>i&1) for n in range(64))
INVALID=tuple(1<<bit for bit in range(32) if bit not in (0,1,3,29,30,31))
HIGHS=(0,1<<32,1<<63,0xffffffff00000000)
POINTERS=((0,0),(original.COPY+128,original.COPY+128),
          (original.COPY+144,original.COPY+141),(original.COPY+141,original.COPY+144),
          (original.DATA+12000,original.DATA+12128),(original.COPY+4093,original.COPY+4096),
          (1,(1<<64)-1),(1<<47,0xffff800000000000))


def plans():
    rows={}
    def row(label,pid,options,index):
        high=HIGHS[index%4];status,rusage=POINTERS[index%8]
        return dict(label=label,nr=high|61,rdi=(pid&0xffffffff)|high,rsi=status,
                    rdx=(options&0xffffffff)|high,r10=rusage,fill=0x31+index%151)
    selectors=(0,1,2,0x7fffffff,0x80000001,0xfffffffe,0xffffffff,0x12345678)
    for half in (0,1):
        rows[f'legal-{half}']=[row(f'legal-options-{index:02d}',selectors[index%8],CHOICES[index],index)
                              for index in range(half*32,(half+1)*32)]
        rows[f'intmin-{half}']=[row(f'intmin-options-{index:02d}',0x80000000,CHOICES[index],index)
                               for index in range(half*32,(half+1)*32)]
    for name,pid in (('invalid-before-intmin',0x80000000),('invalid-with-any',0xffffffff)):
        rows[name]=[row(f'{name}-{bit:08x}',pid,bit|0xe000000b,index) for index,bit in enumerate(INVALID)]
    rows['pid-boundaries']=[row(f'pid-{pid:08x}-high-{j}',pid,(0,1,3,0xe000000b)[j],i*4+j)
        for i,pid in enumerate((0,1,2,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff))
        for j in range(4)]
    assert len(rows)==7 and sum(map(len,rows.values()))==212
    assert set(CHOICES)=={r['rdx']&0xffffffff for n in ('legal-0','legal-1') for r in rows[n]}
    assert all(r['nr']&0xffffffff==61 for group in rows.values() for r in group)
    return rows


def wait4_expected_calls(fixture):
    program=fixture['program'];case=program['wait4_case'];selected=plans()[case]
    assert program['plan']==selected and program['actual_syscall_goal']==len(selected)
    contents=[]
    for path in ('/vfs/alpha.bin','/vfs/beta.bin'):
        row=fixture['files'][path];data=Path(row['payload_path']).read_bytes()
        assert sha(data)==row['sha256'] and len(data)==row['size'];contents.append(data)
    state=host.canonical(host.imported_model(*contents));arena=bytes(4192);packet=bytes(224)
    rip=program['symbols']['user_return'];rows=[]
    for index,call in enumerate(selected):
        registers=dict(raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],rdx=call['rdx'],
                       r10=call['r10'],rcx=rip,r11=0x202,rsp=USER_RSP)
        captured=words(*(registers[name] for name in raw.RAW_ORDER),rip,0x43,0x202,USER_RSP,0x3b)
        saved=words(*(registers[name] for name in raw.SAVED_ORDER))
        user=bytearray(words(call_fill_word(call))*512)
        user[32:40]=b'alpha\0\0\0';user[64:72]=b'beta\0\0\0\0'
        signed=byte_oracle.linux_result(call['rdi'],call['rdx']);assert signed in (-22,-3,-10)
        result=signed&MASK;returned=dict(registers,rax=result)
        observed_registers=words(*(returned[name] for name in raw.RAW_ORDER),USER_RSP,0x202,0x43,0x3b,0x3b)
        rows.append(dict(index=index,cycle=0,result=result,signed_result=signed,label=call['label'],
            raw_before=captured,raw_after=captured[:112]+words(result)+captured[120:],saved=saved,
            packet=packet,arena=arena,state=state,user=bytes(user),user_registers=observed_registers))
    return rows


def extra_observations(output,built,fixture,machine,observed):
    symbols=built['physical_binding']['symbols'];row=machine['dumps']['kernel-memory']
    raw=Path(row['file']['path']).read_bytes();offset=symbols['system_context']-row['address']
    context=raw[offset:offset+122880];assert len(context)==122880
    compare(context[79312:],bytes(122880-79312),'entire untouched private usercopy/vector context')
    rows=wait4_expected_calls(fixture)
    assert observed['actual_syscalls']==observed['completed_returns']==len(rows)
    return dict(schema=SCHEMA,actual_wait4_syscalls=len(rows),
        linux_return_counts=dict(collections.Counter(str(r['signed_result']) for r in rows)),
        no_child_returns=sum(r['signed_result']==-10 for r in rows),
        invalid_options_returns=sum(r['signed_result']==-22 for r in rows),
        intmin_returns=sum(r['signed_result']==-3 for r in rows),
        status_or_rusage_copyout_required=False,complete_final_page_unchanged_by_wait4=True,
        complete_final_private_context_bytes_compared=122880-79312,
        before_after_kernel_context_per_syscall_observed=False,
        per_call_page_check='original guest-owned whole-page digest; final page also compared bytewise',
        source_bound_single_process_only=True,child_waiting_or_reaping_executed=False,
        scheduler_or_fork_qualified=False,full_linux_acceptance='HOLD')


# BEGIN PINNED ORIGINAL OBSERVER DERIVATION
def observe(output,built,fixture,machine,kind,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];start=symbols['__kernel_start']
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    def at(address,size):
        assert start<=address and address+size<=start+len(memory)
        return memory[address-start:address-start+size]
    def get(name,size):return at(symbols[name],size)
    def external(name,address,size):
        row=machine['dumps'][name];data=Path(row['file']['path']).read_bytes();offset=address-row['address']
        assert 0<=offset and offset+size<=len(data);return data[offset:offset+size]
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    memory_proof=handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    admitted=memory_proof['result']==0;positive=kind=='positive'
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,admitted)
    program=fixture['program'];disk_image=Path(fixture['image']).read_bytes();image=Path(program['path']).read_bytes()
    assert len(disk_image)==IMAGE_BYTES and sha(disk_image)==fixture['image_sha256']
    assert len(image)==program['bytes'] and sha(image)==program['sha256']
    if kind in ('low-ram','module-overlap'):
        assert memory_proof['signed_result']==(-12 if kind=='low-ram' else -16)
    else:assert admitted
    expected=[0]*32;expected[0]=int.from_bytes(b'HDKINIT1','little');expected[1]=1
    expected[2]=11 if positive else {'missing-second':4,'bad-elf':7,'bad-layout':7,'low-ram':1,'module-overlap':1,
        'missing-init':5,'directory-init':6,'oversize-init':5,'empty-init':7,'bad-read-block':6}[kind]
    statuses={'missing-second':(-2)&MASK,'bad-elf':2,'bad-layout':(-8)&MASK,'missing-init':(-2)&MASK,
        'directory-init':(-21)&MASK,'oversize-init':(-27)&MASK,'empty-init':1,'bad-read-block':(-5)&MASK}
    expected[3]=0 if positive else statuses.get(kind,memory_proof['result'])
    expected[15]=int(not positive);expected[16]=1;expected[17]=memory_proof['result'];expected[18]=int(admitted)
    expected[29]=symbols['boot_top']
    expected[30]=int(admitted)
    if admitted:expected[6]=expected[7]=1
    acquisition_called=admitted and kind!='missing-second'
    if acquisition_called:
        expected[8]=1 if kind in ('missing-init','oversize-init') else 2
        expected[9]=int(kind in ('positive','bad-elf','bad-layout','empty-init'))
        expected[20]=0 if kind=='missing-init' else fixture['metadata']['/bin/init'][2]
    wanted=wait4_expected_calls(fixture) if positive else []
    if positive:
        count=len(wanted);expected[4]=expected[5]=count;expected[10]=expected[11]=5
        expected[12]=expected[13]=1;expected[14]=wanted[-1]['result'];expected[21]=program['entry'];expected[22]=USER_RSP
        expected[23]=symbols['syscall_top']-224;expected[24]=expected[25]=symbols['syscall_top']-160;expected[26]=5
    compare(get('runtime_state',256),words(*expected),'complete runtime diagnostic state')
    exec_fetch=observe_exec_fetch(get,fixture,kind,acquisition_called)
    # These final bytes are observed directly. The preparation call itself is
    # inferred only from its static handoff and the final counter, not traced.
    preparation_runtime=get('exec_fetch_context',512)
    final_phase=struct.unpack_from('<Q',preparation_runtime,16)[0]
    final_import_count=struct.unpack_from('<Q',preparation_runtime,56)[0]
    assert final_import_count==expected[7]==int(admitted)
    if kind=='missing-second':assert final_phase==4 and final_import_count==1
    import_prepare=dict(final_phase=final_phase,final_import_count=final_import_count,
        complete_runtime_bytes_compared=512,runtime_sha256=sha(preparation_runtime),
        diagnostic_prefix_bytes_compared=256,private_exec_fetch_bytes_compared=256,
        import_refusal_observed=(kind=='missing-second'),snapshot_refusal_guest_executed=False,
        preparation_handoff_inferred_from_counter_and_static_binding=True,
        internal_native_calls_directly_observed=False,
        one_existing_runtime_root=True,new_allocations=0)
    compare(get('load_scratch',64),bytes(64),'untouched native ELF scratch')
    compare(get('plan_status',40),bytes(40),'five native plan results')
    compare(get('fill_status',40),bytes(40),'five native fill results')
    compare(get('user_second',4096),bytes(4096),'untouched adjacent user copy page')
    mapping,paging=observe_paging(get,symbols,built['physical_binding'],admitted,machine['cpu'],
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=positive)
    retirement=observe_loader_alias_retire(get,symbols,machine['cpu'],calls=int(positive),retired=positive)
    reload=observe_cr3_reload(get,symbols,admitted,machine['cpu'])
    pic=observe_pic_mask(get,symbols,admitted,machine)
    timer=observe_timer(get,symbols,positive,cpu=machine['cpu'])
    stop_report=observe_stop_report(get,not positive)
    descriptors=observe_descriptors(get,symbols,positive)
    activation=observe_activation(get,symbols,machine['cpu'])
    user_context=observe_user_context(get,symbols,program,positive,
                                      metadata_admitted=positive or kind=='bad-layout')
    elf_pages=observe_elf_pages(get,program,positive)
    boot_bytes=Path(built['executable']['image']['path']).read_bytes();parsed=elf(boot_bytes);readonly=0
    for segment in parsed['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),boot_bytes[segment['offset']:segment['offset']+segment['file_bytes']],'complete immutable boot/native/readonly PT_LOAD');readonly+=segment['file_bytes']
    initial_context=host.namespace()+bytes(224+4192+9024)
    if positive:context=host.namespace()+wanted[-1]['packet']+wanted[-1]['arena']+wanted[-1]['state']
    elif acquisition_called:
        contents=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
        context=host.namespace()+bytes(224+4192)+host.canonical(host.imported_model(*contents))
    else:context=initial_context
    compare(get('bridge_context',13536),context,'complete persistent resident VFS context')
    compare(get('process_state',32),bytes(32),'active process lifecycle remains unchanged')
    if positive:
        last=wanted[-1]
        compare(get('saved',128),last['saved'],'last native saved syscall packet')
        compare(get('adapter_request',16),words(1,last['result']),'last full-u64 return adapter request')
        compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame ownership')
        compare(at(symbols['syscall_top']-160,160),last['raw_after'],'actual last raw frame after native return')
        compare(get('user_first',4096),last['user'],'complete final copy page')
        compare(get('gs_descriptor',32),words(symbols['syscall_callback'],symbols['syscall_top'],
                symbols['native_disk_init_timer_irq'],symbols['irq_state']),'complete GS syscall and IRQ callback descriptor')
        compare(get('initial_frame',160),bytes(120)+words(program['entry'],0x43,0x202,USER_RSP,0x3b),'native initial frame')
        data=bytearray(DATA_BYTES);data[:256]=image[4096:4352]
        data[256:304]=words(program['expected_hash'],USER_RSP,program['entry'],CODE+64,0,program['token'])
        data[304:336]=words(1,STACK+4032)+b'/bin/init\0'+bytes(6)
        for row in wanted:
            i=row['index'];data[RESULT_OFFSET+i*160:RESULT_OFFSET+(i+1)*160]=row['user_registers']
            data[HASH_OFFSET+i*8:HASH_OFFSET+(i+1)*8]=words(page_digest(row['user'],i))
        data[SCRATCH_OFFSET:SCRATCH_OFFSET+160]=last['user_registers']
        data[COUNTER_OFFSET:COUNTER_OFFSET+8]=words(len(wanted));data[DONE_OFFSET:DONE_OFFSET+8]=words(program['token'])
        stack=bytearray(expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
        allocated_memory=observe_allocated_user_memory(machine,pmm,
            expected_stack=stack,expected_code=image[:4096],expected_data=data)
        compare(get('stack_request',40),words(STACK,program['entry'],CODE+64,56,2),'native stack request')
        compare(get('stack_receipt',16),words(USER_RSP,192),'native stack receipt')
        plans=words(0,program['code_file_bytes'],4096,0,0)+b''.join(words(4096,256,DATA_BYTES,0,i) for i in range(4))
        compare(get('load_plans',200),plans,'five exact native page plans')
        compare(get('load_reply',32),words(program['entry'],64,56,2),'native admission metadata')
        compare(get('fill_receipts',80),(b'\xa5'+bytes(15))*5,'five native fill receipts')
        envelope=plans[-40:]+image+bytes(ELF_MAX-len(image))
    else:
        for name,size in (('saved',128),('adapter_request',16),('captured_frame',8),('user_first',4096),('gs_descriptor',32),
            ('initial_frame',160),('stack_receipt',16),
            ('load_plans',200),('fill_receipts',80)):
            compare(get(name,size),bytes(size),'no publication before rejection: '+name)
        # A complete generic ELF admission precedes the fixed-policy refusal.
        # Its metadata is published; no stack/page/user publication follows.
        rejected_metadata=words(program['entry'],64,56,2) if kind=='bad-layout' else bytes(32)
        compare(get('load_reply',32),rejected_metadata,'ELF admission metadata at refusal boundary')
        compare(get('stack_request',40),bytes(40),'untouched stack request on refusal')
        allocated_memory=observe_allocated_user_memory(machine,pmm)
        envelope=bytes(40)+(image+bytes(ELF_MAX-len(image)) if kind in ('bad-elf','bad-layout') else bytes(ELF_MAX))
    compare(get('elf_envelope',ELF_MAX+40),envelope,'whole native ELF envelope and unchanged tail')
    stat=words(*fixture['metadata']['/bin/init']) if acquisition_called and kind!='missing-init' else bytes(48)
    compare(get('file_stat',48),stat,'whole native disk-file stat')
    cpu=machine['cpu'];assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert not cpu['smm'] and not cpu['rfl']&0x400
    if positive:
        assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,0x3b,USER_RSP,0,0xd01)
        assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
        assert cpu['rfl']&0x200 and cpu['rax']==program['token']
        assert machine['stopped_reason']=='user-owned-pause-loop'
        assert (output/'debug.log').read_bytes()==b''
    else:
        assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['hlt'],cpu['efer'])==(0,0x18,0x10,1,0xd00)
        assert cpu['rsp']==symbols['boot_top'] and cpu['rbx']&0xffffffff==memory_proof['actual_multiboot_info_pointer']
        assert symbols['halt_forever']<=cpu['rip']<=symbols['halt_forever']+4 and not cpu['rfl']&0x200
        expected_debug=f'disk-init stop phase=0x{expected[2]:016x} status=0x{expected[3]:016x}\n'
        assert (output/'debug.log').read_text()==expected_debug
        assert machine['stopped_reason']=='runtime-fail-stop'
    device=None
    if admitted:
        block=disk.block
        device=dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',external('context-reservation',CTX,256))))
        controlled=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,guest_features=32 if machine['readonly_media'] else 0,
            queue_size=1024,queue_pfn=DMA>>12,capacity_sectors=8192,avail_idx=8192,last_used_idx=8192,
            request_sector=8191,request_op=1,submissions=8192,completions=8192,last_used_head=0,last_used_len=513,
            last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
        assert {n:device[n] for n in controlled}==controlled and device['polls']>=8192 and device['last_isr'] in (0,1)
        assert bool(device['host_features']&32)==machine['readonly_media']
        block.dma_expected(external('dma-reservation',DMA,0x9000),dict(ordinal=8192,operation=1,sector=8191,payload=disk_image[-512:]),[513]*1024, dma_base=DMA)
        compare(external('snapshot-reservation',IMAGE,IMAGE_BYTES),disk_image,'entire immutable device snapshot')
        for name,address,size in (('dma-reservation',0x5df000,4096),('dma-reservation',0x5e9000,4096),
            ('context-reservation',0x5ef000,4096),('context-reservation',CTX+256,4096-256),
            ('snapshot-reservation',0x7ff000,4096),('snapshot-reservation',0xc00000,4096)):
            compare(external(name,address,size),bytes(size),'untouched reservation padding: '+hex(address))
    module_proof=[]
    if module is not None:
        authored=Path(module).read_bytes();assert len(memory_proof['modules'])==1
        row=memory_proof['modules'][0];loaded=Path(machine['dumps']['module-0']['file']['path']).read_bytes()
        compare(loaded,authored,'whole real bootloader module payload retained')
        assert row['bytes']==len(authored);module_proof.append(dict(**row,sha256=sha(loaded),authored=identity(module)))
    else:assert not memory_proof['modules']
    if not admitted:
        # QEMU's zeroed RAM plus the actual independently supplied module is the
        # only expected content in these untouched reservations in this cohort.
        for name in ('dma-reservation','context-reservation','snapshot-reservation','snapshot-left-page'):
            if name not in machine['dumps']:continue
            if kind=='low-ram' and name=='snapshot-left-page':continue
            row=machine['dumps'][name];wanted_region=bytearray(row['bytes'])
            if module is not None:
                m=memory_proof['modules'][0];left=max(row['address'],m['start']);right=min(row['address']+row['bytes'],m['end'])
                if left<right:wanted_region[left-row['address']:right-row['address']]=Path(module).read_bytes()[left-m['start']:right-m['start']]
            compare(Path(row['file']['path']).read_bytes(),wanted_region,'untouched resources after real memory refusal: '+name)
    summaries=[dict(index=r['index'],cycle=r['cycle'],label=r['label'],result=r['signed_result'],
        user_registers_hex=r['user_registers'].hex(),user_page_digest=page_digest(r['user'],r['index']),
        expected_user_sha256=sha(r['user']),expected_canonical_sha256=sha(r['state'])) for r in wanted]
    write_json(output/'expected-calls.json',summaries)
    result=dict(status='PASS',kind=kind,memory_admission=memory_proof,module_proof=module_proof,
        actual_syscalls=len(wanted),completed_returns=len(wanted),persistent_cycles=1 if wanted else 0,
        actual_native_frame_bridge_calls=len(wanted),assembly_frame_adapter_calls=0,
        internal_frame_adapter_call_counts_measured=False,
        internal_resident_bridge_call_counts_measured=False,
        internal_bridge_step_call_counts_measured=False,all_returned_general_registers_and_user_if_df_compared=True,
        full_user_return_register_bytes_compared=160*len(wanted),user_page_digests_compared=len(wanted),
        intermediate_user_pages_compared_bytewise=False,intermediate_kernel_context_copies=False,
        full_final_bridge_context_bytes_compared=13536,full_final_canonical_bytes_compared=9024,
        full_final_user_code_data_stack_bytes_compared=6*4096,full_final_copy_window_bytes_compared=8192,
        complete_runtime_state_bytes_compared=256,complete_native_elf_envelope_bytes_compared=ELF_MAX+40,
        complete_immutable_runtime_text_rodata_bytes_compared=readonly,physical_mapping=mapping,native_user_paging=paging,
        descriptor_tables=descriptors,native_descriptor_activation=activation,native_user_context=user_context,
        native_cr3_reload=reload,native_loader_alias_retire=retirement,
        native_pic_mask=pic,native_exec_fetch=exec_fetch,native_import_prepare=import_prepare,
        native_timer=timer,
        native_pmm=pmm,native_user_memory_claim=pmm['user_memory_claim'],allocated_user_memory=allocated_memory,
        native_stop_report=stop_report,
        native_elf_pages=elf_pages,device_context=device,snapshot_calls=int(admitted),sector_reads=8192 if admitted else 0,
        full_device_snapshot_bytes_compared=IMAGE_BYTES if admitted else 0,full_dma_bytes_compared=0x9000,
        fault_record_empty=True,native_syscall_call_limit=False,runtime_completion_oracle=False,
        unavailable_snapshot_padding_retained_opaque=(kind=='low-ram'),
        actual_native_entry_from_disk=positive,native_stack_receipt_used=positive,linux_exit_qualified=False,
        initial_argc_argv0_compared=positive,initial_argument_observation_bytes_compared=32 if positive else 0,
        native_stack_payload_bytes=192 if positive else 0,general_argv_envp_qualified=False,
        native_fixed_layout_refused=(kind=='bad-layout'),native_elf_metadata_admission_succeeded=(positive or kind=='bad-layout'),
        execve_qualified=False,per_read_ext2_backend=False,faultable_usercopy_qualified=False,
        external_stop_and_termination=True,build_runtime_image_sha256=built['executable']['image']['sha256'])
    write_json(output/'observations.json',result);return result
