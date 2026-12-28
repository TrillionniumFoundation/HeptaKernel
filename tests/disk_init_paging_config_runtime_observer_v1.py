#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read actual cold paging and anonymous configuration refusal observations.

The complete retained runtime observer still checks phase, counters, state,
bookkeeping and tables. Only a phase-1 refusal expects a zero paging header;
phase-4/7 refusals require its independently derived canonical words.
"""
from __future__ import annotations
import hashlib
import inspect
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Early configuration observation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
from disk_init_runtime_support import *
import disk_init_runtime_support as retained
import disk_init_anon_config_zero_header_observer_v1 as zero_header
import disk_init_anon_config_runtime_observer_v1 as previous
PROVIDER_SCHEMA="heptakernel.disk-init-paging-config-runtime-provider.v1"
EARLY_REFUSAL_PHASES={"missing-second":4,"bad-elf":7,"bad-layout":7,"low-ram":1,"module-overlap":1}

def observe_paging(get,symbols,binding,admitted,cpu,*,physical_pages=None,claim_receipt=None,loader_alias_retired=False,anonymous_initialized=None,anonymous_expected=None):
    assert not loader_alias_retired and anonymous_initialized in (None,False) and anonymous_expected is None
    """Compare the actual native publication request, receipt and live CR3."""
    if admitted:
        assert isinstance(physical_pages,(list,tuple)) and len(physical_pages)==6
        assert isinstance(claim_receipt,bytes) and len(claim_receipt)==256
        claimed=struct.unpack('<32Q',claim_receipt)
        assert claimed[:4]==(int.from_bytes(b'HKUSR001','little'),1,6,4096)
        assert claimed[12:16]==(STACK,CODE,DATA,LOADER_ALIAS) and claimed[16:22]==tuple(physical_pages)
    else:
        assert physical_pages is None and claim_receipt in (None,bytes(256))
        claim_receipt=bytes(256)
    observed_phase=struct.unpack('<Q',get('runtime_state',24)[16:24])[0]
    assert observed_phase in (1,4,7) and bool(admitted)==(observed_phase!=1)
    header=(words(3,symbols['__kernel_start'],symbols['__kernel_end'],symbols['pml4'],
                  0,0,0,symbols['user_first']) if admitted else bytes(64))
    request=header+claim_receipt
    actual_request=get('paging_request',320);actual_receipt=get('paging_receipt',32)
    compare(actual_request,request,'complete paging header plus independent real claim receipt')
    receipt=words(1,symbols['pml4'],17,1) if admitted else bytes(32)
    compare(actual_receipt,receipt,'complete native paging receipt after memory admission')
    diagnostics=struct.unpack('<32Q',get('runtime_state',256))
    assert (diagnostics[30],diagnostics[31])==(int(admitted),0),'native paging invocation and status'
    assert cpu['cr3']==symbols['pml4'],('exact active CR3',cpu['cr3'],symbols['pml4'])
    anonymous=None
    if 'anon_context' in symbols:
        if anonymous_initialized is None:anonymous_initialized=loader_alias_retired
        assert not anonymous_initialized or (admitted and loader_alias_retired)
        anonymous=zero_header.observe(get,symbols,anonymous_initialized,expected=anonymous_expected)
    mapping=page_tables(get('pml4',24576),symbols,binding,admitted,physical_pages=physical_pages,loader_alias_retired=loader_alias_retired,anonymous=anonymous)
    return mapping,dict(request_sha256=sha(actual_request),receipt_sha256=sha(actual_receipt),
        request_words=list(struct.unpack('<40Q',actual_request)),receipt_words=list(struct.unpack('<4Q',actual_receipt)),
        request_bytes_compared=320,receipt_bytes_compared=32,static_header_bytes_compared=64,
        appended_claim_bytes_compared=256,static_user_backing_header_slots_zero=True,
        physical_pages=physical_pages,user_backings_derived_from_independent_claim=True,
        native_calls=diagnostics[30],native_status=diagnostics[31],anonymous_memory=anonymous,
        published_entry_words=17 if admitted else 0,publication_suppressed_on_memory_refusal=not admitted,
        original_publication_receipt_retained_after_loader_alias_retirement=loader_alias_retired,
        actual_cr3=cpu['cr3'],expected_cr3=symbols['pml4'],exact_cr3_compared=True)


def observe(output,built,fixture,machine,kind,module=None):
    assert kind in EARLY_REFUSAL_PHASES and built["schema"] == PROVIDER_SCHEMA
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
    wanted=expected_calls(fixture) if positive else []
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
        actual_syscalls=len(wanted),completed_returns=len(wanted),persistent_cycles=len(wanted)//22,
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


def source_binding():
    previous_path=Path(previous.__file__).resolve()
    previous_raw=previous_path.read_bytes()
    assert hashlib.sha256(previous_raw).hexdigest()=="8bec996e58966e94387172bc2a54f4f45510c5be6f5fdad5b6c461ff74d8226c"
    inherited=previous.source_binding()
    original_paging=inspect.getsource(previous.observe_paging)
    original_observe=inspect.getsource(previous.observe)
    current_paging=inspect.getsource(observe_paging)
    current_observe=inspect.getsource(observe)
    old_block="    request=words(3,symbols['__kernel_start'],symbols['__kernel_end'],symbols['pml4'],\n                  0,0,0,symbols['user_first'])+claim_receipt\n"
    new_block="    observed_phase=struct.unpack('<Q',get('runtime_state',24)[16:24])[0]\n    assert observed_phase in (1,4,7) and bool(admitted)==(observed_phase!=1)\n    header=(words(3,symbols['__kernel_start'],symbols['__kernel_end'],symbols['pml4'],\n                  0,0,0,symbols['user_first']) if admitted else bytes(64))\n    request=header+claim_receipt\n"
    assert current_paging.count(new_block)==1 and original_paging.count(old_block)==1
    assert current_paging.replace(new_block,old_block,1)==original_paging
    assert current_observe==original_observe
    assert observe is not previous.observe and observe_paging is not previous.observe_paging
    return dict(schema="heptakernel.production-paging-config-early-observer.v1",
        status="SOURCE_DERIVATION_PASS",previous_source=str(previous_path),
        previous_source_sha256=hashlib.sha256(previous_raw).hexdigest(),
        previous_complete_observer=inherited,
        complete_observe_body_unchanged=True,complete_paging_body_inverse_verified=True,
        paging_old_function_sha256=hashlib.sha256(original_paging.encode()).hexdigest(),
        paging_new_function_sha256=hashlib.sha256(current_paging.encode()).hexdigest(),
        exact_paging_expectation_block_replacements=1,paging_configuration_call_phase=2,
        allowed_zero_paging_header_phases=[1],allowed_initialized_paging_header_phases=[4,7],
        zero_paging_header_bytes=64,appended_claim_bytes_preserved=256,
        zero_anonymous_header=zero_header.source_binding(),
        admitted_refusal_phases=EARLY_REFUSAL_PHASES,anonymous_configuration_call_phase=8,
        original_full_phase_counters_state_book_tables_checks_preserved=True,
        original_globals_modified=False,original_validators_replaced=False,
        guest_dump_bytes_modified=False,post_anonymous_configuration_failures_admitted=False,
        internal_configuration_calls_directly_traced=False)

if __name__=="__main__":
    print(json.dumps(source_binding(),sort_keys=True))
