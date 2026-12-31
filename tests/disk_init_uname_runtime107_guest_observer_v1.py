#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain full cold-path oracles and observe actual initial user-entry state."""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("User-entry observation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
from disk_init_memory_commit_runtime_observer_v1 import *
import disk_init_memory_commit_runtime_observer_v1 as previous104
PROVIDER_SCHEMA="heptakernel.disk-init-uname-runtime107-provider.v1"
BINDING_SCHEMA="heptakernel.production-uname-runtime107-memory-binding.v1"
PREVIOUS_SOURCE_SHA256="30872aaa805ed5afd276f5ae65b666eb073a441a2d236c0a3364d56ee7321db3"
_identity=previous104._identity
observe_paging=previous104.observe_paging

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


def memory_commit_observation(case,result,view):
    """Observe retained cold records; later phases imply crossing the bound call."""
    assert view["schema"]==PROVIDER_SCHEMA and view["native_linked_object_count"]==107
    assert result["case"]==case and result["status"]=="PASS"
    assert case["kind"] in {"positive",*EARLY_REFUSAL_PHASES}
    symbols=view["physical_binding"]["symbols"]
    bound=view["memory_commit_binding"]
    assert bound["schema"]==BINDING_SCHEMA and bound["status"]=="BOUND"
    assert bound["native_export"]=="native_disk_init_memory_commit"
    assert bound["root_bytes"]==[1048576,None,184240]
    assert bound["startup_phase_offset"]==48 and bound["phase_pointer"]=="runtime_state+16"
    assert bound["phase_at_image_load"]==0 and bound["published_phase_on_success"]==2
    assert bound["phase2_publication_owned_by_hia"] is True
    assert bound["assembly_phase2_store_bytes"]==0
    for name in ("complete_u64_zero_success_required","no_additional_writes_on_nonzero",
            "publication_before_wrapper_return","full64_refusal_guard",
            "actual_pt_load_bytes_checked","actual_linked_pointer_identity_bound",
            "all_four_active_stacks_excluded","complete_cold_call_chain_bound"):
        assert bound[name] is True,name
    assert bound["initial_complete_startup_bytes"]==184240
    assert symbols["runtime_state"]==symbols["boot_request"]+32
    assert symbols["boot_stack"]==symbols["boot_request"]+184240
    assert symbols["boot_work"]==symbols["boot_request"]+167856
    assert symbols["user_memory_work"]==symbols["paging_request"]+64
    dumps=result["machine"]["dumps"]
    originals=[]
    def read_dump(name,address,size):
        row=dumps[name]
        path=Path(row["file"]["path"])
        raw=path.read_bytes()
        assert _identity(path)==row["file"]
        assert row["address"]==address and row["bytes"]==size and len(raw)==size
        originals.append((path,raw,row["file"]))
        return raw
    memory=read_dump("kernel-memory",symbols["__kernel_start"],
        symbols["__kernel_end"]-symbols["__kernel_start"])
    low=read_dump("low-memory",0,1048576)
    extra=read_dump("extra-metadata",symbols["__kernel_end"],0x5df000-symbols["__kernel_end"])
    def take(address,size):
        at=address-symbols["__kernel_start"]
        assert type(address) is int and type(size) is int and size>0
        assert 0<=at and at+size<=len(memory)
        return memory[at:at+size]
    def get(name,size):return take(symbols[name],size)
    startup=get("boot_request",184240)
    diagnostics=struct.unpack("<32Q",get("runtime_state",256))
    assert startup[32:288]==get("runtime_state",256)
    phase=struct.unpack_from("<Q",startup,48)[0]
    count=struct.unpack_from("<Q",startup,160)[0]
    status=struct.unpack_from("<Q",startup,168)[0]
    captured_rsp=struct.unpack_from("<Q",startup,264)[0]
    assert (phase,count,status,captured_rsp)==(diagnostics[2],diagnostics[16],diagnostics[17],diagnostics[29])
    assert count==1 and captured_rsp==symbols["boot_top"]
    expected_phase=11 if case["kind"]=="positive" else EARLY_REFUSAL_PHASES[case["kind"]]
    assert phase==expected_phase
    proof=handoff(low,extra,get("boot_request",32),get("boot_work",16384))
    assert proof["kernel_start"]==symbols["__kernel_start"] and proof["kernel_end"]==symbols["__kernel_end"]
    assert status==proof["result"]
    admitted=proof["result"]==0
    before=case["kind"] in ("low-ram","module-overlap")
    assert before is (not admitted)
    if before:
        assert phase==1 and proof["signed_result"]==(-12 if case["kind"]=="low-ram" else -16)
    else:
        assert phase in (4,7,11) and phase>2 and status==0
    loader=pmm_observer.parse_handoff(low,extra,get("boot_request",32),get("boot_work",16384),admitted)
    claim=get("user_memory_work",12288)
    pmm_state=get("pmm_init_state",16)
    claim_state=get("user_memory_claim_state",16)
    compare(pmm_state,words(int(admitted),0),"retained cold PMM full-u64 call state")
    compare(claim_state,words(int(admitted),0),"retained cold six-page claim full-u64 call state")
    if admitted:
        initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
        compare(claim,claimed["work"],"complete immutable cold claim work from independent loader model")
        physical_pages=list(claimed["physical_pages"])
        assert len(physical_pages)==6
    else:
        compare(claim,bytes(12288),"complete cold claim work remains zero on memory refusal")
        physical_pages=None
    for path,raw,identity in originals:
        assert path.read_bytes()==raw and _identity(path)==identity
    return dict(status="PASS",source_schema=PROVIDER_SCHEMA,observed_phase=phase,
        startup_base=symbols["boot_request"],startup_bytes_read=184240,
        startup_sha256=sha(startup),full_startup_state_independently_compared=False,
        complete_retained_oracle_replay_required=True,
        phase_pointer=symbols["runtime_state"]+16,startup_phase_offset=48,
        phase_bytes_compared=8,dedicated_memory_count=count,dedicated_memory_status=status,
        dedicated_memory_signed_status=proof["signed_result"],
        memory_count_offset=160,memory_status_offset=168,memory_count_status_bytes_compared=16,
        captured_rsp=captured_rsp,captured_rsp_offset=264,captured_rsp_bytes_compared=8,
        boot_request_bytes_compared=32,boot_request_sha256=sha(startup[:32]),
        boot_work_bytes_retained=16384,boot_work_sha256=sha(get("boot_work",16384)),
        boot_private_scratch_whole_contents_compared=False,
        independent_memory_admission=proof,
        cold_pmm_call_state_bytes_compared=16,cold_pmm_call_state_sha256=sha(pmm_state),
        cold_claim_call_state_bytes_compared=16,cold_claim_call_state_sha256=sha(claim_state),
        cold_claim_work_bytes_compared=12288,cold_claim_work_sha256=sha(claim),
        cold_claim_receipt_bytes_compared=256,cold_claim_receipt_sha256=sha(claim[:256]),
        cold_claim_receipt_hex=claim[:256].hex(),cold_physical_pages=physical_pages,
        cold_claim_expected_from_independent_loader_model=True,
        live_allocator_metadata_compared_by_this_extension=False,
        memory_commit_success_inferred_from_bound_call_and_actual_state=admitted,
        precommit_phase1_refusal=before,
        memory_commit_calls_directly_traced=False,phase2_directly_observed=False,
        observed_dedicated_memory_status_not_used_as_direct_return_trace=True,
        published_phase_on_success=2,publication_before_wrapper_return_bound=True,
        actual_dumps={name:dumps[name]["file"] for name in ("kernel-memory","low-memory","extra-metadata")},
        guest_dump_bytes_modified=False,guest_registers_modified=False,
        compiler_invocations=0,native_subject_calls=0,observer_started_guests=0)


def user_entry_observation(case,result,view):
    """Read phase and complete entry count from the unmodified actual guest dump."""
    assert view["schema"]==PROVIDER_SCHEMA and view["native_linked_object_count"]==107
    assert result["case"]==case and result["status"]=="PASS"
    symbols=view["physical_binding"]["symbols"]
    binding=view["user_entry_binding"]
    assert binding["schema"]=="heptakernel.disk-init-user-entry-runtime-binding.v1"
    assert binding["status"]=="BOUND" and binding["runtime_bytes"]==512
    assert binding["runtime_base"]==symbols["runtime_state"]==symbols["exec_fetch_context"]
    assert binding["stage_values"]==[0,1]
    assert binding["removed_assembly_phase_stores"]==[11,14]
    assert binding["removed_assembly_counter_increment"]==104
    assert binding["entry_full64_success_required"] is True
    assert binding["actual_pt_load_bytes_checked"] is True
    assert binding["all_four_live_stacks_excluded"] is True
    record=result["machine"]["dumps"]["kernel-memory"]
    path=Path(record["file"]["path"]);raw=path.read_bytes()
    assert _identity(path)==record["file"]
    assert record["address"]==symbols["__kernel_start"]
    assert len(raw)==record["bytes"]==symbols["__kernel_end"]-symbols["__kernel_start"]
    at=symbols["runtime_state"]-record["address"]
    assert 0<=at and at+512<=len(raw)
    runtime=raw[at:at+512]
    assert runtime[:16]==b"HDKINIT1"+struct.pack("<Q",1)
    phase=struct.unpack_from("<Q",runtime,16)[0]
    count=struct.unpack_from("<Q",runtime,104)[0]
    positive=case["kind"]=="positive"
    assert case["kind"] in {"positive",*EARLY_REFUSAL_PHASES}
    expected_phase=11 if positive else EARLY_REFUSAL_PHASES[case["kind"]]
    assert phase==expected_phase and count==int(positive) and phase!=14
    observed=result["observations"]
    assert (observed["actual_syscalls"]>0) is positive
    assert observed["actual_syscalls"]==observed["completed_returns"]
    assert path.read_bytes()==raw and _identity(path)==record["file"]
    return dict(status="PASS",source_schema=PROVIDER_SCHEMA,observed_phase=phase,
        observed_entry_count=count,phase_bytes_compared=8,entry_count_bytes_compared=8,
        runtime_root_bytes_read=512,runtime_root_sha256=sha(runtime),
        full_runtime_root_compared_by_this_extension=False,
        full_retained_runtime_and_exec_fetch_oracles_required=True,
        entry_success_inferred_from_bound_call_and_actual_state=positive,
        preentry_refusal=not positive,phase11_directly_observed=positive,
        internal_user_entry_calls_directly_traced=False,
        unexpected_return_guest_path_qualified=False,
        unexpected_return_native_component_evidence_required=True,
        actual_kernel_dump=record["file"],guest_dump_bytes_modified=False,
        guest_registers_modified=False,observer_started_guests=0,
        compiler_invocations=0,native_subject_calls=0)



import disk_init_runtime_support as support
import disk_init_user_entry_runtime_observer_v1 as previous105
import test_disk_init_uname_owned_runtime_v1 as uname
import disk_init_uname_owned_runtime_support_v1 as uname_oracle

PREVIOUS105_SHA256 = "25cbab3ff7533a558917f051b6d19dbd50c932933c9bd7aeee8392ace287ae16"
GUEST_SOURCE_PINS = {
    "tests/test_disk_init_uname_owned_runtime_v1.py": "2c9da5331f9a2a4376910f190e4e2da5ffe5afa22c7935cb7d95afe9e18ecfc3",
    "tests/disk_init_uname_owned_runtime_support_v1.py": "b9912112c7d683f105ee6b6e5ba59ffe3f0deb1d6375958600c5528bc6a091bf",
}


def source_binding():
    raw = Path(previous105.__file__).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PREVIOUS105_SHA256
    inherited = previous105.source_binding()
    current = Path(__file__).read_text()
    def function(source, name):
        nodes = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == name]
        assert len(nodes) == 1
        return ast.get_source_segment(source, nodes[0])
    dependencies, bodies = {}, {}
    for name in ("observe", "memory_commit_observation", "user_entry_observation"):
        before, after = function(raw.decode(), name), function(current, name)
        if name != "observe":
            assert before.count('view["native_linked_object_count"]==105') == 1
            before = before.replace('view["native_linked_object_count"]==105',
                                    'view["native_linked_object_count"]==107')
        assert before == after, ("complete original observer changed", name)
        old, new = getattr(previous105, name), globals()[name]
        assert old is not new
        loaded = {node.id for node in ast.walk(ast.parse(after)) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
        shared = []
        for item in sorted(loaded & previous105.__dict__.keys()):
            if item in {"PROVIDER_SCHEMA", "BINDING_SCHEMA"}:
                continue
            assert new.__globals__[item] is old.__globals__[item], (name, item)
            shared.append(item)
        dependencies[name] = shared
        bodies[name] = hashlib.sha256(after.encode()).hexdigest()
    assert PROVIDER_SCHEMA == "heptakernel.disk-init-uname-runtime107-provider.v1"
    assert BINDING_SCHEMA == "heptakernel.production-uname-runtime107-memory-binding.v1"
    assert previous105.PROVIDER_SCHEMA == "heptakernel.disk-init-user-entry-runtime-provider.v1"
    receipts = {}
    for name, wanted in GUEST_SOURCE_PINS.items():
        content = (ROOT / name).read_bytes()
        assert hashlib.sha256(content).hexdigest() == wanted, ("original uname oracle changed", name)
        receipts[name] = dict(path=str(ROOT / name), bytes=len(content), sha256=wanted)
    assert uname.oracle is uname_oracle
    assert uname.support is support
    assert len(uname.cases()) == 4
    assert [len(uname_oracle.plan(variant)) for variant in ("a", "b")] == [22, 22]
    assert len(uname_oracle.EXPECTED_UTS) == 390
    assert Path(previous105.__file__).read_bytes() == raw and Path(__file__).read_text() == current
    return dict(schema="heptakernel.disk-init-uname-runtime107-guest-observer.v1",
        status="SOURCE_DERIVATION_PASS", original_observer_sha256=PREVIOUS105_SHA256,
        retained_user_entry_observer=inherited, complete_early_observer_body_unchanged=True,
        complete_memory_and_entry_function_inverses=True, changed_existing_globals=["PROVIDER_SCHEMA", "BINDING_SCHEMA"],
        explicit_native_inventory=[105, 107], retained_global_dependencies=dependencies,
        retained_function_sha256=bodies, original_uname_oracle_sources=receipts,
        original_uname_oracle_functions_replaced=False, original_guest_programs_changed=False,
        original_module_globals_modified=False, guest_dump_bytes_modified=False,
        new_native_subject_calls=0, new_guest_executions=0, full_linux_acceptance="HOLD")


def unconnected_cases():
    return [dict(name=board + "-unconnected-original", board=board, variant="a", kind="unconnected-original",
                 ram_mib=64, block_size=1024, module_bytes=0) for board in ("pc", "q35")]


def original_functions():
    return tuple(getattr(uname, name) for name in (
        "memory_reader", "predictions", "frame_dumper", "observe", "old_bridge_observation",
        "run_owned_case", "cases", "main")) + (uname_oracle.plan, uname_oracle.expected, uname_oracle.user_program)


if __name__ == "__main__":
    print(json.dumps(source_binding(), sort_keys=True))
