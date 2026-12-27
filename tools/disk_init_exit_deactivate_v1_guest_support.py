#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual terminal-state reader with explicit supervisor-only user mappings.

The original whole terminal observer and full 3,072-entry table specification
are retained below with only an explicit deactivation expectation and receipt.
Raw saved memory is never changed or masked into an old successful fixture.
"""
from pathlib import Path
import ast
import struct


def configure(original_support, original_process):
    global support, process_observer, pmm_observer, anon_observer, expected, words, sha, STAT_BYTES, STAT_OBSERVATIONS_AT
    support,process_observer=original_support,original_process
    pmm_observer,anon_observer=support.pmm_observer,support.anon_observer
    expected,words,sha=process_observer.expected,support.words,support.sha
    STAT_BYTES,STAT_OBSERVATIONS_AT=process_observer.STAT_BYTES,process_observer.STAT_OBSERVATIONS_AT
    for name in ('NX','CODE','STACK','DATA','DATA_BYTES','COPY','CTX','LOADER_ALIAS'):
        globals()[name]=getattr(support,name)
    globals()['compare']=support.compare
    return check_derivations()


def function_source(path,name):
    raw=Path(path).read_text()
    node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name)
    return ast.get_source_segment(raw,node)


def check_derivations():
    old=Path(support.__file__);terminal=Path(process_observer.__file__)
    page=function_source(old,'page_tables')
    assert page.count("expected[0]=symbols['pdpt']|7;")==1
    page=page.replace("expected[0]=symbols['pdpt']|7;","expected[0]=symbols['pdpt']|3;")
    page=page.replace('physical=pa,user=True,','physical=pa,user=False,').replace('physical=pa+4095,user=True,','physical=pa+4095,user=False,')
    page=page.replace('return dict(all3072_entries_compared=True,','return dict(user_access_revoked_in_current_page_tables=True,post_deactivation_cpl3_fault_tests=0,\n        all3072_entries_compared=True,')
    assert function_source(__file__,'page_tables')==page
    assert function_source(__file__,'observe_paging')==function_source(old,'observe_paging')
    observed=function_source(terminal,'observe')
    observed=observed.replace('def observe(output,built,fixture,machine):','def observe_terminal(output,built,fixture,machine):').replace('support.observe_paging(','observe_paging(')
    observed=observed.replace("return dict(status='PASS',actual_syscalls","deactivation=observe_deactivation(get,symbols,machine['cpu'])\n    return dict(exit_deactivation=deactivation,status='PASS',actual_syscalls")
    assert function_source(__file__,'observe_terminal')==observed
    return dict(original_paging_source=str(old),original_terminal_source=str(terminal),
        complete_original_function_derivations_checked=True,saved_physical_memory_rewritten=False,
        old_expected_user_permission_changed_explicitly=True)


def observe_deactivation(get,s,cpu):
    table=struct.unpack('<512Q',get('pml4',4096))
    receipt=struct.unpack('<8Q',get('exit_deactivate_receipt',64))
    assert cpu['cpl']==0 and cpu['cr3']==s['pml4'] and not cpu['rfl']&512
    assert cpu['cr0']&2147549185==2147549185
    assert cpu['cr4']&135328==32 and cpu['efer']&3328==3328
    assert receipt[:3]==(int.from_bytes(b'HKXIT001','little'),1,s['pml4'])
    assert receipt[3]&~32==(s['pdpt']|7) and receipt[4]==receipt[3]&~4
    assert table[0]==receipt[4] and table[256]&~32==(s['pdpt']|3)
    assert all(value==0 for i,value in enumerate(table) if i not in (0,256))
    assert receipt[5:]==(s['process_state'],s['exec_fetch_context'],s['pml4'])
    return dict(status='PASS',receipt_words=list(receipt),actual_current_cr3=cpu['cr3'],
        complete_512_entry_pml4_inventory=True,low_entry_user_bit_cleared=True,
        expected_entry_delta=4,old_owner_claims_retained=True,physical_pages_released=0,
        claims_released=0,active_shared_syscall_stack_retained=True,
        single_bsp_no_active_ap_exclusive_root_access_required=True,
        smp_or_nested_entry_qualified=False,post_deactivation_cpl3_fault_tests=0,
        tlb_permission_effect_observed_by_user_fault=False)


def page_tables(data,symbols,binding,admitted,*,physical_pages=None,loader_alias_retired=False,anonymous=None):
    assert type(loader_alias_retired) is bool and (admitted or not loader_alias_retired)
    if admitted:
        assert isinstance(physical_pages,(list,tuple)) and len(physical_pages)==6 and len(set(physical_pages))==6
        assert all(type(page) is int and pmm_observer.LOW<=page<pmm_observer.HIGH and page%4096==0 for page in physical_pages)
    else:assert physical_pages is None
    actual=struct.unpack('<3072Q',data);expected=[0]*3072
    names=('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt')
    assert all(symbols[name]==symbols['pml4']+index*4096 for index,name in enumerate(names))
    expected[0]=symbols['pdpt']|3;expected[256]=symbols['pdpt']|3
    expected[512]=symbols['kernel_pd']|7
    for i in range(512):expected[1024+i]=(i<<21)|0x83
    if admitted:
        expected[513]=symbols['user_pd']|7;expected[1027]=symbols['copy_pt']|7
        expected[1536]=symbols['user_first']|NX|7;expected[1537]=symbols['user_second']|NX|7
        expected[2047]=0x7ff000|NX|3;expected[2048]=symbols['user_pt']|7
        if anonymous and anonymous['initialized']:expected[2049]=anonymous['active_table_address']|7
        expected[2560]=physical_pages[1]|5;expected[2562]=physical_pages[0]|NX|7
        for i in range(4):expected[2564+i]=physical_pages[2+i]|NX|7
        if not loader_alias_retired:
            for i in range(5):expected[1552+i]=physical_pages[1+i]|NX|3
    # Hardware may set A only in present nonleaves, and A/D in present
    # huge-page or PTE leaves. In particular, no bits of an absent entry are
    # ignored: a blanket ~0x60 would hide writes into unpublished tables.
    masks=[]
    for index,value in enumerate(expected):
        leaf=(1024<=index<1536 and bool(value&128)) or 1536<=index<2048 or 2560<=index<3072
        mask=(0x60 if leaf else 0x20) if value&1 else 0
        masks.append(mask)
        assert actual[index]&~mask==value,('page table entry',index,actual[index],value,mask)
    tables={symbols[name]:actual[i*512:(i+1)*512] for i,name in enumerate(names)}
    if anonymous:tables.update(anonymous['actual_table_words'])
    def translate(address):
        pointer=symbols['pml4'];user=True;write=True;nx=False
        for level,shift in enumerate((39,30,21,12)):
            entry=tables[pointer][(address>>shift)&511]
            if not entry&1:return None
            user=user and bool(entry&4);write=write and bool(entry&2);nx=nx or bool(entry&NX)
            if level==2 and entry&128:
                physical=(entry&0x000fffffffe00000)+(address&0x1fffff);break
            pointer=entry&0x000ffffffffff000
        else:physical=pointer+(address&4095)
        return dict(virtual=address,physical=physical,user=user,writable=write,executable=not nx)
    user_regions=[]
    if admitted:
        user_regions=[('code',CODE,physical_pages[1],False,True),('stack',STACK,physical_pages[0],True,False)]
        user_regions += [('data-'+str(i),DATA+i*4096,physical_pages[2+i],True,False) for i in range(4)]
        user_regions += [('copy',COPY,symbols['user_first'],True,False),('copy-neighbour',COPY+4096,symbols['user_second'],True,False)]
        if anonymous and anonymous['initialized']:
            user_regions += [('anonymous-'+str(i),0x40200000+i*4096,pa,True,False) for i,pa in enumerate(anonymous['book_frames']) if pa]
    mappings={}
    for name,va,pa,write,execute in user_regions:
        value=translate(va);assert value==dict(virtual=va,physical=pa,user=False,writable=write,executable=execute)
        assert translate(va+4095)==dict(virtual=va+4095,physical=pa+4095,user=False,writable=write,executable=execute)
        mappings[name]=value
    assert len({v['physical'] for v in mappings.values()})==len(mappings)
    assert translate(CODE+4096) is None and translate(STACK+4096) is None
    if admitted:
        assert translate(DATA+DATA_BYTES) is None and translate(COPY+8192) is None
    else:
        assert not any(actual[1536:]) and actual[513]==0
        assert translate(CODE) is None and translate(STACK) is None and translate(DATA) is None
        for address in (COPY,COPY+4096):
            assert translate(address)==dict(virtual=address,physical=address,user=False,writable=True,executable=True)
    private_pages=[]
    for region in binding['ownership_reservations']:
        for address in range(region['start'],region['end'],4096):
            value=translate(address);assert value and value['physical']==address and not value['user']
            private_pages.append(value)
    device_endpoints={}
    for name,address in (('first',CTX),('last',CTX+255)):
        value=translate(address)
        assert value and value['physical']==address and not value['user'] and value['writable']
        device_endpoints[name]=value
    loader_mappings=[];high_loader_mappings=[];retired_aliases=[];user_identity=[]
    if admitted:
        for index,physical in enumerate(physical_pages[1:]):
            virtual=LOADER_ALIAS+index*4096
            high_virtual=0xffff800000000000+virtual
            if loader_alias_retired:
                for address in (virtual,virtual+4095,high_virtual,high_virtual+4095):
                    assert translate(address) is None,('retired loader alias still present',address)
                retired_aliases.append(dict(virtual=virtual,high_virtual=high_virtual,physical_owner_retained=physical))
            else:
                mapped=dict(virtual=virtual,physical=physical,user=False,writable=True,executable=False)
                assert translate(virtual)==mapped
                assert translate(virtual+4095)==dict(mapped,virtual=virtual+4095,physical=physical+4095)
                loader_mappings.append(mapped)
                high_mapped=dict(mapped,virtual=high_virtual)
                assert translate(high_virtual)==high_mapped
                assert translate(high_virtual+4095)==dict(high_mapped,virtual=high_virtual+4095,physical=physical+4095)
                high_loader_mappings.append(high_mapped)
        assert translate(LOADER_ALIAS-4096) is None and translate(LOADER_ALIAS+20480) is None
        for physical in physical_pages:
            mapped=dict(virtual=physical,physical=physical,user=False,writable=True,executable=True)
            assert translate(physical)==mapped
            user_identity.append(mapped)
    high=translate(0xffff800000000000+symbols['native_syscall_capture'])
    assert high['physical']==symbols['native_syscall_capture'] and not high['user']
    accessed=[i for i,value in enumerate(actual) if value&0x20]
    dirty=[i for i,value in enumerate(actual) if value&0x40]
    assert all(masks[i]&0x20 for i in accessed) and all(masks[i]==0x60 for i in dirty)
    return dict(user_access_revoked_in_current_page_tables=True,post_deactivation_cpl3_fault_tests=0,
        all3072_entries_compared=True,only_hardware_access_dirty_bits_masked=True,user_mappings=mappings,
        hardware_ad_masks=dict(present_nonleaf=0x20,present_huge_or_pte_leaf=0x60,absent=0),
        observed_accessed_entries=accessed,observed_dirty_leaf_entries=dirty,
        observed_nonleaf_accessed_entries=[i for i in accessed if masks[i]==0x20],
        absent_entry_bits_compared_exactly=True,nonleaf_dirty_bits_rejected=True,
        all_user_tables_unpublished_on_memory_refusal=not admitted,
        private_identity_pages=private_pages,high_capture_alias=high,distinct_user_backings=True,
        device_context_identity_endpoints=device_endpoints,
        device_context_ram_authority_requires_native_admission=True,
        allocated_user_supervisor_identity_aliases=user_identity,supervisor_loader_mappings=loader_mappings,
        high_supervisor_loader_mappings=high_loader_mappings,retired_loader_aliases=retired_aliases,
        loader_aliases_retired=loader_alias_retired,retired_loader_leaf_words=5 if loader_alias_retired else 0,
        loader_alias_supervisor_writable_nonexecutable=bool(admitted and not loader_alias_retired),
        loader_alias_bytes=20480 if admitted and not loader_alias_retired else 0,
        low_and_high_loader_mirrors_absent=loader_alias_retired,
        two_unmapped_user_guard_pages=True,copy_alias_installed_after_admission=bool(admitted),sha256=sha(data))


def observe_paging(get,symbols,binding,admitted,cpu,*,physical_pages=None,claim_receipt=None,loader_alias_retired=False,anonymous_initialized=None,anonymous_expected=None):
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
    request=words(3,symbols['__kernel_start'],symbols['__kernel_end'],symbols['pml4'],
                  0,0,0,symbols['user_first'])+claim_receipt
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
        anonymous=anon_observer.observe(get,symbols,anonymous_initialized,expected=anonymous_expected)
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


def observe_terminal(output,built,fixture,machine):
    symbols=built['physical_binding']['symbols'];start=symbols['__kernel_start']
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    def at(address,size):
        assert start<=address and address+size<=start+len(memory)
        return memory[address-start:address-start+size]
    def get(name,size):return at(symbols[name],size)
    def external(name,address,size):
        row=machine['dumps'][name];content=Path(row['file']['path']).read_bytes()
        offset=address-row['address'];assert 0<=offset and offset+size<=len(content)
        return content[offset:offset+size]
    compare=support.compare;wanted=expected(fixture);returned=wanted['returned']
    program=fixture['program'];image=Path(program['path']).read_bytes()
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff=support.handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    assert handoff['result']==0 and not handoff['modules']
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    diagnostic=[0]*32
    diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=16
    diagnostic[4]=len(returned)+1;diagnostic[5]=len(returned)
    diagnostic[6]=diagnostic[7]=1;diagnostic[8]=2;diagnostic[9]=1
    diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1
    diagnostic[14]=returned[-1]['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=len(image);diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224
    diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[27]=wanted['status'];diagnostic[28]=wanted['number']
    diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete terminal diagnostics')
    compare(get('frame_bridge_context',13712),wanted['context'],'complete process/VFS context')
    compare(get('process_state',32),words(1,wanted['status'],wanted['number'],0),'terminal record')
    compare(at(symbols['syscall_top']-160,160),wanted['frame'],'exit frame has no published return')
    compare(get('user_first',4096),wanted['user'],'complete unchanged exit user copy window')
    compare(get('user_second',4096),bytes(4096),'adjacent copy page unchanged')
    data=bytearray(support.DATA_BYTES);data[:256]=image[4096:4352]
    data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],support.CODE+64,0,program['token'])
    data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
    for row in returned:
        index=row['index'];begin=support.RESULT_OFFSET+index*160
        data[begin:begin+160]=row['registers'];begin=support.HASH_OFFSET+index*8
        data[begin:begin+8]=words(support.page_digest(row['user'],index))
        if row['stat_record'] is not None:
            assert program['full_stat_records_observed']
            begin=STAT_OBSERVATIONS_AT+index*STAT_BYTES
            data[begin:begin+STAT_BYTES]=row['stat_record']
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=returned[-1]['registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET+8]=words(len(returned))
    assert data[support.DONE_OFFSET:support.DONE_OFFSET+8]==bytes(8)
    stack=bytearray(support.expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
    allocated_memory=support.observe_allocated_user_memory(machine,pmm,
        expected_stack=stack,expected_code=image[:4096],expected_data=data)
    compare(get('stack_request',40),words(support.STACK,program['entry'],support.CODE+64,56,2),'native stack request')
    compare(get('stack_receipt',16),words(support.USER_RSP,192),'native stack receipt')
    mapping,paging=observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=True)
    retirement = support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    descriptors=support.observe_descriptors(get,symbols,True)
    activation=support.observe_activation(get,symbols,machine['cpu'])
    reload=support.observe_cr3_reload(get,symbols,True,machine['cpu'])
    pic=support.observe_pic_mask(get,symbols,True,machine)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu'])
    stop_report=support.observe_stop_report(get,False)
    user_context=support.observe_user_context(get,symbols,program,True)
    elf_pages=support.observe_elf_pages(get,program,True)
    boot=Path(built['executable']['image']['path']).read_bytes();parsed=support.elf(boot)
    for segment in parsed['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),
                    boot[segment['offset']:segment['offset']+segment['file_bytes']],
                    'complete immutable runtime text and readonly data')
    disk=Path(fixture['image']).read_bytes()
    compare(external('snapshot-reservation',support.IMAGE,support.IMAGE_BYTES),disk,'retained disk snapshot')
    device=dict(zip(support.disk.block.CONTEXT_FIELDS,
                    struct.unpack('<32Q',external('context-reservation',support.CTX,256))))
    assert device['submissions']==device['completions']==8192
    assert device['phase']==1 and device['queue_pfn']==support.DMA>>12
    assert device['failure_code']==0 and device['last_result']==1
    assert device['request_sector']==8191 and device['device_status']==7
    support.disk.block.dma_expected(external('dma-reservation',support.DMA,0x9000),
        dict(ordinal=8192,operation=1,sector=8191,payload=disk[-512:]),[513]*1024, dma_base=support.DMA)
    cpu=machine['cpu']
    assert machine['stopped_reason']=='process-exited'
    assert cpu['cpl']==0 and cpu['hlt']==1 and not cpu['smm']
    assert cpu['cs']&3==cpu['ss']&3==0 and not cpu['rfl']&0x600
    assert cpu['rsp']==symbols['syscall_top']-224
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0
    assert symbols['process_halt']<=cpu['rip']<=symbols['process_halt']+4
    assert (Path(output)/'debug.log').read_bytes()==b''
    support.write_json(Path(output)/'expected-process.json',dict(
        number=wanted['number'],status=wanted['status'],
        process_record=words(1,wanted['status'],wanted['number'],0).hex(),
        canonical_sha256=sha(wanted['state']),before_cleanup_sha256=sha(wanted['before_cleanup']),
        raw_frame_sha256=sha(wanted['frame']),context_sha256=sha(wanted['context']),
        returns=[dict(index=row['index'],label=row['label'],result=support.host.signed(row['result']),
                      registers_hex=row['registers'].hex(),user_sha256=sha(row['user']),
                      stat_record_hex=row['stat_record'].hex() if row['stat_record'] else None)
                 for row in returned]))
    deactivation=observe_deactivation(get,symbols,machine['cpu'])
    return dict(exit_deactivation=deactivation,status='PASS',actual_syscalls=len(returned)+1,completed_returns=len(returned),
                process_exit_returns=0,exit_status=wanted['status'],terminating_syscall=wanted['number'],
                all_descriptors_and_ofds_closed=True,inode_bytes_and_execution_pin_retained=True,
                complete_frame_context_user_data_stack_compared=True,
                initial_argc_argv0_compared=True,initial_argument_observation_bytes_compared=32,
                native_stack_payload_bytes=192,general_argv_envp_qualified=False,
                fstat_calls=sum(row['fstat'] for row in returned),
                complete_stat_bytes_compared=sum(STAT_BYTES for row in returned if row['stat_record'] is not None),
                fstat_preserved_fd_ofd_inode_and_cursor_state=True,
                full_return_register_bytes_compared=160*len(returned),
                native_terminal_halt_observed=True,device_and_address_space_resources_retained=True,
                page_tables=mapping,native_user_paging=paging,native_loader_alias_retire=retirement,memory_admission=handoff,native_pmm=pmm,
                native_user_memory_claim=pmm['user_memory_claim'],allocated_user_memory=allocated_memory,
                descriptor_tables=descriptors,native_descriptor_activation=activation,native_cr3_reload=reload,
                native_pic_mask=pic,
                native_timer=timer,
                native_stop_report=stop_report,
                native_user_context=user_context,native_elf_pages=elf_pages)
