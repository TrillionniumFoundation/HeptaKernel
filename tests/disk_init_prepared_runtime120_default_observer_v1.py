#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"Generated complete observers; edit the explicit author, not this file."
from __future__ import annotations
import collections
import re
import struct
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
if sys.flags.optimize or not __debug__:raise SystemExit('Prepared default observation requires assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_usercopy_runtime_support as usercopy_original
import disk_init_prepared_runtime120_default_reference_v1 as workload_oracle
from disk_init_runtime_support import *
from disk_init_pmm_observer import BOOT_BYTES,WORK_BYTES,METADATA_BYTES,LOW,HIGH,PAGE,claim_reference,parse_handoff,expected_user_memory
from disk_init_prepared_runtime120_default_observer_helpers_v1 import runtime_expectation,owner_observation,extended_observation,early_observe_paging,observe_heap_frames,observe_dynamic_frames,usercopy_predictions
OBSERVATIONS_AT,OBSERVATION_BYTES=8192,40
MAGIC=lambda name:int.from_bytes(name.encode(),'little')


def observe_pmm(get,symbols,low,extra,admitted,prepared=None):
    """Compare every PMM work/metadata byte at one stable guest boundary."""
    assert type(admitted) is bool
    boot=get('boot_work',BOOT_BYTES)
    loader=parse_handoff(low,extra,get('boot_request',32),boot,admitted)
    assert (loader['kernel_start'],loader['kernel_end'])==(symbols['__kernel_start'],symbols['__kernel_end'])
    roots=[('boot_work',BOOT_BYTES),('pmm_work',WORK_BYTES),
        ('pmm_metadata',METADATA_BYTES),('pmm_init_state',16),
        ('user_memory_work',claim_reference.WORK_BYTES),('user_memory_claim_state',16)]
    assert symbols['user_memory_work']==symbols['paging_request']+64
    assert not {'user_stack','user_page','user_data'}&symbols.keys(),'allocated user memory must not retain static linker backings'
    for index,(name,size) in enumerate(roots):
        base=symbols[name]
        assert symbols['__kernel_start']<=base and base+size<=symbols['__kernel_end'] and base+size<=LOW
        for other,other_size in roots[index+1:]:
            assert base+size<=symbols[other] or symbols[other]+other_size<=base,('disjoint PMM roots',name,other)
    state=get('pmm_init_state',16)
    compare(state,words(int(admitted),0),'PMM invocation and full-u64 status')
    work,metadata=get('pmm_work',WORK_BYTES),get('pmm_metadata',METADATA_BYTES)
    claim_work=get('user_memory_work',claim_reference.WORK_BYTES)
    claim_state=get('user_memory_claim_state',16)
    compare(claim_state,words(int(admitted),0),'user memory claim invocation and full-u64 status')
    if admitted:
        expected,claimed=expected_user_memory(loader,symbols)
        compare(work,expected['work'],'complete PMM packets, staging, receipt and untouched gaps')
        compare(metadata,claimed['metadata'] if prepared is None else prepared['owners'][4096:8192],
            'complete PMM metadata after independent cold claim and prepared lifetime transitions')
        compare(claim_work,claimed['work'],'complete user memory receipt, packets, two metadata stages, gaps and tail')
        compare(work[:128],expected['receipt'],'complete independent PMM receipt')
        regions=[(int(base),int(pages)) for base,pages in expected['regions']]
        used,free=expected['used_metadata_bytes'],expected['free_pages']
        assert 0<used<=METADATA_BYTES and free==sum(pages for _,pages in regions)
        excluded=[(0,LOW),*loader['modules']]
        for base,pages in regions:
            last=base+pages*PAGE
            assert LOW<=base<last<=HIGH and base%PAGE==0
            assert all(last<=first or stop<=base for first,stop in excluded)
        assert all(region['address']+region['bytes']<=LOW for region in loader['metadata'])
    else:
        compare(work,bytes(WORK_BYTES),'all PMM work untouched before memory admission')
        compare(metadata,bytes(METADATA_BYTES),'all PMM metadata untouched before memory admission')
        compare(claim_work,bytes(claim_reference.WORK_BYTES),'all user memory claim work untouched before memory admission')
        regions,used,free,claimed=[],0,0,None
    claim=dict(status='PASS',native_calls=int(admitted),native_status=0,
        physical_pages=claimed['physical_pages'] if admitted else None,
        page_names=list(claim_reference.NAMES),page_bytes=PAGE,
        user_virtual_pages=claimed['user_virtual_pages'] if admitted else [],
        free_before=free,free_after=claimed['free_after'] if admitted else 0,
        arena_indices=claimed['arena_indices'] if admitted else [],
        receipt_hex=claim_work[:256].hex(),receipt_words=list(struct.unpack('<32Q',claim_work[:256])),
        work_sha256=sha(claim_work),state_sha256=sha(claim_state),
        complete_work_bytes_compared=claim_reference.WORK_BYTES,complete_receipt_bytes_compared=256,
        complete_call_state_bytes_compared=16,provider_calls=8 if admitted else 0,
        allocations=6 if admitted else 0,frees=0,
        changed_metadata_offsets=claimed['changed_metadata_offsets'] if admitted else [],
        transitions=claimed['transitions'] if admitted else [],
        expected_page_derived_from_actual_loader_records=True,
        expected_page_derived_from_native_receipt=False,
        six_exact_bitmap_bit_and_arena_count_transitions=True,
        original_pmm_work_unchanged=True,physical_contents_initialized_by_claim=False,
        allocation_retained_at_observed_boundary=admitted)
    return dict(status='PASS',native_calls=int(admitted),native_status=0,allocator_window=[LOW,HIGH],
        actual_firmware_rows=[list(row) for row in loader['rows']],
        actual_modules=[dict(start=first,end=last,bytes=last-first) for first,last in loader['modules']],
        actual_loader_metadata=loader['metadata'],canonical_rows=len(loader['rows']),module_count=len(loader['modules']),
        arena_count=len(regions),arenas=[dict(base=base,pages=pages,end=base+pages*PAGE) for base,pages in regions],
        initial_free_pages=free,current_free_pages=(prepared['owner_state']['free'] if prepared is not None else claimed['free_after']) if admitted else 0,
        used_metadata_bytes=used,allocated_pages=(6+sum(bool(p) for p in prepared['owner_state']['heap']) if prepared is not None else 6) if admitted else 0,user_memory_claim=claim,
        physical_pages=claim['physical_pages'],claim_receipt_hex=claim['receipt_hex'],
        receipt_hex=work[:128].hex(),receipt_words=list(struct.unpack('<16Q',work[:128])),
        work_sha256=sha(work),metadata_sha256=sha(metadata),boot_work_sha256=sha(boot),state_sha256=sha(state),
        complete_work_bytes_compared=WORK_BYTES,complete_metadata_bytes_compared=METADATA_BYTES,
        complete_receipt_bytes_compared=128,complete_call_state_bytes_compared=16,
        packet_derived_from_actual_loader_bytes=True,expected_metadata_derived_from_allocator_output=False,
        exact_native_packet_and_staging_compared=True,module_reservations_present_in_init_packet=bool(admitted),
        modules_intersecting_allocator_window=sum(first<HIGH and LOW<last for first,last in loader['modules']),
        all_available_pages_exclude_retained_roots=True,initialization_suppressed_on_memory_refusal=not admitted,
        six_initial_user_page_allocations_qualified=admitted,
        general_allocator_lifetime_or_page_release_qualified=False,full_linux_acceptance='HOLD')


def page_tables(data,symbols,binding,admitted,*,physical_pages=None,loader_alias_retired=False,anonymous=None):
    assert type(loader_alias_retired) is bool and (admitted or not loader_alias_retired)
    if admitted:
        assert isinstance(physical_pages,(list,tuple)) and len(physical_pages)==6 and len(set(physical_pages))==6
        assert all(type(page) is int and pmm_observer.LOW<=page<pmm_observer.HIGH and page%4096==0 for page in physical_pages)
    else:assert physical_pages is None
    actual=struct.unpack('<3072Q',data);expected=[0]*3072
    names=('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt')
    assert all(symbols[name]==symbols['pml4']+index*4096 for index,name in enumerate(names))
    expected[0]=symbols['pdpt']|7;expected[256]=symbols['pdpt']|3
    expected[512]=symbols['kernel_pd']|7
    for i in range(512):expected[1024+i]=(i<<21)|0x83
    if admitted:
        expected[513]=symbols['user_pd']|7;expected[1027]=symbols['copy_pt']|7
        expected[1536]=symbols['user_first']|NX|7;expected[1537]=symbols['user_second']|NX|7
        expected[2047]=0x7ff000|NX|3;expected[2048]=symbols['user_pt']|7
        if anonymous and anonymous['initialized']:expected[2049]=anonymous['active_table_address']|7
        expected[2560]=physical_pages[1]|5;expected[2562]=physical_pages[0]|NX|7
        for i in range(4):expected[2564+i]=physical_pages[2+i]|NX|7
        if anonymous and anonymous['initialized']:
            for i,pa in enumerate(anonymous['heap_frames']):
                if pa:expected[2568+i]=pa|NX|7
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
            user_regions += [('heap-'+str(i),0x40008000+i*4096,pa,True,False) for i,pa in enumerate(anonymous['heap_frames']) if pa]
    mappings={}
    for name,va,pa,write,execute in user_regions:
        value=translate(va);assert value==dict(virtual=va,physical=pa,user=True,writable=write,executable=execute)
        assert translate(va+4095)==dict(virtual=va+4095,physical=pa+4095,user=True,writable=write,executable=execute)
        mappings[name]=value
    assert len({v['physical'] for v in mappings.values()})==len(mappings)
    assert translate(CODE+4096) is None and translate(STACK+4096) is None
    if admitted:
        assert translate(0x40048000) is None and translate(COPY+8192) is None
        if not anonymous or not anonymous['initialized'] or not anonymous['heap_frames'][0]:
            assert translate(DATA+DATA_BYTES) is None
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
    return dict(all3072_entries_compared=True,only_hardware_access_dirty_bits_masked=True,user_mappings=mappings,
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


def observe_paging(get,symbols,binding,admitted,cpu,*,physical_pages=None,claim_receipt=None,loader_alias_retired=False,anonymous_initialized=None,anonymous_expected=None,prepared=None):
    """Compare retained paging plus explicit heap and shared-owner state."""
    if not loader_alias_retired:
        assert prepared is None
        return early_observe_paging(get,symbols,binding,admitted,cpu,physical_pages=physical_pages,claim_receipt=claim_receipt)
    assert prepared is not None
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
        anonymous=owner_observation(get,symbols,prepared)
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


def observe_runtime(output,built,fixture,machine,kind,module=None):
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
    prepared=runtime_expectation(symbols,fixture,get,low,extra,admitted,positive)
    pmm=observe_pmm(get,symbols,low,extra,admitted,prepared)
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
    wanted=prepared['rows'] if positive else []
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
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=positive,prepared=prepared)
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
    prepared_state=extended_observation(at,get,symbols,prepared,admitted,positive,pmm)
    prepared_state['heap_frames']=observe_heap_frames(machine,prepared)
    if positive:
        last=wanted[-1]
        compare(get('saved',128),last['saved'],'last native saved syscall packet')
        compare(get('adapter_request',16),last['adapter_request'],'last full-u64 return adapter request')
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
        actual_syscalls=len(wanted),completed_returns=len(wanted),persistent_cycles=len(wanted)//22,prepared_state=prepared_state,prepared_calls=len(wanted),
        actual_native_frame_bridge_calls=None,complete_syscall_return_routes_observed=len(wanted),assembly_frame_adapter_calls=0,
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


def observe_anon(output,built,fixture,machine,module=None):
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
    wanted=workload_oracle.expected(fixture,symbols,initial,claimed,'anon');rows=wanted['rows'];last=rows[-1];vm=wanted['vm']
    # The end-empty boundary permits the existing independent six-frame PMM
    # observation to compare all bytes without accepting extra anonymous bits.
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    assert pmm['physical_pages']==claimed['physical_pages']
    compare(get('pmm_metadata',4096),wanted['anonymous']['metadata'],'complete final independent PMM image')
    mapping,paging=observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],
        loader_alias_retired=True,anonymous_initialized=True,anonymous_expected=wanted['anonymous'],prepared=wanted['prepared'])
    anonymous=paging['anonymous_memory']
    assert anonymous['live_pages']==0 and anonymous['generation']==vm.generation
    assert anonymous['published_transitions']==15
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
    compare(get('saved',128),last['saved'],'last complete saved syscall packet')
    compare(get('adapter_request',16),words(1,last['result']),'last full-width return adapter request')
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
        vm_syscalls=sum(row['number'] in (9,11) for row in rows),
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
        intermediate_kernel_roots_observed=False,private_vm_scratch_compared=True,
        memory_admission=handoff,native_pmm=pmm,anonymous=anonymous,physical_mapping=mapping,
        native_user_paging=paging,native_loader_alias_retire=retirement,
        native_user_context=user_context,native_elf_pages=elf_pages,allocated_user_memory=allocated,
        descriptor_tables=descriptors,native_descriptor_activation=activation,
        native_cr3_reload=reload,native_pic_mask=pic,native_timer=timer,native_stop_report=stop,
        modules=module_rows,live_guest_memory_modified=False,full_linux_acceptance='HOLD')
    result['prepared_state']=extended_observation(at,get,symbols,wanted['prepared'],True,True,pmm)
    result['prepared_state']['dynamic_frames']=observe_dynamic_frames(machine,wanted['prepared'])
    result['complete_prepared_owner_bytes_compared']=65600
    support.write_json(output/'observations.json',result);return result


def observe_mprotect(output,built,fixture,machine,module=None):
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
    wanted=workload_oracle.expected(fixture,symbols,initial,claimed,'mprotect');rows=wanted['rows'];last=rows[-1];vm=wanted['vm']
    # The end-empty boundary permits the existing independent six-frame PMM
    # observation to compare all bytes without accepting extra anonymous bits.
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    assert pmm['physical_pages']==claimed['physical_pages']
    compare(get('pmm_metadata',4096),wanted['anonymous']['metadata'],'complete final independent PMM image')
    mapping,paging=observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],
        loader_alias_retired=True,anonymous_initialized=True,anonymous_expected=wanted['anonymous'],prepared=wanted['prepared'])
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
    compare(get('saved',128),last['saved'],'last complete saved syscall packet')
    compare(get('adapter_request',16),words(1,last['result']),'last full-width return adapter request')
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
        intermediate_kernel_roots_observed=False,private_vm_scratch_compared=True,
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
    result['prepared_state']=extended_observation(at,get,symbols,wanted['prepared'],True,True,pmm)
    result['prepared_state']['dynamic_frames']=observe_dynamic_frames(machine,wanted['prepared'])
    result['complete_prepared_owner_bytes_compared']=65600
    support.write_json(output/'observations.json',result);return result


def memory_reader(machine,symbols):
    row=machine['dumps']['kernel-memory'];data=Path(row['file']['path']).read_bytes()
    assert row['address']==symbols['__kernel_start'] and len(data)==row['bytes'] and sha(data)==row['file']['sha256']
    def at(address,size):
        offset=address-row['address'];assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    def get(name,size):return at(symbols[name],size)
    return at,get


def observe_usercopy(output,built,fixture,machine,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    for row in machine['dumps'].values():
        raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    loader,initial,claimed,expected=usercopy_predictions(machine,symbols,fixture)
    memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1]
    compare=support.compare;program=fixture['program']
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True);assert pmm['physical_pages']==claimed['physical_pages']
    mapping,paging=observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],loader_alias_retired=True,
        anonymous_initialized=True,anonymous_expected=expected['anonymous'],prepared=expected['prepared'])
    assert paging['anonymous_memory']['live_pages']==0
    allocated=support.observe_allocated_user_memory(machine,pmm,expected_stack=bytes(memory.initial[support.STACK]),
        expected_code=bytes(memory.initial[support.CODE]),expected_data=memory.data())
    anonymous_records=[]
    for physical,wanted in sorted(vm.contents.items()):
        row=machine['dumps'][f'usercopy-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(4096),'legacy neighbour untouched')
    context=get('system_context',122880)
    compare(context[usercopy_original.PRIVATE_REQUEST:usercopy_original.PRIVATE_REQUEST+136],expected['private_request'],'immutable private request and copied-prefix result')
    compare(context[usercopy_original.PLANNER_REQUEST:usercopy_original.PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[usercopy_original.PLAN:usercopy_original.PLAN+192],expected['prepared']['copy_plan'],'last complete owner-derived copy plan')
    complete_prepared_state=extended_observation(at,get,symbols,expected['prepared'],True,True,pmm)
    compare(get('saved',128),last['saved'],'full original saved syscall registers')
    compare(get('adapter_request',16),words(1,last['result']),'full-width return request')
    compare(get('process_state',32),bytes(32),'original live process ownership')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame owner')
    compare(at(symbols['syscall_top']-160,160),last['frame'],'complete raw return frame')
    diagnostic=[0]*32;diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=11
    diagnostic[4]=diagnostic[5]=len(rows);diagnostic[6]=diagnostic[7]=1;diagnostic[8]=2;diagnostic[9]=1
    diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1;diagnostic[14]=last['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=program['bytes'];diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224;diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime diagnostics')
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu']);support.observe_stop_report(get,False)
    user_context=support.observe_user_context(get,symbols,program,True)
    descriptors=support.observe_descriptors(get,symbols,True);activation=support.observe_activation(get,symbols,machine['cpu'])
    boot=Path(built['executable']['image']['path']).read_bytes();immutable=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable runtime text and readonly data');immutable+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes();snapshot_row=machine['dumps']['snapshot-reservation']
    snapshot=Path(snapshot_row['file']['path']).read_bytes();disk_at=support.IMAGE-snapshot_row['address']
    compare(snapshot[disk_at:disk_at+len(disk)],disk,'complete unchanged disk snapshot')
    if module is not None:
        assert len(loader['modules'])==1
        compare(Path(machine['dumps']['module-0']['file']['path']).read_bytes(),Path(module).read_bytes(),'complete loader module retained')
    else:assert not loader['modules']
    cpu=machine['cpu'];assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    hardware=(output/'hardware.log').read_text()
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',hardware,re.I|re.M),'bounded copies must not enter a page-fault handler'
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],result=r['signed_result'],admitted=r['admitted'],copied=r['copied'],
        segments=r['segments'],registers_hex=r['registers'].hex(),snapshot_hex=r['snapshot'].hex(),copy_window_hash=r['copy_hash'],
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    copied_rows=[r for r in rows if r['copied'] is not None and r['copied']>0]
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        read_write_syscalls=sum(r['number'] in (0,1) for r in rows),native_copied_bytes=sum(r['copied'] for r in copied_rows),
        actual_positive_transfers=len(copied_rows),short_positive_transfers=sum(r['copied']<r['admitted'] for r in copied_rows),
        zero_prefix_refusals=sum(r['copied']==0 for r in rows),two_segment_transfers=sum(len(r['segments'])==2 and bool(r['copied']) for r in rows),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['segments'][1][1]!=r['segments'][0][1]+4096 for r in rows),
        full_page_transfers=sum(r['copied']==4096 for r in rows),errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_return_register_bytes_compared=160*len(rows),exact_intermediate_snapshot_bytes=sum(len(r['snapshot']) for r in rows),
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=4096*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        fault_recovery_qualified=False,positional_usercopy_qualified=False,general_usercopy_or_linux_compatibility_qualified=False,
        native_pmm=pmm,native_user_paging=paging,physical_mapping=mapping,allocated_user_memory=allocated,native_loader_alias_retire=retirement,
        native_user_context=user_context,descriptor_tables=descriptors,native_descriptor_activation=activation,native_timer=timer,full_linux_acceptance='HOLD')
    result['prepared_state']=complete_prepared_state
    result['prepared_state']['dynamic_frames']=observe_dynamic_frames(machine,expected['prepared'])
    result['complete_prepared_owner_bytes_compared']=65600
    support.write_json(output/'observations.json',result);return result
