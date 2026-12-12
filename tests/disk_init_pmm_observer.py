# SPDX-License-Identifier: GPL-2.0-only
"""Independent PMM observations derived from actual Multiboot loader bytes."""
from __future__ import annotations
import hashlib
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native PMM observation requires Python assertions')
import test_disk_init_pmm_reference as reference
import test_disk_init_user_memory_claim_reference as claim_reference

LOW,HIGH,PAGE=0xc01000,0x4000000,4096
BOOT_BYTES,WORK_BYTES,METADATA_BYTES=16384,12288,4096
FIXED=((0x3ff000,0x40a000),(0x4ff000,0x501000),(0x7ff000,0xc01000))
U64=(1<<64)-1

def words(*values):return struct.pack('<'+'Q'*len(values),*values)
def sha(data):return hashlib.sha256(data).hexdigest()
def compare(actual,expected,label):
    assert actual==expected,(label,len(actual),len(expected),sha(actual),sha(expected))


def parse_handoff(low,extra,request,boot_work,admitted):
    """Decode actual loader records without using native implementation helpers."""
    assert len(low)==1048576 and len(request)==32
    assert len(boot_work)==BOOT_BYTES and type(admitted) is bool
    compare(boot_work[:32],request,'unchanged actual boot request prefix')
    magic,info,start,end=struct.unpack('<4Q',request)
    assert magic==0x2badb002 and start==0x100000
    assert start<end<=0x3ff000 and end%PAGE==0 and len(extra)==0x3ff000-end
    assert 0x1000<=info and info+116<=0xa0000 and info%4==0
    def read(address,size):
        assert size>0
        if 0x1000<=address and address+size<=0xa0000:return low[address:address+size]
        assert end<=address and address+size<=0x3ff000,('loader immutable windows',address,size)
        return extra[address-end:address-end+size]
    header=read(info,116);flags=struct.unpack_from('<I',header)[0]
    assert flags&64 and not flags&~0x24f
    map_bytes,map_address=struct.unpack_from('<II',header,44)
    assert 0<map_bytes<=3584
    raw_map=read(map_address,map_bytes);rows=[];cursor=0
    while cursor<len(raw_map):
        assert cursor+4<=len(raw_map)
        width=struct.unpack_from('<I',raw_map,cursor)[0]
        assert width in (20,24) and cursor+width+4<=len(raw_map)
        base,length,kind=struct.unpack_from('<QQI',raw_map,cursor+4)
        attributes=struct.unpack_from('<I',raw_map,cursor+24)[0] if width==24 else 1
        assert length>0 and base+length<=U64
        rows.append((base,length,kind,attributes));cursor+=width+4
    assert cursor==len(raw_map) and 1<=len(rows)<=128
    canonical=b''.join(struct.pack('<QQII',*row) for row in rows)
    metadata=[dict(name='info',address=info,bytes=116,sha256=sha(header)),
        dict(name='map',address=map_address,bytes=map_bytes,sha256=sha(raw_map))]
    def string(address,name):
        boundary=0xa0000 if 0x1000<=address<0xa0000 else 0x3ff000
        payload=read(address,min(4096,boundary-address));assert b'\0' in payload
        size=payload.index(0)+1
        metadata.append(dict(name=name,address=address,bytes=size,sha256=sha(payload[:size])))
    for bit,offset,name in ((4,16,'command-line'),(512,64,'bootloader-name')):
        if flags&bit:string(struct.unpack_from('<I',header,offset)[0],name)
    modules=[]
    if flags&8:
        count,table=struct.unpack_from('<II',header,20);assert count<=64
        if count:
            records=read(table,16*count)
            metadata.append(dict(name='module-table',address=table,bytes=len(records),sha256=sha(records)))
            for index in range(count):
                first,last,text,reserved=struct.unpack_from('<4I',records,index*16)
                assert first<last and reserved==0
                modules.append((first,last))
                if text:string(text,'module-string-'+str(index))
    if admitted:
        receipt=words(int.from_bytes(b'HBMI0002','little'),2,len(rows),len(modules),
            info,map_address,map_bytes,flags,start,end,*(value for pair in FIXED for value in pair))
        compare(boot_work[32:160],receipt,'complete boot receipt from actual loader data')
        compare(boot_work[3800:3800+len(canonical)],canonical,'canonical rows equal actual firmware rows')
        reservations=words(0,1048576)+b''.join(words(first,last-first) for first,last in modules)
        compare(boot_work[10016:10016+len(reservations)],reservations,'retained low-memory and module reservations')
        compare(boot_work[11088:11120],request,'retained boot request used by PMM admission')
    else:compare(boot_work[32:160],bytes(128),'unpublished boot receipt before PMM')
    return dict(rows=rows,modules=modules,metadata=metadata,flags=flags,info=info,
        map_address=map_address,map_bytes=map_bytes,kernel_start=start,kernel_end=end,
        canonical_sha256=sha(canonical),boot_work_sha256=sha(boot_work))


def expected_user_memory(loader,symbols):
    """Predict six page addresses without consulting any native claim byte."""
    assert (loader['kernel_start'],loader['kernel_end'])==(symbols['__kernel_start'],symbols['__kernel_end'])
    initial=reference.reference(loader['rows'],loader['modules'],
        kernel_start=symbols['__kernel_start'],kernel_end=symbols['__kernel_end'])
    assert initial['status']==0
    claimed=claim_reference.reference(initial)
    assert claimed['status']==0
    return initial,claimed


def predict_user_pages(low,extra,request,boot_work,symbols):
    loader=parse_handoff(low,extra,request,boot_work,True)
    _,claimed=expected_user_memory(loader,symbols)
    return list(claimed['physical_pages'])


def observe_pmm(get,symbols,low,extra,admitted):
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
        compare(metadata,claimed['metadata'],'complete PMM metadata after independent six-page claim')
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
        initial_free_pages=free,current_free_pages=claimed['free_after'] if admitted else 0,
        used_metadata_bytes=used,allocated_pages=6 if admitted else 0,user_memory_claim=claim,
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
