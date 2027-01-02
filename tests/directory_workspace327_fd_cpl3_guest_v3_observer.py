#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent full-byte device publication plus unchanged whole-call model."""
from __future__ import annotations
import copy,struct
from pathlib import Path
import directory_workspace327_fd_cpl3_guest_v2_observer as matrix
import directory_workspace327_fd_cpl3_guest_v2_cases as cases
from virtio_blk_legacy_support import CONTEXT_FIELDS
raw_bytes,word,put,sha=matrix.raw_bytes,matrix.word,matrix.put,matrix.sha
MASK=(1<<64)-1
SNAPSHOT,DMA,CTX=0x4000000,0x5e0000,0x5f0000
DMA_BYTES,CTX_BYTES=36864,256
OWNED={'device_meta':256,'device_request':3104,'device_reply':16,'device_unused':16,
       'device_admission_call':256,'device_calls':2304}

def e820_admit(request):
    raw=raw_bytes(request)
    assert len(raw)>=24
    base,pages,count=struct.unpack_from('<3Q',raw)
    assert 0<pages<=65536 and base%4096==0 and base<1<<52
    assert pages*4096<=(1<<52)-base
    assert 0<count<=128 and len(raw)==24+24*count
    end=base+pages*4096;usable=[]
    for at in range(24,len(raw),24):
        start,size,kind,attr=struct.unpack_from('<QQII',raw,at)
        assert size and size<=MASK-start
        last=start+size
        if not attr&1:continue
        if kind!=1 or attr&2:
            assert last<=base or end<=start,'enabled excluded/nonvolatile memory overlaps snapshot'
        else:usable.append((start,last))
    cursor=base
    for start,last in sorted(usable):
        if last<=cursor:continue
        assert start<=cursor,'RAM admission has a hole'
        cursor=max(cursor,last)
        if cursor>=end:break
    assert cursor>=end,'complete snapshot RAM is not admitted'
    return dict(base=base,pages=pages,end=end,records=count)

def resource_admissions(request,resident_end):
    canonical=raw_bytes(request)
    assert type(resident_end) is int and resident_end%4096==0
    assert 0x100000<resident_end<=0x5de000
    ranges=(('resident',0x100000,resident_end),
      ('original_dma_with_guards',0x5df000,0x5ea000),
      ('original_context_with_guards',0x5ef000,0x5f1000))
    admitted={}
    for name,first,last in ranges:
        projected=bytearray(canonical);put(projected,0,first,(last-first)//4096)
        admitted[name]=e820_admit(projected)
    return admitted

def expected_arguments(size):
    count=size//512
    return ((0x800000,size,0,count,1000000,0),
       (SNAPSHOT,size+(1<<32),0,count,1000000,0),
       (SNAPSHOT,0,0,0,1000000,0),
       (SNAPSHOT,16385*512,0,16385,1000000,0),
       (SNAPSHOT,size,0,count,0,0),
       (SNAPSHOT,size,0,count,1000000+(1<<32),0),
       (SNAPSHOT,size,MASK,count,1000000,0),
       (SNAPSHOT,size+(1<<32)*512,0,count+(1<<32),1000000,0),
       (SNAPSHOT,size,0,count,1000000,0))

def call_record(raw,arguments,symbols,*,expected=None,u32_result=False):
    row=struct.unpack('<32Q',raw_bytes(raw,256))
    assert row[:6]==arguments,'actual native register arguments'
    assert row[7:9]==(1,1),'exact call and return markers'
    assert row[9]==row[10] and row[9]%16==0
    assert symbols['directory_stack_bottom']+4096<=row[9]<=symbols['directory_stack_top']-8
    assert row[11]&0x600==row[12]&0x600==0 and row[11]&2 and row[12]&2
    assert row[13]==row[14]==symbols['images']+28672
    assert row[15:21]==row[21:27] and row[27:]==(0,)*5
    if u32_result:assert row[6]&0xffffffff==expected
    else:assert row[6]==expected,'complete u64 native result'
    return dict(arguments=list(row[:6]),raw_result_u64=row[6],u32_status_contract=u32_result,
       stack_pointer=row[9],flags_before=row[11],flags_after=row[12],cr3=row[13],
       callee_saved=list(row[15:21]),record_sha256=sha(raw))

def completed_device(context,dma,disk):
    context,dma,disk=raw_bytes(context,256),raw_bytes(dma,DMA_BYTES),raw_bytes(disk)
    assert 0<len(disk)<=0x800000 and len(disk)%512==0
    count=len(disk)//512;actual=dict(zip(CONTEXT_FIELDS,struct.unpack('<32Q',context),strict=True))
    assert set(actual)==set(CONTEXT_FIELDS)
    assert 0<=actual['command_before']<=0xffff
    assert 0<=actual['host_features']<=0xffffffff and actual['host_features']&32
    assert 0<=actual['saved_cf8']<=0xffffffff
    assert actual['subsystem_word']>>16==2 and 0<=actual['subsystem_word']<=0xffffffff
    assert 0<=actual['bar0_raw']<=0xffffffff and actual['bar0_raw']&3==1
    io=actual['bar0_raw']&~3
    assert 0x100<=io<=0xffe4
    assert 0<=actual['header_word']<=0xffffffff and (actual['header_word']>>16)&0x7f==0
    assert actual['capability_count']<=48
    assert count<=actual['polls']<=count*1000000
    assert actual['last_isr'] in (0,1)
    used_flags,used_index=struct.unpack_from('<HH',dma,0x5000)
    assert used_flags in (0,1) and used_index==count
    lengths=[]
    expected=bytearray(DMA_BYTES)
    for slot in range(1024):
        head,length=struct.unpack_from('<II',dma,0x5004+slot*8)
        assert head==0
        if slot>=min(count,1024):assert length==0
        lengths.append(length)
        struct.pack_into('<II',expected,0x5004+slot*8,0,length)
    wanted=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,
       io_base=io,command_before=actual['command_before'],command_after=actual['command_before']|5,
       host_features=actual['host_features'],guest_features=32,queue_size=1024,queue_pfn=DMA>>12,
       capacity_sectors=count,avail_idx=count,last_used_idx=count,request_sector=count-1,
       request_op=1,submissions=count,completions=count,polls=actual['polls'],
       last_used_head=0,last_used_len=lengths[(count-1)%1024],last_status_byte=0,last_result=1,
       device_status=7,saved_cf8=actual['saved_cf8'],last_isr=actual['last_isr'],
       pci_identity=0x10011af4,class_revision=0x01000000,
       subsystem_word=actual['subsystem_word'],bar0_raw=actual['bar0_raw'],
       header_word=actual['header_word'],capability_count=actual['capability_count'],failure_code=0)
    assert set(wanted)==set(CONTEXT_FIELDS)
    assert context==struct.pack('<32Q',*(wanted[name] for name in CONTEXT_FIELDS)),'complete device context'
    for slot,address,length,flags,next_ in (
       (0,DMA+0x8000,16,1,1),(1,DMA+0x8200,512,3,2),(2,DMA+0x8400,1,2,0)):
        struct.pack_into('<QIHH',expected,slot*16,address,length,flags,next_)
    struct.pack_into('<HH',expected,0x4000,1,count)
    struct.pack_into('<HH',expected,0x5000,used_flags,count)
    struct.pack_into('<IIQ',expected,0x8000,0,0,count-1)
    expected[0x8200:0x8400]=disk[-512:]
    struct.pack_into('<I',expected,0x8400,0xffffff00)
    assert dma==expected,'complete DMA reservation including untouched tail and ring entries'
    return dict(context=wanted,dma_sha256=sha(dma),device_completed_reads=count,
       complete_dma_bytes=DMA_BYTES,complete_context_bytes=CTX_BYTES,read_payload_bytes=len(disk),
       used_ring_lengths=lengths,device_advisory_fields=['used.flags','used[*].len','last_isr'],
       modeled_driver_entries=1+count+actual['polls'],driver_entries_directly_instrumented=False,
       native_snapshot_success_returns=1,read_only_feature_negotiated=True,
       all_dma_context_bytes_retained_until_exit=True,reset_or_quiesce_claimed=False)

def observe_device(before_memory,initial_memory,final_memory,symbols,disk,*,
       before_snapshot,initial_snapshot,final_snapshot,before_frames,initial_frames,guard_snapshots):
    before,initial,final=(raw_bytes(p,0x768000) for p in (before_memory,initial_memory,final_memory))
    disk=raw_bytes(disk);size=len(disk)
    assert 0<size<=0x800000 and size%512==0
    assert raw_bytes(before_snapshot)==bytes(size),'no filesystem image was preloaded'
    assert raw_bytes(initial_snapshot)==raw_bytes(final_snapshot)==disk,'complete device-produced immutable snapshot'
    assert set(guard_snapshots)=={'before','initial','final'}
    for phase,guards in guard_snapshots.items():
        assert set(guards)=={'prefix','suffix'}
        for name,value in guards.items():
            assert raw_bytes(value,64)==raw_bytes(guard_snapshots['before'][name],64)
    assert set(before_frames)==set(initial_frames) and len(before_frames)==12
    for name in before_frames:assert raw_bytes(before_frames[name],4096)==raw_bytes(initial_frames[name],4096)
    assert symbols['directory_image']==SNAPSHOT and symbols['directory_image_end']==SNAPSHOT+size
    assert symbols['directory_stack_top']-symbols['directory_stack_bottom']==262144
    assert symbols['resident_end']<=0x5de000
    def get(memory,name,n):
        at=symbols[name];assert 0x100000<=at<at+n<=symbols['resident_end']
        return memory[at:at+n]
    for name,n in OWNED.items():
        assert get(before,name,n)==bytes(n),'device control state must initially be zero'
        assert get(initial,name,n)==get(final,name,n),'published device control state changed'
    assert before[DMA:DMA+DMA_BYTES]==bytes(DMA_BYTES)
    assert before[CTX:CTX+CTX_BYTES]==bytes(CTX_BYTES)
    assert initial[DMA:DMA+DMA_BYTES]==final[DMA:DMA+DMA_BYTES]
    assert initial[CTX:CTX+CTX_BYTES]==final[CTX:CTX+CTX_BYTES]
    meta=struct.unpack('<32Q',get(initial,'device_meta',256))
    map_count=word(before,symbols['boot']+6888);length=24+map_count*24
    assert 0<map_count<=128 and length<=3096
    request=bytearray(3104)
    request[:length]=before[symbols['boot']+6872:symbols['boot']+6872+length]
    pages=(size+4095)//4096;put(request,0,SNAPSHOT,pages)
    assert get(initial,'device_request',3104)==request,'exact original canonical map and request tail'
    admission=e820_admit(bytes(request[:length]))
    resources=resource_admissions(bytes(request[:length]),symbols['resident_end'])
    assert before[symbols['boot']+96:symbols['boot']+144]==struct.pack('<6Q',
       0x100000,symbols['resident_end'],0x5df000,0x5ea000,0x5ef000,0x5f1000), 'original native boot reservation receipt'
    assert get(initial,'device_reply',16)==struct.pack('<2Q',0,pages)
    assert get(initial,'device_unused',16)==bytes(16)
    admitted=call_record(get(initial,'device_admission_call',256),
       (symbols['device_request'],length,symbols['device_reply'],16,symbols['device_unused'],16),
       symbols,expected=0,u32_result=True)
    assert meta[:14]==(0x3330445053334448,3,1,SNAPSHOT,size,size//512,1000000,pages,1,
       admitted['raw_result_u64'],9,1,symbols['images']+28672,symbols['images']+28672)
    assert meta[14]&0x600==meta[15]&0x600==0 and meta[14]&2 and meta[15]&2
    assert meta[16:19]==(symbols['resident_end'],map_count,length) and meta[19:]==(0,)*13
    native=[]
    records=get(initial,'device_calls',2304)
    for i,args in enumerate(expected_arguments(size)):
        native.append(call_record(records[256*i:256*(i+1)],args,symbols,expected=0 if i==8 else MASK-21))
    device=completed_device(initial[CTX:CTX+CTX_BYTES],initial[DMA:DMA+DMA_BYTES],disk)
    root=symbols['images']
    ad=matrix.base.table_relation(before[root:root+57344],initial[root:root+57344])
    normalized=bytearray(initial)
    spans=[(symbols['directory_stack_bottom'],symbols['directory_stack_top']),
           (root,root+57344),(DMA,DMA+DMA_BYTES),(CTX,CTX+CTX_BYTES)]
    spans.extend((symbols[name],symbols[name]+n) for name,n in OWNED.items())
    for a,b in spans:
        assert 0<=a<b<=len(before);normalized[a:b]=before[a:b]
    assert normalized==before,'device phase wrote outside exclusively borrowed regions'
    return dict(status='PASS',schema='heptakernel.directory-workspace327-device-publication.v3',
       snapshot_bytes=size,snapshot_sha256=sha(disk),initial_snapshot_zero=True,
       complete_snapshot_immutable_through_directory=True,native_snapshot_returns=9,
       native_e820_returns=1,shape_refusals=8,complete_public_native_returns=10,
       initial_complete_device_owned_bytes=DMA_BYTES+CTX_BYTES,
       forbidden_other_physical_writes=0,allowed_hardware_ad_changes=ad,
       admission=admission,original_resource_admissions=resources,
       original_native_boot_reservation_receipt_checked=True,
       admission_call=admitted,snapshot_calls=native,device=device,
       protected_low_physical_bytes=len(before),
       protected_external_frame_bytes=12*4096,guard_bytes_per_phase=128,
       exclusive_resources_retained_after_success=True,timeout_recovery_qualified=False)

def observe(trace,initial_memory,symbols,image,canonical,binding,*,final_memory,final_frames,device_inputs):
    publication=observe_device(**device_inputs)
    result=matrix.observe(trace,initial_memory,symbols,image,canonical,binding,
       final_memory=final_memory,final_frames=final_frames)
    result=dict(result,schema='heptakernel.directory-workspace327-fd-cpl3-observation.v3',
       device_publication=publication)
    return result

def device_corruption_controls(inputs):
    observe_device(**inputs)
    results=[]
    def rejected(name,field,offset,value):
        changed=dict(inputs);data=bytearray(raw_bytes(changed[field]));data[offset]^=value;changed[field]=bytes(data)
        if field=='initial_memory':
            final=bytearray(raw_bytes(changed['final_memory']));final[offset]^=value;changed['final_memory']=bytes(final)
        if field=='initial_snapshot':changed['final_snapshot']=changed[field]
        try:observe_device(**changed)
        except (AssertionError,ValueError,KeyError):
            results.append(dict(name=name,status='DETECTED',semantic_replay=True,
              outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(name)
    s=inputs['symbols']
    for name,offset,mask in (
       ('publication-before-success',s['device_meta']+88,1),
       ('complete-u64-snapshot-return',s['device_calls']+48+4,1),
       ('complete-u64-snapshot-length',s['device_calls']+8+4,1),
       ('e820-map-byte',s['device_request']+24,1),
       ('e820-request-tail',s['device_request']+3103,1),
       ('e820-reply-pages',s['device_reply']+8,1),
       ('e820-unused-state',s['device_unused'],1),
       ('native-return-marker',s['device_calls']+64,1),
       ('native-callee-preservation',s['device_calls']+168,1),
       ('native-stack-return',s['device_calls']+80,1),
       ('device-context-pending',CTX+8,1),
       ('device-incomplete-count',CTX+128,1),
       ('device-readonly-feature',CTX+56,32),
       ('dma-descriptor-address',DMA,1),
       ('dma-last-payload-byte',DMA+0x83ff,1),
       ('dma-status-byte',DMA+0x8400,1),
       ('dma-available-index',DMA+0x4002,1),
       ('dma-used-head',DMA+0x5004,1),
       ('dma-unborrowed-tail',DMA+DMA_BYTES-1,1),
       ('protected-boot-source-write',s['boot']+1,1)):
        rejected(name,'initial_memory',offset,mask)
    rejected('device-context-reused-during-cpl3','final_memory',CTX+16,1)
    rejected('device-dma-reused-during-cpl3','final_memory',DMA+0x8200,1)
    rejected('preloaded-snapshot','before_snapshot',0,1)
    rejected('device-snapshot-content','initial_snapshot',len(raw_bytes(inputs['initial_snapshot']))//2,1)
    rejected('snapshot-changed-after-publication','final_snapshot',len(raw_bytes(inputs['final_snapshot']))-1,1)
    assert len(results)==25
    return results
