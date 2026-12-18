#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Input-only byte/set reference for the isolated two-book brk coordinator.

This module never imports the HIA author or reads native observations. A predicted
physical transition is an expectation for a separately executed guest, not an
execution receipt. Host campaigns must stop before a physical transition.
"""
from __future__ import annotations
import hashlib,json,struct
from pathlib import Path
import test_disk_init_anon_ownership as ownership
import test_disk_init_combined_ownership as combined
import test_disk_init_brk_init as initial
import test_disk_init_brk_plan as planner
import test_disk_init_brk_shadow as shadow

ROOT=Path(__file__).resolve().parents[1]
MASK=(1<<64)-1
PAGE=4096;CONTEXT_BYTES=40960;OWNER_BYTES=65600
POOL_AT=40960;CLAIM_AT=53312
HEAP=0x40008000;HEAP_END=0x40048000;ANON=0x40200000
NX=1<<63
CONFIG_WORDS={184:752,192:8736,200:16928,208:2048,216:24576,
              224:HEAP,232:HEAP_END,240:5184,248:0}
RANGES=struct.pack("<4Q",0x40000000,0x40001000,0x40004000,0x40008000)
MAGIC=lambda name:int.from_bytes(name.encode("ascii"),"little")
words=ownership.words
def get(raw,offset):return struct.unpack_from("<Q",raw,offset)[0]
def put(raw,offset,value):raw[offset:offset+len(value)]=value
def store(raw,offset,*values):put(raw,offset,words(*values))
def page_end(address):return (address+PAGE-1)//PAGE*PAGE
def signed(value):return value-(1<<64) if value>>63 else value
def digest(raw):return hashlib.sha256(raw).hexdigest()

def legacy_config(context):
    if len(context)!=CONTEXT_BYTES:return False
    h=struct.unpack_from("<32Q",context)
    fixed={0:MAGIC("HKVMC001"),1:1,2:0x100000,9:CONTEXT_BYTES,12:ANON,13:64,
           14:ownership.LOW,15:ownership.HIGH,17:12288,19:12288,20:4096,21:544,22:4096,
           **{i:0 for i in range(23,32)}}
    if any(h[i]!=v for i,v in fixed.items()):return False
    if not h[2]<h[3]<=0x5df000 or h[3]%PAGE:return False
    if (h[5],h[6],h[7])!=(h[4]+PAGE,h[4]+2*PAGE,h[4]+4*PAGE):return False
    if (h[10],h[11])!=(h[8]+32768,h[8]+36864):return False
    intervals=[(h[4],24576,PAGE),(h[8],CONTEXT_BYTES,PAGE),(h[16],12288,8),(h[18],12288,8)]
    if any(base%align or not h[2]<=base<base+size<=h[3] for base,size,align in intervals):return False
    ordered=sorted((base,base+size) for base,size,_ in intervals)
    return all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:]))

def legacy_state(pool,claim,context):
    row=struct.unpack_from("<16Q",context,256)
    generation,active,used,arenas,live,free,result,kind,first,pages,transitions=row[2:13]
    book_generation=get(context,8208);frames=struct.unpack_from("<64Q",context,8224)
    if (row[0],row[1],row[13],row[14],row[15])!=(MAGIC("HKVMR001"),1,0,0,0):return False
    if not generation or active>1 or generation!=book_generation:return False
    if used!=get(pool,32) or used!=get(claim,32) or arenas!=get(pool,40) or arenas!=get(claim,40):return False
    if live!=sum(bool(x) for x in frames) or live>get(claim,56) or free!=get(claim,56)-live:return False
    if transitions!=generation-1 or active!=((generation-1)&1):return False
    if generation==1:return (live,result,kind,first,pages)==(0,0,0,0,0)
    if not (first<64 and 1<=pages<=64-first):return False
    return ((kind==9 and result==ANON+first*PAGE) or
            (kind==10 and result in (0,(-12)&MASK)) or (kind==11 and result==0))

def active_valid(context):
    frames=struct.unpack_from("<64Q",context,8224)
    active=get(context,280)
    table=struct.unpack_from("<512Q",context,32768+active*PAGE)
    for i,value in enumerate(table):
        expected=(frames[i]|NX|4) if i<64 and frames[i] else 0
        if (value&~0x63 if expected else value)!=expected or value&3==2:return False
    return True

def allocator_transition(metadata,operation,argument=0):
    state=ownership.decode_metadata(metadata);regions=state["regions"];occupied=state["owners"]
    if operation==2:return words(0,state["free"],MASK),metadata,None
    if operation==0:
        index,frame=next((index,base+i*PAGE) for index,(base,count) in enumerate(regions)
                         for i in range(count) if base+i*PAGE not in occupied)
        after=occupied|{frame}
    else:
        assert operation==1 and argument in occupied
        index=next(i for i,(base,count) in enumerate(regions) if base<=argument<base+count*PAGE)
        frame=argument;after=occupied-{frame}
    return words(0,frame,index),ownership.packed_metadata(regions,after),(operation,frame,index)

def original_fixture(*,seed=0,pool_pages=128,anonymous_slots=(),anonymous_generation=1):
    """Construct a complete admitted input, with no claim of executed paging."""
    f=ownership.fixture([(ownership.LOW,pool_pages*PAGE,1,1)],seed=seed)
    slots=list(anonymous_slots)+[0]*(64-len(anonymous_slots))
    assert len(slots)==64 and len({x for x in slots if x})==sum(bool(x) for x in slots)
    assert set(slots)-{0}<=f["available"] and 1<=anonymous_generation<=MASK
    live=sum(bool(x) for x in slots)
    assert (anonymous_generation>1 or live==0)
    ctx=bytearray(ownership.pattern(CONTEXT_BYTES,83+seed))
    header=[MAGIC("HKVMC001"),1,0x100000,0x358000,0x200000,0x201000,0x202000,0x204000,
            0x280000,CONTEXT_BYTES,0x288000,0x289000,ANON,64,ownership.LOW,ownership.HIGH,
            0x28a000,12288,0x28d040,12288,4096,544,4096,*([0]*9)]
    put(ctx,0,words(*header))
    metadata=ownership.packed_metadata(f["regions"],f["initial"]|{x for x in slots if x})
    put(ctx,4096,metadata+bytes(4096-len(metadata)))
    put(ctx,8192,ownership.book(slots,anonymous_generation))
    put(ctx,752,bytes(64));put(ctx,8736,bytes(544));put(ctx,32768,bytes(8192))
    active=(anonymous_generation-1)&1
    for i,frame in enumerate(slots):
        if frame:store(ctx,32768+active*PAGE+8*i,frame|NX|7)
    if anonymous_generation==1:history=[0,0,0,0]
    elif live:
        first=next(i for i,v in enumerate(slots) if v);history=[ANON+first*PAGE,9,first,1]
    else:history=[0,11,0,1]
    put(ctx,256,words(MAGIC("HKVMR001"),1,anonymous_generation,active,
        get(f["pool"]["work"],32),get(f["pool"]["work"],40),live,
        get(f["claim"]["work"],56)-live,*history,anonymous_generation-1,0,0,0))
    owner=bytes(ctx)+f["pool"]["work"]+bytes(64)+f["claim"]["work"]
    assert len(owner)==OWNER_BYTES and legacy_config(ctx)
    assert legacy_state(f["pool"]["work"],f["claim"]["work"],ctx)
    assert active_valid(ctx)
    return dict(owner=owner,ranges=RANGES,ceiling=HEAP_END,fixture=f,
                input_only=True,physical_initialization_executed=False)

def valid_config(context,version):
    if len(context)!=CONTEXT_BYTES:return False
    if version==1:return legacy_config(context)
    if get(context,0)!=MAGIC("HKVMC002") or get(context,8)!=2:return False
    if any(get(context,k)!=v for k,v in CONFIG_WORDS.items()):return False
    legacy=bytearray(context)
    store(legacy,0,MAGIC("HKVMC001"),1);put(legacy,184,bytes(72))
    if not legacy_config(legacy):return False
    base=get(context,64)
    return (get(context,128)==base+POOL_AT and get(context,144)==base+CLAIM_AT
            and base+OWNER_BYTES<=get(context,24))

def valid_state(pool,claim,context):
    """Check semantic owner counts, generations, prefix and retained mmap history."""
    try:
        ag,hg,epoch=get(context,272),get(context,8752),get(context,768)
        al,hl=get(context,304),get(context,368)
        current=get(context,784);claim_free=get(claim,56)
        if not (get(context,256)==MAGIC("HKVMR002") and get(context,264)==2
                and 1<=ag<=MASK and 1<=hg<=MASK and ag+hg-1<=MASK
                and get(context,360)==ag+hg-1 and get(context,376)==0
                and get(context,8208)==ag and get(context,352)==ag-1
                and get(context,280)==((ag-1)&1)
                and get(context,288)==get(pool,32)==get(claim,32)
                and get(context,296)==get(pool,40)==get(claim,40)
                and al<=64 and hl<=64 and al+hl<=claim_free
                and get(context,312)==claim_free-al-hl and hg<=epoch
                and get(context,776)==HEAP and get(context,800)==HEAP
                and get(context,808)==HEAP_END and HEAP<=current<=HEAP_END
                and hl==(page_end(current)-HEAP)//PAGE):
            return False
        if hg==1 and (current!=HEAP or hl!=0):return False
        anon=struct.unpack_from("<64Q",context,8224)
        heap=struct.unpack_from("<64Q",context,8768)
        if sum(bool(v) for v in anon)!=al or any(bool(v)!=(i<hl) for i,v in enumerate(heap)):
            return False
        result,kind,first,pages=struct.unpack_from("<4Q",context,320)
        if ag==1:return (al,result,kind,first,pages)==(0,0,0,0,0)
        if not (first<64 and 1<=pages<=64-first):return False
        return ((kind==9 and result==ANON+first*PAGE) or
                (kind==10 and result in (0,(-12)&MASK)) or (kind==11 and result==0))
    except (struct.error,IndexError,ValueError):return False

def attach(ranges,owner,ceiling,*,lengths=None):
    """Full ordinary attachment including scratch bytes, never a page operation."""
    lengths=(len(ranges),len(owner)) if lengths is None else tuple(lengths)
    after=bytearray(owner)
    def result(value):
        return dict(status=value&MASK,ranges=bytes(ranges),owner=bytes(after),
                    physical_transition=False,zero_frames=[],released_frames=[])
    if lengths!=(32,OWNER_BYTES):return result(-22)
    context=owner[:CONTEXT_BYTES];pool=owner[POOL_AT:POOL_AT+12288];claim=owner[CLAIM_AT:CLAIM_AT+12288]
    try:
        admitted=(valid_config(context,1) and legacy_state(pool,claim,context)
                  and active_valid(context) and not any(owner[752:816])
                  and not any(owner[8736:9280]) and get(owner,128)==get(owner,64)+POOL_AT
                  and get(owner,144)==get(owner,64)+CLAIM_AT
                  and get(owner,64)+OWNER_BYTES<=get(owner,24))
    except (struct.error,IndexError,ValueError,ownership.Admission):admitted=False
    if not admitted:return result(-5)
    put(after,12288,owner[4096:8736]);put(after,16928,ownership.book((),1))
    if combined.model(pool,claim,bytes(after[12288:17472]))["status"]!=0:return result(-5)
    if ranges[:32]!=RANGES or not HEAP<=ceiling<=HEAP_END:return result(-5)
    state=initial.initial_state(ranges[:32],ceiling)
    put(after,976,state);put(after,752,state);put(after,8736,after[16928:17472])
    store(after,0,MAGIC("HKVMC002"),2)
    for at,value in CONFIG_WORDS.items():store(after,at,value)
    store(after,256,MAGIC("HKVMR002"),2)
    store(after,360,get(after,272),0,0)
    return result(0)

def v2_fixture(*,seed=0,pool_pages=128,heap_pages=0,current=None,ceiling=HEAP_END,
               anonymous_slots=(),anonymous_generation=1,heap_generation=None,byte_epoch=None):
    """Independent input fixture for an already admitted state; not prior execution."""
    f=original_fixture(seed=seed,pool_pages=pool_pages,anonymous_slots=anonymous_slots,
                       anonymous_generation=anonymous_generation)
    initial_result=attach(f["ranges"],f["owner"],ceiling)
    assert initial_result["status"]==0
    owner=bytearray(initial_result["owner"])
    available=sorted(f["fixture"]["available"]-{x for x in anonymous_slots if x})
    assert 0<=heap_pages<=64 and heap_pages<=len(available)
    frames=available[:heap_pages]
    hg=(2 if heap_pages else 1) if heap_generation is None else heap_generation
    epoch=max(1,hg) if byte_epoch is None else byte_epoch
    current=(HEAP+heap_pages*PAGE if heap_pages else HEAP) if current is None else current
    assert (page_end(current)-HEAP)//PAGE==heap_pages
    state=words(MAGIC("HIABRK01"),1,epoch,HEAP,current,ceiling,HEAP,HEAP_END)
    assert planner.state_valid(state) and 1<=hg<=epoch and anonymous_generation+hg-1<=MASK
    combined_owner=combined.combined_state(f["fixture"],anonymous_slots,frames,anonymous_generation,hg)
    put(owner,4096,combined_owner);put(owner,752,state)
    store(owner,312,get(owner,CLAIM_AT+56)-len(frames)-sum(bool(v) for v in anonymous_slots))
    store(owner,360,anonymous_generation+hg-1,len(frames),0)
    context=bytes(owner[:CONTEXT_BYTES]);pool=bytes(owner[POOL_AT:POOL_AT+12288]);claim=bytes(owner[CLAIM_AT:CLAIM_AT+12288])
    assert valid_config(context,2) and valid_state(pool,claim,context)
    assert combined.model(pool,claim,context[4096:9280])["status"]==0 and active_valid(context)
    return dict(owner=bytes(owner),pool=pool,claim=claim,context=context,
                fixture=f["fixture"],heap_frames=frames,input_only=True,physical_initialization_executed=False)

def request(context,value,*,operation=0,number=12,ignored=(0,0,0,0,0)):
    assert len(ignored)==5
    out=bytearray(context);put(out,384,words(operation,number,value,*ignored));return bytes(out)

def transition(pool,claim,context,*,lengths=None,allow_physical=False):
    """Predict all bytes from inputs, refusing host use of a physical success path."""
    lengths=(len(pool),len(claim),len(context)) if lengths is None else tuple(lengths)
    out=bytearray(context);zero_frames=[];released=[];allocator=[]
    physical=False
    def result(value):
        return dict(status=value&MASK,pool=bytes(pool),claim=bytes(claim),context=bytes(out),
                    physical_transition=physical,zero_frames=zero_frames,released_frames=released,
                    allocator_operations=allocator,physical_execution_receipt=False)
    if lengths!=(12288,12288,CONTEXT_BYTES):return result(-22)
    if not valid_config(context,2):return result(-5)
    if combined.model(pool,claim,context[4096:9280])["status"]!=0:return result(-5)
    if not valid_state(pool,claim,context) or not active_valid(context):return result(-5)
    if (get(context,384),get(context,392))!=(0,12):return result(-38)
    before_state=context[752:816]
    if not planner.state_valid(before_state):return result(-5)
    plan=planner.encode_plan(before_state,get(context,400));put(out,816,plan)
    values=struct.unpack("<16Q",plan)
    target,old_end,new_end,start,pages=values[4],values[5],values[6],values[7],values[9]
    finished=bytearray(before_state)
    if target!=get(before_state,32):
        store(finished,16,get(before_state,16)+1);store(finished,32,target)
    if pages==0:
        put(out,976,finished);put(out,752,finished);return result(target)
    if get(context,360)==MASK or get(context,8752)==MASK:return result(get(context,784))
    first=(start-HEAP)//PAGE;free=get(context,312);grow=values[3]==2
    if not (values[3] in (2,3) and start>=HEAP and start%PAGE==0 and
            1<=pages<=64 and 0<=first<64 and first+pages<=64 and (not grow or free>=pages)):
        return result(get(context,784))
    if not allow_physical:
        raise AssertionError("host plan would enter real privileged zero/publish")
    physical=True
    put(out,12288,context[4096:9280])
    used=get(context,288)
    def pmm(operation,argument=0):
        store(out,480,operation,argument,0,0)
        reply,metadata,change=allocator_transition(bytes(out[12288:12288+used]),operation,argument)
        put(out,512,reply);put(out,12288,metadata)
        allocator.append(dict(operation=operation,argument=argument,reply=list(struct.unpack("<3Q",reply))))
        return struct.unpack("<3Q",reply)
    assert pmm(2)[1]==free
    if grow:
        for ordinal in range(pages):
            put(out,20480,out[12288:16384])
            status,frame,arena=pmm(0,1);assert status==0
            store(out,672,MAGIC("HKVMZ001"),1,frame,arena,used,ownership.LOW,ownership.HIGH,0)
            zero_frames.append(frame);store(out,9312+ordinal*8,frame)
    else:
        for index in range(first,first+pages):
            frame=get(context,8768+index*8);assert frame
            assert pmm(1,frame)[0]==0;released.append(frame)
    for ordinal in range(pages):
        store(out,16960+(first+ordinal)*8,get(out,9312+ordinal*8) if grow else 0)
    store(out,16944,get(context,8752)+1)
    assert combined.model(pool,claim,bytes(out[12288:17472]))["status"]==0
    after_free=free-pages if grow else free+pages
    assert pmm(2)[1]==after_free
    put(out,976,finished)
    shadow_request=bytes(out[752:944])+bytes(out[8736:9280])+bytes(out[16928:17472])
    assert len(shadow_request)==1280
    put(out,24576,shadow_request)
    expected,reason=shadow.model(shadow_request);assert expected is not None,reason
    put(out,944,expected["reply"])
    active=get(context,280);candidate_at=32768+(1-active)*PAGE
    put(out,candidate_at,expected["shadow"])
    put(out,2048,bytes(1536))
    current_pa,candidate_pa=(get(context,80),get(context,88)) if active==0 else (get(context,88),get(context,80))
    header=words(MAGIC("HKBKP001"),1,values[3],get(context,32),get(context,40),
                 get(context,48),get(context,56),current_pa,candidate_pa,0x100000,
                 get(context,24),HEAP,64,ownership.LOW,ownership.HIGH,get(context,64))
    put(out,2048,header);put(out,2176,out[752:944]);put(out,2368,out[8736:9280])
    put(out,2912,out[16928:17472]);put(out,3456,claim[128:176])
    # An actual guest must independently prove hardware publication before these
    # expected official bytes may be called a successful observed transition.
    put(out,4096,out[12288:17472]);put(out,752,out[976:1040])
    store(out,312,after_free);store(out,368,(new_end-HEAP)//PAGE)
    store(out,360,get(context,360)+1)
    result_row=result(target);result_row["expected_heap_pte_fragment"]=expected["shadow"]
    return result_row

def source_paths():
    paths={Path(__file__).resolve()}
    for module in (ownership,combined,initial,planner,shadow):
        paths.add(Path(module.__file__).resolve())
    return sorted(paths)
