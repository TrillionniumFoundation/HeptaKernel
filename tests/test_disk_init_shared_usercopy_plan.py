#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the shared HIA interval planner over caller-owned byte arrays.

No physical pages, actual page tables, user pointers or kernel entry are
accessed. A separate interval/set oracle packs all expected output bytes.
The existing pure ownership/coordinator references validate the serialized
input state; their native entries never construct expected results.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,hashlib,json,random,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('User-copy planner qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_anon_coordinator as coordinator
import test_disk_init_anon_ownership as ownership
import test_disk_init_anon_model as policy
import disk_init_shared_usercopy_plan_build_support as support
import test_disk_init_combined_ownership as combined
import test_disk_init_usercopy_plan as legacy
PAGE=4096;U64=(1<<64)-1;NX=1<<63
INITIAL=0x40000000;ANON=0x40200000;OWNER_BYTES=65600
REQUEST_MAGIC=int.from_bytes(b'HKUCQ001','little')
PLAN_MAGIC=int.from_bytes(b'HKUCP002','little')
SEED=2026121641
HEAP=0x40008000;HEAP_END=0x40048000
CONFIG_MAGIC=int.from_bytes(b'HKVMC002','little')
STATE_MAGIC=int.from_bytes(b'HKVMR002','little')
BRK_MAGIC=int.from_bytes(b'HIABRK01','little')
CONFIG_WORDS={0:CONFIG_MAGIC,8:2,184:752,192:8736,200:16928,208:2048,216:24576,224:HEAP,232:HEAP_END,240:5184,248:0}
words,get,put,store=coordinator.words,coordinator.get,coordinator.put,coordinator.store
sha=coordinator.sha

def request(address=INITIAL+4*PAGE,count=PAGE,direction=0):
    return words(REQUEST_MAGIC,1,direction,address,count,0,0,0)

def disjoint(intervals):
    ordered=sorted(intervals)
    return all(left[1]<=right[0] for left,right in zip(ordered,ordered[1:]))

def owner_model(owners):
    """A set/interval oracle for serialized state, never for actual addresses."""
    ctx=owners[:40960];pool=owners[40960:53248];claim=owners[53312:]
    try:
        if any(get(ctx,at)!=value for at,value in CONFIG_WORDS.items()):return None
        legacy_config=bytearray(ctx)
        store(legacy_config,0,coordinator.HEADER_MAGIC,1)
        for at in range(184,256,8):store(legacy_config,at,0)
        if not coordinator.valid_config(legacy_config):return None
        h=struct.unpack_from('<32Q',ctx)
        if (h[16],h[18])!=(h[8]+40960,h[8]+53312):return None
        if not h[2]<=h[8]<h[8]+OWNER_BYTES<=h[3]:return None
        p=struct.unpack_from('<8Q',owners,53248)
        if p[:7]!=(3,h[2],h[3],h[4],0,0,0):return None
        copy=p[7]
        if copy%PAGE or not h[2]<=copy<copy+2*PAGE<=h[3]:return None
        if not disjoint([(h[8],h[8]+OWNER_BYTES),(h[4],h[4]+6*PAGE),(copy,copy+2*PAGE)]):return None
        owned=combined.model(pool,claim,ctx[4096:9280])
        if owned['status']:return None
        ag,hg=owned['mmap_generation'],owned['heap_generation']
        r=struct.unpack_from('<16Q',ctx,256)
        if (r[0],r[1],r[2],r[3],r[12],r[15])!=(STATE_MAGIC,2,ag,(ag-1)&1,ag-1,0):return None
        if (r[4],r[5])!=(get(pool,32),get(pool,40)) or (r[4],r[5])!=(get(claim,32),get(claim,40)):return None
        live=owned['mmap_owner_count'];heap_live=owned['heap_owner_count']
        if (r[6],r[7],r[14])!=(live,owned['free_pages'],heap_live):return None
        epoch=ag+hg-1
        if epoch>U64 or r[13]!=epoch:return None
        if ag==1:
            if (live,r[8],r[9],r[10],r[11])!=(0,0,0,0,0):return None
        else:
            result,kind,first,pages=r[8:12]
            if first>=64 or not 1<=pages<=64-first:return None
            if kind==9:
                if result!=ANON+first*PAGE:return None
            elif kind==10:
                if result not in (0,(-12)&U64):return None
            elif kind!=11 or result:return None
        magic,version,be,minimum,current,limit,start,end=struct.unpack_from('<8Q',ctx,752)
        if (magic,version,minimum,start,end)!=(BRK_MAGIC,1,HEAP,HEAP,HEAP_END):return None
        if not 1<=hg<=be<=U64 or not minimum<=current<=limit<=end:return None
        pages=(current-HEAP+PAGE-1)//PAGE
        if pages!=heap_live:return None
        if hg==1 and current!=HEAP:return None
        if any(bool(pa)!=(i<pages) for i,pa in enumerate(owned['heap_frames'])):return None
        if not coordinator.valid_active(ctx):return None
        return dict(generation=epoch,anonymous_generation=ag,heap_generation=hg,byte_epoch=be,
            current_break=current,initial=owned['initial_frames'],anonymous=owned['mmap_frames'],
            heap=owned['heap_frames'],free=owned['free_pages'],
            table=struct.unpack_from('<512Q',ctx,32768+get(ctx,280)*PAGE))
    except (AssertionError,ValueError,IndexError,struct.error,ownership.Admission):
        return None


def model(q,owners,before):
    def rejected(status):return dict(status=status&U64,signed_status=status,output=before)
    if (len(q),len(owners),len(before))!=(64,OWNER_BYTES,192):return rejected(-22)
    magic,version,direction,address,count,*reserved=struct.unpack('<8Q',q)
    if magic!=REQUEST_MAGIC or version!=1 or direction not in (0,1) or count>PAGE or any(reserved):return rejected(-22)
    state=owner_model(owners)
    if state is None:return rejected(-5)
    segments=[];prefix=0
    if count:
        end=address+count
        if end>U64 or end>0x7ffffffff000 or not (INITIAL<=address<HEAP_END or ANON<=address<ANON+64*PAGE):return rejected(-14)
        while prefix<count:
            current=address+prefix;page=current//PAGE*PAGE;offset=current-page
            if INITIAL<=page<HEAP:
                initial_indices={0:1,2:0,4:2,5:3,6:4,7:5};slot=(page-INITIAL)//PAGE
                if slot not in initial_indices:break
                index=initial_indices[slot];physical=state['initial'][index]
                flags=5 if slot==0 else NX|7;kind=0
            elif HEAP<=page<HEAP_END:
                index=(page-HEAP)//PAGE;physical=state['heap'][index]
                if not physical:break
                flags=NX|7;kind=2
            elif ANON<=page<ANON+64*PAGE:
                index=(page-ANON)//PAGE;physical=state['anonymous'][index]
                if not physical:break
                flags=state['table'][index]&~(physical|0x60);kind=1
            else:break
            if not flags&1 or direction==1 and not flags&2:break
            amount=min(count-prefix,PAGE-offset)
            segments.append((page,physical,offset,amount,prefix,kind,index,physical|flags));prefix+=amount
    assert len(segments)<=2
    result=words(PLAN_MAGIC,2,direction,address,count,prefix,len(segments),state['generation'])
    result+=b''.join(words(*segment) for segment in segments);result+=bytes(192-len(result))
    return dict(status=0,signed_status=0,output=result,prefix=prefix,segments=segments,generation=state['generation'])


def upgrade(owners):
    """Repack a prior model fixture with an empty heap; call no old native code."""
    result=bytearray(owners)
    for at,value in CONFIG_WORDS.items():store(result,at,value)
    store(result,256,STATE_MAGIC,2)
    store(result,360,get(result,272),0,0)
    put(result,8736,ownership.book())
    store(result,752,BRK_MAGIC,1,1,HEAP,HEAP,HEAP_END,HEAP,HEAP_END)
    result=bytes(result);assert owner_model(result) is not None
    return result


def base_fixture(*,pages=128,fragmented=False):
    rows=[(coordinator.LOW+i*16*PAGE,8*PAGE,1,1) for i in range(16)] if fragmented else [(coordinator.LOW,pages*PAGE,1,1)]
    f=coordinator.fixture(rows);ctx=bytearray(f['context'])
    store(ctx,128,get(ctx,64)+40960);store(ctx,144,get(ctx,64)+53312)
    initialized=coordinator.model(f['pool']['work'],f['claim']['work'],bytes(ctx),'init')
    assert initialized['status']==0
    return upgrade(legacy.pack(initialized['context'],f['pool']['work'],f['claim']['work']))


def available(owners):
    pool=ownership.decode_pool(owners[40960:53248])
    state=owner_model(owners);assert state is not None
    return sorted({base+i*PAGE for base,n in pool['regions'] for i in range(n)}-
        set(state['initial'])-set(state['anonymous'])-set(state['heap']))


def repack(owners,*,mmap=None,heap=None,ag=None,hg=None,byte_epoch=None,current=None,
           permissions=None,history=None):
    """Construct complete expected snapshots from sets, without native helpers."""
    old=owner_model(owners);assert old is not None
    heap_changed=heap is not None
    mmap=list(old['anonymous'] if mmap is None else mmap);mmap+=([0]*(64-len(mmap)))
    heap=list(old['heap'] if heap is None else heap);heap+=([0]*(64-len(heap)))
    assert len(mmap)==len(heap)==64
    ag=old['anonymous_generation'] if ag is None else ag
    hg=old['heap_generation'] if hg is None else hg
    byte_epoch=max(old['byte_epoch'],hg) if byte_epoch is None else byte_epoch
    count=sum(bool(pa) for pa in heap)
    if current is None:current=HEAP+count*PAGE if heap_changed else old['current_break']
    assert ag+hg-1<=U64
    ctx=bytearray(owners[:40960]);pool=owners[40960:53248];claim=owners[53312:]
    pristine=ownership.decode_pool(pool)
    metadata=ownership.packed_metadata(pristine['regions'],set(old['initial'])|(set(mmap)-{0})|(set(heap)-{0}))
    put(ctx,4096,metadata+bytes(PAGE-len(metadata)))
    put(ctx,8192,ownership.book(mmap,ag));put(ctx,8736,ownership.book(heap,hg))
    if history is None:
        if ag==1:history=(0,0,0,0)
        elif mmap==old['anonymous'] and ag==old['anonymous_generation']:history=struct.unpack_from('<4Q',owners,320)
        elif any(mmap):history=(ANON,9,0,1)
        else:history=(0,11,0,1)
    live=sum(bool(pa) for pa in mmap)
    store(ctx,256,STATE_MAGIC,2,ag,(ag-1)&1,get(pool,32),get(pool,40),live,
        get(claim,56)-live-count,*history,ag-1,ag+hg-1,count,0)
    store(ctx,752,BRK_MAGIC,1,byte_epoch,HEAP,current,HEAP_END,HEAP,HEAP_END)
    table=[]
    for i,pa in enumerate(mmap):
        flags=(old['table'][i]&0x63) if permissions is None and pa==old['anonymous'][i] else 3
        if permissions is not None:flags=permissions[i]
        table.append(pa|NX|4|flags if pa else 0)
    put(ctx,32768+((ag-1)&1)*PAGE,words(*table)+bytes(PAGE-64*8))
    result=bytes(ctx)+owners[40960:]
    assert owner_model(result) is not None
    return result


def edited(data,offset,value):
    result=bytearray(data);store(result,offset,value);return bytes(result)

class Buffer:
    def __init__(self,data,guard):
        self.data=bytes(data);self.guard=bytes([guard])*32
        whole=self.guard+self.data+self.guard
        self.storage=C.create_string_buffer(whole,len(whole));self.address=C.addressof(self.storage)+32
    def read(self):
        whole=self.storage.raw;assert whole[:32]==whole[-32:]==self.guard
        return whole[32:32+len(self.data)]

class Campaign:
    def __init__(self,built,output,trace):
        self.built=built;self.output=output;self.trace=trace
        self.library=C.CDLL(built['shared_library']['path'])
        self.fn=getattr(self.library,support.EXPORT)
        self.fn.argtypes=[C.c_void_p,C.c_uint64]*3;self.fn.restype=C.c_uint64
        self.counts=collections.Counter();self.returns=collections.Counter();self.names=set()
        self.payloads={};(output/'roots').mkdir()
    def retain(self,raw):
        digest=sha(raw)
        if digest not in self.payloads:
            p=self.output/'roots'/(digest+'.bin');p.write_bytes(raw)
            self.payloads[digest]=support.identity(p)
        assert Path(self.payloads[digest]['path']).read_bytes()==raw
        return self.payloads[digest]
    def check(self,name,q,owners,before=None,*,wanted=None,prefix=None,phase='contract'):
        assert name not in self.names,name;self.names.add(name)
        if before is None:before=ownership.pattern(192,31+len(self.names)%211)
        roots=[bytes(q),bytes(owners),bytes(before)]
        expected=model(*roots)
        if wanted is not None:assert expected['signed_status']==wanted,(name,'oracle status',expected['signed_status'],wanted)
        if prefix is not None:assert expected.get('prefix')==prefix,(name,'oracle prefix',expected.get('prefix'),prefix)
        buffers=[Buffer(value,guard) for value,guard in zip(roots,(0x93,0xa1,0xb7))]
        spans=[(b.address,b.address+len(b.data)) for b in buffers]
        allocated_spans=[(b.address-32,b.address+len(b.data)+32) for b in buffers]
        assert all(b<=c or d<=a for i,(a,b) in enumerate(allocated_spans) for c,d in allocated_spans[i+1:])
        allocated_before=[b.storage.raw for b in buffers]
        canaries_before=[raw[:32]+raw[-32:] for raw in allocated_before]
        canaries_expected=[b.guard*2 for b in buffers]
        assert canaries_before==canaries_expected
        assert [raw[32:-32] for raw in allocated_before]==roots
        actual=self.fn(*[part for b in buffers for part in (b.address,len(b.data))])
        allocated_after=[b.storage.raw for b in buffers]
        canaries_after=[raw[:32]+raw[-32:] for raw in allocated_after]
        assert canaries_after==canaries_before==canaries_expected
        observed=[raw[32:-32] for raw in allocated_after]
        assert actual==expected['status'],(name,'native status',coordinator.signed(actual),expected['signed_status'])
        assert observed[:2]==roots[:2],(name,'readonly input changed')
        if observed[2]!=expected['output']:
            delta=[(i,x,y) for i,(x,y) in enumerate(zip(observed[2],expected['output'])) if x!=y]
            raise AssertionError((name,'complete output',delta[:24]))
        self.counts['native_entry_calls']+=1;self.counts['normal_returns']+=1;self.counts[phase+'_calls']+=1
        self.counts['complete_root_bytes_compared']+=sum(map(len,roots));self.counts['canary_bytes_compared']+=192
        self.counts['precall_canary_bytes_compared']+=192
        self.counts['readonly_input_bytes_compared']+=len(q)+len(owners)
        self.counts['nonoverlapping_allocated_root_checks']+=1
        self.returns[str(expected['signed_status'])]+=1
        if actual:
            assert observed[2]==before;self.counts['full_refusal_preservation_checks']+=1
        else:
            segments=expected['segments'];n=get(q,32);copied=expected['prefix']
            self.counts['successes']+=1;self.counts['segments']+=len(segments)
            self.counts['zero_count_successes']+=int(n==0)
            self.counts['positive_zero_prefix_successes']+=int(n>0 and copied==0)
            self.counts['partial_prefix_successes']+=int(0<copied<n)
            self.counts['complete_prefix_successes']+=int(n>0 and copied==n)
            self.counts['two_segment_successes']+=int(len(segments)==2)
            self.counts['expected_pte_ad_cleared_checks']+=len(segments)
            assert not any(segment[-1]&0x60 for segment in segments)
            assert observed[2][64+64*len(segments):]==bytes(128-64*len(segments))
        record=dict(index=self.counts['native_entry_calls'],name=name,phase=phase,
            status=actual,signed_status=expected['signed_status'],
            before=[self.retain(v) for v in roots],after=[self.retain(v) for v in observed],
            expected_output_sha256=sha(expected['output']),prefix=expected.get('prefix'),
            expected_segments=expected.get('segments'),all_canaries_retained=True,
            allocated_roots_nonoverlapping=True,
            allocated_spans=[list(span) for span in allocated_spans],
            payload_spans=[list(span) for span in spans],guard_side_bytes=32,
            canaries_expected=[raw.hex() for raw in canaries_expected],
            canaries_before=[raw.hex() for raw in canaries_before],
            canaries_after=[raw.hex() for raw in canaries_after],
            precall_canary_bytes_compared=192,canary_bytes_compared=192,
            complete_root_bytes_compared=sum(map(len,roots)),readonly_inputs_unchanged=True)
        self.trace.write(json.dumps(record,sort_keys=True)+'\n')
        expected['observed_output']=observed[2]
        return expected
    def loaded_text(self):
        parsed=support.common.object_support.elf(Path(self.built['shared_library']['path']).read_bytes())
        section=parsed['sections']['.text'];symbol=parsed['symbols'][support.EXPORT]
        base=C.cast(self.fn,C.c_void_p).value-symbol['value']+section['address']
        data=C.string_at(base,section['size']);assert data==section['data']
        return dict(bytes=len(data),sha256=sha(data),complete_loaded_text_unchanged=True)

def states():
    return {name:upgrade(value) for name,value in legacy.states().items()}

def normal_cases(c,all_states):
    empty=all_states['empty'];dense=all_states['dense']
    for layout in ('empty','fragmented'):
        owners=all_states[layout]
        for page in range(8):
            for direction in (0,1):
                for offset,count in ((0,PAGE),(1,PAGE),(PAGE-1,2)):
                    c.check(f'initial-{layout}-{page}-{direction}-{offset}',request(INITIAL+page*PAGE+offset,count,direction),owners,wanted=0,phase='initial')
    for name in ('dense','mixed','holes'):
        owners=all_states[name]
        for i in range(64):
            for direction in (0,1):
                c.check(f'anonymous-{name}-{i}-{direction}',request(ANON+i*PAGE+PAGE-31,PAGE,direction),owners,wanted=0,phase='anonymous')
    for direction in (0,1):
        for offset,count in ((0,1),(7,8),(PAGE-1,1),(PAGE-1,2),(31,PAGE),(PAGE-7,8)):
            c.check(f'count-boundary-{direction}-{offset}-{count}',request(ANON+offset,count,direction),dense,wanted=0,prefix=count,phase='boundary')
        c.check(f'anonymous-window-end-{direction}',request(ANON+64*PAGE-7,8,direction),dense,wanted=0,prefix=7,phase='boundary')
        c.check(f'initial-window-end-{direction}',request(INITIAL+8*PAGE-7,8,direction),empty,wanted=0,prefix=7,phase='boundary')
    c.check('code-read-stops-at-hole',request(INITIAL+PAGE-7,8),empty,wanted=0,prefix=7)
    c.check('code-write-first-byte-denied',request(INITIAL+PAGE-7,8,1),empty,wanted=0,prefix=0)
    c.check('hole-followed-by-stack-stays-empty',request(INITIAL+2*PAGE-1,2),empty,wanted=0,prefix=0)
    previous=model(request(ANON+31,PAGE),dense,bytes(192))['output']
    c.check('success-overwrites-previous-plan',request(ANON+PAGE,1),dense,previous,wanted=0,prefix=1)
    c.check('zero-clears-unused-previous-segments',request(U64,0),dense,previous,wanted=0,prefix=0)
    c.check('refusal-retains-previous-plan',request(0,1),dense,previous,wanted=-14)
    # Inactive table and transaction scratch do not describe the active input.
    private=bytearray(dense);inactive=32768+(1-get(dense,280))*PAGE
    private[inactive:inactive+PAGE]=ownership.pattern(PAGE,77)
    private[12288:16928]=ownership.pattern(4640,171)
    c.check('inactive-and-private-scratch-uninterpreted',request(ANON+31,PAGE),bytes(private),wanted=0,prefix=PAGE)
    # Numerical declarations are ordinary data; no host address equivalence.
    moved=bytearray(empty);base=0x220000
    for offset,value in [(64,base),(80,base+32768),(88,base+36864),(128,base+40960),(144,base+53312)]:store(moved,offset,value)
    c.check('alternate-declared-prefix-location',request(),bytes(moved),wanted=0,prefix=PAGE)
    maxgen=bytearray(dense);source=32768+get(dense,280)*PAGE
    maxgen[32768:36864]=dense[source:source+PAGE]
    for offset,value in [(272,U64),(280,0),(352,U64-1),(8208,U64),(360,U64)]:store(maxgen,offset,value)
    c.check('maximum-generation-is-readonly',request(ANON+1,PAGE),bytes(maxgen),wanted=0,prefix=PAGE)

def request_cases(c,all_states):
    owners=all_states['dense'];q=request();bad_owners=edited(owners,0,0)
    original=[q,owners,ownership.pattern(192,113)]
    for index,length in enumerate((64,OWNER_BYTES,192)):
        for size in (0,1,length-1,length+1):
            roots=original.copy();roots[index]=(roots[index]+b'\x37')[:size]
            c.check(f'extent-{index}-{size}',*roots,wanted=-22,phase='shape')
    corruptions=[(0,0),(8,0),(8,2),(16,2),(16,U64),(32,PAGE+1),(32,U64),
                 (40,1),(48,1),(56,1),(56,U64)]
    for i,(offset,value) in enumerate(corruptions):
        for bad,label in ((owners,'valid-owner'),(bad_owners,'invalid-owner')):
            c.check(f'request-{i}-{label}',edited(q,offset,value),bad,wanted=-22,phase='request')
    addresses=[0,1,INITIAL-1,HEAP_END,HEAP_END+PAGE,ANON-1,ANON+64*PAGE,
               0x7ffffffff000,0x7fffffffffff,1<<47,(1<<64)-PAGE,U64]
    for direction in (0,1):
        for address in addresses:
            c.check(f'bad-positive-address-{direction}-{address}',request(address,1,direction),owners,wanted=-14,phase='address')
            c.check(f'zero-ignores-address-{direction}-{address}',request(address,0,direction),owners,wanted=0,prefix=0,phase='zero')
    for address,count in [(0,0),(0,1),(U64,0),(U64,PAGE),(ANON,PAGE)]:
        c.check(f'owner-precedes-address-{address}-{count}',request(address,count),bad_owners,wanted=-5,phase='precedence')

def owner_cases(c,all_states):
    empty=all_states['empty'];dense=all_states['dense'];q=request(ANON,31)
    for index in range(32):
        bad=edited(dense,index*8,get(dense,index*8)^1)
        c.check(f'config-word-{index}',q,bad,wanted=-5,phase='snapshot')
    for index in range(16):
        at=256+8*index
        c.check(f'initial-publication-word-{index}',request(),edited(empty,at,get(empty,at)^1),wanted=-5,phase='snapshot')
    for index in range(8):
        at=53248+8*index
        c.check(f'paging-header-word-{index}',q,edited(dense,at,get(dense,at)^1),wanted=-5,phase='snapshot')
    for value in (get(dense,32),get(dense,64),get(dense,24)-PAGE,0,U64):
        c.check(f'copy-declaration-{value}',q,edited(dense,53304,value),wanted=-5,phase='snapshot')
    for index in range(16):
        at=40960+8*index
        value=0 if index==7 else get(dense,at)^1
        c.check(f'pool-header-{index}',q,edited(dense,at,value),wanted=-5,phase='snapshot')
    c.check('pool-record-count-remains-in-range',q,edited(dense,40960+56,17),wanted=0,prefix=31,phase='snapshot')
    for index in range(32):
        at=53312+8*index
        c.check(f'claim-header-{index}',q,edited(dense,at,get(dense,at)^1),wanted=-5,phase='snapshot')
    for at in (4096,4104,4112,4120,8191,8192,8200,8208,8216,8224,53312+8512):
        if at==8191:
            bad=bytearray(dense);bad[at]^=1;bad=bytes(bad)
        else:bad=edited(dense,at,get(dense,at)^1)
        c.check(f'ownership-byte-{at}',q,bad,wanted=-5,phase='snapshot')
    c.check('anonymous-duplicates-initial-owner',q,edited(dense,8224,get(dense,53312+128)),wanted=-5,phase='snapshot')
    c.check('anonymous-duplicates-other-anonymous',q,edited(dense,8224,get(dense,8232)),wanted=-5,phase='snapshot')
    start=32768+get(dense,280)*PAGE;pte=get(dense,start)
    invalid=[pte&~4,pte&~NX,(pte&~3)|2,pte^PAGE,pte|0x80,pte|0x100,pte|0x200,pte|(1<<52)]
    for i,value in enumerate(invalid):
        c.check(f'owned-table-invalid-{i}',q,edited(dense,start,value),wanted=-5,phase='table')
    for slot in (64,511):
        for bits in (0x20,0x40,7):
            c.check(f'upper-table-{slot}-{bits}',q,edited(dense,start+slot*8,bits),wanted=-5,phase='table')
    for bits in (1,4,0x20,0x40,NX|7):
        c.check(f'unowned-table-{bits}',request(),edited(empty,32768,bits),wanted=-5,phase='table')
    for bits in (0,0x20,0x40,0x60):
        changed=edited(dense,start,(pte&~0x60)|bits)
        c.check(f'authored-ad-{bits}',q,changed,wanted=0,prefix=31,phase='table')

def interval_samples(c,all_states):
    rng=random.Random(SEED);names=tuple(all_states)
    for i in range(96):
        state=names[i%len(names)];initial=i%3==0
        page=rng.randrange(8 if initial else 64);offset=rng.choice((0,1,7,31,2047,4095))
        address=(INITIAL if initial else ANON)+page*PAGE+offset
        count=rng.choice((0,1,2,31,255,4095,4096));direction=rng.randrange(2)
        c.check(f'interval-sample-{i}',request(address,count,direction),all_states[state],wanted=0,phase='sample')

def heap_cases(c,all_states):
    base=base_fixture(pages=134);frames=available(base)
    assert len(frames)==128
    full=repack(base,mmap=frames[:64],heap=frames[64:],ag=2,hg=2)
    assert get(full,312)==0 and get(full,304)==get(full,368)==64
    for slot in range(64):
        for direction in (0,1):
            for offset in (0,PAGE-1):
                prefix=1 if slot==63 and offset==PAGE-1 else PAGE
                c.check(f'heap-full-{slot}-{direction}-{offset}',request(HEAP+slot*PAGE+offset,PAGE,direction),
                    full,wanted=0,prefix=prefix,phase='heap-interval')
    for pages in range(1,65):
        grown=repack(base,heap=frames[:pages],hg=2)
        c.check(f'heap-prefix-size-{pages}',request(HEAP+pages*PAGE-7,8),grown,
            wanted=0,prefix=7,phase='heap-boundary')
        c.check(f'heap-first-unmapped-{pages}',request(HEAP+pages*PAGE-1,2,1),grown,
            wanted=0,prefix=1,phase='heap-boundary')
    partial=repack(base,heap=frames[:1],hg=2,current=HEAP+1)
    for address in (HEAP,HEAP+1,HEAP+PAGE-1):
        c.check(f'heap-final-page-access-{address}',request(address,1,1),partial,
            wanted=0,prefix=1,phase='heap-boundary')
    limited=edited(partial,792,HEAP+1)
    c.check('heap-resource-byte-ceiling-is-not-page-permission',request(HEAP+PAGE-1,1,1),limited,
        wanted=0,prefix=1,phase='heap-boundary')
    for direction in (0,1):
        c.check(f'initial-to-heap-contiguous-{direction}',request(HEAP-7,8,direction),partial,
            wanted=0,prefix=8,phase='heap-boundary')
        c.check(f'heap-window-end-{direction}',request(HEAP_END-7,8,direction),full,
            wanted=0,prefix=7,phase='heap-boundary')
        c.check(f'empty-heap-owned-window-{direction}',request(HEAP,PAGE,direction),base,
            wanted=0,prefix=0,phase='heap-boundary')
    mix=repack(base,mmap=frames[:4],heap=frames[4:8],ag=2,hg=2)
    q=request(HEAP+31,PAGE)
    corruptions=[(752,0),(760,2),(768,0),(768,1),(776,HEAP+1),(784,HEAP-1),
        (784,HEAP_END+1),(792,HEAP),(792,HEAP_END+1),(800,HEAP+PAGE),(808,HEAP_END-PAGE),
        (368,3),(368,5),(312,get(mix,312)+1),(360,get(mix,360)+1),
        (8736,0),(8744,2),(8752,0),(8760,63),(8760,65)]
    for i,(at,value) in enumerate(corruptions):
        c.check(f'heap-admission-word-{i}-{at}',q,edited(mix,at,value),wanted=-5,phase='heap-admission')
    initial_heap=edited(edited(mix,8752,1),360,get(mix,272))
    c.check('heap-generation-one-cannot-own-pages',q,initial_heap,wanted=-5,phase='heap-admission')
    for label,pa in [('retained',get(mix,53440)),('mmap',get(mix,8224)),
                     ('heap-duplicate',get(mix,8776)),('unaligned',frames[4]+1),
                     ('below-window',coordinator.LOW-PAGE),('exclusive-end',coordinator.HIGH)]:
        c.check('heap-frame-'+label,q,edited(mix,8768,pa),wanted=-5,phase='heap-ownership')
    for first,last in ((0,63),(1,62),(3,61)):
        gap=bytearray(mix);pa=get(gap,8768+first*8)
        store(gap,8768+first*8,0);store(gap,8768+last*8,pa)
        c.check(f'heap-prefix-gap-{first}-{last}',q,bytes(gap),wanted=-5,phase='heap-ownership')
    pristine=ownership.decode_pool(mix[40960:53248]);state=owner_model(mix)
    claimed=set(state['initial'])|(set(state['anonymous'])-{0})|(set(state['heap'])-{0})
    for label,occupied in [('missing-heap',claimed-{frames[4]}),('missing-mmap',claimed-{frames[0]}),
                          ('same-count-wrong-owner',(claimed-{frames[4]})|{frames[9]})]:
        bad=bytearray(mix);metadata=ownership.packed_metadata(pristine['regions'],occupied)
        put(bad,4096,metadata+bytes(PAGE-len(metadata)))
        c.check('combined-bitmap-'+label,q,bytes(bad),wanted=-5,phase='heap-ownership')
    bad=bytearray(mix);bad[8191]^=1
    c.check('combined-metadata-zero-tail',q,bytes(bad),wanted=-5,phase='heap-ownership')
    scratch=bytearray(mix);put(scratch,20480,ownership.pattern(PAGE,113))
    c.check('heap-planner-does-not-observe-external-pt0',q,bytes(scratch),
        wanted=0,prefix=PAGE,phase='heap-scope')
    # The 128-page original pool has only 122 dynamic frames after six claims.
    narrow=base_fixture(pages=128);physical=available(narrow);assert len(physical)==122
    filled=repack(narrow,mmap=physical[:64],heap=physical[64:],ag=2,hg=2)
    c.check('unchanged-pool-122-dynamic-owners',request(HEAP,1),filled,
        wanted=0,prefix=1,phase='heap-capacity')
    outside=coordinator.LOW+128*PAGE
    bad=bytearray(filled);store(bad,8768+58*8,outside)
    store(bad,368,59);store(bad,784,HEAP+59*PAGE)
    c.check('logical-slots-do-not-create-physical-capacity',request(HEAP,1),bytes(bad),
        wanted=-5,phase='heap-capacity')
    c.counts['physical_capacity_boundary_pairs']+=1


def epoch_cases(c,all_states):
    base=base_fixture();frames=available(base)
    boundaries=[
        ('anonymous-max',repack(base,mmap=frames[:1],ag=U64)),
        ('heap-max',repack(base,heap=frames[:1],hg=U64,byte_epoch=U64)),
        ('anonymous-near-max',repack(base,mmap=frames[:1],heap=frames[1:2],ag=U64-1,hg=2)),
        ('heap-near-max',repack(base,mmap=frames[:1],heap=frames[1:2],ag=2,hg=U64-1,byte_epoch=U64-1))]
    for label,state in boundaries:
        assert get(state,360)==U64 and owner_model(state) is not None
        for direction in (0,1):
            for address in (INITIAL+4*PAGE,ANON,HEAP):
                for count in (0,1,PAGE):
                    seen=c.check(f'epoch-readable-{label}-{direction}-{address}-{count}',
                        request(address,count,direction),state,wanted=0,phase='epoch-readable')
                    assert get(seen['observed_output'],56)==U64
        c.counts['maximum_epoch_readable_snapshots']+=1
    for hg in (2,3,U64):
        bad=bytearray(boundaries[0][1]);store(bad,8752,hg);store(bad,768,hg)
        store(bad,360,(U64+hg-1)&U64)
        c.check(f'epoch-overflow-anonymous-max-{hg}',request(),bytes(bad),
            wanted=-5,phase='epoch-overflow')
    for ag in (2,3,U64):
        bad=bytearray(boundaries[1][1]);store(bad,272,ag);store(bad,8208,ag)
        store(bad,280,(ag-1)&1);store(bad,352,ag-1);store(bad,320,0,11,0,1)
        store(bad,360,(ag+U64-1)&U64)
        c.check(f'epoch-overflow-heap-max-{ag}',request(),bytes(bad),
            wanted=-5,phase='epoch-overflow')
    for ag,hg in ((2,2),(3,2),(4,4),(7,6)):
        valid=repack(base,mmap=frames[:2],heap=frames[2:3],ag=ag,hg=hg)
        assert get(valid,280)==((ag-1)&1)
        c.check(f'epoch-independent-anonymous-parity-{ag}-{hg}',request(ANON+31,PAGE),valid,
            wanted=0,prefix=PAGE,phase='epoch-parity')
        wrong=edited(valid,280,1-get(valid,280))
        c.check(f'epoch-wrong-anonymous-parity-{ag}-{hg}',request(ANON,1),wrong,
            wanted=-5,phase='epoch-parity')
        for value in (0,get(valid,360)-1,get(valid,360)+1):
            c.check(f'epoch-publication-disagreement-{ag}-{hg}-{value}',request(),edited(valid,360,value),
                wanted=-5,phase='epoch-binding')
    first=repack(base,mmap=frames[:1],heap=frames[1:2],ag=2,hg=2)
    grown=repack(first,heap=frames[1:3],hg=3,byte_epoch=3)
    q=request(ANON+31,32)
    before=c.check('heap-only-epoch-plan-before',q,first,wanted=0,prefix=32,phase='epoch-stale')
    after=c.check('heap-only-epoch-plan-after',q,grown,wanted=0,prefix=32,phase='epoch-stale')
    a,b=before['observed_output'],after['observed_output']
    assert a[:56]==b[:56] and a[64:]==b[64:] and get(a,56)+1==get(b,56)
    assert get(first,272)==get(grown,272) and get(first,280)==get(grown,280)
    c.counts['heap_only_global_epoch_plan_changes']+=1
    shrunk=repack(first,heap=[],hg=3,byte_epoch=3)
    reused=repack(shrunk,heap=frames[1:2],hg=4,byte_epoch=4)
    q=request(HEAP+7,31,1)
    before=c.check('same-heap-frame-plan-before',q,first,wanted=0,prefix=31,phase='epoch-stale')
    c.check('released-heap-frame-plan',q,shrunk,wanted=0,prefix=0,phase='epoch-stale')
    after=c.check('same-heap-frame-plan-reissued',q,reused,wanted=0,prefix=31,phase='epoch-stale')
    a,b=before['observed_output'],after['observed_output']
    assert a[:56]==b[:56] and a[64:]==b[64:] and get(a,56)+2==get(b,56)
    c.counts['same_address_same_physical_reuse_epoch_changes']+=1
    byte_only=repack(first,current=HEAP+PAGE-1,byte_epoch=3)
    before=c.check('byte-only-plan-before',q,first,wanted=0,prefix=31,phase='epoch-byte-only')
    after=c.check('byte-only-plan-after',q,byte_only,wanted=0,prefix=31,phase='epoch-byte-only')
    assert before['observed_output']==after['observed_output']
    assert get(first,768)+1==get(byte_only,768) and get(first,360)==get(byte_only,360)
    c.counts['byte_only_changes_preserve_mapping_plan_identity']+=1
    exhausted_bytes=repack(first,byte_epoch=U64)
    c.check('maximum-byte-state-epoch-remains-readable',q,exhausted_bytes,
        wanted=0,prefix=31,phase='epoch-readable')
    legacy_owners=legacy.fixture()
    c.check('version-one-owner-envelope-refused',request(),legacy_owners,
        wanted=-5,phase='version')
    legacy_plan=legacy.model(request(),legacy_owners,bytes(192))['output']
    assert get(legacy_plan,0)==int.from_bytes(b'HKUCP001','little') and get(legacy_plan,8)==1
    rewritten=c.check('version-one-output-replaced-with-v2',request(),first,legacy_plan,
        wanted=0,prefix=PAGE,phase='version')
    assert get(rewritten['observed_output'],0)==PLAN_MAGIC and get(rewritten['observed_output'],8)==2
    assert get(rewritten['observed_output'],56)==get(first,360)!=get(first,272)
    c.counts['legacy_output_replaced_with_global_epoch_plan']+=1


def joint_lifetimes(c):
    """Serialized lifetime fixtures; no allocator, publication, or guest executes."""
    state=base_fixture(fragmented=True)
    released_anonymous=set()
    def observe(label,snapshot,previous=None,mapping=False,heap_only=False):
        now=owner_model(snapshot);assert now is not None
        if previous is not None:
            prior=owner_model(previous);assert prior is not None
            assert now['generation']==prior['generation']+int(mapping)
            if heap_only:
                assert now['anonymous_generation']==prior['anonymous_generation']
                assert get(snapshot,280)==get(previous,280)
        heap_count=sum(bool(pa) for pa in now['heap'])
        samples=[request(INITIAL+4*PAGE,PAGE),request(ANON+31,PAGE,1),
            request(HEAP+31,PAGE),request(HEAP+max(0,heap_count-1)*PAGE+PAGE-7,8,1)]
        for index,q in enumerate(samples):
            actual=c.check(f'joint-{label}-{index}',q,snapshot,wanted=0,phase='joint-lifetime')
            assert get(actual['observed_output'],56)==now['generation']
        c.counts['joint_lifetime_snapshots']+=1
    observe('initial',state)
    for cycle in range(8):
        previous=state;old=owner_model(state)
        target=3+cycle%5
        heap=[pa for pa in old['heap'] if pa]
        free=available(state)
        preferred=sorted(released_anonymous.intersection(free))
        ordered=preferred+[pa for pa in free if pa not in released_anonymous]
        added=ordered[:target-len(heap)];heap+=added
        assert len(heap)==target
        reused=set(added).intersection(released_anonymous)
        c.counts['heap_reuses_released_anonymous_frames']+=len(reused)
        state=repack(state,heap=heap,hg=old['heap_generation']+1,
            byte_epoch=old['byte_epoch']+1)
        observe(f'{cycle}-heap-grow',state,previous,mapping=True,heap_only=True)

        previous=state;old=owner_model(state);mmap=list(old['anonymous'])
        first=cycle*3
        assert not any(mmap[first:first+3])
        allocated=available(state)[:3];mmap[first:first+3]=allocated
        state=repack(state,mmap=mmap,ag=old['anonymous_generation']+1,
            history=(ANON+first*PAGE,9,first,3))
        observe(f'{cycle}-anonymous-map',state,previous,mapping=True)

        previous=state;old=owner_model(state)
        state=repack(state,current=HEAP+target*PAGE-1,byte_epoch=old['byte_epoch']+1)
        observe(f'{cycle}-byte-only',state,previous,mapping=False,heap_only=True)

        previous=state;old=owner_model(state);mmap=list(old['anonymous'])
        released_anonymous.add(mmap[first]);mmap[first]=0
        state=repack(state,mmap=mmap,ag=old['anonymous_generation']+1,
            history=(0,11,first,1))
        observe(f'{cycle}-anonymous-release-prefix',state,previous,mapping=True)

        previous=state;old=owner_model(state)
        keep=cycle%3
        state=repack(state,heap=old['heap'][:keep],hg=old['heap_generation']+1,
            byte_epoch=old['byte_epoch']+1)
        observe(f'{cycle}-heap-shrink',state,previous,mapping=True,heap_only=True)

        previous=state;old=owner_model(state);mmap=list(old['anonymous'])
        released_anonymous.update(mmap[first+1:first+3]);mmap[first+1:first+3]=[0,0]
        state=repack(state,mmap=mmap,ag=old['anonymous_generation']+1,
            history=(0,11,first+1,2))
        observe(f'{cycle}-anonymous-release-tail',state,previous,mapping=True)
    assert c.counts['joint_lifetime_snapshots']==49
    assert c.counts['heap_reuses_released_anonymous_frames']>0
    c.counts['joint_lifetime_fixtures']+=1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-shared-usercopy-plan-host-qualification.v2',status='FAIL',output=str(output),
        root_bytes=[64,OWNER_BYTES,192],ordinary_component_only=True,actual_runtime_graph=False,
        physical_memory_access=False,user_bytes_copied=0,guest_boots=0,syscalls_executed=0,
        privileged_host_executions=0,live_page_tables_modified=0,cr3_or_tlb_operations=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        numerical_geometry_does_not_establish_actual_pointer_identity=True,
        scope='Finite ordinary shared-ownership snapshot and interval planning; no physical transfer, PT0 observation or consumer qualification.')
    try:
        if args.build_report:built=support.verify(json.loads(args.build_report.read_bytes()))
        else:
            assert all((args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir))
            built=support.build(output/'native',args)
        report['native_build_report']=support.identity(args.build_report or output/'native/report.json')
        report['native_build']=built
        dependencies=[Path(__file__).resolve(),Path(coordinator.__file__).resolve(),Path(policy.__file__).resolve(),
            Path(ownership.__file__).resolve(),Path(ownership.pmm_reference.__file__).resolve(),Path(ownership.claim_reference.__file__).resolve(),
            Path(combined.__file__).resolve(),Path(legacy.__file__).resolve(),ROOT/'tests/test_pmm_multi_arena.py']
        paths=sorted(set(support.source_paths())|set(legacy.support.source_paths())|set(dependencies))
        sources={str(p.relative_to(ROOT)):support.identity(p) for p in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(row['path']).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        report['source_inputs']=sources;report['python']=support.identity(Path(sys.executable).resolve())
        trace=output/'trace.jsonl.gz'
        with gzip.open(trace,'wt',encoding='utf-8') as stream:
            campaign=Campaign(built,output,stream);first=campaign.loaded_text()
            snapshots=states();normal_cases(campaign,snapshots);request_cases(campaign,snapshots)
            owner_cases(campaign,snapshots);interval_samples(campaign,snapshots)
            heap_cases(campaign,snapshots);epoch_cases(campaign,snapshots);joint_lifetimes(campaign)
            last=campaign.loaded_text();assert first==last
        assert campaign.counts['native_entry_calls']==campaign.counts['normal_returns']==len(campaign.names)
        assert set(campaign.returns)=={'0','-5','-14','-22'}
        assert all(campaign.counts[key]>0 for key in ('partial_prefix_successes','two_segment_successes','positive_zero_prefix_successes','zero_count_successes'))
        assert campaign.counts['maximum_epoch_readable_snapshots']==4
        assert campaign.counts['heap_only_global_epoch_plan_changes']==1
        assert campaign.counts['same_address_same_physical_reuse_epoch_changes']==1
        assert campaign.counts['byte_only_changes_preserve_mapping_plan_identity']==1
        assert campaign.counts['legacy_output_replaced_with_global_epoch_plan']==1
        assert campaign.counts['joint_lifetime_fixtures']==1
        support.verify(built)
        for name,row in sources.items():
            assert support.identity(row['path'])==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in campaign.payloads.values():assert support.identity(row['path'])==row
        assert support.identity(report['python']['path'])==report['python']
        report.update(status='PASS',counts=dict(campaign.counts),native_return_counts=dict(campaign.returns),trace=support.identity(trace),
            unique_root_payloads=list(campaign.payloads.values()),loaded_native_text=last,
            expected_outputs_from_independent_interval_model=True,all_complete_roots_compared=True,
            all_readonly_inputs_and_canaries_retained=True,all_error_outputs_preserved=True,
            all_sources_compilers_objects_and_saved_roots_reread=True,
            authored_table_ad_bits_are_not_hardware_observations=True,
            owner_provider_calls_individually_instrumented=False,
            source_level_concurrent_publication_or_fault_safety_proof_claimed=False,
            actual_heap_pt0_observed=False,privileged_consumer_qualified=False,
            stale_plan_rejection_by_privileged_consumer_qualified=False,
            old_native_planner_entry_calls=0,old_fixtures_repacked_for_v2=True,
            lifecycle_snapshots_authored_by_reference_model=True,
            actual_mapping_publications_executed=0,actual_physical_allocations_executed=0,
            global_epoch_and_heap_only_identity_checks=True,physical_capacity_increased=False,
            equality_checks_performed_by_host_harness_after_native_returns=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],report=str(output/'report.json'),counts=report['counts'],native_return_counts=report['native_return_counts'])))

if __name__=='__main__':main()
