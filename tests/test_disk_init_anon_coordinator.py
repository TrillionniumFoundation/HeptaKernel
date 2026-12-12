#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native anonymous transactions with arithmetic-only terminal doubles.

Real native coordinator, PMM, map, shadow and ownership objects operate on
host-owned buffers. The separately named publish/zero doubles check lengths
and return a chosen status, with no memory access or privileged instructions.
Expected complete roots are independently packed from sets and wire records.
This campaign qualifies no actual page zero, mapping, TLB operation or syscall.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,hashlib,json,random,re,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Anonymous transaction qualification requires assertions')
import test_disk_init_anon_model as policy
import test_disk_init_anon_ownership as ownership
ROOT=Path(__file__).resolve().parents[1]
U64=(1<<64)-1
PAGE,LOW,HIGH,VA=4096,0xc01000,0x4000000,0x40200000
NX=1<<63;CONTEXT_BYTES=40960;SEED=2026121210
HEADER_MAGIC=int.from_bytes(b'HKVMC001','little')
STATE_MAGIC=int.from_bytes(b'HKVMR001','little')
PUB_MAGIC=int.from_bytes(b'HKVMP001','little')
ZERO_MAGIC=int.from_bytes(b'HKVMZ001','little')
words,sha,pattern=ownership.words,ownership.sha,ownership.pattern

def get(data,offset):return struct.unpack_from('<Q',data,offset)[0]
def put(data,offset,payload):data[offset:offset+len(payload)]=payload
def store(data,offset,*values):put(data,offset,words(*values))
def signed(value):return value-(1<<64) if value>>63 else value

def fixture(rows=None,modules=(),*,seed=0):
    f=ownership.fixture(rows,modules,seed=seed)
    ctx=bytearray(pattern(CONTEXT_BYTES,0x53+seed))
    header=[HEADER_MAGIC,1,0x100000,0x358000,0x200000,0x201000,0x202000,0x204000,
            0x280000,CONTEXT_BYTES,0x288000,0x289000,VA,64,LOW,HIGH,
            0x250000,12288,0x260000,12288,4096,544,4096,*([0]*9)]
    assert len(header)==32
    put(ctx,0,words(*header));put(ctx,256,bytes(128))
    put(ctx,4096,f['claim']['metadata']);put(ctx,8192,bytes(544))
    put(ctx,32768,bytes(8192));f['context']=bytes(ctx)
    return f

def valid_config(ctx):
    if len(ctx)!=CONTEXT_BYTES:return False
    h=struct.unpack_from('<32Q',ctx)
    fixed={0:HEADER_MAGIC,1:1,2:0x100000,9:CONTEXT_BYTES,12:VA,13:64,14:LOW,15:HIGH,
           17:12288,19:12288,20:4096,21:544,22:4096,**{i:0 for i in range(23,32)}}
    if any(h[index]!=value for index,value in fixed.items()):return False
    if not h[2]<h[3]<=0x3ff000 or h[3]%PAGE:return False
    if (h[5],h[6],h[7])!=(h[4]+PAGE,h[4]+2*PAGE,h[4]+4*PAGE):return False
    if (h[10],h[11])!=(h[8]+32768,h[8]+36864):return False
    regions=[(h[4],24576,PAGE),(h[8],40960,PAGE),(h[16],12288,8),(h[18],12288,8)]
    for base,size,align in regions:
        if base%align or not h[2]<=base<base+size<=h[3]:return False
    ranges=sorted((base,base+size) for base,size,_ in regions)
    return all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))

def valid_state(pool,claim,ctx):
    r=struct.unpack_from('<16Q',ctx,256)
    generation,active,used,arenas,live,free,result,kind,first,pages,transitions=r[2:13]
    book_generation,frames=policy.decode_book(ctx[8192:8736])
    if (r[0],r[1],r[13],r[14],r[15])!=(STATE_MAGIC,1,0,0,0):return False
    if not generation or active>1 or generation!=book_generation:return False
    if used!=get(pool,32) or used!=get(claim,32) or arenas!=get(pool,40) or arenas!=get(claim,40):return False
    if live!=sum(bool(pa) for pa in frames) or live>get(claim,56) or free!=get(claim,56)-live:return False
    if transitions!=generation-1 or active!=(transitions&1):return False
    if generation==1:return (live,result,kind,first,pages)==(0,0,0,0,0)
    if first>=64 or not 1<=pages<=64-first:return False
    if kind==9:return result==VA+first*PAGE
    if kind==10:return result in (0,(-12)&U64)
    return kind==11 and result==0

def valid_active(ctx):
    _,frames=policy.decode_book(ctx[8192:8736])
    active=get(ctx,280);table=struct.unpack_from('<512Q',ctx,32768+active*PAGE)
    for i,seen in enumerate(table):
        expected=(frames[i]|NX|4) if i<64 and frames[i] else 0
        if (seen&~0x63 if expected else seen)!=expected:return False
        if seen&3==2:return False
    return True

def publish_packet(ctx,operation):
    active=get(ctx,280)
    current,candidate=(get(ctx,80),get(ctx,88)) if active==0 else (get(ctx,88),get(ctx,80))
    return words(PUB_MAGIC,1,operation,get(ctx,32),get(ctx,40),get(ctx,48),get(ctx,56),
                 current,candidate,get(ctx,16),get(ctx,24),VA,64,LOW,HIGH,0)

def allocator_transition(metadata,operation,argument=0):
    """Set allocator independent of the native implementation and replies."""
    state=ownership.decode_metadata(metadata);regions=state['regions'];occupied=state['owners']
    if operation==2:return words(0,state['free'],U64),metadata,None
    if operation==0:
        index,pa=next((index,base+page*PAGE) for index,(base,count) in enumerate(regions)
                      for page in range(count) if base+page*PAGE not in occupied)
        after=occupied|{pa}
    else:
        assert operation==1 and argument in occupied
        index=next(index for index,(base,count) in enumerate(regions) if base<=argument<base+count*PAGE)
        pa=argument;after=occupied-{pa}
    return words(0,pa,index),ownership.packed_metadata(regions,after),(operation,pa,index)

def model(pool,claim,context,entry,*,publish_status=0,zero_status=0):
    """Return exact roots and predicted sequence, not instrumentation counts."""
    ctx=bytearray(context);events=[];publications=allocations=frees=zeros=0
    def result(value):
        value&=U64
        committed=any(event['provider']=='commit' for event in events)
        return dict(status=value,signed_status=signed(value),pool=pool,claim=claim,context=bytes(ctx),
                    predicted_provider_sequence=events,metadata_allocations=allocations,
                    metadata_frees=frees,zero_double_successes=zeros,publication_double_successes=publications,
                    transaction_committed=committed,
                    committed_partial_protect_errno=committed and value==((-12)&U64))
    def own(offset):
        events.append(dict(provider='ownership',offset=offset))
        return ownership.model(pool,claim,bytes(ctx[offset:offset+4640]))['status']==0
    def pmm(operation,argument=0):
        nonlocal allocations,frees
        used=get(ctx,288);store(ctx,480,operation,argument,0,0)
        reply,after,change=allocator_transition(bytes(ctx[12288:12288+used]),operation,argument)
        put(ctx,512,reply);put(ctx,12288,after)
        events.append(dict(provider='pmm',operation=operation,argument=argument,reply=list(struct.unpack('<3Q',reply))))
        allocations+=int(operation==0);frees+=int(operation==1)
        return reply,change
    def publish(operation):
        nonlocal publications
        put(ctx,544,publish_packet(ctx,operation))
        events.append(dict(provider='publish_double',operation=operation,result=publish_status,physical_effects=False))
        publications+=int(publish_status==0)
        return publish_status==0
    if (len(pool),len(claim),len(ctx))!=(12288,12288,CONTEXT_BYTES):return result(-22)
    if not valid_config(ctx):return result(-22)
    if entry=='init':
        if any(ctx[256:384]) or any(ctx[8192:8736]):return result(-16)
        put(ctx,12288,ctx[4096:8192]);put(ctx,16384,policy.book())
        if not own(12288):return result(-5)
        used,arenas,free=get(pool,32),get(pool,40),get(claim,56)
        if not publish(0):return result(-5)
        put(ctx,4096,ctx[12288:16928])
        store(ctx,256,STATE_MAGIC,1,1,0,used,arenas,0,free,0,0,0,0,0,0,0,0)
        return result(0)
    assert entry=='syscall'
    if not own(4096):return result(-5)
    if not valid_state(pool,claim,ctx) or not valid_active(ctx):return result(-5)
    request=bytes(ctx[384:448]);phase,number,address,length,protection,flags,fd,offset=struct.unpack('<8Q',request)
    if phase!=0:return result(-22)
    if number==9:
        if protection!=3 or flags!=0x22:return result(-95)
    elif number==10:
        if protection>3:return result(-95)
    elif number!=11:return result(-38)
    put(ctx,12288,ctx[4096:8736])
    status,reply,unchanged=policy.map_model(request,bytes(ctx[448:480]),bytes(ctx[16384:16928]))
    assert status==0 and unchanged==bytes(ctx[16384:16928])
    put(ctx,448,reply);events.append(dict(provider='map_admission',number=number))
    _,value,first,count=struct.unpack('<4Q',reply)
    partial_protect=number==10 and value==((-12)&U64) and count>0
    if (value>>63 and not partial_protect) or count==0:return result(value)
    generation=get(ctx,272)
    if generation==U64:return result(-75)
    assert 0<=first<64 and 1<=count<=64-first
    before_reply,_=pmm(2);before_free=get(before_reply,8)
    assert before_free==get(ctx,312)
    if number==9:
        if before_free<count:return result(-12)
        for ordinal in range(count):
            put(ctx,20480,ctx[12288:16384])
            reply,change=pmm(0,1);_,pa,arena=struct.unpack('<3Q',reply)
            store(ctx,672,ZERO_MAGIC,1,pa,arena,get(ctx,288),LOW,HIGH,0)
            events.append(dict(provider='zero_double',ordinal=ordinal,physical_page=pa,result=zero_status,physical_effects=False,view_bytes=[64,PAGE,PAGE],logical_used_metadata_bytes=get(ctx,288)))
            if zero_status:return result(-5)
            zeros+=1;store(ctx,9312+ordinal*8,pa)
        after_free=before_free-count;op=1
    elif number==11:
        _,frames=policy.decode_book(bytes(ctx[8192:8736]));released=[pa for pa in frames[first:first+count] if pa]
        for pa in released:pmm(1,pa)
        after_free=before_free+len(released);op=2
    else:
        assert number==10 and value in (0,(-12)&U64)
        after_free=before_free;op={0:5,1:3,2:4,3:4}[protection]
    store(ctx,9280,op,first,count,generation);size=32+8*count if op==1 else 32
    status,reply,book=policy.map_model(bytes(ctx[9280:9280+size]),bytes(ctx[448:480]),bytes(ctx[16384:16928]))
    assert status==0 and reply==words(0,generation+1,first,count)
    put(ctx,448,reply);put(ctx,16384,book)
    events.append(dict(provider='map_transition',operation=op,first=first,pages=count))
    if not own(12288):return result(-5)
    if number==10:
        assert ctx[4096:8192]==ctx[12288:16384]
        assert ctx[8192:8208]==ctx[16384:16400] and ctx[8216:8736]==ctx[16408:16928]
    final_reply,_=pmm(2);assert get(final_reply,8)==after_free
    active=get(ctx,280);current_at=32768+active*PAGE;candidate_at=32768+(1-active)*PAGE
    shadow=policy.shadow_request(op,first,count,bytes(ctx[8192:8736]),book,bytes(ctx[current_at:current_at+PAGE]))
    put(ctx,24576,shadow)
    status,reply,table=policy.shadow_model(shadow,bytes(ctx[736:752]),bytes(ctx[candidate_at:candidate_at+PAGE]))
    changed=count if number==10 else abs(after_free-before_free)
    assert status==0 and get(reply,8)==changed>0
    put(ctx,736,reply);put(ctx,candidate_at,table)
    events.append(dict(provider='shadow',changed_entries=get(reply,8),candidate_index=1-active))
    if not publish(1):return result(-5)
    live=sum(bool(pa) for pa in policy.decode_book(book)[1]);put(ctx,4096,ctx[12288:16928])
    for at,word in ((272,generation+1),(280,1-active),(304,live),(312,after_free),(320,value),
                    (328,number),(336,first),(344,count),(352,generation),(256,STATE_MAGIC)):
        store(ctx,at,word)
    events.append(dict(provider='commit',official_bytes=4640,state_bytes=128))
    return result(value)

class Buffer:
    def __init__(self,data,guard):
        self.size=len(data);self.guard=bytes([guard])*32
        value=self.guard+bytes(data)+self.guard
        self.storage=C.create_string_buffer(value,len(value));self.address=C.addressof(self.storage)+32
    def read(self):
        value=self.storage.raw
        assert value[:32]==value[-32:]==self.guard,'native call changed host canary'
        return value[32:32+self.size]
    def write(self,offset,value):
        assert 0<=offset<=offset+len(value)<=self.size
        C.memmove(self.address+offset,bytes(value),len(value))


class Machine:
    def __init__(self,campaign,pool,claim,context):
        self.campaign=campaign;self.expected=[bytes(pool),bytes(claim),bytes(context)]
        self.buffers=[Buffer(data,guard) for data,guard in zip(self.expected,(0x91,0xa7,0xb3))]
    def input(self,offset,payload):
        data=bytearray(self.expected[2]);put(data,offset,payload)
        self.expected[2]=bytes(data);self.buffers[2].write(offset,payload)
    def invoke(self,name,entry='syscall',variant='success',wanted=None,phase='contract'):
        return self.campaign.check(self,name,entry,variant,wanted,phase)
    def request(self,name,request,variant='success',wanted=None,phase='contract'):
        self.input(384,request)
        return self.invoke(name,variant=variant,wanted=wanted,phase=phase)


class Campaign:
    def __init__(self,host,trace):
        self.libraries={};self.functions={};self.trace=trace
        for name,row in host['variants'].items():
            library=C.CDLL(row['shared_library']['path']);self.libraries[name]=library
            self.functions[name]={}
            for entry,symbol in (('init','native_disk_init_anon_init'),('syscall','native_disk_init_anon_syscall')):
                fn=getattr(library,symbol);fn.argtypes=[C.c_void_p,C.c_uint64]*3;fn.restype=C.c_uint64
                self.functions[name][entry]=fn
        self.counts=collections.Counter();self.results=collections.Counter();self.names=set()
        self.predictions=collections.Counter();self.lifetimes=[]
    def machine(self,fixture):
        return Machine(self,fixture['pool']['work'],fixture['claim']['work'],fixture['context'])
    def check(self,machine,name,entry,variant,wanted,phase):
        assert name not in self.names,name
        self.names.add(name);before=tuple(machine.expected)
        assert tuple(buffer.read() for buffer in machine.buffers)==before
        publish_status=9 if variant=='publish_refusal' else 0
        zero_status=10 if variant=='zero_refusal' else 0
        expected=model(*before,entry,publish_status=publish_status,zero_status=zero_status)
        if wanted is not None:assert expected['signed_status']==wanted,(name,expected['signed_status'],wanted)
        actual=self.functions[variant][entry](*[part for b in machine.buffers for part in (b.address,b.size)])
        after=tuple(buffer.read() for buffer in machine.buffers)
        desired=(expected['pool'],expected['claim'],expected['context'])
        assert actual==expected['status'],(name,'return',hex(actual),hex(expected['status']))
        if after!=desired:
            mismatches=[]
            for root,(seen,wanted_bytes) in enumerate(zip(after,desired)):
                mismatches.extend((root,i,old,new) for i,(old,new) in enumerate(zip(seen,wanted_bytes)) if old!=new)
            raise AssertionError((name,'whole roots',mismatches[:24]))
        machine.expected=list(desired)
        count=sum(map(len,before));self.counts['native_entry_calls']+=1
        self.counts['native_'+entry+'_entry_calls']+=1
        self.counts['complete_root_bytes_compared']+=count;self.counts['canary_bytes_compared']+=192
        self.counts[phase+'_calls']+=1;self.results[str(signed(actual))]+=1
        errno=bool(actual>>63)
        committed=expected['transaction_committed']
        if errno and committed:
            assert expected['committed_partial_protect_errno'] and signed(actual)==-12
            self.counts['committed_partial_protect_errno']+=1
        elif errno:self.counts['uncommitted_errno_returns']+=1
        self.counts['errno_returns' if errno else 'accepted_entry_returns']+=1
        old,new=before[2],after[2]
        if len(old)==len(new)==CONTEXT_BYTES:
            assert old[:256]==new[:256]
            assert committed==(entry=='syscall' and get(old,272)!=get(new,272))
            if errno and not committed:
                assert old[256:384]==new[256:384] and old[4096:8736]==new[4096:8736]
                self.counts['official_preservation_on_uncommitted_errno_checks']+=1
                if get(old,256)==STATE_MAGIC and get(old,280)<=1:
                    active=get(old,280);start=32768+active*PAGE
                    assert old[start:start+PAGE]==new[start:start+PAGE]
                    self.counts['active_table_preservation_on_uncommitted_errno_checks']+=1
            if not errno or committed:
                assert ownership.model(after[0],after[1],new[4096:8736])['status']==0
                assert valid_state(after[0],after[1],new) and valid_active(new)
                if entry=='init':self.counts['accepted_initializations']+=1
                elif committed:self.counts['committed_transactions']+=1
                else:self.counts['accepted_no_publication_calls']+=1
            if committed and get(old,392)==10:
                assert old[4096:8192]==new[4096:8192]
                assert old[8192:8208]==new[8192:8208] and old[8216:8736]==new[8216:8736]
                assert old[304:320]==new[304:320] and get(new,328)==10
                assert get(new,320)==actual and get(new,272)==get(old,272)+1
                assert get(new,280)==1-get(old,280)
                assert not expected['metadata_allocations'] and not expected['metadata_frees']
                assert not expected['zero_double_successes']
                self.counts['protect_owner_and_free_preservation_checks']+=1
        for key in ('metadata_allocations','metadata_frees','zero_double_successes','publication_double_successes'):
            self.predictions[key]+=expected[key]
        record=dict(index=self.counts['native_entry_calls'],name=name,entry=entry,variant=variant,phase=phase,
            result=actual,signed_result=signed(actual),root_lengths=list(map(len,before)),
            before=[data.hex() for data in before],after=[data.hex() for data in after],
            complete_root_bytes_compared=count,all_canaries_retained=True,
            canaries_expected=[(b.guard*2).hex() for b in machine.buffers],
            canaries_observed=[(b.storage.raw[:32]+b.storage.raw[-32:]).hex() for b in machine.buffers],
            predicted_provider_sequence=expected['predicted_provider_sequence'],
            predicted_metadata_allocations=expected['metadata_allocations'],predicted_metadata_frees=expected['metadata_frees'],
            transaction_committed=committed,
            committed_partial_protect_errno=expected['committed_partial_protect_errno'],
            actual_privileged_calls=0,physical_pages_allocated=0,physical_pages_freed=0)
        self.trace.write(json.dumps(record,sort_keys=True,separators=(',',':'))+'\n')
        return expected


def changed(inputs,index,offset,value):
    roots=list(inputs);data=bytearray(roots[index]);store(data,offset,value);roots[index]=bytes(data)
    return tuple(roots)


def initialized(c,label,f=None):
    if f is None:f=fixture()
    machine=c.machine(f);machine.invoke(label+'-init',entry='init',wanted=0)
    return machine,f

def normal_cases(c):
    fixtures=[('ordinary',fixture()),
        ('thirty-two-arenas',fixture([(LOW+i*8*PAGE,4*PAGE,1,1) for i in range(32)])),
        ('window-last-seventy',fixture([(HIGH-70*PAGE,70*PAGE,1,1)])),
        ('module-holes',fixture([(LOW,180*PAGE,1,1)],
            ((LOW+3*PAGE,LOW+7*PAGE),(LOW+30*PAGE,LOW+37*PAGE))))]
    for label,f in fixtures:
        m,_=initialized(c,label,f)
        requests=[('map-one-byte',policy.admit(length=1)),('map-three',policy.admit(length=3*PAGE)),
            ('unmap-first',policy.admit(11,VA,PAGE)),('reuse-first',policy.admit(length=PAGE)),
            ('partial-unmap-middle',policy.admit(11,VA+PAGE,2*PAGE)),
            ('empty-unmap',policy.admit(11,VA+PAGE,PAGE)),('unmap-with-holes',policy.admit(11,VA,4*PAGE)),
            ('full-window',policy.admit(length=64*PAGE)),('window-exhausted',policy.admit(length=PAGE)),
            ('partial-unmap-62',policy.admit(11,VA+PAGE,62*PAGE)),
            ('first-fit-two',policy.admit(length=2*PAGE)),('last-byte-unmap',policy.admit(11,VA+63*PAGE,1)),
            ('finish',policy.admit(11,VA,64*PAGE))]
        for name,q in requests:m.request(label+'-'+name,q)
        assert m.expected[2][4096:8192]==f['claim']['metadata']
        assert not any(policy.decode_book(m.expected[2][8192:8736])[1])
        assert m.expected[2][32768+get(m.expected[2],280)*PAGE:32768+(get(m.expected[2],280)+1)*PAGE]==bytes(PAGE)
    # Actual metadata allocator calls cross noncontiguous arenas. Two inputs
    # distinguish numerical window capacity from available admitted pages.
    for extra in (0,1,2,5,63):
        f=fixture([(LOW,(6+extra)*PAGE,1,1)]);label='physical-capacity-'+str(extra)
        m,_=initialized(c,label,f)
        m.request(label+'-too-many',policy.admit(length=(extra+1)*PAGE),wanted=-12)
        if extra:
            m.request(label+'-consume-all',policy.admit(length=extra*PAGE),wanted=VA)
            m.request(label+'-no-free',policy.admit(length=PAGE),wanted=-12)
            m.request(label+'-release',policy.admit(11,VA,64*PAGE),wanted=0)
            m.request(label+'-reuse-all',policy.admit(length=extra*PAGE),wanted=VA)
            m.request(label+'-finish',policy.admit(11,VA,64*PAGE),wanted=0)
        else:m.request(label+'-empty-unmap',policy.admit(11,VA,PAGE),wanted=0)
        assert m.expected[2][4096:8192]==f['claim']['metadata']
    f=fixture([(0,HIGH+PAGE,1,1)]);m,_=initialized(c,'maximum-pool',f)
    m.request('maximum-pool-map',policy.admit(length=2*PAGE),wanted=VA)
    m.request('maximum-pool-finish',policy.admit(11,VA,2*PAGE),wanted=0)


def errno_cases(c):
    m,_=initialized(c,'errno')
    m.request('errno-baseline-three',policy.admit(length=3*PAGE),wanted=VA)
    requests=[('phase',words(1,9,0,PAGE,3,0x22,U64,0),-22),
        ('mprotect',policy.admit(10,VA,PAGE),0),('unsupported',policy.admit(12),-38),
        ('unknown-max',policy.admit(U64),-38),('map-zero',policy.admit(length=0),-22),
        ('map-window-over',policy.admit(length=64*PAGE+1),-12),('map-overflow',policy.admit(length=U64),-12),
        ('map-hint',policy.admit(address=VA),-95),('map-unaligned-offset',policy.admit(offset=1),-22),
        ('map-nonzero-offset',policy.admit(offset=PAGE),-95),
        ('unmap-unaligned',policy.admit(11,VA+1,PAGE),-22),('unmap-zero',policy.admit(11,VA,0),-22),
        ('unmap-overflow',policy.admit(11,VA,U64),-22),('unmap-below',policy.admit(11,VA-PAGE,PAGE),-95),
        ('unmap-end',policy.admit(11,VA+64*PAGE,PAGE),-95),
        ('unmap-too-long',policy.admit(11,VA+63*PAGE,2*PAGE),-95)]
    requests += [('protection-'+str(prot),policy.admit(prot=prot),-95) for prot in (0,1,2,4,5,6,7)]
    requests += [('flags-'+str(flags),policy.admit(flags=flags),-95) for flags in (0,2,0x32,U64)]
    for name,q,wanted in requests:m.request('errno-'+name,q,wanted=wanted)
    m.request('anonymous-fd-ignored',policy.admit(fd=123),wanted=VA+3*PAGE)
    m.request('errno-final-release',policy.admit(11,VA,64*PAGE),wanted=0)
    # A completed, empty later generation can legitimately be at the maximum
    # generation. Map publication then refuses; an empty unmap still succeeds.
    ctx=bytearray(m.expected[2]);store(ctx,272,U64);store(ctx,280,0);store(ctx,352,U64-1)
    store(ctx,8208,U64);put(ctx,32768,bytes(PAGE))
    overflow=Machine(c,m.expected[0],m.expected[1],bytes(ctx))
    overflow.request('generation-overflow-map',policy.admit(),wanted=-75)
    overflow.request('generation-overflow-empty-unmap',policy.admit(11,VA,PAGE),wanted=0)


def refusal_cases(c):
    f=fixture();initial=(f['pool']['work'],f['claim']['work'],f['context'])
    warm,_=initialized(c,'refusal-baseline',f);baseline=tuple(warm.expected)
    for entry,inputs in (('init',initial),('syscall',baseline)):
        for index,label in enumerate(('pool','claim','context')):
            for length in (0,1,len(inputs[index])-1,len(inputs[index])+1):
                roots=list(inputs);roots[index]=(roots[index]+b'\x5d')[:length]
                Machine(c,*roots).invoke(f'shape-{entry}-{label}-{length}',entry=entry,wanted=-22)
    for index in (0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,31):
        old=get(baseline[2],index*8)
        Machine(c,*changed(baseline,2,index*8,old^1)).invoke('configuration-field-'+str(index),wanted=-22)
    Machine(c,*changed(baseline,2,128,get(baseline[2],144))).invoke('configuration-overlapping-pool-claim',wanted=-22)
    warm.invoke('init-occupied-receipt',entry='init',wanted=-16)
    Machine(c,*changed(initial,2,8192,1)).invoke('init-occupied-book',entry='init',wanted=-16)
    Machine(c,*initial).invoke('syscall-before-initialization',wanted=-5)
    for offset in (256,264,272,280,288,296,304,312,320,328,336,344,352,360,368,376):
        old=get(baseline[2],offset)
        Machine(c,*changed(baseline,2,offset,old^1)).invoke('public-state-field-'+str(offset),wanted=-5)
    for label,index,offset in (('pool-magic',0,0),('claim-magic',1,0),('official-magic',2,4096),
                               ('book-magic',2,8192),('official-tail',2,8191)):
        roots=list(baseline);data=bytearray(roots[index]);data[offset]^=1;roots[index]=bytes(data)
        Machine(c,*roots).invoke('ownership-refusal-'+label,wanted=-5)
    Machine(c,*changed(baseline,2,32768+511*8,7)).invoke('inactive-window-extra-active-pte',wanted=-5)
    # A/D are authored host table inputs, not hardware observations. The active
    # table check permits them only on owned leaves, and shadow retains them.
    warm.request('ad-baseline-map',policy.admit(length=2*PAGE),wanted=VA)
    active=get(warm.expected[2],280);at=32768+active*PAGE
    warm.input(at,words(get(warm.expected[2],at)|0x60))
    warm.request('authored-ad-retained-on-unrelated-map',policy.admit(length=PAGE),wanted=VA+2*PAGE)
    warm.request('authored-ad-final-unmap',policy.admit(11,VA,64*PAGE),wanted=0)

def terminal_cases(c):
    for suffix,f in (('ordinary',fixture()),
                     ('multi-arena',fixture([(LOW+i*8*PAGE,4*PAGE,1,1) for i in range(16)]))):
        m=c.machine(f)
        m.invoke('terminal-'+suffix+'-init-publish-refusal',entry='init',variant='publish_refusal',wanted=-5,phase='terminal')
        m.invoke('terminal-'+suffix+'-init-retry',entry='init',wanted=0,phase='terminal')
        m.request('terminal-'+suffix+'-zero-refusal',policy.admit(length=3*PAGE),variant='zero_refusal',wanted=-5,phase='terminal')
        m.request('terminal-'+suffix+'-zero-retry',policy.admit(length=3*PAGE),wanted=VA,phase='terminal')
        m.request('terminal-'+suffix+'-map-publish-refusal',policy.admit(length=2*PAGE),variant='publish_refusal',wanted=-5,phase='terminal')
        m.request('terminal-'+suffix+'-map-publish-retry',policy.admit(length=2*PAGE),wanted=VA+3*PAGE,phase='terminal')
        m.request('terminal-'+suffix+'-unmap-publish-refusal',policy.admit(11,VA+PAGE,3*PAGE),variant='publish_refusal',wanted=-5,phase='terminal')
        m.request('terminal-'+suffix+'-unmap-publish-retry',policy.admit(11,VA+PAGE,3*PAGE),wanted=0,phase='terminal')
        m.request('terminal-'+suffix+'-reuse-private-release',policy.admit(length=3*PAGE),wanted=VA+PAGE,phase='terminal')
        m.request('terminal-'+suffix+'-final',policy.admit(11,VA,64*PAGE),wanted=0,phase='terminal')
        assert m.expected[2][4096:8192]==f['claim']['metadata']


def lifetime_cases(c):
    for number in range(4):
        rng=random.Random(SEED+number)
        f=fixture([(LOW+i*24*PAGE,(7,8,9,17,19,21,23,15)[i]*PAGE,1,1) for i in range(8)],seed=number)
        m,_=initialized(c,'lifetime-'+str(number),f)
        seen=set();reused=committed=refused=0
        for step in range(36):
            before=m.expected[2];frames=policy.decode_book(before[8192:8736])[1]
            if rng.randrange(5)<3:
                q=policy.admit(length=rng.randrange(1,8*PAGE+1))
            else:
                first=rng.randrange(64)
                q=policy.admit(11,VA+first*PAGE,rng.randrange(1,min(12,64-first)*PAGE+1))
            variant='success'
            if step%11==4:variant='publish_refusal'
            if step%13==7 and get(q,8)==9:variant='zero_refusal'
            result=m.request(f'lifetime-{number}-{step}',q,variant=variant,phase='lifetime')
            after=m.expected[2]
            if get(after,272)!=get(before,272):
                committed+=1;now=policy.decode_book(after[8192:8736])[1]
                newly_owned=set(now)-set(frames)-{0}
                reused+=len(newly_owned&seen);seen|=newly_owned
            if result['status']>>63:refused+=1
        m.request(f'lifetime-{number}-finish',policy.admit(11,VA,64*PAGE),wanted=0,phase='lifetime')
        assert m.expected[2][4096:8192]==f['claim']['metadata']
        assert not any(policy.decode_book(m.expected[2][8192:8736])[1])
        assert valid_active(m.expected[2])
        c.lifetimes.append(dict(seed=SEED+number,request_steps=36,committed_before_cleanup=committed,
            errno_before_cleanup=refused,reused_metadata_frame_values=reused,final_live_pages=0,
            six_initial_frames_retained=True,final_metadata_equals_initial_six_claims=True,
            physical_page_operations=0,privileged_execution=False))

def protect_request(machine,name,*,address=VA,length=PAGE,protection=1,wanted=0,
                    first=0,count=1,variant='success',flags=0x22,fd=U64,offset=0):
    """Explicit case expectations supplement the complete independent model."""
    before=tuple(machine.expected);old=before[2]
    result=machine.request(name,policy.admit(10,address,length,protection,flags,fd,offset),
        variant=variant,wanted=wanted,phase='protect')
    new=machine.expected[2];published=count>0 and variant!='publish_refusal'
    assert result['transaction_committed']==published
    assert before[:2]==tuple(machine.expected[:2]) and old[4096:8192]==new[4096:8192]
    assert old[8192:8208]==new[8192:8208] and old[8216:8736]==new[8216:8736]
    assert old[304:320]==new[304:320]
    assert not result['metadata_allocations'] and not result['metadata_frees']
    assert not result['zero_double_successes']
    events=result['predicted_provider_sequence']
    assert not any(row['provider']=='zero_double' for row in events)
    queries=[row['operation'] for row in events if row['provider']=='pmm']
    assert queries==([2,2] if count else [])
    active=get(old,280);current=32768+active*PAGE;candidate=32768+(1-active)*PAGE
    assert old[current:current+PAGE]==new[current:current+PAGE]
    assert old[672:736]==new[672:736] and old[20480:24576]==new[20480:24576]
    if count:
        expected=list(struct.unpack_from('<512Q',old,current))
        bits={0:NX,1:NX|1,2:NX|3,3:NX|3}[protection]
        for index in range(first,first+count):expected[index]=(expected[index]&~(NX|3))|bits
        assert new[candidate:candidate+PAGE]==words(*expected)
        assert new[480:512]==words(2,0,0,0)
        assert new[512:536]==words(0,get(old,312),U64)
        assert get(new,744)==count
    if published:
        assert get(new,272)==get(old,272)+1 and get(new,280)==1-active
        assert new[320:352]==words(wanted,10,first,count)
        assert result['committed_partial_protect_errno']==(wanted==-12)
    else:
        assert old[256:384]==new[256:384] and old[8192:8736]==new[8192:8736]
    return result


def protect_cases(c):
    fixtures=[('ordinary',fixture()),
        ('disjoint-arenas',fixture([(LOW+i*8*PAGE,4*PAGE,1,1) for i in range(12)])),
        ('module-holes',fixture([(LOW,100*PAGE,1,1)],
            ((LOW+3*PAGE,LOW+7*PAGE),(LOW+30*PAGE,LOW+37*PAGE))))]
    for label,f in fixtures:
        prefix='protect-'+label;m,_=initialized(c,prefix,f)
        m.request(prefix+'-map-four',policy.admit(length=4*PAGE),wanted=VA)
        # A/D are ordinary host inputs; no hardware-bit observation is claimed.
        active=get(m.expected[2],280);at=32768+active*PAGE
        for index,ad in enumerate((0,0x20,0x40,0x60)):
            m.input(at+index*8,words(get(m.expected[2],at+index*8)|ad))
        for index,prot in enumerate((1,0,2,3,3)):
            protect_request(m,prefix+'-cycle-'+str(index),length=4*PAGE,
                protection=prot,count=4,variant='zero_refusal')
        protect_request(m,prefix+'-middle-ro',address=VA+PAGE,length=2*PAGE,
            first=1,count=2,protection=1)
        protect_request(m,prefix+'-all-none',length=4*PAGE,count=4,protection=0)
        m.request(prefix+'-none-still-owned-first-fit',policy.admit(),wanted=VA+4*PAGE)
        protect_request(m,prefix+'-none-to-rw',length=4*PAGE,count=4,protection=2)
        protect_request(m,prefix+'-publish-refused',length=4*PAGE,count=4,
            protection=1,variant='publish_refusal',wanted=-5)
        protect_request(m,prefix+'-none-before-release',length=4*PAGE,count=4,protection=0)
        m.request(prefix+'-unmap-none-independent-owners',policy.admit(11,VA,64*PAGE),wanted=0)
        assert m.expected[2][4096:8192]==f['claim']['metadata']

    m,f=initialized(c,'protect-prefix')
    m.request('protect-prefix-map-four',policy.admit(length=4*PAGE),wanted=VA)
    m.request('protect-prefix-create-middle-hole',policy.admit(11,VA+2*PAGE,PAGE),wanted=0)
    protect_request(m,'protect-prefix-ro-enomem',length=4*PAGE,protection=1,count=2,wanted=-12)
    protect_request(m,'protect-prefix-none-enomem',length=4*PAGE,protection=0,count=2,wanted=-12)
    protect_request(m,'protect-prefix-first-hole',address=VA+2*PAGE,count=0,wanted=-12)
    protect_request(m,'protect-prefix-publisher-refuses',length=4*PAGE,protection=3,
        count=2,variant='publish_refusal',wanted=-5)
    protect_request(m,'protect-prefix-rw-with-zero-refusal',length=4*PAGE,protection=2,
        count=2,variant='zero_refusal',wanted=-12)
    m.request('protect-prefix-release-none-owned',policy.admit(11,VA,64*PAGE),wanted=0)
    assert m.expected[2][4096:8192]==f['claim']['metadata']

    m,f=initialized(c,'protect-edge')
    m.request('protect-edge-full-window',policy.admit(length=64*PAGE),wanted=VA)
    protect_request(m,'protect-edge-last-slot-partial',address=VA+63*PAGE,length=PAGE+1,
        protection=0,first=63,count=1,wanted=-12)
    protect_request(m,'protect-edge-full-range-ro',length=64*PAGE,protection=1,count=64)
    protect_request(m,'protect-edge-last-byte-rw',address=VA+63*PAGE,length=1,
        protection=2,first=63,count=1)
    m.request('protect-edge-release-first',policy.admit(11,VA,PAGE),wanted=0)
    protect_request(m,'protect-edge-zero-prefix',length=64*PAGE,protection=3,count=0,wanted=-12)
    m.request('protect-edge-finish',policy.admit(11,VA,64*PAGE),wanted=0)
    assert m.expected[2][4096:8192]==f['claim']['metadata']

    m,_=initialized(c,'protect-admission')
    m.request('protect-admission-map',policy.admit(),wanted=VA)
    for label,address,length,prot,wanted in (
        ('empty-outside',0,0,1,0),('empty-end',VA+64*PAGE,0,0,0),
        ('empty-unaligned',VA+1,0,1,-22),('unaligned',VA+1,PAGE,3,-22),
        ('nonempty-below',VA-PAGE,PAGE,1,-95),('nonempty-end',VA+64*PAGE,PAGE,0,-95),
        ('overflow',VA,U64,1,-12),('rounded-end-overflow',VA,U64-PAGE+1,1,-12),
        ('unsupported-empty-first',VA+1,0,4,-95)):
        protect_request(m,'protect-admission-'+label,address=address,length=length,
            protection=prot,count=0,wanted=wanted)
    for prot in (4,5,6,7,U64):
        protect_request(m,'protect-admission-prot-'+str(prot),protection=prot,count=0,wanted=-95)
    protect_request(m,'protect-admission-unused-arguments',length=1,protection=1,
        flags=U64,fd=37,offset=3)
    protect_request(m,'protect-admission-repeated-ro',protection=1)
    # Independent host input establishes the already-admitted maximum epoch.
    ctx=bytearray(m.expected[2]);active=get(ctx,280)
    put(ctx,32768,bytes(ctx[32768+active*PAGE:32768+(active+1)*PAGE]))
    store(ctx,272,U64);store(ctx,280,0);store(ctx,352,U64-1);store(ctx,8208,U64)
    maximum=Machine(c,m.expected[0],m.expected[1],bytes(ctx))
    for label,length,wanted in (('full',PAGE,-75),('partial',2*PAGE,-75),('empty',0,0)):
        result=maximum.request('protect-generation-'+label,policy.admit(10,VA,length,0),
            wanted=wanted,phase='protect')
        assert not result['transaction_committed']
        assert not any(row['provider']=='pmm' for row in result['predicted_provider_sequence'])

    # NX/owner admission remains strict when more permission pairs are accepted.
    before=tuple(m.expected);at=32768+get(before[2],280)*PAGE;value=get(before[2],at)
    for label,offset,replacement in (
        ('executable',at,value&~NX),('rw-without-present',at,(value&~3)|2),
        ('reserved-bit',at,value|0x100),('wrong-frame',at,value+PAGE),
        ('unowned-leaf',at+8,NX|4),('tail-leaf',at+511*8,NX|4)):
        Machine(c,*changed(before,2,offset,replacement)).request(
            'protect-table-refusal-'+label,policy.admit(10,VA,PAGE,1),wanted=-5,phase='protect')
    Machine(c,*changed(before,2,320,(-22)&U64)).request(
        'protect-history-reject-other-errno',policy.admit(10,VA,PAGE,1),wanted=-5,phase='protect')
    m.request('protect-admission-finish',policy.admit(11,VA,64*PAGE),wanted=0)


def protect_lifetime_cases(c):
    for number in range(2):
        rng=random.Random(SEED+100+number)
        f=fixture([(LOW+i*20*PAGE,(12,9,11,15)[i]*PAGE,1,1) for i in range(4)],seed=10+number)
        m,_=initialized(c,'protect-lifetime-'+str(number),f)
        m.request('protect-lifetime-'+str(number)+'-initial-map',policy.admit(length=8*PAGE),
            wanted=VA,phase='protect_lifetime')
        committed=partial=errors=0
        for step in range(32):
            first=rng.randrange(16);length=rng.randrange(1,8*PAGE+1)
            if step%4==0:q=policy.admit(length=length)
            elif step%4==1:q=policy.admit(11,VA+first*PAGE,length)
            else:q=policy.admit(10,VA+first*PAGE,length,rng.randrange(4))
            variant='publish_refusal' if step%13==7 else 'success'
            before=m.expected[2]
            result=m.request(f'protect-lifetime-{number}-{step}',q,variant=variant,phase='protect_lifetime')
            committed+=result['transaction_committed'];partial+=result['committed_partial_protect_errno']
            errors+=result['signed_status']<0
            if get(q,8)==10:
                assert before[4096:8192]==m.expected[2][4096:8192]
                assert before[8224:8736]==m.expected[2][8224:8736]
                assert before[304:320]==m.expected[2][304:320]
        m.request(f'protect-lifetime-{number}-finish',policy.admit(11,VA,64*PAGE),
            wanted=0,phase='protect_lifetime')
        assert m.expected[2][4096:8192]==f['claim']['metadata']
        assert not any(policy.decode_book(m.expected[2][8192:8736])[1])
        assert valid_active(m.expected[2])
        c.lifetimes.append(dict(kind='allocate-protect-unmap',seed=SEED+100+number,
            request_steps=32,committed_before_cleanup=committed,errno_before_cleanup=errors,
            committed_partial_protect_errno_before_cleanup=partial,final_live_pages=0,
            six_initial_frames_retained=True,final_metadata_equals_initial_six_claims=True,
            physical_page_operations=0,privileged_execution=False))


def double_source(kind,status):
    """Raw six-word ABI; arithmetic only, no borrowed-view metadata or loads."""
    # Both metadata views are full capacity; logical used stays in request+32.
    assert kind in ('publish','zero') and status in (0,9,10)
    checks=(
        '  n:u64 = const() {"value":128}\n'
        '  page:u64 = const() {"value":4096}\n'
        '  ok1:bool = compare.eq(an,n)\n'
        '  ok2:bool = compare.eq(bn,page)\n'
        '  ok3:bool = compare.eq(cn,page)\n'
        '  ok4:bool = bool.and(ok1,ok2)\n'
        '  ok:bool = bool.and(ok4,ok3)\n'
    ) if kind=='publish' else (
        '  n:u64 = const() {"value":64}\n'
        '  minimum:u64 = const() {"value":4096}\n'
        '  maximum:u64 = const() {"value":4096}\n'
        '  ok1:bool = compare.eq(an,n)\n'
        '  ok2:bool = compare.eq(bn,cn)\n'
        '  ok3:bool = compare.ge(bn,minimum)\n'
        '  ok4:bool = compare.le(bn,maximum)\n'
        '  ok5:bool = bool.and(ok1,ok2)\n'
        '  ok6:bool = bool.and(ok3,ok4)\n'
        '  ok:bool = bool.and(ok5,ok6)\n'
    )
    source=('hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
        'fn f0(a:u64,an:u64,b:u64,bn:u64,c:u64,cn:u64) -> (u64) effects(privilege,read,write,trap) entry(start)\n'
        'block start(a:u64,an:u64,b:u64,bn:u64,c:u64,cn:u64)\n'+checks+
        '  branch ok accepted() refused()\n'
        'block accepted()\n'
        '  answer:u64 = const() {"value":'+str(status)+'}\n'
        '  ret(answer)\n'
        'block refused()\n'
        '  invalid:u64 = const() {"value":6}\n'
        '  ret(invalid)\nend\n').encode()
    operations=re.findall(rb'= ([a-zA-Z0-9_.]+)\(',source)
    assert set(operations)<={b'const',b'compare.eq',b'compare.ge',b'compare.le',b'bool.and'}
    assert b'x86.' not in source and b'call(' not in source and b'load' not in source and b'store' not in source
    return source


def ordinary_objects(built):
    from hia_link_views_support import abi_records
    selected=[]
    all_paths=[*built['base_pmm']['graph']['object_paths'],*built['models']['graph']['object_paths'],
               *built['ownership']['graph']['object_paths']]
    expected={'native_disk_init_pmm_pages','native_disk_init_anon_map',
              'native_disk_init_anon_shadow','native_disk_init_anon_ownership'}
    for path in all_paths:
        records=abi_records(Path(path))
        names={row['name'] for row in records if row['kind']==2}
        if names&expected:
            assert len(records)==1 and names<=expected
            selected.append(path)
    assert len(selected)==4
    return selected


def build_host(output,built,support):
    """Only the arithmetic doubles, not the real privileged objects, are loaded."""
    import subprocess
    import ext2_vfs_syscall_build_support as standalone
    import build_hia_linux_vfs_dispatch as unified
    import vm_views_contract as contract
    from hia_object_snapshot import sealed_objects,verify_originals
    from hia_link_views_support import abi_records
    from hia_link_scalar_support import elf
    output.mkdir(parents=True,exist_ok=False)
    tools={key:row['path'] for key,row in built['tools'].items()}
    compiler=built['kernel_build_context']['compiler_identities']['kernel']['path']
    ordinary=ordinary_objects(built);hashes=[support.identity(path)['sha256'] for path in ordinary]
    gate_output=output/'ordinary-admission';gate_output.mkdir()
    gate=unified.admit_and_link(built['base_pmm']['compiler_identities']['core']['path'],
        gate_output,ordinary,'native_disk_init_anon_ownership',expected_object_sha256=hashes)
    assert (gate['prelink']['code'],gate['prelink']['objects'],gate['prelink']['records'],
            gate['prelink']['relocations'])==(0,4,4,0)
    assert not gate['linked']['native_observations']
    caller=Path(built['coordinator']['path']);caller_raw=caller.read_bytes()
    admitted=contract.inspect_object(caller_raw,imports=support.IMPORTS,exports=support.EXPORT_SIGNATURES)
    ordinary_bindings=contract.bind_ordinary_providers(admitted,
        [row for path in ordinary for row in abi_records(Path(path))])
    doubles={}
    for kind,status in (('publish',0),('publish',9),('zero',0),('zero',10)):
        name=kind+'-'+str(status);source=double_source(kind,status)
        row=standalone._compile_standalone(output/name,source,compiler,'native_disk_init_anon_'+kind,tools)
        parsed=elf(Path(row['path']).read_bytes())
        assert '.hia.vabi' not in parsed['sections'] and '.hia.abi' not in parsed['sections']
        assert '.rela.text' not in parsed['sections'] or not parsed['sections']['.rela.text']['size']
        doubles[name]=dict(**row,kind=kind,chosen_status=status,arithmetic_only=True,
            no_input_memory_access=True,no_privileged_instructions=True,physical_effects=False)
    variants={}
    for name,publish_status,zero_status in (('success',0,0),('zero_refusal',0,10),('publish_refusal',9,0)):
        chosen=[doubles['publish-'+str(publish_status)],doubles['zero-'+str(zero_status)]]
        paths=[*ordinary,*(row['path'] for row in chosen),str(caller)]
        identities=[support.identity(path) for path in paths]
        assert not set(paths)&set(built['privileged']['object_paths'])
        shared=output/(name+'.so')
        with sealed_objects(paths,[row['sha256'] for row in identities]) as snapshot:
            command=[tools['ld'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack',
                     '-o',str(shared),*map(str,snapshot['paths'])]
            proc=subprocess.run(command,capture_output=True,timeout=60,pass_fds=snapshot['descriptors'])
            (output/(name+'.stdout')).write_bytes(proc.stdout);(output/(name+'.stderr')).write_bytes(proc.stderr)
            assert proc.returncode==0,proc.stderr
            text_bindings=support.linked_object_bindings(snapshot['payloads'],shared)
            metadata_binding=contract.linked_binding(caller_raw,shared,imports=support.IMPORTS,exports=support.EXPORT_SIGNATURES)
            verify_originals(paths,snapshot['payloads'])
            variants[name]=dict(shared_library=support.identity(shared),objects=identities,
                complete_text_bindings=text_bindings,vm_metadata_binding=metadata_binding,
                linux_memfd_seals=snapshot['seals'],publish_double_status=publish_status,
                zero_double_status=zero_status,real_privileged_objects_present=False,
                only_expected_call_relocations_changed=True)
    result=dict(schema='heptakernel.disk-init-anon-coordinator-host-link.v1',
        ordinary_object_paths=ordinary,ordinary_object_sha256=hashes,
        ordinary_gate=gate,ordinary_signature_bindings=ordinary_bindings,
        native_gate_calls=1,native_coordinator_calls_during_link=0,
        coordinator=support.identity(caller),doubles=doubles,variants=variants,
        unified_mixed_profile_native_gate=False,real_privileged_objects_loaded=False,
        host_root_pointer_identity_not_runtime_identity=True)
    support.write_json(output/'report.json',result)
    return result


def verify_host(host,built,support):
    import ext2_vfs_syscall_build_support as standalone
    import vm_views_contract as contract
    from hia_link_scalar_support import elf
    from hia_object_snapshot import sealed_objects,verify_originals
    assert host['ordinary_object_paths']==ordinary_objects(built)
    assert host['ordinary_object_sha256']==[support.identity(path)['sha256'] for path in host['ordinary_object_paths']]
    assert support.identity(host['coordinator']['path'])==host['coordinator']
    assert host['coordinator']['sha256']==built['coordinator']['object_sha256']
    for row in host['doubles'].values():
        original=Path(row['native']['path']).read_bytes();named=Path(row['path']).read_bytes()
        assert support.identity(row['native']['path'])==row['native']
        assert sha(named)==row['object_sha256']
        assert support.identity(row['source']['path'])==row['source']
        assert Path(row['source']['path']).read_bytes()==double_source(row['kind'],row['chosen_status'])
        assert support.identity(row['compiler']['path'])==row['compiler']
        assert row['native_binding']==standalone.disk.native_binding(original,named,row['export'])
        for index in range(2):
            assert (Path(row['path']).parent/f'compile-{index}.stdout').read_bytes()==original
        assert '.hia.vabi' not in elf(named)['sections']
    for row in host['variants'].values():
        assert support.identity(row['shared_library']['path'])==row['shared_library']
        paths=[item['path'] for item in row['objects']]
        for item in row['objects']:assert support.identity(item['path'])==item
        assert not set(paths)&set(built['privileged']['object_paths'])
        with sealed_objects(paths,[item['sha256'] for item in row['objects']]) as snapshot:
            assert snapshot['seals']==row['linux_memfd_seals']
            assert support.linked_object_bindings(snapshot['payloads'],row['shared_library']['path'])==row['complete_text_bindings']
            assert contract.linked_binding(snapshot['payloads'][-1],row['shared_library']['path'],
                imports=support.IMPORTS,exports=support.EXPORT_SIGNATURES)==row['vm_metadata_binding']
            verify_originals(paths,snapshot['payloads'])
    return True


def loaded_text(libraries,host):
    from hia_link_scalar_support import elf
    result={}
    for name,library in libraries.items():
        parsed=elf(Path(host['variants'][name]['shared_library']['path']).read_bytes())
        section=parsed['sections']['.text'];symbol=parsed['symbols']['native_disk_init_anon_init']
        address=C.cast(getattr(library,'native_disk_init_anon_init'),C.c_void_p).value-symbol['value']+section['address']
        observed=C.string_at(address,section['size'])
        assert observed==section['data']
        result[name]=dict(bytes=len(observed),sha256=sha(observed),whole_text_identical=True)
    return result


def main():
    import disk_init_anon_coordinator_build_support as support
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--runtime-report',type=Path)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','kernel-compiler-dir','vm-views-compiler-dir'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if args.build_report:
        built=support.verify(json.loads(args.build_report.read_bytes()))
    else:
        assert all(getattr(args,name) for name in ('runtime_report','core_compiler','views_compiler_dir',
            'disjoint_compiler_dir','kernel_compiler_dir','vm_views_compiler_dir')),'provide frozen build report or all compiler paths and runtime report'
        runtime=json.loads(args.runtime_report.read_bytes())
        pmm=support.pmm_support.build(output/'base-pmm',args)
        built=support.build(output/'native',args,runtime['native'],base_pmm=pmm)
    report=dict(schema='heptakernel.disk-init-anon-coordinator-host-qualification.v2',status='FAIL',
        output=str(output),native_build_report=support.identity(args.build_report or output/'native/report.json'),
        native_build=built,root_bytes=[12288,12288,CONTEXT_BYTES],
        virtual_policy_window=[VA,VA+64*PAGE],physical_policy_window=[LOW,HIGH],
        zero_terminal_view_bytes=[64,PAGE,PAGE],zero_request_logical_used_offset=32,
        default_mmap_integrated=False,default_mprotect_integrated=False,
        component_graph_only=True,actual_runtime_graph=False,
        mprotect_protections=[0,1,2,3],anonymous_tables_always_nx=True,
        mprotect_unsupported_protection_precedes_empty_length=True,
        guest_boots=0,syscalls_executed=0,real_privileged_terminal_calls=0,
        physical_pages_allocated=0,physical_pages_freed=0,physical_pages_zeroed=0,
        live_page_tables_modified=0,cr3_or_tlb_operations=0,full_linux_acceptance='HOLD',
        terminal_scope='arithmetic-only length checks and chosen statuses; no input loads or hardware effects',
        host_geometry_scope='header addresses are authored numeric geometry, not actual host pointer identity',
        transaction_order_scope='source commit edges plus complete roots under exclusive sequential host calls; early errno preserves official state, positive-prefix protect ENOMEM commits; no SMP or instruction-time observer')
    try:
        dependencies=[Path(__file__).resolve(),Path(policy.__file__).resolve(),Path(ownership.__file__).resolve(),
            Path(ownership.pmm_reference.__file__).resolve(),Path(ownership.claim_reference.__file__).resolve()]
        paths=sorted(set(support.source_paths())|set(dependencies))
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(row['path']).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        report['source_inputs']=sources;report['tools']=dict(python=support.identity(Path(sys.executable).resolve()))
        host=build_host(output/'host-link',built,support);report['host_link']=host
        trace=output/'trace.jsonl.gz'
        with gzip.open(trace,'wt',encoding='utf-8') as stream:
            campaign=Campaign(host,stream);first_text=loaded_text(campaign.libraries,host)
            normal_cases(campaign);errno_cases(campaign);refusal_cases(campaign)
            terminal_cases(campaign);lifetime_cases(campaign)
            protect_cases(campaign);protect_lifetime_cases(campaign)
            final_text=loaded_text(campaign.libraries,host);assert first_text==final_text
        assert campaign.counts['native_entry_calls']==len(campaign.names)
        assert {-5,-12,-16,-22,-38,-75,-95}<=set(map(int,campaign.results))
        support.verify(built);verify_host(host,built,support)
        for name,row in sources.items():
            assert support.identity(row['path'])==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        assert support.identity(report['tools']['python']['path'])==report['tools']['python']
        report.update(status='PASS',counts=dict(campaign.counts),native_return_counts=dict(campaign.results),
            predicted_provider_counts=dict(campaign.predictions),
            provider_count_scope='predicted from independent model, not individually instrumented native calls',
            transaction_lifetimes=campaign.lifetimes,trace=support.identity(trace),loaded_text=final_text,
            all_source_tool_object_identities_reread=True,all_three_complete_roots_compared=True,
            all_canaries_retained=True,expected_metadata_from_independent_owner_sets=True,
            uncommitted_errno_preserves_official_metadata_book_state_and_active_table=True,
            committed_partial_protect_errno_preserves_owners_counts_and_changes_only_requested_permissions=True,
            mprotect_physical_page_content_retention_qualified=False,
            initial_six_owners_retained=True,ordinary_providers_native=True,
            actual_privileged_terminals_native=False)
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],counts=report['counts'],full_linux_acceptance='HOLD'),sort_keys=True))


if __name__=='__main__':main()
