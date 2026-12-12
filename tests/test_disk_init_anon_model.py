#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native qualification of the default-layout anonymous VM models.

Independent set/ledger and shadow-table functions below use only caller data.
They do not import native implementation logic or derive expectations from
native results. The tested graph transforms host-owned buffers; physical frame
numbers are policy values, not actual allocations or authenticated PMM owners.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,hashlib,json,random,re,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Anonymous model qualification requires Python assertions')
import disk_init_anon_model_build_support as support
ROOT=support.ROOT
U64=(1<<64)-1; PAGE=4096; VA=0x40200000; WINDOW=64*PAGE; LOW=0xc01000; HIGH=0x4000000
MAGIC=int.from_bytes(b'HKVM0001','little'); NX=1<<63; SEED=2026121208
MAP_PHASE={0:7,1:6,2:1,3:1,5:8,6:9,7:9}
PROTECT_PHASE={0:5,1:3,2:4,3:4,5:10,6:11,7:11}
MAP_BITS={1:NX|3,6:NX|1,7:NX,8:1,9:3}
PROTECT_BITS={3:NX|1,4:NX|3,5:NX,10:1,11:3}


def words(*values):return struct.pack('<'+'Q'*len(values),*(v&U64 for v in values))
def word(data,index,value):
    out=bytearray(data);struct.pack_into('<Q',out,index*8,value&U64);return bytes(out)
def book(frames=(),generation=1):
    values=list(frames);assert len(values)<=64
    return words(MAGIC,1,generation,64,*values,*([0]*(64-len(values))))
def decode_book(data):
    if len(data)!=544:return None
    magic,version,generation,count,*frames=struct.unpack('<68Q',data)
    if (magic,version,count)!=(MAGIC,1,64) or generation==0:return None
    owners=[x for x in frames if x]
    if any(x%PAGE or not LOW<=x<HIGH for x in owners) or len(owners)!=len(set(owners)):return None
    return generation,frames

def admit(nr=9,address=0,length=PAGE,prot=3,flags=0x22,fd=U64,offset=0):
    return words(0,nr,address,length,prot,flags,fd,offset)
def transition(op,first,count,generation,frames=()):return words(op,first,count,generation,*frames)

def map_model(request,reply_before,state_before):
    """Independent first-fit and ownership-set model for the 64-slot ledger."""
    def result(status,value=-5,first=0,count=0,state=state_before):
        return status,words(status,value,first,count),state
    if len(reply_before)!=32:return 1,reply_before,state_before
    if len(request)<8:return result(2)
    decoded=decode_book(state_before)
    if decoded is None:return result(4)
    generation,frames=decoded;op=struct.unpack_from('<Q',request)[0]
    if op not in range(12):return result(3)
    if op==0:
        if len(request)!=64:return result(2)
        _,nr,address,length,prot,flags,fd,offset=struct.unpack('<8Q',request)
        if nr==9:
            if not length or offset%PAGE:return result(0,-22)
            if address or offset or prot not in MAP_PHASE or flags!=0x22:return result(0,-95)
            if length>WINDOW:return result(0,-12)
            count=(length+PAGE-1)//PAGE
            free={i for i,value in enumerate(frames) if not value}
            first=next((i for i in range(65-count) if set(range(i,i+count))<=free),None)
            return result(0,-12) if first is None else result(0,VA+first*PAGE,first,count)
        if nr==10:
            if address%PAGE:return result(0,-22)
            if not length:return result(0,0,U64,0)
            if prot not in PROTECT_PHASE:return result(0,-95)
            if not VA<=address<VA+WINDOW:return result(0,-95)
            rounded=((length+PAGE-1)//PAGE)*PAGE
            if rounded>U64 or address+rounded>U64:return result(0,-12)
            first=(address-VA)//PAGE;wanted=rounded//PAGE
            candidates=range(first,min(64,first+wanted));count=0
            for index in candidates:
                if not frames[index]:break
                count+=1
            return result(0,0 if count==wanted else -12,first if count else 0,count)
        if nr==11:
            if address%PAGE or not length or length>U64-PAGE+1:return result(0,-22)
            if not VA<=address<VA+WINDOW or length>VA+WINDOW-address:return result(0,-95)
            first=(address-VA)//PAGE;count=(length+PAGE-1)//PAGE
            return result(0,0,first,count) if any(frames[first:first+count]) else result(0,0,U64,0)
        return result(0,-38)
    if len(request)<32:return result(2)
    _,first,count,expected=struct.unpack_from('<4Q',request)
    if first>=64 or not 1<=count<=64 or first+count>64:return result(6)
    if len(request)!=32+(8*count if op in MAP_BITS else 0):return result(2)
    if expected!=generation:return result(9)
    if generation==U64:return result(10,-75)
    selected=set(range(first,first+count))
    if op in MAP_BITS:
        proposed=list(struct.unpack_from('<'+'Q'*count,request,32))
        owned=set(x for x in frames if x)
        if any(frames[i] for i in selected) or any(x%PAGE or not LOW<=x<HIGH for x in proposed):return result(7)
        if len(set(proposed))!=len(proposed) or owned.intersection(proposed):return result(7)
    elif op in PROTECT_BITS:
        proposed=frames[first:first+count]
        if not all(proposed):return result(7)
    else:proposed=[0]*count
    after=frames.copy();after[first:first+count]=proposed
    return result(0,generation+1,first,count,book(after,generation+1))

def table_for(frames,*,bits=NX|3,ad=0):
    return words(*[(x|4|bits|ad) if x else 0 for x in frames],*([0]*(512-len(frames))))
def shadow_request(op,first,count,before,after,current=None):
    generation,frames=decode_book(before)
    if current is None:current=table_for(frames)
    assert len(current)==4096
    return words(op,first,count,generation)+before+after+current

def shadow_model(request,reply_before,state_before):
    """Validate the independent book transition and author a full 512-PTE copy."""
    def refuse(status):return status,words(status,0),state_before
    if len(reply_before)!=16:return 1,reply_before,state_before
    if len(request)!=5216:return refuse(2)
    if len(state_before)!=4096:return refuse(3)
    old=decode_book(request[32:576]);new=decode_book(request[576:1120])
    if old is None or new is None:return refuse(4)
    op,first,count,epoch=struct.unpack_from('<4Q',request)
    old_epoch,previous=old;new_epoch,following=new
    if op not in range(1,12) or first>=64 or not 1<=count<=64 or first+count>64:return refuse(5)
    if epoch==U64 or (old_epoch,new_epoch)!=(epoch,epoch+1):return refuse(5)
    chosen=set(range(first,first+count))
    if any(previous[i]!=following[i] for i in range(64) if i not in chosen):return refuse(5)
    if op in MAP_BITS and any(previous[i] or not following[i] for i in chosen):return refuse(5)
    if op==2 and any(following[i] for i in chosen):return refuse(5)
    if op in PROTECT_BITS and any(not previous[i] or following[i]!=previous[i] for i in chosen):return refuse(5)
    changed=chosen if op in PROTECT_BITS else {i for i in chosen if previous[i]!=following[i]}
    if not changed:return refuse(5)
    table=list(struct.unpack_from('<512Q',request,1120))
    for i,value in enumerate(table):
        frame=previous[i] if i<64 else 0
        if not frame:
            if value:return refuse(6)
        elif value&~(NX|0x63)!=(frame|4) or value&3==2:return refuse(6)
    for i in changed:
        if op in PROTECT_BITS:table[i]=(table[i]&~(NX|3))|PROTECT_BITS[op]
        elif following[i]:table[i]=following[i]|4|MAP_BITS[op]
        else:table[i]=0
    return 0,words(0,len(changed)),words(*table)


class Buffer:
    def __init__(self,data,guard):
        self.size=len(data);self.guard=bytes([guard])*32;value=self.guard+bytes(data)+self.guard
        self.storage=C.create_string_buffer(value,len(value));self.address=C.addressof(self.storage)+32
    def read(self):
        data=self.storage.raw;assert data[:32]==data[-32:]==self.guard,'host canary changed'
        return data[32:32+self.size]


def pattern(size,seed):return bytes((i*37+seed)%256 for i in range(size))


def adaptation_review():
    """A test-owned, exact inverse adaptation independently of the builder."""
    expected={
        'map':{'f0__map_found__base':(0x40000000,VA),'f0__protect_address__lo':(0x40000000,VA),
            'f0__protect_address__hi':(0x40040000,VA+WINDOW),'f0__protect_begin__base':(0x40000000,VA),
            'f0__unmap_address__lo':(0x40000000,VA),'f0__unmap_address__hi':(0x40040000,VA+WINDOW),
            'f0__unmap_begin__base':(0x40000000,VA),'f0__proposal_value__lo':(0x400000,LOW),
            'f0__proposal_value__hi':(0xc00000,HIGH),'valid_book__range__lo':(0x400000,LOW),
            'valid_book__range__hi':(0xc00000,HIGH)},
        'shadow':{'valid_book_at__range__lo':(0x400000,LOW),'valid_book_at__range__hi':(0xc00000,HIGH)}}
    rows={}
    for kind,edits in expected.items():
        old=ROOT/f'src/guest_anon_{kind}.hepta';new=ROOT/f'src/disk_init_anon_{kind}.hepta'
        original=old.read_bytes();actual=new.read_bytes();name=f'native_disk_init_anon_{kind}'.encode()
        old_head=b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
        new_head=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+name+b')\n'
        assert original.startswith(old_head) and actual.startswith(new_head)
        original_body=original[len(old_head):];restored=actual[len(new_head):]
        assert restored.count(b'fn '+name+b'(')==1
        restored=restored.replace(b'fn '+name+b'(',b'fn f0(',1)
        for variable,(before,after) in edits.items():
            a=('  '+variable+':u64 = const() {"value":'+str(before)+'}\n').encode()
            b=('  '+variable+':u64 = const() {"value":'+str(after)+'}\n').encode()
            assert restored.count(b)==1 and original_body.count(a)==1
            restored=restored.replace(b,a,1)
        assert restored==original_body
        rows[kind]=dict(original=support.identity(old),adapted=support.identity(new),constant_edits=len(edits),
            exact_inverse_body_match=True,public_header_and_definition_only_other_changes=True)
    abi=json.loads(support.ABI.read_text())
    assert abi['virtual_window']==[VA,VA+WINDOW] and abi['physical_policy_window']==[LOW,HIGH]
    assert abi['book']['bytes']==544 and abi['book']['frame_count']==64 and abi['book']['magic']==MAGIC
    assert abi['map']['reply_bytes']==32 and abi['shadow']['request_bytes']==5216
    assert abi['shadow']['state_bytes']==4096 and not any(abi['scope'].values())
    return dict(providers=rows,total_named_constant_edits=13,abi=support.identity(support.ABI),
        caller_owns_pmm_membership_and_exclusions=True,no_physical_memory_access=True)


class Campaign:
    def __init__(self,built,trace):
        self.library=C.CDLL(built['shared_library']['path']);self.native={};self.trace=trace
        for kind,name in support.EXPORTS.items():
            fn=getattr(self.library,name);fn.argtypes=[C.c_void_p,C.c_uint64]*3;fn.restype=C.c_uint32;self.native[kind]=fn
        self.counts=collections.Counter();self.statuses={k:collections.Counter() for k in self.native};self.names=set();self.histories=[]
    def check(self,kind,name,request,before,*,reply_size=None,phase='contract'):
        assert name not in self.names,name;self.names.add(name)
        rsize=(32 if kind=='map' else 16) if reply_size is None else reply_size
        reply=pattern(rsize,0xa7);model=map_model if kind=='map' else shadow_model
        status,wanted_reply,wanted_state=model(request,reply,before)
        roots=[Buffer(x,g) for x,g in zip((request,reply,before),(0x91,0xa7,0xb3))]
        spans=[(x.address,x.address+x.size) for x in roots]
        assert all(b<=c or d<=a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:])
        actual_status=self.native[kind](*[v for x in roots for v in (x.address,x.size)])
        actual=[x.read() for x in roots]
        assert actual_status==status,(name,'status',actual_status,status)
        assert actual==[request,wanted_reply,wanted_state],(name,'whole buffers',
            [support.sha(x) for x in actual],[support.sha(x) for x in (request,wanted_reply,wanted_state)])
        self.counts[kind+'_calls']+=1;self.counts['native_calls']+=1
        self.counts['complete_root_bytes_compared']+=sum(map(len,(request,reply,before)))
        self.counts['canary_bytes_compared']+=192
        self.statuses[kind][status]+=1
        if kind=='map':
            if actual[2]!=before:self.counts['ledger_publications']+=1
            if status==0 and len(request)==64 and struct.unpack_from('<Q',request)[0]==0:
                value=struct.unpack_from('<Q',wanted_reply,8)[0]
                if value>>63:self.counts['admission_errno_values']+=1
        elif status==0:self.counts['shadow_publications']+=1
        row=dict(index=self.counts['native_calls'],kind=kind,name=name,phase=phase,status=actual_status,
            root_lengths=list(map(len,(request,reply,before))),before=[x.hex() for x in (request,reply,before)],
            after=[x.hex() for x in actual],complete_root_bytes_compared=sum(map(len,(request,reply,before))),
            independent_model_status=status,request_unchanged=True,all_canaries_retained=True)
        self.trace.write(json.dumps(row,separators=(',',':'),sort_keys=True)+'\n')
        return status,wanted_reply,wanted_state
    def publication(self,name,op,first,count,before,frames=(),current=None):
        generation,old_frames=decode_book(before)
        status,reply,after=self.check('map',name+'-ledger',transition(op,first,count,generation,frames),before)
        assert status==0
        if current is None:current=table_for(old_frames,ad=0x60)
        shadow_status,shadow_reply,published=self.check('shadow',name+'-shadow',shadow_request(op,first,count,before,after,current),pattern(4096,0x45))
        return after,published,shadow_status


def admission_cases(c):
    empty=book();partial_frames=[0]*64
    for i in (0,1,4,31,32,63):partial_frames[i]=LOW+i*PAGE
    partial=book(partial_frames,7);full=book([LOW+i*PAGE for i in range(64)],19)
    for prot in MAP_PHASE:
        c.check('map',f'admit-map-protection-{prot}',admit(prot=prot),empty)
        c.check('map',f'admit-protect-protection-{prot}',admit(10,VA,2*PAGE,prot),partial)
    for length in (0,1,PAGE-1,PAGE,PAGE+1,WINDOW,WINDOW+1,U64):
        c.check('map',f'admit-length-{length}',admit(length=length),empty)
    for label,request in [
        ('old-virtual-base',admit(10,0x40000000)),('window-end',admit(10,VA+WINDOW)),
        ('unaligned-virtual',admit(10,VA+1)),('empty-protect',admit(10,0,0)),
        ('protect-prefix-hole',admit(10,VA,5*PAGE)),('protect-right-edge',admit(10,VA+63*PAGE,2*PAGE)),
        ('protect-overflow',admit(10,VA,U64)),('unmap-holes',admit(11,VA,5*PAGE)),
        ('unmap-empty',admit(11,VA+8*PAGE,PAGE)),('unmap-right-edge',admit(11,VA+63*PAGE,PAGE)),
        ('unmap-outside',admit(11,VA+63*PAGE,2*PAGE)),('unmap-zero',admit(11,VA,0)),
        ('unmap-overflow',admit(11,VA,U64)),('unsupported-nr',admit(12)),
        ('unsupported-protection',admit(prot=4)),('unsupported-map-flags',admit(flags=0x32)),
        ('unsupported-hint',admit(address=VA)),('unaligned-offset',admit(offset=1)),
        ('nonzero-offset',admit(offset=PAGE)),('anonymous-fd-ignored',admit(fd=47))]:
        c.check('map','admit-'+label,request,partial)
    c.check('map','admit-full-window',admit(),full)
    c.check('map','admit-first-fit-two-slot-hole',admit(length=2*PAGE),partial)
    c.check('map','admit-three-slot-hole',admit(length=3*PAGE),partial)
    for label,request,state,rsize in [
        ('short-reply',admit(),empty,31),('long-reply',admit(),empty,33),
        ('short-request',bytes(7),empty,32),('admission-short',admit()[:-1],empty,32),
        ('admission-long',admit()+b'x',empty,32),('short-state',admit(),empty[:-1],32),
        ('long-state',admit(),empty+b'x',32),('unknown-phase',words(12),empty,32)]:
        c.check('map','shape-'+label,request,state,reply_size=rsize)
    for label,state in [('magic',word(empty,0,0)),('version',word(empty,1,2)),('generation',word(empty,2,0)),
        ('count',word(empty,3,63)),('below-physical-window',book([LOW-PAGE])),
        ('at-physical-limit',book([HIGH])),('physical-misalignment',book([LOW+1])),('duplicate-owner',book([LOW,LOW]))]:
        c.check('map','invalid-book-'+label,admit(),state)


def transition_cases(c):
    empty=book();sparse=[0]*64;sparse[0]=LOW;sparse[31]=HIGH-PAGE;sparse[63]=LOW+PAGE
    for op in MAP_BITS:
        for first,count in ((0,1),(63,1),(31,2),(0,64)):
            proposed=[HIGH-(i+1)*PAGE for i in range(count)]
            c.publication(f'map-phase-{op}-{first}-{count}',op,first,count,empty,proposed)
    for op in PROTECT_BITS:
        for first,count in ((0,1),(63,1),(31,2),(0,64)):
            before=book([LOW+i*PAGE for i in range(64)],17)
            current=table_for(decode_book(before)[1],bits=1 if op in (3,4,5) else NX|3,ad=0x60)
            c.publication(f'protect-phase-{op}-{first}-{count}',op,first,count,before,current=current)
    for label,first,count,before in [('holes',0,64,book(sparse,12)),('last',63,1,book(sparse,12)),('all',0,64,book([LOW+i*PAGE for i in range(64)],12))]:
        c.publication('unmap-'+label,2,first,count,before)
    c.publication('numeric-low-bound',1,0,1,empty,[LOW])
    c.publication('numeric-high-last-page',1,0,1,empty,[HIGH-PAGE])
    # Protocol admission suppresses this no-op. The transition alone advances
    # its book, while the shadow stage correctly refuses zero changed entries.
    _,_,status=c.publication('unmap-empty-direct-transition',2,0,1,empty)
    assert status==5
    owned=book([LOW,0,HIGH-PAGE],6)
    for label,request,state in [
        ('range-first',transition(1,64,1,1,[LOW]),empty),('range-empty',transition(2,0,0,1),empty),
        ('range-last',transition(2,63,2,1),empty),('short-header',words(2,0),empty),
        ('missing-frame',transition(1,0,1,1),empty),('extra-frame',transition(2,0,1,1,[LOW]),empty),
        ('stale-generation',transition(2,0,1,5),owned),('generation-exhausted',transition(2,0,1,U64),book([LOW],U64)),
        ('occupied-slot',transition(1,0,1,6,[LOW+PAGE]),owned),('owner-already-present',transition(1,1,1,6,[LOW]),owned),
        ('duplicate-proposal',transition(1,0,2,1,[LOW,LOW]),empty),('proposal-below',transition(1,0,1,1,[LOW-PAGE]),empty),
        ('proposal-at-end',transition(1,0,1,1,[HIGH]),empty),('proposal-misaligned',transition(1,0,1,1,[LOW+1]),empty),
        ('protect-hole',transition(3,1,1,6),owned)]:c.check('map','transition-refusal-'+label,request,state)
    # A partial protection prefix remains eligible for publication even when
    # admission returns ENOMEM for the remainder of the requested interval.
    prefix=book([LOW,LOW+PAGE,0,LOW+2*PAGE],23)
    status,reply,_=c.check('map','partial-protect-admission',admit(10,VA,4*PAGE,1),prefix)
    assert struct.unpack('<4Q',reply)==(0,(-12)&U64,0,2)
    c.publication('partial-protect-retained-prefix',3,0,2,prefix)


def shadow_cases(c):
    old=book([LOW,0,HIGH-PAGE],13);new=book([LOW,LOW+PAGE,HIGH-PAGE],14)
    valid=shadow_request(1,1,1,old,new,table_for(decode_book(old)[1],ad=0x60))
    for label,request,before,rsize in [
        ('short-reply',valid,pattern(4096,2),15),('long-reply',valid,pattern(4096,2),17),
        ('short-request',valid[:-1],pattern(4096,2),16),('long-request',valid+b'x',pattern(4096,2),16),
        ('short-output',valid,pattern(4095,2),16),('long-output',valid,pattern(4097,2),16)]:
        c.check('shadow','shadow-shape-'+label,request,before,reply_size=rsize)
    changes=[('old-magic',4,0),('new-count',576//8+3,63),('operation',0,0),('range',1,64),
        ('empty',2,0),('epoch',3,12),('new-generation',576//8+2,15),
        ('outside-transition-owner',576//8+4,LOW+3*PAGE),
        ('present-owner-wrong-physical',1120//8,(LOW+4*PAGE)|NX|7),
        ('unowned-entry',1120//8+64,7),('unowned-last-entry',1120//8+511,7),
        ('write-without-present',1120//8,LOW|NX|6),('reserved-pte-bit',1120//8,LOW|NX|0x87)]
    for label,index,value in changes:c.check('shadow','shadow-contract-'+label,word(valid,index,value),pattern(4096,0x75))
    for ad in (0,0x20,0x40,0x60):
        request=shadow_request(1,1,1,old,new,table_for(decode_book(old)[1],ad=ad))
        c.check('shadow','shadow-existing-ad-'+str(ad),request,pattern(4096,0x93))
    for phase in PROTECT_BITS:
        after=book(decode_book(old)[1],14)
        for current_bits in (NX|3,NX|1,NX,1,3):
            request=shadow_request(phase,0,1,old,after,table_for(decode_book(old)[1],bits=current_bits,ad=0x60))
            c.check('shadow',f'shadow-permission-{phase}-from-{current_bits}',request,pattern(4096,0x25))


def histories(c):
    for seed in range(6):
        rng=random.Random(SEED+seed);ledger=book();table=bytes(4096);published=0
        reserved=set(range(LOW,LOW+6*PAGE,PAGE))
        for step in range(48):
            generation,frames=decode_book(ledger);choice=rng.randrange(10);prot=rng.choice(tuple(MAP_PHASE))
            if choice<5:request=admit(length=rng.randrange(1,8*PAGE+1),prot=prot)
            else:
                first=rng.randrange(64);nr=10 if choice<8 else 11
                request=admit(nr,VA+first*PAGE,rng.randrange(1,min(8,64-first)*PAGE+1),prot)
            label=f'history-{seed}-{step}'
            _,reply,_=c.check('map',label+'-admit',request,ledger,phase='lifetime')
            _,value,first,count=struct.unpack('<4Q',reply)
            if not count:continue
            nr=struct.unpack_from('<Q',request,8)[0]
            op=MAP_PHASE[prot] if nr==9 else PROTECT_PHASE[prot] if nr==10 else 2
            chosen=[]
            if op in MAP_BITS:
                available=sorted(set(range(LOW,HIGH,PAGE))-set(frames)-reserved)
                chosen=rng.sample(available,count)
            prior=ledger
            _,_,ledger=c.check('map',label+'-transition',transition(op,first,count,generation,chosen),ledger,phase='lifetime')
            current=list(struct.unpack('<512Q',table))
            for i,frame in enumerate(frames):
                if frame:current[i]|=rng.choice((0,0x20,0x40,0x60))
            request=shadow_request(op,first,count,prior,ledger,words(*current))
            status,_,table=c.check('shadow',label+'-shadow',request,pattern(4096,seed+step),phase='lifetime')
            assert status==0;published+=1
            now_generation,now_frames=decode_book(ledger)
            assert now_generation==generation+1 and not reserved.intersection(now_frames)
            assert table[512:]==bytes(4096-512)
            if step%13==0:
                stale,_,unchanged=c.check('map',label+'-stale-replay',transition(2,first,count,generation),ledger,phase='lifetime')
                assert stale==9 and unchanged==ledger
        # Explicit full-window unmapping terminates this ordinary ledger
        # lifetime. It releases book entries only, not physical PMM ownership.
        generation,frames=decode_book(ledger)
        if any(frames):
            before=ledger
            _,_,ledger=c.check('map',f'history-{seed}-final-unmap',transition(2,0,64,generation),ledger,phase='lifetime')
            _,_,table=c.check('shadow',f'history-{seed}-final-shadow',shadow_request(2,0,64,before,ledger,table),pattern(4096,seed),phase='lifetime')
            assert decode_book(ledger)[1]==[0]*64 and table==bytes(4096);published+=1
        c.histories.append(dict(seed=SEED+seed,admission_steps=48,published_transitions=published,
            final_generation=decode_book(ledger)[0],all_book_owners_removed=True,all512_shadow_entries_zero=True,
            caller_excluded_six_initial_frames=True,physical_pages_freed=False))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if args.build_report:
        built=support.verify(json.loads(args.build_report.read_text()))
    else:
        assert args.core_compiler and args.views_compiler_dir,'provide build report or both compiler paths'
        built=support.build(output/'native',args)
    report=dict(schema='heptakernel.disk-init-anon-model-qualification.v1',status='FAIL',output=str(output),
        native_build_report=support.identity(args.build_report) if args.build_report else support.identity(output/'native/report.json'),
        native_build=built,virtual_window=[VA,VA+WINDOW],physical_policy_window=[LOW,HIGH],
        component_graph_only=True,actual_runtime_graph=False,default_mmap_integrated=False,
        guest_boots=0,syscalls_executed=0,physical_pages_allocated=0,physical_pages_zeroed=0,
        live_page_tables_modified=0,pmm_membership_authenticated=False,full_linux_acceptance='HOLD')
    try:
        sources={str(p.relative_to(ROOT)):support.identity(p) for p in support.source_paths()+[Path(__file__).resolve()]}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(Path(row['path']).read_bytes())
        report['source_inputs']=sources;report['adaptation_review']=adaptation_review()
        report['tools']=dict(python=support.identity(Path(sys.executable).resolve()))
        trace=output/'trace.jsonl.gz'
        with gzip.open(trace,'wt',encoding='utf-8') as stream:
            c=Campaign(built,stream);admission_cases(c);transition_cases(c);shadow_cases(c);histories(c)
        assert set(c.statuses['map'])=={0,1,2,3,4,6,7,9,10}
        assert set(c.statuses['shadow'])=={0,1,2,3,4,5,6}
        assert all(row['all512_shadow_entries_zero'] for row in c.histories)
        support.verify(built)
        for name,row in sources.items():
            assert support.identity(row['path'])==row
            assert support.sha((output/'inputs'/name).read_bytes())==row['sha256']
        assert support.identity(report['tools']['python']['path'])==report['tools']['python']
        report.update(status='PASS',counts=dict(c.counts),native_status_counts={k:dict(v) for k,v in c.statuses.items()},
            ordinary_lifetimes=c.histories,trace=support.identity(trace),all_sources_tools_objects_reread=True,
            complete_request_reply_state_compared=True,readonly_requests_retained=True,all_canaries_retained=True,
            state_mutation_on_refusal=False,partial_mprotect_prefix_observed=True,
            unowned_shadow_entries_exact_zero=True,shadow_ad_bits_are_authored_host_inputs=True,
            provider_scope='ordinary book/shadow transformation only; no physical allocator, zeroer, hardware publisher or syscall coordinator')
    except BaseException as error:report['error']=repr(error);raise
    finally:support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],counts=report['counts'],full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
