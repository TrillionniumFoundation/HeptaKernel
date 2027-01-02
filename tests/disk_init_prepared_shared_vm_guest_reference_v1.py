#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent serialized cold and brk expectations for prepared runtime guests.

Inputs are authored ELF bytes and the existing independent loader/allocator
models. Native output bytes never determine expected state or allocations.
"""
from __future__ import annotations
import struct
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_brk_policy_v1_reference as policy
import disk_init_brk_prepare_v1_reference as prepare
import test_disk_init_brk_boot_prepare_v1 as boot
import test_disk_init_brk_init as brk_init
import test_disk_init_brk_plan as brk_plan
import test_disk_init_brk_shadow as shadow
import test_disk_init_shared_config_v2 as config
import test_disk_init_shared_usercopy_plan as shared
import disk_init_prepared_shared_vm_frame_v1_host_reference as safe_frame
import disk_init_runtime_support as support
import disk_init_umask_runtime109_guest_support_v1 as fs_model

PAGE=4096
HEAP,HEAP_END=0x40008000,0x40048000
MAX=(1<<64)-1
words=shared.words
word=shared.get
put=shared.put
store=shared.store

def cold(symbols,image,initial,claimed):
    """Complete 65600-byte owner, including all private cold staging bytes."""
    owners=bytearray(65600)
    owners[4096:8192]=claimed['metadata']
    owners[40960:53248]=initial['work']
    owners[53312:]=claimed['work']
    owners[53248:53312]=words(3,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['pml4'],0,0,0,symbols['user_first'])
    request=words(symbols['anon_context'],symbols['pml4'],symbols['__kernel_end'],1)
    status,roots=config.wanted((bytes(owners),words(8),request))
    assert status==0
    status,prepared=boot.expected((image,roots[0]),(len(image),65600))
    assert status==0
    owners=bytearray(prepared[1]);ctx=owners[:40960]
    initial_brk=brk_init.initial_state(bytes(ctx[1168:1200]),word(ctx,1200))
    empty_book=shared.ownership.book()
    ctx[12288:16384]=ctx[4096:8192]
    ctx[16384:16928]=ctx[16928:17472]=empty_book
    ctx[1216:1280]=initial_brk
    ctx[544:672]=shared.coordinator.publish_packet(ctx,0)
    ctx[4096:9280]=ctx[12288:17472]
    ctx[752:816]=initial_brk
    store(ctx,256,shared.STATE_MAGIC,2,1,0,word(initial['work'],32),
          word(initial['work'],40),0,word(claimed['work'],56),0,0,0,0,0,1,0,0)
    owners[:40960]=ctx
    result=bytes(owners)
    assert shared.owner_model(result) is not None
    return result

class Model:
    """Set-based ownership transitions plus explicitly packed private receipts."""
    def __init__(self,owners):
        self.owners=bytes(owners)
        assert shared.owner_model(self.owners) is not None
        self.physical={}
        self.rows=[]
    def _finish_receipt(self,ctx,status,value,kind):
        for at,number in ((1000,status),(1008,value),(1088,word(ctx,360)),
            (1104,word(ctx,8752)),(1120,word(ctx,312)),(1136,word(ctx,768)),(1160,kind)):
            store(ctx,at,number)
    def brk(self,requested,*,number=12,rsi=0,rdx=0,r10=0,r8=MAX,r9=0):
        assert number&0xffffffff==12 and 0<=requested<=MAX
        before=self.owners;state=shared.owner_model(before);assert state is not None
        ctx=bytearray(before[:40960])
        store(ctx,384,0,12,requested,rsi,rdx,r10,r8,r9)
        status,(captured,)=policy.capture_expected((bytes(ctx),),(40960,))
        assert status==0
        ctx[:]=captured
        prepared=prepare.reference((bytes(ctx[1408:1576]),bytes(ctx[752:816]),bytes(ctx[1584:1744])))
        assert prepared['status']==0
        ctx[1584:1744]=prepared['after'][2]
        disposition=prepared['admission'];old=word(ctx,784)
        if disposition:
            assert disposition in (1,2)
            value=old;route='query-or-policy-refusal'
        else:
            ctx[816:944]=ctx[1616:1744]
            plan=struct.unpack_from('<16Q',ctx,816)
            decision,target,count=plan[3],plan[4],plan[9]
            first=(plan[7]-HEAP)//PAGE if count else 0
            epoch,hg,free,be=(word(ctx,at) for at in (360,8752,312,768))
            receipt=[int.from_bytes(b'HKBKR001','little'),1,12,0,old,decision,first,count,
                count if decision==2 else 0,0,0,0,MAX,epoch,epoch,hg,hg,free,free,be,be,0,0,0]
            store(ctx,976,*receipt)
            if not count:
                value,after=brk_plan.prediction('finish',(bytes(ctx[752:816]),bytes(ctx[816:944])),(64,128),0)
                assert value==target
                ctx[752:816]=after[0]
                self._finish_receipt(ctx,0,value,int(value!=old))
                route='byte-only' if value!=old else 'unchanged'
            else:
                assert decision in (2,3) and epoch<MAX and hg<MAX
                value,after=brk_plan.prediction('finish',(bytes(ctx[752:816]),bytes(ctx[816:944])),(64,128),0)
                assert value==target
                ctx[1216:1280]=after[0]
                ctx[12288:17472]=ctx[4096:9280]
                used=word(ctx,288)
                def pmm(operation,argument=0):
                    store(ctx,480,operation,argument,0,0)
                    reply,metadata,change=shared.coordinator.allocator_transition(
                        bytes(ctx[12288:12288+used]),operation,argument)
                    ctx[512:536]=reply;ctx[12288:12288+len(metadata)]=metadata
                    return struct.unpack('<3Q',reply),change
                answer,_=pmm(2)
                assert answer==(0,free,MAX)
                old_frames=list(state['heap']);frames=list(old_frames)
                if decision==2:
                    assert free>=count
                    for i in range(count):
                        ctx[20480:24576]=ctx[12288:16384]
                        (status,pa,arena),_=pmm(0,1)
                        assert status==0 and frames[first+i]==0
                        frames[first+i]=pa
                        store(ctx,672,shared.coordinator.ZERO_MAGIC,1,pa,arena,used,
                            shared.coordinator.LOW,shared.coordinator.HIGH,0)
                        store(ctx,9312+i*8,pa)
                        self.physical[pa]=bytes(PAGE)
                    store(ctx,1048,count,count)
                    store(ctx,1144,count)
                else:
                    for i in range(count):
                        pa=frames[first+i];assert pa
                        (status,actual,arena),_=pmm(1,pa)
                        assert status==0 and actual==pa
                        frames[first+i]=0
                    store(ctx,1152,count)
                operation=1 if decision==2 else 2
                store(ctx,9280,operation,first,count,hg)
                ctx[16928:17472]=shared.ownership.book(frames,hg+1)
                store(ctx,448,0,hg+1,first,count)
                assert shared.combined.model(before[40960:53248],before[53312:],bytes(ctx[12288:17472]))['status']==0
                free_after=free-count if decision==2 else free+count
                answer,_=pmm(2);assert answer==(0,free_after,MAX)
                active=word(ctx,280)
                current,candidate=((word(ctx,80),word(ctx,88)) if active==0 else (word(ctx,88),word(ctx,80)))
                packet=words(int.from_bytes(b'HKBKP001','little'),1,decision,
                    word(ctx,32),word(ctx,40),word(ctx,48),word(ctx,56),current,candidate,
                    word(ctx,16),word(ctx,24),HEAP,64,shared.coordinator.LOW,
                    shared.coordinator.HIGH,word(ctx,64))
                packet+=bytes(ctx[752:944])+bytes(ctx[8736:9280])+bytes(ctx[16928:17472])
                packet+=before[53312+128:53312+176]+bytes(80)
                assert len(packet)==1536
                ctx[2048:3584]=packet
                proposed,reason=shadow.model(packet[128:1408]);assert reason=='admitted'
                ctx[944:976]=proposed['reply']
                candidate_at=36864 if active==0 else 32768
                ctx[candidate_at:candidate_at+PAGE]=proposed['shadow']
                store(ctx,1064,1,0)
                ctx[4096:9280]=ctx[12288:17472]
                ctx[752:816]=ctx[1216:1280]
                store(ctx,312,free_after);store(ctx,368,sum(bool(pa) for pa in frames));store(ctx,360,epoch+1)
                value=target;self._finish_receipt(ctx,0,value,2)
                route='grow' if decision==2 else 'shrink'
        self.owners=bytes(ctx)+before[40960:]
        assert shared.owner_model(self.owners) is not None
        row=dict(number=number,requested=requested,result=value,route=route,
            before=before,after=self.owners,disposition=disposition)
        self.rows.append(row)
        return row
    def anonymous_safe(self,nr,args):
        before=self.owners;ctx=bytearray(before+bytes(81920-65600))
        store(ctx,384,0,nr,*args)
        value,after,route=safe_frame.vm_result(bytes(ctx))
        self.owners=after[:65600]
        assert shared.owner_model(self.owners) is not None
        row=dict(number=nr,result=value,route=route,before=before,after=self.owners)
        self.rows.append(row);return row

def sample():
    fixture=shared.coordinator.fixture([(shared.coordinator.LOW,128*PAGE,1,1)])
    symbols=dict(__kernel_start=0x100000,__kernel_end=0x358000,pml4=0x200000,
        anon_context=0x280000,user_first=0x230000)
    owners=cold(symbols,policy.accepted_image(filesz=256),fixture['pool'],fixture['claim'])
    return Model(owners)

def plan(variant='a',prefix=None):
    """Interleave heap transitions with retained VFS, identity and umask calls."""
    assert variant in ('a','b')
    calls=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0):
        calls.append(dict(label=label,nr=nr&MAX,rdi=rdi&MAX,rsi=rsi&MAX,
            rdx=rdx&MAX,r10=r10&MAX,fill=0x31+len(calls)))
    add('bootstrap-umask',95,0o022)
    add('identity-before-heap',39)
    add('initial-brk-query',12)
    add('below-minimum-brk',12,HEAP-1)
    add('grow-one-page',12,HEAP+17)
    add('query-one-page',12)
    add('open-with-live-heap',2,support.COPY+32)
    add('read-with-live-heap',0,0,support.COPY+512,37 if variant=='a' else 43)
    add('seek-with-live-heap',8,0,0,0)
    add('close-with-live-heap',3)
    add('grow-two-pages',12,HEAP+8192-9)
    add('same-page-byte-growth',12,HEAP+8192-3)
    add('shrink-one-page',12,HEAP+13)
    add('high-number-brk-query',(1<<63)|12)
    add('mprotect-policy-refusal',10,shared.ANON,4096,4)
    add('mmap-empty-with-legacy-registers',9,0,0,3,0x22)
    add('munmap-unmapped',11,shared.ANON,4096)
    add('change-umask-with-live-heap',95,0o077)
    add('release-all-heap',12,HEAP)
    add('above-ceiling-brk',12,HEAP_END+1)
    add('final-brk-query',12)
    add('repeat-high-argument-mask',(1<<32)|95,(1<<63)|0o077)
    add('unknown-call',9999)
    add('identity-after-heap-release',(1<<63)|39)
    assert len(calls)==24
    if prefix is not None:
        assert type(prefix) is int and 1<=prefix<=len(calls)
        calls=calls[:prefix]
    return calls

def expected(fixture,symbols,initial,claimed):
    """Predict every return register and owner byte from authored inputs only."""
    program=fixture['program'];unit=program['plan'];goal=program['actual_syscall_goal']
    assert 0<len(unit)<=goal<=88 and goal%len(unit)==0
    calls=unit*(goal//len(unit));image=Path(program['path']).read_bytes()
    assert support.sha(image)==program['sha256'] and len(image)==program['bytes']
    payloads=[]
    for name in ('/vfs/alpha.bin','/vfs/beta.bin'):
        row=fixture['files'][name];value=Path(row['payload_path']).read_bytes()
        assert len(value)==row['size'] and support.sha(value)==row['sha256'];payloads.append(value)
    vm=Model(cold(symbols,image,initial,claimed));initial_owners=vm.owners
    vfs=support.host.imported_model(*payloads);state=support.host.canonical(vfs)
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private=bytes(136);rows=[];history=fs_model.fs_sequence(calls)
    for i,(call,fs) in enumerate(zip(calls,history,strict=True)):
        regs=dict(support.raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],
            rdx=call['rdx'],r10=call['r10'],rcx=program['symbols']['user_return'],
            r11=0x202,rsp=support.USER_RSP)
        raw=words(*(regs[n] for n in support.raw.RAW_ORDER),
            program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(regs[n] for n in support.raw.SAVED_ORDER))
        user=bytearray(words(support.call_fill_word(call))*512)
        user[32:40],user[64:72]=b'alpha\0\0\0',b'beta\0\0\0\0'
        nr=call['nr']&0xffffffff;before=vm.owners
        args=tuple(regs[n] for n in ('rdi','rsi','rdx','r10','r8','r9'))
        if fs['selected']:
            value=fs['result'];private=saved+bytes(8);adapter=bytes(16);route='umask'
        elif nr==12:
            transition=vm.brk(args[0],number=call['nr'],rsi=args[1],rdx=args[2],
                r10=args[3],r8=args[4],r9=args[5])
            value=transition['result'];route='brk-'+transition['route'];adapter=words(1,value)
        elif nr in (9,10,11):
            transition=vm.anonymous_safe(nr,args)
            value=transition['result'];route=transition['route'];adapter=words(1,value)
        elif nr in safe_frame.IDENTITIES:
            value=safe_frame.IDENTITIES[nr];route='identity';adapter=words(1,value)
        else:
            value,packet,arena,state=support.unified.model_result(vfs,saved+namespace,
                bytes(user)+arena[4096:],state)
            user[:]=arena[:4096];route='VFS';adapter=words(1,value)
        after=dict(regs,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        rows.append(dict(index=i,cycle=0,label=call['label'],number=nr,full_number=call['nr'],
            result=value,signed_result=support.host.signed(value),saved=saved,
            raw_after=raw[:112]+words(value)+raw[120:],user_registers=returned,user=bytes(user),
            packet=packet,arena=arena,state=state,adapter_request=adapter,fs=fs,
            private_request=private,route=route,owners_before=before,owners_after=vm.owners))
    return completed(fixture,rows,vm,initial_owners,private)

def completed(fixture,rows,vm,initial_owners,private):
    program=fixture['program'];image=Path(program['path']).read_bytes();last=rows[-1]
    context=support.host.namespace()+last['packet']+last['arena']+last['state']+last['saved']+last['adapter_request']+bytes(32)
    assert len(context)==13712
    data=bytearray(support.DATA_BYTES);data[:256]=image[4096:4352]
    data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],support.CODE+64,0,program['token'])
    data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
    for row in rows:
        i=row['index'];data[support.RESULT_OFFSET+i*160:support.RESULT_OFFSET+(i+1)*160]=row['user_registers']
        data[support.HASH_OFFSET+i*8:support.HASH_OFFSET+(i+1)*8]=words(support.page_digest(row['user'],i))
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=last['user_registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET+8]=words(len(rows))
    data[support.DONE_OFFSET:support.DONE_OFFSET+8]=words(program['token'])
    stack=bytearray(support.expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
    return dict(rows=rows,owners=vm.owners,initial_owners=initial_owners,physical=vm.physical,
        owner_state=shared.owner_model(vm.owners),fs=last['fs']['after'],private_request=private,
        context=context,state=last['state'],data=bytes(data),stack=bytes(stack),code=image[:4096])

def check():
    model=sample();first=model.owners;returns=[]
    requests=(0,HEAP-1,HEAP+17,0,HEAP+8192-9,HEAP+8192-3,HEAP+13,HEAP,HEAP_END+1,0)
    expected=(HEAP,HEAP,HEAP+17,HEAP+17,HEAP+8192-9,HEAP+8192-3,HEAP+13,HEAP,HEAP,HEAP)
    for request,wanted in zip(requests,expected,strict=True):
        row=model.brk(request);assert row['result']==wanted;returns.append(wanted)
    final=shared.owner_model(model.owners)
    assert final['heap']==[0]*64 and final['free']==shared.owner_model(first)['free']
    assert model.owners[4096:8192]==first[4096:8192]
    assert final['heap_generation']==5 and final['byte_epoch']==6 and final['generation']==5
    assert model.owners[40960:]==first[40960:]
    return dict(status='MODEL_PASS',brk_steps=len(requests),returns=returns,
        complete_owner_bytes_per_step=65600,subject_native_calls=0,privileged_executions=0,guest_executions=0)

if __name__=='__main__':
    import json
    print(json.dumps(check(),sort_keys=True))
