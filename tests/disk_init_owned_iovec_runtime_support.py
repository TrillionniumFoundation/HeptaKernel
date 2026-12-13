#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal disk workloads and independent owned-vector memory expectations."""
from __future__ import annotations
import copy, struct
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_owned_stat_runtime_support as common
import disk_init_owned_iovec_model as vectors
import disk_init_owned_piov_model as positioned_vectors
import disk_init_owned_piov2_model as rwf_vectors
from disk_init_owned_piov2_scratch import RwfScratch
import test_disk_init_pio_providers as pio_reference
import author_disk_init_owned_iovec as layout
PAGE, ANON, MASK, HIGH = rw.PAGE, rw.ANON, rw.MASK, rw.HIGH
ROOT, words, sha = support.ROOT, support.words, support.sha
PRIVATE_REQUEST, PLANNER_REQUEST, PLAN = rw.PRIVATE_REQUEST, rw.PLANNER_REQUEST, rw.PLAN
PATH_REQUEST, PATH_PLAN = common.PATH_REQUEST, common.PATH_PLAN
STAT_BYTES, GUARD, SNAPSHOT_BYTES = common.STAT_BYTES, common.GUARD, common.SNAPSHOT_BYTES


def plan(variant):
    rows=[];slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,action=0,snapshot=0,wanted=None,**more):
        nonlocal slot
        row=dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,r10=r10&MASK,
            r8=r8&MASK,r9=r9&MASK,action=action|(snapshot<<16)|(slot<<24),fill_count=0,
            snapshot_count=snapshot,snapshot_slot=slot if snapshot else 0,guard_bytes=GUARD,**more)
        if snapshot:slot+=1
        if wanted is not None:row['expected_result']=wanted
        rows.append(row)
    def v(label,nr,table,entries=(),*,fd=0,count=None,seed=True,snapshot=0,wanted=None,high=False):
        assert len(entries)<=2
        count=len(entries) if count is None else count
        mode=1 if seed and entries else 0
        if len(entries)==2 and entries[1][1]==1<<63:mode=2
        second=entries[1][1] if len(entries)==2 and mode!=2 else 0
        assert second<65536
        action=(mode<<32)|(len(entries)<<40)|(second<<48) if mode else 0
        add(label,nr|(HIGH if high else 0),fd,table,count,
            entries[0][0] if entries else 0,entries[0][1] if entries else 0,
            entries[1][0] if len(entries)>1 else 0,action=action,snapshot=snapshot,wanted=wanted,
            seed_vectors=[list(pair) for pair in entries] if seed else [])
    def bulk(label,nr,table,seed_count,last=(0,0),*,count=1024,wanted=None):
        add(label,nr,0,table,count,last[0],last[1],0,action=(3<<32)|(seed_count<<48),wanted=wanted,
            seed_vectors=[[0,0]]*(seed_count-1)+[list(last)])
    def fill(label,address,count):add(label,39,0,address,count,action=4<<32,wanted=1,seed_fill=count)
    def seek(label,fd,offset=0,whence=0,wanted=None):add(label,8,fd,offset,whence,wanted=wanted)
    def mmap(n):add('map-'+str(n),9,0,n*PAGE,3,0x22,MASK)
    def unmap(first,n):add('unmap-'+str(first)+'-'+str(n),11,ANON+first*PAGE,n*PAGE,wanted=0)
    def protect(first,n,rights):add('protect-'+str(first)+'-'+str(n)+'-'+str(rights),10,ANON+first*PAGE,n*PAGE,rights,wanted=0)
    initial=support.DATA+8192+512;itable=support.DATA+12288+17
    add('open-alpha-rw',2,support.COPY+32,2|(512 if variant=='d' else 0),wanted=0)
    # Workload cases are ordinary user requests; the kernel has no test labels.
    if variant=='a':
        add('dup-shared-alpha',32,0,wanted=1)
        fill('seed-initial-source',initial,256)
        v('writev-initial-and-legacy',20,itable,[(initial,13),(support.COPY+128,7)],wanted=20,high=True,snapshot=48)
        seek('rewind-alpha',0,wanted=0)
        v('readv-cross-initial-table',19,support.DATA+12288-7,[(initial+256,3),(support.STACK+3300,17)],wanted=20,snapshot=48)
        seek('shared-cursor-twenty',1,0,1,wanted=20)
        mmap(3);unmap(1,1);mmap(2)
        edge=ANON+4*PAGE;table=ANON+3*PAGE+256
        fill('seed-anonymous-source',ANON+3*PAGE+128,96)
        v('writev-noncontiguous-table',20,edge-11,[(initial,17),(ANON+3*PAGE+128,31)],wanted=48,snapshot=48)
        seek('rewind-before-table-alias',0,wanted=0)
        v('readv-overwrites-imported-table',19,edge-11,[(edge-7,31),(initial+256,9)],wanted=40,snapshot=48)
        seek('shared-cursor-forty',1,0,1,wanted=40)
        v('seed-permission-vectors',19,table,[(edge-7,31)],wanted=31)
        protect(4,1,1)
        v('readv-positive-prefix-before-readonly',19,table,count=1,seed=False,wanted=7)
        v('writev-reads-readonly-page',20,table,count=1,seed=False,wanted=31)
        protect(3,1,1)
        v('readv-first-byte-readonly',19,table,count=1,seed=False,wanted=-14)
        v('writev-reads-both-readonly',20,table,count=1,seed=False,wanted=31)
        protect(3,2,0)
        v('readv-none-table',19,table,count=1,seed=False,wanted=-14)
        v('fd-before-count-and-table',19,MASK,fd=7,count=1025,seed=False,wanted=-9)
        v('zero-count-ignores-pointer',19,MASK,count=0,seed=False,wanted=0)
        protect(3,2,3)
        v('legacy-table-with-owned-buffer',20,support.COPY+512,[(ANON+3*PAGE+128,17),(support.COPY+800,13)],wanted=30)
        add('close-shared-alias',3,1,wanted=0);add('close-alpha',3,0,wanted=0);unmap(0,5)
    elif variant=='b':
        mmap(2);table=ANON+128
        v('negative-before-next-page',19,ANON+PAGE-16,[(initial,1<<63)],count=2,wanted=-22)
        protect(1,1,0)
        v('negative-before-later-table-hole',19,ANON+PAGE-16,count=2,seed=False,wanted=-22)
        v('length-word-fault-before-value',19,ANON+PAGE-8,count=1,seed=False,wanted=-14)
        v('seed-negative-base-word',19,ANON,[(1<<63,0)],count=0,wanted=0)
        v('base-word-fault-before-negative',19,ANON-8,count=1,seed=False,wanted=-14)
        protect(1,1,3)
        v('later-negative-before-earlier-range',19,table,[(vectors.USER_MAX,1),(initial,1<<63)],wanted=-22)
        v('zero-length-invalid-base',20,table,[(1<<63,0),(initial,1)],wanted=-14)
        v('too-many-before-pointer',19,MASK,count=1025,seed=False,wanted=-22)
        v('fd-before-zero-count',20,MASK,fd=7,count=0,seed=False,wanted=-9)
        add('open-beta-readonly',2,support.COPY+64,0,wanted=1)
        v('mode-before-count',20,MASK,fd=1,count=1025,seed=False,wanted=-9)
        v('high-count-and-number',19,table,[(ANON+PAGE+128,13)],count=HIGH|1,high=True,wanted=13)
        seek('rewind-before-single-clamp',0,wanted=0)
        v('single-huge-length-clamped',19,table,[(ANON+PAGE,vectors.SIGNED_MAX)])
        v('multi-huge-range-not-clamped',19,table,[(ANON+PAGE,vectors.SIGNED_MAX),(0,0)],wanted=-14)
        seek('seek-near-signed-limit',0,vectors.SIGNED_MAX-1,wanted=vectors.SIGNED_MAX-1)
        v('logical-total-before-eof',19,table,[(initial,3)],wanted=-22)
        v('zero-total-near-signed-limit',19,table,[(vectors.USER_MAX,0)],wanted=0)
        add('close-beta',3,1,wanted=0);add('close-alpha',3,0,wanted=0);unmap(0,2)
    elif variant=='c':
        mmap(3);unmap(1,1);mmap(6)
        table=ANON+3*PAGE+7;data=ANON+8*PAGE+31
        fill('seed-last-vector-data',data,64)
        bulk('readv-all-1024-zero',19,table,1024,wanted=0)
        bulk('writev-last-of-1024',20,table,1024,(data,13),wanted=13)
        seek('rewind-before-1024-read',0,wanted=0)
        bulk('readv-last-of-1024',19,table,1024,(data,17),wanted=17)
        protect(3,5,1)
        v('readonly-full-five-page-table',19,table,count=1024,seed=False,wanted=17)
        v('writev-readonly-full-table',20,table,count=1024,seed=False,wanted=17)
        protect(7,1,0)
        v('last-table-page-none',19,table,count=1024,seed=False,wanted=-14)
        protect(3,5,3)
        bulk('seed-negative-in-third-chunk',19,table,768,(0,1<<63),wanted=-22)
        protect(7,1,0)
        v('negative-precedes-fourth-chunk-fault',20,table,count=1024,seed=False,wanted=-22)
        protect(7,1,3)
        bulk('full-table-output-alias',19,table,1024,(table+16,13),wanted=13)
        add('close-alpha',3,0,wanted=0);unmap(0,9)
    elif variant=='d':
        mmap(3);table=ANON+128;data=ANON+2*PAGE+128
        fill('seed-sparse-source',data,96)
        seek('seek-sparse-position',0,64,wanted=64)
        v('zero-prefix-sparse-writev',20,table,[(ANON+5*PAGE,8)],wanted=-14)
        seek('cursor-after-zero-prefix',0,0,1,wanted=64)
        seek('rewind-sparse-gap',0,wanted=0)
        v('read-back-zero-filled-gap',19,table,[(ANON+2*PAGE+256,64)],wanted=64)
        seek('seek-second-sparse-position',0,80,wanted=80)
        v('positive-prefix-sparse-writev',20,table,[(data,3),(ANON+5*PAGE,8)],wanted=3)
        seek('rewind-sparse-result',0,wanted=0)
        v('read-back-sparse-prefix',19,table,[(ANON+2*PAGE+256,96)],wanted=83)
        add('open-alpha-append',2,support.COPY+32,2|1024,wanted=1)
        add('dup-append-description',32,1,wanted=2)
        seek('set-original-append-cursor',1,7,wanted=7)
        v('append-one-commit-two-vectors',20,table,[(data,5),(data+5,7)],fd=1,wanted=12)
        seek('shared-append-cursor',2,0,1,wanted=95)
        seek('rewind-before-readonly-prefix',0,wanted=0)
        v('seed-cross-page-destination',19,table,[(ANON+PAGE-5,13)],wanted=13)
        protect(1,1,1)
        v('readv-stops-at-readonly-page',19,table,count=1,seed=False,wanted=5)
        seek('seek-past-eof',0,PAGE,wanted=PAGE)
        v('eof-before-missing-data',19,table,[(ANON+5*PAGE,8)],wanted=0)
        v('capacity-before-missing-data',20,table,[(ANON+5*PAGE,8)],wanted=-28)
        seek('append-cursor-near-limit',1,vectors.SIGNED_MAX-1,wanted=vectors.SIGNED_MAX-1)
        v('full-total-before-append',20,table,[(data,3)],fd=1,wanted=-22)
        v('append-zero-preserves-cursor',20,table,[(vectors.USER_MAX,0)],fd=1,wanted=0)
        seek('alias-cursor-after-zero',2,0,1,wanted=vectors.SIGNED_MAX-1)
        add('close-all-descriptors',436,0,7,0,wanted=0);unmap(0,3)
    else:raise ValueError(variant)
    add('final-full-width-getpid',HIGH|39,wanted=1)
    assert len(rows)<=42 and support.RESULT_OFFSET+len(rows)*160<8192
    assert slot*SNAPSHOT_BYTES<3200
    return rows


PREPARE = '''    movq 56(%rbx),%rax
    shrq $32,%rax
    andl $255,%eax
    testl %eax,%eax
    jz .Lpath_filled
    cmpl $4,%eax
    je .Liov_fill
    movq 16(%rbx),%rdi
    cmpl $3,%eax
    je .Liov_bulk
    movq 32(%rbx),%rdx
    movq %rdx,(%rdi)
    movq 40(%rbx),%rdx
    movq %rdx,8(%rdi)
    movq 56(%rbx),%rcx
    shrq $40,%rcx
    andl $255,%ecx
    cmpl $2,%ecx
    jne .Lpath_filled
    movq 48(%rbx),%rdx
    movq %rdx,16(%rdi)
    movq 56(%rbx),%rdx
    shrq $48,%rdx
    cmpl $2,%eax
    jne .Liov_second
    movabsq $0x8000000000000000,%rdx
.Liov_second:
    movq %rdx,24(%rdi)
    jmp .Lpath_filled
.Liov_bulk:
    movq 56(%rbx),%rcx
    shrq $48,%rcx
    shlq $1,%rcx
    xorl %eax,%eax
    rep stosq
    movq 32(%rbx),%rax
    movq %rax,-16(%rdi)
    movq 40(%rbx),%rax
    movq %rax,-8(%rdi)
    jmp .Lpath_filled
.Liov_fill:
    movq 16(%rbx),%rdi
    movq 24(%rbx),%rcx
    movq USER_COUNTER,%rax
    imulq $17,%rax,%rax
    addq $0x35,%rax
.Liov_fill_byte:
    movb %al,(%rdi)
    addb $29,%al
    incq %rdi
    loop .Liov_fill_byte
    jmp .Lpath_filled
'''


def user_program(output,frozen,variant):
    return common.user_program(output,frozen,variant,rows=plan(variant),before_path=PREPARE)


class Memory(common.Memory):
    def read_prefix(self,address,count):
        if support.COPY<=address<support.COPY+PAGE:
            return bytes(self.legacy[address-support.COPY:address-support.COPY+min(count,support.COPY+PAGE-address)])
        out=bytearray()
        while len(out)<count:
            current=address+len(out);row=self.page(current)
            if row is None:break
            offset=current%PAGE;amount=min(count-len(out),PAGE-offset)
            out.extend(row[0][offset:offset+amount])
        return bytes(out)

    def write_prefix(self,address,data):
        if support.COPY<=address<support.COPY+PAGE:
            amount=min(len(data),support.COPY+PAGE-address)
            self.legacy[address-support.COPY:address-support.COPY+amount]=data[:amount];return amount
        done=0
        while done<len(data):
            current=address+done;row=self.page(current,writing=True)
            if row is None:break
            amount=min(len(data)-done,PAGE-current%PAGE)
            self.write(current,data[done:done+amount],access=False);done+=amount
        return done


def vector_call(memory,saved,state,stage,extra):
    """Model private scratch bytes, checked against the separate semantic oracle."""
    expected_memory=copy.deepcopy(memory);model=rw.decode_file_state(state)
    number,fd,table,count=(struct.unpack_from('<Q',saved,at)[0] for at in (0,24,32,40))
    writing=(number&0xffffffff) in (20,296,328)
    per_call=(number&0xffffffff) in (327,328)
    file_offset=struct.unpack_from('<Q',saved,64)[0]
    rwf_flags=struct.unpack_from('<Q',saved,56)[0]
    positioned=(number&0xffffffff) in (295,296) or per_call and file_offset!=MASK
    before_state=state
    model.owned_pin=struct.unpack_from('<4Q',state,8992)
    answer,facts=(rwf_vectors.operate(model,writing,fd,expected_memory,table,count,file_offset,rwf_flags) if per_call else
        positioned_vectors.operate(model,writing,fd,expected_memory,table,count,file_offset)
        if positioned else vectors.operate(model,writing,fd,expected_memory,table,count))
    extra=bytearray(extra);stage=bytearray(stage);events=[]
    def put(at,*values):extra[at-layout.VM_CONTEXT_BYTES:at-layout.VM_CONTEXT_BYTES+8*len(values)]=words(*values)
    def store(at,data):extra[at-layout.VM_CONTEXT_BYTES:at-layout.VM_CONTEXT_BYTES+len(data)]=data
    def get(at):return struct.unpack_from('<Q',extra,at-layout.VM_CONTEXT_BYTES)[0]
    def read(at,n):return bytes(extra[at-layout.VM_CONTEXT_BYTES:at-layout.VM_CONTEXT_BYTES+n])
    rwf=RwfScratch(writing,fd,file_offset,rwf_flags,store,get,read)
    scalar=bytearray(saved+bytes(8));struct.pack_into('<Q',scalar,0,(17 if positioned else 0)+int(writing))
    struct.pack_into('<Q',scalar,32,support.COPY);struct.pack_into('<Q',scalar,40,0)
    store(layout.SCALAR_AT,scalar)
    def admission():
        nonlocal stage
        if per_call and struct.unpack_from('<Q',scalar,40)[0]:
            result,updated=rwf.admission(bytes(scalar),state,bytes(stage))
            stage=bytearray(updated);return result
        if positioned:
            if writing:return pio_reference.admission.expected(bytes(scalar),state)
            row=pio_reference.expected('stage',bytes(scalar),bytes(stage),state)
            stage=bytearray(row[2]);return support.host.signed(row[0])
        if writing:return rw.write_reference.admission.expected(bytes(scalar),state)
        row=rw.read_reference.expected('stage',bytes(scalar),bytes(stage),state)
        stage=bytearray(row[2]);return support.host.signed(row[0])
    def copying(address,amount,direction,kind):
        nonlocal stage
        request=words(int.from_bytes(b'HKUCQ001','little'),1,direction,address,amount,0,0,0)
        store(layout.COPY_REQUEST_AT,request)
        segments=[];legacy=support.COPY<=address<support.COPY+PAGE
        if legacy:copied=min(amount,support.COPY+PAGE-address)
        else:
            copied,encoded,segments=memory.copy_plan(direction,address,amount)
            if copied>=0:store(layout.COPY_PLAN_AT,encoded)
        if copied>=0:
            if direction:assert memory.write_prefix(address,bytes(stage[:copied]))==copied
            else:
                part=memory.read_prefix(address,copied);assert len(part)==copied;stage[:copied]=part
        events.append(dict(kind=kind,address=address,amount=amount,direction=direction,copied=copied,segments=segments,legacy=legacy))
        return copied
    admitted=admission();value=admitted
    if admitted==0:
        count&=0xffffffff
        if count>1024:value=-22
        else:
            put(layout.CONTROL_AT,count);value=0
            if count:
                if not vectors.address_ok(table,count*16):value=-14
                else:
                    for offset in range(0,count*16,PAGE):
                        needed=min(PAGE,count*16-offset);copied=copying(table+offset,needed,0,'import')
                        if copied<0:value=copied;break
                        store(layout.TABLE_AT+offset,stage[:copied])
                        if any(get(layout.TABLE_AT+offset+i+8)>vectors.SIGNED_MAX for i in range(0,copied//16*16,16)):
                            value=-22;break
                        if copied!=needed:value=-14;break
                    else:
                        total=0
                        for i in range(count):
                            base,length=get(layout.TABLE_AT+i*16),get(layout.TABLE_AT+i*16+8)
                            if not vectors.address_ok(base,min(length,vectors.RW_MAX) if count==1 else length):value=-14;break
                            total+=min(length,vectors.RW_MAX-total)
                        else:
                            value=0
                            if total:
                                graph=rw.decode_file_state(state);desc=graph.ofds[graph.fds[fd&0xffffffff][1]]
                                position=file_offset if positioned else desc[2]
                                if position>vectors.SIGNED_MAX or total>vectors.SIGNED_MAX-position:value=-22
                                else:
                                    struct.pack_into('<Q',scalar,40,min(total,PAGE));store(layout.SCALAR_AT,scalar)
                                    put(layout.CONTROL_AT+8,total);admitted=admission();value=admitted
                                    if admitted>0:
                                        put(layout.CONTROL_AT+16,admitted)
                                        if not writing:store(layout.PAYLOAD_AT,stage[:admitted])
                                        done=0
                                        for i in range(count):
                                            address,length=get(layout.TABLE_AT+i*16),get(layout.TABLE_AT+i*16+8)
                                            needed=min(length,admitted-done)
                                            if not needed:continue
                                            if not writing:
                                                at=layout.PAYLOAD_AT-layout.VM_CONTEXT_BYTES+done;stage[:needed]=extra[at:at+needed]
                                            copied=copying(address,needed,int(not writing),'payload')
                                            if copied<0:assert copied==-14;break
                                            if writing:store(layout.PAYLOAD_AT+done,stage[:copied])
                                            done+=copied
                                            if copied!=needed or done==admitted:break
                                        struct.pack_into('<Q',scalar,128,done);store(layout.SCALAR_AT,scalar)
                                        at=layout.PAYLOAD_AT-layout.VM_CONTEXT_BYTES;stage[:done]=extra[at:at+done]
                                        if per_call:
                                            value,state,updated=rwf.commit(bytes(scalar),state,bytes(stage))
                                            row=(value,bytes(scalar),updated,state)
                                        elif positioned:row=pio_reference.expected('commit',bytes(scalar),bytes(stage),state)
                                        else:row=(rw.write_reference.expected(bytes(scalar),bytes(stage),state) if writing else
                                                  rw.read_reference.expected('commit',bytes(scalar),bytes(stage),state))
                                        value=support.host.signed(row[0]);assert row[1]==bytes(scalar);stage=bytearray(row[2]);state=row[3]
    assert value==answer,(value,answer,number,fd,table,count)
    assert state==model.encode()+state[8992:]
    if positioned:assert state[:768]==before_state[:768] and state[8992:]==before_state[8992:]
    assert memory.initial==expected_memory.initial and memory.legacy==expected_memory.legacy
    assert memory.vm.contents==expected_memory.vm.contents
    return value&MASK,state,bytes(stage),bytes(extra),facts,events


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192)
    path_request,path_plan=bytes(64),bytes(192);extra=bytes(layout.CONTEXT_BYTES-layout.VM_CONTEXT_BYTES);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0';memory.legacy[30:32]=b'//'
        if call.get('seed_fill'):memory.write(call['rsi'],rw.patterned(call['seed_fill'],index))
        if call.get('seed_vectors'):memory.write(call['rsi'],b''.join(words(*entry) for entry in call['seed_vectors']))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER));number=call['nr']&0xffffffff
        before_state=state;before_stage=arena[96:];before_packet=packet;legacy_before=bytes(memory.legacy[:PAGE])
        facts=None;events=[];before_extra=extra
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif number in (19,20,295,296,327,328):
            private_request=saved+bytes(8)
            value,state,stage,extra,facts,events=vector_call(memory,saved,state,arena[96:],extra)
            arena=arena[:96]+stage
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        if 'expected_result' in call:assert support.host.signed(value)==call['expected_result'],(call['label'],support.host.signed(value),call['expected_result'])
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned);memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(call['rsi']-GUARD,call['snapshot_count'])
        memory.write(support.STACK+call['snapshot_slot']*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest));memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            snapshot_slot=call['snapshot_slot'],snapshot_address=(call['rsi']-GUARD)&MASK,output_address=call['rsi'],
            metadata=False,owned_stat=False,metadata_result=None,planner_result=None,admitted=None,copied=None,segments=[],
            copy_hash=digest,state_before=before_state,state_after=state,stage_before=before_stage,stage_after=arena[96:],
            plan_before=retained_plan,plan_after=retained_plan,stat_record=None,private_request=private_request,
            packet_before=before_packet,packet_after=packet,legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE]),
            path_owned=False,path_address=0,path_copied=None,path_segments=[],path_request=path_request,
            path_plan_before=path_plan,path_plan_after=path_plan,vector=number in (19,20,295,296,327,328),
            positioned_vector=number in (295,296) or number in (327,328) and call['r10']!=MASK,vector_facts=facts,
            vector_events=events,vector_scratch_before=before_extra,vector_scratch_after=extra))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,private_request=private_request,
        planner_request=planner_request,plan=retained_plan,path_request=path_request,path_plan=path_plan,
        vector_scratch=extra,anonymous=memory.vm.official())
