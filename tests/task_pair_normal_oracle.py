#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent normal-data oracle for the isolated task-pair guest.

This module never loads or calls native code. Its small user-instruction
interpreter only explains the immutable, source-bound fixture program.
Hardware observations are supplied by the separate read-only guest driver.
"""
from __future__ import annotations
import collections, json, re, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_disk_init_boot_stack as decode_engine
MASK=(1<<64)-1
LEDGER_MAGIC=0x3130304c54414948
AUTHORITY_MAGIC=0x3130415054414948
READY=0x3130505754414948
REGISTERS=('r15','r14','r13','r12','r11','r10','r9','r8',
           'rdi','rsi','rbp','rbx','rdx','rcx','rax','rip','cs','rflags','rsp','ss')
TRACE_BYTES=11136
TRACE_LIMIT=16
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def words(*values):return struct.pack('<'+'Q'*len(values),*(x&MASK for x in values))
def initial_authority(config,frames):
    assert len(config)==128 and len(frames)==320
    c=struct.unpack('<16Q',config)
    assert c[:2]==(0x3130435054414948,1)
    a=bytearray(1280)
    a[:64]=words(AUTHORITY_MAGIC,1,1,0,3,0,0,0)
    a[64:192]=config
    a[192:256]=words(c[2],c[3],c[2],0,0,1,c[6],320)
    a[256:320]=words(c[4],c[5],c[4],c[2],c[3],2,c[7],480)
    a[320:640]=frames
    a[640:768]=words(LEDGER_MAGIC,1,1,c[2],c[3],c[2],
        c[4],c[5],c[2],c[3],1,0,0,0,c[4],0)
    return bytes(a)
def initial_pages():
    parent=bytearray(12288);child=bytearray(12288)
    struct.pack_into('<I',parent,256,0xdeadbeef)
    put(parent,0x1ff8,0x41414141);put(child,0x2ff8,0x42424242)
    return parent,child
def canonical_wait(q,ledger):
    version,epoch,parent,inc,pid,options,z0,z1=struct.unpack('<8Q',q)
    assert version==1 and z0==z1==0
    options&=0xffffffff;low=pid&0xffffffff
    assert options&~0xe000000b==0 and low!=0x80000000
    assert options in (0,1)
    selected=low if low<0x80000000 else low-(1<<32)
    assert selected==-1 or selected>0
    assert (epoch,parent,inc)==tuple(word(ledger,at) for at in (16,24,32))
    return words(1,epoch,parent,inc,0 if selected==-1 else 1,
                 0 if selected==-1 else selected,options,0)
def planned(canonical,ledger):
    state=word(ledger,80)
    if state in (0,3) or (word(canonical,32)==1 and word(canonical,40)!=word(ledger,48)):
        disposition,result,status=2,-10,0
    elif state==2:
        disposition,result,status=3,word(ledger,48),word(ledger,88)
    else:
        assert state==1
        disposition,result,status=(1 if word(canonical,48) else 0),0,0
    return words(READY,1,64,128,288,disposition,result,status)+canonical+ledger+words(
        disposition==3,disposition!=0,disposition==3,0)
def selected(a,next_slot):
    current=word(a,24);assert current in (0,1) and next_slot in (0,1)
    if current!=next_slot and word(a,232+64*current)==1:put(a,232+64*current,2)
    put(a,232+64*next_slot,1);put(a,24,next_slot);put(a,56,next_slot)
    put(a,32,sum((1<<i) for i in (0,1) if word(a,232+64*i) in (1,2)))
    return next_slot
def apply_wait(a,page,*,waking):
    ledger=bytes(a[640:768])
    q=words(1,word(ledger,16),word(a,192),word(a,200),word(a,384),word(a,416),0,0)
    canonical=canonical_wait(q,ledger);plan=planned(canonical,ledger)
    a[768:832]=q;a[832:1184]=canonical+plan
    pointer=word(a,392)
    assert pointer in (0,0x600100) and word(a,360)==0
    disposition=word(plan,40)
    if disposition==0:
        assert not waking and word(a,296)==2
        put(a,232,3);put(a,40,1);put(a,48,pointer)
        return selected(a,1),dict(raw_wait=1,terminal_plan=1)
    if disposition==3:
        epoch=word(ledger,16)+1
        for at,value in ((744,epoch),(720,3),(656,epoch),(296,5)):put(a,at,value)
    reply=words(disposition,word(plan,48),word(plan,56),word(plan,272))
    a[1248:1280]=reply
    if word(reply,24) and pointer:struct.pack_into('<I',page,256,word(reply,16)&0xffffffff)
    put(a,432,word(reply,8));put(a,40,0);put(a,48,0)
    if waking:put(a,232,2)
    return selected(a,0),dict(raw_wait=1,terminal_plan=1,terminal_consume=1)
def transition(kind,raw,authority,page):
    """Model one admitted, normal entry; no native calls and no physical claim."""
    assert kind in (0,1) and len(raw)==160 and len(authority)==1280 and len(page)==4096
    a=bytearray(authority);p=bytearray(page);current=word(a,24);assert current in (0,1)
    assert word(a,232+64*current)==1
    put(a,16,word(a,16)+1);a[320+160*current:480+160*current]=raw
    imports={}
    if kind==1:
        other=current^1
        action=selected(a,other if word(a,232+64*other)==2 else current)
    else:
        number=word(raw,112)
        if number==61:
            assert current==0
            action,imports=apply_wait(a,p,waking=False)
        elif number==24:
            put(a,432+160*current,0);put(a,56,current);other=current^1
            action=selected(a,other if word(a,232+64*other)==2 else current)
        elif number in (60,231) and current==1:
            assert word(a,720)==1
            q=words(1,number,word(a,656),word(a,256),word(a,264),
                    word(a,192),word(a,200),word(raw,64))
            a[1184:1248]=q;epoch=word(a,656)+1;status=(word(raw,64)&255)<<8
            for at,value in ((296,7),(32,word(a,32)&1),(728,status),(736,epoch),
                             (744,0),(760,number),(720,2),(656,epoch)):put(a,at,value)
            a[1248:1280]=words(word(a,256),status,epoch,number);put(a,296,4)
            imports={'terminal_publish':1}
            if word(a,40):
                action,more=apply_wait(a,p,waking=True)
                imports.update(more)
            else:action=selected(a,0)
        elif number in (60,231) and current==0:
            assert word(a,296)==5
            for at,value in ((232,6),(24,2),(32,0),(56,2)):put(a,at,value)
            action=2
        else:raise AssertionError(('unplanned normal syscall',number,current))
    return action,bytes(a),bytes(p),imports
def event_names(case):
    names=['nohang','irq']
    if case['wait_before_exit']:names+=['yield','wait','child_exit','repeat','parent_exit']
    else:names+=['child_exit','wait','repeat','parent_exit']
    return names

ALIASES={n:('r'+n[1:],32) for n in ('eax','ebx','ecx','edx','esi','edi','ebp','esp')}
ALIASES.update({f'r{i}d':(f'r{i}',32) for i in range(8,16)})
ALIASES.update({n:(n,64) for n in REGISTERS})
MEMORY=re.compile(r'^(BYTE|WORD|DWORD|QWORD) PTR (?:ds:)?(?:\[(0x[0-9a-f]+)\]|(0x[0-9a-f]+))$')
class UserCPU:
    """Interpret the bound fixture's normal user bytes without executing them.

    Only AF after logical operations is undefined in this instruction subset.
    That bit alone may come from observed FLAGS. Every GPR, defined flag and
    RIP is computed independently; SYSRET and general instruction emulation
    are outside this observer.
    """
    def __init__(self,frame,code,page):
        assert len(frame)==160 and len(page)==12288
        self.reg=dict(zip(REGISTERS,struct.unpack('<20Q',frame),strict=True))
        self.code=code;self.page=page;self.unknown_flags=0;self.steps=0
    def operand(self,text):
        if text in ALIASES:return ('register',*ALIASES[text])
        m=MEMORY.fullmatch(text)
        if m:
            bits={'BYTE':8,'WORD':16,'DWORD':32,'QWORD':64}[m[1]]
            address=int(m[2] or m[3],16);assert 0x600000<=address and address+bits//8<=0x603000
            return 'memory',address-0x600000,bits
        assert re.fullmatch(r'-?(?:0x[0-9a-f]+|[0-9]+)',text),text
        return 'immediate',int(text,0),None
    def read(self,operand,bits):
        kind,where,width=operand
        if kind=='register':value=self.reg[where]
        elif kind=='memory':value=int.from_bytes(self.page[where:where+width//8],'little')
        else:value=where
        return value&((1<<bits)-1)
    def write(self,operand,value):
        kind,where,bits=operand;value&=(1<<bits)-1
        if kind=='register':self.reg[where]=value
        else:
            assert kind=='memory'
            self.page[where:where+bits//8]=value.to_bytes(bits//8,'little')
    def flags(self,left,right,result,bits,logical):
        result&=(1<<bits)-1;sign=1<<(bits-1)
        flags=self.reg['rflags']&~0x8d5
        flags|=(int(result==0)<<6)|(int(bool(result&sign))<<7)
        flags|=(int((result&255).bit_count()%2==0)<<2)
        if logical:self.unknown_flags=0x10
        else:
            self.unknown_flags=0
            flags|=int(left<right)|((left^right^result)&0x10)
            flags|=int(bool((left^right)&(left^result)&sign))<<11
        self.reg['rflags']=flags
    def snapshot(self,hint=None,*,syscall=False,next_rip=None):
        r=dict(self.reg)
        if hint is not None:
            assert len(hint)==160
            r['rflags']=(r['rflags']&~self.unknown_flags)|(word(hint,136)&self.unknown_flags)
        if syscall:r['rip']=next_rip;r['rcx']=next_rip;r['r11']=r['rflags']
        return words(*(r[name] for name in REGISTERS))

    def until(self,event,sites,*,hint=None):
        assert event in ('nohang','irq','yield','wait','child_exit','repeat','parent_exit')
        target=word(hint,120) if event=='irq' and hint is not None else None
        visited=set()
        while self.steps<4096:
            pc=self.reg['rip'];assert pc in self.code
            assert pc!=sites['fail'],'normal program entered its failure loop'
            if event=='irq' and ((target is not None and pc==target) or
                                (target is None and pc==sites['barrier'])):
                return self.snapshot(hint),self.unknown_flags
            signature=(pc,tuple(self.reg.values()),bytes(self.page[:0x148]))
            assert signature not in visited,('requested event unreachable',event,pc,target)
            visited.add(signature)
            ins=self.code[pc];op,args=ins.operation,ins.operands
            self.steps+=1
            if op=='syscall':
                assert event!='irq' and pc==sites[event] and ins.raw==b'\x0f\x05',(event,pc)
                return self.snapshot(hint,syscall=True,next_rip=ins.following),self.unknown_flags
            self.reg['rip']=ins.following
            if op in ('mov','movabs','xor','test','cmp'):
                operands=args.split(',');assert len(operands)==2,args
                dst,src=(self.operand(x.strip()) for x in operands)
                bits=dst[2];assert bits in (8,16,32,64)
                right=self.read(src,bits)
                if op in ('mov','movabs'):self.write(dst,right)
                else:
                    left=self.read(dst,bits)
                    result=left^right if op=='xor' else left&right if op=='test' else left-right
                    self.flags(left,right,result,bits,op!='cmp')
                    if op=='xor':self.write(dst,result)
            elif op in ('je','jne','jmp'):
                target_pc=decode_engine.direct_target(ins)
                taken=(op=='jmp' or (op=='je' and bool(self.reg['rflags']&64)) or
                       (op=='jne' and not self.reg['rflags']&64))
                if taken:self.reg['rip']=target_pc
            else:assert op=='pause' and ins.raw==b'\xf3\x90',('unsupported user instruction',op,args)
        raise AssertionError('bounded user interpreter exhausted')
def user_program(parsed,objdump):
    from virtio_blk_legacy_support import section_bytes_at
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    start,end=(symbols[n] for n in ('pit_cpl3_user_a','pit_cpl3_user_end'))
    raw=section_bytes_at(parsed,start,end-start)
    code=decode_engine.decode(raw,0x400000,objdump)
    names=('nohang','wait','repeat','parent_exit','child_exit','fail')
    sites={name:0x400000+symbols['task_pair_user_'+name]-start for name in names}
    if 'task_pair_user_yield' in symbols:sites['yield']=0x400000+symbols['task_pair_user_yield']-start
    barriers=[i.address for i in code.values() if i.operation=='cmp' and
              i.operands in ('QWORD PTR ds:0x600000,0x1','QWORD PTR [0x600000],0x1')]
    assert len(barriers)==1;sites['barrier']=barriers[0]
    assert all(code[sites[n]].operation=='syscall' for n in names if n!='fail')
    return raw,code,sites

def history(parsed,case,objdump,*,trace=None):
    """Compare every trace byte; an absent trace means pure preparation only."""
    from virtio_blk_legacy_support import section_bytes_at
    symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    c=words(0x3130435054414948,1,1,1,2,1,symbols['pml4'],symbols['pit_cpl3_b_root'],
            0x602000,0x603000,0x400000,
            0x400000+symbols['pit_cpl3_user_b']-symbols['pit_cpl3_user_a'],
            0x600000,0x600100,0x400000,0x600000)
    frames=bytes(120)+words(0x400000,0x33,0x202,0x602000,0x3b)
    frames+=bytes(120)+words(word(c,88),0x33,0x202,0x603000,0x3b)
    assert section_bytes_at(parsed,symbols['task_pair_config'],128)==c
    assert section_bytes_at(parsed,symbols['task_pair_initial_frames'],320)==frames
    user_bytes,code,sites=user_program(parsed,objdump)
    authority=initial_authority(c,frames);pages=list(initial_pages())
    names=event_names(case);rows=[];imports=collections.Counter();irq_seen=False
    if trace is not None:
        assert len(trace)==TRACE_BYTES*TRACE_LIMIT
        assert trace[len(names)*TRACE_BYTES:]==bytes((TRACE_LIMIT-len(names))*TRACE_BYTES)
    for index,name in enumerate(names):
        kind=int(name=='irq');current=word(authority,24)
        assert current==(1 if name in ('yield','child_exit') else 0)
        frame=authority[320+160*current:480+160*current]
        cpu=UserCPU(frame,code,pages[current])
        observed=None if trace is None else trace[index*TRACE_BYTES:(index+1)*TRACE_BYTES]
        raw,undefined=cpu.until(name,sites,hint=None if observed is None else observed[64:224])
        if kind:irq_seen=True
        prior=authority;page_before=bytes(pages[0][:4096])
        action,authority,page_after,entered=transition(kind,raw,prior,page_before)
        imports.update(entered);pages[0][:4096]=page_after
        root=word(c,48+8*current)
        entry_rsp=symbols['task_pair_irq_top' if kind else 'task_pair_syscall_top']-160
        header=words(kind,root,entry_rsp,current,action,word(authority,24),word(authority,32),root)
        full=header+raw+prior+page_before+raw+authority+page_after
        assert len(full)==TRACE_BYTES
        if observed is not None:assert full==observed,('complete trace mismatch',case['name'],index,name)
        rows.append(dict(index=index,event=name,kind=kind,current=current,action=action,
            raw_hex=raw.hex(),before_authority_hex=prior.hex(),after_authority_hex=authority.hex(),
            before_parent_page_hex=page_before.hex(),after_parent_page_hex=page_after.hex(),
            expected_row_hex=full.hex(),undefined_flag_mask=undefined,
            provider_imports_in_bound_path=entered,interpreted_user_instructions=cpu.steps))
        if action==0 and irq_seen:put(pages[0],0,1)
    assert word(authority,24)==2 and word(authority,32)==0
    assert word(authority,232)==6 and word(authority,296)==5 and word(authority,720)==3
    assert word(authority,656)==3 and word(authority,16)==len(names)+1
    assert word(pages[0],0x130)==1 and word(pages[0],0x138)==word(pages[0],0x140)==0
    assert word(pages[1],0x80)==1 and word(pages[1],0x120)==word(pages[1],0x140)==0
    assert struct.unpack_from('<I',pages[0],256)[0]==(case['exit_code']&255)<<8
    return dict(config=c,initial_frames=frames,authority=authority,parent=bytes(pages[0]),
        child=bytes(pages[1]),user_bytes=user_bytes,rows=rows,imports=dict(imports),
        syscall_entries=len(names)-1,pit_entries=1,init_entries=1,
        owner_entries=len(names)+1,completed_syscall_returns=len(names)-3,
        iret_transfers=len(names),trace_rows=len(names),
        trace_bytes_compared=0 if trace is None else len(trace),
        observed=trace is not None)
