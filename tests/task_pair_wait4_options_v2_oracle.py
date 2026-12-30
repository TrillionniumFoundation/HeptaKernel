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
    selected=low if low<0x80000000 else low-(1<<32)
    assert selected==-1 or selected>0
    assert (epoch,parent,inc)==tuple(word(ledger,at) for at in (16,24,32))
    if options&0x80000000 and not options&0x40000000:
        # The owner guarantees parent PID differs from the occupied normal child.
        selector,chosen=1,parent
    else:selector,chosen=(0,0) if selected==-1 else (1,selected)
    return words(1,epoch,parent,inc,selector,chosen,options&1,0)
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
        # Linux x86_64 dispatch consumes low32 while raw saved RAX stays intact.
        number=struct.unpack_from('<I',raw,112)[0]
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
    if case['wait_before_exit']:names+=['yield','wait','child_exit']
    else:
        names+=['child_exit','wait']
        if case['wait_options']&0x80000000 and not case['wait_options']&0x40000000:names+=['clone_wall']
    return names+['repeat','parent_exit']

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
    def snapshot(self,hint=None,*,syscall=False,next_rip=None,hardware_irq=False):
        assert not (syscall and hardware_irq)
        r=dict(self.reg)
        if hint is not None:
            assert len(hint)==160
            r['rflags']=(r['rflags']&~self.unknown_flags)|(word(hint,136)&self.unknown_flags)
        # Fixed QEMU 10.0.13: do_interrupt64(vector 0x20, is_int=0)
        # sets RF in the pushed frame. Predict it; never copy RF from hint.
        if hardware_irq:r['rflags']|=0x10000
        if syscall:
            # Its long-mode helper explicitly removes RF from saved R11.
            r['rflags']&=~0x10000
            r['rip']=next_rip;r['rcx']=next_rip;r['r11']=r['rflags']
        return words(*(r[name] for name in REGISTERS))

    def until(self,event,sites,*,hint=None):
        assert event in ('nohang','irq','yield','wait','clone_wall','child_exit','repeat','parent_exit')
        target=word(hint,120) if event=='irq' and hint is not None else None
        visited=set()
        while self.steps<4096:
            pc=self.reg['rip'];assert pc in self.code
            assert pc!=sites['fail'],'normal program entered its failure loop'
            if event=='irq' and ((target is not None and pc==target) or
                                (target is None and pc==sites['barrier'])):
                return self.snapshot(hint,hardware_irq=True),self.unknown_flags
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
                # With incoming RF, QEMU disables the direct-jump fast path;
                # both branch outcomes reach gen_eob(), which consumes RF.
                self.reg['rflags']&=~0x10000
            else:
                assert op=='pause' and ins.raw==b'\xf3\x90',('unsupported user instruction',op,args)
                # helper_pause() runs do_end_instruction() before yielding.
                self.reg['rflags']&=~0x10000
        raise AssertionError('bounded user interpreter exhausted')
def user_program(parsed,objdump):
    from virtio_blk_legacy_support import section_bytes_at
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    start,end=(symbols[n] for n in ('pit_cpl3_user_a','pit_cpl3_user_end'))
    raw=section_bytes_at(parsed,start,end-start)
    code=decode_engine.decode(raw,0x400000,objdump)
    names=('nohang','wait','repeat','parent_exit','child_exit','fail')
    if 'task_pair_user_clone_wall' in symbols:names+=('clone_wall',)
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
        if name in ('nohang','wait','clone_wall','repeat'):
            bits=case['wait_options'] if name=='wait' else case['wait_options']|0x40000000 if name=='clone_wall' else 1
            assert word(raw,96)==case['options_high']|bits,('raw options',name)
            assert word(raw,64)==(2 if case['exact_pid'] else MASK)
            assert word(raw,112)==case['syscall_number_high']|61
        action,authority,page_after,entered=transition(kind,raw,prior,page_before)
        if name=='wait' and not case['wait_before_exit']:
            excluded=bool(case['wait_options']&0x80000000 and not case['wait_options']&0x40000000)
            assert action==0 and word(authority,432)==((-10&MASK) if excluded else 2)
            if excluded:
                assert authority[640:768]==prior[640:768] and word(authority,296)==4
                assert page_after==page_before
            else:assert word(authority,296)==5 and word(authority,720)==3
        if name=='clone_wall':
            assert action==0 and word(authority,432)==2 and word(authority,296)==5 and word(authority,720)==3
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

def task_register_cache(text):
    """Read the fixed QEMU 10.0.13 hidden TR cache, not live GDT memory.

    QEMU 98f88efe8f07067667b8d9b1a5ce9551d34036c1 helper_ltr()
    caches the available descriptor before marking the memory descriptor
    busy. cpu_x86_dump_seg_cache() prints that cached numeric type. The
    printed flags are sc->flags masked by 0x00ffff00, not the complete
    internal cache word. The separate complete GDT comparison below still
    requires memory type 11.
    """
    rows=[line for line in text.splitlines() if re.match(r'^\s*TR\b',line,re.I)]
    assert len(rows)==1,('exactly one QMP TR cache line',rows)
    line=rows[0]
    m=re.fullmatch(
        r'\s*TR\s*=\s*([0-9a-f]{4})\s+([0-9a-f]{16})\s+'
        r'([0-9a-f]{8})\s+([0-9a-f]{8})\s+DPL=([0-3])\s+(TSS64-avl)\s*',
        line,re.I)
    assert m,('QMP TR cache format',line)
    selector,base,limit,flags=(int(m[i],16) for i in range(1,5))
    dpl=int(m[5]);kind=(flags>>8)&15
    assert selector==0x20 and limit==103,('QMP TR selector/extent',line)
    assert flags==0x8900 and kind==9 and dpl==0 and (flags>>13)&3==dpl,(
        'pinned QEMU available TSS cache',line)
    return dict(selector=selector,base=base,limit=limit,flags=flags,
        descriptor_type=kind,dpl=dpl,label='TSS64-avl')

def cpu_registers(text):
    result={}
    for name in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11',
                 'r12','r13','r14','r15','rip','cr0','cr2','cr3','cr4','efer','rfl',
                 'cs','ss','ds','es','fs','gs'):
        m=re.search(r'\b'+name.upper()+r'\s*=\s*([0-9a-f]+)',text,re.I)
        assert m,('missing CPU register',name);result[name]=int(m[1],16)
    for name in ('cpl','hlt','smm'):
        m=re.search(r'\b'+name.upper()+r'=(\d+)',text);assert m,name;result[name]=int(m[1])
    for name in ('GDT','IDT'):
        m=re.search(r'\b'+name+r'=\s*([0-9a-f]+)\s+([0-9a-f]+)',text,re.I)
        assert m,name;result[name.lower()]=dict(base=int(m[1],16),limit=int(m[2],16))
    result['tr']=task_register_cache(text)
    for name in ('FS','GS'):
        m=re.search(r'\b'+name+r'\s*=\s*[0-9a-f]+\s+([0-9a-f]+)',text,re.I)
        assert m and int(m[1],16)==0,(name,'base')
    return result
def live_page_tables(read,symbols):
    expected={}
    for root,upper,lower in (('pml4','pdpt','page_directory'),
                             ('pit_cpl3_b_root','pit_cpl3_b_pdpt','pit_cpl3_b_pd')):
        pml=bytearray(4096);put(pml,0,symbols[upper]|7)
        pdpt=bytearray(4096);put(pdpt,0,symbols[lower]|7)
        pd=bytearray(words(*((i*0x200000)|0x83 for i in range(512))))
        put(pd,16,0x400085)
        put(pd,24,0x8000000000000087|(0x600000 if root=='pml4' else 0x800000))
        put(pd,40,0x8000000000600083)
        expected[root]=(bytes(pml),0x20);expected[upper]=(bytes(pdpt),0x20);expected[lower]=(bytes(pd),0x60)
    expected['page_table_4m']=(bytes(4096),0)
    observations={}
    for name,(wanted,hardware_mask) in expected.items():
        actual=read(symbols[name],4096)
        for at in range(0,4096,8):
            old,new=word(wanted,at),word(actual,at)
            assert new&~(hardware_mask if old&1 else 0)==old,(name,at,hex(old),hex(new))
        observations[name]=dict(bytes=4096,hardware_accessed_dirty_mask=hardware_mask,
            all_other_bits_and_all_nonpresent_words_exact=True)
    return observations

def interrupt_events(text,symbols):
    matches=list(re.finditer(r'^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+) i=([01]).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)',text,re.M|re.I))
    result=[]
    for index,m in enumerate(matches):
        rip=int(m[6],16)
        if not (symbols['__kernel_start']<=rip<symbols['__kernel_end'] or 0x400000<=rip<0x600000):
            continue  # firmware before this bounded kernel is a separate domain
        end=matches[index+1].start() if index+1<len(matches) else len(text)
        block=text[m.end():end]
        regs={n.lower().strip():int(v,16) for n,v in re.findall(
            r'\b(RAX|RBX|RCX|RDX|RSI|RDI|RBP|RSP|R8 |R9 |R10|R11|R12|R13|R14|R15)\s*=([0-9a-f]+)',block,re.I)}
        flags=re.search(r'\bRFL=([0-9a-f]+)',block,re.I)
        assert set(regs)==set(REGISTERS[:15])|{'rsp'} and flags
        result.append(dict(vector=int(m[1],16),error=int(m[2],16),software=bool(int(m[3])),
            cpl=int(m[4]),cs=int(m[5],16),rip=rip,registers=regs,rflags=int(flags[1],16)))
    assert text.count('Servicing hardware INT=0x20')==1 and len(result)==1
    e=result[0];assert (e['vector'],e['error'],e['software'],e['cpl'],e['cs'])==(32,0,False,3,0x33)
    return result
def descriptor_bytes(symbols):
    base=symbols['tss64']
    low=103|((base&0xffff)<<16)|(((base>>16)&255)<<32)|(0x8b<<40)|(((base>>24)&255)<<56)
    gdt=words(0,0x00af9a000000ffff,0x00cf92000000ffff,0x00cf9a000000ffff,
              low,base>>32,0x00affa000000ffff,0x00cff2000000ffff,0)
    tss=bytearray(104);put(tss,4,symbols['task_pair_irq_top']);put(tss,36,symbols['task_pair_fault_top'])
    struct.pack_into('<H',tss,102,104)
    idt=bytearray()
    for vector in range(256):
        target=symbols['task_pair_irq_entry64' if vector==32 else 'task_pair_unexpected64']
        idt+=struct.pack('<HHBBHII',target&0xffff,8,int(vector!=32),0x8e,(target>>16)&0xffff,target>>32,0)
    return gdt,bytes(tss),bytes(idt)

def observe(parsed,case,objdump,dumps,cpu_text,interrupt_text):
    s={n:r['value'] for n,r in parsed['symbols'].items()}
    low,high=s['__kernel_start'],s['__kernel_end']
    assert len(dumps['kernel'])==high-low
    def read(address,size):
        assert low<=address and address+size<=high
        return dumps['kernel'][address-low:address-low+size]
    trace=read(s['task_pair_trace'],TRACE_BYTES*TRACE_LIMIT)
    expected=history(parsed,case,objdump,trace=trace)
    assert read(s['task_pair_authority'],1280)==expected['authority']
    assert read(s['task_pair_config'],128)==expected['config']
    assert read(s['task_pair_initial_frames'],320)==expected['initial_frames']
    assert dumps['parent']==expected['parent'] and dumps['child']==expected['child']
    assert dumps['user']==expected['user_bytes']
    assert read(s['task_pair_boot_guard'],16)==bytes(16)
    counter=bytearray(s['task_pair_trace']-s['task_pair_user_rsp'])
    assert len(counter)==112
    put(counter,0,0x602000);struct.pack_into('<HQ',counter,8,71,s['gdt'])
    values=(1,1,expected['syscall_entries'],1,expected['iret_transfers'],
            expected['trace_rows'],s['task_pair_trace']+(expected['trace_rows']-1)*TRACE_BYTES,1,0,0)
    for i,value in enumerate(values):put(counter,24+8*i,value)
    assert read(s['task_pair_user_rsp'],len(counter))==counter
    wanted_gdt,tss,idt=descriptor_bytes(s);actual_gdt=read(s['gdt'],72)
    for index in range(9):
        permitted=(1<<40) if index in (1,2,3,6,7) else 0
        assert word(actual_gdt,8*index)&~permitted==word(wanted_gdt,8*index)
    assert read(s['tss64'],104)==tss and read(s['idt64'],4096)==idt
    tables=live_page_tables(read,s)
    compared_sections=[]
    for name,section in parsed['sections'].items():
        if not section['flags']&2 or section['type']==8 or not section['size']:continue
        address=section['address'];wanted=bytearray(section['data'])
        if address<=s['gdt'] and s['gdt']+72<=address+len(wanted):
            wanted[s['gdt']-address:s['gdt']-address+72]=actual_gdt
        assert read(address,len(wanted))==wanted,('loaded section changed',name)
        compared_sections.append(dict(name=name,address=address,bytes=len(wanted)))

    cpu=cpu_registers(cpu_text)
    assert cpu['hlt']==1 and cpu['cpl']==cpu['smm']==0 and cpu['cs']==8
    assert cpu['rip']==s['task_pair_halt64']+2 and cpu['rsp']==s['task_pair_syscall_top']-160
    assert cpu['cr3']==s['pml4'] and cpu['cr0']&0x80010001==0x80010001
    assert cpu['cr4']&0x20 and not cpu['cr4']&0x10000
    assert cpu['efer']&0xd01==0xd01 and not cpu['rfl']&0x47700
    assert cpu['gdt']==dict(base=s['gdt'],limit=71)
    assert cpu['idt']==dict(base=s['idt64'],limit=4095)
    assert cpu['tr']==dict(selector=0x20,base=s['tss64'],limit=103,
        flags=0x8900,descriptor_type=9,dpl=0,label='TSS64-avl')
    events=interrupt_events(interrupt_text,s)
    irq=next(row for row in expected['rows'] if row['event']=='irq')
    raw=bytes.fromhex(irq['raw_hex']);event=events[0]
    assert raw[:120]==words(*(event['registers'][name] for name in REGISTERS[:15]))
    # Fixed QEMU logs do_interrupt_all() before do_interrupt64() pushes
    # vector 0x20. Predict the latter's RF setting in the complete saved
    # frame; the pre-push log and saved frame are distinct observations.
    assert (word(raw,120),word(raw,128),word(raw,136),word(raw,144),word(raw,152))==(
        event['rip'],event['cs'],event['rflags']|0x10000,event['registers']['rsp'],0x3b)
    return dict(status='PASS',case=case,owner_entry_calls=expected['owner_entries'],
        init_entries=1,pit_entries=1,syscall_entries=expected['syscall_entries'],
        completed_syscall_returns=expected['completed_syscall_returns'],
        original_imports_in_bound_control_flow=expected['imports'],
        directly_instrumented_original_provider_calls=0,
        complete_trace_rows=expected['trace_rows'],complete_trace_bytes_compared=len(trace),
        complete_final_authority_bytes_compared=1280,
        complete_parent_and_child_bytes_compared=24576,
        defined_user_registers_flags_and_rip_independently_checked=True,
        logical_AF_is_only_undefined_flag_observation=True,ignored_RF_bits=0,
        kernel_loaded_sections=compared_sections,whole_native_objects_bound=19,
        actual_page_tables=tables,actual_cpu=cpu,actual_interrupts=events,
        bounded_child_execution_terminated=True,
        blocked_parent_continuation_restored=bool(case['wait_before_exit']),
        fixed_mapped_page_status_copyout_bytes=4,retained_resource_slots=2,
        slot_reuse=False,resource_reclamation_qualified=False,fork_qualified=False,
        default_wait4_qualified=False,general_scheduler_qualified=False,
        all_exception_paths_are_failures=True,deliberate_faults=0,
        protected_memory_probes=0,modified_machine_code_executions=0,
        ordinary_model_execution_is_not_native_credit=True,
        rows=expected['rows'])
