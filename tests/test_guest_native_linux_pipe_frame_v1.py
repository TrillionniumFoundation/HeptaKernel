#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated raw CPL3 syscall fixture: fixed nonblocking IPC only."""
import shutil
from hia_link_scalar_support import elf
import argparse, ctypes as C, errno, hashlib, json, os, struct, subprocess, sys
from pathlib import Path
from pipe_guest_v1_scenario import *
from hia_link_views_support import GuardedView, abi_records
import check_disk_init_boot_stack as stack
from test_linux_pipe_poll_snapshot_v1_native import fresh_object
from test_guest_native_syscall_setup import compile_object, symbols, text_section
from test_x86_ext2_dir_emit import qemu_qualification
ROOT=Path(__file__).resolve().parents[1]
def run(*args, **kwargs):
    return subprocess.run([str(x) for x in args],check=True,stdout=subprocess.PIPE,**kwargs).stdout
def sha(x):return hashlib.sha256(x).hexdigest()
def signed(x):return C.c_int64(x).value

def host_native(lib):
    d=C.CDLL(str(lib)); init=d.native_linux_pipe_guest_init_v1; f=d.native_linux_pipe_guest_frame_v1
    init.argtypes=[C.c_void_p,C.c_size_t];init.restype=C.c_uint64
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    ctx=C.create_string_buffer(CTX);u=C.create_string_buffer(WINDOW);m=GuestModel()
    assert init(ctx,CTX)==0 and ctx.raw==m.context()
    events=[]
    for label,n,a,b,c,wanted,act,_ in SCENARIO:
        user_action(m.user,act);u.raw=bytes(m.user);raw=frame(n,a,b,c);fr=C.create_string_buffer(raw)
        result=signed(f(fr,160,ctx,CTX,u,WINDOW));assert result==wanted==m.step(n,a,b,c),label
        assert fr.raw[:160]==raw and ctx.raw==m.context() and u.raw==bytes(m.user),label
        events.append([label,result,sha(ctx.raw),sha(u.raw)])
    return events

def native_guards(lib):
    dll=C.CDLL(str(lib));init=dll.native_linux_pipe_guest_init_v1;f=dll.native_linux_pipe_guest_frame_v1
    init.argtypes=[C.c_void_p,C.c_size_t];init.restype=C.c_uint64
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    m=GuestModel();clear=m.context();user=bytes(WINDOW);good=frame(293,META,2048,0);count=0
    def refuse(frame_bytes,ctx=clear,window=user,lengths=(160,CTX,WINDOW),want=-22,readonly_ctx=True):
        nonlocal count
        views=[GuardedView(frame_bytes,readonly=True,guard_end=True),GuardedView(ctx,readonly=readonly_ctx,guard_end=True),GuardedView(window,readonly=True,guard_end=True)]
        try:
            args=[x for v,n in zip(views,lengths) for x in (v.address,n)]
            assert signed(f(*args))==want
            for v,b in zip(views,(frame_bytes,ctx,window)):v.check(b)
            count+=1
        finally:
            for v in reversed(views):v.close()
    for index,extent in enumerate((160,CTX,WINDOW)):
        for length in (0,1,extent-1,extent+1,(1<<64)-1):
            sizes=[160,CTX,WINDOW];sizes[index]=length
            refuse(good,lengths=tuple(sizes))
    for offset,values in [(120,(0,1<<47,(1<<64)-1)),(128,(0,8,0x3b,0x10043)),(136,(0,2,512,0x202|0x1000,0x202|1<<63)),(144,(0,1<<47,(1<<64)-1)),(152,(0,0x43,0x1003b))]:
        for value in values:
            bad=bytearray(good);struct.pack_into('<Q',bad,offset,value);refuse(bytes(bad))
    for at in (ALIAS_BYTES,ALIAS_BYTES+1,55015,55016,CTX-1):
        ctx=bytearray(clear);ctx[at]=1;refuse(good,ctx=bytes(ctx))
    # Whole-window rejection protects even the read-only view; exact-end
    # positive pipe2 checks the final eight bytes against PROT_NONE.
    for at in (USER_BASE-1,USER_BASE+WINDOW-7,USER_BASE+WINDOW,(1<<64)-4):
        refuse(frame(293,at,2048,0),want=-14,readonly_ctx=False)
    raw=frame(293,USER_BASE+WINDOW-8,2048,0)
    vs=[GuardedView(raw,readonly=True,guard_end=True),GuardedView(clear,guard_end=True),GuardedView(user,guard_end=True)]
    try:
        assert f(*(x for v in vs for x in (v.address,v.length)))==0
        assert m.step(293,USER_BASE+WINDOW-8,2048,0)==0
        for v,b in zip(vs,(raw,m.context(),bytes(m.user))):v.check(b)
    finally:
        for v in reversed(vs):v.close()
    # Exact original alias validation must precede even gateway-only
    # answers (negative FD ignore, unsupported syscall, empty cap, bad FD).
    corruptions=0
    # m now has one live reader and writer; include empty and active state.
    for canonical in (clear,m.context()):
        for offset,value in ((0,0),(8,0),(16,1),(64+24,1),(64+8,9),(64+16,4),(320,99),(384,0),(392,0),(424,99),(17152,1),(25415,1)):
            ctx=bytearray(canonical);struct.pack_into('<Q',ctx,offset,value) if offset<=25408 else ctx.__setitem__(offset,value)
            assert ctx!=canonical
            for raw in (frame(293,META,2048,0),frame(0,7,BAD,PAGE),frame(7,POLL,1,0),frame(9999,0,0,0)):
                refuse(raw,ctx=bytes(ctx),readonly_ctx=False);corruptions+=1
    # Negative-fd poll in malformed context: user revents must not be zeroed.
    poll_user=bytearray(user);struct.pack_into('<ihh',poll_user,POLL-USER_BASE,-1,EVENTS,0x7777)
    ctx=bytearray(clear);ctx[0]=0
    refuse(frame(7,POLL,1,0),ctx=bytes(ctx),window=bytes(poll_user),readonly_ctx=False)
    corruptions+=1
    busy=GuardedView(clear,readonly=True,guard_end=True)
    try:
        assert signed(init(busy.address,CTX))==-16;busy.check(clear)
        for length in (0,CTX-1,CTX+1):
            assert signed(init(busy.address,length))==-22;busy.check(clear);count+=1
    finally:busy.close()
    return {'frame_or_shape_refusals':count-corruptions,'malformed_canonical_refusals':corruptions,'busy_init':1,'exact_end_positive':1,'all_protected_readbacks':True}

def host_linux():
    libc=C.CDLL(None,use_errno=True);sc=libc.syscall;sc.restype=C.c_long
    def call(*args):
        C.set_errno(0);x=sc(*[C.c_long(a) for a in args]);return -C.get_errno() if x==-1 else x
    ptr=0x800000000000;fds={};m=GuestModel();u=C.create_string_buffer(WINDOW);events=[]
    try:
        for label,n,a,b,c,wanted,act,compare in SCENARIO:
            user_action(m.user,act);u.raw=bytes(m.user);assert m.step(n,a,b,c)==wanted
            if not compare:continue
            if n==293:
                count=len(os.listdir('/proc/self/fd'));x=call(n,C.addressof(u)+a-USER_BASE if a!=BAD else ptr,b)
                if x==0:fds.update(zip((0,1),struct.unpack_from('<ii',u.raw,a-USER_BASE)))
                else:assert len(os.listdir('/proc/self/fd'))==count
            elif n in (0,1):
                x=call(n,fds.get(a,1000000),C.addressof(u)+b-USER_BASE if b!=BAD else ptr,c)
                if n==0 and x>0:assert u.raw[:x]==bytes(m.user[:x]),label
            elif n==32:
                x=call(n,fds[a])
                if x>=0:fds[wanted]=x;x=wanted
            elif n==33:
                if b not in fds:
                    spare=os.dup(fds[a]);os.close(spare);fds[b]=spare
                x=call(n,fds[a],fds[b])
                if x>=0:assert x==fds[b];x=b
            elif n==3:
                x=call(n,fds[a]); assert x==0; del fds[a]
            elif n==7:
                if a==BAD:x=call(n,ptr,b,c)
                else:
                    off=a-USER_BASE;fd,ev,_=struct.unpack_from('<ihh',u.raw,off)
                    struct.pack_into('<i',u,off,fd if fd<0 else fds.get(fd,1000000))
                    x=call(n,C.addressof(u)+off,b,c)
                    assert u.raw[off+6:off+8]==bytes(m.user[off+6:off+8]),label
            else:x=call(n,a,b,c)
            assert x==wanted,(label,x,wanted);events.append([label,x])
        assert not fds
    finally:
        for fd in set(fds.values()):os.close(fd)
    return events

def build_transport():
    src=(ROOT/'tests/fixtures/x86_syscall_capture.S').read_text()
    src=src.replace('syscall_stack: .skip 16384','syscall_stack: .skip 262144')
    src=src.replace('    leaq initial_frame(%rip),%rdi\n    call native_enter_user', '''    leaq ipc_context(%rip),%rdi
    movq $59112,%rsi
    call native_linux_pipe_guest_init_v1
    testq %rax,%rax
    jne handler_bad
    movq $USER_BASE,%rdi
    movl $0x43,%esi
    movq $0x202,%rdx
    movq $USER_STACK,%rcx
    movl $0x3b,%r8d
    call native_iret_user''')
    lines=['user_page:','    cld']
    m=GuestModel()
    for i,(label,n,a,b,c,want,act,_) in enumerate(SCENARIO):
        user_action(m.user,act);assert m.step(n,a,b,c)==want
        if act and act[0] in ('fill','read'):
            value=act[1] if act[0]=='fill' else 0xa5
            lines.extend([f'    movabsq $0x{value:02x}' + f'{value:02x}'*7+',%rax','    movq $USER_DATA,%rdi','    movl $512,%ecx','    rep stosq'])
        elif act and act[0]=='poll':
            lines.extend([f'    movl ${act[1]},0x40002010','    movw $0x145,0x40002014','    movw $0x7777,0x40002016'])
        lines.extend([f'    movabsq ${n},%rax',f'    movabsq ${a},%rdi',f'    movabsq ${b},%rsi',f'    movabsq ${c},%rdx','    syscall'])
        if i==0:lines.append('user_after:')
        lines.extend([f'user_after_{i}:',f'    cmpq ${want},%rax','    jne user_bad'])
        if n==293 and want==0:lines.extend(['    cmpl $0,0x40002000','    jne user_bad','    cmpl $1,0x40002004','    jne user_bad'])
        if act and act[0]=='poll':lines.extend([f'    cmpw ${act[2]},0x40002016','    jne user_bad'])
        if act and act[0]=='read':
            value=act[1]
            lines.extend(['    movabsq $0x'+f'{value:02x}'*8+',%rax','    movq $USER_DATA,%rdi','    movl $512,%ecx','    repe scasq','    jne user_bad'])
    lines.extend(['user_done:','    ud2','user_bad:','    ud2',''])
    start=src.index('user_page:');end=src.index('    .fill 4096-(.-user_page)',start)
    src=src[:start]+'\n'.join(lines)+src[end:]
    transport=['.global native_syscall_callback','native_syscall_callback:','    pushq %r12','    movq %rdi,%r12']
    def emit(addr,count):
        return [f'    leaq {addr}(%rip),%rsi',f'    movl ${count},%ecx','    call ipc_emit']
    transport += ['    movq %r12,ipc_ptr(%rip)']+emit('ipc_ptr',8)
    def snapshot():
        return ['    movq %r12,%rsi','    movl $160,%ecx','    call ipc_emit']+emit('ipc_context',CTX)+emit('user_data',WINDOW)
    transport+=snapshot()+['    movq %r12,%rdi','    movq $160,%rsi','    leaq ipc_context(%rip),%rdx',f'    movq ${CTX},%rcx','    leaq user_data(%rip),%r8',f'    movq ${WINDOW},%r9','    call native_linux_pipe_guest_frame_v1','    movq %rax,112(%r12)']+snapshot()+['    movq %r12,%rax','    popq %r12','    ret','ipc_emit:','1:  lodsb','    outb %al,$0xe8','    loop 1b','    ret','']
    src=src.replace('.section .rodata,"a",@progbits','\n'.join(transport)+'\n.section .rodata,"a",@progbits')
    src+='\n.balign 16\nipc_context: .skip 59112\nipc_ptr: .skip 8\n'
    return src

def bound_text(image,objects):
    linked=elf(image.read_bytes());t=linked['sections']['.text'];checked={}
    for obj in objects:
        old=elf(Path(obj).read_bytes());ot=old['sections']['.text']
        exported=[r for r in old['records'] if r['name'].startswith('native_') and r['section']==ot['index'] and r['info']>>4==1]
        assert exported
        offsets={linked['symbols'][r['name']]['value']-r['value'] for r in exported}
        assert len(offsets)==1;base=offsets.pop();start=base-t['address']
        want=bytearray(ot['data']);rel=old['sections'].get('.rela.text');count=0
        if rel:
            for pos in range(0,rel['size'],24):
                off,info,add=struct.unpack_from('<QQq',rel['data'],pos)
                assert info&0xffffffff==4 and add==-4
                target=old['records'][info>>32]['name'];actual=linked['symbols'][target]['value']
                struct.pack_into('<i',want,off,actual+add-(base+off));count+=1
        assert t['data'][start:start+len(want)]==want,Path(obj).name
        checked[exported[0]['name']]=dict(bytes=len(want),relocations=count)
    return checked

def main():
    p=argparse.ArgumentParser()
    for s in ('out','disjoint','kernel','capture','qemu','qemu_binary'):p.add_argument('--'+s,required=True,type=Path)
    a=p.parse_args();out=a.out.resolve();out.mkdir()
    q=qemu_qualification(a.qemu,a.qemu_binary)
    lock=json.loads((ROOT/'compatibility/native-linux-pipe-guest-v1-source-lock.json').read_bytes())
    for row in lock['files']+lock['exact_local_source_pins']:
        raw=(ROOT/row['path']).read_bytes();assert (len(raw),sha(raw))==(row['bytes'],row['sha256'])
        if 'git_blob' in row:assert hashlib.sha1(f'blob {len(raw)}\0'.encode()+raw).hexdigest()==row['git_blob']
    for path,digest in [(a.disjoint,'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'),(a.kernel,'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'),(a.capture,'117f55eb36f0dacf39b236a518f2e462821ef6f579d5a28bdc30888c50b71c07')]:
        assert sha(path.read_bytes())==digest
    objs=[];ident={}
    for name in ('linux_pipe_guest_frame_v1','linux_pipe_alias_v1','linux_pipe_owner_v1','linux_pipe_poll_snapshot_v1'):
        raw=(ROOT/'src'/f'{name}.hepta').read_bytes();o=out/f'{name}.o'
        b=fresh_object(a.disjoint,raw,o);assert b==fresh_object(a.disjoint,raw,out/f'{name}-cold.o')
        ident[name]=sha(b);objs.append(o)
    abi=json.loads((ROOT/'compatibility/native-linux-pipe-guest-v1-abi.json').read_bytes())
    assert (abi['frame_bytes'],abi['context_bytes'],abi['user_window_bytes'],abi['user_virtual_base'])==(160,CTX,WINDOW,USER_BASE)
    assert abi_records(objs[0])==abi['metadata_records']
    lib=out/'gateway.so';run('ld','-shared','-z','noexecstack','--no-undefined','-Bsymbolic','-o',lib,*objs)
    linked=elf(lib.read_bytes());t=linked['sections']['.text'];sy={n:r['value'] for n,r in linked['symbols'].items()}
    ins=stack.decode(t['data'],t['address'],Path(shutil.which('objdump')))
    policy=stack.load_policy();bound=policy['separate_stack_bytes']['syscall'];assert bound==262144
    bounds={}
    for name in ('native_linux_pipe_guest_init_v1','native_linux_pipe_guest_frame_v1','native_linux_pipe_alias_step_v1','native_linux_pipe_owner_step_v1','native_linux_pipe_poll_snapshot_v1'):
        count=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],sy,-1,bound)
        b=count.function(sy[name]);assert b['return_sites']>0 and not count.handoff_sites
        body=b['bytes'];extra=184 if name=='native_linux_pipe_guest_frame_v1' else 8
        required=3*(body+extra)+4096
        gate=bound if name.startswith('native_linux_pipe_guest_') else 65536
        assert required<=gate,(name,required,gate)
        bounds[name]=dict(body_bytes=body,entry_overhead=extra,required=required,gate=gate)
    native=host_native(lib);guarded=native_guards(lib);host=host_linux()
    print('HOST',len(native),len(host),flush=True)
    support=[]
    for name,compiler,alias in [('x86_native_syscall_dispatch',a.capture,'native_syscall_capture'),('x86_syscall_setup',a.kernel,'native_syscall_setup'),('x86_iret_user',a.kernel,'native_iret_user')]:
        item=compile_object(compiler,(ROOT/'src'/f'{name}.hepta').read_bytes(),out/name,alias=alias)
        if name=='x86_native_syscall_dispatch':assert item['native_text_sha256']=='f6fc65e0b8d34c8e0919349adc879f4eb007f634aed8333b911f5307894685dd'
        support.append(item['object'])
    fixture=out/'ipc.S';fixture.write_text(build_transport())
    boot=out/'boot.o';run('cc','-c','-m64','-nostdlib','-fno-pie','-o',boot,fixture)
    image=out/'ipc.elf'
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',ROOT/'tests/fixtures/x86_user_frame_return.ld','-o',image,boot,*support,*objs)
    assert not run('nm','-u',image).strip()
    binding=bound_text(image,[*support,*objs])
    sym=symbols(image);assert sym['syscall_top']-sym['syscall_stack']==262144
    kernel=out/'ipc32.elf';run('objcopy','-O','elf32-i386',image,kernel)
    rows={}
    for machine in ('pc','q35'):
        log=out/f'{machine}.capture';ipc=out/f'{machine}.ipc';trace=out/f'{machine}.trace'
        r=subprocess.run([str(a.qemu),'-accel','tcg','-machine',machine,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','none','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(kernel),'-d','int','-D',str(trace),'-chardev',f'file,id=capture,path={log}','-device','isa-debugcon,iobase=0xe9,chardev=capture','-chardev',f'file,id=ipc,path={ipc}','-device','isa-debugcon,iobase=0xe8,chardev=ipc'],timeout=120,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        assert r.returncode==33,(machine,r.returncode,r.stderr)
        observed=log.read_bytes();raw=ipc.read_bytes();m=GuestModel();size=160+CTX+WINDOW
        print(machine,len(raw),len(observed),flush=True)
        assert observed.startswith(b'SCE01') and len(observed)==12797,len(observed)
        meta=struct.unpack_from('<20Q',observed,5);last=struct.unpack_from('<20Q',observed,5+160+160+8192+4096)
        assert meta[0]==6 and last[15]==0x40000000+sym['user_done']-sym['user_page'] and last[16]==0x43,(meta,last)
        assert len(raw)==len(SCENARIO)*(8+2*size)
        for i,(label,n,x,y,z,wanted,act,_) in enumerate(SCENARIO):
            off=i*(8+2*size);ptr=struct.unpack_from('<Q',raw,off)[0];assert ptr==sym['syscall_top']-160
            before=raw[off+8:off+8+size];after=raw[off+8+size:off+8+2*size]
            user_action(m.user,act);assert before[160:160+CTX]==m.context() and before[160+CTX:]==m.user,label
            assert struct.unpack_from('<3Q',before,72)==(x,y,z),label
            assert struct.unpack_from('<Q',before,112)[0]==n and struct.unpack_from('<Q',before,120)[0]==0x40000000+sym[f'user_after_{i}']-sym['user_page'],label
            assert struct.unpack_from('<Q',before,128)[0]==0x43 and struct.unpack_from('<Q',before,152)[0]==0x3b
            assert m.step(n,x,y,z)==wanted
            assert after[:112]==before[:112] and signed(struct.unpack_from('<Q',after,112)[0])==wanted and after[120:160]==before[120:160],label
            assert after[160:160+CTX]==m.context() and after[160+CTX:]==m.user,label
        assert observed[-24:]==bytes([0xa5])*24
        rows[machine]={'bytes':len(raw),'sha256':sha(raw),'fault_observer_sha256':sha(observed),'calls':len(SCENARIO)}
    # Genuine compiled negative: omit admitted payload copy; the CPL3 user
    # checksum must fail at read-alias, not at an earlier boot failure.
    raw=(ROOT/'src/linux_pipe_guest_frame_v1.hepta').read_bytes()
    needle=b'  _ = buffer.copy(publish_read_target,publish_read_source,publish_read_page)'
    assert raw.count(needle)==1
    mutant=out/'mutant.o';mutant_bytes=fresh_object(a.disjoint,raw.replace(needle,b'  _ = loan.end(publish_read_source)').replace(b'  _ = loan.end(publish_read_target)\n  _ = loan.end(publish_read_source)',b'  _ = loan.end(publish_read_target)'),mutant)
    # The source above ends both loans but does not write the target.
    assert sha(mutant_bytes)!=ident['linux_pipe_guest_frame_v1']
    mi=out/'mutant.elf';run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',ROOT/'tests/fixtures/x86_user_frame_return.ld','-o',mi,boot,*support,mutant,*objs[1:])
    ms=symbols(mi);mk=out/'mutant32.elf';run('objcopy','-O','elf32-i386',mi,mk)
    ml=out/'mutant.capture';mp=out/'mutant.ipc'
    r=subprocess.run([str(a.qemu),'-accel','tcg','-machine','pc','-cpu','max','-m','128M','-display','none','-monitor','none','-serial','none','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(mk),'-chardev',f'file,id=capture,path={ml}','-device','isa-debugcon,iobase=0xe9,chardev=capture','-chardev',f'file,id=ipc,path={mp}','-device','isa-debugcon,iobase=0xe8,chardev=ipc'],timeout=120,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert r.returncode==33
    mr=ml.read_bytes();last=struct.unpack_from('<20Q',mr,5+160+160+8192+4096)
    assert last[15]==0x40000000+ms['user_bad']-ms['user_page'] and last[16]==0x43
    call_count=next(i+1 for i,s in enumerate(SCENARIO) if s[0]=='read-alias');assert mp.stat().st_size==call_count*(8+2*size)
    negative={'label':'omit-read-copy','object_sha256':sha(mutant_bytes),'actual_guest_calls_before_rejection':call_count,'observer_sha256':sha(mr)}
    # Compiled historical decision bypass: an invalid canonical owner
    # formerly returned ENOSYS without validating the actual alias context.
    raw=(ROOT/'src/linux_pipe_guest_frame_v1.hepta').read_bytes()
    bypass=b'  branch canonical_ok dispatch(canonical_f,canonical_c,canonical_u) invalid()'
    assert raw.count(bypass)==1
    bo=out/'mutant-bypass-canonical.o'
    bb=fresh_object(a.disjoint,raw.replace(bypass,b'  jump dispatch(canonical_f,canonical_c,canonical_u)'),bo)
    bl=out/'mutant-bypass-canonical.so';run('ld','-shared','-z','noexecstack','--no-undefined','-Bsymbolic','-o',bl,bo,*objs[1:])
    d=C.CDLL(str(bl));f=d.native_linux_pipe_guest_frame_v1;f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64
    ctx=bytearray(GuestModel().context());ctx[0]=0
    c=C.create_string_buffer(bytes(ctx));u=C.create_string_buffer(WINDOW);fr=C.create_string_buffer(frame(9999,0,0,0))
    assert signed(f(fr,160,c,CTX,u,WINDOW))==-38 and c.raw[:CTX]==bytes(ctx) and u.raw==bytes(WINDOW)
    negative['bypass_canonical']={'object_sha256':sha(bb),'actual_bad_status':-38,'required_status':-22}
    (out/'receipt.json').write_text(json.dumps({'native':native,'protected_guards':guarded,'abi_records':abi['metadata_records'],'host_linux':host,'objects':ident,'guests':rows,'fixture_sha256':sha(fixture.read_bytes()),'image_sha256':sha(image.read_bytes()),'host_release':os.uname().release,'stack_bounds':bounds,'guest_linked_text':binding,'compiled_negative':negative,'stack_policy_sha256':sha((ROOT/'compatibility/disk-init-boot-stack-abi.json').read_bytes())},indent=2)+'\n')
if __name__=='__main__':main()
