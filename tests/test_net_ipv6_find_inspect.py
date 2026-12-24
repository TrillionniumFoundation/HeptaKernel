#!/usr/bin/env python3
"""Actual Ethernet-admitted IPv6 find_hdr view, exact original C and QEMU RX."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu

ROOT=base.ROOT
RAW=ROOT/"src/net_ipv6_find_hdr_input.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ipv6_find_views.S"
TARGETS=(-1,44,43,51,17,-1,59,-1)

def control(index):
    k=index&7
    return 40 if k==7 else 0,TARGETS[k],k,k&3

def encode(offset,target,flags,opts):
    return struct.pack("<IiiB",offset,target,flags,opts)

def call(f,raw,cap,command):
    p=ctypes.create_string_buffer(b"A"+raw+b"B")
    o=ctypes.create_string_buffer(b"C"+b"\xa5"*cap+b"D")
    s=ctypes.create_string_buffer(b"F"+command+b"G")
    before=p.raw,o.raw,s.raw
    r=f(ctypes.addressof(p)+1,len(raw),ctypes.addressof(o)+1,cap,ctypes.addressof(s)+1,len(command))
    assert p.raw==before[0] and s.raw==before[2]
    assert o.raw[:1]==before[1][:1] and o.raw[cap+1:]==before[1][cap+1:]
    return r,o.raw[1:cap+1]

def raw_expected(oracle,p,cap,command):
    if len(command)!=13 or cap<10 or not 40<=len(p)<=65575:
        return find.ABI_BAD,b"\xa5"*cap
    off,t,f,o=struct.unpack("<IiiB",command)
    if off>find.MAX_OFF or o>3:
        return find.ABI_BAD,b"\xa5"*cap
    r,v=find.original(oracle,p,off,t,f,o)
    return r,v+b"\xa5"*(cap-10)

def frame_expected(oracle,frame,cap,command):
    n=inspect.admitted(frame,cap,0)
    if n is None:return find.ABI_BAD,b"\xa5"*cap
    return raw_expected(oracle,frame[14:n],cap,command)

def build_subjects(d,core):
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    source=RAW.read_bytes()
    original=find.SOURCE.read_bytes()
    # Exact shared traversal except request prefix origin 13 -> 0,
    # outer Next Header index 19 -> 6, and command buffer read type.
    a=original.split(b"block initialize(",1)[1]
    b=source.split(b"block initialize(",1)[1]
    assert b==a.replace(b'out_at:usize = const() {"value":19}',b'out_at:usize = const() {"value":6}').replace(b'prefix:u64 = const() {"value":13}',b'prefix:u64 = const() {"value":0}').replace(b"fn read32(p:readbuf,at:usize)",b"fn read32(p:mutbuf,at:usize)").replace(b"block start(p:readbuf,at:usize)",b"block start(p:mutbuf,at:usize)")
    subjects=[
      qemu.subject(d,"find-admit",core,inspect.ADMIT.read_bytes(),{"f0":"eth_admit"}),
      qemu.subject(d,"find-raw",core,source,{"f0":"ipv6_find_hdr_datagram"}),
    ]
    adapter=d/"find-views.o";base.cmd("cc","-c","-o",str(adapter),str(ADAPTER))
    return subjects,adapter

def host(d,core,oracle):
    subjects,adapter=build_subjects(d,core)
    so=d/"find-compose.so"
    base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    raw=inspect.configure(lib.ipv6_find_hdr_datagram)
    frame=inspect.configure(lib.net_ipv6_find_inspect)
    count=comp=0
    for i,(p,off,target,flags,opts) in enumerate(find.case_stream()):
        cmd=encode(off,target,flags,opts)
        want=raw_expected(oracle,p,10,cmd)
        got=call(raw,p,10,cmd)
        assert got==want,("raw packet mismatch",i,len(p),off,target,flags,opts,got,want)
        count+=1
        if i%17==0 and len(p)<=1504:
            packet=bytearray(p)
            if len(packet)<48:packet+=bytes(48-len(packet))
            packet[24:40]=inspect.IP
            struct.pack_into("!H",packet,4,len(packet)-40)
            f=inspect.make_frame(packet)
            want=frame_expected(oracle,f,len(f)+3,cmd)
            assert call(frame,f,len(f)+3,cmd)==want,("Ethernet find mismatch",i)
            comp+=1
    packet=inspect.make_ip(17,bytes(8));f=inspect.make_frame(packet)
    for cmd in (b"",bytes(12),bytes(14),encode(find.MAX_OFF+1,17,0,3),encode(0,17,0,4)):
        assert call(frame,f,100,cmd)==(find.ABI_BAD,b"\xa5"*100)
    for cap in (0,1,9,10,61):
        assert call(frame,f,cap,encode(0,17,0,3))==(find.ABI_BAD,b"\xa5"*cap)
    return {"raw":count,"composed":comp,"guard_cases":10,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    s=qemu.derive()
    old="    xorl %r8d,%r8d\n    xorl %r9d,%r9d\n    call net_ipv6_exthdr_inspect\n"
    new=r"""
    movl %r12d,%eax
    andl $7,%eax
    movl $0,inspect_command(%rip)
    cmpl $7,%eax
    jne 1f
    movl $40,inspect_command(%rip)
1:
    leaq inspect_targets(%rip),%r8
    movl (%r8,%rax,4),%ecx
    movl %ecx,inspect_command+4(%rip)
    movl %eax,inspect_command+8(%rip)
    andl $3,%eax
    orl $0xa5a5a500,%eax
    movl %eax,inspect_command+12(%rip)
    movq inspect_command(%rip),%rax
    movq %rax,inspect_command_snapshot(%rip)
    movq inspect_command+8(%rip),%rax
    movq %rax,inspect_command_snapshot+8(%rip)
    leaq inspect_command(%rip),%r8
    movl $13,%r9d
    /* Restore output arguments after use of scratch registers above. */
    leaq inspect_scratch+8(%rip),%rdx
    movl $2048,%ecx
    call net_ipv6_find_inspect
"""
    patches=((old,new),("inspect_scratch+11(%rip)","inspect_scratch+18(%rip)"),("$(2064-11)","$(2064-18)"),
      ("    movl %eax,inspect_result(%rip)\n","    movl %eax,inspect_result(%rip)\n    movq inspect_command(%rip),%rax\n    cmpq inspect_command_snapshot(%rip),%rax\n    jne fail64\n    movq inspect_command+8(%rip),%rax\n    cmpq inspect_command_snapshot+8(%rip),%rax\n    jne fail64\n"),
      ("    movl inspect_scratch+8(%rip),%eax\n    call hex32\n","    movl inspect_scratch+8(%rip),%eax\n    call hex32\n    movl inspect_scratch+12(%rip),%eax\n    call hex32\n    movl inspect_scratch+16(%rip),%eax\n    call hex32\n"),
      (".section .rodata,\"a\",@progbits\n",".section .rodata,\"a\",@progbits\n.balign 4\ninspect_targets: .long -1,44,43,51,17,-1,59,-1\n"),
      ("inspect_result: .skip 4\n","inspect_result: .skip 4\n.balign 16\ninspect_command: .skip 16\ninspect_command_snapshot: .skip 16\n"))
    for a,b in patches:
        assert s.count(a)==1,a
        s=s.replace(a,b)
    return s

def traffic():
    frames=qemu.traffic()
    # For k==7 the guest starts at inner offset 40. Include real inner
    # headers, not just malformed inner views, while varying targets/flags.
    for t in (17,44,43,51,59,60):
        while len(frames)%8!=7:
            frames.append(inspect.make_frame(inspect.make_ip(t,bytes((17,0))+bytes(6))))
        inner=find.make_ip(t,bytes((17,0))+bytes(6))
        frames.append(inspect.make_frame(inspect.make_ip(58,inner)))
    return frames

def qemu_test(d,core,kernel,emulator,oracle,subjects,adapter):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    q=qemu.subject(d,"find-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    fixture=d/"find-observer.S";fixture.write_text(derive())
    frames=traffic()
    img,digest=qemu.build(d,fixture,adapter,[q,*subjects],len(frames))
    i=0
    def expected(oracle,p,cap,state):
        nonlocal i
        cmd=encode(*control(i));i+=1
        return frame_expected(oracle,p,cap,cmd)
    result=qemu.execute(emulator,img,frames,oracle,expected_fn=expected,meta_words=3)
    assert i==len(frames)
    counts={"abi_reject":0,"enoent":0,"ebadmsg":0,"protocol":0}
    inner=0
    for j,p in enumerate(frames):
        cmd=control(j);r,meta=frame_expected(oracle,p,2048,encode(*cmd))
        counts["abi_reject"]+=r==find.ABI_BAD
        counts["enoent"]+=r==find.ENOENT
        counts["ebadmsg"]+=r==find.EBADMSG
        counts["protocol"]+=r<256
        inner+=cmd[0]!=0 and r<256
    return {**result,**counts,"valid_inner_protocols":inner,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes())}

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--qemu",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=find.build_oracle(a.linux_source,d)
        h,subjects,adapter=host(d,core,oracle)
        guest=qemu_test(d,core,kernel,a.qemu.resolve(),oracle,subjects,adapter)
        print(json.dumps({"host":h,"qemu_e1000":guest,"source_sha256":base.sha(RAW.read_bytes()),"original_extraction_sha256":csha,"physical_nic":False},sort_keys=True))
if __name__=="__main__":main()
