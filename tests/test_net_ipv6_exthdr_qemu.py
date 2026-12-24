#!/usr/bin/env python3
"""Opt-in actual e1000 DMA RX inspection, no TX, with original Linux C oracle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import select
import socket
import struct
import subprocess
import tempfile
import time
import zlib
import test_linux_ipv6_skip_exthdr as base
import test_net_ipv6_exthdr_inspect as inspect

ROOT=base.ROOT
BOOT=ROOT/"tests/fixtures/net_ipv6_e1000.S"
LINK=ROOT/"tests/fixtures/net_e1000.ld"
QUEUE=ROOT/"src/net_e1000_split_queue.hepta"
LOCK={
 BOOT:"d1d3021087c7b286c73ef9cbd434b03d6e30b796d4c653a9761b587ba5b6c9ce",
 LINK:"75bb7f87936b3a2f836d7c8620f402d3c944b0e056f04b0cc5527ccaf5b93f14",
 QUEUE:"f812f65e11837c17054465d139466b1e387e90dd11e237fae7ff95a4966b724f",
}
KERNEL_COMPILER="b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
# A test-only observer in place of incumbent protocol/submit block.
# All original RX descriptor checks, preflight, and release machinery remain.
OBSERVER=r"""
    movb $'E',stage(%rip)
    call snapshot_dma
    call snapshot_configuration
    leaq inspect_scratch(%rip),%rdi
    movl $258,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    leaq inspect_scratch+8(%rip),%rdx
    movl $2048,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call net_ipv6_exthdr_inspect
    movl %eax,inspect_result(%rip)
    call unchanged_dma
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,inspect_scratch(%rip)
    jne fail64
    leaq inspect_scratch+11(%rip),%rdi
    movl $(2064-11),%ecx
    repe scasb
    jne fail64
    /* CRC32 of actual DMA bytes, not an Ethernet wire FCS measurement. */
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    movl $-1,%eax
inspect_crc_byte:
    testq %rsi,%rsi
    jz inspect_crc_done
    movzbl (%rdi),%r8d
    xorl %r8d,%eax
    movl $8,%ecx
inspect_crc_bit:
    shrl $1,%eax
    jnc inspect_crc_next
    xorl $0xedb88320,%eax
inspect_crc_next:
    loop inspect_crc_bit
    incq %rdi
    decq %rsi
    jmp inspect_crc_byte
inspect_crc_done:
    notl %eax
    movl %eax,inspect_crc(%rip)
    movb $'G',%al
    outb %al,$0xe9
    movl %r12d,%eax
    call hex32
    movl %r14d,%eax
    call hex32
    movl 12(%rbp),%eax
    call hex32
    movl inspect_result(%rip),%eax
    call hex32
    movl inspect_scratch+8(%rip),%eax
    call hex32
    movl inspect_crc(%rip),%eax
    call hex32
    movb $'d',result_marker(%rip)
    jmp release_rx
"""

def derive():
    src=BOOT.read_text()
    start=src.index("    movb $'E',stage(%rip)\n")
    stop=src.index("release_rx:\n",start)
    src=src[:start]+OBSERVER+src[stop:]
    anchor="result_marker: .skip 16\n"
    assert src.count(anchor)==1
    return src.replace(anchor,anchor+"inspect_result: .skip 4\ninspect_crc: .skip 4\n.balign 16\ninspect_scratch: .skip 2064\n")

def text(obj,d,name):
    p=d/(name+".text")
    base.cmd("objcopy","--dump-section",f".text={p}",str(obj),"/dev/null")
    return p.read_bytes()

def subject(d,label,compiler,src,mapping):
    orig=d/(label+".o");renamed=d/(label+".renamed.o")
    raw=base.cmd(str(compiler),input=src,env={"PATH":""})
    assert raw==base.cmd(str(compiler),input=src,env={"PATH":""})
    orig.write_bytes(raw)
    assert not base.cmd("nm","-u",str(orig)).strip()
    args=sum((["--redefine-sym",a+"="+b] for a,b in mapping.items()),[])
    base.cmd("objcopy",*args,str(orig),str(renamed))
    t=text(orig,d,label)
    assert t==text(renamed,d,label+"-renamed")
    return renamed,t,next(iter(mapping.values())),symbol(orig,next(iter(mapping)))

def symbol(obj,name):
    rows=[x.split() for x in base.cmd("nm","-n",str(obj)).decode().splitlines()]
    return int(next(x[0] for x in rows if len(x)==3 and x[2]==name),16)

def prepare(d,core,kernel):
    for path,want in LOCK.items():assert base.sha(path.read_bytes())==want
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    queue=subject(d,"queue",kernel,QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    admit=subject(d,"admit",core,inspect.ADMIT.read_bytes(),{"f0":"eth_admit"})
    raw=subject(d,"datagram",core,inspect.RAW.read_bytes(),{"f0":"ipv6_exthdr_datagram"})
    adapter=d/"adapter.o";base.cmd("cc","-m64","-c","-nostdlib","-fno-pie",str(inspect.ADAPTER),"-o",str(adapter))
    fixture=d/"observer.S";fixture.write_text(derive())
    return fixture,adapter,(queue,admit,raw)

def build(d,fixture,adapter,subjects,count,macro=None):
    suffix=macro or "normal"
    observer=d/(suffix+".o");elf=d/(suffix+".elf");image=d/(suffix+".elf32")
    flags=["-D"+macro] if macro else []
    base.cmd("cc","-m64","-c","-nostdlib","-fno-pie",f"-DNET_FRAME_COUNT={count}",*flags,str(fixture),"-o",str(observer))
    base.cmd("ld","-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",str(LINK),"-o",str(elf),str(observer),str(adapter),*(str(s[0]) for s in subjects))
    assert not base.cmd("nm","-u",str(elf)).strip()
    base.cmd("objcopy","-O","elf32-i386",str(elf),str(image))
    mt=text(elf,d,suffix+"-elf")
    assert mt==text(image,d,suffix+"-image")
    # In the linked guest all native subject text is exact (including internal functions).
    addr=int(next(line.split()[3] for line in base.cmd("objdump","-h",str(elf)).decode().splitlines() if len(line.split())>=6 and line.split()[1]==".text"),16)
    for _,native,name,anchor_offset in subjects:
        off=symbol(elf,name)-addr-anchor_offset
        assert mt[off:off+len(native)]==native,name
    return image,base.sha(image.read_bytes())

def traffic():
    rng=random.Random(9122408)
    frames=[]
    for nh in (0,43,44,51,59,60,6,17,50,255):
        for rawfrag in (0,1,8,65535):
            ext=bytes((17,0))+struct.pack("!H",rawfrag)+bytes(4)
            frames.append(inspect.make_frame(inspect.make_ip(nh,ext)))
    for n in (11,12,13):
        for t in (0,43,44,51,60):
            data=b"".join(bytes((t if i<n-1 else 17,0))+bytes(6) for i in range(n))
            frames.append(inspect.make_frame(inspect.make_ip(t,data)))
    for n in (8,9,31,63,127,511,1232,1464):
        for nh in (0,44,51,60):
            payload=rng.randbytes(n)
            frames.append(inspect.make_frame(inspect.make_ip(nh,payload)))
    for n in (8,9,10):
        payload=bytes((0,0))+bytes(6)+bytes((17,))[:n-8]+bytes(max(0,n-9))
        frames.append(inspect.make_frame(inspect.make_ip(0,payload,padding=b"\0"*12)))
    frame=inspect.make_frame(inspect.make_ip(17,b"\0"*8))
    for at in (12,13,14,18,38,53):
        changed=bytearray(frame);changed[at]^=0xff;frames.append(bytes(changed))
    return frames

def execute(qemu,image,frames,oracle,*,error=False,machine="pc",expected_fn=inspect.composed_expected,meta_words=1):
    peer,dev=socket.socketpair()
    args=[str(qemu),"-machine",machine,"-cpu","qemu64","-smp","1","-m","64M","-accel","tcg","-nodefaults","-display","none","-serial","none","-monitor","none","-no-reboot","-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","stdio","-global","isa-debugcon.iobase=0xe9","-netdev",f"socket,id=n0,fd={dev.fileno()}","-device","e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=","-kernel",str(image)]
    p=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(dev.fileno(),),bufsize=0)
    dev.close();deadline=time.monotonic()+25
    serial=bytearray()
    def read(n):
        b=bytearray()
        while len(b)<n:
            left=deadline-time.monotonic()
            assert left>0 and select.select([p.stdout],[],[],left)[0],("timeout",bytes(serial))
            chunk=os.read(p.stdout.fileno(),n-len(b))
            assert chunk,("guest terminated",bytes(serial),p.poll())
            b+=chunk
        serial.extend(b)
        return bytes(b)
    try:
        hello=read(10)
        assert hello[:1]==b"I" and hello[-1:]==b"R",hello
        for i,frame in enumerate(frames):
            peer.sendall(struct.pack("!I",len(frame))+frame)
            if error:
                assert read(1)==b"J"
                break
            line=read(42+8*meta_words)
            assert line[:1]==b"G" and line[-1:]==b"d",line
            words=[int(line[j:j+8],16) for j in range(1,len(line)-1,8)]
            ix,length,status,result=words[:4]
            meta=words[4:-1];crc=words[-1]
            want,meta_bytes=expected_fn(oracle,frame,2048,0)
            assert ix==i and length==len(frame) and status&0xff03==3
            assert result==want and meta==[int.from_bytes(meta_bytes[j:j+4],"little") for j in range(0,4*meta_words,4)],(i,line,want,meta_bytes[:4*meta_words])
            assert crc==zlib.crc32(frame),(i,crc,zlib.crc32(frame))
        if not error:assert read(1)==b"P"
        assert p.wait(timeout=5)==33
        peer.setblocking(False)
        try:wire=peer.recv(65536)
        except BlockingIOError:wire=b""
        assert wire==b"","unexpected TX traffic"
        return {"serial_sha256":base.sha(bytes(serial)),"frames":1 if error else len(frames),"exit":33,"tx_frames":0}
    finally:
        if p.poll() is None:p.kill();p.wait()
        peer.close();p.stdout.close();p.stderr.close()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    args=p.parse_args();core=args.core.resolve();kernel=args.kernel.resolve();qemu=args.qemu.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp)
        oracle,_=base.build_oracle(args.linux_source,d)
        fixture,adapter,subjects=prepare(d,core,kernel)
        frames=traffic();assert len(frames)>2*16
        image,sha=build(d,fixture,adapter,subjects,len(frames))
        normal=execute(qemu,image,frames,oracle)
        results={}
        for macro in ("NET_SPLIT_BAD_RX_ADDRESS","NET_SPLIT_BAD_RX_LENGTH","NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,digest=build(d,fixture,adapter,subjects,1,macro)
            results[macro]={**execute(qemu,img,frames[:1],oracle,error=True),"image_sha256":digest}
        print(json.dumps({"normal":normal,"image_sha256":sha,"derived_observer_sha256":base.sha(fixture.read_bytes()),"descriptor_error_controls":results,"native_text_exact":True,"emulated_qemu_e1000":True,"physical_nic":False},sort_keys=True))
if __name__=="__main__":
    main()
