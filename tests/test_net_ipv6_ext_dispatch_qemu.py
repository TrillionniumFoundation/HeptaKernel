#!/usr/bin/env python3
"""Native IPv6 metadata routing to existing read-only UDP validator in QEMU."""
import argparse
import json
from pathlib import Path
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu
import test_net_ipv6_ext_dispatch as dispatch

def derive():
    s=qemu.derive()
    patches=(
        ("call net_ipv6_exthdr_inspect","call net_ipv6_ext_dispatch"),
        ("inspect_scratch+11(%rip)","inspect_scratch+16(%rip)"),
        ("$(2064-11)","$(2064-16)"),
        ("    movl inspect_scratch+8(%rip),%eax\n    call hex32\n","    movl inspect_scratch+8(%rip),%eax\n    call hex32\n    movl inspect_scratch+12(%rip),%eax\n    call hex32\n"),
    )
    for a,b in patches:
        assert s.count(a)==1
        s=s.replace(a,b)
    return s

def prepare(d,core,kernel):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    assert base.sha(dispatch.UDP.read_bytes())==dispatch.UDP_LOCK
    queue=qemu.subject(d,"queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    subjects=[queue]
    for label,source,name in (("admit",inspect.ADMIT,"eth_admit"),("datagram",inspect.RAW,"ipv6_exthdr_datagram"),("gate",dispatch.GATE,"ipv6_dispatch_gate"),("udp",dispatch.UDP,"ipv6_udp_input")):
        subjects.append(qemu.subject(d,label,core,source.read_bytes(),{"f0":name}))
    adapter=d/"adapter.o";base.cmd("cc","-m64","-c","-nostdlib","-fno-pie",str(dispatch.ADAPTER),"-o",str(adapter))
    fixture=d/"observer.S";fixture.write_text(derive())
    return fixture,adapter,subjects

def traffic():
    frames=qemu.traffic()
    for size in (0,1,8,31,127,511,1232):
        ip=dispatch.udp_packet(bytes((i%251 for i in range(size))))
        frames.append(inspect.make_frame(ip))
        broken=bytearray(ip);broken[47]^=1;frames.append(inspect.make_frame(broken))
        for raw in (0,1,2,8,9):
            frames.append(inspect.make_frame(inspect.make_ip(44,bytes((17,0,raw>>8,raw&255))+bytes(4)+ip[40:])))
        frames.append(inspect.make_frame(inspect.make_ip(0,bytes((17,0))+bytes(6)+ip[40:])))
    return frames

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve();emulator=a.qemu.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(a.linux_source,d)
        fixture,adapter,subjects=prepare(d,core,kernel)
        frames=traffic()
        image,sha=qemu.build(d,fixture,adapter,subjects,len(frames))
        normal=qemu.execute(emulator,image,frames,oracle,expected_fn=dispatch.expected,meta_words=2)
        counts={str(i):0 for i in range(8)};valid=bad=0
        for frame in frames:
            r,meta=dispatch.expected(oracle,frame,2048)
            if r==base.ABI_BAD:bad+=1
            else:
                counts[str(meta[7])]+=1
                valid+=r!=base.C_BAD
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,digest=qemu.build(d,fixture,adapter,subjects,1,macro)
            controls[macro]={**qemu.execute(emulator,img,frames[:1],oracle,error=True,expected_fn=dispatch.expected,meta_words=2),"image_sha256":digest}
        print(json.dumps({"normal":normal,"image_sha256":sha,"derived_observer_sha256":base.sha(fixture.read_bytes()),"classes":counts,"valid_direct_udp":valid,"admission_refused":bad,"descriptor_controls":controls,"native_text_exact":True,"physical_nic":False},sort_keys=True))
if __name__=="__main__":main()
