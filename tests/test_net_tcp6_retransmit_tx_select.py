#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native TX routing for TCP flights and independent stateless output."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import re
import shutil
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
import net_tcp6_retransmit_support as timer
import test_net_tcp6_endpoint as endpoint
import test_net_tcp6_retransmit as native
from net_ipv6_support import ROOT, CORE_SHA, BAD, sha, checksum

SOURCE = ROOT / "src/net_tcp6_retransmit_tx_select.hepta"


def inherited_helpers():
    source = native.SOURCE.read_bytes()
    bodies = []
    for name in ("rt_valid", "rt_identity", "rt_owner_state", "rt_bound_peer", "rt_owner_get", "rt_owner_zero_check", "tc_sum_output"):
        body = re.search(rb"^fn " + name.encode() + rb"\(.*?^end\n", source, re.M | re.S)[0]
        body = body.replace(b":mutbuf", b":readbuf").replace(b'"function":"tc_get"', b'"function":"rt_owner_get"')
        body = body.replace(b'"function":"tc_zero_check"', b'"function":"rt_owner_zero_check"')
        body = body.replace(b"fn rt_valid(", b"fn sel_timer_valid(").replace(b"fn rt_identity(", b"fn sel_identity(")
        body = body.replace(b"fn tc_sum_output(", b"fn sel_sum(")
        bodies.append(body)
    assert SOURCE.read_bytes().endswith(b"".join(bodies))
    assert not any(op in SOURCE.read_bytes() for op in (b"buffer.store", b"buffer.fill", b"buffer.copy", b"x86."))
    return dict(canonical_helpers=7, only_read_borrows=True, timer_source_sha256=sha(source))


def cases():
    result = []
    def add(name, owner, packet, clock, expected):
        result.append(dict(name=name, owner=owner, packet=packet, timer=clock, expected=expected))
    def sync(owner, clock, operation, epoch):
        status, wire, updated = timer.model(owner, timer.command(clock, operation, epoch))
        assert status != BAD
        return updated, wire
    def begin():
        owner = tcp.model(b"", 2048, tcp.fresh(0xfffffff0))[2]
        incoming = tcp.packet(seq=0xfffffff8, flags=2, options=struct.pack("!BBH",2,4,512))
        _, packet, owner = tcp.model(incoming, 2048, owner)
        clock, _ = sync(owner, bytes(160), timer.ACK_SYNC, 0)
        return owner, clock, incoming, packet
    def receive(owner, data=b"", flags=16, ack=None, seq=None):
        incoming = tcp.packet(seq=tcp.get(owner,20) if seq is None else seq,
                              ack=tcp.get(owner,16) if ack is None else ack, data=data, flags=flags)
        status, packet, changed = tcp.model(incoming,2048,owner)
        assert status != BAD
        return changed, incoming, packet
    listening = tcp.model(b"",2048,tcp.fresh(0xfffffff0))[2]
    stateless = []
    for name, incoming in endpoint.stateless_frames(random.Random(0x195628), 0):
        if "refused" in name:
            continue
        status, packet, _ = endpoint.model(incoming,2048,listening)
        assert status not in (0,BAD)
        stateless.append((name,packet))
        add("listen/"+name,listening,packet,bytes(160),0)
    owner, clock, incoming, packet = begin()
    add("syn-awaiting",owner,packet,clock,1)
    syn = (owner,clock,packet)
    for name, other in stateless:
        add("awaiting-refuses/"+name,owner,other,clock,BAD)
    for field, value in ((12,b"\x08\x00"),(20,b"\x3a")):
        forged=bytearray(packet);forged[field:field+len(value)]=value
        add("awaiting-disguise-"+str(field),owner,bytes(forged),clock,BAD)
    clock,_=sync(owner,clock,timer.TX_DONE,1)
    add("syn-already-armed-duplicate",owner,packet,clock,1)
    for name,other in stateless:
        add("armed/"+name,owner,other,clock,0)
    owner,_,_=receive(owner)
    clock,_=sync(owner,clock,timer.ACK_SYNC,2)
    for name,other in stateless:
        add("idle/"+name,owner,other,clock,0)
    owner,data_input,packet=receive(owner,bytes(range(61)),24)
    clock,_=sync(owner,clock,timer.ACK_SYNC,3)
    add("data-awaiting",owner,packet,clock,1)
    data=(owner,clock,packet)
    _,ack_packet,_=tcp.model(data_input,2048,owner)
    add("pure-ack-cannot-bypass-awaiting",owner,ack_packet,clock,BAD)
    clock,_=sync(owner,clock,timer.TX_DONE,4)
    add("pure-ack-while-data-armed",owner,ack_packet,clock,0)
    clock,retry=sync(owner,clock,timer.POLL,26)
    add("data-timer-retry",owner,retry,clock,1)
    clock,_=sync(owner,clock,timer.TX_DONE,27)
    owner,_,_=receive(owner,ack=(tcp.get(owner,12)+30)&tcp.MASK)
    clock,_=sync(owner,clock,timer.ACK_SYNC,28)
    clock,tail=sync(owner,clock,timer.POLL,70)
    assert len(tail)==105
    add("partial-ack-trimmed-retry",owner,tail,clock,1)
    for payload,flags,label in ((b"",17,"fin"),(b"data-and-fin",25,"data-fin")):
        owner,clock,_,_=begin();clock,_=sync(owner,clock,timer.TX_DONE,1)
        owner,_,_=receive(owner);clock,_=sync(owner,clock,timer.ACK_SYNC,2)
        owner,_,packet=receive(owner,payload,flags);clock,_=sync(owner,clock,timer.ACK_SYNC,3)
        add(label+"-awaiting",owner,packet,clock,1)
        clock,_=sync(owner,clock,timer.TX_DONE,4);clock,retry=sync(owner,clock,timer.POLL,26)
        add(label+"-timer-retry",owner,retry,clock,1)
    owner,clock,packet=data
    for at,value,label in ((64,tcp.get(owner,12)+1,"wrong-una"),(68,tcp.get(owner,16)+1,"wrong-nxt")):
        altered=bytearray(clock);altered[at:at+4]=(value&tcp.MASK).to_bytes(4,"little")
        add(label,owner,packet,bytes(altered),BAD)
    zero_generation=bytearray(clock);zero_generation[112:120]=bytes(8)
    add("zero-generation",owner,packet,bytes(zero_generation),BAD)
    for at in (72,76,80,82,88,103):
        altered=bytearray(clock);altered[at]^=1
        add("timer-identity-"+str(at),owner,packet,bytes(altered),BAD)
    armed,_=sync(owner,clock,timer.TX_DONE,4)
    for at in (8,24,32,34,40,55):
        altered=bytearray(owner);altered[at]^=2
        add("owner-identity-with-stateless-"+str(at),bytes(altered),stateless[0][1],armed,BAD)
    for at in (0,6,22,37,38,53,54,56,58,62):
        altered=bytearray(packet);altered[at]^=1;altered[70:72]=bytes(2)
        pseudo=bytes(altered[22:54])+struct.pack("!I",len(altered)-54)+b"\0\0\0\x06"
        altered[70:72]=struct.pack("!H",checksum(pseudo+altered[54:]))
        add("packet-identity-or-interval-"+str(at),owner,bytes(altered),clock,BAD)
    for n in (0,1,639,641):add("owner-size-"+str(n),(owner+bytes(641))[:n],packet,clock,BAD)
    for n in (0,31,159,161):add("timer-size-"+str(n),owner,packet,(clock+bytes(161))[:n],BAD)
    for n in (0,13,53,73,1519):add("packet-size-"+str(n),owner,(packet+bytes(1519))[:n],clock,BAD)
    return result


def exercise(fn, rows):
    receipt=[]
    for case in rows:
        values=[case[key] for key in ("owner","packet","timer")]
        guard=b"\x96"*32
        originals=[guard+value+guard for value in values]
        buffers=[C.create_string_buffer(value) for value in originals]
        args=[]
        for buffer,value in zip(buffers,values):args.extend((C.addressof(buffer)+32,len(value)))
        got=fn(*args)
        assert got==case["expected"],(case["name"],got,case["expected"])
        assert all(buffer.raw[:-1]==original for buffer,original in zip(buffers,originals)),case["name"]
        receipt.append(dict(name=case["name"],result=got,input_sha256=[sha(value) for value in values],all_inputs_unchanged=True))
    return receipt


def protected_pages(fn, rows):
    readfd,writefd=os.pipe();pid=os.fork()
    if pid==0:
        os.close(readfd)
        try:
            page=mmap.PAGESIZE;libc=C.CDLL(None,use_errno=True)
            libc.mprotect.argtypes=(C.c_void_p,C.c_size_t,C.c_int)
            allocations=[]
            def guarded(value):
                memory=mmap.mmap(-1,page*3,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                allocations.append(memory)
                base=C.addressof(C.c_char.from_buffer(memory));address=base+2*page-len(value)
                C.memmove(address,value,len(value))
                assert libc.mprotect(base,page,0)==0
                assert libc.mprotect(base+page,page,mmap.PROT_READ)==0
                assert libc.mprotect(base+2*page,page,0)==0
                return base,address
            completed=[]
            for name in ("data-awaiting","listen/ndp","pure-ack-while-data-armed"):
                case=next(row for row in rows if row["name"]==name)
                args=[]
                for field in ("owner","packet","timer"):
                    value=case[field];_,address=guarded(value);args.extend((address,len(value)))
                assert fn(*args)==case["expected"]
                for index,field in enumerate(("owner","packet","timer")):
                    assert C.string_at(args[index*2],args[index*2+1])==case[field]
                completed.append(dict(case=name,all_three_views_readonly=True,end_guard_pages=True))
            inaccessible,_=guarded(b"x")
            for lengths in ((639,135,160),(640,13,160),(640,135,159)):
                args=[]
                for length in lengths:args.extend((inaccessible,length))
                assert fn(*args)==BAD
                completed.append(dict(invalid_lengths=lengths,all_payloads_inaccessible=True,rejected_before_access=True))
            os.write(writefd,json.dumps(completed).encode());os._exit(0)
        except BaseException as error:
            os.write(writefd,repr(error).encode());os._exit(1)
    os.close(writefd);data=os.read(readfd,65536);os.close(readfd);_,status=os.waitpid(pid,0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(status,data.decode(errors="replace"))
    result=json.loads(data);assert len(result)==6
    return result


def mutants(source):
    changes={
        "track-stateless":(b'none_result:u32 = const() {"value":0}',b'none_result:u32 = const() {"value":1}'),
        "bypass-awaiting":(b'compare.ne(untracked_mode,awaiting)',b'compare.eq(untracked_mode,untracked_mode)'),
        "ignore-interval":(b'interval_same:bool = bool.and(una_same,nxt_same)',b'interval_same:bool = const() {"value":true}'),
        "ignore-identity":(b'bound_all:bool = bool.and(bound_pair,identity)',b'bound_all:bool = bool.and(bound_pair,bound_pair)'),
        "zero-generation":(b'v78:bool = compare.ge(v76,v77)',b'v78:bool = compare.ge(v76,v76)'),
    }
    for name,(old,new) in changes.items():
        assert source.count(old)==1
        yield name,source.replace(old,new)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,required=True);parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    assert sha(args.compiler.read_bytes())==CORE_SHA
    inheritance=inherited_helpers();source=SOURCE.read_bytes();rows=cases()
    extra=[SOURCE,native.SOURCE,Path(__file__).resolve(),ROOT/"Makefile",
           ROOT/"tools/net_tcp6_retransmit_linux.mk",ROOT/"docs/native-tcp6-linux-retransmit.md",
           ROOT/".github/workflows/net-tcp6-linux-retransmit.yml"]
    inputs=endpoint.host.frozen_inputs(extra)
    tools={Path(sys.executable).resolve(),args.compiler.resolve()}
    tools.update(Path(shutil.which(name)).resolve() for name in ("ld","objcopy","objdump","nm"))
    executables={str(path):sha(path.read_bytes()) for path in sorted(tools)}
    for relative,digest in inputs.items():
        target=output/"inputs"/relative;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((ROOT/relative).read_bytes());assert sha(target.read_bytes())==digest
    fn,binding=native.load(args.compiler,source,output/"subject")
    results=exercise(fn,rows);guarded=protected_pages(fn,rows);controls={}
    for name,changed in mutants(source):
        control,identity=native.load(args.compiler,changed,output/name)
        try:exercise(control,rows)
        except AssertionError as error:controls[name]=dict(status="DETECTED",evidence=str(error),binding=identity)
        else:raise AssertionError("undetected selector control: "+name)
    assert endpoint.host.frozen_inputs(extra)==inputs
    assert {str(path):sha(path.read_bytes()) for path in sorted(tools)}==executables
    report=dict(schema="heptakernel.native-tcp6-tx-selector.v1",status="PASS",source_sha256=sha(source),
                binding=binding,inheritance=inheritance,cases=results,controls=controls,protected_page_cases=guarded,inputs=inputs,
                mutable_abi_views_are_read_borrowed=True,source_inputs_unchanged=True,executables=executables,
                execution_tool_hashes_unchanged=True)
    (output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PASS",cases=len(results),controls=len(controls),protected_page_cases=len(guarded))))


if __name__=="__main__":main()
