#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the ordinary capture-binding data gate, without origin authority."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:raise SystemExit("capture binding host checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_tls_capture_binding_build_support as native
import test_disk_init_tls_frame_host as frame_model
import test_disk_init_tls_owner as roots
MASK,LIMIT=(1<<64)-1,frame_model.LIMIT
SIZES=(112,288,64)
SCHEMA="heptakernel.disk-init-tls-capture-binding-host.v1"
sha,identity,elf=native.sha,native.identity,native.elf
word,put=frame_model.word,frame_model.put


def prediction(before,lengths):
    if tuple(lengths)!=SIZES:return -22&MASK,before
    config,witness,binding=before
    c=[word(config,i*8) for i in range(14)]
    okay=(c[0]==int.from_bytes(b"TLSCAP01","little") and c[1]==1 and c[4]==0
          and all(c[i]>0 for i in (2,3,5)))
    for index,alignment in ((6,4096),(7,16),(8,16),(9,16)):
        okay &= 0x100000<=c[index]<0x200000 and c[index]&(alignment-1)==0
    okay &= c[9]-c[8]==262144 and c[10:]==[0x40000000,0x40001000,0x40002000,0x40003000]
    if not okay:return -22&MASK,before
    w=[word(witness,i*8) for i in range(16)]
    frame=witness[128:288]
    okay=(w[0]==1 and w[11]==w[15]==0 and w[1]==c[6] and w[2]==c[7]
       and w[7]==c[9]-160 and w[8]==c[9]-224 and w[9]&2==2 and w[9]&1536==0
       and w[5]<=65535 and w[6]<=65535 and w[3]<LIMIT and w[4]<LIMIT
       and w[12]&0x80010001==0x80010001 and w[13]&0x20==0x20
       and w[13]&0x31000==0 and w[14]&0xd01==0xd01 and frame_model.frame_valid(frame)
       and c[10]<=word(frame,120)<c[11] and c[12]<=word(frame,144)<=c[13])
    if not okay:return -116&MASK,before
    if w[10]==MASK:return -75&MASK,before
    data=struct.pack("<8Q",1,c[2],c[3],c[4],c[5],w[10],c[7],0)+binding[64:]
    return 0,(config,witness,data)


def initial(seed):
    filler=lambda label,size:hashlib.shake_256(seed+label).digest(size)
    config=struct.pack("<14Q",int.from_bytes(b"TLSCAP01","little"),1,1,7,0,11,
                       0x101000,0x180000,0x1a0000,0x1e0000,0x40000000,0x40001000,0x40002000,0x40003000)
    witness=struct.pack("<16Q",1,0x101000,0x180000,0,0,0,0,0x1e0000-160,0x1e0000-224,
                        2,0,0,0x80010011,0x20,0xd01,0)
    frame=frame_model.initial_roots(seed,"captured")[0][:160]
    return config+filler(b"config",32),witness+frame+filler(b"witness",32),filler(b"binding",96)


def cases(seed):
    base=initial(seed);rows=[]
    def add(name,before=base,lengths=SIZES,previous=None):
        rows.append(dict(name=name,before=tuple(before),lengths=tuple(lengths),previous=previous))
        return prediction(tuple(before),tuple(lengths))[1]
    def mutate(root,at,value,before=base):
        current=list(before);current[root]=put(current[root],at,value);return tuple(current)
    done=add("valid-data")
    add("repeat-same-data",done,previous="valid-data")
    # Positive data-only controls never authenticate alternative task origins.
    for at in (16,24,40):add(f"alternative-config-data-only-{at}",mutate(0,at,99))
    for generation in (1,42,MASK-1,MASK):add(f"generation-{generation}",mutate(1,80,generation))
    for root,size in enumerate(SIZES):
        for length in (0,size-1,size+1):
            lengths=list(SIZES);lengths[root]=length
            add(f"shape-{root}-{length}",lengths=lengths)
    for at in range(0,112,8):add(f"config-zero-{at}",mutate(0,at,0))
    for at in (0,8,32,48,56,64,72,80,88,96,104):
        add(f"config-flipped-{at}",mutate(0,at,word(base[0],at)^1))
    for at,values in (
        (0,(0,2)),(8,(0,0x102000)),(16,(0,0x180010)),(24,(LIMIT,MASK)),
        (32,(LIMIT,MASK)),(40,(65536,MASK)),(48,(65536,MASK)),
        (56,(0,0x1e0000-168)),(64,(0,0x1e0000-216)),
        (72,(0,2|512,2|1024)),(88,(1,)),
        (96,(0x80000011,0x10011,0x80010010)),(104,(0,0x10020,0x20020,0x1020)),
        (112,(0xd00,0x901,0x501,0xc01)),(120,(1,))):
        for value in values:add(f"witness-{at}-{value}",mutate(1,at,value))
    for index in range(20):
        at=128+index*8
        add(f"frame-flipped-{index}",mutate(1,at,word(base[1],at)^1))
    for rip in (0x3fffffff,0x40000000,0x40000fff,0x40001000):
        value=mutate(1,128+120,rip);value=mutate(1,128+96,rip,value)
        add(f"frame-rip-{rip}",value)
    for rsp in (0x40001fff,0x40002000,0x40003000,0x40003001):
        add(f"frame-rsp-{rsp}",mutate(1,128+144,rsp))
    for bit in range(64):
        if not (2428887&(1<<bit)):
            flags=514|(1<<bit)
            value=mutate(1,128+32,flags);value=mutate(1,128+136,flags,value)
            add(f"reserved-frame-flag-{bit}",value)
    assert len({row["name"] for row in rows})==len(rows)
    return rows


def bind_library(original,library):
    raw=Path(original).read_bytes();obj=elf(raw)
    final_raw=Path(library).read_bytes();final=elf(final_raw)
    assert struct.unpack_from("<HHI",final_raw,16)==(3,62,1)
    section=final["sections"][".text"]
    assert section["data"]==obj["sections"][".text"]["data"]
    name=native.author.EXPORT
    assert final["symbols"][name]["value"]==section["address"]+obj["symbols"][name]["value"]
    assert final["symbols"][name]["size"]==obj["symbols"][name]["size"]
    assert {name for name,row in final["symbols"].items() if row["info"]==18}=={native.author.EXPORT}
    assert final["sections"][".hia.abi"]["data"]==obj["sections"][".hia.abi"]["data"]
    assert final["sections"][".hia.abi"]["flags"]==0
    assert not any(row["size"] for row in final["sections"].values() if row["type"] in (4,9))
    assert not any(row["name"] and row["section"]==0 for row in final["records"])
    decoder=Path(shutil.which("objdump")).resolve()
    instructions=native.frame.original.stack.decode(section["data"],section["address"],decoder)
    forbidden={"rdmsr","wrmsr","swapgs","syscall","sysret","sysretq","iret","iretq","cli","sti","hlt",
               "in","out","invlpg","lidt","lgdt","ltr","wrfsbase","wrgsbase","rdfsbase","rdgsbase",
               "int","int3","int1","vmmcall","vmcall"}
    for ins in instructions.values():
        assert ins.operation not in forbidden
        assert not re.search(r"\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b",ins.operands)
    return dict(complete_text_sha256=sha(section["data"]),complete_text_bytes=section["size"],
                metadata_sha256=sha(final["sections"][".hia.abi"]["data"]),
                privileged_instructions=0,decoder=identity(decoder),original_instruction_bytes_unchanged=True)


def inventory(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}


def source_paths():
    return (Path(__file__).resolve(),Path(frame_model.__file__).resolve(),Path(roots.__file__).resolve())


def replay(report):
    output=Path(report["output"]);seed=(output/"seed.bin").read_bytes();assert len(seed)==32
    rows=cases(seed);saved={};positive=negative=reused=0
    with gzip.open(output/"calls.jsonl.gz","rt") as stream:
        for case,line in zip(rows,stream,strict=True):
            row=json.loads(line);status,after=prediction(case["before"],case["lengths"])
            assert row["name"]==case["name"] and row["lengths"]==list(case["lengths"])
            assert row["before"]==[raw.hex() for raw in case["before"]]
            assert row["after"]==[roots.Root.guarded(raw).hex() for raw in after] and row["result"]==status
            assert len(row["pointers"])==3 and all(type(p) is int and p>0 for p in row["pointers"])
            assert len(set(row["pointers"]))==3
            if case["previous"]:
                prior=saved[case["previous"]]
                assert row["pointers"]==prior["pointers"]
                assert [roots.Root.guarded(raw).hex() for raw in case["before"]]==prior["after"];reused+=1
            else:assert not set(row["pointers"]).intersection(p for previous in saved.values() for p in previous["pointers"])
            saved[case["name"]]=row;positive+=status==0;negative+=status!=0
    return dict(calls=len(rows),accepted_data_controls=positive,refused_data_controls=negative,
        same_allocation_calls=reused,complete_backing_bytes=sum(sum(map(len,c["before"])) for c in rows),
        complete_guard_bytes=len(rows)*6*roots.GUARD,complete_saved_records=len(rows),
        authenticated_task_origins=0)


def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    output=Path(report["output"])
    row=report["native_report"];assert identity(row["path"])==row
    built=native.verify(json.loads(Path(row["path"]).read_bytes()))
    assert report["object"]==built["objects"]["binding"]==identity(report["object"]["path"])
    assert set(report["sources"])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report["sources"].items():
        assert identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
    payload=Path(report["object"]["path"]).read_bytes();prelink=native.frame.original.prelink
    assert (output/"admission/objects.bundle").read_bytes()==prelink.bundle([payload])
    graph=prelink.inspect_order([payload],(output/"admission/gate-output.bin").read_bytes())
    assert graph==report["admission"] and (graph["objects"],graph["records"],graph["calls"])==(1,1,0)
    assert identity(report["library"]["path"])==report["library"]
    assert bind_library(report["object"]["path"],report["library"]["path"])==report["text_binding"]
    assert replay(report)==report["observations"] and inventory(output)==report["artifacts"]
    assert report["loaded_text_reread"] is True
    assert report["host_privileged_calls"]==report["guest_executions"]==0
    assert report["standalone_success_authenticates_origin"] is report["runtime_qualified"] is False
    assert report["full_linux_acceptance"]=="HOLD"
    return report


def run(native_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_privileged_calls=0,guest_executions=0,
        standalone_success_authenticates_origin=False,runtime_qualified=False,full_linux_acceptance="HOLD")
    try:
        native_id=identity(native_report);built=native.verify(json.loads(Path(native_report).read_bytes()))
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name in sources:
            p=output/"inputs"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
        obj=built["objects"]["binding"];library=output/"capture-binding.so"
        with native.frame.original.prelink.admitted_objects(output/"admission",[obj["path"]],[obj["sha256"]],
                built["core_compiler"]["path"]) as admitted:
            command=[shutil.which("ld"),"-shared","-Bsymbolic","--no-undefined","-z","noexecstack",
                     "-o",str(library),*map(str,admitted["paths"])]
            result=subprocess.run(command,pass_fds=admitted["descriptors"],capture_output=True,timeout=60)
            (output/"link.stdout").write_bytes(result.stdout);(output/"link.stderr").write_bytes(result.stderr)
            (output/"link-command.json").write_text(json.dumps(command)+"\n")
            assert result.returncode==0 and not result.stderr,result.stderr
            graph=admitted["inventory"];binding=bind_library(obj["path"],library)
        parsed=elf(library.read_bytes());section=parsed["sections"][".text"]
        loaded=C.CDLL(str(library));function=getattr(loaded,native.author.EXPORT)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        address=C.cast(function,C.c_void_p).value-parsed["symbols"][native.author.EXPORT]["value"]
        assert C.string_at(address+section["address"],section["size"])==section["data"]
        seed=secrets.token_bytes(32);(output/"seed.bin").write_bytes(seed);live={}
        with gzip.open(output/"calls.jsonl.gz","wt") as stream:
            for case in cases(seed):
                current=live[case["previous"]] if case["previous"] else tuple(roots.Root(raw) for raw in case["before"])
                assert all(root.owner.raw==roots.Root.guarded(raw) for root,raw in zip(current,case["before"],strict=True))
                args=[v for root,length in zip(current,case["lengths"],strict=True) for v in (root.pointer,length)]
                returned=function(*args);status,after=prediction(case["before"],case["lengths"])
                row=dict(name=case["name"],lengths=list(case["lengths"]),result=returned,
                         pointers=[r.pointer for r in current],before=[r.hex() for r in case["before"]],
                         after=[r.owner.raw.hex() for r in current])
                stream.write(json.dumps(row,sort_keys=True)+"\n")
                assert returned==status,(case["name"],returned,status)
                assert row["after"]==[roots.Root.guarded(raw).hex() for raw in after],case["name"]
                live[case["name"]]=current
        assert C.string_at(address+section["address"],section["size"])==section["data"]
        report.update(status="PASS",native_report=native_id,sources=sources,object=obj,admission=graph,
            library=identity(library),text_binding=binding,loaded_text_reread=True,
            observations=replay(report),artifacts=inventory(output))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:(output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--native-report",type=Path);p.add_argument("--output",type=Path);p.add_argument("--verify",type=Path)
    a=p.parse_args()
    if a.verify:r=verify(json.loads(a.verify.read_bytes()))
    else:
        assert a.native_report and a.output;r=run(a.native_report,a.output)
    print(json.dumps(dict(status=r["status"],**r["observations"]),sort_keys=True))


if __name__=="__main__":main()
