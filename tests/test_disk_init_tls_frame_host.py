#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the frame adapter using the original data-only TLS provider doubles.

The actual six-object graph is loaded after whole-text and metadata binding.
Original privileged objects are neither loaded nor called in this host test.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS frame host evidence requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_tls_frame_build_support as native
import test_disk_init_tls_set_host as original

MASK, LIMIT, GUARD = (1<<64)-1, original.model.LIMIT, 64
MAGIC = int.from_bytes(b"TLSFRM01","little")
SCHEMA = "heptakernel.disk-init-tls-frame-host.v1"
SIZES = (160,64,1280)
sha, identity, elf = native.sha,native.identity,native.elf


def word(raw, at):
    return struct.unpack_from("<Q",raw,at)[0]


def put(raw, at, value):
    raw=bytearray(raw);struct.pack_into("<Q",raw,at,value&MASK);return bytes(raw)


def changed(roots,index,at,value):
    rows=list(roots);rows[index]=put(rows[index],at,value);return tuple(rows)


def code(number):
    return number&MASK


def selected(frame):
    return (word(frame,112)&0xffffffff)==158 and (word(frame,72)&0xffffffff) in (0x1001,0x1002)


def frame_valid(frame):
    rip,rsp,flags=(word(frame,at) for at in (120,144,136))
    return (word(frame,128)==67 and word(frame,152)==59 and word(frame,96)==rip
        and word(frame,32)==flags and flags&514==514 and flags&(MASK^2428887)==0
        and 0<rip<LIMIT and 0<rsp<LIMIT)


def binding_valid(binding):
    return (word(binding,0)==1 and word(binding,56)==0
        and all(word(binding,at)>0 for at in (8,16,32)))


def owner_identity(binding,work):
    if not binding_valid(binding) or word(work,272)!=1 or word(work,584)!=0:
        return code(-22)
    if any(word(work,at)>65535 for at in (352,360)):
        return code(-22)
    pairs=((8,288),(16,296),(24,304),(32,312),(40,320),(48,328))
    return 0 if all(word(binding,left)==word(work,right) for left,right in pairs) else code(-116)


def tail_status(work):
    if word(work,1248)==0:
        return 0 if work[1024:1280]==bytes(256) else code(-22)
    if word(work,1248)!=MAGIC:
        return code(-22)
    phase=word(work,1256)
    if phase==1:
        return code(-16)
    if phase!=2 or word(work,1264) not in (0,2) or word(work,1272) not in (0,MASK):
        return code(-22)
    return 0


def prepare_model(roots,lengths):
    if tuple(lengths)!=SIZES:
        return code(-22),roots
    frame,binding,work=roots
    if not selected(frame):
        return 1,roots
    if not frame_valid(frame) or not binding_valid(binding) or word(binding,24)!=0 or not word(binding,48):
        return code(-22),roots
    if word(binding,40)==MASK:
        return code(-75),roots
    status=owner_identity(binding,work)
    if status:
        return status,roots
    if binding[:64]!=work[:64]:
        return code(-116),roots
    phase=word(work,280)
    if phase not in (0,2):
        return (code(-5) if phase==3 else code(-16) if phase==1 else code(-22)),roots
    if word(work,576)!=0:
        return code(-22),roots
    status=tail_status(work)
    if status:
        return status,roots
    result=bytearray(work)
    result[64:80]=frame[72:88]
    result[1024:1184]=frame[:160]
    result[1184:1248]=binding[:64]
    result[1248:1280]=struct.pack("<4Q",MAGIC,1,phase,code(-115))
    return 0,(frame,binding,bytes(result))


def finish_model(roots,lengths):
    if tuple(lengths)!=SIZES:
        return code(-22),roots
    frame,binding,work=roots
    if word(work,1248)!=MAGIC or word(work,1256)!=1:
        return code(-116),roots
    if frame[:160]!=work[1024:1184] or binding[:64]!=work[1184:1248]:
        return code(-116),roots
    if (not frame_valid(frame) or not selected(frame) or not binding_valid(binding)
        or word(binding,24)!=0 or not word(binding,48) or work[64:80]!=frame[72:88]):
        return code(-22),roots
    if owner_identity(work[:64],work)!=0 or any(word(binding,at)!=word(work,at) for at in (0,8,16,24,32,48,56)):
        return code(-116),roots
    returned,previous=word(work,1272),word(work,1264)
    if returned!=word(work,920) or previous not in (0,2) or word(binding,40)==MASK or word(work,576)!=0:
        return code(-71),roots
    if returned==0:
        good=(word(work,280)==2 and word(work,40)==word(binding,40)+1
              and word(work,320)==word(binding,40)+1)
    else:
        good=(returned==MASK and word(work,72)>=LIMIT and word(work,280)==previous
              and word(work,40)==word(binding,40) and word(work,320)==word(binding,40))
    if not good:
        return code(-71),roots
    return 0,(put(frame,112,returned),binding,put(work,1256,2))


def prediction(operation,roots,lengths):
    if operation=="initialize":
        status,work=original.expected_root("initialize",roots[2][:1024],lengths[2])
        return status,(roots[0],roots[1],work+roots[2][1024:])
    if operation=="prepare":
        return prepare_model(roots,lengths)
    if operation=="finish":
        return finish_model(roots,lengths)
    assert operation=="dispatch"
    status,prepared=prepare_model(roots,lengths)
    if status:
        return status,prepared
    frame,binding,work=prepared
    result,owned=original.expected_root("set",work[:1024],1024)
    work=put(owned+work[1024:],1272,result)
    return finish_model((frame,binding,work),lengths)


def initial_roots(seed,label,option=0x1002,desired=4096,number=158):
    data=lambda tag,size:hashlib.shake_256(seed+label.encode()+tag).digest(size)
    frame=bytearray(data(b"frame",192))
    binding=original.model.words(1,11,23,0,31,0,original.ACTIVE_GS,0)+data(b"binding",32)
    work=bytearray(data(b"work",1312))
    work[:64]=binding[:64]
    work[272:592]=bytes(320)
    work[1024:1280]=bytes(256)
    for at,value in ((32,514),(72,option),(80,desired),(96,0x40000100),(112,number),
                     (120,0x40000100),(128,67),(136,514),(144,0x40002ff0),(152,59)):
        struct.pack_into("<Q",frame,at,value)
    return bytes(frame),binding,bytes(work)


def ready_roots(seed,label,**kwargs):
    roots=initial_roots(seed,label,**kwargs)
    status,result=prediction("initialize",roots,(160,64,1024))
    assert status==0
    return result



def cases(seed):
    rows,outputs=[],{}
    def add(name,operation,roots,lengths=SIZES,previous=None):
        roots=tuple(map(bytes,roots));lengths=tuple(lengths)
        if previous is not None:
            assert roots[2]==outputs[previous][2], "caller cannot rewrite live work"
        row=dict(name=name,operation=operation,before=roots,lengths=lengths,previous=previous)
        assert name not in outputs
        status,after=prediction(operation,roots,lengths)
        rows.append(row);outputs[name]=after
        return status,after
    for oi,option in enumerate((0x1001,0x1002,0x13579bdf00001002,0xffffffff00001001,0x1003,0x1004,0x1005)):
        for desired in (0,1,42,43,44,4095,1<<32,LIMIT-1,LIMIT,MASK):
            label=f"series-{oi}-{desired}"
            roots=initial_roots(seed,label,option=option,desired=desired)
            status,ready=add(label+"-initialize","initialize",roots,(160,64,1024))
            assert status==0
            status,done=add(label+"-dispatch","dispatch",ready,previous=label+"-initialize")
            frame=put(done[0],112,158)
            binding=done[2][:64]+done[1][64:]
            retry=(frame,binding,done[2])
            status,repeated=add(label+"-repeat","dispatch",retry,previous=label+"-dispatch")
            frame=put(repeated[0],112,158)
            binding=repeated[2][:64]+repeated[1][64:]
            add(label+"-repeat-again","dispatch",(frame,binding,repeated[2]),previous=label+"-repeat")
    base=ready_roots(seed,"negative-base")
    for operation in ("dispatch","prepare","finish"):
        for index,sizes in enumerate(((0,159,161),(0,63,65),(0,1279,1281))):
            for length in sizes:
                lengths=list(SIZES);lengths[index]=length
                add(f"shape-{operation}-{index}-{length}",operation,base,lengths)
    for number in (0,1,157,159,MASK,0x10000009e,0xffffffff0000009e):
        add(f"number-{number}","dispatch",changed(base,0,112,number))
    for at,values in ((128,(0,59)),(152,(0,67)),(96,(0,0x40000101)),(32,(0,515)),
                      (120,(0,LIMIT,MASK)),(144,(0,LIMIT,MASK)),
                      (136,(0,2,512,514|(1<<12),514|(1<<14)))):
        for value in values:
            add(f"bad-frame-{at}-{value}","dispatch",changed(base,0,at,value))
    for at,values in ((0,(0,2)),(8,(0,12)),(16,(0,24)),(24,(1,MASK)),(32,(0,32)),
                      (40,(1,MASK)),(48,(0,original.ACTIVE_GS+4096)),(56,(1,MASK))):
        for value in values:
            add(f"bad-binding-{at}-{value}","dispatch",changed(base,1,at,value))
    for at,values in ((0,(2,)),(8,(12,)),(16,(24,)),(32,(32,)),(40,(1,)),(48,(original.ACTIVE_GS+4096,)),
                      (272,(0,2)),(280,(1,3,4,MASK)),(288,(12,)),(296,(24,)),(304,(1,)),
                      (312,(32,)),(320,(1,)),(328,(original.ACTIVE_GS+4096,)),
                      (352,(65536,)),(360,(65536,)),(576,(1,code(-115))), (584,(1,))):
        for value in values:
            add(f"bad-work-{at}-{value}","dispatch",changed(base,2,at,value))
    for at in range(1024,1280,8):
        add(f"bad-empty-tail-{at}","prepare",changed(base,2,at,1))
    _,prepared=add("prepare-actual","prepare",base)
    add("prepared-reentry","dispatch",prepared,previous="prepare-actual")
    for phase in (0,1,3,MASK):
        tail=put(put(base[2],1248,MAGIC),1256,phase)
        add(f"existing-tail-phase-{phase}","prepare",(base[0],base[1],tail))
    for previous,returned in ((0,0),(2,MASK),(1,0),(3,0),(0,1),(0,code(-115))):
        work=base[2]
        for at,value in ((1248,MAGIC),(1256,2),(1264,previous),(1272,returned)):
            work=put(work,at,value)
        add(f"completed-tail-{previous}-{returned}","prepare",(base[0],base[1],work))
    for desired in (4096,LIMIT,42,43,44):
        roots=ready_roots(seed,f"finish-fixture-{desired}",desired=desired)
        status,prepared=prepare_model(roots,SIZES);assert status==0
        returned,owned=original.expected_root("set",prepared[2][:1024],1024)
        terminal=(prepared[0],prepared[1],put(owned+prepared[2][1024:],1272,returned))
        add(f"finish-fixture-{desired}","finish",terminal)
        if desired!=4096:
            continue
        for root,count in ((0,20),(1,8)):
            for index in range(count):
                at=index*8
                add(f"finish-entry-{root}-{index}","finish",changed(terminal,root,at,word(terminal[root],at)^1))
        for at in range(1024,1248,8):
            add(f"finish-frozen-{at}","finish",changed(terminal,2,at,word(terminal[2],at)^1))
        for at,values in ((1248,(0,MAGIC^1)),(1256,(0,2)),(1264,(1,3)),(1272,(1,1<<32,MASK)),
                          (920,(1,1<<32,MASK)),(40,(0,2)),(320,(0,2)),(280,(0,1,3)),
                          (576,(1,code(-115))), (64,(0x1001,)),(72,(4097,)),(584,(1,))):
            for value in values:
                add(f"finish-result-{at}-{value}","finish",changed(terminal,2,at,value))
        for root,at,value in ((0,128,0),(0,136,0),(0,72,0x1003),(0,112,159),(1,24,1),(1,40,MASK)):
            altered=changed(terminal,root,at,value)
            frozen_at=(1024 if root==0 else 1184)+at
            altered=changed(altered,2,frozen_at,value)
            add(f"finish-consistent-invalid-{root}-{at}","finish",altered)
    assert len({row["name"] for row in rows})==len(rows)
    return rows


def source_paths():
    return (Path(__file__).resolve(),Path(original.__file__).resolve(),
            Path(original.model.__file__).resolve())


def files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}


def replay(report):
    output=Path(report["output"])
    seed=(output/"seed.bin").read_bytes();assert len(seed)==32
    campaign=cases(seed)
    pointers,finished={},{}
    counts={name:0 for name in ("initialize","dispatch","prepare","finish")}
    reused=0
    with gzip.open(output/"calls.jsonl.gz","rt") as stream:
        for case,line in zip(campaign,stream,strict=True):
            row=json.loads(line)
            assert row["name"]==case["name"] and row["operation"]==case["operation"]
            assert row["lengths"]==list(case["lengths"])
            assert row["previous"]==case["previous"]
            assert row["before"]==[r.hex() for r in case["before"]]
            assert len(row["pointers"])==3 and all(type(p) is int and p>0 for p in row["pointers"])
            assert len(set(row["pointers"]))==3
            status,after=prediction(case["operation"],case["before"],case["lengths"])
            assert row["result"]==status
            assert row["after"]==[original.model.Root.guarded(r).hex() for r in after]
            if case["previous"] is not None:
                assert row["pointers"]==pointers[case["previous"]]
                assert case["before"][2]==finished[case["previous"]][2]
                reused+=1
            else:
                assert not set(row["pointers"]).intersection(p for old in pointers.values() for p in old)
            pointers[case["name"]]=row["pointers"];finished[case["name"]]=after
            counts[case["operation"]]+=1
    return dict(calls=len(campaign),calls_by_entry=counts,reused_allocation_calls=reused,
        complete_guard_bytes=len(campaign)*6*GUARD,
        complete_backing_bytes=sum(sum(map(len,c["before"])) for c in campaign),
        independent_fixture_finish_calls=sum(c["name"].startswith("finish-") for c in campaign),
        full_records_replayed=len(campaign))



def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    output=Path(report["output"])
    assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row
        assert (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
    native_id=report["native_report"];assert identity(native_id["path"])==native_id
    build=native.verify(json.loads(Path(native_id["path"]).read_bytes()))
    original_report=json.loads(Path(build["original_native_report"]["path"]).read_bytes())
    for role,raw in original.fixture_sources().items():
        double=report["doubles"][role]
        provider=json.loads(Path(original_report["provider_reports"][role]["path"]).read_bytes())
        assert double["compiler"]==provider["compiler"]==identity(provider["compiler"]["path"])
        assert identity(double["source"]["path"])==double["source"]
        assert Path(double["source"]["path"]).read_bytes()==raw
        assert identity(double["object"]["path"])==double["object"]
        payload=Path(double["object"]["path"]).read_bytes()
        for generation in range(2):
            assert (output/f"{role}-double.{generation}.stdout").read_bytes()==payload
            assert not (output/f"{role}-double.{generation}.stderr").read_bytes()
    objects=[build["objects"][role] for role in native.ROLES[:4]]
    objects += [report["doubles"][role]["object"] for role in ("snapshot","set")]
    assert report["objects"]==objects
    raws=[]
    for row in objects:
        assert identity(row["path"])==row;raws.append(Path(row["path"]).read_bytes())
    directory=output/"admission"
    assert (directory/"objects.bundle").read_bytes()==native.original.prelink.bundle(raws)
    gate=native.original.prelink.inspect_order(raws,(directory/"gate-output.bin").read_bytes())
    assert gate==report["ordinary_host_graph"] and (gate["objects"],gate["records"],gate["calls"])==(6,23,10)
    assert identity(report["library"]["path"])==report["library"]
    assert original.bind_shared([raws[i] for i in gate["order"]],report["library"]["path"])==report["ordinary_text_binding"]
    assert replay(report)==report["observations"]
    assert files(output)==report["artifacts"]
    assert report["loaded_text_reread"] is True
    assert report["real_privileged_provider_calls"]==report["guest_executions"]==0
    assert report["runtime_qualified"] is report["default_syscall_158_integrated"] is False
    assert report["full_linux_acceptance"]=="HOLD"
    return report


def run(native_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),real_privileged_provider_calls=0,
        guest_executions=0,runtime_qualified=False,default_syscall_158_integrated=False,full_linux_acceptance="HOLD")
    try:
        native_id=identity(native_report)
        build=native.verify(json.loads(Path(native_report).read_bytes()))
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name in sources:
            path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes((ROOT/name).read_bytes())
        base=json.loads(Path(build["original_native_report"]["path"]).read_bytes())
        doubles={}
        for role,raw in original.fixture_sources().items():
            provider=json.loads(Path(base["provider_reports"][role]["path"]).read_bytes())
            doubles[role]=original.compile_double(output,role+"-double",raw,provider["compiler"]["path"])
        objects=[build["objects"][role] for role in native.ROLES[:4]]
        objects += [doubles[role]["object"] for role in ("snapshot","set")]
        library_path=output/"ordinary-frame-host.so"
        with native.original.prelink.admitted_objects(output/"admission",
                [r["path"] for r in objects],[r["sha256"] for r in objects],
                build["core_compiler"]["path"]) as admitted:
            result=subprocess.run([shutil.which("ld"),"-shared","-Bsymbolic","--no-undefined","-z",
                "noexecstack","-o",str(library_path),*map(str,admitted["paths"])],
                pass_fds=admitted["descriptors"],capture_output=True,timeout=60)
            (output/"link.stdout").write_bytes(result.stdout);(output/"link.stderr").write_bytes(result.stderr)
            assert result.returncode==0,result.stderr
            binding=original.bind_shared(admitted["payloads"],library_path)
            gate=admitted["inventory"]
        parsed=elf(library_path.read_bytes());section=parsed["sections"][".text"]
        library=C.CDLL(str(library_path));functions={}
        names=dict(initialize=native.original.EXPORTS[0],dispatch=native.author.EXPORT,
                   prepare=native.author.PREPARE,finish=native.author.FINISH)
        for operation,name in names.items():
            function=getattr(library,name)
            function.argtypes=[C.c_void_p,C.c_uint64]*(1 if operation=="initialize" else 3)
            function.restype=C.c_uint64;functions[operation]=function
        base_address=C.cast(functions["initialize"],C.c_void_p).value-parsed["symbols"][names["initialize"]]["value"]
        assert C.string_at(base_address+section["address"],section["size"])==section["data"]
        seed=secrets.token_bytes(32);(output/"seed.bin").write_bytes(seed)
        campaign=cases(seed);roots={};finished={}
        with gzip.open(output/"calls.jsonl.gz","wt") as trace:
            for case in campaign:
                previous=case["previous"]
                if previous is None:
                    current=tuple(original.model.Root(raw) for raw in case["before"])
                else:
                    current=roots[previous]
                    assert all(root.owner.raw==original.model.Root.guarded(raw)
                               for root,raw in zip(current,finished[previous],strict=True))
                    assert case["before"][2]==finished[previous][2]
                    # Caller refreshes only its captured frame and entry binding.
                    # The original owner and full 1280-byte work allocation persist.
                    for index in (0,1):
                        C.memmove(current[index].pointer,case["before"][index],len(case["before"][index]))
                assert all(root.owner.raw==original.model.Root.guarded(raw)
                           for root,raw in zip(current,case["before"],strict=True))
                if case["operation"]=="initialize":
                    returned=functions["initialize"](current[2].pointer,case["lengths"][2])
                else:
                    args=[value for root,length in zip(current,case["lengths"],strict=True)
                          for value in (root.pointer,length)]
                    returned=functions[case["operation"]](*args)
                status,expected=prediction(case["operation"],case["before"],case["lengths"])
                actual=[root.owner.raw for root in current]
                row=dict(name=case["name"],operation=case["operation"],lengths=list(case["lengths"]),
                    previous=previous,pointers=[root.pointer for root in current],
                    before=[raw.hex() for raw in case["before"]],after=[raw.hex() for raw in actual],result=returned)
                trace.write(json.dumps(row,sort_keys=True)+"\n")
                assert returned==status,(case["name"],returned,status)
                assert actual==[original.model.Root.guarded(raw) for raw in expected],case["name"]
                roots[case["name"]]=current;finished[case["name"]]=expected
        assert C.string_at(base_address+section["address"],section["size"])==section["data"]
        report.update(status="PASS",source_inputs=sources,native_report=native_id,doubles=doubles,
            objects=objects,ordinary_host_graph=gate,ordinary_text_binding=binding,library=identity(library_path),
            loaded_text_reread=True,observations=replay(report),artifacts=files(output))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:
        (output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report",type=Path);parser.add_argument("--output",type=Path)
    parser.add_argument("--verify",type=Path)
    args=parser.parse_args()
    if args.verify:
        report=verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.native_report and args.output
        report=run(args.native_report,args.output)
    print(json.dumps(dict(status=report["status"],observations=report["observations"],
        real_privileged_provider_calls=0,guest_executions=0),sort_keys=True))


if __name__=="__main__":
    main()
