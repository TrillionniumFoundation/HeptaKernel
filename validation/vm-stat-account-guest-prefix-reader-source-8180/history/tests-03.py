#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authored-array tests of an inert reader; no guest/HIA/old test is run."""
import argparse
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import struct

READER_SHA256 = "453b31cbd86becd2f446acbf77e0b80a156b1c1414d60a3cc228e3f99bf85d7e"
READER_GIT = "49de541738421897b3c04e12d9ee1e0e09c3ee83"


def main():
    ap = argparse.ArgumentParser()
    for name in ("reader", "plan", "output"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    source = Path(args.reader).read_bytes()
    assert hashlib.sha256(source).hexdigest() == READER_SHA256
    assert hashlib.sha1(b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest() == READER_GIT
    loader = importlib.machinery.SourceFileLoader("inert_guest_prefix_reader_unit", args.reader)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    R = importlib.util.module_from_spec(spec)
    loader.exec_module(R)
    assert R.ACTUAL_BINDING is None
    outcomes = []
    def accept(label, action):
        action()
        outcomes.append(dict(label=label, expected="ACCEPT_AUTHORED_DATA", observed="ACCEPT_AUTHORED_DATA"))
    def reject(label, action):
        try:
            action()
        except R.Rejected as error:
            outcomes.append(dict(label=label, expected="REJECT_MUTATED_DATA", observed="REJECT_MUTATED_DATA", reason=str(error)))
        else:
            raise AssertionError("mutation not detected: " + label)
    plan, requests = R.decode_plan(Path(args.plan).read_bytes())
    low, page = R.LOW, R.PAGE
    cases = [
        ([(low, 16 * page, 1, 1)], [], [(low, 16)]),
        ([(low, 2000, 1, 1), (low + 2000, 16 * page - 2000, 1, 1)], [], [(low, 16)]),
        ([(low, 16 * page, 1, 1), (low + 3 * page, page, 2, 1)], [], [(low, 3), (low + 4 * page, 12)]),
        ([(low, 16 * page, 1, 1)], [(low + page - 1, low + page + 1)], [(low + 2 * page, 14)]),
        ([(low, 16 * page, 1, 1), (low, 16 * page, 2, 0)], [], [(low, 16)]),
        ([(low - 100, 16 * page + 100, 1, 1), (low + 2 * page, page, 1, 3)], [], [(low, 2), (low + 3 * page, 13)]),
    ]
    for index, (rows, modules, expected) in enumerate(cases):
        actual = R.firmware_regions(dict(rows=rows, modules=modules))
        assert actual == expected, (index, actual, expected)
        outcomes.append(dict(label="literal firmware interval case " + str(index), expected=expected, observed=actual))
    reject("late disabled wrapping row", lambda: R.firmware_regions(dict(rows=[(low, 16 * page, 1, 1), (R.U64, 1, 2, 0)], modules=[])))
    owners = R.initial_ownership(dict(rows=[(low, 64 * page, 1, 1)], modules=[(low + 2 * page, low + 4 * page)]))
    assert owners["claimed"] == [low, low + page, low + 4 * page, low + 5 * page, low + 6 * page, low + 7 * page]
    states, results, events = R.prefix_expectations(plan, requests, owners)
    assert len(states) == 27 and len(results) == 26 and sum(row["publication"] for row in events) == 13
    assert events[9]["partial_prefix_errno"] and results[9] == R.U64 - 11
    assert states[3]["official"] == states[2]["official"] and states[3]["byte_break_epoch"] == 3
    assert states[16]["table_kinds"][1] == states[17]["table_kinds"][1] == "heap-user-pt-candidate"
    assert states[18]["table_kinds"][1] == "anonymous" and states[18]["counters"] == (8, 1, 1, 6)
    assert all(states[i]["official"] == states[18]["official"] for i in range(19, 27))
    outcomes.append(dict(label="all27 literal states and13 publication events", expected=27, observed=27))
    syms = dict(__kernel_start=0x100000, __kernel_end=0x500000, system_context=0x200000,
        anon_context=0x200000, pmm_work=0x20a000, user_memory_work=0x20d040, anon_pt_a=0x208000, anon_pt_b=0x209000,
        pml4=0x300000, pdpt=0x301000, kernel_pd=0x302000, copy_pt=0x303000, user_pd=0x304000, user_pt=0x305000,
        user_first=0x310000, user_second=0x311000, runtime_state=0x312000)
    def context_image(s):
        data = bytearray(122880)
        data[:256] = R.words(R.magic("HKVMC002"), 2, syms["__kernel_start"], syms["__kernel_end"],
            syms["pml4"], syms["pdpt"], syms["kernel_pd"], syms["user_pd"], syms["anon_context"], 40960,
            syms["anon_pt_a"], syms["anon_pt_b"], R.ANON, 64, R.LOW, R.HIGH, syms["pmm_work"], 12288,
            syms["user_memory_work"], 12288, 4096, 544, 4096, 752, 8736, 16928, 2048, 24576, R.HEAP, R.HEAP_END, 5184, 0)
        parts = [(256, s["publication"]), (752, s["brk"]), (1168, R.words(R.CODE, R.CODE + page, R.DATA, R.DATA + 4 * page, R.HEAP_END)),
            (1280, s["official"]), (1344, s["account_stage"]), (1488, s["old_projection"]), (1520, s["new_projection"]),
            (4096, s["metadata"]), (8192, s["books"][0]), (8736, s["books"][1]), (12288, s["metadata"]),
            (16384, s["books"][0]), (16928, s["books"][1]), (32768, R.words(*s["tables"][0])), (36864, R.words(*s["tables"][1])),
            (40960, owners["pool"]), (53248, R.words(3, syms["__kernel_start"], syms["__kernel_end"], syms["pml4"], 0, 0, 0, syms["user_first"])),
            (53312, owners["claim"])]
        for offset, raw in parts:
            data[offset:offset + len(raw)] = raw
        return bytes(data)
    def tables_image(s):
        t = [0] * 3072
        t[0], t[256], t[512], t[513] = syms["pdpt"] | 7, syms["pdpt"] | 3, syms["kernel_pd"] | 7, syms["user_pd"] | 7
        for i in range(512):
            t[1024 + i] = (i << 21) | 0x83
        t[1027] = syms["copy_pt"] | 7
        t[1536], t[1537], t[2047] = syms["user_first"] | R.NX | 7, syms["user_second"] | R.NX | 7, 0x7ff000 | R.NX | 3
        t[2048], t[2049] = syms["user_pt"] | 7, syms["anon_pt_a" if s["active"] == 0 else "anon_pt_b"] | 7
        t[2560:] = s["user_table"]
        return R.words(*t)
    def changed(raw, at, mask=1):
        value = bytearray(raw)
        value[at] ^= mask
        return bytes(value)
    for n in range(27):
        c, t, s = context_image(states[n]), tables_image(states[n]), states[n]
        accept("authored whole state/table prefix " + str(n), lambda c=c, t=t, s=s: (R.verify_context(c, syms, owners, s), R.verify_page_tables(t, c, syms, owners, s)))
    c, t, s = context_image(states[6]), tables_image(states[6]), states[6]
    for label, at in (("total",1280),("exec",1288),("stack",1296),("data",1304),("magic",1312),("epoch",1320),
                     ("profile",1328),("version",1336),("ready",1392),("sourceepoch",1376),("targetepoch",1384),
                     ("oldprojection",1488),("newprojection",1520),("heapowner",8768),("PROT_NONE_owner",8224),
                     ("unused_owner",8728),("staged_owner",16416),("PMM_count",4176),("PMM_bitmap",4208),
                     ("PMM_tail",8191),("claim_return_PA",53440),("PMM_initial_reply",45280)):
        reject(label, lambda at=at: R.verify_context(changed(c, at), syms, owners, s))
    reject("PROT_NONE hardware-A forgery", lambda: R.verify_context(changed(c, 32768, 0x20), syms, owners, s))
    reject("PROT_NONE present forgery", lambda: R.verify_context(changed(c, 32768, 1), syms, owners, s))
    for label, at, mask in (("copy0_write",1536*8,2),("copy_parent",1027*8,4),("retired_alias",1552*8,1),("heap_AD",2568*8,0x20)):
        reject(label, lambda at=at, mask=mask: R.verify_page_tables(changed(t, at, mask), c, syms, owners, s))
    ad = bytearray(t)
    for at, mask in ((0,0x20),(2560*8,0x60),(1536*8,0x60)):
        ad[at] |= mask
    accept("only hardware AD present fixed paths", lambda: R.verify_page_tables(bytes(ad), c, syms, owners, s))
    c16, t16 = context_image(states[16]), tables_image(states[16])
    broken = bytearray(c16)
    broken[36864:40960] = bytes(page)
    reject("heap scratch is not empty anon history", lambda: R.verify_page_tables(t16, bytes(broken), syms, owners, states[16]))
    reject("heap scratch requires normalized fixed PTE", lambda: R.verify_page_tables(t16, changed(c16, 36864,0x20), syms, owners, states[16]))
    token = 0x8199d621391c7a31
    init = bytes((i*17+3)%256 for i in range(4352))
    info = {"symbols":{"user_return": R.CODE+512}}
    def frames(n):
        stack = bytearray(bytes(3904)+R.words(1,R.STACK+4032,0,0,3,R.CODE+64,4,56,5,2,6,page,9,R.CODE+256,0,0)+b"/bin/init\0"+bytes(54))
        if n:
            stack[3896:3904] = R.words(0x202)
        d = bytearray(16384)
        d[:256] = init[4096:]
        d[264:272], d[296:312] = R.words(R.RSP), R.words(token,n)
        for i in range(n):
            record,_ = R.returned_record(requests[i],results[i],info["symbols"]["user_return"])
            d[512+i*160:672+i*160] = record
        if n:
            d[14976:15136] = record
        d[15200:15216] = R.words(n,token)
        return {"stack":bytes(stack),"code":init[:4096],**{"data"+str(i):bytes(d[i*page:(i+1)*page]) for i in range(4)}}
    for n in range(27):
        accept("authored whole returned-memory prefix "+str(n),lambda n=n:R.verify_user_pages(frames(n),init,info,requests,results,n,token))
    for at in [512+8*i for i in range(20)]+[672,200,264,296,304,14976,15200,15208]:
        f = frames(1)
        name = "data"+str(at//page)
        f[name] = changed(f[name],at%page)
        reject("complete returned data byte "+str(at),lambda f=f:R.verify_user_pages(f,init,info,requests,results,1,token))
    for name,at in (("code",511),("stack",4034),("stack",500)):
        f=frames(1);f[name]=changed(f[name],at)
        reject("whole "+name+" byte "+str(at),lambda f=f:R.verify_user_pages(f,init,info,requests,results,1,token))
    cpu,pic=b"authored CPU\r\n",b"authored PIC\r\n"
    path="/original/prefix01/kernel-memory.bin"
    dumps={path:dict(address=0x100000,bytes=4096,monitor_response="",prediction=False)}
    transcript=[dict(kind="greeting",monotonic_ns=1,value={"QMP":{}})]
    sequence=0
    def pair(execute,reply,arguments=None):
        nonlocal sequence
        sequence+=1
        request=dict(execute=execute,id=sequence)
        if arguments is not None:
            request["arguments"]=arguments
        transcript.append(dict(kind="request",monotonic_ns=sequence*2,value=request))
        transcript.append(dict(kind="response",monotonic_ns=sequence*2+1,value={"return":reply,"id":sequence}))
    def human(text,reply):
        pair("human-monitor-command",reply,{"command-line":text})
    pair("qmp_capabilities",{})
    poll=[0]*32;poll[2],poll[13]=12,1
    human("xp /32gx "+hex(syms["runtime_state"]),"0: "+" ".join(hex(x) for x in poll))
    done=owners["claimed"][5]+2920
    human("xp /1gx "+hex(done),"0: "+hex(token));human("xp /1gx "+hex(done-8),"0: 0x1")
    pair("stop",{});human("info registers",cpu.decode());pair("query-status",{"running":False});human("info pic",pic.decode())
    human('pmemsave 0x100000 4096 "'+path+'"',"");pair("quit",{})
    encoded=lambda rows:b"".join((json.dumps(row)+"\n").encode() for row in rows)
    accept("whole readonly QMP with legitimate live poll race",lambda:R.verify_qmp(encoded(transcript),dumps,cpu,pic,syms,owners,token,1))
    for label,text in (("memory_write","write 0 0"),("register_injection","set $rip=0"),
                       ("wrong_PA",'pmemsave 0x101000 4096 "'+path+'"'),("wrong_path",'pmemsave 0x100000 4096 "/other/raw"')):
        data=copy.deepcopy(transcript);data[-4]["value"]["arguments"]["command-line"]=text
        reject(label,lambda data=data:R.verify_qmp(encoded(data),dumps,cpu,pic,syms,owners,token,1))
    reject("missing final response",lambda:R.verify_qmp(encoded(transcript[:-1]),dumps,cpu,pic,syms,owners,token,1))
    reject("wrong done token",lambda:R.verify_qmp(encoded(transcript),dumps,cpu,pic,syms,owners,token^1,1))
    reject("wrong done count",lambda:R.verify_qmp(encoded(transcript),dumps,cpu,pic,syms,owners,token,2))
    # Multiboot bytes are authored separately from any native claim or PTE.
    raw_low, boot = bytearray(1048576), bytearray(16384)
    fw_rows = [(0, R.HIGH, 1, 1), (low + 8 * page, page, 2, 1)]
    raw_map = b"".join(struct.pack("<IQQII",24,*row) for row in fw_rows)
    flags, info_at, map_at, module_at = 0x48, 0x2000, 0x2100, 0x2400
    struct.pack_into("<I",raw_low,info_at,flags)
    struct.pack_into("<II",raw_low,info_at+20,1,module_at)
    struct.pack_into("<II",raw_low,info_at+44,len(raw_map),map_at)
    raw_low[map_at:map_at+len(raw_map)] = raw_map
    struct.pack_into("<4I",raw_low,module_at,low+page,low+3*page,0,0)
    request = R.words(0x2badb002,info_at,syms["__kernel_start"],syms["__kernel_end"])
    boot[:32] = request
    boot[32:160] = R.words(R.magic("HBMI0002"),2,2,1,info_at,map_at,len(raw_map),flags,
        syms["__kernel_start"],syms["__kernel_end"],0x5df000,0x5ea000,0x5ef000,0x5f1000,0x7ff000,0xc01000)
    canonical = b"".join(struct.pack("<QQII",*row) for row in fw_rows)
    boot[3800:3800+len(canonical)] = canonical
    boot[10008:10016] = R.words(2)
    boot[10016:10048] = R.words(0,1048576,low+page,2*page)
    boot[11088:11120] = request
    boot[11120:11176] = R.words(flags,map_at,len(raw_map),1,module_at,2,len(canonical))
    raw_low, boot, extra = bytes(raw_low),bytes(boot),bytes(0x5df000-syms["__kernel_end"])
    decoded=R.parse_loader(raw_low,extra,request,boot,syms)
    assert decoded["rows"]==fw_rows and decoded["modules"]==[(low+page,low+3*page)]
    assert R.initial_ownership(decoded)["claimed"] == [low,low+3*page,low+4*page,low+5*page,low+6*page,low+7*page]
    outcomes.append(dict(label="whole raw Multiboot decoding and independent first-fit",expected=6,observed=6))
    reject("native canonical map cannot override raw mmap",lambda:R.parse_loader(raw_low,extra,request,changed(boot,3800),syms))
    reject("raw mmap cannot silently change recorded map",lambda:R.parse_loader(changed(raw_low,map_at+4),extra,request,boot,syms))
    reject("module reservation cannot override raw loader",lambda:R.parse_loader(raw_low,extra,request,changed(boot,10032),syms))
    reject("claim selector cannot change kernel root",lambda:R.parse_loader(raw_low,extra,changed(request,24),boot,syms))
    counterfeit=bytearray(c)
    for at in (4096+48+64,12288+48+64,53312+128,8192+32,16384+32):
        counterfeit[at]^=1
    reject("coherent-looking returned PAs and bitmaps cannot self-certify",lambda:R.verify_context(bytes(counterfeit),syms,owners,s))
    # Exact argv and pre-launch shape, without starting the indicated command.
    pp=dict(files={name:{"original_path":"/original/"+name} for name in ("disk","debug","hardware")},
            runtime_frozen_monotonic_ns=1,input_created_monotonic_ns=2,module_inputs=[])
    cr={"loader_elf":dict(original_path="/frozen/guest32.elf",bytes=123,sha256="a"*64)}
    qq={"path":"/frozen/qemu"}
    argv=[qq["path"],"-machine","pc","-accel","tcg","-cpu","qemu64","-smp","1","-m","64M",
          "-nodefaults","-no-user-config","-display","none","-serial","none","-no-reboot","-kernel","/frozen/guest32.elf",
          "-blockdev",json.dumps({"driver":"file","filename":"/original/disk","node-name":"ext2-file","read-only":False,"auto-read-only":False}),
          "-blockdev",json.dumps({"driver":"raw","file":"ext2-file","node-name":"ext2","read-only":False,"auto-read-only":False}),
          "-device","virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=pci.0,addr=4",
          "-chardev","file,id=debug,path=/original/debug","-device","isa-debugcon,iobase=0xe9,chardev=debug",
          "-chardev","socket,id=qmp,fd=4","-mon","chardev=qmp,mode=control","-d","int","-D","/original/hardware"]
    launch=dict(command=argv,readonly_media=False,image=dict(path="/frozen/guest32.elf",bytes=123,sha256="a"*64),
                started_monotonic_ns=3,timeout_seconds=180,termination_method="external QMP stop, memory observation, then QMP quit",dumps={})
    machine={**launch,"returncode":0,"stopped_monotonic_ns":4,"finished_monotonic_ns":5}
    accept("original exact QEMU argv data",lambda:R.verify_machine_command(machine,launch,pp,cr,syms,64,"pc",qq))
    reject("missing original prelaunch receipt",lambda:R.verify_machine_command(machine,{},pp,cr,syms,64,"pc",qq))
    broken=copy.deepcopy(machine);broken["command"] += ["-S"]
    reject("unexpected QEMU startup injection option",lambda:R.verify_machine_command(broken,launch,pp,cr,syms,64,"pc",qq))
    report=dict(schema="heptakernel.vm-account-guest-prefix-reader-authored-data-tests.v1",status="AUTHORED_DATA_UNIT_TESTS_PASS",
        reader=R.identity(source),plan=R.identity(Path(args.plan).read_bytes()),cases=outcomes,cases_count=len(outcomes),
        actual_guest_execution=0,actual_HIA_execution=0,original_test_execution=0,original_QMP_connection=0,
        compiler_execution=0,actual_binding=None,synthetic_arrays_are_guest_evidence=False,
        scope="Authored byte arrays only; these results do not qualify any actual guest or compiled program.")
    with Path(args.output).open("x") as f:
        json.dump(report,f,indent=2);f.write("\n")
    print(json.dumps(dict(status=report["status"],cases=len(outcomes),actual_guest=0,actual_HIA=0)))


if __name__=="__main__":
    main()
