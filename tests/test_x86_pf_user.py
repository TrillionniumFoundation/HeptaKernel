#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real CPL3 #PF capture, bounded HIA demand-zero and native selected return."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools import author_pf_demand_zero as author
from tools import bootstrap_hia_pf_user as pf_bootstrap
from tools import bootstrap_hia_kernel as kernel_bootstrap
from tools import bootstrap_hia_user_frame as user_bootstrap
from test_guest_native_syscall_setup import bind,compile_object,run,sha
import test_x86_syscall_capture as previous
from build_pf_user_compiler_control import CONTROLS
from test_pinned_linux_open_order import QEMU_SHA256

FIXTURE=ROOT/"tests/fixtures/x86_pf_user.S"
ENTRY=ROOT/"src/x86_native_pf_user.hepta"
LINKER=ROOT/"tests/fixtures/x86_user_frame_return.ld"
CANARIES=previous.CANARIES
REGISTERS=previous.REGISTERS
HIGH=0xffff800000000000
USER=0x60000000
USER_GS=USER+0x3ff8
USER_RSP=USER+0x4087
VIRTUAL=0x40000000
PHYSICAL=0x400000
NX=1<<63
POISON=0xa5a5a5a5a5a5a5a5
RECORD=12928
OBS_BYTES=40960


def cases():
    return {
        "read-write":dict(defines={},pages=2,calls=2),
        "arithmetic-unaligned-stack":dict(defines={"PF_FLAGS":0xed7,"PF_USER_RSP":USER+0x2ff3},pages=2,calls=2),
        "selected-return-probe":dict(defines={},pages=2,calls=2,callback_change="selected-r10",selected_r10=0x0102030405060708),
        "one-fault-gs-probe":dict(defines={"PF_ONE_FAULT":1,"PF_SKIP_GS_READ":1},pages=1,calls=1),
        "two-page-exhaustion":dict(defines={"PF_EXHAUST":1},pages=2,calls=3,guard="post-frame-null",refusal=2),
        "present-write-protection":dict(defines={"PF_PROTECTION":1},pages=0,calls=1,guard="post-frame-null",refusal=3,error=7),
        "unexpected-owned-leaf":dict(defines={"PF_UNOWNED_LEAF":1},pages=0,calls=1,guard="post-frame-null",refusal=4),
        "paging-write-protection-off":dict(defines={"PF_PAGING_NO_WP":1},pages=0,calls=0,guard="post-frame-null"),
        "selected-aliases-capture":dict(defines={"PF_SELECTED_ALIAS_RAW":1},pages=0,calls=0,guard="post-frame-null"),
        "live-if-trap-gate":dict(defines={"PF_GATE_TYPE":0x8f},pages=0,calls=0,guard="pre-caller-if"),
        "descriptor-null":dict(defines={"PF_DESCRIPTOR_POINTER":0},pages=0,calls=0,guard="descriptor-null"),
        "callback-null":dict(defines={"PF_CALLBACK_VALUE":0},pages=0,calls=0,guard="callback-null"),
        "selected-pointer-null":dict(defines={},pages=1,calls=1,guard="post-frame-null",callback_change="return-null",no_retry=True),
        "selected-pointer-unaligned":dict(defines={},pages=1,calls=1,guard="post-frame-alignment",callback_change="return-unaligned",no_retry=True),
        "selected-cs-kernel":dict(defines={},pages=1,calls=1,guard="post-saved-cs",callback_change="selected-cs",no_retry=True),
        "selected-iopl":dict(defines={},pages=1,calls=1,guard="post-flags-allowed",callback_change="selected-iopl",no_retry=True),
    }


def exploratory_cases():
    # Intel SDM requires RSVD => P. The pinned QEMU currently supplies 12,
    # not the architectural 13, for this real present/reserved PTE. Retain
    # that failure separately. It cannot count as a qualified refusal.
    return {"reserved-page-table-bit":dict(defines={"PF_RESERVED_PTE":1},pages=0,calls=0,
             guard="pre-error-allowed",error=13)}


def changed_callback(kind):
    text=author.SOURCE.read_text()
    if not kind:return text.encode()
    if kind=="selected-r10":
        match=re.search(r'^  _ = call\(ret5,[^\n]+\{"function":"pf_copy"\}\n',text,re.M)
        assert match
        insertion=('  pf_probe_offset:u64 = const() {"value":40}\n'
                   '  pf_probe_value:u64 = const() {"value":72623859790382856}\n'
                   '  _ = call(ret5,pf_probe_offset,pf_probe_value) {"function":"pf_write"}\n')
        return (text[:match.start()]+insertion+text[match.start():]).encode()
    if kind in ("return-null","return-unaligned"):
        old="  ret(ret6)\n";assert text.count(old)==1
        new=('  pf_probe_zero:u64 = const() {"value":0}\n  ret(pf_probe_zero)\n' if kind=="return-null" else
             '  pf_probe_delta:u64 = const() {"value":8}\n  pf_probe_bad:u64 = int.add.wrap(ret6,pf_probe_delta)\n  ret(pf_probe_bad)\n')
        return text.replace(old,new,1).encode()
    if kind in ("selected-cs","selected-iopl"):
        offset,value=(128,0x18) if kind=="selected-cs" else (136,0x11602)
        match=re.search(r'^block committed\([^\n]+\)\n',text,re.M);assert match
        insertion=(f'  pf_probe_offset:u64 = const() {{"value":{offset}}}\n'
                   f'  pf_probe_value:u64 = const() {{"value":{value}}}\n'
                   '  _ = call(ret6,pf_probe_offset,pf_probe_value) {"function":"pf_write"}\n')
        return (text[:match.end()]+insertion+text[match.end():]).encode()
    raise AssertionError(kind)


def inherit():
    assert author.SOURCE.read_text()==author.document()
    vm=author.inherited_vm().encode()
    assert author.SOURCE.read_bytes().endswith(vm)
    return dict(original_vm_sha256=sha(author.VM.read_bytes()),renamed_vm_sha256=sha(vm),
                complete_vm_functions_retained=True,function_names=author.VM_NAMES,
                callback_sha256=sha(author.SOURCE.read_bytes()))


def shape(subject,qualification):
    _,rows=pf_bootstrap.disassemble(Path(subject["object"]))
    entry=subject["entry_offset"]
    lowered=[row for row in rows if row["address"]>=entry]
    traps=[row["address"]-entry for row in lowered if row["mnemonic"]=="ud2"]
    names=sorted(qualification["guard_offsets"],key=qualification["guard_offsets"].get)
    assert len(traps)==len(names)+1
    return dict(guards=dict(zip(names,traps)),sentinel=traps[-1])


def modules(directory,compiler,kernel,user,callback=None):
    directory.mkdir(parents=True,exist_ok=False)
    specs=(("capture",compiler,ENTRY.read_bytes(),"native_pf_user"),
           ("callback",kernel,callback or author.SOURCE.read_bytes(),"native_pf_callback"),
           ("enter-user",user,user_bootstrap.load_overlay().program(),"native_enter_user"))
    return {name:compile_object(exe,source,directory/name,alias=alias) for name,exe,source,alias in specs}


def build(directory,case,subjects):
    directory.mkdir(parents=True,exist_ok=False)
    obj,elf,image=(directory/name for name in ("observer.o","guest.elf","guest32.elf"))
    run("cc","-m64","-c","-nostdlib","-fno-pie",*(f"-D{key}={value:#x}" for key,value in case["defines"].items()),FIXTURE,"-o",obj)
    assembly=run("objdump","-d",obj).decode()
    (directory/"observer.disassembly").write_text(assembly)
    assert not re.search(r"\b(?:swapgs|iretq?|iretl|sysretq?)\s*$",assembly,re.M)
    assert not re.search(r"\bhandler_pf\b",run("nm",obj).decode())
    run("ld","-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",LINKER,"-o",elf,obj,
        *(subject["object"] for subject in subjects.values()))
    assert not run("nm","-u",elf).strip()
    run("objcopy","-O","elf32-i386",elf,image)
    user_page=directory/"user-page.bin"
    run("objcopy","-O","binary","--only-section=.user",elf,user_page)
    assert len(user_page.read_bytes())==4096
    symbols=bind(elf,image,subjects)
    extents={name:(symbols[name],size) for name,size in (
        ("pml4",4096),("pdpt",4096),("pd",4096),("anon_pd",4096),("pt_a",4096),("pt_b",4096),
        ("app_pt",4096),("idt",4096),("user_page",4096),("user_data",4096),("user_stack",4096),
        ("user_gs_page",4096),("boot_stack",16384),("fault_stack",16384),("capture_stack",16384),
        ("gs_descriptor",4096),("selected_frame",160),("observations",OBS_BYTES),
        ("initial_frame",160),("observed_frame",160),("metadata",160),("page_walk",72),("tss",104),("gdt",88))}
    extents["reserved_physical_pool"]=(PHYSICAL,8192)
    for name,(base,size) in extents.items():
        assert base>=4096 and size>0
        if name!="reserved_physical_pool":assert base+size<=PHYSICAL
    for i,(name,(base,size)) in enumerate(extents.items()):
        for other,(start,extent) in list(extents.items())[i+1:]:
            assert base+size<=start or start+extent<=base,(name,other)
    assert symbols["capture_top"]-symbols["capture_stack"]==16384
    assert symbols["observations_end"]-symbols["observations"]==OBS_BYTES
    binding=dict(image=str(image),elf=str(elf),image_sha256=sha(image.read_bytes()),elf_sha256=sha(elf.read_bytes()),
        symbols=symbols,subjects=subjects,defines=case["defines"],linked_extents=extents,
        assembly_observer_sha256=sha(obj.read_bytes()),assembly_page_fault_capture=False,
        assembly_iret=False,all_linked_extents_disjoint=True,user_page_sha256=sha(user_page.read_bytes()),
        user_page=str(user_page))
    (directory/"build.json").write_text(json.dumps(binding,indent=2,sort_keys=True)+"\n")
    return binding


def events(text):
    rows=previous.hardware_events(text)
    matches=list(re.finditer(r"^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)",text,re.M|re.I))
    assert len(rows)==len(matches)
    for i,(row,match) in enumerate(zip(rows,matches)):
        block=text[match.end():matches[i+1].start() if i+1<len(matches) else len(text)]
        for register in ("CR2","CR3"):
            value=re.search(r"\b"+register+r"=([0-9a-f]+)",block,re.I);assert value
            row[register.lower()]=int(value[1],16)
        soft=re.search(r"\bi=(\d)",match[0]);assert soft
        row["software"]=bool(int(soft[1]))
    return rows


def decode(data):
    assert data[:5]==b"PFE02" and len(data)==66349,(len(data),data[:16])
    at=5;result={}
    for name,size in (("metadata",160),("raw",176),("state",4096),("records",OBS_BYTES),("tables",8192),
                      ("physical",8192),("user",4096),("selected",160),("terminal",160),("guards",80),("page_walk",72)):
        result[name]=data[at:at+size];at+=size
    assert at==len(data)
    return result


def words(data):return struct.unpack("<"+"Q"*(len(data)//8),data)
def put(data,offset,value):struct.pack_into("<Q",data,offset,value)
def get(data,offset):return struct.unpack_from("<Q",data,offset)[0]


def initial_state(binding):
    s=binding["symbols"];d=binding["defines"];state=bytearray(4096)
    value={0:d.get("PF_CALLBACK_VALUE",s["native_pf_callback"]),8:s["capture_top"],
           32:s["capture_top"]-176 if d.get("PF_SELECTED_ALIAS_RAW") else s["selected_frame"],
           56:s["pml4"],64:s["pdpt"],72:s["pd"],80:s["anon_pd"],88:s["pt_a"],96:s["pt_b"],104:PHYSICAL,
           112:USER+s["user_read"]-s["user_page"],120:USER+s["user_write"]-s["user_page"],
           128:USER+s["user_exhaust"]-s["user_page"],136:4,208:d.get("PF_USER_RSP",USER_RSP),224:2,
           232:s["capture_stack"],240:s["observations"],248:0x50464430}
    for offset,item in value.items():put(state,offset,item)
    return state


def original_raw(event):
    return struct.pack("<22Q",event["cr2"],*(event["registers"][register] for register in REGISTERS),
                       event["error"],event["rip"],event["cs"],event["rflags"]|0x10000,event["registers"]["rsp"],0x3b)


def verify(receipt,case,binding,lowering):
    data=receipt["data"];hardware=receipt["events"];s=binding["symbols"];d=case["defines"]
    meta=words(data["metadata"]);terminal=words(data["terminal"]);user=words(data["user"])
    assert hardware and all(not event["software"] for event in hardware)
    faults,final=hardware[:-1],hardware[-1]
    wanted_faults=max(case["calls"],1)
    assert len(faults)==wanted_faults and all(event["vector"]==14 and event["cpl"]==3 for event in faults)
    flags=d.get("PF_FLAGS",0x602);rsp=d.get("PF_USER_RSP",USER_RSP)
    for i,event in enumerate(faults):
        label=("user_read","user_write","user_exhaust")[i]
        assert (event["error"],event["cr2"],event["cs"],event["rip"],event["registers"]["rsp"])==(
            case.get("error",4 if i!=1 else 6),VIRTUAL+i*4096+128,0x43,USER+s[label]-s["user_page"],rsp)
        assert tuple(event["registers"][register] for register in REGISTERS)==CANARIES
        assert event["rflags"]&~0x10000==flags
    raw=[bytearray(original_raw(event)) for event in faults]
    if case.get("raw_cr3"):
        for item in raw:put(item,0,s["pml4"])
    if case.get("capture_swap"):
        for item in raw:
            a,b=get(item,112),get(item,120);put(item,112,b);put(item,120,a)
    assert data["raw"]==raw[-1],"Complete live native capture differs from independent CPU trace"
    assert (meta[0],meta[1],meta[2])==(final["vector"],final["error"],final["cr2"])
    assert terminal[:15]==tuple(final["registers"][register] for register in REGISTERS)
    assert terminal[15:]==(final["rip"],final["cs"],final["rflags"]|0x10000,final["registers"]["rsp"],0x3b if final["cpl"]==3 else 0)
    assert meta[3:5]==(0x18,0) and meta[7]==0x4b
    expected_cr0 = 0x80000000 if d.get("PF_PAGING_NO_WP") else 0x80010000
    assert meta[8]==s["pml4"] and meta[10]==0xd00 and meta[11]&0x80010000==expected_cr0 and meta[12]&0x10000==0
    assert meta[13:]==(s["gs_descriptor"],s["capture_top"],HIGH+s["native_pf_user"],USER+s["user_done"]-s["user_page"],USER_GS,flags,1)
    assert data["guards"]==struct.pack("<10Q",*([POISON]*10))
    guard=case.get("guard")
    if guard:
        assert (final["vector"],final["error"],final["cpl"],final["rip"])==(6,0,0,HIGH+s["native_pf_user"]+lowering["guards"][guard])
    elif case.get("sentinel"):
        assert (final["vector"],final["error"],final["cpl"],final["rip"])==(6,0,0,HIGH+s["native_pf_user"]+lowering["sentinel"])
    else:
        assert (final["vector"],final["error"],final["cpl"],final["rip"])==(6,0,3,USER+s["user_done"]-s["user_page"])
    before_swap=guard is not None and guard.startswith("pre-")
    kernel_gs=(guard is not None and not before_swap) or case.get("returned_gs_wrong")
    descriptor=d.get("PF_DESCRIPTOR_POINTER",s["gs_descriptor"])
    assert meta[5:7]==((descriptor,USER_GS) if kernel_gs else (USER_GS,descriptor))
    if guard=="post-frame-null":assert final["registers"]["rax"]==0
    if guard=="post-frame-alignment":assert final["registers"]["rax"]==s["selected_frame"]+8
    state=initial_state(binding);records=bytearray(b"\xa5"*OBS_BYTES)
    tables={s["pt_a"]:bytearray(4096),s["pt_b"]:bytearray(b"\x5a"*4096)}
    if d.get("PF_PROTECTION"):put(tables[s["pt_a"]],0,NX|PHYSICAL|5)
    if d.get("PF_RESERVED_PTE"):put(tables[s["pt_a"]],0,NX|(1<<51)|PHYSICAL|7)
    if d.get("PF_UNOWNED_LEAF"):put(tables[s["pt_a"]],8,NX|(PHYSICAL+4096)|7)
    # A processor may set A before detecting a present-leaf permission fault.
    # Bind that actual CPU side effect, and reject every other leaf difference.
    if d.get("PF_PROTECTION") or d.get("PF_RESERVED_PTE"):
        seen=get(data["tables"],0);wanted=get(tables[s["pt_a"]],0)
        assert seen&~0x20==wanted
        put(tables[s["pt_a"]],0,seen)
    pool=bytearray(b"\xa5"*8192);selected=bytearray(b"\xa5"*160)
    expected_user=bytearray(4096);put(expected_user,8,0x6eadbeef)
    active,spare=s["pt_a"],s["pt_b"]
    retries=0;joins=[]
    for index in range(case["calls"]):
        offset=index*RECORD;actual=data["records"][offset:offset+RECORD];h=words(actual[:128])
        committed=index<case["pages"]
        status=0 if committed else case["refusal"]
        assert h[0]==s["capture_top"]-176 and h[1]&0x600==0 and h[1]&2
        assert h[2:5]==(s["gs_descriptor"],USER_GS,index)
        before_parent=active|0x27
        after_parent=(spare|7) if committed else before_parent
        assert h[7:12]==(s["pml4"],before_parent,after_parent,active,spare)
        record=bytearray(b"\xa5"*RECORD)
        header={0:s["capture_top"]-176,8:h[1],16:s["gs_descriptor"],24:USER_GS,32:index,40:status,
                48:s["selected_frame"],56:s["pml4"],64:before_parent,72:after_parent,
                80:active,88:spare,104:0 if committed else (1<<64)-1,112:spare if committed else active,
                120:index+1 if committed else index}
        for at,value in header.items():put(record,at,value)
        record[128:304]=raw[index];record[304:480]=raw[index]
        record[640:4736]=tables[active]
        for at,value in ((16,index+1),(40,s["capture_top"]-176),(48,h[1]),(160,s["gs_descriptor"]),
                         (168,USER_GS),(176,s["pml4"]),(192,before_parent),(200,after_parent),(144,status)):
            put(state,at,value)
        if committed:
            physical=PHYSICAL+index*4096
            put(record,96,physical)
            zeroed=b"\xa5"*4096 if case.get("zero_omitted") else bytes(4096)
            pool[index*4096:(index+1)*4096]=zeroed
            record[8832:12928]=zeroed
            candidate=bytearray(tables[active]);put(candidate,index*8,NX|physical|7)
            record[4736:8832]=candidate
            selected=bytearray(raw[index][8:128]+raw[index][136:176])
            if case.get("selected_r10") is not None:put(selected,40,case["selected_r10"])
            record[480:640]=selected
            tables[spare]=candidate
            for at,value in ((24,index+1),(88,spare),(96,active),(152,s["selected_frame"]),(184,0)):
                put(state,at,value)
            active,spare=spare,active
            if case.get("callback_change")=="selected-cs":put(selected,128,0x18)
            if case.get("callback_change")=="selected-iopl":put(selected,136,0x11602)
            retried=not case.get("no_retry") and not case.get("sentinel")
            if retried:
                expected_regs=list(words(selected[:120]))
                if case.get("restore_swap"):expected_regs[13],expected_regs[14]=expected_regs[14],expected_regs[13]
                if index==0:expected_regs[14]=get(pool,128)
                else:put(pool,index*4096+128,expected_regs[14])
                target=128 if index==0 else 512
                expected_user[target:target+120]=struct.pack("<15Q",*expected_regs)
                put(expected_user,target+120,rsp)
                # PUSHFQ explicitly clears RF/VM in its stored image; these
                # observations do not claim direct return-instant RF evidence.
                put(expected_user,target+128,flags&~0x30000)
                if not d.get("PF_SKIP_GS_READ") or index==1:put(expected_user,16+index*8,0x6eadbeef)
                put(expected_user,0,index+1)
                put(tables[active],index*8,get(tables[active],index*8)|(0x20 if index==0 else 0x60))
                retries+=1
            joins.append(dict(fault=index,error=faults[index]["error"],cr2=faults[index]["cr2"],rip=faults[index]["rip"],
                raw_pointer=s["capture_top"]-176,selected_pointer=s["selected_frame"],same_rip_in_selected=True,
                raw_before_after_equal=True,raw_sha256=sha(raw[index]),selected_sha256=sha(record[480:640]),
                current_pt_sha256=sha(record[640:4736]),candidate_pt_sha256=sha(record[4736:8832]),
                zero_page_sha256=sha(zeroed),published_physical=physical,actual_user_retry=retried))
        assert actual==record,("Complete native callback record differs",index)
        records[offset:offset+RECORD]=record
    assert data["records"]==records,"Unused or refused observation bytes changed"
    assert data["state"]==state,"Complete callback descriptor/state differs"
    assert data["tables"]==tables[s["pt_a"]]+tables[s["pt_b"]],"Complete actual leaf tables differ"
    assert data["physical"]==pool,"Complete reserved frame bytes differ"
    assert data["selected"]==selected,"Selected return storage differs"
    assert data["user"]==expected_user,"Actual CPL3 GPR/flags/GS/read/write observations differ"
    expected_parent=active|(0x27 if retries==case["pages"] and retries else 7)
    if case["pages"]==0:expected_parent=active|0x27
    assert meta[9]==expected_parent
    walk=words(data["page_walk"]);slot=(final["cr2"]>>12)&511
    user_code=Path(binding["user_page"]).read_bytes()
    assert sha(user_code)==binding["user_page_sha256"]
    opcode=get(user_code,faults[-1]["rip"]-USER)
    assert walk==(final["cr2"],s["pml4"],s["pdpt"]|0x27,s["anon_pd"]|0x27,
                  expected_parent,get(tables[active],slot*8),active+slot*8,opcode,40)
    if case.get("sentinel"):
        assert final["registers"]["rsp"]==s["selected_frame"]+120
        assert tuple(final["registers"][register] for register in REGISTERS)==CANARIES
    receipt["observations"]=dict(actual_page_faults=len(faults),callback_records=case["calls"],published_pages=case["pages"],
        actual_same_instruction_retries=retries,guard=guard,exact_terminal=True,complete_raw_frame=True,
        raw_callback_readonly=True,full_callback_state_and_records=True,full_page_tables=True,full_physical_pages=True,
        full_user_observations=True,user_pushfq_excludes_rf_vm=True,return_instant_rf_directly_measured=False,
        raw_rf_from_hardware_fault=True,selected_rf_evidence_frames=case["pages"],native_iret_bound=True,
        actual_native_iret_returns=retries,joins=joins)
    receipt["actual_page_walk"]=dict(zip(("linear","cr3","pml4e","pdpte","pde","pte","pte_address","instruction_first_qword","max_physical_address_bits"),walk))


def observe(qemu,directory,board,binding):
    debug,trace=directory/(board+".frames"),directory/(board+".trace")
    command=[str(qemu),"-accel","tcg","-machine",board,"-cpu","qemu64","-m","64","-nodefaults",
             "-display","none","-serial","none","-monitor","none","-no-reboot",
             "-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","file:"+str(debug),
             "-kernel",binding["image"],"-d","int","-D",str(trace)]
    assert sha(Path(binding["image"]).read_bytes())==binding["image_sha256"]
    bind(Path(binding["elf"]),Path(binding["image"]),binding["subjects"])
    try:
        process=subprocess.run(command,capture_output=True,timeout=20)
        result=dict(command=command,exit=process.returncode,timeout=False)
        (directory/(board+".stdout")).write_bytes(process.stdout);(directory/(board+".stderr")).write_bytes(process.stderr)
    except subprocess.TimeoutExpired as error:
        result=dict(command=command,exit=None,timeout=True)
        (directory/(board+".stdout")).write_bytes(error.stdout or b"");(directory/(board+".stderr")).write_bytes(error.stderr or b"")
        (directory/(board+".process.json")).write_text(json.dumps(result,indent=2)+"\n")
        raise
    (directory/(board+".process.json")).write_text(json.dumps(result,indent=2)+"\n")
    assert result["exit"]==33 and not result["timeout"],result
    data=decode(debug.read_bytes());hardware=events(trace.read_text())
    return dict(board=board,process=result,frames_sha256=sha(debug.read_bytes()),trace_sha256=sha(trace.read_bytes()),
                data=data,events=hardware)


def control_case(kind):
    case=copy.deepcopy(cases()[CONTROLS[kind]["case"]])
    if kind=="wrong-cr2-register":case.update(pages=0,calls=1,guard="post-frame-null",refusal=3,raw_cr3=True)
    if kind=="swapped-capture-gprs":case.update(capture_swap=True)
    if kind=="swapped-restore-gprs":case.update(restore_swap=True)
    if kind=="deleted-cld":case.update(pages=0,calls=0,guard="post-frame-null")
    if kind=="deleted-iret":case.update(pages=1,calls=1,sentinel=True,no_retry=True)
    if kind=="reject-raw-rf":case.update(pages=0,calls=0,guard="pre-flags-allowed")
    if kind=="wrong-error-offset":case.update(pages=0,calls=0,guard="pre-error-allowed")
    if kind=="deleted-return-swapgs":case.update(returned_gs_wrong=True)
    return case


def dependencies():
    paths={Path(__file__).resolve(),FIXTURE,ENTRY,LINKER,author.SOURCE,author.VM,
           ROOT/"Makefile",
           ROOT/"tools/hia_pf_user_overlay.py",ROOT/"compatibility/hia-pf-user-toolchain-lock.json",
           ROOT/"compatibility/hia-kernel-toolchain-lock.json",ROOT/"compatibility/hia-user-frame-toolchain-lock.json",
           ROOT/"compatibility/hia-kernel-rf-toolchain-lock.json",ROOT/"compatibility/hia-syscall-capture-toolchain-lock.json"}
    for module in tuple(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if name:
            path=Path(name).resolve()
            if path.is_file() and path.is_relative_to(ROOT) and not path.is_relative_to(ROOT/"build"):paths.add(path)
    for relative in ("tools/pf_user.mk","docs/native-pf-user.md",".github/workflows/native-pf-user.yml"):
        path=ROOT/relative
        if path.is_file():paths.add(path)
    return paths


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir",type=Path,required=True)
    parser.add_argument("--kernel-compiler-dir",type=Path,required=True)
    parser.add_argument("--user-frame-compiler-dir",type=Path,required=True)
    parser.add_argument("--upstream-root",type=Path,required=True)
    parser.add_argument("--qemu",type=Path,required=True);parser.add_argument("--qemu-binary",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True);parser.add_argument("--board",choices=("pc","q35"))
    parser.add_argument("--case",choices=tuple(cases()));parser.add_argument("--skip-controls",action="store_true")
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    paths=dependencies();frozen={str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in sorted(paths)}
    for path in paths:
        copy_path=out/"inputs"/path.relative_to(ROOT);copy_path.parent.mkdir(parents=True,exist_ok=True);copy_path.write_bytes(path.read_bytes())
    report=dict(schema="heptakernel.native-pf-user.v1",status="FAIL",full_linux_acceptance="HOLD",source_inputs=frozen,
                diagnostic_format="PFE02",reserved_pte_architecture_status="NOT_RUN",
                cases=[],controls=[],exploratory_failures=[],development_filtered=bool(args.case or args.board or args.skip_controls))
    def save():
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    try:
        report["compiler"]=pf_bootstrap.validate_compiler(args.compiler_dir)
        report["kernel_compiler"]=kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
        report["user_compiler"]=user_bootstrap.validate_compiler(args.user_frame_compiler_dir)
        report["inheritance"]=inherit();report["tools"]=previous.tools_identity(args.qemu,args.qemu_binary)
        assert sha(args.qemu_binary.read_bytes())==QEMU_SHA256
        pf=args.compiler_dir/"compiler-rebuilt-2";kernel=args.kernel_compiler_dir/"compiler-rebuilt-2";user=args.user_frame_compiler_dir/"compiler-rebuilt-2"
        executables={str(path.resolve()):sha(path.read_bytes()) for path in (pf,kernel,user)};report["executables"]=executables
        qualification=json.loads((args.compiler_dir/"report.json").read_text())["pf_user"]
        subjects=modules(out/"native-objects",pf,kernel,user);baseline_shape=shape(subjects["capture"],qualification)
        report["entry_shape"]=baseline_shape
        boards=[args.board] if args.board else ("pc","q35")
        selected={args.case:cases()[args.case]} if args.case else cases()
        def execute(name,case,active_subjects,entry_shape,bucket,control=None):
            binding=build(out/name,case,active_subjects)
            for board in boards:
                row=dict(name=name,board=board,status="FAIL",case=case,binding=binding);bucket.append(row);save()
                try:
                    actual=observe(args.qemu,out/name,board,binding)
                    if control:
                        try:verify(actual,cases()[CONTROLS[control]["case"]],binding,entry_shape)
                        except AssertionError as error:row["unchanged_observer_rejection"]=repr(error)
                        else:raise AssertionError("Unchanged observer accepted compiled defect: "+control)
                    verify(actual,case,binding,entry_shape)
                    row.update({key:value for key,value in actual.items() if key!="data"})
                    row["raw_artifact_hashes"]={key:sha(value) for key,value in actual["data"].items()}
                    row["status"]="DETECTED" if control else "PASS"
                except Exception as error:row["error"]=repr(error)
                save();print(json.dumps({key:row.get(key) for key in ("name","board","status","error")}),flush=True)
        for name,case in selected.items():
            active=subjects
            if case.get("callback_change"):
                replacement=compile_object(kernel,changed_callback(case["callback_change"]),out/("callback-"+name),alias="native_pf_callback")
                active={**subjects,"callback":replacement}
            execute(name,case,active,baseline_shape,report["cases"])
        if not args.case:
            for name,case in exploratory_cases().items():
                binding=build(out/name,case,subjects)
                for board in boards:
                    row=dict(name=name,board=board,status="FAIL",case=case,binding=binding,
                        qualified_credit=False,architectural_expected_error=13,
                        reason="Intel RSVD requires P; pinned QEMU reports U|RSVD with P clear.")
                    report["exploratory_failures"].append(row);save()
                    try:
                        actual=observe(args.qemu,out/name,board,binding)
                        try:verify(actual,case,binding,baseline_shape)
                        except AssertionError as error:row["architectural_rejection"]=repr(error)
                        else:raise AssertionError("Pinned discrepancy changed; re-review this exploratory case")
                        verify(actual,{**case,"error":12},binding,baseline_shape)
                        row.update({key:value for key,value in actual.items() if key!="data"})
                        row["raw_artifact_hashes"]={key:sha(value) for key,value in actual["data"].items()}
                        row["actual_error"]=12;row["failure_exactly_correlated"]=True
                    except Exception as error:row["error"]=repr(error)
                    save();print(json.dumps({key:row.get(key) for key in ("name","board","status","qualified_credit","actual_error","error")}),flush=True)
        if not args.skip_controls and not args.case:
            for name in CONTROLS:
                control_dir=out/("compiler-"+name)
                command=[sys.executable,"-B",str(ROOT/"tests/build_pf_user_compiler_control.py"),"--root",str(args.upstream_root),
                         "--compiler-dir",str(args.compiler_dir),"--output",str(control_dir),"--control",name]
                result=subprocess.run(command,capture_output=True,timeout=180)
                (out/(name+".build.stdout")).write_bytes(result.stdout);(out/(name+".build.stderr")).write_bytes(result.stderr)
                assert result.returncode==0,(name,result.returncode,result.stderr.decode())
                replacement=compile_object(control_dir/"compiler-control",ENTRY.read_bytes(),out/("entry-"+name),alias="native_pf_user")
                active={**subjects,"capture":replacement}
                execute("control-"+name,control_case(name),active,shape(replacement,qualification),report["controls"],name)
        assert {str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in paths}==frozen
        assert all(sha(Path(path).read_bytes())==digest for path,digest in executables.items())
        assert report["tools"]==previous.tools_identity(args.qemu,args.qemu_binary)
        report["inputs_reread_unchanged"]=True
        assert all(row["status"]=="PASS" for row in report["cases"])
        assert all(row["status"]=="DETECTED" for row in report["controls"])
        assert all(row.get("failure_exactly_correlated") and not row["qualified_credit"] for row in report["exploratory_failures"])
        if report["exploratory_failures"]:
            report["reserved_pte_architecture_status"]="FAIL"
        report["complete_component_campaign"]=not report["development_filtered"]
        report["status"]="PASS"
    except Exception as error:report["error"]=repr(error)
    finally:save()
    return 0 if report["status"]=="PASS" else 1


if __name__=="__main__":raise SystemExit(main())
