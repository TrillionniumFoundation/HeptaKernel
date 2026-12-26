#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute eligible original f27 fixtures at their exact host virtual addresses."""
from __future__ import annotations
import argparse,ctypes,hashlib,json,os,struct,subprocess,sys,time
from pathlib import Path
CASE_SHA="804093e6ae8428ca0bfacfdb47783e72a73bb268cdb2fe46b6c7dcd51438e1cd"
MATH_SHA="7f97f6b7c202b993bbfc02ef424912b4980892f5df65f48429e3a19606a2883b"
SCHEMA="heptakernel.owner-current-frame-native-host-cases.v1"
EXPORT="hia_owner_current_frame"


def require(ok,message):
    if not ok:raise ValueError(message)


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")


def load_cases(root,math_path):
    path=root/"tests/fixtures/x86_owner_current_frame_v1_cases.json"
    raw=path.read_bytes();math_raw=Path(math_path).read_bytes()
    require(len(raw)==481568 and hashlib.sha256(raw).hexdigest()==CASE_SHA,"Original438 fixture changed")
    require(len(math_raw)==1642836 and hashlib.sha256(math_raw).hexdigest()==MATH_SHA,
            "Original mathematical expectations changed")
    cases=json.loads(raw)["cases"];expected=json.loads(math_raw)["rows"]
    require(len(cases)==len(expected)==438,"Finite corpus count differs")
    for index,(case,want) in enumerate(zip(cases,expected,strict=True)):
        require(case["ordinal"]==want["ordinal"]==index and case["id"]==want["id"],
                "Finite corpus order changed")
        data=case["input"]
        require(len(data["frame_words"])==20 and
            b"".join(int(n).to_bytes(8,"little") for n in data["frame_words"]).hex()==data["frame_bytes_le_hex"],
            "Frozen160-byte frame changed")
        require(want["result"]["return_value"]==want["specification"]["return_value"] and
            want["result"]["return_value"] in ("0","1"),"Independent mathematical results disagree")
    return cases,expected


def modules(root):
    sys.path.insert(0,str(root/"tools"))
    import build_x86_owner_current_frame_v1 as native
    return native



def shared_binding(raw,parsed):
    require(len(raw)>=64 and raw[:7]==b"\x7fELF\x02\x01\x01","Expected little-endian ELF64 shared library")
    header=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    require(header[1:4]==(3,62,1) and header[4]==0 and header[8]==header[11]==64 and
            header[9]==56 and header[5]+56*header[10]<=len(raw) and
            header[6]+64*header[12]<=len(raw) and header[13]<header[12],
            "Shared-library ELF geometry differs")
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,header[6]+64*i) for i in range(header[12])]
    def body(section):
        require(section[1]!=8 and section[4]+section[5]<=len(raw),"Shared section leaves file or adds BSS")
        return raw[section[4]:section[4]+section[5]]
    names=body(sections[header[13]])
    def name(table,offset):
        require(offset<len(table) and b"\0" in table[offset:],"Shared string is invalid")
        return table[offset:table.index(0,offset)].decode("ascii")
    named={}
    for index,row in enumerate(sections):
        key=name(names,row[0]);require(key not in named,"Repeated shared section")
        named[key]=(index,row)
    require(set(named)=={"",".gnu.hash",".dynsym",".dynstr",".text",".eh_frame",".dynamic",
                         ".symtab",".strtab",".shstrtab"},"Shared section inventory differs")
    text=named[".text"][1]
    require(text[1]==1 and text[2]==6 and body(text)==parsed["sections"][".text"]["data"],
            "Shared file does not contain the complete unchanged native text")
    require(all(not (row[2]&4) or key==".text" for key,(_,row) in named.items()),
            "Another shared section is executable")
    require(not body(named[".eh_frame"][1]),"Unexpected unwinding code or data")
    dynamic=named[".dynamic"][1]
    require(dynamic[1]==6 and dynamic[9]==16 and dynamic[5]%16==0,"Shared dynamic table differs")
    tags=[struct.unpack_from("<QQ",body(dynamic),i) for i in range(0,dynamic[5],16)]
    require(all(tag in (0,5,6,10,11,0x6ffffef5) for tag,_ in tags) and any(tag==0 for tag,_ in tags),
            "Shared library adds imports, relocations or initialization")
    dynsym=named[".dynsym"][1];strings=body(named[".dynstr"][1])
    require(dynsym[1]==11 and dynsym[9]==24 and dynsym[5]%24==0 and
            dynsym[6]==named[".dynstr"][0],"Shared dynamic symbol table differs")
    symbols={}
    for offset in range(0,dynsym[5],24):
        n,info,other,section,value,size=struct.unpack_from("<IBBHQQ",body(dynsym),offset)
        key=name(strings,n)
        if not key:
            require((n,info,other,section,value,size)==(0,0,0,0,0,0),"Nonempty null dynamic symbol")
            continue
        require(key not in symbols and info==18 and other==0 and section==named[".text"][0],
                "Shared library adds an import or nonfunction export")
        symbols[key]=dict(info=info,other=other,section=parsed["sections"][".text"]["index"],
                          value=value-text[3],size=size)
    expected={key:row for key,row in parsed["symbols"].items() if row["info"]==18}
    require(symbols==expected,"Shared exported wrapper offsets or complete export set differ")
    segments=[struct.unpack_from("<IIQQQQQQ",raw,header[5]+56*i) for i in range(header[10])]
    execute=[row for row in segments if row[0]==1 and row[1]&1]
    require(len(execute)==1 and execute[0][1]==5 and
            execute[0][2:7]==(text[4],text[3],text[3],text[5],text[5]),
            "Executable shared mapping differs from whole native text")
    require(any(row[0]==0x6474e551 and row[1]==6 for row in segments),"Executable host stack is prohibited")
    return dict(whole_text_sha256=hashlib.sha256(body(text)).hexdigest(),whole_text_bytes=len(body(text)),
        actual_exported_wrappers=len(symbols),whole_native_text_unchanged=True,
        dynamic_imports=0,relocations=0,constructors=0,executable_stack=False)


def host_worker(root,native_report,math_path,library,output):
    native=modules(root);built=native.verify(native_report)
    cases,expected=load_cases(root,math_path)
    parsed=native.elf_object(Path(built["object"]["path"]).read_bytes())
    body=parsed["sections"][".text"]["data"]
    wrapper=parsed["symbols"][EXPORT]
    shared_binding(Path(library).read_bytes(),parsed)
    linked=ctypes.CDLL(str(library),mode=ctypes.RTLD_LOCAL)
    call=getattr(linked,EXPORT)
    call.argtypes=[ctypes.c_uint64]*5;call.restype=ctypes.c_uint64
    entry=ctypes.cast(call,ctypes.c_void_p).value
    text_start=entry-wrapper["value"]
    require(ctypes.string_at(text_start,len(body))==body,"Actually loaded native text differs")
    libc=ctypes.CDLL(None,use_errno=True)
    libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
    libc.mmap.restype=ctypes.c_void_p
    libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];libc.mprotect.restype=ctypes.c_int
    libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];libc.munmap.restype=ctypes.c_int
    page=os.sysconf("SC_PAGE_SIZE")
    minimum=int(Path("/proc/sys/vm/mmap_min_addr").read_text())
    rows=[];excluded=[];started=time.monotonic()
    with (output/"invocations.jsonl").open("x") as journal:
        for case,want in zip(cases,expected,strict=True):
            data=case["input"];c=int(data["current"]);top=int(data["stack_top"])
            args=[c,top,int(data["code_begin"]),int(data["code_end"]),int(data["task_index"])]
            admitted=want["result"]["numeric_domain_admitted"]
            mapping=None;receipt=None
            if admitted:
                first=(c-32)//page*page
                last=(c+160+32+page-1)//page*page
                begin,size=first-page,last-first+2*page
                if begin<minimum:
                    excluded.append(dict(ordinal=case["ordinal"],id=case["id"],
                        reason="exact-address mapping below host mmap_min_addr",
                        requested_mapping_start=begin,mmap_min_addr=minimum))
                    continue
                pointer=libc.mmap(begin,size,0,2|0x20|0x100000,-1,0)
                if pointer==ctypes.c_void_p(-1).value:
                    error=ctypes.get_errno()
                    excluded.append(dict(ordinal=case["ordinal"],id=case["id"],
                        reason="exact MAP_FIXED_NOREPLACE allocation refused",errno=error,
                        requested_mapping_start=begin,requested_mapping_bytes=size))
                    continue
                if pointer!=begin:
                    libc.munmap(pointer,size)
                    raise ValueError("Host did not honor MAP_FIXED_NOREPLACE")
                mapping=(begin,size)
                if libc.mprotect(first,last-first,3)!=0:
                    libc.munmap(*mapping)
                    raise ValueError("Writable frame mapping failed")
                payload=bytes([0xa5])*32+bytes.fromhex(data["frame_bytes_le_hex"])+bytes([0x5a])*32
                ctypes.memmove(c-32,payload,len(payload))
                receipt=dict(start=begin,bytes=size,rw_start=first,rw_bytes=last-first,
                    frame_address=c,frame_bytes=160,adjacent_canary_bytes=64,
                    outside_pages_protected_none=True,fixed_noreplace=True)
            try:
                journal.write(json.dumps(dict(event="invoke",ordinal=case["ordinal"],arguments=args))+"\n")
                journal.flush()
                value=int(call(*args))
                memory=ctypes.string_at(c-32,224) if admitted else None
                row=dict(ordinal=case["ordinal"],id=case["id"],arguments=args,
                    actual_u64=value,expected_u64=int(want["result"]["return_value"]),
                    numeric_domain_admitted=admitted,mapping=receipt,
                    exact_original_addresses=True,frame_mapping_added=admitted)
                if admitted:
                    row.update(observed_frame_hex=memory[32:192].hex(),
                        observed_prefix_canary_hex=memory[:32].hex(),observed_suffix_canary_hex=memory[192:].hex())
                    require(memory==payload,"Native predicate altered frame or canary bytes")
                require(value==row["expected_u64"],"Native predicate result mismatch at "+case["id"])
                rows.append(row)
                journal.write(json.dumps(dict(event="return",ordinal=case["ordinal"],actual_u64=value))+"\n")
                journal.flush()
            finally:
                if mapping:
                    require(libc.munmap(*mapping)==0,"Owned fixture mapping cleanup failed")
    require(ctypes.string_at(text_start,len(body))==body,"Loaded native text changed")
    require(len(rows)+len(excluded)==438,"Incomplete host case census")
    return dict(rows=rows,excluded=excluded,native_target_executions=len(rows),
        actual_loaded_text_sha256=hashlib.sha256(body).hexdigest(),actual_loaded_text_bytes=len(body),
        exported_entry=entry,actual_loaded_text_start=text_start,mmap_min_addr=minimum,
        mapping_protections_unchanged=True,numeric_refusals_without_frame_mapping=sum(
            not r["numeric_domain_admitted"] for r in rows),
        elapsed_seconds=time.monotonic()-started)


def read_receipt(value):
    path=Path(value["path"])
    require(identity(path)==value,"Receipt changed: "+str(path))
    return path.read_bytes()


def run_command(command,output,label,timeout=60,environment=None):
    process=subprocess.run(command,cwd=output,capture_output=True,timeout=timeout,env=environment)
    out,err=output/(label+".stdout"),output/(label+".stderr")
    out.write_bytes(process.stdout);err.write_bytes(process.stderr)
    return dict(command=command,cwd=str(output),environment=environment,returncode=process.returncode,
                stdout=identity(out),stderr=identity(err))


def validate_observations(data,cases,expected):
    rows=data["rows"];excluded=data["excluded"]
    require(data["mapping_protections_unchanged"] is True,"Host mapping policy was altered")
    require(data["native_target_executions"]==len(rows),"Host invocation count differs")
    seen=set()
    for row in rows:
        i=row["ordinal"];require(isinstance(i,int) and 0<=i<438 and i not in seen,"Repeated or invalid host ordinal")
        seen.add(i);case,want=cases[i],expected[i];original=case["input"]
        args=[int(original[n]) for n in ("current","stack_top","code_begin","code_end","task_index")]
        admitted=want["result"]["numeric_domain_admitted"]
        require(row["id"]==case["id"] and row["arguments"]==args and
            row["exact_original_addresses"] is True and row["numeric_domain_admitted"]==admitted and
            row["frame_mapping_added"]==admitted and
            row["actual_u64"]==row["expected_u64"]==int(want["result"]["return_value"]),
            "Host result or exact original argument differs")
        if admitted:
            require(row["observed_frame_hex"]==original["frame_bytes_le_hex"] and
                row["observed_prefix_canary_hex"]==(bytes([0xa5])*32).hex() and
                row["observed_suffix_canary_hex"]==(bytes([0x5a])*32).hex(),
                "Saved frame/canary observation changed")
            mapping=row["mapping"]
            require(mapping["frame_address"]==args[0] and mapping["frame_bytes"]==160 and
                mapping["adjacent_canary_bytes"]==64 and mapping["outside_pages_protected_none"] is True and
                mapping["fixed_noreplace"] is True and mapping["start"]>=data["mmap_min_addr"] and
                mapping["rw_start"]<=args[0]-32 and
                mapping["rw_start"]+mapping["rw_bytes"]>=args[0]+192,
                "Saved fixed-address mapping differs")
        else:
            require(row["mapping"] is None and not any(k.startswith("observed_") for k in row),
                "Numeric-refusal case added a frame mapping or observation")
    for row in excluded:
        i=row["ordinal"];require(isinstance(i,int) and 0<=i<438 and i not in seen,"Repeated or invalid excluded ordinal")
        seen.add(i)
        require(row["id"]==cases[i]["id"] and expected[i]["result"]["numeric_domain_admitted"] is True,
                "A numeric-refusal invocation was skipped")
        if row["reason"]=="exact-address mapping below host mmap_min_addr":
            require(row["mmap_min_addr"]==data["mmap_min_addr"] and
                row["requested_mapping_start"]<data["mmap_min_addr"],"Below-minimum exclusion differs")
        else:
            require(row["reason"]=="exact MAP_FIXED_NOREPLACE allocation refused" and
                isinstance(row["errno"],int) and row["errno"]>0,"Unrecognized host exclusion")
    require(seen==set(range(438)) and
        data["numeric_refusals_without_frame_mapping"]==208==sum(not r["numeric_domain_admitted"] for r in rows),
        "Original438 host coverage differs")
    require([r["ordinal"] for r in rows]==sorted(r["ordinal"] for r in rows) and
            [r["ordinal"] for r in excluded]==sorted(r["ordinal"] for r in excluded),
            "Original case ordering differs")
    return dict(original_fixture_cases=438,actual_host_invocations=len(rows),
        host_excluded_cases=len(excluded),actual_return_one=sum(r["actual_u64"]==1 for r in rows),
        actual_return_zero=sum(r["actual_u64"]==0 for r in rows),
        actual_frame_observations=sum(r["numeric_domain_admitted"] for r in rows),
        numeric_refusals_without_frame_mapping=208,
        frame_bytes_unchanged=True,adjacent_canaries_unchanged=True,
        exact_original_addresses=True,unexecuted_cases_claimed=False)


def verify(value,root=None):
    if isinstance(value,(str,Path)):value=json.loads(Path(value).read_bytes())
    require(value["schema"]==SCHEMA and value["status"]=="PASS","Incomplete host-native campaign")
    root=Path(root or value["root"]).resolve()
    require(value["guest_executions"]==value["privileged_host_calls"]==0 and
            value["runtime_qualified"] is False and value["default_profile_changed"] is False and
            value["full_linux_acceptance"]=="HOLD","Unsupported host campaign scope")
    native=modules(root);read_receipt(value["native_report"]);built=native.verify(value["native_report"]["path"])
    require(value["native_object"]==built["object"],"Another native object was selected")
    read_receipt(value["native_object"])
    read_receipt(value["mathematical_report"]);read_receipt(value["fixtures"]);read_receipt(value["harness"])
    require(value["harness"]==identity(__file__),"Host harness source changed")
    require(value["fixtures"]==identity(root/"tests/fixtures/x86_owner_current_frame_v1_cases.json"),
            "Host fixture inventory changed")
    cases,expected=load_cases(root,value["mathematical_report"]["path"])
    read_receipt(value["linker"]);read_receipt(value["objcopy"]);read_receipt(value["python"])
    read_receipt(value["shared_library"]);text_bytes=read_receipt(value["shared_text"])
    parsed=native.elf_object(read_receipt(built["object"]))
    body=parsed["sections"][".text"]["data"]
    require(value["shared_binding"]==shared_binding(read_receipt(value["shared_library"]),parsed),
            "Saved actual shared ELF binding changed")
    require(text_bytes==body,"Saved shared library text does not equal complete native object")
    linked=value["commands"]["link"]
    require(linked["command"]==[value["linker"]["path"],"-shared","-z","noexecstack",
            "-o",value["shared_library"]["path"],built["object"]["path"]] and linked["returncode"]==0 and
            not read_receipt(linked["stdout"]) and not read_receipt(linked["stderr"]),
            "Shared-library link receipt changed")
    dumped=value["commands"]["dump_text"]
    require(dumped["command"]==[value["objcopy"]["path"],"--dump-section",
            ".text="+value["shared_text"]["path"],value["shared_library"]["path"]] and
            dumped["returncode"]==0 and not read_receipt(dumped["stdout"]) and not read_receipt(dumped["stderr"]),
            "Whole-text readback command changed")
    worker=value["commands"]["worker"]
    want=[value["python"]["path"],"-I","-S","-B",value["harness"]["path"],"--worker",
        "--root",str(root),"--native-report",value["native_report"]["path"],
        "--mathematical-report",value["mathematical_report"]["path"],
        "--library",value["shared_library"]["path"],"--output",value["output"]]
    require(worker["command"]==want and worker["returncode"]==0 and
            worker["environment"]=={"PATH":"/usr/bin:/bin"} and not read_receipt(worker["stderr"]),
            "Actual isolated worker command changed")
    read_receipt(worker["stdout"])
    observations=json.loads(read_receipt(value["observations"]))
    require(observations["actual_loaded_text_sha256"]==hashlib.sha256(body).hexdigest() and
            observations["actual_loaded_text_bytes"]==len(body),"Actually loaded whole-text observation differs")
    summary=validate_observations(observations,cases,expected)
    require(summary==value["summary"] and value["native_target_executions"]==summary["actual_host_invocations"],
            "Host summary changed")
    events=[json.loads(line) for line in read_receipt(value["invocation_journal"]).splitlines()]
    expected_events=[]
    for row in observations["rows"]:
        expected_events.extend([dict(event="invoke",ordinal=row["ordinal"],arguments=row["arguments"]),
                                dict(event="return",ordinal=row["ordinal"],actual_u64=row["actual_u64"])])
    require(events==expected_events,"Saved actual invocation journal differs")
    for row in value["commands"].values():
        require(row["cwd"]==value["output"],"Campaign command directory changed")
    return value


def build(root,native_report,math_path,output):
    import shutil
    root,native_report,math_path,output=[Path(p).resolve() for p in (root,native_report,math_path,output)]
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="FAIL",root=str(root),output=str(output),guest_executions=0,
        privileged_host_calls=0,runtime_qualified=False,default_profile_changed=False,full_linux_acceptance="HOLD")
    try:
        native=modules(root);built=native.verify(native_report)
        cases,expected=load_cases(root,math_path)
        linker,objcopy=shutil.which("ld"),shutil.which("objcopy")
        require(linker and objcopy,"ld and objcopy are required")
        result.update(native_report=identity(native_report),native_object=built["object"],
            mathematical_report=identity(math_path),
            fixtures=identity(root/"tests/fixtures/x86_owner_current_frame_v1_cases.json"),
            harness=identity(__file__),linker=identity(linker),objcopy=identity(objcopy),python=identity(sys.executable),
            commands={})
        library=output/"owner-current-frame.so";text=output/"linked-text.bin"
        command=[result["linker"]["path"],"-shared","-z","noexecstack","-o",str(library),built["object"]["path"]]
        linked=run_command(command,output,"link");result["commands"]["link"]=linked
        require(linked["returncode"]==0 and not read_receipt(linked["stdout"]) and not read_receipt(linked["stderr"]),
                "Shared-library link failed")
        command=[result["objcopy"]["path"],"--dump-section",".text="+str(text),str(library)]
        dumped=run_command(command,output,"dump-text");result["commands"]["dump_text"]=dumped
        require(dumped["returncode"]==0 and not read_receipt(dumped["stdout"]) and not read_receipt(dumped["stderr"]),
                "Shared-library text readback failed")
        require(text.read_bytes()==native.elf_object(read_receipt(built["object"]))["sections"][".text"]["data"],
                "Linked native object text differs")
        result.update(shared_library=identity(library),shared_text=identity(text),
            shared_binding=shared_binding(library.read_bytes(),native.elf_object(read_receipt(built["object"]))))
        command=[result["python"]["path"],"-I","-S","-B",result["harness"]["path"],"--worker",
            "--root",str(root),"--native-report",str(native_report),"--mathematical-report",str(math_path),
            "--library",str(library),"--output",str(output)]
        worker=run_command(command,output,"worker",timeout=120,environment={"PATH":"/usr/bin:/bin"})
        result["commands"]["worker"]=worker
        require(worker["returncode"]==0 and not read_receipt(worker["stderr"]),
                "Isolated actual-native worker failed; retained stderr and invocation journal identify the case")
        observed=output/"observations.json"
        data=json.loads(observed.read_bytes())
        result.update(status="PASS",observations=identity(observed),invocation_journal=identity(output/"invocations.jsonl"),
            summary=validate_observations(data,cases,expected),native_target_executions=len(data["rows"]))
        verify(result,root)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        raise
    finally:
        write_json(output/"report.json",result)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument("--native-report",type=Path)
    parser.add_argument("--mathematical-report",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-report",type=Path)
    parser.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    parser.add_argument("--library",type=Path,help=argparse.SUPPRESS)
    args=parser.parse_args(argv)
    if args.verify_report:
        value=verify(args.verify_report,args.root)
        print(json.dumps(dict(status="VERIFIED",summary=value["summary"]),sort_keys=True))
    elif args.worker:
        data=host_worker(args.root.resolve(),args.native_report.resolve(),args.mathematical_report.resolve(),
                         args.library.resolve(),args.output.resolve())
        write_json(args.output/"observations.json",data)
        print(json.dumps(dict(status="EXECUTED",actual_host_invocations=len(data["rows"]),
                              host_excluded_cases=len(data["excluded"])),sort_keys=True))
    else:
        require(args.native_report and args.mathematical_report and args.output,"Campaign arguments are required")
        value=build(args.root,args.native_report,args.mathematical_report,args.output)
        print(json.dumps(dict(status=value["status"],summary=value["summary"]),sort_keys=True))


if __name__=="__main__":main()

