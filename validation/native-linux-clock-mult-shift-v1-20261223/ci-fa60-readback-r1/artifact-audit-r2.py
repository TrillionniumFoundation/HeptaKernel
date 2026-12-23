import collections,hashlib,io,json,os,re,stat,struct,sys,traceback,zipfile
from pathlib import Path,PurePosixPath
import encodings.cp437
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
E=Path("/home/qian-qi/.heptakernel-active-6caa/fa60-clock-mult-shift-ci-artifact-r1")
P=Path("/home/qian-qi/.heptakernel-active-6caa/fa60-clock-mult-shift-ci-artifact-runtime-review-r1")
OUT=P/"audit-r2"
MANIFEST=Path("/home/qian-qi/.heptakernel-active-6caa/linux-clock-mult-shift-native-desktop-r1/preparation-r1/source-tool-inputs.json")
SCRIPT=Path(__file__).resolve()
INPUTS={E/"original-artifact.zip",E/"archive-index.json",MANIFEST,SCRIPT}
assert OUT.resolve()==OUT and not OUT.exists()
refused=[]
def audit(event,args):
    if event in {"subprocess.Popen","ctypes.dlopen","ctypes.call_function","os.system","os.fork","os.forkpty","os.posix_spawn","os.posix_spawnp","socket.__new__","socket.connect","socket.getaddrinfo","compile","exec"}:
        refused.append({"event":event,"arguments":repr(args)});raise AssertionError(("forbidden",event))
    if event=="open" and isinstance(args[0],(str,bytes,os.PathLike)):
        path=Path(os.fsdecode(args[0])).resolve()
        writing=(isinstance(args[1],str) and any(x in args[1] for x in "wax+")) or (isinstance(args[2],int) and bool(args[2]&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)))
        assert path.is_relative_to(OUT) if writing else path in INPUTS or path.is_relative_to(OUT),str(path)
sys.addaudithook(audit)
OUT.mkdir(mode=0o700)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def ident(raw):return {"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw)}
def read(path):
    before=path.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and path.resolve()==path
    raw=path.read_bytes();after=path.lstat()
    fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode","st_nlink")
    assert tuple(getattr(before,k) for k in fields)==tuple(getattr(after,k) for k in fields),str(path)
    return raw,stat.S_IMODE(after.st_mode)
original={}
def read_input(path):
    value=read(path);assert original.setdefault(str(path),value)==value
    return value[0]
report={"schema":"heptakernel.clock-mult-shift-ci-artifact-independent-readback.v1","status":"FAIL","project_imports":0,"project_function_calls":0,"new_compilers":0,"new_decoders":0,"new_gates":0,"new_subject_loads":0,"new_subject_calls":0,"new_guest_executions":0,"source_commit":"fa60cc9400081690ac08be9fe62fb8de261cf90a","artifact_id":17680509211,"run_id":51377080877,"job_id":158736797136}
exit_code=1
try:
    driver=read_input(SCRIPT)
    raw=read_input(E/"original-artifact.zip")
    assert len(raw)==6859319 and sha(raw)=="fe493dcf892b479ca7bd11a5b14ec404fd2b514cfddb798617d31cb765ebec61"
    idx_raw=read_input(E/"archive-index.json")
    assert sha(idx_raw)=="b2cce4c84555c120c49988f2b551281fd4d22ebbb4f7b792f27906c7eedc56da"
    idx=json.loads(idx_raw)
    local_raw=read_input(MANIFEST)
    assert sha(local_raw)=="7cc1d5602b3affd25ec738c8772f73d9db7e29b71af6a9b94e281382777a53e5"
    local=json.loads(local_raw)
    assert idx["commit"]==report["source_commit"] and idx["artifact_id"]==report["artifact_id"]
    members={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist();assert len(infos)==384
        assert sum(v.file_size for v in infos)==105205803
        for info in infos:
            name=info.filename;path=PurePosixPath(name)
            assert name and path.as_posix()==name and not path.is_absolute() and not info.is_dir()
            assert "\\" not in name and "\x00" not in name and not any(p in ("..",".git","") for p in name.split("/"))
            mode=info.external_attr>>16
            assert stat.S_IFMT(mode) in (0,stat.S_IFREG) and not info.flag_bits&1
            assert 0<=info.file_size<=67108864 and name not in members
            data=archive.read(info);row=idx["entries"][name]
            assert ident(data)=={k:row[k] for k in ("bytes","sha256","git_blob")}
            assert len(data)==info.file_size and row["zip_mode"]==mode and row["crc32"]==info.CRC
            members[name]=data
    assert set(members)==set(idx["entries"])
    def data(name):assert name in members,name;return members[name]
    def js(name):return json.loads(data(name))
    B="clock_mult_shift-build/";H="clock_mult_shift-host/";V="clock_mult_shift-replay/"
    build=js(B+"report.json");host=js(H+"report.json");saved=js(V+"report.json")
    assert build["schema"]=="heptakernel.linux-time64-native-build.v2" and build["status"]=="COMPILED"
    assert host["schema"]=="heptakernel.linux-time64-native-host.v2" and host["status"]=="PASS"
    assert saved["status"]=="SAVED_READBACK"
    assert build["component"]==host["component"]=="clock_mult_shift"
    assert set(build["source_inputs"])==set(local["sources"]) and len(local["sources"])==97
    source_rows=[]
    for name,wanted in local["sources"].items():
        source_raw=data(B+"inputs/"+name);row=build["source_inputs"][name]
        assert ident(source_raw)=={k:wanted[k] for k in ("bytes","sha256","git_blob")},name
        assert {k:row[k] for k in ("bytes","sha256","mode")}=={k:wanted[k] for k in ("bytes","sha256","mode")},name
        source_rows.append({"path":name,**ident(source_raw),"reported_original_mode":row["mode"],"zip_mode_observed":idx["entries"][B+"inputs/"+name]["zip_mode"]})
    qrows=[]
    for name,wanted in local["tools"].items():
        qraw=data("restored-tools/qualified-tools/"+name)
        assert ident(qraw)=={k:wanted[k] for k in ("bytes","sha256","git_blob")},name
        qrows.append({"path":name,**ident(qraw),"original_reference_mode":wanted["mode"],"zip_mode_observed":idx["entries"]["restored-tools/qualified-tools/"+name]["zip_mode"]})
    assert len(qrows)==9
    restorer=js("restored-tools/report.json")
    assert restorer["status"]=="PASS" and restorer["new_bootstraps"]==restorer["new_hia_compiles"]==restorer["new_subject_host_calls"]==0
    qualifier=js("restored-tools/qualified-tools/disjoint/report.json")
    assert qualifier["status"]=="PASS" and qualifier["native_successor_rebuilds"]==3 and qualifier["all_four_native_executables_byte_identical"]
    for name,digest in qualifier["source_inputs"].items():assert sha(data(B+"inputs/"+name))==digest,name
    for name,qname in (("core","core/native-compiler-rebuilt-2"),("disjoint","disjoint/compiler-rebuilt-2")):
        q=local["tools"][qname];row=build["compilers"][name]
        assert {k:row[k] for k in ("bytes","sha256","mode")}=={k:q[k] for k in ("bytes","sha256","mode")}
    paths={}
    def check_identity(name,row):
        content=data(name)
        assert len(content)==row["bytes"] and sha(content)==row["sha256"],name
        if "git_blob" in row:assert git(content)==row["git_blob"],name
        if "path" in row:
            previous=paths.setdefault(row["path"],name);assert previous==name,(row["path"],previous,name)
        return {"member":name,"recorded":row,"actual":ident(content),"zip_mode_observed":idx["entries"][name]["zip_mode"]}
    artifact_rows=[]
    for prefix,record in ((B,build),(H,host)):
        for name,row in record["artifact_files"].items():artifact_rows.append(check_identity(prefix+name,row))
    check_identity(B+"report.json",host["build_report"]);check_identity(H+"report.json",saved["original_report"])
    check_identity(B+"objects/subject.o",build["object"])
    lname=B+"admission/linked/native_linux_clock_mult_shift_v1.so"
    check_identity(lname,build["library"])
    object_raw=data(B+"objects/subject.o");shared_raw=data(lname)
    hia=data(B+"inputs/src/linux_clock_mult_shift_v1.hepta")
    compile_commands=[]
    for i in range(2):
        base=B+"objects/compile-"+str(i)
        assert data(base+".stdin")==hia and data(base+".stdout")==object_raw and data(base+".stderr")==b""
        command=js(base+".json")
        assert command["argv"]==[build["compilers"]["disjoint"]["path"]] and command["empty_PATH"] is True and command["returncode"]==0
        compile_commands.append(command)
    def elf(raw):
        assert raw[:7]==b"\x7fELF\x02\x01\x01" and len(raw)>=64
        typ,machine,version=struct.unpack_from("<HHI",raw,16);assert typ in (1,3) and machine==62 and version==1
        off=struct.unpack_from("<Q",raw,40)[0];esize,count,strings=struct.unpack_from("<HHH",raw,58)
        assert esize==64 and 0<count<256 and strings<count and off+count*64<=len(raw)
        rows=[struct.unpack_from("<IIQQQQIIQQ",raw,off+i*64) for i in range(count)]
        names_row=rows[strings];names=raw[names_row[4]:names_row[4]+names_row[5]]
        def string(buf,at):
            assert 0<=at<len(buf);end=buf.index(b"\0",at);return buf[at:end].decode("ascii")
        sections={};byindex=[]
        for i,row in enumerate(rows):
            name=string(names,row[0]);assert name not in sections
            assert row[1]==8 or row[4]+row[5]<=len(raw)
            content=b"" if row[1]==8 else raw[row[4]:row[4]+row[5]]
            sec=dict(index=i,name=name,type=row[1],flags=row[2],address=row[3],offset=row[4],bytes=row[5],link=row[6],info=row[7],alignment=row[8],entry_size=row[9],data=content)
            sections[name]=sec;byindex.append(sec)
        symbols=[];dynamic=[]
        for section in byindex:
            if section["type"] not in (2,11):continue
            assert section["entry_size"]==24 and section["bytes"]%24==0 and section["link"]<count
            strings=byindex[section["link"]]["data"]
            target=symbols if section["type"]==2 else dynamic
            for i,at in enumerate(range(0,section["bytes"],24)):
                n,info,other,where,value,size=struct.unpack_from("<IBBHQQ",section["data"],at)
                target.append(dict(index=i,name=string(strings,n),info=info,other=other,section=where,value=value,bytes=size))
        return {"type":typ,"sections":sections,"symbols":symbols,"dynamic":dynamic}
    obj=elf(object_raw);lib=elf(shared_raw);assert obj["type"]==1 and lib["type"]==3
    symbol_name="native_linux_clock_mult_shift_v1"
    def exports(parsed):
        text=parsed["sections"][".text"]
        return {s["name"]:s for s in parsed["symbols"] if s["info"]==18 and s["section"]==text["index"]}
    oe,le=exports(obj),exports(lib);assert set(oe)==set(le)=={symbol_name}
    for parsed in (obj,lib):
        assert not [r for r in parsed["symbols"] if r["name"] and r["section"]==0]
        assert not [s for s in parsed["sections"].values() if s["type"] in (4,9) and s["bytes"]]
    ot=obj["sections"][".text"];lt=lib["sections"][".text"]
    assert ot["data"]==lt["data"]==data(B+"decoder/text.bin") and len(ot["data"])==5241
    assert ot["bytes"]==build["text_binding"]["text_bytes"] and sha(ot["data"])==build["text_binding"]["text_sha256"]
    assert le[symbol_name]["value"]==lt["address"]+oe[symbol_name]["value"]==9248
    assert oe[symbol_name]["bytes"]==le[symbol_name]["bytes"]==89
    md=obj["sections"][".hia.abi"];lm=lib["sections"][".hia.abi"]
    assert md["data"]==lm["data"] and (md["type"],md["flags"],md["alignment"],md["bytes"])==(1,0,8,352)
    assert md["data"][:8]==b"HIALVW01" and struct.unpack_from("<3Q",md["data"],8)==(1,1,320)
    kind,length,arity,result,effects=struct.unpack_from("<5Q",md["data"],32)
    params=list(struct.unpack_from("<4Q",md["data"],72));name=md["data"][200:200+length].decode("ascii")
    symbol,calls,contract=struct.unpack_from("<3Q",md["data"],328)
    record={"kind":kind,"name":name,"parameters":params,"result":result,"effects":effects,"register_words":5,"symbol":symbol,"calls":calls,"contract":contract}
    assert (kind,arity,result,effects,calls,contract)==(2,4,1,12,0,1) and params==[1,1,1,7] and name==symbol_name
    assert [record]==build["static_object"]["abi"]==build["graph"]["linked"]["bindings"][0]["abi_records"]
    assert obj["symbols"][symbol]["name"]==symbol_name
    assert build["static_object"]["object_sha256"]==sha(object_raw) and build["static_object"]["source_sha256"]==sha(hia)
    allocated=[n for n,s in lib["sections"].items() if s["flags"]&2 and s["bytes"]]
    assert set(allocated)<={".gnu.hash",".dynsym",".dynstr",".text",".dynamic"} and ".hash" not in allocated
    cursor=lt["address"];instruction_rows=0
    for line in data(B+"decoder/objdump.stdout").decode("utf-8").splitlines():
        match=re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$",line)
        if not match:continue
        address=int(match[1],16);octets=bytes.fromhex(match[2])
        assert address==cursor and 0<len(octets)<=15 and ot["data"][cursor-lt["address"]:cursor-lt["address"]+len(octets)]==octets
        cursor+=len(octets);instruction_rows+=1
    assert cursor==lt["address"]+lt["bytes"]
    decoder=js(B+"decoder/objdump.json")
    assert decoder["returncode"]==0 and decoder["argv"]==[build["decoder"]["path"],"-D","-z","-w","-b","binary","-m","i386:x86-64","-M","intel","--insn-width=16","--adjust-vma="+str(lt["address"]),build["output"]+"/decoder/text.bin"]
    assert data(B+"decoder/objdump.stderr")==b""
    stack=build["stack"];assert stack["fixed_stack_bytes"]==65536 and set(stack["exports"])=={symbol_name}
    bound=stack["exports"][symbol_name]
    assert bound["required_stack_bytes"]==3*(bound["body_bytes"]+8)+4096==15136<=65536
    assert stack["maximum_required_stack_bytes"]==15136 and bound["critical_chain"][0]==le[symbol_name]["value"]
    assert all(lt["address"]<=a<lt["address"]+lt["bytes"] for a in bound["critical_chain"])
    admission=B+"admission/"
    lock=js(B+"inputs/compatibility/hia-view-prelink24-lock.json")
    gate=elf(data(admission+"gate.o"));gate_so=elf(data(admission+"gate.so"))
    assert data(admission+"gate.o")==data(admission+"gate.stdout") and data(admission+"gate.stderr")==b""
    assert sha(data(admission+"gate.o"))==lock["object_sha256"]
    assert gate["sections"][".text"]["data"]==gate_so["sections"][".text"]["data"] and sha(gate["sections"][".text"]["data"])==lock["text_sha256"]
    assert data(admission+"gate.hepta")==data(B+"inputs/"+lock["source"]) and sha(data(admission+"gate.hepta"))==lock["source_sha256"]
    assert data(admission+"bundle.bin")==b"HIALVS01"+struct.pack("<QQQ",1,32,len(object_raw))+object_raw
    answer=data(admission+"gate-output.bin")
    assert len(answer)==256 and answer[:8]==b"HIALVO01" and struct.unpack_from("<4Q",answer,8)==(1,1,0,0) and answer[40:]==bytes(216)
    assert len(data(admission+"gate-workspace.bin"))==65536
    graph=build["graph"];assert (graph["prelink"]["objects"],graph["prelink"]["records"],graph["prelink"]["relocations"],graph["prelink"]["code"])==(1,1,0,0)
    assert graph["prelink"]["linux_memfd_seals"]==15 and graph["prelink"]["immutable_link_inputs"] is True
    assert sha(data(admission+"bundle.bin"))==graph["prelink"]["input_sha256"] and sha(answer)==graph["prelink"]["output_sha256"]
    static=js(admission+"static-link-report.json")
    assert static["status"]=="STATIC_LINKED" and static["prelink"]==graph["prelink"] and static["linked"]==graph["linked"]
    assert static["subject_library_loaded"] is False and static["subject_entry_calls"]==0
    assert [c["label"] for c in static["commands"]]==["subject-link","subject-undefined-symbols"]
    linkcmd,nmcmd=static["commands"]
    assert linkcmd["arguments"][:-1]==[static["tools"]["ld"]["path"],"-shared","--no-undefined","-Bsymbolic","--hash-style=gnu","-z","noexecstack","-o",build["library"]["path"]]
    assert re.fullmatch(r"/proc/self/fd/[0-9]+",linkcmd["arguments"][-1])
    assert nmcmd["arguments"]==[static["tools"]["nm"]["path"],"-u",build["library"]["path"]]
    for cmd in static["commands"]:
        assert cmd["returncode"]==0
        for stream in ("stdout","stderr"):
            row=cmd[stream];name=admission+cmd["label"]+"."+stream
            check_identity(name,row);assert data(name)==b""
    observation=build["static_load_observation"]
    assert observation==js(admission+"static-load-boundary.json")
    assert observation["status"]=="PASS" and observation["library_load_events"]==[build["output"]+"/admission/gate.so",None]
    assert observation["forbidden_load_events"]==observation["observer_errors"]==[] and observation["subject_load_attempts"]==0
    assert build["completed_subject_compiles"]==2 and build["native_admission_gate_calls"]==1 and build["export_count"]==1
    for key in ("subject_calls","subject_library_load_attempts","subject_library_loads","guest_executions"):assert build[key]==0
    def lines(name):
        value=data(name);assert value.endswith(b"\n")
        raw_lines=value.splitlines();assert all(raw_lines)
        return [json.loads(line) for line in raw_lines]
    observed=lines(H+"observations.jsonl");journal=lines(H+"journal.jsonl")
    synthetic=lines("static-admission-source/mult-shift-synthetic-observations.jsonl")
    model=js("static-admission-source/mult-shift-adapter-model-evidence.json")
    vectors=model["vectors"];assert len(vectors)==2178 and len({v["id"] for v in vectors})==2178
    assert len(observed)==len(synthetic)==17424 and len(journal)==34848
    assert host["alignments"]==list(range(8)) and host["case_count"]==2178 and host["completed_calls"]==17424
    counts=collections.Counter();statuses=collections.Counter();total=0
    def guard(index,side,n):return bytes((101+19*index+73*side+31*i)&255 for i in range(n))
    for i,(actual,pure) in enumerate(zip(observed,synthetic)):
        alignment=i//2178;vector=vectors[i%2178]
        entry={"id":vector["id"],"entry":symbol_name,"alignment":alignment}
        assert {k:actual[k] for k in entry}==entry and {k:pure[k] for k in entry}==entry
        assert vector["entry"]==symbol_name and actual["arguments"]==pure["arguments"]==vector["arguments_before"]
        args=actual["arguments"];assert len(args)==4 and all(set(x)=={"word"} for x in args[:3]) and set(args[3])=={"hex"}
        assert all(type(x["word"]) is int and 0<=x["word"]<1<<64 for x in args[:3])
        assert type(actual["result"]) is int and 0<=actual["result"]<1<<64
        assert actual["result"]==pure["result"]==vector["return_u64"]
        assert vector["arguments_after"][:3]==args[:3]
        assert actual["result"] in (0,(1<<64)-22)
        assert journal[2*i]==dict(entry,event="started") and journal[2*i+1]==dict(entry,event="returned")
        assert len(actual["roots"])==len(pure["roots"])==1
        a=actual["roots"][0];s=pure["roots"][0];assert a["index"]==s["index"]==3
        before=bytes.fromhex(args[3]["hex"]);after=bytes.fromhex(vector["arguments_after"][3]["hex"])
        prefix,suffix=guard(3,0,32+alignment),guard(3,1,32)
        assert a["before_hex"]==s["before_hex"]==(prefix+before+suffix).hex()
        assert a["after_hex"]==s["after_hex"]==(prefix+after+suffix).hex()
        assert type(a["allocation_address"]) is int and type(a["address"]) is int and 0<a["allocation_address"]<1<<64
        assert a["address"]==a["allocation_address"]+len(prefix) and a["address"]%8==alignment
        assert a["allocation_address"]+len(prefix)+len(before)+len(suffix)<1<<64
        if actual["result"]==0:
            assert len(before)==len(after)==8
            mult,shift=struct.unpack("<II",after)
            assert 0<=mult<1<<32 and 0<=shift<=32
        else:assert before==after and vector["arguments_before"]==vector["arguments_after"]
        counts[symbol_name]+=1;statuses[str(actual["result"])]+=1;total+=len(prefix)+len(after)+len(suffix)
    assert dict(counts)==host["calls_by_export"] and total==host["complete_root_and_guard_bytes_compared"]==1319208
    loaded=host["loaded"];assert loaded["sealed_input"] is True and host["native_library_loads"]==1
    assert type(loaded["load_base"]) is int and loaded["load_base"]>0
    assert loaded["text_address"]==loaded["load_base"]+lt["address"]
    assert loaded["function_addresses"]=={symbol_name:loaded["load_base"]+le[symbol_name]["value"]}
    assert loaded["text_bytes"]==lt["bytes"] and loaded["text_sha256"]==sha(lt["data"])
    assert host["guest_executions"]==0 and host["syscall_complete"] is False and host["default_runtime_integrated"] is False
    assert host["full_linux_acceptance"]==build["full_linux_acceptance"]==saved["full_linux_acceptance"]=="HOLD"
    assert saved["rechecked_calls"]==17424
    for k in ("new_compilers","new_decoders","new_library_loads","new_subject_calls"):assert saved[k]==0
    controls=js("static-admission-source/report.json")
    assert controls["status"]=="PASS" and (controls["tests"],controls["failures"],controls["errors"])==(118,0,0)
    assert controls["current_native_git"]==git(data(B+"inputs/tests/linux_time64_native.py"))=="e47ccca4900b379c3aa1db9daff8083c9db7fddd"
    assert controls["current_static_git"]==git(data(B+"inputs/tests/linux_time64_native_static.py"))=="8ee2dcae191015a71a8301a4559e853da09a16a6"
    assert controls["mult_shift_corpus_vectors"]==2178 and controls["mult_shift_actual_native_calls"]==0
    for path in original:assert read(Path(path))==original[path],path
    assert not refused
    report.update(status="PASS_RETAINED_CI_NATIVE_ACCEPTANCE",archive=ident(raw),archive_members_checked=384,archive_payload_bytes=105205803,
        archive_index=ident(idx_raw),local_manifest=ident(local_raw),source_count=97,qualification_files=9,source_rows=source_rows,qualification_rows=qrows,
        original_artifacts_checked=artifact_rows,original_report_identities={n:ident(data(n)) for n in (B+"report.json",H+"report.json",V+"report.json")},
        object=ident(object_raw),library=ident(shared_raw),text=ident(ot["data"]),metadata=ident(md["data"]),metadata_record=record,
        export_symbol_object=oe[symbol_name],export_symbol_library=le[symbol_name],allocated_sections=allocated,zero_sized_allocated_sections=[n for n,s in lib["sections"].items() if s["flags"]&2 and not s["bytes"]],undefined_symbols=0,nonempty_relocations=0,
        original_compile_commands=compile_commands,original_static_link_commands=static["commands"],original_recorded_system_tools=static["tools"],
        original_decoder_command=decoder,original_decoder_identity=build["decoder"],saved_decoder_text_bytes_fully_matched=lt["bytes"],saved_decoder_instruction_rows=instruction_rows,
        original_stack=stack,stack_review_scope="Full original decoder text byte coverage and fixed stack formula checked; original stack analyzer was not imported or rerun.",
        original_static_load_observation=observation,original_core_gate_output=ident(answer),ordinary_gate_seals=graph["prelink"]["linux_memfd_seals"],
        original_native_calls=17424,original_saved_rechecked_calls=17424,observations=17424,journal_events=34848,model_vectors=2178,
        native_to_saved_model_full_record_matches=17424,alignments=list(range(8)),original_result_census=dict(statuses),complete_root_guard_bytes=total,
        host_loaded=loaded,original_shared_source_controls=118,
        source_bytes_modes_before_after="Producer build source identities match original archived snapshots and frozen local/source-tree identities; source modes are original recorded values. ZIP permissions are retained as ZIP observations only.",
        closed_acceptance=["same fixed source closure and original qualified compiler bytes","two equal original subject compiler outputs and original cap24 ordinary gate receipts","complete object/shared text and ABI equality with one exact export and no call relocations/imports","full saved decoder-byte binding and unchanged fixed original stack bound","one recorded sealed host load and complete loaded-text/export-address binding","all 17424 native records equal all retained model expectations and whole physical-root guards","all 34848 journal events pair exactly in original case/alignment order","original saved report rechecks 17424 with zero new calls/loads/compilers/decoders"],
        concrete_native_acceptance_gaps=[],
        limitations=["This is a read-only artifact review; no new native execution or local machine qualification credit.",
                    "Original ld, nm and objdump hashes and command streams are retained, but their complete executable files are not ZIP members; local versions differ and are not substituted.",
                    "ZIP permission bits are archive observations and do not independently attest the original filesystem modes.",
                    "CI outer command/step authority and complete workflow logs are preserved by root separately; the artifact itself is not a standalone process-supervisor journal.",
                    "The original stack report is bound to all original decoder bytes and unchanged source; this review does not execute the stack analyzer.",
                    "No kernel, hardware timer, guest, default-runtime, or broader Linux conformance conclusion is made."],
        recommendation="Do not repeat local build/host/saved solely to obtain duplicate count credit; existing fixed-source CI native and saved records satisfy this supplied-value acceptance scope.",
        input_files={p:{**ident(v[0]),"mode":v[1]} for p,v in original.items()})
    exit_code=0
except BaseException as error:
    report["error"]=repr(error);traceback.print_exc()
finally:
    report["refused_events"]=refused
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:report.get(k) for k in ("status","source_count","qualification_files","original_native_calls","original_saved_rechecked_calls","complete_root_guard_bytes","new_subject_calls","error")},sort_keys=True))
raise SystemExit(exit_code)
