import base64,collections,hashlib,io,json,os,re,stat,struct,sys,traceback,zipfile
from pathlib import Path,PurePosixPath
import encodings.cp437
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
E=Path("/home/qian-qi/.heptakernel-active-6caa/linux-clocksource-limits-ci-4f0725a2-r1")
P=Path("/home/qian-qi/.heptakernel-active-6caa/linux-clocksource-limits-ci-runtime-review-r1")
OUT=P/"audit-r2"
MANIFEST=P/"bindings.json"
ROOT_REPORT=E/"readback-r1/report.json"
ROOT_JOB=Path("/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a2a3fe0ba2-d253-14a6a")
JOB_NAMES=("child.json","exit.json","exit.witness.json","launch.json","launch.lock","owner-intent.json","owner.lock","request.json","runner.py","started.json","stderr.log","stdin.bin","stdout.log")
SCRIPT=Path(__file__).resolve()
INPUTS={E/"original-artifact.zip",E/"original-archive-index.json",ROOT_REPORT,MANIFEST,SCRIPT}|{ROOT_JOB/name for name in JOB_NAMES}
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
report={"schema":"heptakernel.clocksource-limits-ci-artifact-independent-readback.v1","status":"FAIL","project_imports":0,"project_function_calls":0,"new_compilers":0,"new_decoders":0,"new_gates":0,"new_subject_loads":0,"new_subject_calls":0,"new_guest_executions":0,"source_commit":"4f0725a24f54779911b9e52379094f8e1525ed87","artifact_id":17689385978,"run_id":51392743085,"job_id":158791370814}
exit_code=1
try:
    driver=read_input(SCRIPT)
    raw=read_input(E/"original-artifact.zip")
    assert len(raw)==7520586 and sha(raw)=="344e93d5c2ec272c2b1e96fe1014e9c11f44da73261b3a36e358d92549262ca0"
    idx_raw=read_input(E/"original-archive-index.json")
    assert sha(idx_raw)=="4e11d46f09fae2f9841138feb23de2c6b75a212bfb7cede00bcd6a687a88c63d"
    idx=json.loads(idx_raw)
    root_report_raw=read_input(ROOT_REPORT)
    assert git(root_report_raw)=="3382cb4e391b587f0b07b09dd9c5ffe9978c085f"
    root_report=json.loads(root_report_raw)
    assert root_report["result"]=="PASS"
    local_raw=read_input(MANIFEST)
    local=json.loads(local_raw)
    assert local["source_commit"]==idx["head"]==report["source_commit"]
    assert idx["artifact_id"]==report["artifact_id"] and idx["run_id"]==report["run_id"]
    assert local["original_build_report"]["git_blob"]=="60d281ea6ec48154daba5257781d4ee6e0886a15"
    members={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist();assert len(infos)==415
        assert sum(v.file_size for v in infos)==149590424
        for info in infos:
            name=info.filename;path=PurePosixPath(name)
            assert name and path.as_posix()==name and not path.is_absolute() and not info.is_dir()
            assert "\\" not in name and "\x00" not in name and not any(p in ("..",".git","") for p in name.split("/"))
            mode=info.external_attr>>16
            assert stat.S_IFMT(mode) in (0,stat.S_IFREG) and not info.flag_bits&1
            assert 0<=info.file_size<=32*1024*1024 and name not in members
            data=archive.read(info);row=root_report["members"][name]
            assert {key:row[key] for key in idx["files"][name]}==idx["files"][name]
            assert ident(data)=={k:row[k] for k in ("bytes","sha256","git_blob")}
            assert len(data)==info.file_size and row["unix_mode"]==mode and row["crc32"]==info.CRC
            members[name]=data
    assert set(members)==set(idx["files"])==set(root_report["members"])
    def data(name):assert name in members,name;return members[name]
    def js(name):return json.loads(data(name))
    B="clocksource_limits-build/";H="clocksource_limits-host/";V="clocksource_limits-replay/"
    build=js(B+"report.json");host=js(H+"report.json");saved=js(V+"report.json")
    assert build["schema"]=="heptakernel.linux-time64-native-build.v2" and build["status"]=="COMPILED"
    assert host["schema"]=="heptakernel.linux-time64-native-host.v2" and host["status"]=="PASS"
    assert saved["status"]=="SAVED_READBACK"
    assert build["component"]==host["component"]=="clocksource_limits"
    assert set(build["source_inputs"])==set(local["sources"]) and len(local["sources"])==99
    source_rows=[]
    for name,wanted in local["sources"].items():
        source_raw=data(B+"inputs/"+name);row=build["source_inputs"][name]
        assert ident(source_raw)=={k:wanted[k] for k in ("bytes","sha256","git_blob")},name
        assert {k:row[k] for k in ("bytes","sha256","mode")}=={k:wanted[k] for k in ("bytes","sha256","mode")},name
        source_rows.append({"path":name,**ident(source_raw),"reported_original_mode":row["mode"],"zip_mode_observed":idx["files"][B+"inputs/"+name]["unix_mode"]})
    qrows=[]
    for name,wanted in local["tools"].items():
        qraw=data("restored-tools/qualified-tools/"+name)
        assert ident(qraw)=={k:wanted[k] for k in ("bytes","sha256","git_blob")},name
        qrows.append({"path":name,**ident(qraw),"original_reference_mode":wanted["mode"],"zip_mode_observed":idx["files"]["restored-tools/qualified-tools/"+name]["unix_mode"]})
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
        return {"member":name,"recorded":row,"actual":ident(content),"zip_mode_observed":idx["files"][name]["unix_mode"]}
    artifact_rows=[]
    for prefix,record in ((B,build),(H,host)):
        for name,row in record["artifact_files"].items():artifact_rows.append(check_identity(prefix+name,row))
    check_identity(B+"report.json",host["build_report"]);check_identity(H+"report.json",saved["original_report"])
    check_identity(B+"objects/subject.o",build["object"])
    lname=B+"admission/linked/native_linux_clocksource_max_adjustment_v1.so"
    check_identity(lname,build["library"])
    object_raw=data(B+"objects/subject.o");shared_raw=data(lname)
    hia=data(B+"inputs/src/linux_clocksource_limits_v1.hepta")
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
    export_names=("native_linux_clocksource_max_adjustment_v1","native_linux_clocksource_max_raw_delta_v1","native_linux_clocks_max_nsecs_v1")
    def exports(parsed):
        text=parsed["sections"][".text"]
        return {s["name"]:s for s in parsed["symbols"] if s["info"]==18 and s["section"]==text["index"]}
    oe,le=exports(obj),exports(lib);assert set(oe)==set(le)==set(export_names)
    for parsed in (obj,lib):
        assert not [r for r in parsed["symbols"] if r["name"] and r["section"]==0]
        assert not [s for s in parsed["sections"].values() if s["type"] in (4,9) and s["bytes"]]
    ot=obj["sections"][".text"];lt=lib["sections"][".text"]
    assert ot["data"]==lt["data"]==data(B+"decoder/text.bin") and len(ot["data"])==5721
    assert ot["bytes"]==build["text_binding"]["text_bytes"] and sha(ot["data"])==build["text_binding"]["text_sha256"]=="f3afed0532af2c345137343649cd9044e38b210e721d6f5d074642eb749988dc"
    for name,address,size in zip(export_names,(9620,9669,9718),(49,49,99)):
        assert le[name]["value"]==lt["address"]+oe[name]["value"]==address
        assert oe[name]["bytes"]==le[name]["bytes"]==size
    md=obj["sections"][".hia.abi"];lm=lib["sections"][".hia.abi"]
    assert md["data"]==lm["data"] and (md["type"],md["flags"],md["alignment"],md["bytes"])==(1,0,8,992)
    assert md["data"][:8]==b"HIALVW01" and struct.unpack_from("<3Q",md["data"],8)==(1,3,320)
    records=[]
    for i,expected_name in enumerate(export_names):
        off=32+320*i
        kind,length,arity,result,effects=struct.unpack_from("<5Q",md["data"],off)
        all_params=list(struct.unpack_from("<16Q",md["data"],off+40))
        params=all_params[:arity];assert all(value==0 for value in all_params[arity:])
        name_field=md["data"][off+168:off+296];name=name_field[:length].decode("ascii")
        assert name==expected_name and name_field[length:]==bytes(128-length)
        symbol,calls,contract=struct.unpack_from("<3Q",md["data"],off+296)
        expected_params=[1] if i<2 else [1,1,1,1,7]
        words=1 if i<2 else 6
        assert (kind,arity,result,effects,calls,contract)==(2,len(expected_params),1,8 if i<2 else 12,0,1)
        assert params==expected_params and obj["symbols"][symbol]["name"]==name
        records.append({"kind":kind,"name":name,"parameters":params,"result":result,"effects":effects,"register_words":words,"symbol":symbol,"calls":calls,"contract":contract})
    assert records==build["static_object"]["abi"]==build["graph"]["linked"]["bindings"][0]["abi_records"]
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
    stack=build["stack"];assert stack["fixed_stack_bytes"]==65536 and set(stack["exports"])==set(export_names)
    for name,required in zip(export_names,(10288,6640,15568)):
        bound=stack["exports"][name]
        assert bound["required_stack_bytes"]==3*(bound["body_bytes"]+8)+4096==required<=65536
        assert bound["critical_chain"][0]==le[name]["value"]
        assert all(lt["address"]<=a<lt["address"]+lt["bytes"] for a in bound["critical_chain"])
    assert stack["maximum_required_stack_bytes"]==15568
    admission=B+"admission/"
    lock=js(B+"inputs/compatibility/hia-view-prelink24-lock.json")
    gate=elf(data(admission+"gate.o"));gate_so=elf(data(admission+"gate.so"))
    assert data(admission+"gate.o")==data(admission+"gate.stdout") and data(admission+"gate.stderr")==b""
    assert sha(data(admission+"gate.o"))==lock["object_sha256"]
    assert gate["sections"][".text"]["data"]==gate_so["sections"][".text"]["data"] and sha(gate["sections"][".text"]["data"])==lock["text_sha256"]
    assert data(admission+"gate.hepta")==data(B+"inputs/"+lock["source"]) and sha(data(admission+"gate.hepta"))==lock["source_sha256"]
    assert data(admission+"bundle.bin")==b"HIALVS01"+struct.pack("<QQQ",1,32,len(object_raw))+object_raw
    answer=data(admission+"gate-output.bin")
    assert len(answer)==256 and answer[:8]==b"HIALVO01" and struct.unpack_from("<4Q",answer,8)==(1,3,0,0) and answer[40:]==bytes(216)
    assert len(data(admission+"gate-workspace.bin"))==65536
    graph=build["graph"];assert (graph["prelink"]["objects"],graph["prelink"]["records"],graph["prelink"]["relocations"],graph["prelink"]["code"])==(1,3,0,0)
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
    assert build["completed_subject_compiles"]==2 and build["native_admission_gate_calls"]==1 and build["export_count"]==3
    for key in ("subject_calls","subject_library_load_attempts","subject_library_loads","guest_executions"):assert build[key]==0
    def lines(name):
        value=data(name);assert value.endswith(b"\n")
        for line in io.BytesIO(value):
            assert line.strip()
            yield json.loads(line)
    # Project existing recorded oracle fields only; no model or interpreter is imported or replayed.
    vectors=[]
    for v in lines("clocksource-limits-source/controls/oracle-vectors.jsonl"):
        assert v["error"] is None and v["return"]==v["expected_return"]
        assert v["after"]==v["expected_after"] and v["guards_unchanged"] is True
        assert v["source_arguments_unchanged"] is True and v["source_output_unchanged"] is True
        assert type(v["expected_return"]) is int and 0<=v["expected_return"]<1<<64
        assert all(type(x) is int and 0<=x<1<<64 for x in v["arguments"])
        args=[{"word":x} for x in v["arguments"]]
        if v["output_index"] is None:
            assert v["entry"] in export_names[:2] and len(args)==1 and v["output_bytes"]==0
            assert v["alignment_offset"] is None and v["before"]==v["after"]==""
            payload_before=payload_after=b""
        else:
            assert v["output_index"]==4 and v["entry"]==export_names[2] and len(args)==4
            a=v["alignment_offset"];assert type(a) is int and 0<=a<8
            start=32+a;n=v["output_bytes"]
            before0=bytes.fromhex(v["before"]);after0=bytes.fromhex(v["expected_after"])
            assert len(before0)==len(after0)==start+n+32
            assert before0[:start]==after0[:start] and before0[start+n:]==after0[start+n:]
            payload_before=before0[start:start+n];payload_after=after0[start:start+n]
            args.append({"hex":payload_before.hex()})
        vectors.append({"id":v["id"],"entry":v["entry"],"arguments":args,"return_u64":v["expected_return"],"output_index":v["output_index"],"payload_before":payload_before,"payload_after":payload_after})
    assert len(vectors)==4910 and len({v["id"] for v in vectors})==4910
    observed=lines(H+"observations.jsonl");journal=lines(H+"journal.jsonl")
    synthetic=lines("static-admission-source/limits-synthetic-observations.jsonl")
    assert host["alignments"]==list(range(8)) and host["case_count"]==4910 and host["completed_calls"]==39280
    counts=collections.Counter();statuses=collections.Counter();total=0;view_calls=scalar_calls=view_success=view_refused=0
    def guard(index,side,n):return bytes((101+19*index+73*side+31*i)&255 for i in range(n))
    for i in range(39280):
        actual=next(observed);pure=next(synthetic);alignment=i//4910;vector=vectors[i%4910]
        entry={"id":vector["id"],"entry":vector["entry"],"alignment":alignment}
        assert {key:actual[key] for key in entry}==entry and {key:pure[key] for key in entry}==entry
        assert actual["arguments"]==pure["arguments"]==vector["arguments"]
        assert type(actual["result"]) is int and 0<=actual["result"]<1<<64
        assert actual["result"]==pure["result"]==vector["return_u64"]
        assert next(journal)==dict(entry,event="started") and next(journal)==dict(entry,event="returned")
        if vector["output_index"] is None:
            assert actual["roots"]==pure["roots"]==[]
            scalar_calls+=1
        else:
            view_calls+=1
            assert len(actual["roots"])==len(pure["roots"])==1
            a=actual["roots"][0];s=pure["roots"][0];assert a["index"]==s["index"]==4
            before=vector["payload_before"];after=vector["payload_after"]
            prefix,suffix=guard(4,0,32+alignment),guard(4,1,32)
            assert a["before_hex"]==s["before_hex"]==(prefix+before+suffix).hex()
            assert a["after_hex"]==s["after_hex"]==(prefix+after+suffix).hex()
            assert type(a["allocation_address"]) is int and type(a["address"]) is int and 0<a["allocation_address"]<1<<64
            assert a["address"]==a["allocation_address"]+len(prefix) and a["address"]%8==alignment
            assert a["allocation_address"]+len(prefix)+len(before)+len(suffix)<1<<64
            if actual["result"]==0:
                assert len(before)==len(after)==16
                nsecs,cycles=struct.unpack("<QQ",after)
                assert nsecs<1<<63 and 0<=cycles<1<<64
                view_success+=1
            else:
                assert actual["result"]==(1<<64)-22 and before==after
                view_refused+=1
            total+=len(prefix)+len(after)+len(suffix)
        counts[vector["entry"]]+=1;statuses[(vector["entry"],str(actual["result"]))]+=1
    sentinel=object()
    assert next(observed,sentinel) is next(synthetic,sentinel) is next(journal,sentinel) is sentinel
    assert (view_calls,scalar_calls,view_success,view_refused)==(37344,1936,26080,11264)
    assert dict(counts)==host["calls_by_export"]==dict(zip(export_names,(264,1672,37344)))
    assert total==host["complete_root_and_guard_bytes_compared"]==3119216
    loaded=host["loaded"];assert loaded["sealed_input"] is True and host["native_library_loads"]==1
    assert type(loaded["load_base"]) is int and loaded["load_base"]>0
    assert loaded["text_address"]==loaded["load_base"]+lt["address"]
    assert loaded["function_addresses"]=={name:loaded["load_base"]+le[name]["value"] for name in export_names}
    assert loaded["text_bytes"]==lt["bytes"] and loaded["text_sha256"]==sha(lt["data"])
    assert host["guest_executions"]==0 and host["syscall_complete"] is False and host["default_runtime_integrated"] is False
    assert host["full_linux_acceptance"]==build["full_linux_acceptance"]==saved["full_linux_acceptance"]=="HOLD"
    assert saved["rechecked_calls"]==39280
    for k in ("new_compilers","new_decoders","new_library_loads","new_subject_calls"):assert saved[k]==0
    controls=js("static-admission-source/report.json")
    assert controls["status"]=="PASS" and (controls["tests"],controls["failures"],controls["errors"])==(130,0,0)
    assert controls["current_native_git"]==git(data(B+"inputs/tests/linux_time64_native.py"))=="c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f"
    assert controls["current_static_git"]==git(data(B+"inputs/tests/linux_time64_native_static.py"))=="8ee2dcae191015a71a8301a4559e853da09a16a6"
    assert controls["limits_corpus_vectors"]==4910 and controls["limits_actual_native_calls"]==0
    leaf=js("clocksource-limits-source/report.json")
    assert leaf["status"]=="PASS" and leaf["expected_tests"]==leaf["tests_run"]==26
    assert leaf["failures"]==leaf["errors"]==leaf["skipped"]==leaf["forbidden_events"]==leaf["refused_paths"]==[]
    assert leaf["all_original_bytes_modes_unchanged"] and leaf["all_staged_bytes_modes_unchanged"] and leaf["driver_unchanged"]
    assert leaf["source_input_count"]==leaf["actual_project_read_count"]==28 and leaf["project_read_set_equal"]
    assert set(leaf["actual_project_reads"])==set(leaf["original_inputs"])==set(local["leaf_sources"])
    assert leaf["original_inputs"]==leaf["original_inputs_after"] and leaf["stage_inputs_before"]==leaf["stage_inputs_after"]
    for key in ("native_calls","subject_loads","guest_executions","new_decoders","new_gates","new_hia_compilers"):assert leaf[key]==0
    leaf_source_rows=[]
    for name,wanted in local["leaf_sources"].items():
        value=data("clocksource-limits-source/HeptaKernel/"+name)
        assert ident(value)=={key:wanted[key] for key in ("bytes","sha256","git_blob")}
        for label in ("original_inputs","stage_inputs_before"):
            assert {key:leaf[label][name][key] for key in ("bytes","sha256","git_blob","mode")}==wanted
        leaf_source_rows.append({"path":name,**wanted})
    assert leaf["vectors"]["actual_rows"]==4910
    check_identity("clocksource-limits-source/controls/oracle-vectors.jsonl",leaf["vectors"])
    check_identity("clocksource-limits-source/controls/model-evidence.json",leaf["model_evidence"])
    for name,row in leaf["inner_streams"].items():check_identity("clocksource-limits-source/controls/"+name,row)
    # The public original readback job is explicitly admitted; the private transfer job is never opened.
    root_job_files={}
    for name in JOB_NAMES:
        value=read_input(ROOT_JOB/name);mode=original[str(ROOT_JOB/name)][1]
        root_job_files[name]={"path":str(ROOT_JOB/name),**ident(value),"mode":mode,"data_base64":base64.b64encode(value).decode()}
    root_exit=json.loads(base64.b64decode(root_job_files["exit.json"]["data_base64"]))
    root_request=json.loads(base64.b64decode(root_job_files["request.json"]["data_base64"]))
    assert root_exit["job_id"]==ROOT_JOB.name and root_exit["exit_code"]==0
    assert not root_exit["timed_out"] and not root_exit["cancelled"]
    assert root_exit["output_complete"] and root_exit["output_durable"]
    assert root_exit["log_bytes"]=={"stdout":{"seen":364,"stored":364},"stderr":{"seen":0,"stored":0}}
    assert root_exit["log_errors"]=={"stdout":None,"stderr":None}
    assert root_exit["log_truncated"]=={"stdout":False,"stderr":False} and root_exit["log_synced"]=={"stdout":True,"stderr":True}
    assert root_request["job_id"]==ROOT_JOB.name
    assert root_job_files["stdout.log"]["bytes"]==364 and root_job_files["stderr.log"]["bytes"]==0
    privacy_patterns={
        "signed-AWS-query":rb"(?i)X-Amz-Signature=[0-9a-f]{32,}",
        "signed-Azure-query":rb"(?i)(?:[?&]sig=)[A-Za-z0-9%+/=]{16,}",
        "signed-Google-query":rb"(?i)X-Goog-Signature=[0-9a-f]{32,}",
        "bearer-credential":rb"(?i)Authorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}",
        "github-credential":rb"(?:github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,})",
        "excluded-private-transfer-job":rb"1a2a3f80a6d-d253-149b2",
    }
    sensitive=[]
    scanned=list(members.items())+[("public-root-reader/"+name,base64.b64decode(row["data_base64"])) for name,row in root_job_files.items()]
    for name,value in scanned:
        for kind,pattern in privacy_patterns.items():
            if re.search(pattern,value):sensitive.append({"path":name,"kind":kind})
    report["privacy_matches_path_and_type_only"]=sensitive
    assert not sensitive,"Sensitive transport material found; preserve privately, do not publish matching bytes"
    command_members=[]
    for name,value in members.items():
        if name.endswith(("argv.bin","environment-override.bin","cwd.txt","stdin.txt","exit-code.txt")):
            row={"member":name,**ident(value)}
            if name.endswith("environment-override.bin"):
                decoded=value.decode("utf-8")
                if decoded.lstrip().startswith("{"):
                    env=json.loads(decoded);assert type(env) is dict and all(type(x) is str for x in env.values())
                    keys=sorted(env)
                else:
                    fields=[x for x in decoded.replace("\0","\n").splitlines() if x]
                    assert all("=" in x for x in fields)
                    keys=sorted(x.split("=",1)[0] for x in fields)
                assert all(re.fullmatch(r"[A-Z_][A-Z0-9_]*",key) for key in keys)
                assert not any(re.search(r"SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTHORIZATION",key) for key in keys)
                row["recorded_explicit_environment_keys"]=keys
                row["scope"]="Original explicit overrides only; never a dump of the inherited environment"
            if name.endswith("exit-code.txt"):
                assert value.strip()==b"0",name
                row["recorded_exit_code"]=0
            command_members.append(row)
    root_job_out=OUT/"original-root-reader-records.json"
    root_job_out.write_text(json.dumps({"schema":"heptakernel.original-public-readback-job-records.v1","job_id":ROOT_JOB.name,"files":root_job_files,"private_transfer_excluded":True},indent=2,sort_keys=True)+"\n")
    retained=OUT/"original-reports";retained.mkdir()
    for name in (B+"report.json",H+"report.json",V+"report.json",B+"admission/static-link-report.json","static-admission-source/report.json","clocksource-limits-source/report.json"):
        target=retained/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data(name))
    independently_read_members={name:{**ident(value),"zip_mode_observed":idx["files"][name]["unix_mode"],"crc32":idx["files"][name]["crc32"]} for name,value in members.items()}
    (OUT/"archive-index.json").write_text(json.dumps({"schema":"heptakernel.independent-original-ci-member-bytes.v1","archive":ident(raw),"members":independently_read_members},indent=2,sort_keys=True)+"\n")
    for path in original:assert read(Path(path))==original[path],path
    assert not refused
    report.update(status="PASS_RETAINED_CI_NATIVE_ACCEPTANCE",archive=ident(raw),archive_members_checked=415,archive_payload_bytes=149590424,
        archive_index=ident(idx_raw),fixed_git_binding_input=ident(local_raw),source_count=99,qualification_files=9,source_rows=source_rows,qualification_rows=qrows,
        original_artifacts_checked=artifact_rows,original_report_identities={n:ident(data(n)) for n in (B+"report.json",H+"report.json",V+"report.json")},
        object=ident(object_raw),library=ident(shared_raw),text=ident(ot["data"]),metadata=ident(md["data"]),metadata_records=records,
        export_symbols_object=oe,export_symbols_library=le,allocated_sections=allocated,zero_sized_allocated_sections=[n for n,s in lib["sections"].items() if s["flags"]&2 and not s["bytes"]],undefined_symbols=0,nonempty_relocations=0,
        original_compile_commands=compile_commands,original_static_link_commands=static["commands"],original_recorded_system_tools=static["tools"],
        original_decoder_command=decoder,original_decoder_identity=build["decoder"],saved_decoder_text_bytes_fully_matched=lt["bytes"],saved_decoder_instruction_rows=instruction_rows,
        original_stack=stack,stack_review_scope="All original saved decoder octets and fixed formulas checked for three exports; original decoder and stack analyzer not imported or rerun.",
        original_static_load_observation=observation,original_core_gate_output=ident(answer),ordinary_gate_seals=graph["prelink"]["linux_memfd_seals"],
        original_native_calls=39280,original_saved_rechecked_calls=39280,observations=39280,journal_events=78560,original_model_vectors=4910,
        native_to_saved_oracle_full_record_matches=39280,alignments=list(range(8)),original_result_census=[{"export":key[0],"raw_u64":int(key[1]),"count":value} for key,value in sorted(statuses.items())],complete_root_guard_bytes=total,
        mutable_view_calls=view_calls,scalar_repetitions_without_memory_alignment_credit=scalar_calls,mutable_view_successes=view_success,mutable_view_refusals=view_refused,
        host_loaded=loaded,original_shared_source_controls=130,original_source_controls=leaf["tests_run"],
        original_source_control_input_count=28,original_source_control_rows=leaf_source_rows,original_source_text_interpreter_counts=leaf["text_interpreter_actual"],
        original_root_reader_job=ROOT_JOB.name,original_root_reader_records=ident(root_job_out.read_bytes()),original_root_reader_report=ident(root_report_raw),
        original_recorded_command_members=command_members,private_transfer_request_or_job_read=False,signed_transport_material_found=False,
        source_bytes_modes_before_after="All99 archived source snapshots match the original producer bytes/mode records and fixed4f Git identities. Original ZIP and all direct files remain unchanged; ZIP modes are archive observations, not an independent original-filesystem attestation.",
        closed_acceptance=["fixed4f source99 and original qualified Q9 complete bytes","two equal original subject compiler outputs and original cap24 ordinary gate receipts","complete5721-byte object/shared text and992-byte three-record ABI equality; no imports or relocations","complete original decoder octet coverage and three fixed original stack bounds, maximum15568","one recorded sealed host load and all loaded text/export addresses bound","all39280 native returns match retained source-oracle and shared-synthetic records","all78560 started/returned journal events are exact in original case/iteration order","all37344 mutable roots include both fields, complete guards and actual view geometry;1936 scalar repetitions have no memory-alignment credit","saved39280 readback records zero new calls/loads/compilers/decoders"],
        concrete_native_acceptance_gaps=[],
        limitations=["Read-only artifact verification; no new source model, interpreter, project code, native execution or local qualification.",
                    "Original ld,nm,objdump identities and raw command streams are retained; full executable bytes are not archive members and no local substitute is used.",
                    "ZIP permission bits are original archive observations only.",
                    "Original gate source/object/stdout/stderr and output receipts are present; the artifact does not contain a separate gate-compiler argv record or standalone host process supervisor journal.",
                    "Original workflow API/complete logs are separately published by root at8713c29c223f60997f069a448c2390296a57daa0.",
                    "Saved stack evidence is bound to original octets and formulas; this reader does not execute an analyzer.",
                    "No hardware clock, kernel, guest, privileged, default-runtime or full-Linux acceptance is inferred."],
        recommendation="The fixed4f retained CI data meets this supplied-value acceptance scope. Do not rerun local build/host/saved merely for duplicate count credit.",
        input_files={p:{**ident(v[0]),"mode":v[1]} for p,v in original.items()})
    exit_code=0
except BaseException as error:
    report["error"]=repr(error);traceback.print_exc()
finally:
    report["refused_events"]=refused
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:report.get(k) for k in ("status","source_count","qualification_files","original_native_calls","original_saved_rechecked_calls","complete_root_guard_bytes","new_subject_calls","error")},sort_keys=True))
raise SystemExit(exit_code)
