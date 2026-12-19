#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# New independent saved-data review. Never imports or invokes project code.
import base64
import binascii
import hashlib
import io
import json
import os
import pathlib
import re
import signal
import stat
import struct
import sys
import zipfile
import zlib

ROOT = pathlib.Path("/workspace/scratch/8180d1087e74/source-review-02/hash-original-success-review-k-01")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode("ascii")+b"\0"+b).hexdigest()}
def subset(r): return {k:r[k] for k in ("bytes","sha256","git_blob")}
def pairs(rows):
    d={}
    for k,v in rows:
        assert k not in d
        d[k]=v
    return d
def parse(b): return json.loads(b.decode("utf-8"),object_pairs_hook=pairs)
def read(path,bound=64*1024*1024):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as f:
        a=os.fstat(f.fileno()); assert stat.S_ISREG(a.st_mode) and 0<=a.st_size<=bound
        b=f.read(bound+1); c=os.fstat(f.fileno())
    assert len(b)==a.st_size
    assert all(getattr(a,k)==getattr(c,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns"))
    return b
def fresh(name,b):
    with os.fdopen(os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:f.write(b)
    assert read(ROOT/name)==b and stat.S_IMODE((ROOT/name).stat().st_mode)==0o600
    return {"name":name,**identity(b)}
def safe_name(name):
    assert name and name.isascii() and len(name)<=1024 and not name.startswith("/")
    assert "\\" not in name and "\0" not in name
    assert all(p not in ("",".","..") and all(c.isalnum() or c in "._-" for c in p) for p in name.split("/"))
    return name
def saved_row(name,payload,row):
    assert identity(payload)==subset(row)
    assert row.get("path")==row.get("canonical_path")
    return {"path":name,**identity(payload)}
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
signal.signal(signal.SIGALRM,signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL,55.0)
config_raw=read(ROOT/"verification-inputs.json")
config=parse(config_raw)
raw_inputs={}
for item in config["inputs"]:
    b=read(ROOT/item["name"]); assert identity(b)==subset(item); raw_inputs[item["name"]]=b
run=parse(raw_inputs["original-run.json"])
jobs=parse(raw_inputs["original-jobs.json"])
artifacts=parse(raw_inputs["original-artifacts.json"])
request=parse(raw_inputs["request.json"])
HEAD="d9ca4fda83fe0135406cfcaaed099bdde9c62200"
REPO="TrillionniumFoundation/HeptaKernel"
assert run["id"]==50430077468 and run["run_attempt"]==1 and run["head_sha"]==HEAD
assert run["event"]=="push" and run["head_branch"]=="codex/hia-shared-vm-8180"
assert run["status"]=="completed" and run["conclusion"]=="success"
assert run["path"]==".github/workflows/hia-hash-libexec-once.yml"
assert jobs["total_count"]==len(jobs["jobs"])==2 and artifacts["total_count"]==len(artifacts["artifacts"])==2
assert {j["id"] for j in jobs["jobs"]}=={155601084947,155601085202}
assert request["campaign"]=="hia-hash-components-8180-libexec-01"
assert identity(raw_inputs["runner-source.py.txt"])==subset(request["files"]["runner"])
assert identity(raw_inputs["runner-source.py.txt"])["git_blob"]=="af838fa49be041bbd77a354100affba73acfe5a8"
assert identity(raw_inputs["workflow.yml.txt"])["git_blob"]=="e85bc45698e8c38ef808d0fdd61a79a4fcaa24e3"

def decode_zip(archive,fixed):
    assert identity(archive)==fixed["ZIP"]
    end_at=len(archive)-22
    sig,disk,cd_disk,n_disk,n,cd_bytes,cd_at,comment=struct.unpack_from("<4s4H2IH",archive,end_at)
    assert sig==b"PK\x05\x06" and disk==cd_disk==comment==0 and n_disk==n==fixed["members"]
    assert cd_at+cd_bytes==end_at and 0<cd_at<end_at
    z=zipfile.ZipFile(io.BytesIO(archive),"r"); infos=z.infolist()
    assert len(infos)==n and z.comment==b"" and n<=128
    names=[safe_name(x.filename) for x in infos];assert len(set(names))==len(names)
    assert sum(x.file_size for x in infos)==fixed["uncompressed_bytes"]<=32*1024*1024
    cd_cursor=cd_at
    modes={}
    for item in infos:
        f=struct.unpack_from("<4s6H3I5H2I",archive,cd_cursor)
        assert f[0]==b"PK\x01\x02" and f[3]==item.flag_bits==8 and f[4]==item.compress_type==8
        assert f[7]==item.CRC and f[8]==item.compress_size and f[9]==item.file_size
        assert f[11]==f[12]==f[13]==0
        assert archive[cd_cursor+46:cd_cursor+46+f[10]].decode("ascii")==item.filename
        assert f[15]==item.external_attr and f[16]==item.header_offset
        assert item.create_system==3 and stat.S_ISREG(item.external_attr>>16) and not item.is_dir()
        mode=stat.S_IMODE(item.external_attr>>16);assert mode in (0o600,0o500)
        modes[item.filename]=mode
        assert 0<=item.file_size<=16*1024*1024 and item.compress_size<=len(archive)
        cd_cursor+=46+f[10]
    assert cd_cursor==end_at
    cursor=0; members={};rows=[]
    for item in sorted(infos,key=lambda x:x.header_offset):
        assert cursor==item.header_offset
        f=struct.unpack_from("<4s5H3I2H",archive,cursor)
        assert f[0]==b"PK\x03\x04" and f[2]==8 and f[3]==8
        assert f[6]==f[7]==f[8]==f[10]==0
        name_at=cursor+30;assert archive[name_at:name_at+f[9]].decode("ascii")==item.filename
        data_at=name_at+f[9];data_end=data_at+item.compress_size
        descriptor=struct.unpack_from("<4s3I",archive,data_end)
        assert descriptor==(b"PK\x07\x08",item.CRC,item.compress_size,item.file_size)
        assert data_end+16<=cd_at
        with z.open(item,"r") as f:
            payload=f.read(item.file_size+1);assert len(payload)==item.file_size and f.read(1)==b""
        inflater=zlib.decompressobj(-15)
        again=inflater.decompress(archive[data_at:data_end],item.file_size+1)
        assert inflater.eof and inflater.unused_data==inflater.unconsumed_tail==b"" and again==payload
        assert (binascii.crc32(payload)&0xffffffff)==item.CRC
        members[item.filename]=payload
        rows.append({"path":item.filename,**identity(payload),"original_mode":format(modes[item.filename],"04o"),
                     "crc32":format(item.CRC,"08x"),"compressed_bytes":item.compress_size,
                     "local_header_offset":cursor,"compressed_offset":data_at,"data_descriptor_offset":data_end})
        cursor=data_end+16
    assert cursor==cd_at
    z.close()
    return members,rows,{"member_count":n,"uncompressed_bytes":fixed["uncompressed_bytes"],
                        "central_directory_offset":cd_at,"central_directory_bytes":cd_bytes,
                        "all_physical_ZIP_bytes_accounted_for":True,"all_member_CRCs_verified":True,
                        "all_deflate_streams_independently_verified":True,
                        "safe_unique_regular_members":True,"members_extracted_to_disk":0}

def decode_log(log,component):
    names=["report.json","subject.o","native"]
    complete={}; active=None;parts=[];frame_count=0;part_count=0;wrapper=[]
    prefix=re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{1,9}Z (.*)$")
    for line in log.decode("utf-8").splitlines():
        timestamp=prefix.fullmatch(line)
        if not timestamp:continue
        body=timestamp.group(1)
        if body.startswith("{"):
            try:v=parse(body.encode("utf-8"))
            except (ValueError,UnicodeError):v=None
            if isinstance(v,dict) and v.get("component")==component and "subject_attempts" in v and "report" in v:
                wrapper.append(v)
        if not body.startswith("HEPTAKERNEL_READBACK_"):continue
        tag,raw=body.split(" ",1);r=parse(raw.encode("utf-8"));frame_count+=1
        assert r["component"]==component
        if tag=="HEPTAKERNEL_READBACK_BEGIN":
            assert active is None and len(complete)<3 and r["name"]==names[len(complete)]
            assert set(r)=={"chunks","component","identity","name"}
            ident=r["identity"];assert set(ident)=={"bytes","sha256","git_blob"} and type(ident["bytes"]) is int
            assert 0<ident["bytes"]<=8*1024*1024 and r["chunks"]==(ident["bytes"]+12287)//12288
            active=r;parts=[]
        elif tag=="HEPTAKERNEL_READBACK_PART":
            assert active is not None and r["name"]==active["name"]
            assert set(r)=={"base64","component","index","name","offset","sha256"}
            assert r["index"]==len(parts) and r["offset"]==12288*len(parts)
            b=base64.b64decode(r["base64"],validate=True)
            assert base64.b64encode(b).decode("ascii")==r["base64"]
            assert len(b)==min(12288,active["identity"]["bytes"]-r["offset"])
            assert hashlib.sha256(b).hexdigest()==r["sha256"]
            parts.append(b);part_count+=1
        elif tag=="HEPTAKERNEL_READBACK_END":
            assert active is not None and r==active and len(parts)==r["chunks"]
            b=b"".join(parts);assert identity(b)==r["identity"]
            complete[r["name"]]=b;active=None;parts=[]
        else:raise AssertionError("Missing or unknown readback marker")
    assert active is None and list(complete)==names and len(wrapper)==1
    return complete,wrapper[0],{"complete_files":3,"frames":frame_count,"parts":part_count,
        "decoded_files":[{"path":name,**identity(complete[name])} for name in names]}

def elf(raw,kind):
    assert 64<=len(raw)<=8*1024*1024
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    assert h[0]==b"\x7fELF\x02\x01\x01"+b"\0"*9 and h[1]==kind and h[2]==62 and h[3]==1
    assert h[8]==64 and h[11]==64 and 0<h[12]<=128 and h[13]<h[12]
    sh_at=h[6];assert sh_at+h[12]*64<=len(raw)
    sections=[]
    for i in range(h[12]):
        v=struct.unpack_from("<IIQQQQIIQQ",raw,sh_at+i*64)
        s=dict(zip(("name_index","type","flags","address","offset","bytes","link","info","alignment","entry"),v))
        s["index"]=i
        if s["type"]!=8:assert s["offset"]+s["bytes"]<=len(raw)
        sections.append(s)
    def data(s):
        assert s["type"]!=8
        return raw[s["offset"]:s["offset"]+s["bytes"]]
    def string(b,n):
        assert 0<=n<len(b);end=b.index(b"\0",n)
        return b[n:end].decode("ascii")
    names=data(sections[h[13]]);by_name={}
    for s in sections:
        s["name"]=string(names,s["name_index"]);assert s["name"] not in by_name;by_name[s["name"]]=s
    tab=by_name[".symtab"];assert tab["type"]==2 and tab["entry"]==24 and tab["bytes"]%24==0
    assert tab["link"]<len(sections) and sections[tab["link"]]["type"]==3
    strings=data(sections[tab["link"]]);symbols=[]
    for at in range(tab["offset"],tab["offset"]+tab["bytes"],24):
        n,info,other,section,value,size=struct.unpack_from("<IBBHQQ",raw,at)
        symbols.append({"name":string(strings,n),"info":info,"other":other,"section":section,"value":value,"bytes":size})
    programs=[]
    if h[10]:
        assert h[9]==56 and h[10]<=64 and h[5]+h[10]*56<=len(raw)
        for i in range(h[10]):
            v=struct.unpack_from("<IIQQQQQQ",raw,h[5]+56*i)
            p=dict(zip(("type","flags","offset","address","physical","file_bytes","memory_bytes","alignment"),v))
            assert p["offset"]+p["file_bytes"]<=len(raw);programs.append(p)
    else:assert kind==1 and h[5]==0
    return {"sections":sections,"by_name":by_name,"data":data,"symbols":symbols,"programs":programs}

def linked_bytes(members,report,choice):
    obj=members["subject.o"];native=members["native"];o=elf(obj,1);n=elf(native,2)
    assert [x["name"] for x in o["sections"]]==["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"]
    assert o["by_name"][".rela.text"]["bytes"]==0
    assert o["by_name"][".text"]["flags"]==n["by_name"][".text"]["flags"]==6
    assert o["by_name"][".hia.abi"]["flags"]==n["by_name"][".hia.abi"]["flags"]==0
    text=o["data"](o["by_name"][".text"]);meta=o["data"](o["by_name"][".hia.abi"])
    contract=choice["metadata"];order=contract["source_export_order"]
    assert contract["source_import_order"]==[] and contract["imports"]=={}
    expected=bytearray(32+320*len(order));expected[:8]=b"HIALVW01"
    struct.pack_into("<QQQ",expected,8,1,len(order),320)
    for i,name in enumerate(order):
        r=contract["exports"][name];base=32+320*i
        struct.pack_into("<QQQQQ",expected,base,2,len(name),len(r["parameters"]),r["result"],r["effects"])
        for j,p in enumerate(r["parameters"]):struct.pack_into("<Q",expected,base+40+8*j,p)
        expected[base+168:base+168+len(name)]=name.encode("ascii")
        struct.pack_into("<QQQ",expected,base+296,i+2,r["call_sites"],r["contract"])
    assert meta==bytes(expected)==bytes.fromhex(members["inputs/expected-metadata.hex"].decode("ascii"))
    assert n["data"](n["by_name"][".hia.abi"])==meta
    bases=set();anchors=[]
    for i,name in enumerate(order):
        osym=[s for s in o["symbols"] if s["name"]==name];nsym=[s for s in n["symbols"] if s["name"]==name]
        assert len(osym)==len(nsym)==1;a,b=osym[0],nsym[0]
        assert a==o["symbols"][i+2] and a["info"]==b["info"]==18 and a["other"]==b["other"]==0
        assert a["section"]==o["by_name"][".text"]["index"] and b["section"]==n["by_name"][".text"]["index"]
        assert a["bytes"]==b["bytes"]>0 and a["value"]+a["bytes"]<=len(text)
        bases.add(b["value"]-a["value"]);anchors.append({"name":name,"object_offset":a["value"],"linked_address":b["value"],"bytes":a["bytes"]})
    assert len(bases)==1
    base=bases.pop();ntext=n["by_name"][".text"]
    offset=base-ntext["address"]
    assert 0<=offset and offset+len(text)<=ntext["bytes"]
    assert n["data"](ntext)[offset:offset+len(text)]==text
    stacks=[p for p in n["programs"] if p["type"]==0x6474e551]
    assert len(stacks)==1 and stacks[0]["flags"]==6
    link=report["linked"];canonical=report["canonical"]
    assert link==parse(members["linked-bytes.json"])
    assert link["status"]=="COMPLETE_LINKED_TEXT_AND_METADATA_PASS" and link["external_relocations"]==0
    assert link["native_HIA_text_address"]==base and link["nonexecutable_stack"] is True
    assert identity(text)==canonical["text"]==link["whole_HIA_text"]
    assert identity(meta)==canonical["metadata"]==link["complete_metadata"]
    assert identity(obj)==link["object"]==subset(report["object"]) and identity(native)==link["native"]==subset(report["native"])
    assert canonical["complete_canonical_layout_checked"] and canonical["complete_metadata_checked"]
    assert canonical["export_spans"]==[{"name":a["name"],"offset":a["object_offset"],"bytes":a["bytes"]} for a in anchors]
    assert len(link["export_anchors"])==len(anchors)
    for a,saved in zip(anchors,link["export_anchors"]):
        assert saved["name"]==a["name"] and saved["object"]["value"]==a["object_offset"] and saved["native"]["value"]==a["linked_address"]
        assert saved["object"]["bytes"]==saved["native"]["bytes"]==a["bytes"]
    return {"object":identity(obj),"native":identity(native),"whole_HIA_text":identity(text),"whole_metadata":identity(meta),
            "all_export_anchors":anchors,"whole_text_link_address":base,"whole_text_native_file_offset":ntext["offset"]+offset,
            "external_relocations":0,"nonexecutable_stack":True,"complete_source_expected_ABI_bytes_match":True,
            "whole_object_text_equals_linked_bytes":True,"runtime_memory_observed":False}

def good_closure(value,owner):
    assert value["closed"] is True and value["status"]=="ALL_OWNED_CHILDREN_TERMINATED_AND_REAPED"
    assert value["signals"]==value["reaped"]==[] and value["owner_pid"]==owner
    assert value["system_wide_process_name_matching"] is False and 0<=value["seconds"]<=value["deadline_seconds"]<=10

def validate_scene(component,members,rows,report,wrapper,choice):
    scene="/home/runner/work/_temp/heptakernel-hia-hash-libexec-8180-01-"+component
    repository="/home/runner/work/HeptaKernel/HeptaKernel"
    assert report["schema"]=="heptakernel.hia-hash-components-ci-result.v1"
    assert report["status"]=="PASS" and report["component"]==component and report["campaign"]==request["campaign"] and report["error"] is None
    expected_context={"GITHUB_REPOSITORY":REPO,"GITHUB_REF":"refs/heads/"+config["branch"],"GITHUB_EVENT_NAME":"push",
        "GITHUB_RUN_ID":"50430077468","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":HEAD,"GITHUB_JOB":"finite-component",
        "GITHUB_WORKFLOW_REF":REPO+"/.github/workflows/hia-hash-libexec-once.yml@refs/heads/"+config["branch"],
        "GITHUB_WORKFLOW_SHA":HEAD}
    assert report["github"]==expected_context
    assert report["subject_attempts"]==report["subject_launches"]=={"compiler":2,"GCC":1,"native":1}
    assert wrapper["status"]=="PASS" and wrapper["component"]==component
    assert wrapper["subject_attempts"]==report["subject_attempts"] and wrapper["subject_launches"]==report["subject_launches"]
    assert subset(wrapper["report"])==identity(members["report.json"])
    assert report["inventory_full_hashes"] is True
    inventory=report["output_inventory_before_report"]
    expected_members={"report.json"}
    by_name={row["path"]:row for row in rows}
    for path,row in inventory.items():
        assert path.startswith(scene+"/") and path==row["path"]==row["canonical_path"]
        relative=safe_name(path[len(scene)+1:]);expected_members.add(relative)
        assert identity(members[relative])==subset(row) and int(by_name[relative]["original_mode"],8)==row["mode"]
    assert set(members)==expected_members
    assert not any(name in members for name in ("runner-failure.txt","report-overflow.json"))
    assert identity(members["inputs/request.json"])==identity(raw_inputs["request.json"])==subset(report["request"])
    assert members["inputs/runner.py"]==raw_inputs["runner-source.py.txt"]
    all_roles=set(request["files"]); common={role for role in all_roles if not role.startswith(("integer/","byte/"))}
    expected_roles=common|{role for role in all_roles if role.startswith(component+"/")}
    assert set(report["selected_inputs"])==expected_roles
    for role,row in report["selected_inputs"].items():
        fixed=request["files"][role]
        assert subset(row)==subset(fixed) and row["mode"]==fixed["mode"]==0o644
        assert row["path"]==row["canonical_path"]==repository+"/"+fixed["path"]
        assert subset(report["postcheck"]["current"][row["path"]])==subset(row)
    copies={"source.hepta":choice["source"],"fixture.c":choice["fixture"],"expected.stdout":choice["expected_stdout"],
            "expected-metadata.hex":choice["expected_metadata"],"frame.py":"frame","owner.py":"owner","restorer.py":"restorer","runner.py":"runner"}
    copies.update({r["name"]:r["role"] for r in choice["headers"]})
    for name,role in copies.items():assert identity(members["inputs/"+name])==subset(request["files"][role])
    for flag in ("all_selected_inputs_and_six_tools_unchanged","complete_restored49_unchanged","copied_inputs_unchanged"):
        assert report["postcheck"][flag] is True
    assert report["postcheck"]["old_VM_or_SDK_continuity_claim"] is False
    assert set(report["new_host_tools"])=={"python","gcc","cc1","collect2","as","ld"}
    resolution=report["tool_resolution"]
    assert resolution=={"canonical_gcc":"/usr/bin/x86_64-linux-gnu-gcc-13","discovery_subprocesses":0,
                        "libexec":"/usr/libexec/gcc/x86_64-linux-gnu/13","major":"13"}
    for role,tool in report["new_host_tools"].items():
        assert subset(report["postcheck"]["current"][tool["path"]])==subset(tool)
        assert tool["canonical_path"]==tool["path"]
        if role in ("cc1","collect2"):assert tool["path"]==resolution["libexec"]+"/"+role
    restored_rows=report["restoration"]["all49"]
    assert len(restored_rows)==49 and report["restoration"]["new_host_data_copies_only"] is True
    assert report["restoration"]["old_scene_continuity_claim"] is False
    assert {p[len(scene)+1:] for p in restored_rows}=={p for p in members if p.startswith("restored/")}
    for path,row in restored_rows.items():
        relative=path[len(scene)+1:];assert path.startswith(scene+"/restored/")
        assert identity(members[relative])==subset(row) and row["mode"]==0o600
    restored_report=parse(members["restored/report.json"])
    assert restored_report["status"]=="PASS" and restored_report["selected_restored_file_count"]==44
    assert restored_report["all_262_tar_members_byte_bound"] and restored_report["all_698_logical_identities_byte_bound"]
    assert all(type(x) is int and x==0 for x in restored_report["scope"].values())
    assert set(restored_report["artifacts"])=={name[len("restored/"):] for name in members if name.startswith("restored/")}-{ "report.json" }
    for name,row in restored_report["artifacts"].items():assert identity(members["restored/"+name])==subset(row)
    compiler={"bytes":810457,"sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f"}
    for name in ("tools/compiler","restored/ordinary/compiler","restored/ordinary/compiler-rebuilt-1","restored/ordinary/compiler-rebuilt-2","restored/ordinary/compiler-seed"):
        assert identity(members[name])==compiler
    qualification=parse(members["restored/original-views-report.json"])
    assert qualification["status"]=="PASS" and qualification["compiler_profile"]=="hepta.hia.program.link-views.v1"
    assert qualification["identical_empty_PATH_compiles"]==2 and qualification["complete_compiler_inventory_rechecked"] is True
    ordinary={name[len("restored/ordinary/"):]:data for name,data in members.items() if name.startswith("restored/ordinary/")}
    assert len(ordinary)==43 and set(ordinary)==set(qualification["compiler_inputs"])==set(qualification["compiler_snapshots"])
    for name,data in ordinary.items():assert identity(data)==subset(qualification["compiler_inputs"][name])==subset(qualification["compiler_snapshots"][name])
    ownership=parse(members["ownership-start.json"]);owner=ownership["owner_pid"]
    assert ownership["initial_children"]==[] and ownership["subreaper_enabled"] is True and ownership["previous_subreaper"]==0
    assert len(report["commands"])==4
    sequence=[("compile-1","compiler",120),("compile-2","compiler",120),("gcc","GCC",60),("native","native",60)]
    command_results=[]
    for command,(label,kind,seconds) in zip(report["commands"],sequence):
        assert command["label"]==label and command["kind"]==kind and command["status"]=="PASS"
        assert command["exit_code"]==0 and command["popen_attempted"] is True and command["launched"] is True and "error" not in command
        assert command["cwd"]==scene and command["requested_timeout_seconds"]==seconds
        assert 0<command["actual_wait_limit_seconds"]<=seconds and 0<=command["elapsed_seconds"]<=seconds+10
        if kind=="compiler":
            argv=[scene+"/tools/compiler"];environment={"PATH":"","LC_ALL":"C"}
            assert command["stdin"]==identity(members["inputs/source.hepta"])
        else:
            environment={"PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C","TMPDIR":scene+"/tmp"}
            assert command["stdin"] is None
            argv=[scene+"/native"] if kind=="native" else [
                report["new_host_tools"]["gcc"]["path"],"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fno-builtin",
                "-fno-pie","-no-pie","-Wl,-z,noexecstack",scene+"/inputs/fixture.c",scene+"/subject.o","-o",scene+"/native"]
        assert command["argv"]==argv and command["environment"]==environment
        good_closure(command["closure"],owner)
        assert parse(members["commands/"+label+".result.json"])==command
        start={k:command[k] for k in ("actual_wait_limit_seconds","argv","cwd","environment","kind","label","requested_timeout_seconds","stdin")}
        start.update(exit_code=None,launched=False,status="PREPARED")
        assert parse(members["commands/"+label+".start.json"])==start
        launched=dict(start);launched.update(launched=True,status="LAUNCHED",pid=command["pid"],popen_attempted=True)
        assert parse(members["commands/"+label+".launched.json"])==launched
        for stream in ("stdout","stderr"):
            name="streams/"+label+"."+stream
            saved_row(name,members[name],command[stream])
            assert command[stream]["path"]==scene+"/"+name
        assert members["streams/"+label+".stderr"]==b""
        command_results.append({"label":label,"kind":kind,"exit_code":0,"pid":command["pid"],
                                "stdout":identity(members["streams/"+label+".stdout"]),
                                "stderr":identity(members["streams/"+label+".stderr"]),"ownership_closed":True})
    assert len({c["pid"] for c in report["commands"]})==4
    good_closure(report["final_ownership_closure"],owner)
    assert members["streams/compile-1.stdout"]==members["streams/compile-2.stdout"]==members["subject.o"]
    assert members["streams/gcc.stdout"]==b""
    stdout=members["streams/native.stdout"]
    assert stdout==members["inputs/expected.stdout"] and report["full_expected_stdout_equal"] is True
    assert identity(stdout)==subset(report["native_stdout"])
    assert parse(stdout.splitlines()[-1])==report["native_summary"]==choice["expected_summary"]
    assert report["limits"]==request["limits"]
    assert 0<=report["elapsed_seconds"]<request["limits"]["outer_seconds"]
    assert report["peak_admitted_bytes_with_reserve"]<=request["limits"]["maximum_total_bytes"]
    for k in ("new_historical_qualification_runs","new_guest_runs","new_Analyzer_runs","new_objdump_runs"):assert report[k]==0
    assert report["complete_runner_SDK_claim"] is report["old_host_identity_or_scene_continuity_claim"] is False
    return {"commands":command_results,"original_observed_attempts":report["subject_attempts"],
            "original_observed_launches":report["subject_launches"],"final_ownership_closed":True,
            "complete_output_inventory_member_count":len(members),"complete_restored_member_copies_verified":49,
            "selected_repo_input_report_identities_bound_to_request":len(expected_roles),
            "new_host_tools_reported_pre_and_post_identities_match":6,
            "new_host_tool_payloads_independently_available":False,
            "full_native_stdout":identity(stdout),"full_native_stdout_equals_frozen_expectation":True,
            "native_summary":report["native_summary"],"tool_resolution":resolution}

expected_steps=["Set up job","Check out the exact source and selected immutable compiler transports",
    "Verify the exact clean source commit","Run the bounded fresh component validation",
    "Recheck the exact tracked sources","Read complete saved outputs into bounded immutable log chunks",
    "Preserve the complete original scene and all failures",
    "Post Check out the exact source and selected immutable compiler transports","Complete job"]
components=[];pending=[];archives={}
for component in ("integer","byte"):
    fixed=config["components"][component]
    job=next(j for j in jobs["jobs"] if j["id"]==config["job_ids"][component])
    assert job["name"]=="finite-component ("+component+")" and job["run_id"]==50430077468 and job["run_attempt"]==1
    assert job["head_sha"]==HEAD and job["status"]=="completed" and job["conclusion"]=="success"
    assert [s["name"] for s in job["steps"]]==expected_steps
    assert all(s["status"]=="completed" and s["conclusion"]=="success" for s in job["steps"])
    artifact=next(a for a in artifacts["artifacts"] if a["id"]==fixed["artifact_id"])
    assert artifact["name"]=="hia-hash-libexec-"+component+"-"+HEAD+"-50430077468-1"
    assert artifact["workflow_run"]["id"]==50430077468 and artifact["workflow_run"]["head_sha"]==HEAD
    assert artifact["workflow_run"]["repository_id"]==artifact["workflow_run"]["head_repository_id"]==1459035565
    assert artifact["expired"] is False and artifact["size_in_bytes"]==fixed["ZIP"]["bytes"]
    assert artifact["digest"]=="sha256:"+fixed["ZIP"]["sha256"]
    archive=read(ROOT/(component+"-original-artifact.zip"));archives[component]=archive
    members,rows,structure=decode_zip(archive,fixed)
    report=parse(members["report.json"])
    assert identity(members["report.json"])==fixed["report"]
    assert read(ROOT/(component+"-original-report.json"))==members["report.json"]
    decoded,wrapper,log_summary=decode_log(raw_inputs[component+"-full-job.log"],component)
    for name,b in decoded.items():assert b==members[name]
    scene=validate_scene(component,members,rows,report,wrapper,request["components"][component])
    canonical=parse(members["canonical-object.json"])
    assert canonical["status"]=="DOUBLE_COMPILE_COMPLETE_CANONICAL_PASS" and canonical["compiler_calls"]==2
    assert canonical["canonical"]==report["canonical"] and subset(canonical["object"])==identity(members["subject.o"])
    assert canonical["source"]==identity(members["inputs/source.hepta"])
    assert subset(canonical["compiler"])==identity(members["tools/compiler"])
    linked=linked_bytes(members,report,request["components"][component])
    summary=scene["native_summary"]
    if component=="integer":
        assert summary["returns"]==sum(summary["groups"])==summary["raw32"]+summary["checked32"]+summary["checked64"]==479625
        assert summary["linux_defined"]+summary["adapter_invalid"]==479625
        assert summary["valid32"]+summary["invalid32"]==summary["checked32"]
        assert summary["valid64"]+summary["invalid64"]==summary["checked64"]
        assert summary["negative_controls"]==5 and summary["fingerprint"]=="5436f0118631dc59"
    else:
        assert summary["HIA_returns"]==sum(summary[k] for k in ("ordinary_returns","short_returns","huge_short_returns","ffi_zero_returns","ffi_short_returns"))==60360
        assert (summary["HIA_returns"]-summary["ffi_zero_returns"]-summary["ffi_short_returns"])*summary["source_capacity"]==summary["source_bytes_compared"]==494075904
        assert summary["vectors"]==4032 and summary["negative_controls"]==8 and summary["fingerprint"]=="299bdae3f639413c"
    retained=[]
    for name,payload in [
        (component+"-original-artifact.zip.base64",base64.b64encode(archive)+b"\n"),
        (component+"-subject.o.base64",base64.b64encode(members["subject.o"])+b"\n"),
        (component+"-native.base64",base64.b64encode(members["native"])+b"\n"),
        (component+"-native.stdout",members["streams/native.stdout"])]:
        if name.endswith(".base64"):
            assert base64.b64decode(payload[:-1],validate=True)==(archive if ".zip." in name else members["subject.o"] if "-subject." in name else members["native"])
        pending.append((name,payload));retained.append({"name":name,**identity(payload)})
    inventory_raw=(json.dumps({"schema":"heptakernel.hash-original-artifact-members.v1","component":component,
         "artifact":artifact,"ZIP":identity(archive),"structure":structure,"members":rows,
         "every_member_whole_identity_matches_original_output_inventory":True,
         "original_project_files_executed":0},sort_keys=True,indent=2)+"\n").encode("utf-8")
    name=component+"-artifact-inventory.json";pending.append((name,inventory_raw));retained.append({"name":name,**identity(inventory_raw)})
    components.append({"component":component,"job_id":job["id"],"runner_id":job["runner_id"],
        "server_job_status":"completed","server_job_conclusion":"success","server_all_nine_steps_succeeded":True,
        "artifact":artifact,"ZIP":identity(archive),"report":identity(members["report.json"]),
        "report_status":report["status"],"log_readback":log_summary,"log_and_ZIP_all_three_files_byte_equal":True,
        "ZIP_structure":structure,"scene_review":scene,"independent_saved_ELF_review":linked,
        "retained_files":retained,"prior_zero_subject_prerequisite_record":report["prior_tool_resolution_failure"]})
for row in config["inputs"]:assert read(ROOT/row["name"])==raw_inputs[row["name"]]
for component,archive in archives.items():assert read(ROOT/(component+"-original-artifact.zip"))==archive
assert read(ROOT/"verification-inputs.json")==config_raw
retained_outputs=[]
for name,payload in pending:retained_outputs.append(fresh(name,payload))
result={"schema":"heptakernel.hash-components-original-success-data-review.v1",
    "status":"ORIGINAL_FINITE_COMPONENT_RESULTS_VERIFIED",
    "original":{"repository":REPO,"head_sha":HEAD,"run_id":50430077468,"run_attempt":1,
                "server_status":"completed","server_conclusion":"success"},
    "method":identity(read(pathlib.Path(__file__))),"verification_inputs":identity(config_raw),
    "complete_raw_input_identities":config["inputs"],
    "components":components,"retained_outputs":retained_outputs,
    "original_observed_subject_commands":{"HIA_compiler":4,"GCC":2,"native":2,"total":8},
    "original_observed_finite_native_returns":{"integer":479625,"byte":60360},
    "reviewer_execution":{"new_independent_standard_library_data_reader":1,
        "original_project_methods_replayed":0,"compiler_calls":0,"linker_calls":0,"native_calls":0,
        "custom_loaders":0,"guest_runs":0,"CI_reruns":0,"ref_updates":0,"executable_archive_members_extracted":0},
    "qualification":{"finite_original_integer_component":True,"finite_original_byte_component":True,
        "whole_log_and_archive_custody":True,"whole_saved_text_and_ABI_link_match":True,
        "all_raw_host_tool_payloads_captured":False,"full_dynamic_SDK_or_runner_closure":False,
        "runtime_memory_snapshot_or_formal_compiler_semantics":False,"actual_kernel_caller_integration":False,
        "scheduler_or_guest":False,"full_Linux_rewrite_complete":False,"stopped_ordinary32_paths_resumed":False},
    "all_local_inputs_reread_unchanged":True,"temporary_download_URLs_retained":False}
result_raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode("utf-8")
saved=fresh("independent-original-result-review.json",result_raw)
print(json.dumps({"status":result["status"],"result":saved,"components":[
    {"component":r["component"],"job_id":r["job_id"],"report":r["report"],"ZIP":r["ZIP"],
     "members":r["ZIP_structure"]["member_count"],"native_summary":r["scene_review"]["native_summary"],
     "all_original_commands_exit_zero":True,"original_final_ownership_closed":True}
    for r in components],"reviewer_subject_calls":0},sort_keys=True))
