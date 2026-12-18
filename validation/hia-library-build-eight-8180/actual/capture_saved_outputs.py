from pathlib import Path
import base64,hashlib,io,json,os,stat,struct,tarfile
ROOT=Path("/tmp/heptakernel-hia-library-build-eight-8180-01")
SEAL=Path("/tmp/heptakernel-hia-library-build-eight-actual-seal-8180-01")
OUTPUT=ROOT/"ordinary-output-01"
FIXTURE=ROOT/"fixture-output-01"
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
    a=path.lstat();assert stat.S_ISREG(a.st_mode) and not path.is_symlink() and a.st_nlink==1 and a.st_size<=16*1024*1024
    raw=path.read_bytes();b=path.lstat()
    assert (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
    return raw,{"path":str(path),"mode":stat.S_IMODE(a.st_mode),**identity(raw)}
def fixed(row):return {k:row[k] for k in ("bytes","sha256","git_blob")}
def check(raw,expected):
    value=identity(raw);assert all(value[k]==expected[k] for k in ("bytes","sha256"));return value
def write(path,raw):
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600);assert read(path)[0]==raw
def review_object(raw,item):
    header=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    assert header[0]==b"\x7fELF\x02\x01\x01"+bytes(9) and header[1:4]==(1,62,1)
    at=header[6];assert header[11:]==(64,8,4) and at+512==len(raw)
    rows=[struct.unpack_from("<IIQQQQIIQQ",raw,at+64*i) for i in range(8)]
    text=rows[1];meta=rows[7];rela=rows[6]
    assert text[1:5]==(1,6,0,64) and text[4]+text[5]<=at
    assert meta[1:4]==(1,0,0) and meta[4]+meta[5]==at and rela[5]==0
    predicted=bytearray(b"HIALVW01"+struct.pack("<3Q",1,len(item["exports"]),320))
    for index,e in enumerate(item["exports"]):
        name=e["name"].encode();params=e["parameters"]
        predicted+=struct.pack("<5Q",2,len(name),len(params),e["result"],e["effects"])
        predicted+=struct.pack("<16Q",*(params+[0]*(16-len(params))))+name.ljust(128,b"\0")
        predicted+=struct.pack("<3Q",index+2,e["call_sites"],1)
    assert meta[5]==len(predicted) and raw[meta[4]:meta[4]+meta[5]]==predicted
    return {"text":check(raw[text[4]:text[4]+text[5]],item["expected_text"]),"metadata":check(bytes(predicted),item["expected_metadata"])}
inputs_raw,inputs_row=read(ROOT/"execution-inputs.json");assert inputs_row["git_blob"]=="8177a088288e234dcd87b508077e0547fea1249a"
inputs=json.loads(inputs_raw)
request_raw,request_row=read(ROOT/"exact-execution-request.json");assert request_row["git_blob"]=="03045d0ddd3ab30223d7dd0d08e1a654754e681c"
request=json.loads(request_raw);post=[];input_bytes={}
for row in inputs["files"]:
    path=Path(row["requested_path"]).resolve(strict=True);assert str(path)==row["path"]
    raw,actual=read(path);assert all(actual[k]==row[k] for k in ("bytes","sha256","git_blob","mode"))
    post.append({"role":row["role"],**actual});input_bytes[row["role"]]=raw
assert len(post)==38
manifest_raw=input_bytes["component_manifest"];manifest=json.loads(manifest_raw)
assert [r["id"] for r in manifest["components"]]==request["fixed_component_ids"]
execution_raw,execution_row=read(ROOT/"root-original-execution.json");execution=json.loads(execution_raw)
assert execution["request_git_blob"]==request_row["git_blob"] and execution["source_commit"]=="99a6dbcb1a554c9122e906fbdfac87fabc630cf8"
assert execution["input_preflight"]["chunk_id"]=="e53693" and execution["input_preflight"]["exit_code"]==0
assert len(execution["commands"])==3
for row,chunk,action in zip(execution["commands"],["c22ff5","f937a3","1a3cdb"],request["actions"]):
    assert row["name"]==action["name"] and row["terminal"]["chunk_id"]==chunk and row["terminal"]["exit_code"]==0 and not row["terminal"].get("session_id")
parse_output=lambda raw:json.loads(raw[raw.index("{"):])
listed=parse_output(execution["commands"][0]["terminal"]["output"])
assert listed=={"schema":manifest["schema"],"compiler":manifest["compiler"],"components":[{"id":r["id"],"source":r["source"]["path"],"exports":[e["name"] for e in r["exports"]]} for r in manifest["components"]]}
build_raw,build_row=read(OUTPUT/"report.json");build=json.loads(build_raw)
assert build["status"]=="PASS" and build["compiler_attempts"]==build["compiler_calls"]==build["compiler_processes_completed"]==build["planned_compiler_calls"]==16
assert len(build["components"])==8 and len(build["commands"])==16
assert build["GCC_calls"]==build["native_entries"]==build["guest_entries"]==0 and build["runtime_qualified"] is False
assert build["all_original_inputs_unchanged"] and build["all_retained_outputs_unchanged"]
assert read(OUTPUT/"compiler")[0]==input_bytes["compiler"] and read(OUTPUT/"compiler")[1]["mode"]==0o500
assert read(OUTPUT/"manifest.json")[0]==manifest_raw
components=[]
for i,(item,observed) in enumerate(zip(manifest["components"],build["components"])):
    name=item["id"];assert observed["id"]==name and observed["status"]=="PASS"
    source=input_bytes["source:"+name];check(source,item["source"])
    saved_source,saved_source_row=read(OUTPUT/name/"source.hepta.in");assert saved_source==source and saved_source_row["mode"]==0o400
    raw,obj_row=read(OUTPUT/"objects"/(name+".o"));obj=check(raw,item["expected_object"]);assert obj_row["mode"]==0o600 and obj==fixed(observed["object"])
    decoded=review_object(raw,item)
    assert all(decoded[k]==observed["canonical"][k] for k in ("text","metadata"))
    for number,command in enumerate(build["commands"][2*i:2*i+2],1):
        assert command["component"]==name and command["label"]=="compile-"+str(number)
        assert command["argv"]==[str(OUTPUT/"compiler")] and command["cwd"]==str(OUTPUT/name)
        assert command["environment"]=={"PATH":"","LC_ALL":"C"} and command["stdin"]==identity(source)
        assert command["timeout_seconds"]==120 and command["launched"] is True and command["pid"]>0 and command["exit_code"]==0
        for stream in ("stdout","stderr"):
            path=OUTPUT/name/("compile-"+str(number)+"."+stream)
            data,row=read(path);assert str(path)==command[stream+"_path"] and identity(data)==command[stream] and row["mode"]==0o600
            assert data==(raw if stream=="stdout" else b"")
    components.append({"id":name,"object":obj,"complete_data":decoded,"retained_source":saved_source_row,"two_whole_stdout_equal_object":True,"both_stderr_empty":True})
last=parse_output(execution["commands"][2]["terminal"]["output"])
assert last["status"]=="PASS" and last["compiler_attempts"]==last["compiler_calls"]==16 and last["objects"]==[r["object"] for r in build["components"]]
fixture_raw,fixture_row=read(FIXTURE/"report.json");fixture=json.loads(fixture_raw)
assert fixture["status"]=="PASS" and fixture["actual_cases"]==14 and fixture["simulated_Popen_calls"]==5
assert fixture["actual_HIA_compiler_calls"]==fixture["actual_subprocess_calls"]==fixture["GCC_calls"]==fixture["native_entries"]==fixture["guest_entries"]==0
assert fixture["all_original_inputs_unchanged"] and fixture["inputs"]==fixed(inputs_row)
assert len(fixture["prelaunch"])==7 and len(fixture["recorded_failures"])==4 and len(fixture["selection_boundaries"])==3
assert json.loads(execution["first_report_read"]["output"])==fixture and execution["first_report_read"]["exit_code"]==0
assert parse_output(execution["commands"][1]["terminal"]["output"])["status"]=="PASS"
for row in fixture["prelaunch"]:
    assert row["result"]=="EXPECTED_REJECTION" and row["Popen_attempts"]==0 and row["all_case_files_unchanged"]
    case=FIXTURE/("prelaunch-"+row["name"]);output=case/"output"
    assert read(case/"repo/compatibility/hia-library-components.json")[0]==manifest_raw
    for item in manifest["components"]:
        p=case/"repo"/item["source"]["path"];original=input_bytes["source:"+item["id"]]
        if row["name"]=="source-symlink" and item["id"]=="crc16":assert p.is_symlink() and os.readlink(p)==str(ROOT/"repo/src/linux_crc16.hepta.in")
        elif row["name"]=="changed-source" and item["id"]=="crc16":assert read(p)[0]==bytes([original[0]^1])+original[1:]
        else:assert read(p)[0]==original
    if row["name"]=="existing-output":assert read(output/"untouched")[0]==b"prior output must remain unchanged\n"
    elif row["name"]=="dangling-output-symlink":assert output.is_symlink() and os.readlink(output)==str(case/"missing-output-target") and not (case/"missing-output-target").exists()
    else:assert not output.exists() and not output.is_symlink()
    if row["name"]=="changed-compiler":assert read(case/"changed-compiler")[0]==bytes([input_bytes["compiler"][0]^1])+input_bytes["compiler"][1:]
failures=[]
for row in fixture["recorded_failures"]:
    kind=row["name"];raw,record=read(Path(row["simulated_build_report"]["path"]));assert fixed(record)==fixed(row["simulated_build_report"])
    saved=json.loads(raw);number=2 if kind=="different-outputs" else 1
    assert saved["status"]=="FAIL" and saved["compiler_calls"]==saved["compiler_attempts"]==number and len(saved["commands"])==number
    assert [x["id"] for x in saved["components"]]==["crc16","lcm"] and [x["status"] for x in saved["components"]]==["FAIL","PENDING"]
    output=FIXTURE/("simulated-"+kind)/"output";assert not list((output/"objects").iterdir()) and not (output/"lcm").exists()
    assert row["actual_subprocess_calls"]==0 and row["fixture_only_test_doubles"] and row["pid_zero_is_not_a_real_process"]
    assert read(output/"compiler")[0]==input_bytes["compiler"] and read(output/"compiler")[1]["mode"]==0o500
    assert read(output/"crc16/source.hepta.in")[0]==input_bytes["source:crc16"]
    for index,command in enumerate(saved["commands"],1):
        assert command["pid"]==0
        for stream in ("stdout","stderr"):
            data,record=read(Path(command[stream+"_path"]));assert identity(data)==command[stream]
            expected=b""
            if stream=="stdout":expected={"exit-17":b"simulated original stdout\n","nonempty-stderr":b"simulated zero-exit stdout\n","timeout":b"simulated partial timeout stdout\n","different-outputs":b"first output\n" if index==1 else b"second output\n"}[kind]
            elif kind=="nonempty-stderr":expected=b"simulated original stderr\n"
            assert data==expected
        assert command["exit_code"]==(17 if kind=="exit-17" else -9 if kind=="timeout" else 0)
    assert row["simulated_Popen_calls"]==number and row["simulated_kills"]==(1 if kind=="timeout" else 0) and row["simulated_waits"]==(1 if kind=="timeout" else 0)
    failures.append({"name":kind,"report":fixed(row["simulated_build_report"]),"simulated_Popen_calls":number,"real_process_calls":0,"all_original_stream_bytes_retained":True})
assert [r["name"] for r in fixture["selection_boundaries"]]==["accept-eight-all","reject-nine-all","reject-nine-explicit"]
assert fixture["selection_boundaries"][0]["selected"]==request["fixed_component_ids"] and fixture["selection_boundaries"][0]["planned_compiler_calls"]==16
assert all(r["actual_compiler_calls"]==r["Popen_attempts"]==0 for r in fixture["selection_boundaries"])
assert [r["result"] for r in fixture["selection_boundaries"]]==["EXPECTED_SELECTION","EXPECTED_REJECTION","EXPECTED_REJECTION"]
members=[];contents={}
paths=[ROOT,ROOT/"root-original-execution.json",OUTPUT,*sorted(OUTPUT.rglob("*")),FIXTURE,*sorted(FIXTURE.rglob("*"))]
for p in paths:
    st=p.lstat();name="task" if p==ROOT else "task/"+str(p.relative_to(ROOT))
    row={"name":name,"source_path":str(p),"mode":stat.S_IMODE(st.st_mode)}
    if stat.S_ISLNK(st.st_mode):row.update(type="symlink",link_target=os.readlink(p))
    elif stat.S_ISDIR(st.st_mode):row["type"]="directory"
    else:
        raw,record=read(p);row.update(type="file",**fixed(record));contents[name]=raw
    members.append(row)
assert len({x["name"] for x in members})==len(members)
archive=SEAL/"complete-original-eight-output-delta.tar.xz";assert not archive.exists()
with tarfile.open(archive,"w:xz",format=tarfile.PAX_FORMAT,preset=6) as tf:
    for row in members:
        ti=tarfile.TarInfo(row["name"]);ti.mode=row["mode"];ti.uid=ti.gid=0;ti.uname=ti.gname="";ti.mtime=0
        if row["type"]=="directory":ti.type=tarfile.DIRTYPE;tf.addfile(ti)
        elif row["type"]=="symlink":ti.type=tarfile.SYMTYPE;ti.linkname=row["link_target"];tf.addfile(ti)
        else:ti.type=tarfile.REGTYPE;ti.size=row["bytes"];tf.addfile(ti,io.BytesIO(contents[row["name"]]))
archive.chmod(0o600);raw,archive_row=read(archive)
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as tf:
    stored=tf.getmembers();assert len(stored)==len(members)
    for info,row in zip(stored,members):
        assert info.name==row["name"] and info.mode==row["mode"] and info.uid==info.gid==info.mtime==0
        if row["type"]=="directory":assert info.isdir()
        elif row["type"]=="symlink":assert info.issym() and info.linkname==row["link_target"]
        else:assert info.isfile() and tf.extractfile(info).read()==contents[row["name"]]
encoded=base64.b64encode(raw).decode();(SEAL/"transport").mkdir(mode=0o700);parts=[]
for i,start in enumerate(range(0,len(encoded),65536),1):
    p=SEAL/"transport"/("part-"+str(i).zfill(3)+".b64");write(p,(encoded[start:start+65536]+"\n").encode());parts.append(read(p)[1])
assert base64.b64decode("".join(read(Path(p["path"]))[0].decode().strip() for p in parts))==raw
for row in members:
    p=Path(row["source_path"]);assert stat.S_IMODE(p.lstat().st_mode)==row["mode"]
    if row["type"]=="file":assert fixed(read(p)[1])==fixed(row)
    elif row["type"]=="symlink":assert os.readlink(p)==row["link_target"]
for row in post:assert all(read(Path(row["path"]))[1][k]==row[k] for k in ("bytes","sha256","git_blob","mode"))
result={"schema":"heptakernel.hia-library-eight-actual-data-custody.v1","status":"ORIGINAL_EIGHT_COMPONENT_BUILD_AND_ALL_FIXTURES_PRESERVED","scope":"Original saved bytes only. No builder, fixture, compiler, GCC, native or guest was executed by this reader.","original_execution":execution_row,"original_request":request_row,"original_input_catalog":inputs_row,"post_fixed_inputs":post,"all38_input_bytes_and_modes_preserved":True,"original_build_report":build_row,"original_fixture_report":fixture_row,"actual_HIA_calls":16,"actual_fixture_real_subprocesses":0,"actual_GCC_native_guest_calls":0,"components":components,"whole_objects_bytes":sum(x["object"]["bytes"] for x in components),"whole_text_bytes":sum(x["complete_data"]["text"]["bytes"] for x in components),"complete_metadata_bytes":sum(x["complete_data"]["metadata"]["bytes"] for x in components),"all32_original_compiler_streams_checked":True,"all8_retained_source_stdin_copies_checked":True,"actual_fixture_cases":14,"prelaunch_cases":7,"recorded_simulated_failures":failures,"selector_cases":fixture["selection_boundaries"],"fixture_simulated_Popen_calls":5,"all_simulated_failure_streams_preserved":True,"archive":archive_row,"transport":{"encoding":"base64-parts-concatenated-in-listed-order","parts":parts,"decoded_archive":fixed(archive_row)},"archive_members":members,"archive_file_count":len(contents),"archive_directory_count":sum(r["type"]=="directory" for r in members),"archive_symlink_count":sum(r["type"]=="symlink" for r in members),"archive_complete_member_readback":True,"transport_normalization":"Only uid/gid/uname/gname/mtime are normalized. Relative member names, all bytes, original modes and exact symlink targets are retained.","archived_shared_qualification_files":0,"old_five_component_history_modified":False,"component_manifest_modified":False,"original_fixed_sources_modified":False,"new_subject_calls":0}
out=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();write(SEAL/"post-custody.json",out)
print(json.dumps({"status":result["status"],"post_custody":identity(out),"archive":archive_row,"parts":parts,"files":len(contents),"directories":result["archive_directory_count"],"symlinks":result["archive_symlink_count"],"objects":result["whole_objects_bytes"],"text":result["whole_text_bytes"],"metadata":result["complete_metadata_bytes"],"actual_HIA_calls":16,"new_subject_calls":0},sort_keys=True))
