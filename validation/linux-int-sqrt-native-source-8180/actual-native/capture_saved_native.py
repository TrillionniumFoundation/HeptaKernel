from pathlib import Path
import base64,hashlib,io,json,os,stat,tarfile
ROOT=Path("/tmp/heptakernel-int-sqrt-8180-recovered-01")
OLD=Path("/tmp/heptakernel-int-sqrt-8180-recovered-seal-01")
OUT=Path("/tmp/heptakernel-int-sqrt-8180-recovered-native-seal-01")
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
    a=path.lstat();assert stat.S_ISREG(a.st_mode) and not path.is_symlink() and a.st_nlink==1 and a.st_size<=64*1024*1024
    raw=path.read_bytes();b=path.lstat()
    assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
    return raw,{"path":str(path),"mode":stat.S_IMODE(a.st_mode),**ident(raw)}
def fixed(row):return {k:row[k] for k in ("bytes","sha256","git_blob")}
def write(path,raw):
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600);assert read(path)[0]==raw
def js(raw):return json.loads(raw)
old_raw,old_row=read(OLD/"post-custody.json")
assert old_row["git_blob"]=="ba9c2a0b3eb71474c226dcbc63ebd00a7c9b6f63"
old=js(old_raw)
pre_raw,pre_row=read(ROOT/"native-preflight.json")
assert pre_row["git_blob"]=="384f797ee5056ce91268c3ccf2a47f27b5fc639e"
pre=js(pre_raw)
post={}
for path,expected in pre["inventory_before_this_receipt"].items():
    raw,row=read(Path(path));assert fixed(row)==fixed(expected) and row["mode"]==expected["mode"]
    post[path]=row
assert len(post)==114
qroot=Path(pre["charged_roots"]["original_qualification"])
qnames=set()
for p in qroot.rglob("*"):
    assert not p.is_symlink()
    if p.is_file():qnames.add(str(p))
assert qnames=={row["path"] for row in old["post_input_categories"]["complete_original_qualification"]}
for row in old["whole_task_members"]:
    path=Path(row["source_path"]);st=path.lstat()
    assert not path.is_symlink() and stat.S_IMODE(st.st_mode)==row["mode"]
    if row["type"]=="directory":assert stat.S_ISDIR(st.st_mode)
    else:assert fixed(read(path)[1])==fixed(row)
archive_raw,archive_row=read(Path(old["archive"]["path"]))
assert fixed(archive_row)==fixed(old["archive"]) and archive_row["mode"]==old["archive"]["mode"]
request_raw,request_row=read(ROOT/"native-request.json")
assert request_row["git_blob"]=="afc743fa682d94868652e34d977ffaff4ca43130"
request=js(request_raw)
report_raw,report_row=read(ROOT/"native-01/report.json")
assert report_row["git_blob"]=="144f1b653dc336ca3679a4699cf83549e5d41fba"
report=js(report_raw);assert report["status"]=="NATIVE_ARITHMETIC_SEMANTICS_PASS" and len(report["commands"])==2
terminal_raw,terminal_row=read(ROOT/"root-native-terminal.json")
terminal=js(terminal_raw)
assert terminal["chunk_id"]=="a40438" and terminal["exit_code"]==0 and not terminal.get("session_id")
assert js(terminal["output"])==report
expected=read(ROOT/"source/validation/linux-int-sqrt-native-source-8180/expected-stdout.txt")[0]
streams=[]
for index,command in enumerate(report["commands"]):
    label=["gcc-build","native"][index]
    assert command["label"]==label and command["exit_code"]==0 and command["timeout_seconds"]==60
    assert command["argv"]==request[["gcc_argv","native_argv"][index]]
    assert command["cwd"]==str(ROOT) and command["environment"]=={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
    for suffix in ("stdout","stderr"):
        raw,row=read(ROOT/"native-01"/(label+"."+suffix))
        assert fixed(row)==command[suffix]
        assert raw==(expected if label=="native" and suffix=="stdout" else b"")
        streams.append(row)
for closure in [row["cleanup"] for row in report["commands"]]+[report["final_cleanup"]]:
    assert closure["closed"] and closure["signals"]==[] and closure["reaped"]==[]
assert report["result"]==request["expected"]==js(expected)
native,native_row=read(ROOT/"native-01/int-sqrt-native")
obj,obj_row=read(ROOT/"compile-01/int_sqrt.o")
assert fixed(native_row)==report["native"] and fixed(obj_row)==report["object"]==request["object"]
assert native_row["mode"]==0o755
linked_raw,linked_row=read(OUT/"data/linked-review.json")
assert linked_row["git_blob"]=="2cc6b00580cf5a8efc95e9d01edd4a722cd0e31e"
linked=js(linked_raw)
assert linked["status"]=="COMPLETE_LINKED_TEXT_AND_METADATA_PASS" and linked["new_subject_calls"]==0
assert linked["object"]==fixed(obj_row) and linked["native"]==fixed(native_row)
assert linked["whole_HIA_text"]==report["canonical_object"]["text"]
assert linked["complete_metadata"]==report["canonical_object"]["metadata"]
assert linked["exports"]==["int_sqrt"] and linked["external_relocations"]==0 and linked["nonexecutable_stack"]
assert base64.b64decode(read(OUT/"data/int-sqrt-native.b64")[0])==native
assert report["new_hia_compilations"]==0 and report["new_guest_entries"]==0
prior_names={row["name"] for row in old["whole_task_members"]}
complete=[];delta=[];contents={}
for path in [ROOT]+sorted(ROOT.rglob("*")):
    st=path.lstat();assert not path.is_symlink()
    name="task" if path==ROOT else "task/"+str(path.relative_to(ROOT))
    row={"name":name,"source_path":str(path),"mode":stat.S_IMODE(st.st_mode)}
    if stat.S_ISDIR(st.st_mode):row["type"]="directory"
    else:
        raw,file_row=read(path);row.update(type="file",**fixed(file_row))
        if name not in prior_names:contents[name]=raw
    complete.append(row)
    if name not in prior_names:delta.append(row)
assert {row["name"] for row in complete}==prior_names|{row["name"] for row in delta}
assert len([r for r in complete if r["type"]=="file"])==62
assert len(contents)==22 and len(delta)==24
path=OUT/"complete-native-delta.tar.xz"
assert not path.exists()
with tarfile.open(path,"w:xz",format=tarfile.PAX_FORMAT,preset=6) as tf:
    for row in delta:
        ti=tarfile.TarInfo(row["name"]);ti.mode=row["mode"];ti.uid=ti.gid=0;ti.uname=ti.gname="";ti.mtime=0
        if row["type"]=="directory":ti.type=tarfile.DIRTYPE;tf.addfile(ti)
        else:ti.type=tarfile.REGTYPE;ti.size=row["bytes"];tf.addfile(ti,io.BytesIO(contents[row["name"]]))
path.chmod(0o600);raw,delta_row=read(path)
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as tf:
    members=tf.getmembers();assert len(members)==len(delta)
    for info,row in zip(members,delta):
        assert info.name==row["name"] and info.mode==row["mode"] and info.uid==info.gid==info.mtime==0
        if row["type"]=="directory":assert info.isdir()
        else:assert info.isfile() and tf.extractfile(info).read()==contents[row["name"]]
encoded=base64.b64encode(raw).decode();transport=[]
(OUT/"transport").mkdir(mode=0o700)
for i,start in enumerate(range(0,len(encoded),65536),1):
    p=OUT/"transport"/("part-"+str(i).zfill(3)+".b64");write(p,(encoded[start:start+65536]+"\n").encode());transport.append(read(p)[1])
assert base64.b64decode("".join(read(Path(r["path"]))[0].decode().strip() for r in transport))==raw
for row in complete:
    if row["type"]=="file":assert fixed(read(Path(row["source_path"]))[1])==fixed(row)
observed={}
for root in (ROOT,OLD,OUT,qroot):
    for p in root.rglob("*"):
        assert not p.is_symlink()
        if p.is_file():observed[str(p)]=read(p)[1]
for p in pre["six_host_executables_and_two_helpers"]:observed[p]=read(Path(p))[1]
physical=sum(row["bytes"] for row in observed.values())
result={"schema":"heptakernel.int-sqrt-original-native-delta-custody.v1","status":"ORIGINAL_NATIVE_AND_ALL_SAVED_INPUTS_PRESERVED","scope":"Saved input/output bytes only. No HIA compiler, GCC, native or guest was executed by this capture.","original_native_terminal":terminal_row,"original_native_report":report_row,"original_native_plan_review":read(ROOT/"root-native-plan-review.json")[1],"original_native_request":request_row,"original_native_preflight":pre_row,"original_streams":streams,"original_native":native_row,"original_object":obj_row,"actual_result":report["result"],"all_three_owned_child_cleanups_closed_without_signals_or_reaps":True,"linked_byte_review":linked_row,"all114_preflight_inventory_rows_preserved":True,"post_preflight_inventory":post,"original_compile_archive":archive_row,"original_compile_custody":old_row,"all40_original_task_files_and_modes_preserved":True,"original49_qualification_exact_inventory_preserved":True,"whole_current_task_members":complete,"whole_current_task_files":62,"native_delta_members":delta,"native_delta_files":22,"native_delta_archive":delta_row,"transport":{"encoding":"base64-parts-concatenated-in-listed-order","decoded_archive":fixed(delta_row),"parts":transport},"complete_delta_member_bytes_and_modes_read_back":True,"prior40_task_files_and49_qualification_files_rearchived":False,"transport_normalization":"Only transport uid/gid/uname/gname/mtime are normalized. File bytes, relative names, file modes and directory modes are preserved.","historical_unknown_preserved":old["historical_observation"],"physical_inventory_before_capture_receipt":observed,"physical_files_before_capture_receipt":len(observed),"physical_bytes_before_capture_receipt":physical,"observed_tmp_available_bytes":os.statvfs("/tmp").f_bavail*os.statvfs("/tmp").f_frsize,"new_subject_calls":0}
out=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();write(OUT/"post-custody.json",out)
print(json.dumps({"status":result["status"],"report":ident(out),"delta_archive":delta_row,"delta_files":22,"delta_members":24,"parts":transport,"physical_files":len(observed),"physical_bytes":physical,"new_subject_calls":0},sort_keys=True))
