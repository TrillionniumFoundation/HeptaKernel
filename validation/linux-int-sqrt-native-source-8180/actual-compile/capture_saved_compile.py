from pathlib import Path
import base64,hashlib,io,json,lzma,os,stat,struct,tarfile
ROOT=Path("/tmp/heptakernel-int-sqrt-8180-recovered-01")
SEAL=Path("/tmp/heptakernel-int-sqrt-8180-recovered-seal-01")
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
    a=path.lstat()
    assert stat.S_ISREG(a.st_mode) and not path.is_symlink() and a.st_nlink==1 and a.st_size<=64*1024*1024
    raw=path.read_bytes();b=path.lstat()
    assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
    return raw,{"path":str(path),"mode":stat.S_IMODE(a.st_mode),**ident(raw)}
def fixed(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}
def write(path,raw):
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600);assert read(path)[0]==raw
def js(raw):return json.loads(raw)
assert ROOT.resolve(strict=True)==ROOT and not ROOT.is_symlink()
assert not (ROOT/"native-01").exists()
pre_raw,pre_row=read(ROOT/"preflight.json")
assert pre_row["git_blob"]=="2f7c8ba81c48247856158d5b12b4d291c4c8c18e"
pre=js(pre_raw)
post={}
for category in ("complete_local_inputs","complete_current_task_inventory_before_this_receipt","complete_original_qualification","host_executables"):
    post[category]=[]
    for old in pre[category]:
        raw,row=read(Path(old["path"]))
        assert fixed(row)==fixed(old) and row["mode"]==old["mode"]
        post[category].append(row)
qroot=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
actual_qualification=set()
for p in qroot.rglob("*"):
    assert not p.is_symlink()
    if p.is_file():actual_qualification.add(str(p))
assert actual_qualification=={x["path"] for x in post["complete_original_qualification"]}
report_raw,report_row=read(ROOT/"compile-01/report.json")
report=js(report_raw)
assert report_row["git_blob"]=="6b1c3e7bf57817010f588cc39e9cdbbac8131c7b"
obj,obj_row=read(ROOT/"compile-01/int_sqrt.o")
assert fixed(obj_row)==report["object"] and obj_row["git_blob"]=="8ec8aff57f384a1ec1a1a0d59538f5195eb228e7"
assert len(report["commands"])==2 and report["status"]=="DOUBLE_COMPILE_IDENTICAL"
streams=[]
for i,command in enumerate(report["commands"],1):
    out,outrow=read(ROOT/("compile-01/compile-"+str(i)+".stdout"))
    err,errrow=read(ROOT/("compile-01/compile-"+str(i)+".stderr"))
    assert command["exit_code"]==0 and out==obj and err==b""
    assert ident(out)==command["stdout"] and ident(err)==command["stderr"]
    streams.extend([outrow,errrow])
compiler,compiler_row=read(ROOT/"compile-01/compiler")
assert fixed(compiler_row)==report["compiler"] and compiler_row["mode"]==0o500
canonical_raw,canonical_row=read(ROOT/"object-review/report.json")
canonical=js(canonical_raw)
assert canonical_row["git_blob"]=="db2339d975325bf008dcbac7d3d38fcdf132e68a"
assert canonical["original_report"]==fixed(report_row) and canonical["original_object"]==fixed(obj_row)
for name,expected_chunk in [("root-compile-terminal.json","a3e39d"),("root-object-reader-terminal.json","32538e")]:
    raw,row=read(ROOT/name);receipt=js(raw)
    assert receipt["chunk_id"]==expected_chunk and receipt["exit_code"]==0 and not receipt.get("session_id")
    payload=js(receipt["output"])
    if expected_chunk=="a3e39d":assert payload==report
    else:assert payload["report"]==fixed(canonical_row) and payload["object"]==fixed(obj_row) and payload["new_subject_calls"]==0
ob64,ob64_row=read(ROOT/"object-review/int_sqrt.o.b64")
assert base64.b64decode(ob64,validate=False)==obj
eh=struct.unpack_from("<16sHHIQQQIHHHHHH",obj)
shoff,shsize,shnum,shstr=eh[6],eh[11],eh[12],eh[13]
assert shsize==64 and shnum>0
sections=[struct.unpack_from("<IIQQQQIIQQ",obj,shoff+i*64) for i in range(shnum)]
stringtable=obj[sections[shstr][4]:sections[shstr][4]+sections[shstr][5]]
parts={}
for s in sections:
    end=stringtable.index(0,s[0]);name=stringtable[s[0]:end].decode("ascii")
    if name in (".text",".hia.abi"):parts[name]=obj[s[4]:s[4]+s[5]]
assert set(parts)=={".text",".hia.abi"}
for name,b64,record in [(".text","text.b64","text"),(".hia.abi","metadata.b64","metadata")]:
    raw,row=read(ROOT/"object-review"/b64)
    assert base64.b64decode(raw)==parts[name]
    assert ident(parts[name])==canonical["canonical"][record]
pred=bytes.fromhex(read(ROOT/"source/validation/linux-int-sqrt-source-8180/expected-metadata.hex")[0].decode())
assert pred==parts[".hia.abi"] and len(pred)==352 and len(parts[".text"])==1766
members=[];contents={}
paths=[ROOT]+sorted(ROOT.rglob("*"))
for path in paths:
    relative="task" if path==ROOT else "task/"+str(path.relative_to(ROOT))
    st=path.lstat()
    assert not path.is_symlink()
    row={"name":relative,"source_path":str(path),"mode":stat.S_IMODE(st.st_mode)}
    if stat.S_ISDIR(st.st_mode):row["type"]="directory"
    else:
        raw,file_row=read(path);contents[relative]=raw
        row.update(type="file",**fixed(file_row))
    members.append(row)
assert len(contents)>0
archive=SEAL/"complete-original-task.tar.xz"
assert not archive.exists() and not (SEAL/"transport").exists()
with tarfile.open(archive,"w:xz",format=tarfile.PAX_FORMAT,preset=6) as tf:
    for row in members:
        ti=tarfile.TarInfo(row["name"]);ti.mode=row["mode"];ti.uid=ti.gid=0;ti.uname=ti.gname="";ti.mtime=0
        if row["type"]=="directory":ti.type=tarfile.DIRTYPE;tf.addfile(ti)
        else:ti.type=tarfile.REGTYPE;ti.size=row["bytes"];tf.addfile(ti,io.BytesIO(contents[row["name"]]))
archive.chmod(0o600)
archive_raw,archive_row=read(archive)
with tarfile.open(fileobj=io.BytesIO(archive_raw),mode="r:xz") as tf:
    saved=tf.getmembers();assert len(saved)==len(members)
    for info,row in zip(saved,members):
        assert info.name==row["name"] and info.mode==row["mode"] and info.uid==0 and info.gid==0 and info.mtime==0
        if row["type"]=="directory":assert info.isdir()
        else:assert info.isfile() and tf.extractfile(info).read()==contents[row["name"]]
(SEAL/"transport").mkdir(mode=0o700)
encoded=base64.b64encode(archive_raw).decode("ascii")
transport=[]
for index,start in enumerate(range(0,len(encoded),65536),1):
    path=SEAL/"transport"/("part-"+str(index).zfill(3)+".b64")
    write(path,(encoded[start:start+65536]+"\n").encode("ascii"))
    transport.append(read(path)[1])
assert base64.b64decode("".join(read(Path(row["path"]))[0].decode().strip() for row in transport))==archive_raw
for row in members:
    if row["type"]=="file":assert read(Path(row["source_path"]))[0]==contents[row["name"]]
result={"schema":"heptakernel.int-sqrt-recovered-original-compile-custody.v1","status":"SAVED_ORIGINAL_DOUBLE_COMPILE_AND_COMPLETE_BYTES_PASS","scope":"Only saved bytes were read, hashed and archived; no compiler, GCC, native or guest was executed. ROOT owns the two original compiler calls and original canonical reader.","old_preflight_unknown_preserved":True,"historical_observation":read(ROOT/"history/preflight-dispatch-observation.json")[1],"original_preflight":pre_row,"post_input_categories":post,"all_fixed_input_bytes_and_modes_unchanged":True,"qualification_exact_inventory_preserved":True,"original_compile_report":report_row,"original_canonical_report":canonical_row,"original_object":obj_row,"original_compiler_copy":compiler_row,"original_streams":streams,"whole_text":ident(parts[".text"]),"complete_metadata":ident(parts[".hia.abi"]),"predicted_metadata_equal":True,"task_files":len(contents),"task_members":len(members),"whole_task_members":members,"archive":archive_row,"archive_complete_member_readback":True,"archive_normalization":"Only transport uid/gid/uname/gname/mtime are normalized. Original file content, relative names, directory and file modes are preserved. Original sources are never changed.","transport":{"encoding":"base64-parts-concatenated-in-listed-order","decoded_archive":fixed(archive_row),"parts":transport},"new_subject_calls":0,"native_output_absent":True}
result_raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
write(SEAL/"post-custody.json",result_raw)
print(json.dumps({"status":result["status"],"post_custody":ident(result_raw),"archive":archive_row,"parts":transport,"task_files":len(contents),"task_members":len(members),"new_subject_calls":0},sort_keys=True))

