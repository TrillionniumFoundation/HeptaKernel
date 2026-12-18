from pathlib import Path
import base64,hashlib,io,json,lzma,stat,tarfile
CONFIG=json.loads(r'''{"root":"/tmp/heptakernel-reciprocal-native-8180-01","seal_root":"/tmp/heptakernel-reciprocal-native-seal-8180-01","preflight":{"bytes":61082,"sha256":"1da94246debe359e73a9cafc96553d7b89c61c22d9b749a5a4449a811acd4e54","git_blob":"fa3ddb826554fc9e14ee6ca2500652976e1bc02f"},"request":{"bytes":32647,"sha256":"08664c253187cb733727ba2e804257c532fd670d96d129e4308a0250aa42f47b","git_blob":"eb7909da56b4060edcf17a83d437683e0ebcb6f6"},"root_execution":{"bytes":7338,"sha256":"d741b9bdf29a7e12f44816b333879d6ac2c4e3f46c6045beced7fa9f1e85404e","git_blob":"9ece30566c221c191f1f0dc9a2ac2e1b3568f83e"},"native_report":{"bytes":7077,"sha256":"ea3603eafd5904ddc201843daadfd4743e706bf64a96f989ce61602792d99a12","git_blob":"38fa85d019ee6908bbaa507a0a8d343cf5cbf362"},"linked_report":{"bytes":1084,"sha256":"3d17dc2e31fa245f5134de1fec563c0d6cb64cad8fcb9a21e7ff62e08ab454e6","git_blob":"8a9120467c05f13ce105c49a8ceff31978851b25"},"compile_seal_ready":{"bytes":11270,"sha256":"fab8e59a48db1dd548bf337712c8c50543044cd3d7c3ca1d816cedf01c2fe8f6","git_blob":"e52cbeb5c7ff9dfd21e1695473f8d5f6722cff52"},"native_plan_ready":{"bytes":10806,"sha256":"5f9329f33ce84a946c76ccd6ea7f8baaa4bbbaa268ad89cb099331fa9783b16f","git_blob":"a463241c6bdc0dfda1af9030a8c80c957f8909bd"},"expected_task_before_postcheck":[{"path":"actual-review/linked-report.json","mode":384,"bytes":1084,"sha256":"3d17dc2e31fa245f5134de1fec563c0d6cb64cad8fcb9a21e7ff62e08ab454e6","git_blob":"8a9120467c05f13ce105c49a8ceff31978851b25"},{"path":"actual-review/root-native-execution.json","mode":384,"bytes":7338,"sha256":"d741b9bdf29a7e12f44816b333879d6ac2c4e3f46c6045beced7fa9f1e85404e","git_blob":"9ece30566c221c191f1f0dc9a2ac2e1b3568f83e"},{"path":"actual-review/saved-byte-review.json","mode":384,"bytes":51009,"sha256":"0b93afdeb7061a682bca6f2dd047739a79dcf1ebc743068fc03c9b0e8c282252","git_blob":"3cf3f2bb1d143a048d935c7c174a26a22d610c08"},{"bytes":4118,"git_blob":"750c15d15b1e432e769daa438f28c8b85a41402e","mode":384,"path":"inputs/original-generic-linked.js","sha256":"03c87258b14df979aadafc26352c4746756d3b6c2673fce75c9e4852e46b25f8"},{"bytes":8767,"git_blob":"6bfc735bc2b6e6fb11b91905b92117235bff90df","mode":384,"path":"inputs/original-generic-native.py","sha256":"819ae230902b840a74938c944a25c9bcdc9e8a7aa75fbbd5cd45f9f43344523f"},{"bytes":9534,"git_blob":"51b9727c684daca92633cfe83d4480701d101bee","mode":384,"path":"inputs/original-generic-preflight.py","sha256":"46d9b2f7a969f52aff4cf1c4e8baf7bf1f4d71a508ce506697ee81b908281497"},{"bytes":18313,"git_blob":"3a33f41f815cafc1950df46d5d1755093145ecba","mode":384,"path":"inputs/original-owner.py","sha256":"5f999916efa1a710c293dd2a064b3f5b5867a45266ab5b2791d0aa178a69f49d"},{"bytes":3018,"git_blob":"46d7011c79e4c0faeefe104504ba8d272a02b5c6","mode":384,"path":"linked-method-relation.json","sha256":"66772404b558edf96f17b81493ab8ba2d0daeced4f017577e822be7f7772e9d7"},{"bytes":8816,"git_blob":"e0f8a2cd042b09d2f080194cbf46c8fc4b431308","mode":384,"path":"native_once.py","sha256":"a191f0348281196bd3c09999e4f508285c3cbf4036c4059771051fdb05f4d933"},{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","mode":384,"path":"native-01/gcc-build.stderr","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","mode":384,"path":"native-01/gcc-build.stdout","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","mode":384,"path":"native-01/native.stderr","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":435,"git_blob":"117a7cd5caa6f1babff86c662bdbccd1238eb0bd","mode":384,"path":"native-01/native.stdout","sha256":"cd9196de8c24fa28938349f7d3ca2bae1c92e682bfc5cc787b3a9849119dee34"},{"bytes":21712,"git_blob":"0189df90468aee59d5b3fd7fe20c9d343666f50e","mode":493,"path":"native-01/reciprocal-native","sha256":"25a9a6f08ed183bd631a1fe7ace7b3fd160a4c2e29af38ac06fe9c44b82aa210"},{"bytes":7077,"git_blob":"38fa85d019ee6908bbaa507a0a8d343cf5cbf362","mode":420,"path":"native-01/report.json","sha256":"ea3603eafd5904ddc201843daadfd4743e706bf64a96f989ce61602792d99a12"},{"bytes":5323,"git_blob":"cdbaaacbf57acf3c21bd803818252e1119e88e63","mode":384,"path":"native-method-relation.json","sha256":"5567876b373999666c2f2ddda23c9bab8ada5ffbd74ba5891fdf7f73a24f19a3"},{"bytes":61082,"git_blob":"fa3ddb826554fc9e14ee6ca2500652976e1bc02f","mode":384,"path":"native-preflight.json","sha256":"1da94246debe359e73a9cafc96553d7b89c61c22d9b749a5a4449a811acd4e54"},{"bytes":11663,"git_blob":"a3f164ccc57809508042c2f99efeec5218299bf2","mode":384,"path":"native-preflight.py","sha256":"24ed19647de0da8f7a45d7a2f515c14297847d255f42f4aa750499fe914d8a9a"},{"bytes":32647,"git_blob":"eb7909da56b4060edcf17a83d437683e0ebcb6f6","mode":384,"path":"native-request.json","sha256":"08664c253187cb733727ba2e804257c532fd670d96d129e4308a0250aa42f47b"},{"bytes":4214,"git_blob":"566ca3248d116a649bc67821378e65987e5d99fa","mode":384,"path":"verify_linked_reciprocal.js","sha256":"e7ca4aeb54a46b7d9eb362508203ef00cd6bedeac760cf48a6fca163afa90669"}],"budget":134217728}''')
ROOT=Path(CONFIG["root"])
SEAL=Path(CONFIG["seal_root"])
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def fixed(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}
def read(path):
    st=path.lstat()
    assert stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_nlink==1 and st.st_size<=64*1024*1024
    raw=path.read_bytes();after=path.lstat()
    assert (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    return raw,{**identity(raw),"path":str(path),"mode":stat.S_IMODE(st.st_mode)}
def paths(root):
    assert root.resolve(strict=True)==root and not root.is_symlink() and root.is_dir()
    out=set()
    for path in root.rglob("*"):
        st=path.lstat();assert not path.is_symlink()
        if stat.S_ISDIR(st.st_mode):continue
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1
        out.add(str(path))
    return out
def write_new(path,raw):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600)
    actual,row=read(path);assert actual==raw
    return row
assert not SEAL.exists() and not SEAL.is_symlink()
assert not (ROOT/"actual-review/post-inputs.json").exists()
preflight_raw,preflight_row=read(ROOT/"native-preflight.json")
assert identity(preflight_raw)==CONFIG["preflight"] and preflight_row["mode"]==384
preflight=json.loads(preflight_raw)
request_raw,_=read(ROOT/"native-request.json")
assert identity(request_raw)==CONFIG["request"]
request=json.loads(request_raw)
original=dict(preflight["inventory_before_this_receipt"])
original[str(ROOT/"native-preflight.json")]=preflight_row
assert len(original)==137
blobs={};current={}
for path,wanted in original.items():
    raw,row=read(Path(path))
    assert fixed(row)==fixed(wanted) and row["mode"]==wanted["mode"]
    blobs[path]=raw;current[path]=row
for tool in request["host_executables_and_helpers"]:
    assert str(Path(tool["requested"]).resolve(strict=True))==tool["path"]
expected_task={str(ROOT/r["path"]):r for r in CONFIG["expected_task_before_postcheck"]}
assert len(expected_task)==20 and paths(ROOT)==set(expected_task)
for path,wanted in expected_task.items():
    if path in current:row=current[path]
    else:
        raw,row=read(Path(path));blobs[path]=raw;current[path]=row
    assert fixed(row)==fixed(wanted) and row["mode"]==wanted["mode"]
roots={k:Path(v) for k,v in request["charged_roots"].items()}
for label,key in (("original_compile","original_compile_inventory"),("compile_seal","sealed_compile_inventory")):
    assert paths(roots[label])=={str(roots[label]/r["path"]) for r in request[key]}
qpaths={p for p in original if roots["original_qualification"] in Path(p).parents}
assert len(qpaths)==49 and paths(roots["original_qualification"])==qpaths
recovery_parent=Path(request["qualification_recovery"]["receipt_path"]).parent
recovery_paths=qpaths|{r["path"] for r in request["additional_evidence_files"] if recovery_parent in Path(r["path"]).parents}
assert paths(recovery_parent)==recovery_paths
report_raw=blobs[str(ROOT/"native-01/report.json")]
assert identity(report_raw)==CONFIG["native_report"]
report=json.loads(report_raw)
execution_raw=blobs[str(ROOT/"actual-review/root-native-execution.json")]
assert identity(execution_raw)==CONFIG["root_execution"]
execution=json.loads(execution_raw)
assert execution["original_execution"]["exit_code"]==0 and execution["original_execution"]["chunk_id"]=="b12503"
assert json.loads(execution["original_execution"]["output"])==report
assert execution["request"]==request["exact_tool_arguments"]
assert report["status"]=="NATIVE_ARITHMETIC_SEMANTICS_PASS" and len(report["commands"])==2
for row in report["commands"]:
    assert row["exit_code"]==0 and row["cleanup"]["closed"] is True and not row["cleanup"]["signals"] and not row["cleanup"]["reaped"]
    for stream in ("stdout","stderr"):
        assert identity(blobs[str(ROOT/("native-01/"+row["label"]+"."+stream))])==row[stream]
    assert row["stderr"]["bytes"]==0
assert report["commands"][0]["label"]=="gcc-build" and report["commands"][1]["label"]=="native"
assert report["final_cleanup"]["closed"] is True and not report["final_cleanup"]["signals"] and not report["final_cleanup"]["reaped"]
assert identity(blobs[str(ROOT/"native-01/reciprocal-native")])==report["native"]
expected_stdout=blobs[str(roots["original_compile"]/"source/validation/linux-reciprocal-source-8180/expected-native.stdout")]
assert blobs[str(ROOT/"native-01/native.stdout")]==expected_stdout and json.loads(expected_stdout)==report["result"]
linked_raw=blobs[str(ROOT/"actual-review/linked-report.json")]
assert identity(linked_raw)==CONFIG["linked_report"]
linked=json.loads(linked_raw)
assert linked["status"]=="COMPLETE_LINKED_TEXT_AND_METADATA_PASS" and linked["object"]==report["object"] and linked["native"]==report["native"]
assert linked["whole_HIA_text"]==report["canonical_object"]["text"] and linked["complete_metadata"]==report["canonical_object"]["metadata"]
assert linked["external_relocations"]==0 and linked["nonexecutable_stack"] is True
physical_before_post=sum(r["bytes"] for r in current.values())
post={"schema":"heptakernel.reciprocal-native-post-inputs.v1","status":"ALL_CURRENT_INPUT_BYTES_AND_MODES_PRESERVED",
      "original_preflight":CONFIG["preflight"],"original137_inputs":{p:current[p] for p in sorted(original)},
      "original_task20_before_this_receipt":{p:current[p] for p in sorted(expected_task)},
      "all_host_requested_paths_resolve_to_frozen_executables":True,"complete_original_compile_and_seal_pathsets_unchanged":True,
      "recovered_qualification49_and_recovery_container_pathsets_unchanged":True,
      "physical_files_before_this_receipt":len(current),"physical_bytes_before_this_receipt":physical_before_post,
      "scope":"Current recovered qualification scene checked; missing historical workspace scene is not reconstructed or relabelled.",
      "actual_GCC_calls":1,"actual_native_calls":1,"new_subject_calls_in_postcheck":0,"original_report":CONFIG["native_report"],
      "original_terminal":CONFIG["root_execution"],"linked_report":CONFIG["linked_report"],
      "all_three_owner_closures_closed_without_signals_or_reaps":True}
post_raw=(json.dumps(post,indent=2,sort_keys=True)+"\n").encode()
assert len(post_raw)<1024*1024 and physical_before_post+len(post_raw)+4*1024*1024<CONFIG["budget"]
post_row=write_new(ROOT/"actual-review/post-inputs.json",post_raw)
blobs[post_row["path"]]=post_raw;current[post_row["path"]]=post_row
task_files=[]
for path in sorted(paths(ROOT)):
    row=current[path]
    task_files.append({**fixed(row),"path":str(Path(path).relative_to(ROOT)),"mode":row["mode"]})
assert len(task_files)==21
directories=[ROOT]+sorted(p for p in ROOT.rglob("*") if p.is_dir())
members=[]
buffer=io.BytesIO()
with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as tf:
    for path in directories:
        assert not path.is_symlink()
        rel="." if path==ROOT else str(path.relative_to(ROOT))
        info=tf.gettarinfo(str(path),arcname=rel)
        info.mode=stat.S_IMODE(info.mode);info.uid=info.gid=0;info.uname=info.gname="";info.mtime=int(info.mtime)
        assert info.isdir() and info.size==0
        tf.addfile(info)
        members.append({"path":rel,"kind":"directory","mode":info.mode})
    for row in task_files:
        path=ROOT/row["path"];raw=blobs[str(path)]
        info=tf.gettarinfo(str(path),arcname=row["path"])
        info.mode=stat.S_IMODE(info.mode);info.uid=info.gid=0;info.uname=info.gname="";info.mtime=int(info.mtime)
        assert info.isfile() and info.size==len(raw) and info.mode==row["mode"]
        tf.addfile(info,io.BytesIO(raw))
        members.append({**row,"kind":"file"})
tar_raw=buffer.getvalue();assert len(tar_raw)<16*1024*1024
archive=lzma.compress(tar_raw,format=lzma.FORMAT_XZ,check=lzma.CHECK_CRC64,preset=6)
assert lzma.decompress(archive)==tar_raw
with tarfile.open(fileobj=io.BytesIO(archive),mode="r:xz") as tf:
    got=tf.getmembers()
    assert len(got)==len(members) and len({m.name for m in got})==len(got)
    for actual,wanted in zip(got,members):
        assert actual.name==wanted["path"] and actual.mode==wanted["mode"]
        if wanted["kind"]=="directory":assert actual.isdir()
        else:
            assert actual.isfile()
            raw=tf.extractfile(actual).read()
            assert raw==blobs[str(ROOT/wanted["path"])] and identity(raw)==fixed(wanted)
for path,wanted in current.items():
    raw,row=read(Path(path))
    assert fixed(row)==fixed(wanted) and row["mode"]==wanted["mode"] and raw==blobs[path]
assert paths(ROOT)=={str(ROOT/r["path"]) for r in task_files}
encoded=base64.b64encode(archive)+b"\n"
parts=[encoded[i:i+24000] for i in range(0,len(encoded),24000)]
assert b"".join(parts)==encoded and base64.b64decode(encoded,validate=False)==archive
physical=sum(row["bytes"] for row in current.values())
assert physical+len(tar_raw)+len(archive)+2*len(encoded)+1024*1024<CONFIG["budget"]
SEAL.mkdir(mode=0o700)
seal_rows=[]
def save(rel,raw):
    row=write_new(SEAL/rel,raw)
    seal_rows.append({**fixed(row),"path":rel,"mode":row["mode"]})
save("native-scene.tar.xz",archive);save("native-scene.tar.xz.b64",encoded)
for i,part in enumerate(parts,1):save("transport/part-"+str(i).zfill(3)+".b64",part)
manifest={"schema":"heptakernel.reciprocal-native-archive.v1","status":"COMPLETE_NATIVE_SCENE_BYTES_AND_MODES_PASS",
          "root":str(ROOT),"seal_root":str(SEAL),"members":members,"member_count":len(members),"files":len(task_files),"directories":len(directories),
          "archive":identity(archive),"uncompressed_tar":identity(tar_raw),"uncompressed_tar_materialized_on_disk":False,
          "complete_base64":identity(encoded),"parts":[row for row in seal_rows if row["path"].startswith("transport/")],
          "original_post_input_report":fixed(post_row),"original_native_report":CONFIG["native_report"],"original_native_execution":CONFIG["root_execution"],
          "linked_report":CONFIG["linked_report"],"original_compile_seal_ready":CONFIG["compile_seal_ready"],"native_plan_ready":CONFIG["native_plan_ready"],
          "archive_all_member_bytes_and_modes_equal":True,"all_original137_input_bytes_and_modes_preserved":True,
          "all_original_subject_outputs_and_streams_preserved":True,"actual_GCC_calls":1,"actual_native_calls":1,
          "new_compiler_calls":0,"new_GCC_calls":0,"new_native_calls":0,"new_guest_calls":0,
          "scope":"Archive contains the entire native task and review receipts. Earlier complete48 compile archive and exact49 qualification copies are referenced and rechecked, not duplicated."}
manifest_raw=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode();save("archive-manifest.json",manifest_raw)
report={"schema":"heptakernel.reciprocal-native-seal-result.v1","status":"NATIVE_SCENE_SEAL_AND_POST_INPUT_PASS","task_files":len(task_files),"archive_members":len(members),
        "original_inputs_rechecked":len(original),"post_input_report":fixed(post_row),"archive":identity(archive),"manifest":identity(manifest_raw),
        "physical_inputs_and_task_bytes":physical,"seal_bytes_before_this_report":sum(r["bytes"] for r in seal_rows),
        "logical_tar_bytes":len(tar_raw),"report_allowance":65536,"maximum":CONFIG["budget"],"new_subject_calls":0}
report_raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode();assert len(report_raw)<65536
assert physical+sum(r["bytes"] for r in seal_rows)+len(tar_raw)+65536<CONFIG["budget"]
save("seal-report.json",report_raw)
summary={"status":report["status"],"seal_root":str(SEAL),"original_inputs_rechecked":len(original),"task_files":len(task_files),"archive_members":len(members),
         "post_input_report":fixed(post_row),"archive":identity(archive),"archive_manifest":identity(manifest_raw),"seal_report":identity(report_raw),"seal_inventory":seal_rows,
         "complete_physical_bytes":physical+sum(r["bytes"] for r in seal_rows),"including_logical_tar":physical+sum(r["bytes"] for r in seal_rows)+len(tar_raw),
         "maximum":CONFIG["budget"],"new_subject_calls":0}
print(json.dumps(summary,sort_keys=True))
