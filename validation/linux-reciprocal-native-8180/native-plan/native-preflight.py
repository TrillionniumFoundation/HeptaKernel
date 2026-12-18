from pathlib import Path
import ast,hashlib,json,stat,struct,sys
ROOT=Path("/tmp/heptakernel-reciprocal-native-8180-01")
COMPILE_ROOT=Path("/tmp/heptakernel-reciprocal-8180-01")
REQUEST={"bytes":32647,"sha256":"08664c253187cb733727ba2e804257c532fd670d96d129e4308a0250aa42f47b","git_blob":"eb7909da56b4060edcf17a83d437683e0ebcb6f6"}
MAX_FILE=64*1024*1024
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
    st=path.lstat()
    assert stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_nlink==1
    assert st.st_size<=MAX_FILE
    raw=path.read_bytes()
    after=path.lstat()
    assert (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    return raw,{**identity(raw),"mode":stat.S_IMODE(st.st_mode),"path":str(path)}
def fixed(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}
def inventory(root):
    assert root.resolve(strict=True)==root and not root.is_symlink() and root.is_dir()
    rows={}
    for path in sorted(root.rglob("*")):
        st=path.lstat();assert not path.is_symlink()
        if stat.S_ISDIR(st.st_mode):continue
        raw,row=read(path);rows[str(path)]=row
    return rows
def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
    request_raw,request_row=read(ROOT/"native-request.json")
    assert identity(request_raw)==REQUEST
    req=json.loads(request_raw)
    assert not (ROOT/"native-01").exists() and not (ROOT/"native-01").is_symlink()
    assert not (ROOT/"native-preflight.json").exists()
    bindings={}
    for name,path in [("harness",COMPILE_ROOT/"source/tests/linux_reciprocal_native.c"),("reference",COMPILE_ROOT/"source/tests/linux_reciprocal_reference.h"),("expected_stdout",COMPILE_ROOT/"source/validation/linux-reciprocal-source-8180/expected-native.stdout"),("object",COMPILE_ROOT/"compile-01/reciprocal.o"),("method",ROOT/"native_once.py")]:
        raw,row=read(path);assert fixed(row)==req[name];bindings[name]=row
    report_raw,report_row=read(COMPILE_ROOT/"compile-01/report.json")
    assert identity(report_raw)==req["original_compile_report"]
    report=json.loads(report_raw);assert report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2
    obj_raw=read(COMPILE_ROOT/"compile-01/reciprocal.o")[0]
    assert identity(obj_raw)==report["object"]
    for index,command in enumerate(report["commands"],1):
        out=read(COMPILE_ROOT/("compile-01/compile-"+str(index)+".stdout"))[0]
        err=read(COMPILE_ROOT/("compile-01/compile-"+str(index)+".stderr"))[0]
        assert command["exit_code"]==0 and out==obj_raw and err==b""
        assert identity(out)==command["stdout"] and identity(err)==command["stderr"]
    tools={}
    for expected in req["host_executables_and_helpers"]:
        path=Path(expected["requested"]).resolve(strict=True)
        assert str(path)==expected["path"]
        raw,row=read(path);assert fixed(row)==fixed(expected) and row["mode"]==expected["mode"]
        tools[str(path)]=row
    assert len(tools)==8
    helper_path=COMPILE_ROOT/"inputs/original-frame.py"
    helper_raw=read(helper_path)[0]
    assert identity(helper_raw)["git_blob"]=="9db079c9cea596c818119c425f3d9ce5ee15a585"
    tree=ast.parse(helper_raw,filename=str(helper_path))
    names={"need","identity","canonical_object"}
    selected=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
    assert {node.name for node in selected}==names and len(selected)==3
    ns={"struct":struct,"hashlib":hashlib,"ELF_HEADER":struct.Struct("<16sHHIQQQIHHHHHH"),"SECTION":struct.Struct("<IIQQQQIIQQ"),"SYMBOL":struct.Struct("<IBBHQQ")}
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(helper_path),"exec"),ns)
    exports=["native_linux_reciprocal_value_packed","native_linux_reciprocal_divide_packed"]
    metadata={"source_export_order":exports,"source_import_order":[],"imports":{},"exports":{
        exports[0]:{"parameters":[3],"result":1,"effects":8,"call_sites":0},
        exports[1]:{"parameters":[3,1],"result":3,"effects":8,"call_sites":0}}}
    profile={"section":".hia.abi","magic":"HIALVW01","records":2,"external_calls":0,"contract":1}
    canonical=ns["canonical_object"](obj_raw,metadata,profile)
    assert canonical==req["expected_canonical"]
    ast.parse(read(ROOT/"native_once.py")[0],filename=str(ROOT/"native_once.py"))
    roots={name:Path(path) for name,path in req["charged_roots"].items()}
    for a in roots.values():
        for b in roots.values():
            assert a==b or (a not in b.parents and b not in a.parents)
    rows=dict(tools)
    inventories={}
    for label,root in roots.items():
        inventories[label]=inventory(root)
        for path,row in inventories[label].items():
            if path in rows:assert rows[path]==row
            rows[path]=row
    assert roots["task"]==ROOT and roots["original_compile"]==COMPILE_ROOT
    for label,key,count in (("original_compile","original_compile_inventory",48),("compile_seal","sealed_compile_inventory",13)):
        wanted={str(roots[label]/item["path"]):item for item in req[key]}
        assert len(wanted)==len(req[key])==count and set(inventories[label])==set(wanted)
        for path,expected in wanted.items():
            assert fixed(rows[path])==fixed(expected) and rows[path]["mode"]==expected["mode"]
    reference_raw,_=read(COMPILE_ROOT/"inputs/original49-reference.json")
    assert identity(reference_raw)==req["original49_reference"]
    original49=json.loads(reference_raw)
    recovery_raw,recovery_row=read(Path(req["qualification_recovery"]["receipt_path"]))
    assert identity(recovery_raw)==req["qualification_recovery"]["receipt"]
    recovery=json.loads(recovery_raw)
    assert recovery["schema"]=="heptakernel.qualification-recovered-new-scene.v1" and recovery["status"]=="PASS"
    assert recovery["reference"]==req["original49_reference"]
    assert str(roots["original_qualification"])==req["qualification_recovery"]["root"]==recovery["new_root"]
    assert recovery["old_scene"]["root"]==req["qualification_recovery"]["historical_root"]==original49["root"]
    assert recovery["old_scene"]["exists"] is False and recovery["old_scene"]["workspace_exists"] is False
    assert str(roots["original_qualification"])!=original49["root"]
    assert all(recovery[key]==0 for key in ("compiler_calls","GCC_calls","native_calls","guest_calls","historical_files_executed"))
    recovered49={item["path"]:item for item in recovery["selected49"]}
    original_by_path={item["path"]:item for item in original49["files"]}
    assert len(recovered49)==49 and set(recovered49)==set(original_by_path)
    for path,item in recovered49.items():
        assert fixed(item)==fixed(original_by_path[path]) and item["mode"]==original_by_path[path]["mode"]
    qualification=inventories["original_qualification"]
    recovery_parent=Path(req["qualification_recovery"]["receipt_path"]).parent
    recovery_paths=set()
    for path in recovery_parent.rglob("*"):
        st=path.lstat();assert not path.is_symlink()
        if stat.S_ISDIR(st.st_mode):continue
        assert stat.S_ISREG(st.st_mode)
        recovery_paths.add(str(path))
    expected_recovery_paths=set(qualification)|{item["path"] for item in req["additional_evidence_files"] if recovery_parent in Path(item["path"]).parents}
    assert recovery_paths==expected_recovery_paths
    wanted49={str(roots["original_qualification"]/item["path"]):item for item in original49["files"]}
    assert len(wanted49)==49 and set(qualification)==set(wanted49)
    assert sum(row["bytes"] for row in qualification.values())==original49["bytes"]==9995714
    for path,wanted in wanted49.items():
        assert fixed(qualification[path])==fixed(wanted) and qualification[path]["mode"]==wanted["mode"]
    plan_wanted={str(ROOT/item["path"]):item for item in req["native_plan_files"]}
    assert len(plan_wanted)==len(req["native_plan_files"])
    assert set(inventories["task"])==set(plan_wanted)|{str(ROOT/"native-request.json"),str(ROOT/"native-preflight.py")}
    for path,wanted in plan_wanted.items():
        assert fixed(rows[path])==fixed(wanted) and rows[path]["mode"]==wanted["mode"]
    assert rows[str(ROOT/"native-request.json")]["mode"]==384 and rows[str(ROOT/"native-preflight.py")]["mode"]==384
    for expected in req["additional_evidence_files"]:
        path=Path(expected["path"])
        assert path.resolve(strict=True)==path
        raw,row=read(path)
        assert fixed(row)==fixed(expected) and row["mode"]==expected["mode"]
        if str(path) in rows:assert rows[str(path)]==row
        rows[str(path)]=row
    physical=sum(x["bytes"] for x in rows.values())
    reserved=req["output_reserve_bytes"]
    assert reserved==60*1024*1024 and req["whole_physical_budget_bytes"]==128*1024*1024
    assert physical+reserved+1024*1024<req["whole_physical_budget_bytes"]
    result={"schema":"heptakernel.reciprocal-native-preflight.v1","status":"READONLY_PREFLIGHT_AND_CANONICAL_OBJECT_PASS",
        "request":request_row,"bindings":bindings,"original_compile_report":report_row,"all_two_original_compile_outputs_and_errors_checked":True,
        "all48_original_compile_bytes_and_modes_checked":True,"all13_original_seal_files_checked":True,
        "all49_recovered_qualification_bytes_and_modes_checked":True,"all_native_plan_files_checked":True,
        "qualification_recovery_receipt":recovery_row,"qualification_old_scene":recovery["old_scene"],
        "qualification_scope":"Exact49 original bytes checked in the new recovered directory; original workspace scene continuity is not claimed.",
        "all_recovery_container_files_accounted":True,
        "preflight_source_identity_admission":"Exact source pin is supplied by ROOT's reviewed invocation; this receipt records its whole bytes without a self-referential request hash.",
        "canonical_object":canonical,"metadata":metadata,"profile":profile,"six_host_executables_and_two_helpers":tools,
        "charged_roots":req["charged_roots"],"inventory_before_this_receipt":rows,"physical_files":len(rows),"physical_bytes":physical,
        "reserved_output_bytes":reserved,"preflight_receipt_allowance_bytes":1024*1024,"total_with_reserves":physical+reserved+1024*1024,
        "maximum":req["whole_physical_budget_bytes"],"fresh_native_output_absent":True,"subject_calls":0,
        "candidate_native_method_executed":False,"only_invoked_saved_object_data_function":"original canonical_object",
        "budget_scope":"Whole known physical paths and a conservative fixed-work allowance, not a realtime disk quota. Complete retained compile archives, all exact49 recovered copies, and all extant recovery transport/receipt files are included.",
        "host_sdk_scope":"Six tool executables and two helpers pinned; shared host libraries/SDK are not claimed hermetic."}
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();assert len(raw)<1024*1024
    with (ROOT/"native-preflight.json").open("xb") as f:f.write(raw)
    (ROOT/"native-preflight.json").chmod(0o600)
    assert read(ROOT/"native-preflight.json")[0]==raw
    assert not (ROOT/"native-01").exists()
    print(json.dumps({"status":result["status"],"report":identity(raw),"physical_after_receipt":physical+len(raw),"total_with_output_reserve":physical+len(raw)+reserved,"maximum":result["maximum"],"object":identity(obj_raw),"canonical":canonical,"subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
