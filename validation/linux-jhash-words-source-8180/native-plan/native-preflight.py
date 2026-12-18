from pathlib import Path
import ast,hashlib,json,stat,struct,sys
ROOT=Path("/tmp/heptakernel-jhash-words-native-8180-01")
COMPILE_ROOT=Path("/tmp/heptakernel-jhash-words-8180-01")
REQUEST={"bytes":43221,"sha256":"af59ded475b5f9e67bc495b5a3f50aa48345936640f4ac2dff1ab7640ff9f908","git_blob":"68fc176f7329ee59bab750d9f7c03148ca05aa7e"}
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
    for name,path in [("harness",ROOT/"source/tests/linux_jhash_words_native.c"),("reference",ROOT/"source/tests/linux_jhash_words_reference.h"),("included_reference",ROOT/"source/tests/linux_jhash2_reference.h"),("expected_stdout",ROOT/"source/validation/linux-jhash-words-source-8180/fixture/expected-native.stdout"),("object",COMPILE_ROOT/"compile-01/jhash-words.o"),("method",ROOT/"native_once.py")]:
        raw,row=read(path);assert fixed(row)==req[name];bindings[name]=row
    report_raw,report_row=read(COMPILE_ROOT/"compile-01/report.json")
    assert identity(report_raw)==req["original_compile_report"]
    report=json.loads(report_raw);assert report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2
    obj_raw=read(COMPILE_ROOT/"compile-01/jhash-words.o")[0]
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
    exports=["native_linux_jhash_3words","native_linux_jhash_2words","native_linux_jhash_1word"]
    metadata={"source_export_order":exports,"source_import_order":[],"imports":{},"exports":{name:{"parameters":[3]*(4-index),"result":3,"effects":8,"call_sites":0} for index,name in enumerate(exports)}}
    profile={"section":".hia.abi","magic":"HIALVW01","records":3,"external_calls":0,"contract":1}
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
    for label,key,count in (("original_compile","original_compile_inventory",42),("compile_seal","sealed_compile_inventory",5),("qualification_recovery","qualification_recovery_inventory",59)):
        wanted={str(roots[label]/item["path"]):item for item in req[key]}
        assert len(wanted)==len(req[key])==count and set(inventories[label])==set(wanted)
        for path,expected in wanted.items():
            assert fixed(rows[path])==fixed(expected) and rows[path]["mode"]==expected["mode"]
    reference_raw,_=read(COMPILE_ROOT/"inputs/original49-reference.json")
    assert identity(reference_raw)==req["original49_reference"]
    original49=json.loads(reference_raw)
    assert original49["root"]==req["original49_historical_root"]
    qualification_root=Path(req["qualification_directory"])
    assert qualification_root==roots["qualification_recovery"]/"original49"
    assert qualification_root.resolve(strict=True)==qualification_root and not qualification_root.is_symlink()
    qualification=inventory(qualification_root)
    wanted49={str(qualification_root/item["path"]):item for item in original49["files"]}
    assert len(wanted49)==49 and set(qualification)==set(wanted49)
    assert sum(row["bytes"] for row in qualification.values())==original49["bytes"]==9995714
    for path,wanted in wanted49.items():
        assert fixed(qualification[path])==fixed(wanted) and qualification[path]["mode"]==wanted["mode"]
        assert qualification[path]==inventories["qualification_recovery"][path]
    recovery_expected=req["qualification_recovery_report"]
    assert Path(recovery_expected["path"])==roots["qualification_recovery"]/"recovery-report.json"
    recovery_raw,recovery_row=read(Path(recovery_expected["path"]))
    assert fixed(recovery_row)==fixed(recovery_expected) and recovery_row["mode"]==recovery_expected["mode"]
    assert recovery_row==inventories["qualification_recovery"][recovery_row["path"]]
    recovery=json.loads(recovery_raw)
    assert recovery["status"]=="PASS" and recovery["new_root"]==str(qualification_root)
    assert recovery["reference"]==req["original49_reference"]
    assert len(recovery["all77_original_members"])==77 and recovery["selected49"]==original49["files"]
    assert all(recovery[name]==0 for name in ("compiler_calls","GCC_calls","native_calls","guest_calls","historical_files_executed"))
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
    result={"schema":"heptakernel.jhash-words-native-preflight.v1","status":"READONLY_PREFLIGHT_AND_CANONICAL_OBJECT_PASS",
        "request":request_row,"bindings":bindings,"original_compile_report":report_row,"all_two_original_compile_outputs_and_errors_checked":True,
        "all42_original_compile_bytes_and_modes_checked":True,"all5_retained_canonical_files_checked":True,
        "all59_qualification_recovery_files_checked":True,"all49_recovered_data_copy_bytes_and_modes_checked":True,"all_native_plan_files_checked":True,
        "qualification_recovery_report":recovery_row,"historical_qualification_root":original49["root"],
        "current_qualification_directory":str(qualification_root),"original_path_continuity_claimed":False,
        "preflight_source_identity_admission":"Exact source pin is supplied by ROOT's reviewed invocation; this receipt records its whole bytes without a self-referential request hash.",
        "canonical_object":canonical,"metadata":metadata,"profile":profile,"six_host_executables_and_two_helpers":tools,
        "charged_roots":req["charged_roots"],"inventory_before_this_receipt":rows,"physical_files":len(rows),"physical_bytes":physical,
        "reserved_output_bytes":reserved,"preflight_receipt_allowance_bytes":1024*1024,"total_with_reserves":physical+reserved+1024*1024,
        "maximum":req["whole_physical_budget_bytes"],"fresh_native_output_absent":True,"subject_calls":0,
        "candidate_native_method_executed":False,"only_invoked_saved_object_data_function":"original canonical_object",
        "budget_scope":"Whole known physical paths and a conservative fixed-work allowance, not a realtime disk quota. The complete original compile and current five-file canonical root, all current recovery transports and all 49 recovered data copies are included. The fixed-word compile archive is pending separately; the historical workspace is not represented as present.",
        "host_sdk_scope":"Six tool executables and two helpers pinned; shared host libraries/SDK are not claimed hermetic."}
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();assert len(raw)<1024*1024
    with (ROOT/"native-preflight.json").open("xb") as f:f.write(raw)
    (ROOT/"native-preflight.json").chmod(0o600)
    assert read(ROOT/"native-preflight.json")[0]==raw
    assert not (ROOT/"native-01").exists()
    print(json.dumps({"status":result["status"],"report":identity(raw),"physical_after_receipt":physical+len(raw),"total_with_output_reserve":physical+len(raw)+reserved,"maximum":result["maximum"],"object":identity(obj_raw),"canonical":canonical,"subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
