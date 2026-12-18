from pathlib import Path
import ast,hashlib,json,stat,struct,sys
ROOT=Path("/tmp/heptakernel-gcd-8180-recovered-01")
REQUEST={"bytes":9521,"sha256":"09785cd09263d6c32f13ccb36ab40044e3f8ca6f3d806c0cb0660c2b48a4c572","git_blob":"e77221149398f6c2233156942a20e85603fb9986"}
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
    restored_raw,restored_row=read(ROOT/"data-restoration.json")
    assert identity(restored_raw)==req["restored_data_receipt"]
    restored=json.loads(restored_raw)
    assert restored["schema"]=="heptakernel.gcd-recovered-data-receipt.v1" and restored["status"]=="RESTORED_DATA_IDENTITIES_PASS_NO_SUBJECT"
    assert restored["root"]==str(ROOT) and restored["restored_data_file_count"]==req["restored_data_file_count"]==35
    assert restored["historical_original_archive_status"]=="NOT_COMPLETED"
    assert all(restored[key]==0 for key in ("new_HIA_compiler_calls","new_GCC_calls","new_native_entries","new_guest_entries"))
    recovery_raw,recovery_row=read(ROOT/"restore-data-inputs.json")
    assert identity(recovery_raw)==req["restored_data_inputs"]
    recovery=json.loads(recovery_raw)
    expected_recovered={str(ROOT/row["path"]):{**fixed(row),"mode":row["mode"]} for row in recovery["files"]+recovery["derived_files"]}
    assert len(expected_recovered)==35
    assert {path:{**fixed(row),"mode":row["mode"]} for path,row in restored["restored_files"].items()}==expected_recovered
    recovered_rows={}
    for path,expected in expected_recovered.items():
        p=Path(path)
        assert p.is_relative_to(ROOT)
        raw,row=read(p)
        assert fixed(row)==fixed(expected) and row["mode"]==expected["mode"]
        recovered_rows[path]=row
    qualification_raw,qualification_row=read(ROOT/"qualification49.json")
    assert identity(qualification_raw)==req["qualification49_inputs"]
    qualification=json.loads(qualification_raw)
    qroot=Path(qualification["qualification_root"])
    assert str(qroot)==req["charged_roots"]["original_qualification"]
    qualification_rows=inventory(qroot)
    actual49={str(Path(path).relative_to(qroot)):{**fixed(row),"mode":row["mode"]} for path,row in qualification_rows.items()}
    assert actual49==qualification["files"] and len(actual49)==req["shared_qualification_file_count"]==49
    assert req["charged_roots"]=={"task":str(ROOT),"original_qualification":str(qroot)}
    bindings={}
    for name,path in [("harness","source/tests/linux_gcd_native.c"),("reference","source/tests/linux_gcd_reference.h"),("expected_stdout","source/validation/linux-gcd-native-source-8180/expected-stdout.txt"),("object","compile-01/gcd.o"),("method","native_once.py")]:
        raw,row=read(ROOT/path);assert fixed(row)==req[name];bindings[name]=row
    report_raw,report_row=read(ROOT/"compile-01/report.json")
    assert identity(report_raw)==req["original_compile_report"]
    report=json.loads(report_raw);assert report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2
    obj_raw=read(ROOT/"compile-01/gcd.o")[0]
    assert identity(obj_raw)==report["object"]
    for index,command in enumerate(report["commands"],1):
        out=read(ROOT/("compile-01/compile-"+str(index)+".stdout"))[0]
        err=read(ROOT/("compile-01/compile-"+str(index)+".stderr"))[0]
        assert command["exit_code"]==0 and out==obj_raw and err==b""
        assert identity(out)==command["stdout"] and identity(err)==command["stderr"]
    tools={}
    for expected in req["host_executables_and_helpers"]:
        path=Path(expected["requested"]).resolve(strict=True)
        assert str(path)==expected["path"]
        raw,row=read(path);assert fixed(row)==fixed(expected) and row["mode"]==expected["mode"]
        tools[str(path)]=row
    assert len(tools)==8
    helper_path=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01/checkout/validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py")
    helper_raw=read(helper_path)[0]
    assert identity(helper_raw)["git_blob"]=="9db079c9cea596c818119c425f3d9ce5ee15a585"
    tree=ast.parse(helper_raw,filename=str(helper_path))
    names={"need","identity","canonical_object"}
    selected=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
    assert {node.name for node in selected}==names and len(selected)==3
    ns={"struct":struct,"hashlib":hashlib,"ELF_HEADER":struct.Struct("<16sHHIQQQIHHHHHH"),"SECTION":struct.Struct("<IIQQQQIIQQ"),"SYMBOL":struct.Struct("<IBBHQQ")}
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(helper_path),"exec"),ns)
    exports=["gcd"]
    metadata={"source_export_order":exports,"source_import_order":[],"imports":{},"exports":{name:{"parameters":[1,1],"result":1,"effects":8,"call_sites":0} for name in exports}}
    profile={"section":".hia.abi","magic":"HIALVW01","records":1,"external_calls":0,"contract":1}
    canonical=ns["canonical_object"](obj_raw,metadata,profile)
    ast.parse(read(ROOT/"native_once.py")[0],filename=str(ROOT/"native_once.py"))
    roots={name:Path(path) for name,path in req["charged_roots"].items()}
    for a in roots.values():
        for b in roots.values():
            assert a==b or (a not in b.parents and b not in a.parents)
    rows=dict(tools)
    for root in roots.values():
        for path,row in inventory(root).items():
            if path in rows:assert rows[path]==row
            rows[path]=row
    physical=sum(x["bytes"] for x in rows.values())
    reserved=req["output_reserve_bytes"]
    assert reserved==60*1024*1024 and req["whole_physical_budget_bytes"]==128*1024*1024
    assert physical+reserved+1024*1024<req["whole_physical_budget_bytes"]
    result={"schema":"heptakernel.gcd-recovered-native-preflight.v1","status":"READONLY_PREFLIGHT_AND_CANONICAL_OBJECT_PASS",
        "request":request_row,"bindings":bindings,"original_compile_report":report_row,"all_two_original_compile_outputs_and_errors_checked":True,
        "canonical_object":canonical,"metadata":metadata,"profile":profile,"six_host_executables_and_two_helpers":tools,
        "recovered_data_receipt":restored_row,"recovery_inputs":recovery_row,"recovered35_current_inventory":recovered_rows,
        "qualification49_inputs":qualification_row,"qualification49_current_inventory":qualification_rows,
        "copy_provenance":"Verified recovered data copies; the original 37-member physical-scene archive remains NOT_COMPLETED.",
        "charged_roots":req["charged_roots"],"inventory_before_this_receipt":rows,"physical_files":len(rows),"physical_bytes":physical,
        "reserved_output_bytes":reserved,"preflight_receipt_allowance_bytes":1024*1024,"total_with_reserves":physical+reserved+1024*1024,
        "maximum":req["whole_physical_budget_bytes"],"fresh_native_output_absent":True,"subject_calls":0,
        "candidate_native_method_executed":False,"only_invoked_saved_object_data_function":"original canonical_object",
        "budget_scope":"Whole recovered task and existing qualification originals plus pinned tools/helpers, with a conservative fixed-work allowance; not a realtime disk quota. No completed original GCD archive is claimed.",
        "host_sdk_scope":"Six tool executables and two helpers pinned; shared host libraries/SDK are not claimed hermetic."}
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();assert len(raw)<1024*1024
    with (ROOT/"native-preflight.json").open("xb") as f:f.write(raw)
    (ROOT/"native-preflight.json").chmod(0o600)
    assert read(ROOT/"native-preflight.json")[0]==raw
    assert not (ROOT/"native-01").exists()
    print(json.dumps({"status":result["status"],"report":identity(raw),"physical_after_receipt":physical+len(raw),"total_with_output_reserve":physical+len(raw)+reserved,"maximum":result["maximum"],"object":identity(obj_raw),"canonical":canonical,"subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
