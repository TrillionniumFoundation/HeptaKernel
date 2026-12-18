from pathlib import Path
import ast,hashlib,json,stat,struct,sys
ROOT=Path("/tmp/heptakernel-bitmap-and-andnot-words-8180-01")
REQUEST={"bytes":6974,"sha256":"521ce5d3937d76cca1e5836a2c4018f6e1fbc34f47a29cf3cd679f219110436c","git_blob":"b6967772f7ed69a568dd35f878a28425bc04f13e"}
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
    for name,path in [("harness","source/tests/linux_bitmap_and_inplace_words_native.c"),("reference","source/tests/linux_bitmap_and_reference.h"),("object","compile-01/bitmap-and-inplace-words.o"),("method","native_once.py")]:
        raw,row=read(ROOT/path);assert fixed(row)==req[name];bindings[name]=row
    report_raw,report_row=read(ROOT/"compile-01/report.json")
    assert identity(report_raw)==req["original_compile_report"]
    report=json.loads(report_raw);assert report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2
    obj_raw=read(ROOT/"compile-01/bitmap-and-inplace-words.o")[0]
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
    exports=["native_linux_bitmap_and_inplace_words","native_linux_bitmap_andnot_inplace_words"]
    metadata={"source_export_order":exports,"source_import_order":[],"imports":{},"exports":{name:{"parameters":[7,6,3],"result":3,"effects":14,"call_sites":0} for name in exports}}
    profile={"section":".hia.abi","magic":"HIALVW01","records":2,"external_calls":0,"contract":1}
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
    result={"schema":"heptakernel.bitmap-and-native-preflight.v1","status":"READONLY_PREFLIGHT_AND_CANONICAL_OBJECT_PASS",
        "request":request_row,"bindings":bindings,"original_compile_report":report_row,"all_two_original_compile_outputs_and_errors_checked":True,
        "canonical_object":canonical,"metadata":metadata,"profile":profile,"six_host_executables_and_two_helpers":tools,
        "charged_roots":req["charged_roots"],"inventory_before_this_receipt":rows,"physical_files":len(rows),"physical_bytes":physical,
        "reserved_output_bytes":reserved,"preflight_receipt_allowance_bytes":1024*1024,"total_with_reserves":physical+reserved+1024*1024,
        "maximum":req["whole_physical_budget_bytes"],"fresh_native_output_absent":True,"subject_calls":0,
        "candidate_native_method_executed":False,"only_invoked_saved_object_data_function":"original canonical_object",
        "budget_scope":"Whole known physical paths and a conservative fixed-work allowance, not a realtime disk quota. All existing compile archives and qualification originals are included.",
        "host_sdk_scope":"Six tool executables and two helpers pinned; shared host libraries/SDK are not claimed hermetic."}
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();assert len(raw)<1024*1024
    with (ROOT/"native-preflight.json").open("xb") as f:f.write(raw)
    (ROOT/"native-preflight.json").chmod(0o600)
    assert read(ROOT/"native-preflight.json")[0]==raw
    assert not (ROOT/"native-01").exists()
    print(json.dumps({"status":result["status"],"report":identity(raw),"physical_after_receipt":physical+len(raw),"total_with_output_reserve":physical+len(raw)+reserved,"maximum":result["maximum"],"object":identity(obj_raw),"canonical":canonical,"subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
