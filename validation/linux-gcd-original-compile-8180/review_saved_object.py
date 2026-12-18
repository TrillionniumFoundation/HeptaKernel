from pathlib import Path
import ast, hashlib, json, stat, struct, sys
ROOT=Path("/tmp/heptakernel-gcd-8180-01")
FRAME=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01/checkout/validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py")
def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("Expected ordinary file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("Input changed: " + str(path))
    return raw


def select(path, blob, names, namespace):
    raw = regular(path)
    if identity(raw)["git_blob"] != blob:
        raise ValueError("Source identity: " + str(path))
    tree = ast.parse(raw, filename=str(path))
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if len(selected) != len(names) or {node.name for node in selected} != set(names):
        raise ValueError("Exact function selection")
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), "exec"), namespace)
    return identity(raw)


def need(ok,message):
    if not ok: raise ValueError(message)

def inventory(root):
    need(root.resolve(strict=True)==root and not root.is_symlink(),"canonical root")
    out={}
    for path in sorted(root.rglob("*")):
        mode=path.lstat().st_mode
        need(not path.is_symlink(),"no symbolic entry")
        if stat.S_ISREG(mode):
            raw=regular(path)
            out[path.relative_to(root).as_posix()]={"mode":stat.S_IMODE(mode),**identity(raw)}
        else:
            need(stat.S_ISDIR(mode),"no special file")
    return out

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,"isolated data read")
    before=inventory(ROOT)
    pre_raw=regular(ROOT/"gcd-compile-preflight.json")
    need(identity(pre_raw)=={"bytes":74598,"sha256":"93623d9093ba85a05daf73acaa9416b51f6b889dcfe0612967c189b64af96876","git_blob":"f86d7c5658b1d78e61aea846984a23b4cd9c1f40"},"exact preflight")
    pre=json.loads(pre_raw)
    for name,row in pre["task_inventory_before_receipt"].items():
        need(before[name]=={k:row[k] for k in ("mode","bytes","sha256","git_blob")},"all original task inputs")
    qual=inventory(Path(pre["charged_roots"]["qualification"]))
    need(set(qual)==set(pre["qualification_inventory"]),"49 exact qualification names")
    for name,row in qual.items():
        need(row=={k:pre["qualification_inventory"][name][k] for k in row},"49 complete identities/modes")
    python_raw=regular(Path(pre["python"]["path"]))
    need(identity(python_raw)=={k:pre["python"][k] for k in ("bytes","sha256","git_blob")},"whole original interpreter")
    report_raw=regular(ROOT/"compile-01/report.json")
    need(identity(report_raw)=={"bytes":2275,"sha256":"cb0db70f7702c643290b56a6775f568fca70bf9ef5ac6519390c857da07e0f88","git_blob":"e929292384e22c01d9e41eca0fa34d48dd236661"},"exact original report")
    report=json.loads(report_raw)
    need(report["schema"]=="heptakernel.gcd-double-compile.v1" and report["status"]=="DOUBLE_COMPILE_IDENTICAL","double compile success")
    need(len(report["commands"])==2 and report["full_source_and_compiler_unchanged"] is True,"two and unchanged")
    obj=regular(ROOT/"compile-01/gcd.o")
    need(identity(obj)=={"bytes":3888,"sha256":"c4040edc4ce18de3ab2380dadddbd1815cb9f5c15d670e42634c0b65b0a975d2","git_blob":"fd5e1fa79f2769ce3069cf617f6d458eb4d7086b"}==report["object"],"exact object")
    need(identity(regular(ROOT/"source/src/linux_gcd.hepta.in"))==report["source"],"whole source")
    need(identity(regular(ROOT/"compile-01/compiler"))==report["compiler"]=={k:qual["ordinary/compiler"][k] for k in ("bytes","sha256","git_blob")},"original compiler")
    for i,row in enumerate(report["commands"],1):
        stdout=regular(ROOT/("compile-01/compile-"+str(i)+".stdout"))
        stderr=regular(ROOT/("compile-01/compile-"+str(i)+".stderr"))
        need(stdout==obj and not stderr and row["exit_code"]==0,"two complete streams")
        need(identity(stdout)==row["stdout"] and identity(stderr)==row["stderr"],"stream identities")
    namespace={"struct":struct,"hashlib":hashlib,
        "ELF_HEADER":struct.Struct("<16sHHIQQQIHHHHHH"),
        "SECTION":struct.Struct("<IIQQQQIIQQ"),"SYMBOL":struct.Struct("<IBBHQQ")}
    frame=select(FRAME,"9db079c9cea596c818119c425f3d9ce5ee15a585",
        ["need","identity","canonical_object"],namespace)
    names=["gcd"]
    metadata={"source_export_order":names,"source_import_order":[],"imports":{},
        "exports":{name:{"parameters":[1,1],"result":1,"effects":8,"call_sites":0} for name in names}}
    profile={"section":".hia.abi","magic":"HIALVW01","records":1,"external_calls":0,"contract":1}
    canonical=namespace["canonical_object"](obj,metadata,profile)
    need(inventory(ROOT)==before and inventory(Path(pre["charged_roots"]["qualification"]))==qual,"complete original inputs and outputs unchanged")
    need(regular(Path(pre["python"]["path"]))==python_raw,"interpreter unchanged")
    result={"schema":"heptakernel.gcd-original-object-data-review.v1",
        "status":"CANONICAL_ORIGINAL_OBJECT_AND_COMPLETE_INPUT_READBACK_PASS",
        "object":identity(obj),"original_report":identity(report_raw),"original_preflight":identity(pre_raw),
        "canonical_object":canonical,"metadata":metadata,"profile":profile,"frame_helper":frame,
        "preflight_task_inputs_rechecked":len(pre["task_inventory_before_receipt"]),
        "qualification_files_rechecked":len(qual),"whole_task_before_review":before,
        "two_complete_stdout_identical":True,"two_complete_stderr_empty":True,
        "original_compiler_calls":2,"new_subject_calls_in_data_review":0,"GCC_calls":0,"native_calls":0}
    out=ROOT/"object-data-review.json"
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
    with out.open("xb") as file:file.write(raw)
    out.chmod(0o600);need(regular(out)==raw,"full result readback")
    print(json.dumps({"status":result["status"],"report":identity(raw),"canonical":canonical,
        "task_files_before_review":len(before),"qualification_files":len(qual),"new_subject_calls":0},sort_keys=True))

if __name__=="__main__": main()
