#!/usr/bin/env python3
"""Compile exact HIA with original e8f and unchanged original observer functions."""
import ast
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import time
import traceback
CONFIG="validation/vm-stat-account-runtime-integration-8180/compile-inputs.json"
SAVED={}
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(value,message):
    if not value:
        raise ValueError(message)
def save(path,raw,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    path.chmod(mode)
    need(path.read_bytes()==raw,"saved original byte readback")
    SAVED[str(path)]={**identity(raw),"mode":mode}
def verify_saved():
    for name,expected in SAVED.items():
        path=Path(name)
        need(path.is_file() and not path.is_symlink(),"saved regular original")
        actual={**identity(path.read_bytes()),"mode":path.stat().st_mode&0o777}
        need(actual==expected,"saved full bytes and mode unchanged")
def verify_streams(output,report):
    for row in report["commands"]:
        for suffix in ("stdout","stderr"):
            if suffix not in row:
                continue
            path=output/(row["label"]+"."+suffix)
            need(path.is_file() and not path.is_symlink()
                 and identity(path.read_bytes())==row[suffix],"original compiler stream unchanged")
def encode(value):
    return json.dumps(value,sort_keys=True,indent=2).encode()+b"\n"
def read_exact(root,row):
    path=root/row["path"]
    need(path.is_file() and not path.is_symlink(),"regular original input")
    raw=path.read_bytes()
    need(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")},"exact original input "+row["path"])
    return raw
def emit(name,raw):
    encoded=base64.b64encode(raw).decode("ascii")
    parts=(len(encoded)+4095)//4096
    print("HEPTAKERNEL_VM_ACCOUNT_COMPILE_FILE_V1 "+json.dumps(
        {**identity(raw),"name":name,"encoding":"base64","part_chars":4096,"parts":parts},sort_keys=True),flush=True)
    for i in range(parts):
        print("HEPTAKERNEL_VM_ACCOUNT_COMPILE_PART_V1 "+json.dumps(
            {"name":name,"index":i,"parts":parts,"base64":encoded[4096*i:4096*(i+1)]},sort_keys=True),flush=True)
def main():
    os.umask(0o077)
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize,"Python -I -S -B")
    need(os.environ["GITHUB_REPOSITORY"]=="TrillionniumFoundation/HeptaKernel"
         and os.environ["GITHUB_REF"]=="refs/heads/codex/hia-shared-vm-8180"
         and os.environ["GITHUB_EVENT_NAME"]=="push","development branch only")
    repository=Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    config_raw=(repository/CONFIG).read_bytes()
    need(identity(config_raw)["git_blob"]==os.environ["EXPECTED_CONFIG_GIT_BLOB"],"exact HEAD configuration")
    config=json.loads(config_raw)
    name=os.environ["COMPILE_MODULE"]
    need(name in config["sources"],"one fixed source")
    output=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/("heptakernel-vm-account-compile-"+name)
    need(not output.exists() and not output.is_symlink(),"fresh original attempt")
    output.mkdir(mode=0o700)
    report={"schema":"heptakernel.vm-account-original-e8f-compile.v1","status":"STARTED",
            "head":os.environ["GITHUB_SHA"],"run_id":os.environ["GITHUB_RUN_ID"],
            "run_attempt":os.environ["GITHUB_RUN_ATTEMPT"],"module":name,
            "configuration":identity(config_raw),"commands":[],"original_compiler_calls":0,
            "native_subject_calls":0,"provider_calls":0,"linker_calls":0,"solver_calls":0,
            "runtime_qualified":False,"stack_qualified":False,
            "python":identity(Path(sys.executable).resolve().read_bytes()),"python_version":sys.version}
    problem=None
    try:
        save(output/"inputs/configuration.json",config_raw)
        for relative in ("tools/compile_vm_account_original.py",".github/workflows/vm-account-original-compile.yml"):
            save(output/"inputs"/relative,(repository/relative).read_bytes())
        selected=[config["compiler"],*config["helpers"],config["sources"][name]]
        originals={row["path"]:read_exact(repository,row) for row in selected}
        report["original_inputs"]={key:identity(raw) for key,raw in originals.items()}
        for path,raw in originals.items():
            save(output/"inputs/repository"/path,raw)
        compiler=output/"compiler"
        save(compiler,originals[config["compiler"]["path"]],0o500)
        source=originals[config["sources"][name]["path"]]
        need(source.startswith(b"hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\n"),"original program profile9")
        helper_raw=originals["tools/check_disk_init_shared_frame_objects.py"]
        helper_ast=ast.parse(helper_raw)
        names={"need","identity","fixed","pure_observer","compiler_call"}
        functions=[node for node in helper_ast.body if isinstance(node,ast.FunctionDef) and node.name in names]
        need({node.name for node in functions}==names and len(functions)==len(names),"whole unchanged original definitions")
        scalar_constants=[node.value for node in helper_ast.body if isinstance(node,ast.Assign)
                          and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
                          and node.targets[0].id=="SCALAR_SHA"]
        profile_constants=[node.value for node in helper_ast.body if isinstance(node,ast.Assign)
                           and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
                           and node.targets[0].id=="PROFILES"]
        need(len(scalar_constants)==len(profile_constants)==1,"original profile constants")
        namespace={"ast":ast,"hashlib":hashlib,"struct":struct,"subprocess":subprocess,"time":time,
                   "SCALAR_SHA":ast.literal_eval(scalar_constants[0])}
        exec(compile(ast.Module(body=functions,type_ignores=[]),"<fixed-original-compiler-observer-functions>","exec"),namespace)
        observer_root=output/"observer"
        for path in ("tests/hia_link_scalar_support.py","tools/vm_views_contract.py"):
            save(observer_root/"inputs"/path,originals[path])
        observer,scalar,vm_observer=namespace["pure_observer"](observer_root,ast.literal_eval(profile_constants[0])["vm"])
        need(scalar==originals["tests/hia_link_scalar_support.py"]
             and vm_observer==originals["tools/vm_views_contract.py"],"whole original pure observers")
        first=namespace["compiler_call"](compiler,source,output,"compile-1",report)
        second=namespace["compiler_call"](compiler,source,output,"compile-2",report)
        need(first==second,"two identical complete original compiler outputs")
        signatures=config["sources"][name]
        imports={key:(value[0],value[1],value[2],value[3]) for key,value in signatures["imports"].items()}
        exports={key:(value[0],value[1],value[2],value[3]) for key,value in signatures["exports"].items()}
        observed=observer(first,imports=imports,exports=exports)
        save(output/"candidate.o",first)
        save(output/"object-observation.json",encode(observed))
        report["object"]=identity(first)
        report["metadata"]=observed
        need(compiler.read_bytes()==originals[config["compiler"]["path"]],"original compiler unchanged")
        for row in selected:
            need(read_exact(repository,row)==originals[row["path"]],"original inputs unchanged")
        verify_saved()
        verify_streams(output,report)
        report["status"]="ORIGINAL_E8F_DOUBLE_COMPILE_AND_METADATA_PASS"
    except BaseException as error:
        problem={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
        report["status"]="ORIGINAL_E8F_COMPILE_NOT_PASSED"
    report["problem"]=problem
    report["original_compiler_calls"]=sum(row.get("started") is True for row in report["commands"])
    files=sorted(p for p in output.rglob("*") if p.is_file())
    need(all(not p.is_symlink() for p in files),"regular original outputs")
    report["original_files_before_report"]={str(p.relative_to(output)):{**identity(p.read_bytes()),"mode":p.stat().st_mode&0o777} for p in files}
    report_raw=encode(report)
    save(output/"report.json",report_raw)
    files=sorted(p for p in output.rglob("*") if p.is_file())
    need(len(files)<=96 and sum(p.stat().st_size for p in files)<=64*1024*1024,"bounded complete output")
    verify_saved()
    verify_streams(output,report)
    tar_raw=io.BytesIO()
    with tarfile.open(fileobj=tar_raw,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        for path in files:
            raw=path.read_bytes()
            info=tarfile.TarInfo(str(path.relative_to(output)))
            info.size=len(raw)
            info.mode=path.stat().st_mode&0o777
            info.mtime=0
            archive.addfile(info,io.BytesIO(raw))
    packed=gzip.compress(tar_raw.getvalue(),mtime=0)
    save(output/"evidence.tar.gz",packed)
    verify_saved()
    verify_streams(output,report)
    physical=sum(p.stat().st_size for p in output.rglob("*") if p.is_file())
    need(physical<=128*1024*1024,"complete physical raw and gzip bound")
    # Conservative bound includes every base64 character and per-record JSON/timestamp overhead.
    log_bound=sum(4*((len(data)+2)//3)+512*((4*((len(data)+2)//3)+4095)//4096)+4096
                  for data in (packed,report_raw))+4096
    need(log_bound<=24*1024*1024,"complete original log transport bound")
    emit("evidence.tar.gz",packed)
    emit("report.json",report_raw)
    print(json.dumps({"status":report["status"],"original_compiler_calls":report["original_compiler_calls"],
                      "archive":identity(packed),"report":identity(report_raw)},sort_keys=True),flush=True)
    return 0 if problem is None else 1
if __name__=="__main__":
    try:
        result=main()
    except Exception as error:
        output=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/("heptakernel-vm-account-compile-"+os.environ["COMPILE_MODULE"])
        if output.is_dir() and not output.is_symlink():
            save(output/"export-failure.json",encode({"status":"EXPORT_NOT_COMPLETED","type":type(error).__name__,
                 "message":str(error),"traceback":traceback.format_exc(),"original_partial_files_preserved":True}))
        raise
    sys.exit(result)
