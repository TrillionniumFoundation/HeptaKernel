#!/usr/bin/env python3
"""Root-only fresh passive review followed by one reviewed ordinary-host attempt."""
import ast, hashlib, json, os, stat, sys
from pathlib import Path
W=Path("/workspace/scratch/284970d60e09")
D=W/"local-owned-group-host244/controller-source-v2-revision02"
P=D/"plan.json"
def identity(path):
    p=Path(path)
    assert p.is_file() and not p.is_symlink(),str(p)
    b=p.read_bytes()
    return dict(path=str(p.resolve()),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),
        git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def check(pin):
    got=identity(pin["path"])
    for k in ("path","bytes","sha256","git_blob"):
        if k in pin:assert got[k]==pin[k],(k,pin["path"])
    if "mode" in pin:
        mode=stat.S_IMODE(Path(pin["path"]).stat().st_mode)
        assert (oct(mode) if isinstance(pin["mode"],str) else mode)==pin["mode"]
    return got
def ast_hash(path):
    return hashlib.sha256(ast.dump(ast.parse(Path(path).read_bytes()),include_attributes=False).encode()).hexdigest()
def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__ and sys.version_info[:2]==(3,12)
    assert sys.argv[1:]==["--launch"]
    assert identity(D/"driver.py")["sha256"]=="120b21b3c77e3cdefbeea088b9a0278f61109f9ae1f14a70143168773a152317"
    assert identity(P)["sha256"]=="5bf9a44e2b01a20598d4aeb1813a6cee0788f889be23e99d26bf9ab82ae96711"
    p=json.loads(P.read_bytes())
    peer_path=W/"owned244-controller-v2-independent-peer/review-summary-revision02.json"
    assert identity(peer_path)["sha256"]=="e34abb970b1ddb577ff0e8304f12c98379017f6497cb7d8f44d133fabafbc694"
    peer=json.loads(peer_path.read_bytes())
    assert peer["status"]=="SOURCE_REVIEW_PASS" and peer["blocking_findings"]==0
    assert peer["revision02"]["driver"]==p["driver"] and peer["revision02"]["plan"]==identity(P)
    for row in p["fixed_inputs"].values():check(row)
    check(p["driver"])
    f=json.loads(Path(p["fixed_inputs"]["host_freeze"]["path"]).read_bytes())
    m=json.loads(Path(p["fixed_inputs"]["input_manifest"]["path"]).read_bytes())
    assert f["native_binding_status"]=="ACTUAL_VERIFIED_NATIVE_REPORT"
    assert f["actual_host_entries_by_this_preparation"]==0
    assert f["execution_authorized_by_preparation_agent"] is False
    assert len(f["critical_before_import"])==83 and len(f["original_compiler_files"])==8
    for row in f["critical_before_import"]+f["original_compiler_files"]:check(row)
    for k,v in f.items():
        if isinstance(v,dict) and {"path","bytes","sha256"}<=v.keys():check(v)
    assert identity(sys.executable)==dict(f["python"],git_blob=identity(sys.executable)["git_blob"])
    assert ast_hash(f["host"]["path"])==f["host_ast_sha256"]
    source=Path(p["root_source"]);native=Path(f["native_report"]["path"]).parent
    assert len(m["native_outputs"])==109 and len(m["compiler_source_inputs"])==27
    sources=0
    for relative,pin in m["native_outputs"].items():
        check(dict(pin,path=str(native/relative)))
        if relative.startswith("inputs/"):
            check(dict(pin,path=str(source/relative[len("inputs/"):])));sources+=1
    assert sources==81
    for relative,digest in m["compiler_source_inputs"].items():
        assert identity(source/relative)["sha256"]==digest
    for relative,digest in m["critical_ASTs"].items():assert ast_hash(source/relative)==digest
    old_driver=Path(p["based_on_unexecuted_controller_v1"]["driver"]["path"])
    check(p["based_on_unexecuted_controller_v1"]["driver"])
    def defs(path):
        return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(path.read_bytes()).body
            if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
    a,b=defs(old_driver),defs(D/"driver.py")
    assert a.keys()==b.keys() and [k for k in a if a[k]!=b[k]]==["main"]
    old_plan=json.loads(Path(p["based_on_unexecuted_controller_v1"]["plan"]["path"]).read_bytes())
    assert p["fixed_inputs"]==old_plan["fixed_inputs"] and p["limits"]==old_plan["limits"]
    assert p["limits"]["selected_cpu"]==4 and p["limits"]["cpu_count"]==1
    assert p["limits"]["workspace_minimum_bytes"]==33554432 and p["limits"]["tmp_minimum_bytes"]==262144000
    assert p["limits"]["fixed_native_stack_bytes"]==65536
    assert [v["timeout_seconds"]for v in p["phases"]]==[120,1200,600]
    assert p["expected_inventory"]["entries"]==929
    assert p["ordinary_buffers_only"] is True and p["full_linux_acceptance"]=="HOLD"
    assert 4 in os.sched_getaffinity(0)
    approval_path=Path(p["authorizing_review_path"])
    assert approval_path==D/"launch-review.json" and not approval_path.exists()
    assert not Path(p["runtime_directory"]).exists() and not Path(p["output"]).parent.exists()
    disk={str(v):os.statvfs(v).f_bavail*os.statvfs(v).f_frsize for v in (W,Path("/tmp"))}
    if disk[str(W)]<33554432 or disk["/tmp"]<262144000:
        print(json.dumps(dict(status="SOURCE_REVIEW_PASS_RESOURCE_HOLD",disk=disk,native_started=False)),flush=True)
        return 2
    approval=dict(status="SOURCE_REVIEW_PASS_EXECUTION_AUTHORIZED",reviewer="/root",
        driver=p["driver"],plan=identity(P),execution_key=p["execution_key"],
        host=p["fixed_inputs"]["host"],host_freeze=p["fixed_inputs"]["host_freeze"],
        root_binding_review=p["fixed_inputs"]["root_binding_review"],
        input_manifest=p["fixed_inputs"]["input_manifest"],authorized_phases=["inventory","host","saved"],
        maximum_subject_entries=929,independent_controller_source_peer=identity(peer_path),
        fresh_critical_inputs=83,fresh_source_files=81,fresh_native_outputs=109,
        fresh_compiler_files=8,fresh_source_locks=27,ordinary_buffers_only=True,
        raw_commands_retained_after_each_confirmed_terminal=True,resource_observation=disk,
        full_linux_acceptance="HOLD",full_rewrite_complete=False)
    raw=(json.dumps(approval,sort_keys=True,indent=2)+"\n").encode()
    with approval_path.open("xb")as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    assert approval_path.read_bytes()==raw
    fd=os.open(D,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    print(json.dumps(dict(status=approval["status"],approval=identity(approval_path),disk=disk)),flush=True)
    os.execve(sys.executable,[sys.executable,"-I","-S","-B",str(D/"driver.py")],
        {"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8"})
if __name__=="__main__":
    raise SystemExit(main())
