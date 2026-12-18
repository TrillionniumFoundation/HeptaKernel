#!/usr/bin/env python3
"""Root-only fresh passive binding and one bounded ordinary supplied-interval attempt."""
import ast, hashlib, json, os, stat, sys
from pathlib import Path
W=Path("/workspace/scratch/284970d60e09")
D=W/"local-supplied-interval-host286/controller-source"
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
        if k in pin: assert got[k]==pin[k],(k,pin["path"])
    if "mode" in pin:
        mode=stat.S_IMODE(Path(pin["path"]).stat().st_mode)
        assert (oct(mode) if isinstance(pin["mode"],str) else mode)==pin["mode"]
    return got
def ast_hash(path):
    return hashlib.sha256(ast.dump(ast.parse(Path(path).read_bytes()),include_attributes=False).encode()).hexdigest()
def defs(path):
    return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(Path(path).read_bytes()).body
        if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__ and sys.version_info[:2]==(3,12)
    assert sys.argv[1:]==["--launch"]
    assert identity(D/"driver.py")["sha256"]=="aea791cb25c3a9bfc853d7ed6b3c70baf392abb6ff35f102e53ab3838ab987ef"
    assert identity(P)["sha256"]=="21ba5e7b7ba132f388f92ce8de4955f9b8c52200317c3c375e932c39837271ce"
    p=json.loads(P.read_bytes())
    review_path=W/"supplied286-root-review/controller-source-review.json"
    assert identity(review_path)["sha256"]=="48a871d99eebce77aacec4bc22b580d1a3de2f3766457c43e079832ac4212522"
    review=json.loads(review_path.read_bytes())
    assert review["status"]=="SOURCE_REVIEW_PASS" and review["blocking_findings"]==0
    assert review["driver"]==p["driver"] and review["plan"]==identity(P)
    assert review["actual_subject_entries_by_review"]==review["actual_controller_executions_by_review"]==0
    for row in p["fixed_inputs"].values():check(row)
    check(p["driver"])
    f=json.loads(Path(p["fixed_inputs"]["host_freeze"]["path"]).read_bytes())
    m=json.loads(Path(p["fixed_inputs"]["input_manifest"]["path"]).read_bytes())
    root_review=json.loads(Path(p["fixed_inputs"]["root_binding_review"]["path"]).read_bytes())
    assert root_review["status"]=="SOURCE_AND_ACTUAL245_BINDING_REVIEWED"
    assert f["native_binding_status"]=="ACTUAL_VERIFIED_NATIVE_REPORT"
    assert f["actual_host_entries_by_this_preparation"]==0
    assert f["execution_authorized_by_preparation_agent"] is False
    assert f["host_inventory_or_run_authorized"] is True
    assert f["separate_bounded_controller_review_and_unique_root_launch_required"] is True
    assert len(f["critical_before_import"])==89 and len(f["original_compiler_files"])==8
    for row in f["critical_before_import"]+f["original_compiler_files"]:check(row)
    for v in f.values():
        if isinstance(v,dict) and {"path","bytes","sha256"}<=v.keys():check(v)
    assert {k:v for k,v in identity(sys.executable).items()if k!="git_blob"}==f["python"]
    assert ast_hash(f["host"]["path"])==f["host_ast_sha256"]==m["host_AST"]
    assert f["host"]==root_review["host"]
    source=Path(p["root_source"]);native=Path(f["native_report"]["path"]).parent
    assert len(m["native_outputs"])==121 and len(m["compiler_source_inputs"])==27
    sources=0
    for relative,pin in m["native_outputs"].items():
        check(dict(pin,path=str(native/relative)))
        if relative.startswith("inputs/"):
            check(dict(pin,path=str(source/relative[len("inputs/"):])));sources+=1
    assert sources==87
    for relative,digest in m["compiler_source_inputs"].items():
        assert identity(source/relative)["sha256"]==digest
    assert len(m["critical_ASTs"])==6
    for relative,digest in m["critical_ASTs"].items():assert ast_hash(source/relative)==digest
    old_driver=Path(p["reviewed_lifecycle_source"]["path"]);check(p["reviewed_lifecycle_source"])
    a,b=defs(old_driver),defs(D/"driver.py")
    assert a.keys()==b.keys() and len(a)==16
    assert sorted(k for k in a if a[k]!=b[k])==["main","validate_host","validate_inventory","verify_bound_inputs"]
    for k in ("identity","write_json","finish_process_group","execute_phase","retain_output"):assert a[k]==b[k]
    old_plan=json.loads((old_driver.parent/"plan.json").read_bytes())
    expected=dict(old_plan["limits"]);expected["actual_native_stack_requirement_bytes"]=56464
    assert p["limits"]==expected==review["limits"]
    assert p["limits"]["selected_cpu"]==4 and p["limits"]["cpu_count"]==1
    assert p["limits"]["workspace_minimum_bytes"]==33554432 and p["limits"]["tmp_minimum_bytes"]==262144000
    assert p["limits"]["fixed_native_stack_bytes"]==65536
    assert [v["timeout_seconds"]for v in p["phases"]]==[120,1200,600]
    assert p["expected_inventory"]["entries"]==163 and p["expected_inventory"]["allocations"]==455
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
        maximum_subject_entries=163,independent_controller_source_review=identity(review_path),
        independent_host_source_peer=p["fixed_inputs"]["host_independent_peer"],
        fresh_critical_inputs=89,fresh_source_files=87,fresh_native_outputs=121,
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
