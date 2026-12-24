#!/usr/bin/env python3
"""Run exact ordinary external DSO convergence, static stack and vectors."""
import hashlib,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-cross-dso-entry-v1-lock.json"
CROSS=ROOT/"compatibility/native-linux-ordinary-cross-dso-convergence-v1-lock.json"
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def fixed(d):
    p=ROOT/d["path"];assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT)
    b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==d["git_blob"]
def path(n,exists):
    p=Path(os.environ.get(n,""));assert p.is_absolute() and p.resolve()==p and p.exists()==exists and not p.is_symlink(),n;return p
def main():
    assert __debug__
    lock=json.loads(LOCK.read_bytes());assert lock["schema"]=="heptakernel.ordinary-cross-dso-entry.v1" and lock["whole_linux_acceptance"]=="HOLD"
    for d in lock["fixed_inputs"]:fixed(d)
    for d in lock["stages"].values():fixed(d["prior_receipt"])
    inputs={n:path(n,True) for n in ("PACK_PROOF","MATH_PACK","MATH_CLOSURE_RECEIPT","MATH_SOURCE_ROOT","EXTERNAL_FLS_SOURCE","CORE_COMPILER","UPSTREAM_DIR")}
    out=path("OUTPUT",False);assert out.parent.is_dir() and not out.is_relative_to(ROOT)
    pv=inputs["PACK_PROOF"];math=inputs["MATH_PACK"];cross=json.loads(CROSS.read_bytes());pack=json.loads(PACK.read_bytes())
    # No output created until exact external libraries, source pins and old graph are present.
    for p,d in ((math/"catalog.json",cross["math_catalog"]),(math/"ordinary_math_v15.so",cross["math_library"]),(inputs["MATH_CLOSURE_RECEIPT"],cross["math_closure_receipt"])):
        assert ident(p.read_bytes())=={k:d[k] for k in ("bytes","sha256")}
    entry=json.loads((pv/"entry-receipt.json").read_bytes());assert all(entry[k]==v for k,v in pack["expected"].items())
    assert ident(inputs["CORE_COMPILER"].read_bytes())["sha256"]==pack["core_compiler_sha256"]
    for d in pack["artifacts"]:
        p=pv/d["path"];assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(pv) and ident(p.read_bytes())=={k:d[k] for k in ("bytes","sha256")}
    for d in cross["exact_shared"]:
        old=(ROOT/d["source"]["path"]).read_bytes();p=inputs["EXTERNAL_FLS_SOURCE"] if d["math_source"].startswith("external/pr434/") else inputs["MATH_SOURCE_ROOT"]/d["math_source"]
        assert p.read_bytes()==old and ident(old)=={k:d["source"][k] for k in ("bytes","sha256")}
    st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+32*(1<<20) and st.f_favail>71000
    out.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False,new_typed_gate_admission_claimed=False,source_lock=ident(LOCK.read_bytes()),stages={});cmds={};r["commands"]=cmds
    env={**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"protocol.allow","GIT_CONFIG_VALUE_0":"never","PYTHONDONTWRITEBYTECODE":"1"}
    def run(n,script,args):
        z=subprocess.run([sys.executable,"-B",str(ROOT/"tests"/script),*map(str,args)],cwd=ROOT,env=env,capture_output=True,timeout=600)
        (out/(n+".stdout")).write_bytes(z.stdout);(out/(n+".stderr")).write_bytes(z.stderr);cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n
    def result(n,d):
        b=(d/"report.json").read_bytes();x=json.loads(b);expected=lock["stages"][n]
        assert all(x[k]==v for k,v in expected["expected"].items()),n
        if n=="stack":
            assert all(all(x["sides"][k][p]==q for p,q in v.items()) for k,v in expected["expected_sides"].items())
        if n=="public-vectors":assert all(x["suites"][k]["positive"]==v for k,v in expected["expected_suites"].items())
        r["stages"][n]=dict(report=ident(b),status=x["status"])
        return x
    try:
        conv=out/"convergence"
        run("convergence","linux_ordinary_cross_dso_convergence_v1_run.py",["--pack-proof",pv,"--math-pack",math,"--math-closure-receipt",inputs["MATH_CLOSURE_RECEIPT"],"--math-source-root",inputs["MATH_SOURCE_ROOT"],"--external-fls-source",inputs["EXTERNAL_FLS_SOURCE"],"--core-compiler",inputs["CORE_COMPILER"],"--output",conv])
        x=result("convergence",conv)
        stk=out/"stack";run("stack","linux_ordinary_cross_dso_stack_v1_run.py",["--convergence-output",conv,"--original-pack-proof",pv,"--output",stk]);y=result("stack",stk)
        vec=out/"public-vectors";run("public-vectors","linux_ordinary_cross_dso_public_vectors_v1_run.py",["--convergence-output",conv,"--original-pack-proof",pv,"--upstream-dir",inputs["UPSTREAM_DIR"],"--output",vec]);z=result("public-vectors",vec)
        assert ident((math/"ordinary_math_v15.so").read_bytes())==cross["math_library"]
        r.update(status="PASS_ORDINARY_CROSS_DSO_ENTRY",exact_shared_modules=x["exact_shared_modules"],exact_shared_exports=x["exact_shared_exports"],union_exports=x["union_exports"],external_gate32_subset_refused=x["actual_original_gate32_subset_refusal"]["code"]==10,actual_c_consumer_native_calls=sum(v["observed"]["actual_native_calls"] for v in x["positive"].values()),static_stack_bounds=y["static_stack_bounds"],conservative_max=max(v["maximum"] for v in y["sides"].values()),public_numeric_functions=z["numeric_functions"],public_numeric_assertions_per_graph=z["numerical_assertions_per_graph"],math_provider_retained=True)
    finally:(out/"cross-dso-entry-receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status=r["status"],shared=r["exact_shared_exports"],union=r["union_exports"],calls=r["actual_c_consumer_native_calls"],stack=r["static_stack_bounds"],numeric_functions=r["public_numeric_functions"]),sort_keys=True))
if __name__=="__main__":
    try:main()
    except (AssertionError,ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        print("ordinary cross DSO entry refused:",type(e).__name__,str(e),file=sys.stderr);sys.exit(1)
