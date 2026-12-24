#!/usr/bin/env python3
"""Exact offline scoped ordinary scalar replay and original copied linear test bodies."""
import hashlib,json,os,subprocess,sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-admitted-entry-v14-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def path(n,exists):
    p=Path(os.environ.get(n,""));assert p.is_absolute() and p.resolve()==p and p.exists()==exists and not p.is_symlink(),n;return p
def check(p,d):
    assert p.is_file() and not p.is_symlink() and p.resolve()==p,p.name
    b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")},p.name
    if "git_blob" in d:assert blob(b)==d["git_blob"],p.name
    return b
def main():
    assert __debug__
    lock=json.loads(LOCK.read_bytes());assert lock["schema"]=="heptakernel.ordinary-admitted-entry.v14" and lock["whole_linux_acceptance"]=="HOLD" and not lock["production_changed"]
    for d in lock["fixed_inputs"]:
        p=ROOT/d["path"];assert p.is_relative_to(ROOT);check(p,d)
    alt=path("ALTERNATE_OUTPUT",True);old=path("PREVIOUS_COMBINED_OUTPUT",True);cat=path("ORIGINAL_MATH_CATALOG",True);out=path("OUTPUT",False)
    assert out.parent.is_dir() and not out.is_relative_to(ROOT)
    ev=ROOT/"docs/evidence"
    combined=json.loads((ROOT/"compatibility/native-linux-ordinary-combined-scalar-c-abi-v1-lock.json").read_bytes())
    hold=json.loads((ev/"native-linux-ordinary-combined-scalar-c-abi-v1-HOLD-20261224.json").read_bytes())
    alternate=json.loads((ev/"native-linux-ordinary-combined-scalar-alternate-v14-20261224.json").read_bytes())
    admitted=json.loads((ev/"native-linux-ordinary-admitted-scalar-c-abi-v14-20261224.json").read_bytes())
    linear=json.loads((ev/"native-linux-ordinary-admitted-linear-kunit-v14-20261224.json").read_bytes())
    cpp=json.loads((ev/"native-linux-ordinary-admitted-cpp-abi-v14-20261224.json").read_bytes())
    check(cat,combined["math_catalog"]);check(old/"combined-corpus.bin",hold["corpus"]["identity"])
    assert len(alternate["positive"])==4
    for name,d in alternate["positive"].items():
        for f,k in (("ordinary_math_v15.so","math"),("ordinary_scalar_extension_v1.so","extension")):check(alt/name/f,d[k])
    st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+32*(1<<20) and st.f_favail>71000
    out.mkdir();r=dict(status="FAIL",production_changed=False,actual_kernel_caller_qualified=False,whole_linux_acceptance="HOLD",full_290_conservative_gate="PASS_290_ORDINARY_SCALAR_ONLY",whole_math_including_buffers_conservative_gate="HOLD",source_lock=ident(LOCK.read_bytes()),stages={})
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env.update(GIT_NO_LAZY_FETCH="1",GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="protocol.allow",GIT_CONFIG_VALUE_0="never",PYTHONDONTWRITEBYTECODE="1",LC_ALL="C")
    def stage(name,script,args):
        dest=out/name
        z=subprocess.run([sys.executable,"-B",str(ROOT/"tests"/script),*map(str,args),"--output",str(dest)],cwd=ROOT,env=env,capture_output=True,timeout=180)
        (out/(name+".stdout")).write_bytes(z.stdout);(out/(name+".stderr")).write_bytes(z.stderr)
        r["stages"][name]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,name
        b=(dest/"report.json").read_bytes();r["stages"][name]["report"]=ident(b);return json.loads(b)
    try:
        # Run the mechanical admission generator separately, preserving its
        # actual independently reconstructed manifest and all five controls.
        q=subprocess.run([sys.executable,"-B",str(ROOT/"tools/rebuild_ordinary_admission_lock_v14.py"),"--math-catalog",str(cat),"--output",str(out/"manifest")],cwd=ROOT,env=env,capture_output=True,timeout=90)
        (out/"manifest.stdout").write_bytes(q.stdout);(out/"manifest.stderr").write_bytes(q.stderr);assert q.returncode==0
        b=(out/"manifest/report.json").read_bytes();m=json.loads(b);assert m==json.loads((ev/"native-linux-ordinary-admission-lock-rebuild-v14-20261224.json").read_bytes())
        r["stages"]["manifest"]=dict(exit=q.returncode,report=ident(b),stdout=ident(q.stdout),stderr=ident(q.stderr))
        a=stage("admitted","linux_ordinary_admitted_scalar_c_abi_v14_run.py",["--alternate-output",alt,"--previous-combined-output",old,"--original-math-catalog",cat])
        for k in ("status","admitted_unique","admitted_rows","excluded_rows","excluded_scalar_hold","excluded_buffers","actual_native_calls","positive","bad-arity","bad-index","unadmitted_header_compilation_refused","admitted_corpus","consumer_bytes_identical"):assert a[k]==admitted[k],k
        l=stage("linear","linux_ordinary_admitted_linear_kunit_v14_run.py",["--alternate-output",alt])
        for k in ("status","original_bodies","actual_native_calls","actual_original_c_calls","wrong_expected_failed_assertions","original_pins","original_body","array_body"):assert l[k]==linear[k],k
        assert set(l["profiles"])==set(linear["profiles"])
        for n,p in l["profiles"].items():assert {k:v for k,v in p.items() if k!="consumer"}=={k:v for k,v in linear["profiles"][n].items() if k!="consumer"},n
        c=stage("cpp","linux_ordinary_admitted_cpp_abi_v14_run.py",["--admitted-output",out/"admitted"])
        for k in ("status","positive","unique_exports","actual_native_calls","compile_time_type_assertions","consumer_bytes_identical","missing_c_linkage_refused"):assert c[k]==cpp[k],k
        r["cpp_native_calls"]=c["actual_native_calls"]
        r.update(status="PASS_ORDINARY_ADMITTED_ENTRY_V14_ALL_290_SCALAR_ONLY",admitted_scalar_exports=290,admitted_native_calls=a["actual_native_calls"],original_linear_bodies=l["original_bodies"],linear_native_calls=l["actual_native_calls"],linear_original_c_calls=l["actual_original_c_calls"],excluded_scalar_hold=0,excluded_buffers=22,git_remote_disabled=True)
    finally:(out/"entry-receipt.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(json.dumps(r,sort_keys=True))
if __name__=="__main__":main()
