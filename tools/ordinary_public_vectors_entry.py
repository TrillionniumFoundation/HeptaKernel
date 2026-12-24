#!/usr/bin/env python3
"""Opt-in independent original numeric tests, from a previously clean replay."""
from pathlib import Path
import hashlib,json,os,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-public-vectors-entry-v1-lock.json"
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
SUFFIXES={".o",".so",".bin",".bundle",".answer",".workspace"}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def check(d):
    p=ROOT/d["path"];assert p.resolve().is_relative_to(ROOT) and p.is_file() and not p.is_symlink()
    b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==d["git_blob"];return b
def path(name,exists):
    p=Path(os.environ.get(name,""));assert p.is_absolute() and p.resolve()==p and p.exists()==exists and not p.is_symlink(),name;return p
def main():
    assert __debug__
    assert sys.argv[1:] in ([],["--expanded"],["--integrated"])
    integrated=sys.argv[1:]==["--integrated"];expanded=bool(sys.argv[1:]);version=3 if integrated else 2 if expanded else 1;lock_path=LOCK.with_name(f"native-linux-ordinary-public-vectors-entry-v{version}-lock.json")
    lock=json.loads(lock_path.read_bytes());assert lock["schema"]==f"heptakernel.ordinary-public-vectors-entry.v{version}" and lock["whole_linux_acceptance"]=="HOLD" and lock["production_changed"] is False
    for d in lock["fixed_inputs"]:check(d)
    for s in lock["suites"]:
        original=json.loads(check(s["prior_receipt"]));assert original["status"]=="PASS" and original["exact_numeric_test_functions"]==s["exact_numeric_test_functions"]
    if integrated:
        j=lock["direct_c_abi"];z=json.loads(check(j["prior_receipt"]));assert z["status"]=="PASS_C_ABI_CROSS_DIRECTORY_REPRODUCIBILITY" and z[j["prior_detail_key"]]["status"]=="PASS_DIRECT_C_ABI_ORDINARY_PACK"
    inp=path("REPLAY_ROOT",True);upstream=path("UPSTREAM_DIR",True);out=path("OUTPUT",False)
    assert inp.is_dir() and upstream.is_dir() and out.parent.is_dir() and not out.is_relative_to(ROOT) and not out.is_relative_to(inp)
    pack=json.loads(PACK.read_bytes());replay=json.loads((inp/"replay-receipt.json").read_bytes());assert replay["status"]=="PASS_REPRODUCIBLE_ORDINARY_REMOTE_REPLAY" and replay["remote_head"]==pack["head"] and replay["remote_tree"]==pack["tree"] and replay["lock"]==ident(PACK.read_bytes())
    assert replay["verified_source_blobs"]==108 and replay["verified_anchor_blobs"]==61 and replay["byte_identical_binary_artifacts"]==104
    source=inp/"source";proof=inp/"proof";assert source.resolve().is_relative_to(inp) and proof.resolve().is_relative_to(inp)
    st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000,"workspace reserve"
    offline={**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"protocol.allow","GIT_CONFIG_VALUE_0":"never","PYTHONDONTWRITEBYTECODE":"1"}
    def git(*args):return subprocess.check_output(["git",*args],cwd=source,env=offline,timeout=30).decode().strip()
    assert git("rev-parse","HEAD")==pack["head"] and git("rev-parse","HEAD^{tree}")==pack["tree"] and not git("status","--porcelain=v1","--untracked-files=all")
    for d in pack["source_paths"]:
        p=source/d["path"];assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(source) and ident(p.read_bytes())=={k:d[k] for k in ("bytes","sha256")}
    actual={p.relative_to(proof).as_posix():p for p in proof.rglob("*") if p.is_file() and p.suffix in SUFFIXES}
    assert set(actual)=={d["path"] for d in pack["artifacts"]}
    for d in pack["artifacts"]:
        p=actual[d["path"]];assert not p.is_symlink() and p.resolve().is_relative_to(proof) and ident(p.read_bytes())=={k:d[k] for k in ("bytes","sha256")}
    out.mkdir();r=dict(status="FAIL",whole_linux_acceptance="HOLD",production_changed=False,actual_kernel_kunit_runtime=False,source_lock=ident(lock_path.read_bytes()),replay_receipt=ident((inp/"replay-receipt.json").read_bytes()),verified_binary_artifacts=len(actual),suites={});cmds={};r["commands"]=cmds
    def run(n,args,cwd):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=offline,capture_output=True,timeout=600);(out/(n+".stdout")).write_bytes(z.stdout);(out/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        review=json.loads(run("frozen-entry-review",["make","--no-print-directory","-f","tools/ordinary-scalar-pack.mk","review","OUTPUT="+str(proof)],source).splitlines()[-1]);assert all(review[k]==v for k,v in pack["expected"].items())
        for s in lock["suites"]:
            n=s["name"];d=out/n
            run(n,[sys.executable,"-B",ROOT/s["runner"],"--pack-proof",proof,"--upstream-dir",upstream,"--output",d],ROOT)
            b=(d/"report.json").read_bytes();z=json.loads(b);assert z["status"]=="PASS" and z["exact_numeric_test_functions"]==s["exact_numeric_test_functions"]
            for arm,expected in s["expected_positive"].items():assert all(z["positive"][arm][k]==v for k,v in expected.items())
            for k,v in s["expected_negative"].items():assert z[k]["observed"]==v
            r["suites"][n]=dict(report=ident(b),numeric_functions=s["exact_numeric_test_functions"],positive={k:v["observed"] for k,v in z["positive"].items()},negative={k:z[k]["observed"] for k in s["expected_negative"]})
        if expanded:
            q=next(s for s in lock["suites"] if s["name"]=="bits");z=json.loads((out/"bits/report.json").read_bytes());assert z["original_c_only_input_check_functions"]==q["original_c_only_input_check_functions"] and z["original_static_assertions"]==q["original_static_assertions"]
            r["original_c_only_input_check_functions"]=z["original_c_only_input_check_functions"];r["original_static_assertions"]=z["original_static_assertions"];r["actual_hia_numeric_assertions_bits"]=33
        if integrated:
            j=lock["direct_c_abi"];d=out/"direct-c-abi"
            run("direct-c-abi",[sys.executable,"-B",ROOT/j["runner"],"--pack-proof",proof,"--output",d],ROOT)
            b=(d/"report.json").read_bytes();z=json.loads(b);assert all(z[k]==v for k,v in j["expected"].items())
            r["direct_c_abi"]=dict(report=ident(b),observed=j["expected"]);r["host_composed_numeric_functions"]=2;r["direct_native_numeric_functions"]=15
        assert not git("status","--porcelain=v1","--untracked-files=all")
        r.update(status="PASS_ORDINARY_PUBLIC_NUMERIC_VECTORS",actual_original_numeric_functions=sum(s["numeric_functions"] for s in r["suites"].values()),frozen_pack_review=review,clean_source_preserved=True,git_remote_protocol_disabled=True)
    finally:(out/"public-vectors-receipt.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(json.dumps(dict(status=r["status"],functions=r["actual_original_numeric_functions"],binary_artifacts=r["verified_binary_artifacts"],whole_linux_acceptance=r["whole_linux_acceptance"]),sort_keys=True))
if __name__=="__main__":
    try:main()
    except (AssertionError,ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        print("ordinary public vectors refused:",type(e).__name__,str(e),file=sys.stderr);sys.exit(1)
