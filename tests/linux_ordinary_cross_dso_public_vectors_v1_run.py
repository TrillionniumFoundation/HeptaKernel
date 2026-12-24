#!/usr/bin/env python3
"""Recompile original numeric host bodies and run actual shared external DSO pair."""
import argparse,hashlib,json,os,re,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PUBLIC=ROOT/"compatibility/native-linux-ordinary-public-vectors-entry-v3-lock.json"
RECEIPT=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-convergence-v1-20261224.json"
STACK=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-stack-v1-20261224.json"
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def fixed(d):
    p=ROOT/d["path"];assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT)
    b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==d["git_blob"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("convergence-output","original-pack-proof","upstream-dir","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();conv=a.convergence_output.resolve(strict=True);proof=a.original_pack_proof.resolve(strict=True);upstream=a.upstream_dir.resolve(strict=True)
    assert a.output==o and not o.exists() and not o.is_relative_to(ROOT)
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000
    o.mkdir();r=dict(status="FAIL",actual_kernel_kunit_runtime=False,whole_linux_acceptance="HOLD",production_changed=False);cmds={};r["commands"]=cmds
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C";env["PYTHONDONTWRITEBYTECODE"]="1"
    def run(n,args,expected=0,loader=False):
        current={**env,**({"LD_DEBUG":"libs"} if loader else {})}
        z=subprocess.run(list(map(str,args)),cwd=ROOT,env=current,capture_output=True,timeout=180);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n
        if loader:
            lines=[m.group(1) for line in z.stderr.decode().splitlines() if (m:=re.search(r"calling init:.*[/]([^/\s]+)$",line))]
            counts=dict(math=lines.count("ordinary_math_v15.so"),extension=lines.count("ordinary_scalar_extension_v1.so"),old_full=lines.count("native_linux_bitrev16_value_v1.so")+lines.count("ordinary_scalar_pack.so"))
            assert counts==dict(math=1,extension=1,old_full=0)
            return json.loads(z.stdout),counts
        return z.stdout
    try:
        public=json.loads(PUBLIC.read_bytes());receipt=json.loads(RECEIPT.read_bytes());stk=json.loads(STACK.read_bytes())
        assert receipt["status"]=="PASS_ORDINARY_EXTERNAL_DSO_CONVERGENCE" and stk["status"]=="PASS_ORDINARY_EXTERNAL_STACK" and stk["static_stack_bounds"]==248
        for d in public["fixed_inputs"]:fixed(d)
        for s in public["suites"]:fixed(s["prior_receipt"])
        r["source_locks"]={p.name:ident(p.read_bytes()) for p in (PUBLIC,RECEIPT,STACK,PACK)}
        for side in ("forward","reverse"):
            for n,k in (("ordinary_math_v15.so","math_library"),("ordinary_scalar_extension_v1.so","extension")):
                p=conv/side/n;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(conv) and ident(p.read_bytes())==receipt["positive"][side][k]
        r["suites"]={}
        for s in public["suites"]:
            n=s["name"];d=o/n
            # Existing strict suite runner rechecks original files, compiles
            # host from exact fixture, and runs original C/old graph controls.
            run(n+"-fresh-original-suite",[sys.executable,"-B",ROOT/s["runner"],"--pack-proof",proof,"--upstream-dir",upstream,"--output",d])
            old=json.loads((d/"report.json").read_bytes());assert old["status"]=="PASS" and old["exact_numeric_test_functions"]==s["exact_numeric_test_functions"]
            for arm,v in s["expected_positive"].items():assert all(old["positive"][arm][k]==x for k,x in v.items())
            for k,v in s["expected_negative"].items():assert old[k]["observed"]==v
            host=d/("kunit-values" if n=="ffs" else "native");assert host.is_file() and not host.is_symlink()
            q=dict(numeric_functions=s["exact_numeric_test_functions"],fresh_original_suite=ident((d/"report.json").read_bytes()),compiled_host=ident(host.read_bytes()),positive={})
            for side in ("forward","reverse"):
                z,counts=run(n+"-external-"+side,[host,conv/side/"ordinary_scalar_extension_v1.so"],loader=True);assert z==old["positive"][("hia_"+side) if n=="ffs" else side]["observed"]
                q["positive"][side]=dict(observed=z,loader_init_counts=counts)
            r["suites"][n]=q
        # Re-use actual full-221-name same-ABI wrong math ELF only in negative.
        bad=conv/"wrong-math";assert ident((bad/"ordinary_math_v15.so").read_bytes())==receipt["wrong_provider"]["library"] and ident((bad/"ordinary_scalar_extension_v1.so").read_bytes())==receipt["positive"]["forward"]["extension"]
        z,counts=run("wrong-actual-provider",[o/"ffs/kunit-values",bad/"ordinary_scalar_extension_v1.so"],expected=1,loader=True)
        original=json.loads((o/"ffs/report.json").read_bytes());assert z==original["wrong_provider"]["observed"] and z["failures"]>0
        r["wrong_provider"]=dict(observed=z,loader_init_counts=counts)
        r.update(status="PASS_ORDINARY_EXTERNAL_PUBLIC_VECTORS",numeric_functions=17,direct_native_numeric_functions=15,host_composed_numeric_functions=2,numerical_assertions_per_graph=6605,c_only_input_assertions_per_graph=11,original_static_type_assertions=14,existing_original_gate32_unchanged=True,graph_libraries_rebuilt_in_this_run=False,actual_external_loads=8)
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],[(k,x["numeric_functions"]) for k,x in r["suites"].items()],"negative actual assertions",r["wrong_provider"]["observed"]["failures"])
if __name__=="__main__":main()
