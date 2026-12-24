#!/usr/bin/env python3
"""Actual original public GENMASK/BIT numeric KUnit bodies on ordinary graph."""
import argparse,hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];FIX=ROOT/"tests/fixtures/linux_ordinary_bits_kunit_vectors_v1"
LOCK=ROOT/"compatibility/native-linux-ordinary-bits-kunit-vectors-v1-lock.json";PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
MASK=ROOT/"tests/fixtures/linux_mask_interval_values_v1"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("pack-proof","upstream-dir","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();proof=a.pack_proof.resolve(strict=True)
    assert a.output==o and not o.is_relative_to(ROOT) and not o.exists()
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_kunit_runtime=False);cmds={};r["commands"]=cmds
    def run(n,args,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    try:
        l=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());sources={}
        for n,d in l["source_files"].items():
            b=(a.upstream_dir/d["local_name"]).read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"];sources[n]=b
        for n,d in l["exact_excerpts"].items():
            b=(FIX/n).read_bytes();assert b in sources[d["source"]] and ident(b)=={k:d[k] for k in ("bytes","sha256")}
        for n,d in l["other_locks"].items():assert ident((ROOT/n).read_bytes())==d
        orig=json.loads((ROOT/"compatibility/native-linux-mask-interval-values-v1-source-lock.json").read_bytes());osrc=[]
        for n,d in orig["source_files"].items():
            b=(a.upstream_dir/d["local_name"]).read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"];osrc.append(b)
        for n,d in orig["exact_excerpts"].items():
            b=(MASK/n).read_bytes();assert ident(b)==d and any(b in x for x in osrc)
        pack=json.loads(PACK.read_bytes());artifacts={d["path"]:d for d in pack["artifacts"]}
        def pinned(prefix):
            paths=[x for x in artifacts if x.startswith(prefix+"/linked/") and x.endswith(".so")];assert len(paths)==1
            k=paths[0];p=proof/k;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(proof)
            assert ident(p.read_bytes())=={k:artifacts[paths[0]][k] for k in ("bytes","sha256")};return p
        flags=["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-Wno-type-limits","-fsanitize=undefined","-fno-sanitize-recover=all","-I",MASK]
        original=o/"original";host=o/"native"
        run("original-compile",[*flags,"-DORIGINAL",FIX/"host.c","-o",original,"-ldl"])
        run("native-compile",[*flags,FIX/"host.c","-o",host,"-ldl"])
        expected=json.loads(run("original",[original]));assert expected["failures"]==0 and len(expected["tests"])==6 and all(v["assertions"]>0 and not v["failures"] for v in expected["tests"].values())
        r["positive"]={"original_c":dict(binary=ident(original.read_bytes()),observed=expected)}
        for n in ("forward","reverse"):
            lib=pinned(n);z=json.loads(run(n,[host,lib]));assert {k:z[k] for k in expected}==expected and all(x>0 for x in z["native_calls"])
            r["positive"][n]=dict(library=ident(lib.read_bytes()),observed=z)
        assert r["positive"]["forward"]["observed"]==r["positive"]["reverse"]["observed"]
        bad=o/"wrong-upper";run("wrong-route-compile",[*flags,"-DWRONG_UPPER_ROUTE",FIX/"host.c","-o",bad,"-ldl"])
        z=json.loads(run("wrong-route",[bad,pinned("forward")],expected=1));assert z["tests"]["genmask_u128_test"]["failures"]>0;r["wrong_upper_route"]=dict(binary=ident(bad.read_bytes()),observed=z)
        body=(FIX/"numeric_body.inc").read_bytes();old=b"KUNIT_EXPECT_EQ(test, 1ul, __GENMASK(0, 0));";new=b"KUNIT_EXPECT_EQ(test, 2ul, __GENMASK(0, 0));";assert body.count(old)==1
        changed=body.replace(old,new);(o/"mutant.inc").write_bytes(changed);bad=o/"mutant"
        run("mutant-compile",[*flags,"-DORIGINAL","-DALTERED_EXPECTATION","-I",o,FIX/"host.c","-o",bad,"-ldl"])
        z=json.loads(run("wrong-expectation",[bad],expected=1));assert z["failures"]==1;r["altered_expectation"]=dict(source=ident(changed),observed=z)
        run("original-compile-negative",[*flags,"-DORIGINAL","-DTEST_GENMASK_FAILURES",FIX/"host.c","-o",o/"should-not-exist","-ldl"],expected=1)
        err=(o/"original-compile-negative.stderr").read_text();assert ("attribute" in err or "shift" in err or "is true" in err) and not (o/"should-not-exist").exists()
        r.update(status="PASS",exact_numeric_test_functions=5,original_c_only_input_check_functions=1,original_static_assertions=(FIX/"original_static.inc").read_bytes().count(b"static_assert("),original_optional_compile_negative_rejected=True,only_copied_numeric_patterns=True,pack_rebuilt_in_this_run=False,harnesses={p.relative_to(ROOT).as_posix():ident(p.read_bytes()) for p in (Path(__file__).resolve(),FIX/"host.c")})
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["positive"],"negatives",r["wrong_upper_route"]["observed"]["failures"],r["altered_expectation"]["observed"]["failures"])
if __name__=="__main__":main()
