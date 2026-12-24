#!/usr/bin/env python3
"""Original copied numerical ordered tuple tests, ordinary linked native composition."""
import argparse,hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];FIX=ROOT/"tests/fixtures/linux_ordinary_closest_kunit_vectors_v1"
LOCK=ROOT/"compatibility/native-linux-ordinary-closest-kunit-vectors-v1-lock.json";PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json";CLOSEST=ROOT/"tests/fixtures/linux_closest_tuple_values_v1"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("pack-proof","upstream-dir","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();proof=a.pack_proof.resolve(strict=True);assert a.output==o and not o.is_relative_to(ROOT) and not o.exists()
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_kunit_runtime=False);cmds={};r["commands"]=cmds
    def run(n,args,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    try:
        l=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());d=l["source_files"]["lib/tests/util_macros_kunit.c"];src=(a.upstream_dir/d["local_name"]).read_bytes()
        assert ident(src)=={k:d[k] for k in ("bytes","sha256")} and blob(src)==d["git_blob"]
        body=(FIX/"numeric_body.inc").read_bytes();assert body in src and ident(body)==l["excerpt"]
        for n,d in l["other_locks"].items():assert ident((ROOT/n).read_bytes())==d
        orig=json.loads((ROOT/"compatibility/native-linux-closest-tuple-values-v1-source-lock.json").read_bytes())
        d=orig["source_files"]["include/linux/util_macros.h"];src=(a.upstream_dir/"util_macros.h").read_bytes();assert ident(src)=={k:d[k] for k in ("bytes","sha256")} and blob(src)==d["git_blob"]
        for n,d in orig["exact_excerpts"].items():
            b=(CLOSEST/n).read_bytes();assert b in src and ident(b)==d
        pack=json.loads(PACK.read_bytes());artifacts={d["path"]:d for d in pack["artifacts"]}
        def pinned(prefix):
            paths=[x for x in artifacts if x.startswith(prefix+"/linked/") and x.endswith(".so")];assert len(paths)==1
            k=paths[0];p=proof/k;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(proof)
            assert ident(p.read_bytes())=={k:artifacts[paths[0]][k] for k in ("bytes","sha256")};return p
        flags=["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=all","-I",CLOSEST]
        original=o/"original";host=o/"native"
        run("original-compile",[*flags,"-DORIGINAL",FIX/"host.c","-o",original,"-ldl"])
        run("native-compile",[*flags,FIX/"host.c","-o",host,"-ldl"])
        expected=json.loads(run("original",[original]));assert all(v["assertions"]>0 and not v["failures"] for v in expected.values())
        r["positive"]={"original_c":dict(binary=ident(original.read_bytes()),observed=expected)}
        for n in ("forward","reverse"):
            lib=pinned(n);z=json.loads(run(n,[host,lib]));assert {k:z[k] for k in expected}==expected and all(x>0 for row in z["native_calls"] for x in row) and all(x>0 for row in z["route_counts"] for x in row) and all(x>0 for x in z["merge_ties"])
            assert sum(z["route_counts"][0])==expected["asc"]["assertions"] and sum(z["route_counts"][1])==expected["desc"]["assertions"]
            r["positive"][n]=dict(library=ident(lib.read_bytes()),observed=z)
        assert r["positive"]["forward"]["observed"]==r["positive"]["reverse"]["observed"]
        bad=o/"wrong-tie";run("wrong-route-compile",[*flags,"-DWRONG_MERGE_TIE",FIX/"host.c","-o",bad,"-ldl"])
        z=json.loads(run("wrong-route",[bad,pinned("forward")],expected=1));assert z["asc"]["failures"]==1 and z["desc"]["failures"]==1;r["wrong_merge_tie"]=dict(binary=ident(bad.read_bytes()),observed=z)
        old=b"FIND_CLOSEST_RANGE_CHECK(-3, 2, ina226_avg_tab, 0);";new=b"FIND_CLOSEST_RANGE_CHECK(-3, 2, ina226_avg_tab, 1);";assert body.count(old)==1
        changed=body.replace(old,new);(o/"mutant.inc").write_bytes(changed);bad=o/"mutant"
        run("mutant-compile",[*flags,"-DORIGINAL","-DALTERED_EXPECTATION","-I",o,FIX/"host.c","-o",bad,"-ldl"])
        z=json.loads(run("wrong-expectation",[bad],expected=1));assert z["asc"]["failures"]==1 and z["desc"]["failures"]==0;r["altered_expectation"]=dict(source=ident(changed),observed=z)
        r.update(status="PASS",exact_numeric_test_functions=2,host_composition_of_preexisting_native_scalar_providers=True,native_5_or_8_tuple_abi_implemented=False,explicitly_bounded_strict_sorted_literal_values=[-4096,4096],no_actual_device_or_system_array_access=True,pack_rebuilt_in_this_run=False,harnesses={p.relative_to(ROOT).as_posix():ident(p.read_bytes()) for p in (Path(__file__).resolve(),FIX/"host.c")})
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["positive"],"negatives",r["wrong_merge_tie"]["observed"],r["altered_expectation"]["observed"])
if __name__=="__main__":main()
