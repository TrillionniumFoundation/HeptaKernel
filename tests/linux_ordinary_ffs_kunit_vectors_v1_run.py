#!/usr/bin/env python3
"""Execute exact original ffs KUnit numeric bodies against locked ordinary graph."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/"tests/fixtures/linux_ordinary_ffs_kunit_vectors_v1"
LOCK=ROOT/"compatibility/native-linux-ordinary-ffs-kunit-vectors-v1-lock.json"
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
ORIGINAL=ROOT/"compatibility/native-linux-bit-scan-v1-linux-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("pack-proof","upstream-dir","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();proof=a.pack_proof.resolve(strict=True)
    assert o==a.output and not o.is_relative_to(ROOT) and not o.exists()
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_kunit_runtime=False);cmds={};r["commands"]=cmds
    def run(n,args,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    try:
        l=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());assert ident(PACK.read_bytes())==l["ordinary_pack_lock"] and ident(ORIGINAL.read_bytes())==l["original_bit_scan_lock"]
        sources={}
        for n,d in l["source_files"].items():
            b=(a.upstream_dir/d["local_name"]).read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"];sources[n]=b
        row=l["excerpt"];body=(FIX/row["path"]).read_bytes()
        assert body==sources["lib/tests/ffs_kunit.c"][row["start"]:row["end"]] and ident(body)=={k:row[k] for k in ("bytes","sha256")}
        assert (FIX/"ffz.h").read_bytes()==sources["include/asm-generic/bitops/ffz.h"] and ident((FIX/"ffz.h").read_bytes())==l["ffz_header"]
        original=json.loads(ORIGINAL.read_bytes());assert original["commit"]==l["upstream_commit"]
        for d in original["files"]:
            b=(ROOT/d["local_path"]).read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"]
        pack=json.loads(PACK.read_bytes());artifacts={p["path"]:p for p in pack["artifacts"]}
        def pinned(prefix):
            paths=[k for k in artifacts if k.startswith(prefix+"/linked/") and k.endswith(".so")];assert len(paths)==1
            k=paths[0];p=proof/k;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(proof)
            b=p.read_bytes();d=artifacts[k];assert ident(b)=={k:d[k] for k in ("bytes","sha256")}
            return p
        original_so=o/"original.so";run("original-compile",["gcc","-std=gnu11","-O2","-fPIC","-shared","-fsanitize=undefined","-fno-sanitize-recover=all","-Wall","-Wextra","-Werror","-I",ROOT,"-I",ROOT/"tests/fixtures/linux_bit_scan_v1_oracle",ROOT/"tests/linux_bit_scan_v1_linux_oracle.c","-o",original_so])
        host=o/"kunit-values";flags=["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=all"]
        run("host-compile",[*flags,FIX/"host.c","-o",host,"-ldl"])
        arms={"original_c":original_so,"hia_forward":pinned("forward"),"hia_reverse":pinned("reverse")}
        r["positive"]={}
        for n,so in arms.items():
            z=json.loads(run(n,[host,so]));assert len(z["tests"])==8 and z["assertions"]>0 and z["failures"]==0 and all(n>0 for n in z["calls"])
            assert all(v["assertions"]>0 and v["failures"]==0 for v in z["tests"].values())
            r["positive"][n]=dict(library=ident(so.read_bytes()),observed=z)
        assert r["positive"]["original_c"]["observed"]==r["positive"]["hia_forward"]["observed"]==r["positive"]["hia_reverse"]["observed"]
        # Genuine previously compiled wrong canonical FLS provider accepted by
        # original typed gate must fail these exact numeric tests independently.
        bad=pinned("wrong-fls64-provider-graph")
        z=json.loads(run("wrong-provider",[host,bad],expected=1));assert z["failures"]>0
        r["wrong_provider"]=dict(library=ident(bad.read_bytes()),observed=z)
        old=b'{0x00000001, 1, 1, "bit 0 set"}';new=b'{0x00000001, 2, 1, "bit 0 set"}';assert body.count(old)==1
        changed=body.replace(old,new);(o/"mutant.inc").write_bytes(changed);mut=o/"mutant"
        run("mutant-compile",[*flags,"-DALTERED_EXPECTATION","-I",o,FIX/"host.c","-o",mut,"-ldl"])
        z=json.loads(run("altered-original-expectation",[mut,original_so],expected=1));assert z["failures"]>0
        r["altered_expectation"]=dict(source=ident(changed),observed=z)
        r.update(status="PASS",exact_numeric_test_functions=8,excluded_attribute_const_test=True,undefined_zero_nonzero_provider_invocation=False,actual_host_assertion_adapter=True,pack_rebuilt_in_this_run=False,source_and_tools={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),FIX/"host.c",FIX/"numeric_body.inc",FIX/"ffz.h",ROOT/"tests/linux_bit_scan_v1_linux_oracle.c")})
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["positive"]["original_c"]["observed"],"negatives",r["wrong_provider"]["observed"]["failures"],r["altered_expectation"]["observed"]["failures"])
if __name__=="__main__":main()
