#!/usr/bin/env python3
"""Fresh sparse pinned remote ordinary proof and deterministic artifact replay."""
from pathlib import Path
import argparse,hashlib,json,os,shutil,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
MIN_BYTES=5*(1<<30);MIN_INODES=70000
BINARY_SUFFIXES={".o",".so",".bin",".bundle",".answer",".workspace"}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob_id(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def assert_space(p,extra=0):
    st=os.statvfs(p);assert st.f_bavail*st.f_frsize>=MIN_BYTES+extra and st.f_favail>=MIN_INODES+1000,"workspace reserve"
def canonical(p,exists):
    assert p.is_absolute() and p.resolve()==p and p.exists()==exists and not p.is_symlink();return p
def relative(p):
    q=Path(p);assert p and not q.is_absolute() and ".." not in q.parts and not p.startswith("-") and "\n" not in p;return q
def main():
    assert __debug__
    a=argparse.ArgumentParser(description=__doc__)
    for opt in ("output","core-compiler","disjoint-dir"):a.add_argument("--"+opt,type=Path,required=True)
    args=a.parse_args();lock=json.loads(LOCK.read_bytes())
    assert lock["schema"]=="heptakernel.ordinary-clean-remote-replay.v1" and lock["repository"]=="https://github.com/TrillionniumFoundation/HeptaKernel"
    core=canonical(args.core_compiler,True);comp=canonical(args.disjoint_dir,True);out=canonical(args.output,False)
    assert out.parent.is_dir() and not out.is_relative_to(ROOT)
    assert ident(core.read_bytes())["sha256"]==lock["core_compiler_sha256"],"wrong core compiler"
    assert ident((comp/"compiler-rebuilt-2").read_bytes())["sha256"]==lock["disjoint_compiler_sha256"],"wrong disjoint compiler"
    assert_space(out.parent,64<<20)
    src=lock["source_paths"];artifacts=lock["artifacts"]
    assert len(src)==108 and len({d["path"] for d in src})==108 and len(artifacts)==104 and len({d["path"] for d in artifacts})==104
    assert all(relative(d["path"]) for d in src+artifacts)
    out.mkdir();repo=out/"source";repo.mkdir();proof=out/"proof"
    log={};receipt=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",commands=log,lock=ident(LOCK.read_bytes()))
    # Repository fetch is read-only. All subsequent Git calls use protocol.allow=never
    # and no-lazy-fetch, so imports and history identities must already be materialized.
    offline={**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"protocol.allow","GIT_CONFIG_VALUE_0":"never","PYTHONDONTWRITEBYTECODE":"1"}
    def run(n,argv,*,environment=None,input=None,ok=0,timeout=180):
        z=subprocess.run([str(x) for x in argv],cwd=repo,env=environment,input=input,capture_output=True,timeout=timeout)
        (out/(n+".stdout")).write_bytes(z.stdout);(out/(n+".stderr")).write_bytes(z.stderr)
        log[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==ok,n
        return z.stdout
    def git(n,*argv,offline_only=False,**kw):return run(n,["git",*argv],environment=offline if offline_only else None,**kw)
    try:
        git("init","init","-q");git("origin","remote","add","origin",lock["repository"])
        git("promisor","config","remote.origin.promisor","true");git("filter","config","remote.origin.partialclonefilter","blob:none")
        git("fetch-head","fetch","--no-tags","--filter=blob:none","--depth=1","origin",lock["head"])
        git("sparse-init","sparse-checkout","init","--no-cone")
        git("sparse-set","sparse-checkout","set","--no-cone","--stdin",input="".join("/"+d["path"]+"\n" for d in src).encode())
        git("checkout","checkout","--detach",lock["head"])
        git("fetch-anchors","fetch","--no-tags","--filter=blob:none","--depth=1","origin",*[h["commit"] for h in lock["history"]])
        assert git("head","rev-parse","HEAD",offline_only=True).decode().strip()==lock["head"]
        assert git("tree","rev-parse","HEAD^{tree}",offline_only=True).decode().strip()==lock["tree"]
        for i,h in enumerate(lock["history"]):
            assert git(f"history-{i}","rev-parse",h["commit"]+"^{tree}",offline_only=True).decode().strip()==h["tree"]
        for i,d in enumerate(src):
            p=repo/relative(d["path"]);assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(repo)
            b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob_id(b)==d["git_blob"]
            assert git(f"source-{i}","rev-parse","HEAD:"+d["path"],offline_only=True).decode().strip()==d["git_blob"]
        missing=[]
        for oid in sorted(lock["anchor_blobs"]):
            z=subprocess.run(["git","cat-file","-e",oid],cwd=repo,env=offline,capture_output=True,timeout=30)
            if z.returncode:missing.append(oid)
        if missing:git("fetch-exact-missing","fetch","--no-tags","--filter=blob:none","--no-write-fetch-head","origin",*missing)
        for i,(oid,d) in enumerate(sorted(lock["anchor_blobs"].items())):
            b=git(f"anchor-{i}","cat-file","blob",oid,offline_only=True);assert ident(b)==d and blob_id(b)==oid
        assert not git("clean-before","status","--porcelain=v1","--untracked-files=all",offline_only=True)
        # An explicit attempt to contact the configured remote is rejected by Git's
        # protocol gate. This is not a whole-host network isolation claim.
        z=subprocess.run(["git","ls-remote","origin","HEAD"],cwd=repo,env=offline,capture_output=True,timeout=20)
        assert z.returncode and b"not allowed" in z.stderr
        receipt["git_remote_protocol_negative"]=dict(exit=z.returncode,stderr=ident(z.stderr),remote_protocol_refused=True)
        assert_space(out.parent,32<<20)
        run("actual-make-verify",["make","-f","tools/ordinary-scalar-pack.mk","verify","CORE_COMPILER="+str(core),"DISJOINT_DIR="+str(comp),"OUTPUT="+str(proof)],environment=offline,timeout=600)
        result=run("actual-make-review",["make","-f","tools/ordinary-scalar-pack.mk","review","OUTPUT="+str(proof)],environment=offline,timeout=600)
        receipt["entry_receipt"]=json.loads((proof/"entry-receipt.json").read_bytes())
        assert json.loads(result.splitlines()[-1])==receipt["entry_receipt"]
        assert all(receipt["entry_receipt"][k]==v for k,v in lock["expected"].items())
        actual={p.relative_to(proof).as_posix():p for p in proof.rglob("*") if p.is_file() and p.suffix in BINARY_SUFFIXES}
        assert set(actual)=={d["path"] for d in artifacts},"binary output inventory differs"
        for d in artifacts:
            p=actual[d["path"]];assert not p.is_symlink() and p.resolve().is_relative_to(proof)
            assert ident(p.read_bytes())=={k:d[k] for k in ("bytes","sha256")},d["path"]
        assert not git("clean-after","status","--porcelain=v1","--untracked-files=all",offline_only=True)
        assert_space(out.parent)
        receipt.update(status="PASS_REPRODUCIBLE_ORDINARY_REMOTE_REPLAY",remote_head=lock["head"],remote_tree=lock["tree"],verified_source_blobs=len(src),verified_anchor_blobs=len(lock["anchor_blobs"]),missing_anchor_blobs_materialized=len(missing),byte_identical_binary_artifacts=len(artifacts),source_clean_before_after=True,git_remote_disabled_during_proof=True)
    finally:
        (out/"replay-receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in receipt.items() if k not in ("commands","entry_receipt")},sort_keys=True))
if __name__=="__main__":main()
