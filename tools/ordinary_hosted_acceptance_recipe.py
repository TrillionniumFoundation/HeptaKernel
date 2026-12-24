#!/usr/bin/env python3
"""Explicit hosted-ready ordinary proof recipe; no Actions dispatch or kernel build."""
import argparse,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tools"))
import bootstrap_hia_link_disjoint as disjoint
LOCK=ROOT/"compatibility/native-linux-ordinary-hosted-recipe-v1-lock.json"
MIN_BYTES=5*(1<<30);MIN_INODES=70000
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def reserve(path,extra=0):
    st=os.statvfs(path);assert st.f_bavail*st.f_frsize>=MIN_BYTES+extra and st.f_favail>=MIN_INODES+1000,"disk reserve"
def fixed(d):
    p=ROOT/d["path"];assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT)
    b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("core-compiler","disjoint-dir","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();core=a.core_compiler;comp=a.disjoint_dir;out=a.output
    assert all(x.is_absolute() and x.resolve()==x and not x.is_symlink() for x in (core,comp,out))
    assert core.is_file() and comp.is_dir() and not out.exists() and out.parent.is_dir() and not out.is_relative_to(ROOT)
    l=json.loads(LOCK.read_bytes());assert l["schema"]=="heptakernel.ordinary-hosted-recipe.v1" and l["linux_repository"]=="https://github.com/gregkh/linux" and l["production_changed"] is False
    for d in l["fixed_inputs"]+l["source_locks"]:fixed(d)
    assert ident(core.read_bytes())["sha256"]==l["core_compiler_sha256"]
    assert ident((comp/"compiler-rebuilt-2").read_bytes())["sha256"]==l["disjoint_compiler_sha256"]
    tool_obs={}
    for n,d in l["host_tools"].items():
        q=Path(shutil.which(n)).resolve(strict=True);tool_obs[n]=ident(q.read_bytes());assert tool_obs[n]==d,"host tool differs: "+n
    objects={}
    for n,d in l["gcc_selected_build_objects"].items():
        cmd=["gcc","-print-prog-name=cc1"] if n=="cc1" else ["gcc","-print-file-name="+n]
        q=Path(subprocess.check_output(cmd,text=True).strip()).resolve(strict=True);objects[n]=ident(q.read_bytes());assert objects[n]==d,"host object differs: "+n
    q=disjoint.validate_compiler(comp);assert q["compiler_sha256"]==l["disjoint_compiler_sha256"]
    reserve(out.parent,128<<20);out.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",hosted_run_observed=False,actual_kernel_boot=False,toolchain_lock=ident(LOCK.read_bytes()),host_tools=tool_obs,gcc_selected_build_objects=objects);cmds={};r["commands"]=cmds
    offline={**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"protocol.allow","GIT_CONFIG_VALUE_0":"never","PYTHONDONTWRITEBYTECODE":"1"}
    def run(n,args,cwd=ROOT,env=None,input=None,timeout=180):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,input=input,capture_output=True,timeout=timeout);(out/(n+".stdout")).write_bytes(z.stdout);(out/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        # Re-execute ordinary native successor source with the already-qualified
        # compiler; this is not a fresh seed/upstream compiler bootstrap claim.
        selfsrc=(comp/"candidate/candidate-self.hepta").read_bytes()
        assert ident(selfsrc)["sha256"]==q["compiler_source_sha256"]
        prev=comp/"compiler-rebuilt-2";r["actual_native_successor_replay"]=[]
        for i in range(3):
            b=run("successor-"+str(i),[prev],env={"PATH":""},input=selfsrc,timeout=300)
            assert ident(b)["sha256"]==l["disjoint_compiler_sha256"] and b==(comp/"compiler-rebuilt-2").read_bytes()
            path=out/("ordinary-successor-"+str(i));path.write_bytes(b);path.chmod(0o755);prev=path
            r["actual_native_successor_replay"].append(ident(b))
        linux=out/"linux-git";linux.mkdir();upstream=out/"upstream";upstream.mkdir()
        def git(n,*args,local=False):return run(n,["git",*args],cwd=linux,env=offline if local else None)
        git("linux-init","init","-q");git("linux-origin","remote","add","origin",l["linux_repository"])
        git("linux-promisor","config","remote.origin.promisor","true");git("linux-filter","config","remote.origin.partialclonefilter","blob:none")
        git("linux-fetch","fetch","--no-tags","--filter=blob:none","--depth=1","origin",l["linux_commit"])
        assert git("linux-commit","rev-parse","FETCH_HEAD",local=True).decode().strip()==l["linux_commit"]
        missing=[]
        for i,d in enumerate(l["upstream_files"]):
            oid=git("linux-path-"+str(i),"rev-parse",l["linux_commit"]+":"+d["path"],local=True).decode().strip();assert oid==d["git_blob"]
            z=subprocess.run(["git","cat-file","-e",oid],cwd=linux,env=offline,capture_output=True,timeout=30)
            if z.returncode:missing.append(oid)
        if missing:git("linux-fetch-blobs","fetch","--no-tags","--filter=blob:none","--no-write-fetch-head","origin",*sorted(set(missing)))
        for i,d in enumerate(l["upstream_files"]):
            b=git("linux-blob-"+str(i),"cat-file","blob",d["git_blob"],local=True);assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"]
            name=d["local_name"];assert Path(name).name==name and not (upstream/name).exists();(upstream/name).write_bytes(b)
        r["linux_materialized"]=dict(commit=l["linux_commit"],tree=git("linux-tree","rev-parse",l["linux_commit"]+"^{tree}",local=True).decode().strip(),files=len(l["upstream_files"]),missing_blobs_fetched=len(set(missing)),content_identities_verified=True)
        reserve(out.parent,64<<20)
        clean=out/"clean";run("clean-remote-proof",[sys.executable,"-B",ROOT/"tools/ordinary_scalar_clean_remote_replay.py","--output",clean,"--core-compiler",core,"--disjoint-dir",comp],timeout=600)
        cp=json.loads((clean/"replay-receipt.json").read_bytes());assert cp["status"]=="PASS_REPRODUCIBLE_ORDINARY_REMOTE_REPLAY" and cp["byte_identical_binary_artifacts"]==104
        integrated=out/"integrated";run("integrated-ordinary-proof",["make","--no-print-directory","-f",ROOT/"tools/ordinary-public-vectors.mk","verify-integrated","REPLAY_ROOT="+str(clean),"UPSTREAM_DIR="+str(upstream),"OUTPUT="+str(integrated)],env=offline,timeout=600)
        b=(integrated/"public-vectors-receipt.json").read_bytes();final=json.loads(b);assert final["status"]=="PASS_ORDINARY_PUBLIC_NUMERIC_VECTORS" and final["actual_original_numeric_functions"]==17 and final["direct_native_numeric_functions"]==15 and final["host_composed_numeric_functions"]==2
        assert all(v["consumer"]["sha256"]==l["expected_c_consumer_sha256"] for v in final["direct_c_abi"]["observed"]["positive"].values())
        assert disjoint.validate_compiler(comp)==q
        reserve(out.parent)
        r.update(status="PASS_LOCAL_HOSTED_RECIPE",clean_replay_receipt=ident((clean/"replay-receipt.json").read_bytes()),integrated_receipt=ident(b),ordinary_graph_artifacts=104,actual_original_numeric_functions=17,typed_c_exports=124,actual_c_native_calls=9982,consumer_sha256=l["expected_c_consumer_sha256"],actual_network_source_materialization=True,git_remote_disabled_during_proof=True)
    finally:(out/"hosted-recipe-receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in r.items() if k not in ("commands","host_tools","gcc_selected_build_objects")},sort_keys=True))
if __name__=="__main__":main()
