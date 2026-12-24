#!/usr/bin/env python3
"""Materialize only the frozen 32-file v14 scalar recipe into a cold root."""
import argparse,hashlib,json,os,shutil,subprocess
from pathlib import Path
REMOTE="4fc078537417b429b840ac9f2c67f97b3a61cd78"
TREE="6c69fb9d7107f3ecded071af903cdc59c54cccfe"
LOCK="compatibility/native-linux-ordinary-admitted-entry-v14-lock.json"
EXTRA=(LOCK,"tools/ordinary-admitted-scalar-v14.mk","tools/ordinary_admitted_entry_v14.py","tests/linux_ordinary_admitted_entry_controls_v14.py")
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source-git","alternate-output","previous-combined-output","original-math-catalog","output"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--tree",default=TREE);a=p.parse_args();o=a.output.resolve();repo=a.source_git.resolve(strict=True)
    assert a.tree==TREE and not o.exists() and o.parent.is_dir() and not o.is_relative_to(repo)
    env={"PATH":os.environ["PATH"],"LC_ALL":"C","GIT_NO_LAZY_FETCH":"1","GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"protocol.allow","GIT_CONFIG_VALUE_0":"never","PYTHONDONTWRITEBYTECODE":"1"}
    def git(*args):return subprocess.check_output(["git",*args],cwd=repo,env=env,timeout=30)
    assert git("cat-file","-t",TREE)==b"tree\n"
    def get(path):return git("cat-file","blob",TREE+":"+path)
    lock=json.loads(get(LOCK));assert lock["schema"]=="heptakernel.ordinary-admitted-entry.v14" and len(lock["fixed_inputs"])==28
    files={}
    for d in lock["fixed_inputs"]:
        n=d["path"];b=get(n);assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"];files[n]=b
    for n in EXTRA:assert n not in files;files[n]=get(n)
    assert len(files)==32 and all(not Path(n).is_absolute() and ".." not in Path(n).parts for n in files)
    expected=json.loads(get("docs/evidence/native-linux-ordinary-admitted-entry-v14-20261224.json"))
    original_c=json.loads(files["docs/evidence/native-linux-ordinary-admitted-scalar-c-abi-v14-20261224.json"]);original_cpp=json.loads(files["docs/evidence/native-linux-ordinary-admitted-cpp-abi-v14-20261224.json"])
    s=os.statvfs(o.parent);assert s.f_bavail*s.f_frsize>int(5.3*(1<<30))+32*(1<<20) and s.f_favail>71000
    o.mkdir();source=o/"source";source.mkdir()
    for n,b in files.items():q=source/n;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b)
    assert {q.relative_to(source).as_posix() for q in source.rglob("*") if q.is_file()}==set(files) and not (source/".git").exists()
    result=dict(status="FAIL",remote_commit=REMOTE,remote_tree=TREE,source_materialization="exact pinned tree blob materialization, previously read back remote tree; no repository or fetch in cold source",source_files={n:ident(b)|{"git_blob":blob(b)} for n,b in files.items()},actual_kernel_caller_qualified=False,production_changed=False,whole_linux_acceptance="HOLD",whole_math_including_buffers_conservative_gate="HOLD")
    def run(n,args,cwd,expected_exit=0):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=180);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr);assert z.returncode==expected_exit,(n,z.stderr)
    try:
        out=o/"result";args=["make","--no-print-directory","-f","tools/ordinary-admitted-scalar-v14.mk","verify","ALTERNATE_OUTPUT="+str(a.alternate_output.resolve()),"PREVIOUS_COMBINED_OUTPUT="+str(a.previous_combined_output.resolve()),"ORIGINAL_MATH_CATALOG="+str(a.original_math_catalog.resolve()),"OUTPUT="+str(out)]
        run("cold-entry",args,source)
        b=(out/"entry-receipt.json").read_bytes();r=json.loads(b)
        for k in ("status","admitted_scalar_exports","admitted_native_calls","cpp_native_calls","linear_native_calls","linear_original_c_calls","original_linear_bodies","excluded_buffers","excluded_scalar_hold","full_290_conservative_gate","whole_math_including_buffers_conservative_gate","whole_linux_acceptance"):assert r[k]==expected[k],k
        c=json.loads((out/"admitted/report.json").read_bytes());cpp=json.loads((out/"cpp/report.json").read_bytes())
        for act,want in ((c,original_c),(cpp,original_cpp)):
            assert act["positive"]==want["positive"]
        control=o/"controls"
        run("cold-controls",["python3","-B","tests/linux_ordinary_admitted_entry_controls_v14.py","--alternate-output",a.alternate_output.resolve(),"--previous-combined-output",a.previous_combined_output.resolve(),"--original-math-catalog",a.original_math_catalog.resolve(),"--entry-output",out,"--output",control],source)
        ctrl=json.loads((control/"report.json").read_bytes());assert ctrl["status"]=="PASS" and len(ctrl["controls"])==6
        bad=o/"bad-source";shutil.copytree(source,bad)
        badfile=bad/"compatibility/ordinary_admitted_scalar_v14.h";badfile.write_bytes(badfile.read_bytes()+b"\n/* deliberate source alteration */\n")
        badout=o/"bad-result";badargs=args[:-1]+["OUTPUT="+str(badout)]
        run("wrong-source",badargs,bad,expected_exit=2);assert not badout.exists()
        assert {q.relative_to(source).as_posix() for q in source.rglob("*") if q.is_file()}==set(files) and all((source/n).read_bytes()==b for n,b in files.items())
        result.update(status="PASS_COMPLETE_290_SCALAR_COLD",cold_source_files=len(files),original_source_unchanged=True,source_has_no_git=True,entry=ident(b),entry_outcome={k:r[k] for k in ("admitted_scalar_exports","admitted_native_calls","cpp_native_calls","linear_native_calls","linear_original_c_calls","excluded_scalar_hold","excluded_buffers","full_290_conservative_gate")},c_and_cpp_four_each_consumer_identity_exact=True,controls=ident((control/"report.json").read_bytes()),wrong_source_preflight_refused=True,git_remote_disabled=True)
    finally:(o/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:result[k] for k in ("status","cold_source_files","entry_outcome","wrong_source_preflight_refused")}))
if __name__=="__main__":main()
