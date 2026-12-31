from pathlib import Path
import hashlib, json, os, tarfile, types, zipfile
root = Path(__file__).resolve().parent
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob_sha1":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
index_raw=(root/"original-index.json").read_bytes()
if hashlib.sha256(index_raw).hexdigest()!="ffe9fb6eecfebc9b120bcb6a7f88e38cb24a39911e36f4d8429de56025d91e24": raise ValueError("original archive index")
index=json.loads(index_raw)
names={name for name in index["files"] if name.startswith("toolchains/profiles/kernel/") or name in ("sources/tools/bootstrap_hia_kernel.py","sources/compatibility/hia-kernel-toolchain-lock.json")}
if len(names)!=10: raise ValueError("unexpected seed file set")
out=root/"retained"
out.mkdir(mode=0o700,exist_ok=False)
observed={}
with zipfile.ZipFile(root/"original-ci.zip") as z:
    compressed=z.read(index["archive"])
    if len(compressed)!=36601492 or hashlib.sha256(compressed).hexdigest()!="83dad004136491a2f1a81bff77cb7d2f994c5d47dd79a57ea1d281038e34985f": raise ValueError("original tar identity")
    del compressed
    with z.open(index["archive"]) as stream, tarfile.open(fileobj=stream,mode="r|xz") as t:
        for member in t:
            if member.name not in names: continue
            if member.name in observed or not member.isfile(): raise ValueError("seed duplicate/type")
            row=index["files"][member.name]
            data=t.extractfile(member).read()
            if len(data)!=row["bytes"] or hashlib.sha256(data).hexdigest()!=row["sha256"] or member.mode!=row["mode"]: raise ValueError("seed content or mode")
            path=out/member.name
            path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            with path.open("xb") as f:f.write(data)
            path.chmod(member.mode)
            if path.read_bytes()!=data: raise ValueError("seed write/readback")
            observed[member.name]={**ident(data),"mode":member.mode}
if set(observed)!=names: raise ValueError("missing seed payload")
helper=out/"sources/tools/bootstrap_hia_kernel.py"
lock=out/"sources/compatibility/hia-kernel-toolchain-lock.json"
if ident(helper.read_bytes())["git_blob_sha1"]!="bbf52e4621e97ecddbe90973a6573999f5a9b572" or ident(lock.read_bytes())["git_blob_sha1"]!="6006df26ed5fa12b6c6373a0c3aaf6d01dc74710": raise ValueError("seed validator/lock pins")
module=types.ModuleType("_retained_kernel_seed_validator_r4")
module.__file__=str(helper)
exec(compile(helper.read_bytes(),str(helper),"exec",dont_inherit=True),module.__dict__)
directory=out/"toolchains/profiles/kernel"
admission=module.validate_compiler(directory)
for name,row in observed.items():
    path=out/name
    if ident(path.read_bytes())!={k:v for k,v in row.items() if k!="mode"} or path.stat().st_mode&0o7777 != row["mode"]: raise ValueError("final recovered custody")
report={"schema":"heptakernel.original-kernel-seed-recovery.v1","status":"PASS","artifact_id":18336361277,"original_ci_run":52979265949,"original_zip_sha256":"7e1d34ad2966195a4956a9a7fecb66b41e3adc877a801804fae9971b16aca692","compiler_directory":str(directory),"qualification_root":str(out/"sources"),"retained_original_files":observed,"original_validator":"bootstrap_hia_kernel.validate_compiler","admission":admission,"new_compiler_invocations":0,"new_native_subject_calls":0,"new_guest_executions":0}
raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
(root/"recovery-report.json").write_bytes(raw)
print(raw.decode(),end="")
