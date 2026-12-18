from pathlib import Path
import hashlib,json,stat
ROOT=Path("/tmp/heptakernel-bitmap-logic-words-8180-01")
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path):
    st=path.lstat()
    assert stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_nlink==1
    raw=path.read_bytes()
    return {**identity(raw),"mode":stat.S_IMODE(st.st_mode)}
req=json.loads((ROOT/"native-request.json").read_bytes())
for name,path in [("harness","source/tests/linux_bitmap_logic_inplace_words_native.c"),("reference","source/tests/linux_bitmap_logic_reference.h"),("object","compile-01/bitmap-logic-inplace-words.o"),("method","native_once.py")]:
    row=read(ROOT/path)
    assert {k:row[k] for k in ("bytes","sha256","git_blob")}==req[name]
assert not (ROOT/"native-01").exists()
tools={
"/usr/bin/python3":"ee8afb83ea219b70c13b3ac69c4df11498b05fea",
"/usr/bin/gcc":"64bfade7b0b4c125a28c6a56b8c5acd951304923",
"/usr/bin/as":"0cc3fa31721487fe998f9278044c67b21a86b784",
"/usr/bin/ld":"6d18c4bf72892c9c4b92ffa368da1353b696878a",
"/usr/libexec/gcc/x86_64-linux-gnu/14/cc1":"fc0affcd6175678b2097468c1e3f0c2a8c544626",
"/usr/libexec/gcc/x86_64-linux-gnu/14/collect2":"c16a2296f6cfe626861aa0c9ff5683142df1f3b6",
"/workspace/scratch/8180d1087e74/pmm-weight-build-entry-review-01/source/run_pmm_bitmap_weight_contained_ppid.py":"3a33f41f815cafc1950df46d5d1755093145ecba",
"/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01/checkout/validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py":"9db079c9cea596c818119c425f3d9ce5ee15a585",
}
rows={}
for path,blob in tools.items():
    full=Path(path).resolve(strict=True)
    row=read(full);assert row["git_blob"]==blob
    rows[str(full)]=row
for full in ROOT.rglob("*"):
    st=full.lstat()
    if stat.S_ISDIR(st.st_mode):continue
    rows[str(full)]=read(full)
physical=sum(x["bytes"] for x in rows.values())
reserved=72*1024*1024
assert len(rows)<256 and physical+reserved<req["whole_physical_budget_bytes"]
result={"schema":"heptakernel.bitmap-logic-native-preflight.v1","status":"PREFLIGHT_PASS","inventory":rows,"physical_files":len(rows),"physical_bytes":physical,"reserved_output_bytes":reserved,"total":physical+reserved,"maximum":req["whole_physical_budget_bytes"],"subject_calls":0,"host_sdk_scope":"Six tool executables and two helpers pinned; shared host libraries/SDK are not claimed hermetic."}
(ROOT/"native-preflight.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({"status":result["status"],"files":len(rows),"physical":physical,"reserved":reserved,"total":physical+reserved,"subject_calls":0}))
