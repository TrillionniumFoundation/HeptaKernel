#!/usr/bin/env python3
"""Pinned public hosted scalar target refusal matrix; no object execution."""
import argparse,hashlib,importlib.util,json,pathlib,sys,tempfile
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
p=argparse.ArgumentParser()
for n in ("upstream","source-lock","old-probe","output"):
 p.add_argument("--"+n,type=pathlib.Path,required=True)
a=p.parse_args()
assert sha(a.source_lock.read_bytes())=="72ab5b27d16e63e5ec801e45ebf4e3d52e1a6d5df012f8205a3f169ca02721a3"
assert sha(a.old_probe.read_bytes())=="353381b100a00f4c06935859c252e45dc9984edd0e19229443be729372438941"
lock=json.loads(a.source_lock.read_bytes())
for row in lock["main_source_files"]:
 r=(a.upstream/row["path"]).read_bytes()
 assert blob(r)==row["sha"] and len(r)==row["bytes"]
spec=importlib.util.spec_from_file_location("fixed_probe",a.old_probe)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
raw=(json.dumps(m.core_document(),sort_keys=True,indent=2)+"\n").encode()
assert sha(raw)=="57e1bb271ea4fbcc1306792845c70356505bcd679592eff2b42a2b27cef24a10"
sys.path.insert(0,str(a.upstream.resolve()))
from hepta.hia_core_api import build_core,_BUILD_TARGET_BY_BACKEND
api=(a.upstream/"hepta/hia_core_api.py").read_bytes()
assert blob(api)=="8b530b53c9462db769141e9b8b57ae5e8ac452d6"
assert _BUILD_TARGET_BY_BACKEND=={"aarch64-direct":"aarch64-unknown-linux-gnu","android-arm64-scalar-object-hosted":"aarch64-linux-android","complete-pipeline-source-object":"x86_64-unknown-linux-gnu","macos-arm64-scalar-object-hosted":"arm64-apple-macos13","native":"x86_64-unknown-linux-gnu","selfhost":"x86_64-unknown-linux-gnu"}
targets=["i686-unknown-linux-gnu","riscv64-unknown-linux-gnu","sparc-unknown-linux-gnu","powerpc64le-unknown-linux-gnu","x86_64-unknown-linux-gnu","arm64-apple-macos13","aarch64-linux-android"]
backends=["riscv64-direct","i386-direct","sparc-direct","powerpc-direct"]
rows=[]
with tempfile.TemporaryDirectory(dir=a.output.resolve().parent) as d:
 d=pathlib.Path(d)
 for i,options in enumerate([{"backend":"aarch64-direct","target":t} for t in targets]+[{"backend":b} for b in backends]):
  out=d/f"{i}.o"
  expected=("the selected backend requires target aarch64-unknown-linux-gnu" if i<len(targets) else "explicit native, selfhost, aarch64-direct, macos-arm64-scalar-object-hosted, android-arm64-scalar-object-hosted or complete-pipeline-source-object backend required")
  try:build_core(raw,str(out),**options)
  except ValueError as e:
   assert str(e)==expected and not out.exists()
   rows.append({"selection":options,"actual_exception":"ValueError","message":str(e),"output_created":False})
  else:raise AssertionError("unexpected admission")
 assert not list(d.iterdir())
receipt={"schema":"hepta-direct-other-target-admission-v1","status":"PASS_PINNED_OTHER_TARGET_REFUSAL_ONLY","public_main_commit":"62649f3b05e84ef1309837de52958ca6df8fb923","public_API_source_blob":blob(api),"source_lock_sha256":sha(a.source_lock.read_bytes()),"old_probe_sha256":sha(a.old_probe.read_bytes()),"anonymous_fixture_sha256":sha(raw),"public_build_selection":_BUILD_TARGET_BY_BACKEND,"actual_refusals":rows,"actual_refusal_count":len(rows),"output_files_emitted":0,"target_executions":0,"scope":"Source-fixed public backend selection; no new positive A64 replay, no actual other-target compilation, compiler implementation, device access, or kernel adoption. Separate hosted Mac/Android entries not exercised in the Dot Linux environment; these are not additional Direct Linux targets. A64 and x64 prior evidence unchanged. Other routes remain HOLD rather than claiming unsupported ISA globally."}
a.output.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
