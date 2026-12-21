#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native normalized-owned-open caller check; no guest qualification.
Real HIA caller, legacy adapter and normalized owner; bounded packet/planner/copy doubles.
"""
import argparse,collections,gzip,hashlib,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Checks require assertions")
p=argparse.ArgumentParser(description=__doc__)
for key in ("source","native-report","output"):p.add_argument("--"+key,type=Path,required=True)
a=p.parse_args();source=a.source.resolve();out=a.output.resolve()
sys.path[:0]=[str(source/"tests"),str(source/"tools")]
import disk_init_open_normalized_runtime_selection as selection
import test_disk_init_owned_open_frame as h
M=(1<<64)-1;HIGH=0xa5c31f4800000000
def identity(p):
 p=Path(p).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
pins={
"tests/disk_init_open_normalized_runtime_selection.py":"88325b950693cf6a80426cc6458143f6846f6964422de2d310db3beeb7c23474",
"tests/vfs_open_normalized_provider_support.py":"d0b40c3d949e7900d91dc9ee835179fbb0f3d73c4fbe35bd79113c12bd7fb216",
"tools/build_disk_init_open_normalized_runtime.py":"c0791bf7f17bf3e585629186e3658e0accbbcae6346de4b456390b558f26dc77",
"tests/disk_init_open_normalized_frame_binding.py":"8b531471e62444061c9a05850ea10ceb3f20136e49594f177ab5eb37a99e2e2a",
"compatibility/disk-init-open-normalized-usercopy-frame-abi.json":"db8dff9b3ac2d7821d59c2d0bb896b0bb799071b1c004f9fd31180490fe1f661",
"src/x86_vfs_open_normalized.hepta":"88f72420ec33f773e7cded6e38d2d113aff892b3ab7226d208fd2c907ecf35f2",
"tests/test_disk_init_owned_open_frame.py":"cbb5ae2ce59ab9cbade12c733119b111ea9af37f5aeab5ff6ae2253037112582"}
frozen={n:identity(source/n) for n in pins}
for n,s in pins.items():assert frozen[n]["sha256"]==s,(n,frozen[n])
driver=identity(__file__);graph_id=identity(a.native_report)
graph=json.loads(a.native_report.read_bytes())
assert graph["status"]=="COMPILED"
assert graph["usercopy_closed_graph_object_count"]==21
assert graph["usercopy_shared_provider_object_count"]==10
frame=graph["usercopy_frame_report"];providers=graph["usercopy_providers_report"]
for r in (frame,providers):assert identity(r["path"])==r
fd=json.loads(Path(frame["path"]).read_bytes());pd=json.loads(Path(providers["path"]).read_bytes())
assert identity(fd["native"]["path"])["sha256"]=="3588df71bded023f2f7b497aaa6df87962b9009fc55473b51998b5f91fb3f569"
opening_reports=pd["opening"]["objects"]
opening={name:identity(row["path"]) for name,row in opening_reports.items()}
assert opening["openat"]["sha256"]=="469a6cbad7fe1f659d8cc383cb4c7f3c51851ca8c3028e4530e633e6dfff9e3d"
for r in opening.values():assert identity(r["path"])==r
old_cases=h.cases;old_expected=h.oracle.expected_open;old_argv=sys.argv[:]
def fixtures():
 for nr in (2,257):
  for address in (0x40006010,0x40200ffd):
   for mask in (0,5,255):
    for low in (65600,66112,589888):
     for high in (0,HIGH):
      for data,prefix,error in ((b"alpha\0",64,0),(b"alpha",5,0),(b"",0,0),(b"alpha\0",64,-14)):
       r=dict(nr=nr,path=address,data=data.hex(),prefix=prefix,flags=low|high,mask=mask,fd=-100,review_group="early_einval")
       if error:r["input_plan_error"]=error
       yield r
  for error in (-5,-22):
   yield dict(nr=nr,path=0x40006010,data=b"alpha\0".hex(),prefix=64,flags=65600,mask=0,fd=-100,input_plan_error=error,review_group="capture_integrity_eio")
  for prefix,transferred in ((65,65),(64,63)):
   yield dict(nr=nr,path=0x40006010,data=b"alpha\0".hex(),prefix=prefix,flags=65600,mask=0,fd=-100,transferred=transferred,review_group="capture_integrity_eio")
  yield dict(nr=nr,path=0x40006010,data=b"alpha\0".hex(),prefix=64,flags=0,mask=0,fd=-100,review_group="retained_success")
def expected(q,u,s):
 assert (len(q),len(u),len(s))==(224,4096,9024)
 nr=struct.unpack_from("<Q",q,0)[0];assert nr in (2,257)
 flags=struct.unpack_from("<Q",q,32 if nr==2 else 40)[0]&0xffffffff
 if flags&65600==65600:
  assert not flags&~(591363|64),("outside_declared_profile",flags)
  return dict(status=(-22)&M,signed_status=-22,after=(bytes(q),bytes(u),bytes(s)),phase="declared-profile create-directory precheck")
 return old_expected(q,u,s)
values=list(fixtures())
assert len(values)==298
assert collections.Counter(r["review_group"] for r in values)=={"early_einval":288,"capture_integrity_eio":8,"retained_success":2}
try:
 h.cases=lambda:iter(values);h.oracle.expected_open=expected
 with selection.selected():
  sys.argv=[str(source/"tests/test_disk_init_owned_open_frame.py"),"--native-report",frame["path"],"--providers-report",providers["path"],"--output",str(out)]
  h.main()
finally:
 h.cases=old_cases;h.oracle.expected_open=old_expected;sys.argv=old_argv
report=json.loads((out/"report.json").read_bytes())
with gzip.open(out/"calls.jsonl.gz","rt") as f:rows=[json.loads(l) for l in f]
assert report["status"]=="PASS" and len(rows)==298 and report["native_caller_calls"]==298
assert report["native_open_owner_entries"]==290
assert report["complete_root_bytes_compared"]==37886528
for r in rows:
 g=r["case"]["review_group"]
 assert r["result"]=={"early_einval":-22,"capture_integrity_eio":-5,"retained_success":0}[g],r
 assert r["native_open_owner_entered"]==(g!="capture_integrity_eio")
assert identity(a.native_report)==graph_id and identity(__file__)==driver
for n,r in frozen.items():assert identity(source/n)==r
for r in (frame,providers,*opening.values()):assert identity(r["path"])==r
(out/"independent_owned_caller_v3.py").write_bytes(Path(__file__).read_bytes())
summary=dict(schema="heptakernel.independent-normalized-owned-caller.v1",status="PASS",argv=old_argv,driver=driver,driver_copy=identity(out/"independent_owned_caller_v3.py"),scope="Host-native caller, actual normalized owner and legacy adapter; bounded doubles for packet, planner and physical transfer.",explicit_candidate_only=True,default_runtime_changed=False,full_linux_acceptance="HOLD",guest_executions=0,pinned_linux_executions=0,actual_privileged_calls=0,hia_compilations_in_this_review=0,helper_c_compilations=1,shared_links=1,native_caller_calls=298,native_open_owner_entries=290,early_einval_calls=288,capture_integrity_eio_calls=8,retained_success_calls=2,complete_root_bytes_compared=37886528,canonical_refusals_unchanged=True,frozen_source_inputs=frozen,native_graph_report=graph_id,caller_report=frame,providers_report=providers,actual_open_objects=opening,source_and_artifact_identities_reread=True,harness_report=identity(out/"report.json"),trace=identity(out/"calls.jsonl.gz"),model_scope="New early-EINVAL cases use an independent constant errno and whole-root model; two retained successes use the existing model. Only in-process test fixtures/oracle replaced; verifiers and source files unchanged.",unsupported_flags_included=False)
(out/"independent-report.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
print(json.dumps({k:summary[k] for k in ("status","native_caller_calls","native_open_owner_entries","complete_root_bytes_compared","guest_executions")}),flush=True)
