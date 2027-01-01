#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read every archived byte and replay the HPET observations without target execution.

Original reports and their absolute path identities are never rewritten.
A separately labelled location view resolves already hash-checked original image
bytes inside the extraction directory. It is not a new build qualification.
"""
from __future__ import annotations
import argparse,ctypes,hashlib,importlib,json,os,stat,subprocess,sys,tarfile,time
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions must remain enabled")
SCHEMA="heptakernel.x86-hpet-counter-capsule.v1"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def readback(archive,index_path,output):
 archive=Path(archive).resolve();index_path=Path(index_path).resolve();output=Path(output).absolute()
 assert output.resolve()==output and not output.exists()
 index=json.loads(index_path.read_bytes())
 assert index["schema"]==SCHEMA
 raw=archive.read_bytes()
 assert len(raw)==index["archive"]["bytes"] and sha(raw)==index["archive"]["sha256"]
 records=index["members"];by_name={r["member"]:r for r in records}
 assert len(by_name)==len(records)
 by_original={r["original_path"]:r for r in records}
 assert len(by_original)==len(records)
 for name,row in by_name.items():
  parts=PurePosixPath(name).parts
  assert parts and not name.startswith("/") and all(p not in (".","..","") for p in parts)
  assert row["mode"]&~0o777==0 and row["bytes"]>=0
 output.mkdir(parents=True);unpacked=output/"unpacked";unpacked.mkdir()
 total=0
 with tarfile.open(archive,"r:xz") as packed:
  members=packed.getmembers()
  assert len(members)==len(records) and {m.name for m in members}==set(by_name)
  assert len({m.name for m in members})==len(members)
  for member in members:
   row=by_name[member.name]
   assert member.isfile() and member.size==row["bytes"] and member.mode==row["mode"]
   raw=packed.extractfile(member).read()
   assert len(raw)==row["bytes"] and sha(raw)==row["sha256"]
   target=unpacked/member.name
   assert target.resolve().is_relative_to(unpacked)
   target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw);target.chmod(row["mode"])
   assert target.read_bytes()==raw and stat.S_IMODE(target.stat().st_mode)==row["mode"]
   total+=len(raw)
 assert total==index["uncompressed_bytes"]
 def locate(original):
  row=by_original[str(original)];return unpacked/row["member"]
 def bound(row):
  archived=by_original[row["path"]]
  assert all(archived[k]==row[k] for k in ("bytes","sha256","mode")),row["path"]
  return locate(row["path"])
 roles=index["roles"]
 built=json.loads(locate(roles["build_report"]).read_bytes())
 guest=json.loads(locate(roles["guest_report"]).read_bytes())
 assert built["schema"]=="heptakernel.x86-hpet-counter-build.v1" and built["status"]=="BUILT"
 assert guest["schema"]=="heptakernel.x86-hpet-counter-qualification.v1"
 assert guest["status"]=="QUALIFIED_NORMAL_GUESTS"
 bound(guest["build_report"])
 assert guest["build_report"]["path"]==roles["build_report"]
 for row in built["source_inputs"]+guest["consumers"]+built["artifacts"]+guest["artifacts"]:
  bound(row)
 for row in built["tool_identities"].values():bound(row)
 qemu=guest["qemu"]
 for row in [qemu["launcher"],qemu["binary"],qemu["runtime_manifest"],
             *qemu["configuration"]["checked_files"],*qemu["runtime_files"]]:bound(row)
 assert qemu["binary"]["sha256"]=="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
 archived_self=locate(roles["portable_reader"])
 assert archived_self.read_bytes()==Path(__file__).read_bytes(),"Reader source differs from archived input"
 source_root=unpacked/roles["source_member"]
 execution_attempts=[]
 def forbidden(*args,**kwargs):
  execution_attempts.append("process/target execution")
  raise AssertionError(execution_attempts[-1])
 replacements=[(subprocess,"run"),(subprocess,"Popen"),(ctypes,"CDLL"),(ctypes,"PyDLL"),(os,"system")]
 original_calls=[(module,name,getattr(module,name)) for module,name in replacements]
 for module,name in replacements:setattr(module,name,forbidden)
 original_path=list(sys.path)
 sys.path[:0]=[str(source_root/"tools"),str(source_root/"tests")]
 try:
  names=("author_x86_hpet_counter_v1","bootstrap_hia_kernel","check_disk_init_boot_stack",
    "virtio_blk_legacy_support","build_x86_hpet_counter_v1","x86_hpet_counter_v1_oracle")
  assert all(name not in sys.modules for name in names)
  provider=importlib.import_module("build_x86_hpet_counter_v1")
  oracle=importlib.import_module("x86_hpet_counter_v1_oracle")
  assert provider.author.generate().encode()==(source_root/"src/x86_hpet_counter_v1.hepta").read_bytes()
  assert (json.dumps(provider.author.contract(),sort_keys=True,indent=2)+"\n").encode()==(
    source_root/"compatibility/x86-hpet-counter-v1-abi.json").read_bytes()
  compiler=unpacked/roles["compiler_member"]
  assert provider.compiler_lock.validate_compiler(compiler)==built["compiler_qualification"]
  build_root=locate(roles["build_report"]).parent
  native,binding=provider.object_binding((build_root/"native.o").read_bytes())
  assert binding==built["native_object"]
  assert (build_root/"native.o").read_bytes()==(build_root/"native-repeat.o").read_bytes()
  views={}
  for seed in ("zero","high64"):
   computed=provider.image_binding(build_root/seed,native,True)
   original=built["images"][seed]
   for name in original:
    if name not in ("image","image64"):assert computed[name]==original[name],(seed,name)
    else:
     bound(original[name])
     assert all(computed[name][k]==original[name][k] for k in ("bytes","sha256","mode"))
     assert Path(computed[name]["path"])==locate(original[name]["path"])
   views[seed]=computed
  observed=[]
  for case in guest["cases"]:
   capture_path=locate(str(Path(case["path"])/"capture.json"))
   directory=capture_path.parent
   capture=json.loads(capture_path.read_bytes())
   assert capture==case["capture"]
   assert guest["freeze_monotonic_ns"]<capture["started_ns"]<capture["finished_ns"]
   value=oracle.observe(views[case["seed_name"]],directory,case["seed_name"],case["board"])
   assert value==case["observation"]
   observed.append(dict(board=case["board"],seed_name=case["seed_name"],native_export_calls=value["native_export_calls"]))
  assert [(r["board"],r["seed_name"]) for r in observed]==[
    ("pc","zero"),("pc","high64"),("q35","zero"),("q35","high64")]
  assert guest["native_export_calls"]==sum(r["native_export_calls"] for r in observed)==36
  assert guest["guest_executions"]==len(observed)==4 and not execution_attempts
 finally:
  sys.path[:]=original_path
  for module,name,value in original_calls:setattr(module,name,value)
 result=dict(schema="heptakernel.x86-hpet-counter-capsule-readback.v1",
  status="COMPLETE_ORIGINALS_AND_HARDWARE_REPLAY_PASS",
  archive_sha256=index["archive"]["sha256"],index_sha256=sha(index_path.read_bytes()),
  archived_members=len(records),archived_uncompressed_bytes=total,
  compiler_qualification_recomputed_from_archived_full_bytes=True,
  complete_native_object_and_both_images_rebound=True,
  complete_native_stack_proof_recomputed=True,
  all_four_hardware_memory_and_mmio_observations_replayed=True,
  original_reports_and_original_paths_unmodified=True,
  relocation_is_only_a_hash_checked_archive_location_view=True,
  recorded_guest_executions=4,recorded_native_export_calls=36,
  fresh_guest_executions=0,fresh_native_subject_calls=0,compiler_invocations=0,
  subprocess_calls=0,process_or_target_execution_forbidden=True,
  cpu_accounting_connected=False,production_runtime_integrated=False,full_linux_acceptance="HOLD")
 write(output/"report.json",result)
 return result
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--archive",required=True,type=Path)
 parser.add_argument("--index",required=True,type=Path)
 parser.add_argument("--output",required=True,type=Path)
 args=parser.parse_args()
 print(json.dumps(readback(args.archive,args.index,args.output),sort_keys=True))
if __name__=="__main__":main()
