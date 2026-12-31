"""Verify the original CI archive; no compiler, subject, or guest is invoked."""
import argparse, hashlib, io, json, re, stat, tarfile, zipfile
from pathlib import Path, PurePosixPath
RUN=52919359209
HEAD="3f3b5eccbcb210ed7e6414c212cddbf54201c3e3"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--archive",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 raw=a.archive.read_bytes()
 assert ident(raw)==dict(bytes=47512147,sha256="521b20ee1091a1598ac51589dcdb83675e0a6cc473c673ab051feb8e01be9dc9")
 assert not a.output.exists(),"fresh output directory required"
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  infos=z.infolist();names=[x.filename for x in infos]
  assert len(names)==len(set(names))==7219
  for x in infos:
   q=PurePosixPath(x.filename)
   assert str(q)==x.filename and not q.is_absolute() and ".." not in q.parts and "\\" not in x.filename
   assert x.create_system==3 and stat.S_ISREG(x.external_attr>>16) and not x.is_dir()
  context=json.loads(z.read("context.json"));report=json.loads(z.read("report.json"));clock=json.loads(z.read("clock-preflight.stdout"));image=json.loads(z.read("runtime105-image-regression/report.json"))
  assert context["source_commit"]==report["source_commit"]==HEAD
  assert context["github"]["GITHUB_RUN_ID"]==str(RUN) and context["github"]["GITHUB_RUN_ATTEMPT"]=="1"
  assert context["status"]=="SOURCES_FROZEN"
  sources=context["source_inputs"];expected={"ci-sources/"+n for n in sources}
  assert {n for n in names if n.startswith("ci-sources/")}==expected
  assert len(sources)==context["source_files"]==7184
  assert sum(r["bytes"] for r in sources.values())==context["source_bytes"]==175300068
  for n,r in sources.items():
   b=z.read("ci-sources/"+n)
   assert ident(b)=={k:r[k] for k in ("bytes","sha256")}
   assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==r["git_blob_sha1"]
   assert r["mode"] in (0o644,0o755)
   assert r["git_mode"]==("100755" if r["mode"]==0o755 else "100644")
   assert stat.S_IMODE(z.getinfo("ci-sources/"+n).external_attr>>16)==r["mode"]
  def source(r):
   prefix="/__w/HeptaKernel/HeptaKernel/";assert r["path"].startswith(prefix)
   assert ident(z.read("ci-sources/"+r["path"][len(prefix):]))=={k:r[k] for k in ("bytes","sha256")}
  assert report["status"]=="PASS" and len(report["commands"])==6
  for r in report["commands"]:
   assert r["exit"]==0;source(r["source"])
   for stream in ("stdout","stderr"):
    s=r[stream];assert ident(z.read(PurePosixPath(s["path"]).name))=={k:s[k] for k in ("bytes","sha256")}
   m=re.search(rb"Ran (\d+) tests? in ",z.read(PurePosixPath(r["stderr"]["path"]).name))
   assert m and int(m[1])==r["tests"]
  assert [r["tests"] for r in report["commands"]]==[28,12,14,25,9,12]
  assert clock["status"]=="CLOCK_DOMAIN_OBSERVED" and clock["full_provider_import_completed"] is True
  assert len(clock["imported_local_sources"])==256
  for r in list(clock["imported_local_sources"].values())+[clock["probe"],clock["provider"]]:source(r)
  assert image["status"]=="PASS" and image["completed_checks"]==7 and len(image["checks"])==7
  assert all(r["status"]=="PASS" for r in image["checks"])
  for r in [image["runtime_builder"],image["test_source"],*image["original_component_readers"].values()]:source(r)
  prefix="/__w/_temp/runtime107-boundaries-"+str(RUN)+"-1/"
  assert len(image["input_readback"])==10
  for path,r in image["input_readback"].items():
   assert path==r["path"] and path.startswith(prefix)
   assert ident(z.read(path[len(prefix):]))=={k:r[k] for k in ("bytes","sha256")}
  for stage in ("source-freeze","clock-preflight","runtime105-image-regression"):
   assert z.read(stage+".exitcode")==b"0\n" and z.read(stage+".stderr")==b""
  for r in (context,report,clock,image):
   assert r["new_guest_executions"]==r["new_hia_compiler_invocations"]==0 and r["full_linux_acceptance"]=="HOLD"
  assert image["new_native_subject_calls"]==image["new_image_links"]==image["modified_input_files"]==0
  assert image["full_runtime_composition_verified"] is False and image["runtime_qualified"] is False
  summary=dict(schema="heptakernel.runtime107-boundary-ci-readback.v2",status="PASS",run_id=RUN,job_id=163835472816,
   source_commit=HEAD,artifact=dict(id=18312586826,**ident(raw)),boundary_tests=100,boundary_suites=6,original_image_checks=7,
   all_command_stream_hashes_rechecked=True,full_provider_import_completed=True,imported_local_sources=256,
   clock_domain=clock["clock_domain"],frozen_source_count=7184,frozen_source_payload_bytes=175300068,
   archived_source_payloads_verified=7184,archived_source_modes_verified=7184,
   missing_archived_workflow_sources=[],complete_source_transport_status="PASS",original_image_inputs_verified=10,
   full_runtime_composition_verified=False,new_guest_executions=0,new_native_subject_calls=0,
   new_hia_compiler_invocations=0,whole_kernel_qualified=False,full_linux_acceptance="HOLD")
  selected=[n for n in names if not n.startswith("ci-sources/") or n.startswith("ci-sources/.github/workflows/")]
  assert len(selected)==38
  a.output.mkdir(mode=0o700);packed=a.output/"original-evidence.tar.xz";rows={}
  with tarfile.open(packed,"x:xz",format=tarfile.USTAR_FORMAT,preset=6) as out:
   for n in sorted(selected):
    b=z.read(n);mode=stat.S_IMODE(z.getinfo(n).external_attr>>16);x=tarfile.TarInfo(n);x.size=len(b);x.mode=mode;x.mtime=0
    out.addfile(x,io.BytesIO(b));rows[n]=dict(mode=mode,**ident(b))
  with tarfile.open(packed,"r:xz") as back:
   members=back.getmembers();assert len(members)==len(rows) and {x.name for x in members}==set(rows)
   for x in members:
    assert x.isreg() and x.mode==rows[x.name]["mode"]
    assert ident(back.extractfile(x).read())=={k:rows[x.name][k] for k in ("bytes","sha256")}
  index=dict(schema="heptakernel.runtime107-boundary-ci-selected-evidence.v2",source_run=RUN,source_commit=HEAD,
   source_artifact=summary["artifact"],archive=ident(packed.read_bytes()),member_count=len(rows),
   payload_bytes=sum(r["bytes"] for r in rows.values()),files=rows,complete_archive_readback=True,
   selection="All original non-source artifact files and the three formerly omitted workflow files. All 7184 frozen source payloads were verified; their original Git blob identities remain in context.json.")
  for n,d in (("readback.json",summary),("original-evidence.index.json",index)):
   (a.output/n).write_text(json.dumps(d,sort_keys=True,indent=2)+"\n")
  print(json.dumps(summary,sort_keys=True));print(json.dumps(dict(selected_archive=index["archive"],members=len(rows),payload_bytes=index["payload_bytes"]),sort_keys=True))
if __name__=="__main__":main()

