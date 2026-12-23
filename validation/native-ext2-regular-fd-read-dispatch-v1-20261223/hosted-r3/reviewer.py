import hashlib,json,sys
from pathlib import Path
B=Path("/home/qian-qi/.heptakernel-active-6caa/b9-hosted-success-review-r1")
P=B/"publication-r2";P.mkdir(mode=0o700,exist_ok=False)
payload=json.loads(sys.stdin.read())
for name,value in payload["metadata"].items():
    assert "/" not in name
    (P/name).write_text(value,encoding="utf-8")
(P/"reviewer.py").write_text(payload["reviewer_source"])
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def dump(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
manifest_path=B/"zip-members/ext2-regular-fd-read-dispatch-v1-archive-manifest.json"
archive_path=B/"zip-members/ext2-regular-fd-read-dispatch-v1-raw-evidence.tar.xz"
M=json.loads(manifest_path.read_bytes());A=json.loads((B/"archive-readback.json").read_bytes())
assert (A["status"],A["members"],A["payload_bytes"])==("ARCHIVE_ALL_BYTES_MODES_VERIFIED",4353,72721171)
C=B/"original-report-copies"
reports={k:json.loads((C/(k+"/report.json" if k else "report.json")).read_bytes()) for k in ("","graph","native","saved","source")}
c,g,n,s,source=(reports[k] for k in ("","graph","native","saved","source"))
assert c["status"]==n["status"]==s["status"]==source["status"]=="PASS" and g["status"]=="COMPILED"
assert c["git_before"]==c["git_after"] and c["git_after"]["head"]=="7a28677b40f86152106987264f55cd1ab26d2851"
assert len(c["source_inputs"])==len(c["git_after"]["tracked_input_blobs"])==379
labels=["author","author-controls","dispatch-model-controls","ci-controls","source","restore","build","native","saved"]
assert [r["label"] for r in c["stages"]]==labels
def bind(row,name):
    target=M["members"][name]
    assert all(row[k]==target[k] for k in ("bytes","sha256","git_blob","path")),name
for stage in c["stages"]:
    assert stage["status"]=="PASS" and stage["started"] and stage["exit_code"]==0 and not stage["timed_out"]
    for stream in ("stdout","stderr"):bind(stage[stream],"commands/"+stage["label"]+"."+stream)
for name,row in c["reports"].items():bind(row,name+"/report.json")
assert len(g["source_inputs"])==360 and len(n["source_inputs"])==len(s["source_inputs"])==366
assert set(g["source_inputs"])<=set(n["source_inputs"])<=set(c["source_inputs"])
assert n["source_inputs"]==s["source_inputs"]
for name,row in g["source_inputs"].items():
    assert all(row[k]==n["source_inputs"][name][k] for k in ("path","bytes","sha256")),name
for name,row in n["source_inputs"].items():
    assert all(row[k]==c["source_inputs"][name][k] for k in ("path","bytes","sha256")),name
    assert row["mode"]==(int(c["git_after"]["tracked_input_blobs"][name]["mode"],8)&0o777),name
for name,row in c["source_inputs"].items():
    assert row["git_blob"]==c["git_after"]["tracked_input_blobs"][name]["git_blob"],name
assert n["source_audit"]["missing"]==s["source_audit"]["missing"]==[]
assert n["calls_finalized"] and s["calls_finalized"]
assert n["calls"]["attempted"]==n["calls"]["returned"]==1804
assert n["calls"]["entries"]==n["calls"]["attempted_entries"] and n["calls"]["phases"]==n["calls"]["attempted_phases"]
assert sum(n["calls"]["entries"].values())==sum(n["calls"]["phases"].values())==1804
assert s["calls"]["attempted"]==s["calls"]["returned"]==0 and s["model"]["total_model_calls"]==1804
assert n["model"]["actual_native_calls"]==s["model"]["actual_native_calls"]==0
assert n["model"]["isolated_calls"]+n["model"]["retained_flow_calls"]==1804
assert c["aggregate_counts"]["new_subject_host_calls"]==1804
assert s["new_library_loads"]==s["new_hia_compiles"]==0 and s["new_decoder_processes"]==2
assert c["new_guest_executions"]==c["new_privileged_operations"]==0
assert c["default_runtime_adopted"] is False and c["physical_adoption_qualified"] is False and c["full_linux_acceptance"]=="HOLD"
representations={}
for name,row in c["source_inputs"].items():
    representations[name]=[p for p,r in M["members"].items() if p.endswith("/"+name) and all(r[k]==row[k] for k in ("bytes","sha256","git_blob"))]
archive_id=ident(archive_path.read_bytes());manifest_id=ident(manifest_path.read_bytes())
assert archive_id["git_blob"]=="c95c00cecd2111ddc247610a022cd7aa43ba9c6a"
assert manifest_id["git_blob"]=="fc498fc453e9d9071c9838f0516310e32bdb56e2"
run=json.loads((P/"github-run.json").read_bytes())
assert run["id"]==51266177709 and run["head_sha"]==c["git_after"]["head"] and run["conclusion"]=="success"
jobs=json.loads((P/"github-jobs.json").read_bytes())["jobs"]
assert len(jobs)==1 and jobs[0]["id"]==158360075635 and jobs[0]["conclusion"]=="success"
artifacts=json.loads((P/"github-artifacts.json").read_bytes())["artifacts"]
assert len(artifacts)==1 and artifacts[0]["id"]==17636583349 and artifacts[0]["digest"]=="sha256:87188fe174bd9b8b92990e3f042f7f057646a3c371316b9135eeb1714bc1453e"
result={"schema":"heptakernel.b9-hosted-success-independent-review.v1","status":"PASS","run_id":51266177709,"job_id":158360075635,"artifact_id":17636583349,"head":c["git_after"]["head"],"original_archive":archive_id,"original_manifest":manifest_id,"archive_members_verified":4353,"archive_payload_bytes":72721171,"nine_actual_stages_passed":labels,"git_before_after_equal":True,"ci_tracked_inputs":379,"graph_inputs":360,"native_and_saved_inputs":366,"shared_graph_native_source_bytes_match":True,"native_saved_input_bytes_modes_equal":True,"all_native_sources_match_final_ci_and_git_modes":True,"native_only_extra_inputs":sorted(set(n["source_inputs"])-set(g["source_inputs"])),"archived_ci_sources_present":sum(bool(v) for v in representations.values()),"ci_source_bytes_not_found_in_original_archive":[k for k,v in representations.items() if not v],"original_native_calls":1804,"saved_observations":1804,"saved_new_subject_calls":0,"saved_new_library_loads":0,"saved_new_decoder_processes":2,"original_aggregate_counts":c["aggregate_counts"],"default_runtime_adopted":False,"physical_adoption_qualified":False,"full_linux_acceptance":"HOLD","this_review_new_compilers":0,"this_review_new_decoders":0,"this_review_new_subject_calls":0,"this_review_new_library_loads":0,"this_review_new_guests":0,"scope":"Read-only reconciliation of original hosted evidence; no rerun of project verifier or native oracle"}
dump(P/"source-representations.json",representations)
result["reader_r1_correction"]="The pure model reports zero native calls in both modes; actual native calls are bound by the separate finalized call observer. The first reader incorrectly expected that model-only field to equal 1804. Original reports are unchanged."
dump(P/"review.json",result)
(P/"README.md").write_text("""# B9 hosted ordinary read/pread validation

GitHub Actions run 51266177709, job 158360075635, completed successfully at source commit 7a28677b40f86152106987264f55cd1ab26d2851. All nine source, restoration, build, native and saved-verification stages exited zero. Packaging and upload also succeeded.

The original campaign completed 1,804 ordinary subject calls. Saved verification checked 1,804 observations, made zero new subject calls and loaded zero new libraries; it ran two decoder processes. The fresh graph used 15 HIA compiler processes and one original admission gate. Full Linux acceptance remains HOLD, with no default-runtime or physical-adoption claim.

The earlier failure compared source dictionaries with different row shapes. This successful run reached the final source checks and recorded identical before/after Git state for 379 tracked inputs. Independent read-only reconciliation confirms that all 360 graph inputs match the native inventory's bytes, the 366 native and saved inputs are equal including modes, and native inputs match the final CI and Git records. The six legitimate native-only inputs are listed in review.json.

The original GitHub ZIP digest was checked before extraction. Every one of the original archive's 4,353 regular members, totaling 72,721,171 payload bytes, was fully read and checked against the original manifest by size, SHA256, Git blob identity and mode. The unchanged raw archive and original manifest are retained with official run/job/artifact metadata and the complete job log. Source-byte representations present in the original archive and any absent CI-only inputs are enumerated explicitly in the review.

The first independent reader confused the pure-model native-call field (zero in both modes) with the separate finalized native call observer (1,804). Its failed script, request and terminal streams are preserved; this corrected reader changes no original campaign evidence.

This review does not execute the project verifier, compiler, decoder, native oracle, library or guest. It preserves the earlier failure separately and does not combine calls across campaigns. The ephemeral materialized download URL is excluded from public records; the original artifact identity and verified digest remain.
""")
rows=[{"path":p.name,**ident(p.read_bytes()),"local_path":str(p)} for p in sorted(P.iterdir()) if p.is_file()]
rows.extend([{"path":"raw-evidence.tar.xz",**archive_id,"local_path":str(archive_path)},{"path":"original-manifest.json",**manifest_id,"local_path":str(manifest_path)}])
dump(P/"publication-files.json",{"prefix":"validation/native-ext2-regular-fd-read-dispatch-v1-20261223/hosted-r3","files":rows})
print(json.dumps({"status":"PASS","files":len(rows),"original_calls":1804,"saved_calls":0,"saved_decoders":2,"archived_sources":result["archived_ci_sources_present"],"missing_ci_sources":result["ci_source_bytes_not_found_in_original_archive"],"review":ident((P/"review.json").read_bytes()),"manifest":manifest_id},sort_keys=True))
