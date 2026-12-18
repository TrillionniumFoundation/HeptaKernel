import hashlib, json, pathlib, stat, collections
ROOT=pathlib.Path("/tmp/heptakernel-8180-boot101-custody-50253946205")
PREFIX="__w/_temp/heptakernel-vm-account-boot101-build/"
def need(x,m):
    if not x: raise ValueError(m)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def saved(name): return (ROOT/"original-files"/(PREFIX+name)).read_bytes()
initial_raw=(ROOT/"initial-custody.json").read_bytes()
initial=json.loads(initial_raw)
failure_raw=saved("failure.json")
failure=json.loads(failure_raw)
expected=failure["partial_output_inventory"]
need(failure["status"]=="FAILED" and failure["schema"]=="heptakernel.vm-account-boot101-build-failure.v1","original failure")
actual_names={p[len(PREFIX):] for p in initial["members"] if p.startswith(PREFIX)}
need(len(actual_names)==156 and actual_names==set(expected)|{"failure.json"},"all original failure and155 run files")
rows={}
for name,want in expected.items():
    raw=saved(name)
    need(identity(raw)=={k:want[k] for k in ("bytes","sha256","git_blob")},"original partial row")
    path=ROOT/"original-files"/(PREFIX+name)
    need(stat.S_IMODE(path.stat().st_mode)==want["mode"],"original partial mode")
    rows[name]=want
need(not any(name.startswith("run/products/") for name in rows),"no boot products")
need("run/report.json" not in rows and failure["original_pre_export_parent"] is None,"no successful parent")
ledger_raw=saved("run/invocations.jsonl")
ledger=[json.loads(x) for x in ledger_raw.splitlines()]
commands=failure["commands_attempted"]
need(len(commands)==6 and len(ledger)==12,"six original metadata invocations")
labels=["gcc-version","gcc-target","ld-version","nm-version","objcopy-version","objdump-version"]
command_checks=[]
for i,c in enumerate(commands):
    label=c["command"]["label"]
    need(label==labels[i] and c["command"]["ordinal"]==i and c["exit_code"]==0,"successful original metadata command")
    for stream in ("stdout","stderr"):
        need(identity(saved("run/streams/"+label+"."+stream))==c[stream],"original complete stream")
    need(c["stderr"]["bytes"]==0 and c["spawn_attempts"]==c["process_starts"]==1,"original command count/empty stderr")
    command_checks.append({"label":label,"exit_code":c["exit_code"],"stdout":c["stdout"],"stderr":c["stderr"],"pid":c["pid"],"elapsed_seconds":c["elapsed_seconds"]})
groups=collections.Counter()
for name in rows:
    parts=name.split("/")
    groups["/".join(parts[:2])]+=1
run_files={name[len("run/"):]:row for name,row in rows.items()}
need(len(run_files)==155 and sum(groups.values())==155,"full run custody")
result={"schema":"heptakernel.boot101-failed-original-artifact-custody.v1",
"status":"COMPLETE_AVAILABLE_ORIGINAL_FAILURE_BYTES_PRESERVED",
"run_id":50253946205,"job_id":154995755407,"activation":"863678969b4a7ed4f390fd8a9141b26cf5ce65cd",
"artifact_id":17209775675,"artifact":initial["ZIP"],"initial_ZIP_inventory":identity(initial_raw),
"whole_ZIP_members":156,"whole_ZIP_member_bytes":initial["expanded_original_member_bytes"],
"original_failure":identity(failure_raw),"original_error":failure["error"],
"original_partial_inventory_exact":True,"original_partial_modes_exact":True,
"original_run_files":155,"original_run_groups":dict(sorted(groups.items())),"original_run_inventory":run_files,
"complete_original_ledger":identity(ledger_raw),"original_ledger_rows":12,"original_commands":command_checks,
"phase_reached":"Six metadata commands completed; typed import/export data admission refused before assembly.",
"successful_parent_report":None,"boot101_ELF64":None,"boot101_ELF32":None,"assembly_object":None,
"successful175_run_available":False,"successful_seven_role_binding":None,
"packaging":{"selected_nested_output_archives":0,"outer_evidence_archive":None,
"external_setup_originals_in_ZIP":False,"setup_copies_preserved_in_run":7,
"note":"The official ZIP contains only failure.json and155 original run files under the build prefix. Seven complete setup copies are present in run/setup; no distinct external setup directory is invented."},
"semantic_claim":"This is full available-byte custody for the original failed attempt, not a build or runtime PASS.",
"source":{"download_inventory":identity((ROOT/"download-and-inventory.py").read_bytes()),
"failure_data_audit":None},
"local_original_root":str(ROOT/"original-files"/PREFIX),"original_ZIP_path":str(ROOT/"original-artifact.zip"),
"new_subjects":0,"original_compiler_calls":0,"new_linker_calls":0,"guest_entries":0,"ref_updates":0}
out=ROOT/"failure-custody.json"
need(not out.exists(),"fresh custody result")
raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
out.write_bytes(raw)
need(out.read_bytes()==raw,"whole saved result")
print(json.dumps({"custody":identity(raw),"groups":result["original_run_groups"],"original_error":result["original_error"],"original_files":len(rows),"ledger_rows":len(ledger),"commands":command_checks},indent=2))
