#!/usr/bin/env python3
"""Bind final runtime105 reports to the already fully verified original archive."""
import collections,hashlib,json,sys,time
from pathlib import Path
R=Path(__file__).resolve().parent;S=R/"selected-originals"
PREFIX="/__w/_temp/production-kernel-entry-v3-52941398550-1/"
SOURCE="/__w/HeptaKernel/HeptaKernel/"
I=json.loads((R/"zip-contents/production-kernel-entry-v3-52941398550-1.tar.xz.index.json").read_bytes())["files"]
def read(name):return json.loads((S/name).read_bytes())
def digest(raw):return hashlib.sha256(raw).hexdigest()
identity=collections.defaultdict(list)
for name,row in I.items():
    if row["kind"]=="file":identity[row["sha256"]].append(name)
refrows={};external={};missing=[];occurrences=0
def bind(path,sha,size=None,origin=""):
    global occurrences
    occurrences+=1
    assert isinstance(path,str) and isinstance(sha,str) and len(sha)==64
    key=(path,sha,size)
    if key in refrows or key in external:return
    if path.startswith(PREFIX):
        name=path[len(PREFIX):]
        if name not in I or I[name].get("sha256")!=sha or size is not None and I[name].get("bytes")!=size:
            missing.append(dict(path=path,sha256=sha,bytes=size,origin=origin,kind="in-archive-reference-mismatch"));return
        refrows[key]=dict(path=path,sha256=sha,bytes=I[name]["bytes"],member=name,binding="exact_original_archive_path")
        return
    candidates=[name for name in identity.get(sha,[]) if size is None or I[name]["bytes"]==size]
    source_relative=path[len(SOURCE):] if path.startswith(SOURCE) else path if path.startswith(("src/","tools/","tests/","compatibility/","arch/","docs/")) else None
    if source_relative is not None:
        matches=[name for name in candidates if name.endswith("/inputs/"+source_relative)]
        if source_relative=="Makefile":matches += [name for name in candidates if name in {"default-check/Makefile.before","default-check/Makefile.after"}]
        if not matches:
            missing.append(dict(path=path,sha256=sha,bytes=size,origin=origin,kind="source-closure-mismatch"));return
        chosen=sorted(set(matches),key=lambda n:(len(n),n))[0]
        refrows[key]=dict(path=path,sha256=sha,bytes=I[chosen]["bytes"],member=chosen,binding="exact_frozen_source_bytes",matching_copies=len(set(matches)))
        return
    basename=Path(path).name
    matching=[name for name in candidates if Path(name).name==basename]
    if matching:
        chosen=sorted(matching,key=lambda n:(len(n),n))[0]
        refrows[key]=dict(path=path,sha256=sha,bytes=I[chosen]["bytes"],member=chosen,binding="historical_path_byte_equivalent_archive_copy",matching_copies=len(matching))
        return
    if path.startswith(("/usr/","/bin/","/lib/","/sbin/")):
        external[key]=dict(path=path,sha256=sha,bytes=size,scope="Original host-tool identity declaration; binary not asserted present in this archive.")
        return
    missing.append(dict(path=path,sha256=sha,bytes=size,origin=origin,kind="unresolved-reference"))
def walk(value,origin):
    if isinstance(value,dict):
        if isinstance(value.get("path"),str) and isinstance(value.get("sha256"),str):
            bind(value["path"],value["sha256"],value.get("bytes") if type(value.get("bytes")) is int else None,origin)
        elif isinstance(value.get("path"),str) and isinstance(value.get("object_sha256"),str):
            bind(value["path"],value["object_sha256"],None,origin)
        if isinstance(value.get("source"),str) and isinstance(value.get("source_sha256"),str) and value["source"].startswith(("src/","tools/","tests/","compatibility/","arch/","docs/")):
            bind(value["source"],value["source_sha256"],None,origin)
        for k,v in value.items():walk(v,origin+"/"+str(k))
    elif isinstance(value,list):
        for n,v in enumerate(value):walk(v,origin+"/"+str(n))
report={"schema":"heptakernel.original-runtime105-fresh-final-report-readback.v1","status":"IN_PROGRESS",
    "source_head":"4d96349d8f474e5cf592bfe213e6671f5e93d2e0","run_id":52941398550,"artifact_id":18335723219,
    "new_native_subject_executions":0,"new_guest_executions":0,"new_compiler_invocations":0,
    "runtime105_new_exec_modules_qualified":False,"full_linux_acceptance":"HOLD"}
try:
    transport=json.loads((R/"archive-readback.json").read_bytes())
    assert transport["status"]=="PASS" and transport["verified_members"]==40098
    names=["context.json","entry/report.json","entry/runtime105/report.json","entry/execution/report.json",
           "entry/aggregate/report.json","default-entry/report.json","default-check/report.json"]
    documents={name:read(name) for name in names}
    e=documents["entry/execution/report.json"];a=documents["entry/aggregate/report.json"]
    b=documents["entry/runtime105/report.json"];d=documents["default-check/report.json"]
    assert documents["context.json"]["source_commit"]==report["source_head"]
    assert documents["entry/report.json"]["mode"]=="fresh" and documents["entry/report.json"]["status"]=="BUILT"
    assert b["status"]=="BUILT" and b["runtime_qualified"] is False and b["guest_executions"]==0
    assert b["native_linked_object_count"]==105
    assert e["status"]==a["status"]=="PASS" and e["runtime_qualified"] and a["runtime_qualified"]
    assert e["development_filtered"] is False and e["new_guest_executions"]==24 and a["new_guest_executions"]==0
    assert e["results"]==a["results"] and e["counts"]==a["counts"]
    assert e["complete_production_matrix_qualified"] and a["complete_production_matrix_qualified"]
    assert e["all_captured_cases_semantically_replayed"] and a["all_captured_cases_semantically_replayed"]
    assert e["counts"]["boots"]==24 and e["counts"]["actual_syscalls"]==e["counts"]["completed_returns"]==696
    for key in ["generic_linux_compatibility_qualified","initial_six_frame_release_qualified",
                "scheduler_or_smp_qualified","unexpected_return_guest_path_qualified","default_runtime_installed",
                "guest_memory_or_registers_modified","live_guest_mutation","old_guest_credit_transferred"]:
        assert e[key] is False and a[key] is False,key
    assert e["full_linux_acceptance"]==a["full_linux_acceptance"]=="HOLD"
    schedule=e["source_binding"]["schedules"]
    wanted={(suite,c["name"]):c for suite,cases in schedule.items() for c in cases}
    assert len(wanted)==24
    assert {k:len(v) for k,v in schedule.items()}=={"runtime":12,"anon":4,"mprotect":4,"usercopy":4}
    case_rows=[];seen=set();totals=collections.Counter();suite_totals=collections.defaultdict(collections.Counter)
    for result in e["results"]:
        suite=result["suite"];case=result["case"];key=(suite,case["name"])
        assert key in wanted and key not in seen and case==wanted[key]
        seen.add(key);path=result["case_report"]["path"];name=path[len(PREFIX):]
        assert path.startswith(PREFIX)
        c=read(name);documents[name]=c
        assert c["status"]=="PASS" and c["case"]==case
        assert c["disk_unchanged"] is True and c["disk_before_sha256"]==c["disk_after_sha256"]
        assert c["external_qmp_quit"] is True
        observations=c["observations"];assert observations["status"]=="PASS"
        syscalls=observations.get("actual_syscalls",0);returns=observations.get("completed_returns",0)
        assert type(syscalls) is int and type(returns) is int and syscalls==returns
        totals.update(actual_syscalls=syscalls,completed_returns=returns,boots=1)
        suite_totals[suite].update(actual_syscalls=syscalls,completed_returns=returns,boots=1)
        for obs in ["configuration_observation","paging_configuration_observation","memory_commit_observation","user_entry_observation"]:
            assert result[obs]["status"]=="PASS"
        case_rows.append(dict(suite=suite,name=case["name"],kind=case["kind"],report=name,
            actual_syscalls=syscalls,completed_returns=returns,report_sha256=I[name]["sha256"]))
    assert seen==set(wanted) and dict(totals)=={"actual_syscalls":696,"completed_returns":696,"boots":24}
    for suite,total in suite_totals.items():
        for key,value in total.items():assert e["counts"]["suites"][suite][key]==value
    assert sum(x["kind"]=="positive" for x in case_rows)==16
    stacks={}
    for name in ["boot_stack_proof","fault_stack_proof","syscall_exit_stack_proof","callback_finish_stack_proof"]:
        p=b["proofs"][name];assert p["status"]=="PASS" and p["native_regions"]==105
        assert p["required_stack_bytes"]<=p["configured_stack_bytes"]
        stacks[name]={k:p[k] for k in ["status","native_regions","maximum_stack_bytes","required_stack_bytes","configured_stack_bytes"]}
    binding=b["executable"]["executable_binding"]
    for key in ["all_native_text_bytes_bound","allocated_sections_identical","loaded_bytes_checked","complete_user_entry_text_and_metadata_bound"]:
        assert binding[key] is True,key
    assert binding["total_native_object_count"]==105 and binding["original_native_objects_unchanged"]==104
    assert d["status"]=="PASS" and d["runner_default_selection_verified"] is True
    assert d["original_reports_unchanged"] is True and d["original_images_unchanged"] is True
    assert d["original_full105_verifier_executions"]==2 and d["new_guest_executions"]==0
    assert d["main_default_changed"] is False and d["default_runtime_installed"] is False
    assert d["root_make_changes"]==d["make_transformation"]["root_make_changes"]==2
    assert d["make_transformation"]=={"complete_source_inverse":True,"previous_default_target":"production-kernel-v2","root_make_changes":2,"selected_default_target":"production-kernel-v3"}
    for key in ["image","linked"]:
        assert documents["default-entry/report.json"]["kernel"][key]["sha256"]==b["executable"][key]["sha256"]
        assert documents["entry/report.json"]["kernel"][key]["sha256"]==b["executable"][key]["sha256"]
    verification_name=d["default_entry_verification"]["path"][len(PREFIX):]
    documents[verification_name]=read(verification_name)
    assert documents[verification_name]["status"]=="PASS"
    manifests=[]
    for parent in ["entry/runtime105","entry/execution","entry/aggregate"]:
        name=parent+"/artifact-manifest.json";manifest=read(name)
        for relative,info in manifest.items():
            assert set(info)=={"bytes","sha256"}
            member=parent+"/"+relative
            assert member in I and I[member]["kind"]=="file"
            assert all(I[member][key]==info[key] for key in ["bytes","sha256"]),member
        manifests.append(dict(path=name,files=len(manifest),sha256=I[name]["sha256"]))
    for name,doc in documents.items():walk(doc,name)
    report.update(report_documents=len(documents),file_reference_occurrences=occurrences,
        unique_archive_byte_bound_references=len(refrows),external_host_tool_identities=len(external),
        unresolved_references=missing,byte_bound_references=list(refrows.values()),
        declared_external_host_tools=list(external.values()),cases=case_rows,case_totals=dict(totals),
        suite_totals={k:dict(v) for k,v in suite_totals.items()},positive_cases=16,refusal_cases=8,
        four_stack_proofs=stacks,manifests=manifests,manifest_file_refs=sum(x["files"] for x in manifests),
        composition_native_objects=105,kernel={k:b["executable"][k] for k in ["image","linked"]},
        runner_default=dict(status="PASS",original_verifier_executions=2,make_changes=2,
            inverse=True,main_changed=False,default_runtime_installed=False),
        original_build_flags_preserved=dict(status=b["status"],runtime_qualified=b["runtime_qualified"],guest_executions=b["guest_executions"]),
        original_fresh_guest_scope="complete 24-case user-entry migration matrix",
        observations_are_not_new_guest_or_original_semantic_verifier_execution=True)
    assert not missing,"unresolved original report file references"
    report["status"]="PASS"
except BaseException as error:
    report.update(status="FAIL",error_type=type(error).__name__,error=str(error))
    raise
finally:
    (R/"report-reference-readback.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in {"byte_bound_references","declared_external_host_tools","cases","unresolved_references"}},sort_keys=True))
    if missing:print(json.dumps({"unresolved_count":len(missing),"first":missing[:10]},sort_keys=True))
