#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recorded ordinary fstat/enumeration host campaign using restored qualified tools."""
from __future__ import annotations
import argparse, contextlib, ctypes, hashlib, importlib, io, json, os
import signal, stat, subprocess, sys, tarfile, time, traceback
from pathlib import Path, PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit("Verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from runtime_build_processes import wait_without_reaping, stop_process_group
PREFIX = "validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3"
CAPSULE, MANIFEST = PREFIX + "/raw-evidence.tar.xz", PREFIX + "/manifest.json"
CAPSULE_BYTES = 1320364
CAPSULE_SHA256 = "faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f"
CAPSULE_GIT = "80b0ef4362e58cc75be8f16df94a1372619813a6"
MANIFEST_BYTES, MANIFEST_GIT = 302334, "92bbe207a968bea69c968d68a54f0bc8a2675d80"
CAPSULE_MEMBERS, CAPSULE_PAYLOAD_BYTES, TOOL_FILES = 455, 21021422, 43
RUNNER = "tests/test_ext2_dir_fd_stat_owner_v1_enumeration.py"
BUILDER = "tests/ext2_dir_fd_stat_owner_v1_enumeration_build_support.py"
AUTHOR = "tools/author_ext2_dir_fd_stat_enumeration_stack_v1.py"
AUTHOR_TEST = "tests/test_author_ext2_dir_fd_stat_enumeration_stack_v1.py"
SELF = "tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py"
SOURCE_TEST = "tests/test_ext2_dir_fd_stat_enumeration_v1_ci.py"
MAKE = "tools/ext2_dir_fd_stat_enumeration_v1.mk"
WORKFLOW = ".github/workflows/native-ext2-dir-fd-stat-enumeration-v1.yml"
DOC = "docs/native-ext2-dir-fd-stat-enumeration-v1-ci.md"
MODEL_INPUTS = (
 'compatibility/native-ext2-dir-linear-fixture-lock.json',
 'compatibility/native-ext2-dir-snapshot-fixture-lock.json',
 'tests/ext2_dir_emit_batch_reference.py','tests/ext2_dir_fd_owner_reference.py',
 'tests/ext2_dir_fd_stat_owner_v1_cases.py','tests/ext2_dir_fd_stat_owner_v1_reference.py',
 'tests/ext2_dir_linear_reference.py','tests/ext2_dir_linear_support.py',
 'tests/ext2_dir_snapshot_support.py','tests/hia_link_scalar_support.py',
 'tests/hia_link_views_support.py','tests/linux_dirent64_batch_support.py',
 'tests/test_ext2_dir_snapshot.py','tests/test_hia_link_scalar.py',
 'tests/test_linux_dirent64_batch.py','tests/fixtures/ext2_dir_linear_images.tar.xz',
 'tests/fixtures/ext2_dir_snapshot_reference.tar.xz','tools/author_ext2_dir_linear.py',
 'tools/bootstrap_hia_kernel.py','tools/bootstrap_hia_link_scalar.py',
 'tools/bootstrap_hia_link_views.py','tools/hia_object_snapshot.py',
 'tests/ext2_dir_fd_stat_owner_v1_enumeration_reference.py',
 'tests/ext2_dir_fd_stat_owner_v1_enumeration_cases.py','tests/ext2_dir_owned_enumeration_reference.py')
EXTRA_INPUTS = (RUNNER, AUTHOR_TEST, SELF, SOURCE_TEST, MAKE, WORKFLOW, DOC,
 "Makefile", "tools/runtime_build_processes.py", CAPSULE, MANIFEST,
 "tests/ext2_dir_fd_stat_owner_v1_enumeration_reference.py",
 "tests/ext2_dir_fd_stat_owner_v1_enumeration_cases.py") + MODEL_INPUTS
STAGE_TIMEOUTS = {"author":120, "author-controls":180, "ci-controls":180,
 "source":600, "restore":300, "build":1800, "native":1200, "saved":1200}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))

def save(path, value):
    path = Path(path); temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    temporary.replace(path)

def require_fresh_output(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path, "Absolute canonical output required"
    assert not path.is_relative_to(ROOT), "Output must be outside the source tree"
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    assert path.stat().st_uid == os.geteuid() and stat.S_IMODE(path.stat().st_mode) == 0o700
    return path

@contextlib.contextmanager
def no_execution():
    events, active = [], [True]
    def audit(event, args):
        if active[0] and event in ("subprocess.Popen", "ctypes.dlopen", "os.system"):
            events.append(dict(event=event, arguments=repr(args)))
            raise AssertionError(("source/qualification must not execute", event))
    sys.addaudithook(audit)
    try:
        yield events
    finally:
        active[0] = False

def graph_module():
    return importlib.import_module("ext2_dir_fd_stat_owner_v1_enumeration_build_support")

def validated_members(raw, expected, *, maximum_payload):
    """Read every regular member without using tar-controlled extraction paths."""
    rows, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
        for member in archive:
            name = member.name; relative = PurePosixPath(name)
            assert name and not relative.is_absolute() and str(relative) == name
            assert ".." not in relative.parts and "\\" not in name
            assert member.isfile() and not member.issparse(), (name, member.type)
            assert name not in rows and name in expected, ("duplicate/unknown", name)
            row = expected[name]
            assert type(row["bytes"]) is int and 0 <= row["bytes"] <= maximum_payload
            assert type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
            assert member.size == row["bytes"] and member.mode == row["mode"]
            total += member.size; assert total <= maximum_payload
            stream = archive.extractfile(member); assert stream is not None
            content = stream.read(member.size + 1); assert len(content) == member.size
            assert sha(content) == row["sha256"] and git_blob(content) == row["git_blob"]
            rows[name] = content
    assert set(rows) == set(expected), ("member inventory", sorted(set(expected)-set(rows)))
    return rows, total

def restore_tools(output):
    output = require_fresh_output(output)
    result = dict(schema="heptakernel.ext2-dir-fd-stat-enumeration-v1-restored-tools.v1",
      status="RUNNING", output=str(output), new_bootstraps=0, new_hia_compiles=0,
      new_gate_calls=0, new_subject_host_calls=0, new_guest_executions=0,
      new_privileged_operations=0)
    try:
        raw, manifest_raw = (ROOT/CAPSULE).read_bytes(), (ROOT/MANIFEST).read_bytes()
        assert len(raw)==CAPSULE_BYTES and sha(raw)==CAPSULE_SHA256 and git_blob(raw)==CAPSULE_GIT
        assert len(manifest_raw)==MANIFEST_BYTES and git_blob(manifest_raw)==MANIFEST_GIT
        manifest=json.loads(manifest_raw)
        assert manifest["schema"]=="heptakernel.ext2-dir-fd-stat-enumeration-v1-object-evidence.v1"
        for key,value in (("bytes",len(raw)),("sha256",sha(raw)),("git_blob",git_blob(raw))):
            assert manifest["archive"][key]==value
        contents,total=validated_members(raw,manifest["members"],maximum_payload=CAPSULE_PAYLOAD_BYTES)
        assert len(contents)==CAPSULE_MEMBERS and total==CAPSULE_PAYLOAD_BYTES
        selected={name:body for name,body in contents.items() if name.startswith("qualified-tools/")}
        assert len(selected)==TOOL_FILES
        for name,body in selected.items():
            dest=output/name;dest.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            with dest.open("xb") as stream:stream.write(body)
            dest.chmod(manifest["members"][name]["mode"])
            assert dest.read_bytes()==body
            assert stat.S_IMODE(dest.stat().st_mode)==manifest["members"][name]["mode"]
        with no_execution() as events:
            build=graph_module()
            compilers={name:build.identity(output/path) for name,path in (
              ("core","qualified-tools/core/native-compiler-rebuilt-2"),
              ("views","qualified-tools/views/compiler-rebuilt-2"),
              ("disjoint","qualified-tools/disjoint/compiler-rebuilt-2"))}
            qualifications=build.qualifiers(compilers)
        assert not events
        reread={name:identity(output/name) for name in sorted(selected)}
        for name,row in reread.items():
            assert all(row[k]==manifest["members"][name][k] for k in ("bytes","sha256","git_blob"))
        assert (ROOT/CAPSULE).read_bytes()==raw and (ROOT/MANIFEST).read_bytes()==manifest_raw
        result.update(status="PASS",archive=identity(ROOT/CAPSULE),manifest=identity(ROOT/MANIFEST),
          checked_members=len(contents),checked_payload_bytes=total,restored_files=reread,
          compilers=compilers,qualifications=qualifications,prohibited_execution_events=events,
          historical_build_artifacts_used_as_fresh_graph=False)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
    finally:
        save(output/"report.json",result)
        print(json.dumps({key:result.get(key) for key in ("status","error","checked_members",
          "new_bootstraps","new_hia_compiles","new_subject_host_calls","new_guest_executions")},sort_keys=True))
    return result

def input_paths():
    with no_execution() as events:
        build=graph_module()
        paths=set(build.source_paths())|{ROOT/name for name in EXTRA_INPUTS}
        paths|=set(build.local_imports(paths))
    assert not events
    return sorted(paths)

def snapshot_sources(output):
    rows={}
    for path in input_paths():
        assert path.is_file() and not path.is_symlink()
        path=path.resolve();assert path.is_relative_to(ROOT)
        name=path.relative_to(ROOT).as_posix();raw=path.read_bytes()
        dest=output/"source-inputs"/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
        assert path.read_bytes()==raw==dest.read_bytes()
        rows[name]=identity(path)
    return rows

def verify_sources(rows,output):
    for name,row in rows.items():
        assert Path(row["path"])==ROOT/name and identity(ROOT/name)==row
        assert (output/"source-inputs"/name).read_bytes()==(ROOT/name).read_bytes()

def command_plan(output):
    output=Path(output);py=[sys.executable,"-I","-S","-B"]
    tools=output/"tools"/"qualified-tools"
    return [
      ("author",py+[str(ROOT/AUTHOR),"--check"]),
      ("author-controls",py+[str(ROOT/AUTHOR_TEST)]),
      ("ci-controls",py+[str(ROOT/SOURCE_TEST)]),
      ("source",py+[str(ROOT/RUNNER),"--source-only","--output",str(output/"source")]),
      ("restore",py+[str(ROOT/SELF),"--restore-tools","--output",str(output/"tools")]),
      ("build",py+[str(ROOT/BUILDER),"--core-compiler",str(tools/"core/native-compiler-rebuilt-2"),
        "--views-compiler-dir",str(tools/"views"),"--disjoint-compiler-dir",str(tools/"disjoint"),
        "--output",str(output/"graph")]),
      ("native",py+[str(ROOT/RUNNER),"--graph-report",str(output/"graph/report.json"),
        "--output",str(output/"native")]),
      ("saved",py+[str(ROOT/RUNNER),"--verify-only",str(output/"native/report.json"),
        "--output",str(output/"saved")])]

def run_stage(output,label,argv,*,timeout,environment):
    directory=output/"commands";directory.mkdir(exist_ok=True);path=directory/label
    row=dict(label=label,argv=list(argv),cwd=str(ROOT),timeout_seconds=timeout,
      environment={key:environment.get(key) for key in ("TMPDIR","PATH","LC_ALL","DIRFD_STAT_ENUM_V1_CI_CONTROL_OUTPUT")},
      started=False,timed_out=False,exit_code=None,status="RUNNING",started_unix_ns=time.time_ns())
    process=None;save(path.with_suffix(".json"),row)
    try:
        with path.with_suffix(".stdout").open("wb") as stdout,path.with_suffix(".stderr").open("wb") as stderr:
            try:
                process=subprocess.Popen(argv,cwd=ROOT,env=environment,stdout=stdout,stderr=stderr,
                                         start_new_session=True)
                row["started"]=True;row["pid"]=process.pid
                wait_without_reaping(process,timeout)
            except subprocess.TimeoutExpired:
                row["timed_out"]=True;raise
            finally:
                stop_process_group(process)
                if process is not None:row["exit_code"]=process.returncode
        assert row["exit_code"]==0,(label,row["exit_code"])
        row["status"]="PASS"
    except BaseException as error:
        row.update(status="FAIL",error=repr(error));raise
    finally:
        row["finished_unix_ns"]=time.time_ns()
        for channel in ("stdout","stderr"):
            file=path.with_suffix("."+channel)
            if file.is_file():row[channel]=identity(file)
        save(path.with_suffix(".json"),row)
    return row

def source_report_matches(report,rows):
    assert report["source_inputs"]
    for name,original in report["source_inputs"].items():
        assert name in rows and all(original[k]==rows[name][k] for k in ("path","bytes","sha256"))

def validate_reports(output,rows):
    reports={name:json.loads((output/name/"report.json").read_bytes())
             for name in ("source","tools","graph","native","saved")}
    source,tools,graph,native,saved=(reports[name] for name in ("source","tools","graph","native","saved"))
    host_schema="heptakernel.ext2-dir-fd-stat-owner-v1-enumeration-host.v1"
    assert source["schema"]==native["schema"]==saved["schema"]==host_schema
    assert source["status"]=="PASS" and source["mode"]=="source-only" and source["calls_finalized"]
    assert source["calls"]["attempted"]==source["calls"]["returned"]==0
    assert source["new_library_loads"]==source["library_load_attempts"]==source["admitted_library_loads"]==0
    assert source["new_decoder_processes"]==0
    assert source["source_audit"]["processes"]==source["source_audit"]["native_library_events"]==[]
    assert tools["status"]=="PASS" and tools["new_bootstraps"]==0
    assert graph["schema"]=="heptakernel.ext2-dir-fd-stat-owner-v1-enumeration-native.v2"
    assert graph["status"]=="COMPILED" and len(graph["objects"])==6
    comp=graph["binding"]["composition"]
    assert comp["roles"]==["enumeration","owner","coordinator","linear","snapshot","emitter"]
    assert (comp["objects"],comp["records"],comp["relocations"],comp["export_count"],comp["metadata_bytes"])==(6,15,6,9,4992)
    assert len(comp["exports"])==len(set(comp["exports"]))==9
    assert "active_enumeration_contract" in graph["binding"] and "active_fstat_owner_contract" in graph["binding"]
    assert graph["actual_hia_compiler_processes"]==13 and graph["actual_native_gate_calls"]==1
    assert graph["subject_host_calls"]==graph["privileged_subject_operations"]==graph["guest_executions"]==0
    assert graph["compilers"]==tools["compilers"] and graph["qualifications"]==tools["qualifications"]
    stack=graph["stack"]
    assert stack["status"]=="PASS" and (stack["fixed_stack_bytes"],stack["minimum_capacity_multiple"],
      stack["additional_reserve_bytes"],stack["external_call_return_bytes"])==(65536,3,4096,8)
    assert stack["all_declared_export_analyses_attempted"] and stack["all_declared_complete_export_graphs_analyzed"]
    assert set(stack["exports"])==set(comp["exports"]) and stack["declared_export_count"]==9
    assert not stack["analysis_failures"] and not stack["policy_failures"]
    assert 0<stack["required_stack_bytes"]<=65536
    assert native["status"]=="PASS" and native["mode"]=="native" and native["calls_finalized"]
    assert source["model"]==native["model"]==saved["model"]
    model=native["model"];count=model["total_model_calls"]
    assert count==509 and model["retained_flow_calls"]==401 and model["isolated_calls"]==108
    assert model["original_fixture_specs"]==34
    assert model["original_protocol_refusals"]==53 and model["original_protocol_positive_steps"]==3
    assert native["calls"]["attempted"]==native["calls"]["returned"]==count
    assert sum(native["calls"]["entries"].values())==count
    assert native["calls"]["entries"]==native["calls"]["attempted_entries"]==model["entries"]
    assert native["calls"]["phases"]==native["calls"]["attempted_phases"]==model["phases"]
    qualification=native["qualification"]
    assert source["qualification"]==qualification==saved["qualification"]
    assert qualification["required_retained_allocation_flows"]==11
    assert qualification["required_negative_loader_controls"]==2
    assert qualification["native_setup_credit_scope"]=="only eleven retained lifecycle sequences"
    assert qualification["four_continuous_allocations"] and qualification["ordinary_only"]
    assert qualification["actual_usercopy_calls"]==0 and qualification["scripted_completion_fields_only"]
    assert qualification["physical_grants_or_allocator_transitions_qualified"] is False
    assert qualification["actual_usercopy_or_syscall_capture_qualified"] is False
    assert qualification["full_linux_acceptance"]=="HOLD"
    assert native["library_load_attempts"]==3 and native["new_library_loads"]==2
    assert native["admitted_library_loads"]==1 and len(native["load_controls"])==2
    assert len(native["lifecycle"])==11
    assert sum(flow["actual_native_calls"] for flow in native["lifecycle"])==401
    assert all(flow["init_and_opens_actually_called"] and flow["only_declared_caller_patches"] and
      flow["scripted_completion_is_not_usercopy"] and flow["complete_shared_directory_walk"] and
      flow["physical_grant_qualified"] is False and len(flow["retained_allocations"])==4
      for flow in native["lifecycle"])
    assert saved["status"]=="PASS" and saved["mode"]=="saved" and saved["calls_finalized"]
    assert saved["calls"]["attempted"]==saved["calls"]["returned"]==0
    assert saved["new_library_loads"]==saved["library_load_attempts"]==saved["admitted_library_loads"]==0
    assert saved["replay"]["original_returns"]==count
    assert (saved["replay"]["retained_allocation_flows"],saved["replay"]["retained_flow_calls"],
      saved["replay"]["isolated_calls"])==(11,401,108)
    assert saved["replay"]["all_four_full_buffers_and_guards"]
    assert saved["replay"]["only_declared_caller_writes_rechecked"]
    assert saved["load_control_replay"]==dict(saved_controls=2,new_library_loads=0,new_native_calls=0)
    for report in (source,graph,native,saved):
        source_report_matches(report,rows)
    for report in (source,native,saved):
        assert report["new_hia_compiles"]==report["new_gate_calls"]==report["guest_executions"]==report["privileged_calls"]==0
        assert report["physical_access_qualified"] is False and report["default_runtime_adopted"] is False
        assert report["source_audit"]["missing"]==[]
        assert report["source_audit"]["declared_inputs"]==len(report["source_inputs"])
        assert set(report["source_audit"]["read_paths"])==set(report["source_inputs"])
        assert report["observation_controls"]["synthetic_controls"]==12
        assert report["observation_controls"]["new_native_calls"]==report["observation_controls"]["new_library_loads"]==0
    # Source-only excludes the graph builder and its full compile/qualification closure.
    assert source["source_inputs"].keys()<native["source_inputs"].keys()
    assert all(native["source_inputs"][name]==row for name,row in source["source_inputs"].items())
    assert native["source_inputs"]==saved["source_inputs"]
    assert graph["source_inputs"].keys()<=native["source_inputs"].keys()
    assert all(native["source_inputs"][name]==row for name,row in graph["source_inputs"].items())
    assert saved["original_report"]=={k:identity(output/"native/report.json")[k] for k in ("path","bytes","sha256")}
    bound={k:identity(output/"graph/report.json")[k] for k in ("path","bytes","sha256")}
    assert native["graph_report"]==saved["graph_report"]==bound
    assert saved["source_audit"]["native_library_events"]==[]
    assert len(native["source_audit"]["native_library_events"])==3
    assert native["new_decoder_processes"]==saved["new_decoder_processes"]==2
    return dict(new_hia_compiles=13,new_native_gate_calls=1,new_subject_host_calls=count,
      retained_native_lifecycle_calls=401,model_established_isolated_calls=108,retained_allocation_flows=11,
      new_library_load_attempts=3,new_library_loads=2,admitted_library_loads=1,
      saved_observations=509,saved_new_subject_calls=0,saved_new_library_loads=0,
      new_guest_executions=0,new_privileged_operations=0,new_bootstraps=0,
      actual_usercopy_calls=0,default_runtime_adopted=False)

def git_binding(output,label,environment,rows):
    prefix="git-"+label
    for suffix,argv in (
      ("head",["rev-parse","HEAD"]),("status",["status","--porcelain","--untracked-files=no"]),
      ("files",["ls-files","-s","-z"])):
        run_stage(output,prefix+"-"+suffix,["git","-C",str(ROOT)]+argv,timeout=60,environment=environment)
    commands=output/"commands";head=(commands/(prefix+"-head.stdout")).read_text().strip()
    assert len(head)==40 and all(c in "0123456789abcdef" for c in head)
    assert not (commands/(prefix+"-status.stdout")).read_bytes(),"Tracked source changes"
    entries={}
    for entry in (commands/(prefix+"-files.stdout")).read_bytes().split(b"\0"):
        if not entry:continue
        fields,name=entry.split(b"\t",1);mode,digest,stage=fields.decode().split();assert stage=="0"
        entries[name.decode()]=dict(mode=mode,git_blob=digest)
    for name,row in rows.items():assert entries[name]["git_blob"]==row["git_blob"],name
    return dict(head=head,tracked_input_blobs={name:entries[name] for name in sorted(rows)})

def campaign(output):
    output=require_fresh_output(output);temporary=output/"tmp";temporary.mkdir(mode=0o700)
    environment=dict(os.environ,TMPDIR=str(temporary),LC_ALL="C.UTF-8",PYTHONDONTWRITEBYTECODE="1",
                     DIRFD_STAT_ENUM_V1_CI_CONTROL_OUTPUT=str(output/"ci-controls"))
    result=dict(schema="heptakernel.ext2-dir-fd-stat-enumeration-v1-ci.v1",status="RUNNING",
      output=str(output),python=identity(sys.executable),python_version=sys.version,stages=[],
      new_guest_executions=0,new_privileged_operations=0,
      qualification_kind="restored original Core/Views/Disjoint, fresh ordinary subject graph",
      physical_adoption_qualified=False,default_runtime_adopted=False,
      full_linux_acceptance="HOLD",aggregate_counts=None)
    previous_handlers={}
    def interrupted(signum,_frame):
        raise RuntimeError("Campaign interrupted by signal "+str(signum))
    try:
        for signum in (signal.SIGINT,signal.SIGTERM):
            previous_handlers[signum]=signal.signal(signum,interrupted)
        result["source_inputs"]=snapshot_sources(output)
        result["git_before"]=git_binding(output,"before",environment,result["source_inputs"])
        result["host_tools"]={name:identity("/usr/bin/"+name) for name in ("ld","objdump","as")}
        save(output/"report.json",result)
        for label,argv in command_plan(output):
            try:
                row=run_stage(output,label,argv,timeout=STAGE_TIMEOUTS[label],environment=environment)
            finally:
                record=output/"commands"/(label+".json")
                if record.is_file():
                    result["stages"].append(json.loads(record.read_bytes()));save(output/"report.json",result)
            print(json.dumps(dict(stage=label,status=row["status"]),sort_keys=True),flush=True)
        result["aggregate_counts"]=validate_reports(output,result["source_inputs"])
        verify_sources(result["source_inputs"],output)
        result["git_after"]=git_binding(output,"after",environment,result["source_inputs"])
        assert result["git_before"]==result["git_after"]
        result["status"]="PASS"
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
    finally:
        for signum,handler in previous_handlers.items():signal.signal(signum,handler)
        result["reports"]={name:identity(output/name/"report.json")
          for name in ("source","tools","graph","native","saved") if (output/name/"report.json").is_file()}
        result["finished_unix_ns"]=time.time_ns();save(output/"report.json",result)
        print(json.dumps({key:result.get(key) for key in ("status","error","aggregate_counts")},sort_keys=True),flush=True)
    return result

def archive_output(output):
    """Archive existing raw evidence without changing any stage result."""
    output=Path(output).resolve()
    assert output.is_dir() and not output.is_relative_to(ROOT)
    target=output.with_name(output.name+"-raw-evidence.tar.xz")
    manifest_path=output.with_name(output.name+"-archive-manifest.json")
    assert not target.exists() and not manifest_path.exists()
    rows={}
    for path in sorted(output.rglob("*")):
        assert not path.is_symlink(),path
        if path.is_dir():continue
        assert path.is_file() and path.stat().st_nlink==1,path
        rows[path.relative_to(output).as_posix()]=dict(**identity(path),mode=stat.S_IMODE(path.stat().st_mode))
    with tarfile.open(target,mode="x:xz",preset=3) as archive:
        for name,row in rows.items():
            path=output/name
            assert identity(path)=={key:row[key] for key in ("path","bytes","sha256","git_blob")}
            archive.add(path,arcname=name,recursive=False)
    checked=set()
    with tarfile.open(target,mode="r:xz") as archive:
        for member in archive:
            assert member.isfile() and member.name in rows and member.name not in checked
            row=rows[member.name];raw=archive.extractfile(member).read()
            assert member.size==len(raw)==row["bytes"] and member.mode==row["mode"]
            assert sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"]
            assert (output/member.name).read_bytes()==raw
            checked.add(member.name)
    assert checked==set(rows)
    assert {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()}==checked
    report=dict(schema="heptakernel.ext2-dir-fd-stat-enumeration-v1-ci-archive.v1",
      status="ARCHIVE_INTEGRITY_PASS",source_output=str(output),
      source_campaign_status=json.loads((output/"report.json").read_bytes()).get("status"),
      archive=identity(target),members=rows,new_hia_compiles=0,new_native_calls=0,new_guest_executions=0)
    save(manifest_path,report)
    print(json.dumps(dict(status=report["status"],source_campaign_status=report["source_campaign_status"],
      members=len(rows),archive_bytes=report["archive"]["bytes"]),sort_keys=True))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--restore-tools",action="store_true")
    mode.add_argument("--archive-only",action="store_true")
    parser.add_argument("--output",required=True)
    args=parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    if args.restore_tools:restore_tools(args.output)
    elif args.archive_only:archive_output(args.output)
    else:campaign(args.output)

if __name__=="__main__":
    main()
