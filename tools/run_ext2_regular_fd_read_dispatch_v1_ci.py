#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recorded ordinary routed regular read/pread graph and host qualification."""
from __future__ import annotations
import argparse, ast, contextlib, ctypes, hashlib, importlib, io, json, os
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
RUNNER = "tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py"
BUILDER = "tests/ext2_regular_fd_read_dispatch_v1_enumeration_build_support.py"
AUTHOR = "tools/author_ext2_regular_fd_read_dispatch_v1.py"
AUTHOR_TEST = "tests/test_author_ext2_regular_fd_read_dispatch_v1.py"
MODEL_TEST = "tests/test_ext2_regular_fd_read_dispatch_v1_models.py"
SELF = "tools/run_ext2_regular_fd_read_dispatch_v1_ci.py"
SOURCE_TEST = "tests/test_ext2_regular_fd_read_dispatch_v1_ci.py"
MAKE = "tools/ext2_regular_fd_read_dispatch_v1.mk"
WORKFLOW = ".github/workflows/native-ext2-dir-fd-stat-enumeration-v1.yml"
CURRENT_WORKFLOW = ".github/workflows/native-ext2-regular-fd-read-dispatch-v1.yml"
DOC = "docs/native-ext2-regular-fd-read-dispatch-v1-ci.md"
BUILD_GUIDE = "docs/native-ext2-regular-fd-read-dispatch-v1-build.md"
ORIGINAL_DRIVER = "tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py"
ORIGINAL_TESTS = "tests/test_ext2_dir_fd_stat_enumeration_v1_ci.py"
ORIGINAL_DRIVER_GIT = "11c531e7a315258a5f145675b39880d1bd4cc5a1"
ORIGINAL_TESTS_GIT = "5655e7c24e41c7258a7fa2b787f517f3243cb58f"
ORIGINAL_WORKFLOW_GIT = "2c0bbdd22828974945030d28e14c2d565dfbe40e"
REQUIRED_HOST_INPUTS = (
 "tests/ext2_regular_fd_read_dispatch_v1_native_cases.py",
 "tests/ext2_regular_fd_read_dispatch_v1_enumeration_reference.py",
 "tests/test_ext2_regular_read_owner_v1_enumeration.py",
 "tests/ext2_regular_read_owner_v1_enumeration_reference.py")
EXTRA_INPUTS = (RUNNER, AUTHOR, AUTHOR_TEST, MODEL_TEST, SELF, SOURCE_TEST, MAKE,
 WORKFLOW, CURRENT_WORKFLOW, DOC, BUILD_GUIDE, ORIGINAL_DRIVER, ORIGINAL_TESTS, "Makefile",
 "tools/runtime_build_processes.py", CAPSULE, MANIFEST)
STAGE_TIMEOUTS = {"author":120, "author-controls":180, "dispatch-model-controls":180,
 "ci-controls":180, "source":600, "restore":300, "build":1800,
 "native":1200, "saved":1200}
EXPECTED_ROLES = ["enumeration","owner","coordinator","linear","snapshot","emitter","read"]
EXPECTED_EXPORTS = [
 "native_ext2_dir_owned_probe","native_ext2_dir_owned_replay",
 "native_ext2_dir_fd_init","native_ext2_dir_fd_open","native_ext2_dir_fd_dispatch",
 "native_ext2_regular_fd_open_v1","native_ext2_dir_emit_batch","native_ext2_dir_linear",
 "native_ext2_dir_snapshot","native_linux_dirent64_batch","native_ext2_regular_read_owner_v1"]
EXPECTED_ENTRIES = {"native_ext2_dir_fd_dispatch":1468,"native_ext2_dir_fd_init":18,
 "native_ext2_dir_fd_open":37,"native_ext2_regular_fd_open_v1":92,
 "native_ext2_dir_owned_probe":98,"native_ext2_dir_owned_replay":91}
PATCH_CONTRACT = "INIT none; original read/pread 0:8+24:56; old setup 0:8+24:48"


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
    return importlib.import_module("ext2_regular_fd_read_dispatch_v1_enumeration_build_support")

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

def literal_model_inputs(path):
    """Read the complete literal declarations without importing a host observer."""
    tree=ast.parse(Path(path).read_bytes());inputs=None;pins=None
    def names(value):
        assert type(value) is tuple and all(type(name) is str for name in value)
        for name in value:
            relative=PurePosixPath(name)
            assert name and not relative.is_absolute() and str(relative)==name
            assert ".." not in relative.parts and "\\" not in name
        return value
    def mapping(value):
        assert type(value) is dict
        names(tuple(value))
        return value
    for node in tree.body:
        if isinstance(node,ast.Assign):
            targets=[target.id for target in node.targets if isinstance(target,ast.Name)]
            if "MODEL_INPUTS" in targets:
                assert targets==["MODEL_INPUTS"] and inputs is None
                inputs=list(names(ast.literal_eval(node.value)))
            elif "MODEL_PINS" in targets:
                assert targets==["MODEL_PINS"] and pins is None
                pins=dict(mapping(ast.literal_eval(node.value)))
        elif isinstance(node,ast.AugAssign) and isinstance(node.target,ast.Name):
            if node.target.id=="MODEL_INPUTS":
                assert inputs is not None and isinstance(node.op,ast.Add)
                inputs.extend(names(ast.literal_eval(node.value)))
            elif node.target.id=="MODEL_PINS":
                raise AssertionError("Unsupported MODEL_PINS augmented assignment")
        elif isinstance(node,ast.Expr) and isinstance(node.value,ast.Call):
            call=node.value;function=call.func
            if isinstance(function,ast.Attribute) and isinstance(function.value,ast.Name):
                if function.value.id in ("MODEL_INPUTS","MODEL_PINS"):
                    assert function.value.id=="MODEL_PINS" and function.attr=="update"
                    assert pins is not None and len(call.args)==1 and not call.keywords
                    extra=mapping(ast.literal_eval(call.args[0]))
                    assert not set(extra)&set(pins),"Duplicate MODEL_PINS declaration"
                    pins.update(extra)
        elif isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name):
            assert node.target.id not in ("MODEL_INPUTS","MODEL_PINS"),"Unsupported declaration"
    assert inputs is not None and pins is not None and inputs and pins
    assert len(inputs)==len(set(inputs)),"Duplicate MODEL_INPUTS declaration"
    return set(inputs)|set(pins)

def input_paths():
    with no_execution() as events:
        build=graph_module()
        literal=literal_model_inputs(ROOT/RUNNER)
        assert set(REQUIRED_HOST_INPUTS)<=literal,"Host observer dependency omitted"
        paths=set(build.source_paths())|{ROOT/name for name in EXTRA_INPUTS}|{ROOT/name for name in literal}
        paths|=set(build.local_imports(paths))
        assert {ROOT/name for name in REQUIRED_HOST_INPUTS}<=paths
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
      ("dispatch-model-controls",py+[str(ROOT/MODEL_TEST)]),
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

def graph_source_rows_match(graph_rows,native_rows,snapshot_root):
    """Bind graph identities plus their saved file modes to complete native rows."""
    assert graph_rows.keys()<=native_rows.keys()
    snapshot_root=Path(snapshot_root).resolve()
    for name,row in graph_rows.items():
        assert set(row)=={"path","bytes","sha256"}
        native_row=native_rows[name]
        assert set(native_row)=={"path","bytes","sha256","mode"}
        relative=PurePosixPath(name)
        assert name and not relative.is_absolute() and str(relative)==name
        assert ".." not in relative.parts and "\\" not in name
        snapshot=snapshot_root/relative
        assert snapshot.resolve()==snapshot and snapshot.is_file() and not snapshot.is_symlink()
        raw=snapshot.read_bytes()
        assert len(raw)==row["bytes"] and sha(raw)==row["sha256"]
        mode=stat.S_IMODE(snapshot.stat().st_mode)
        assert type(native_row["mode"]) is int and 0<=native_row["mode"]<=0o777
        assert native_row==dict(row,mode=mode)


def validate_lifecycles(native,model):
    flows=native["lifecycle"];expected=model["retained_flows"]
    assert len(flows)==len(expected)==17
    assert len({flow["name"] for flow in flows})==17
    counts={name:[0,0] for name in ("directory","regular","seek","read")}
    read_steps=setup_steps=0
    for flow,final in zip(flows,expected,strict=True):
        assert flow["name"]==final["scenario"] and flow["final_model"]==final
        assert flow["actual_native_calls"]==len(flow["steps"])==final["model_calls"]
        assert len(flow["retained_allocations"])==len(final["final_buffers"])==4
        assert [row["bytes"] for row in final["final_buffers"][1:]]==[1336192,122880,4096]
        assert flow["init_and_opens_actually_called"] and flow["only_declared_caller_patches"]
        assert flow["scripted_completion_is_not_usercopy"] and flow["physical_grant_qualified"] is False
        if final.get("read_v1_lifecycle") is True:
            group="read"
            assert final["routed_read_v1_lifecycle"] is True and final["standalone_read_entry_calls"]==0
            assert flow["name"].startswith("read-lifecycle/")
            read_steps+=final["original_read_steps_through_dispatch"]
            setup_steps+=final["old_owner_setup_calls"]
        elif final.get("seek_v1_lifecycle") is True:
            group="seek";assert flow["name"].startswith("seek-lifecycle/")
        elif final.get("regular_inode_lifecycle") is True:
            group="regular";assert flow["name"].startswith("regular-lifecycle/")
            assert final.get("seek_v1_lifecycle") is False
        else:
            group="directory"
        if group=="directory":
            assert flow["complete_shared_directory_walk"] is True
            assert final["complete_shared_directory_walk"] is True
        else:
            assert flow["complete_shared_directory_walk"] is False
            assert final["complete_shared_directory_walk"] is False
            assert flow["regular_inode_lifecycle"] and flow["inactive_protocol_initialized_before_allocation"]
            assert final["regular_inode_lifecycle"] and final["protocol_remains_fresh"]
            assert flow["image_sha256"]==final["immutable_image_sha256"]
        counts[group][0]+=1;counts[group][1]+=flow["actual_native_calls"]
    assert counts=={"directory":[11,401],"regular":[2,42],"seek":[2,48],"read":[2,48]}
    assert (read_steps,setup_steps)==(23,25)
    return counts

def validate_reports(output,rows):
    reports={name:json.loads((output/name/"report.json").read_bytes())
             for name in ("source","tools","graph","native","saved")}
    source,tools,graph,native,saved=(reports[name] for name in ("source","tools","graph","native","saved"))
    host_schema="heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-host.v1"
    assert source["schema"]==native["schema"]==saved["schema"]==host_schema
    assert source["status"]=="PASS" and source["mode"]=="source-only" and source["calls_finalized"]
    assert source["calls"]["attempted"]==source["calls"]["returned"]==0
    assert source["new_library_loads"]==source["library_load_attempts"]==source["admitted_library_loads"]==0
    assert source["new_decoder_processes"]==0
    assert source["source_audit"]["processes"]==source["source_audit"]["native_library_events"]==[]
    assert tools["status"]=="PASS" and tools["new_bootstraps"]==0
    assert graph["schema"]=="heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-native.v1"
    assert graph["status"]=="COMPILED" and len(graph["objects"])==7
    comp=graph["binding"]["composition"]
    assert comp["roles"]==EXPECTED_ROLES and set(graph["objects"])==set(EXPECTED_ROLES)
    assert (comp["objects"],comp["records"],comp["relocations"],comp["export_count"],comp["metadata_bytes"])==(7,18,7,11,5984)
    assert comp["exports"]==EXPECTED_EXPORTS and len(set(comp["exports"]))==11
    binding=graph["binding"]
    assert all(name in binding for name in ("active_enumeration_contract",
      "active_regular_read_dispatch_owner_contract","active_read_provider_contract"))
    assert binding["retained_read_provider_export"]=="native_ext2_regular_read_owner_v1"
    assert binding["read_provider_external_imports"]==[]
    assert binding["read_dispatcher_connection_declared"] is True
    assert binding["six_non_owner_role_contracts_unchanged"] is True
    assert graph["actual_hia_compiler_processes"]==15 and graph["subject_hia_processes_started"]==14
    assert graph["actual_native_gate_calls"]==1 and graph["subject_library_loaded"] is False
    assert graph["subject_host_calls"]==graph["privileged_subject_operations"]==graph["guest_executions"]==0
    assert graph["compilers"]==tools["compilers"] and graph["qualifications"]==tools["qualifications"]
    stack=graph["stack"]
    assert stack["status"]=="PASS" and (stack["fixed_stack_bytes"],stack["minimum_capacity_multiple"],
      stack["additional_reserve_bytes"],stack["external_call_return_bytes"])==(65536,3,4096,8)
    assert stack["all_declared_export_analyses_attempted"] and stack["all_declared_complete_export_graphs_analyzed"]
    assert set(stack["exports"])==set(comp["exports"]) and stack["declared_export_count"]==11
    assert stack["complete_export_count"]==stack["export_analysis_attempts"]==11
    assert not stack["analysis_failures"] and not stack["policy_failures"]
    for row in stack["exports"].values():
        assert row["complete_graph_analyzed"] and row["status"]=="PASS" and row["policy_passed"] is True
        assert row["required_stack_bytes"]==3*(row["export_stack_bytes"]+8)+4096<=65536
    assert stack["required_stack_bytes"]==max(row["required_stack_bytes"] for row in stack["exports"].values())
    assert native["status"]=="PASS" and native["mode"]=="native" and native["calls_finalized"]
    assert source["model"]==native["model"]==saved["model"]
    model=native["model"];count=model["total_model_calls"]
    assert count==1804 and model["retained_flow_calls"]==539 and model["isolated_calls"]==1265
    assert model["entries"]==EXPECTED_ENTRIES and sum(EXPECTED_ENTRIES.values())==count
    for key,value in {
      "original_fixture_specs":34,"original_protocol_refusals":53,"original_protocol_positive_steps":3,
      "regular_golden_calls":181,"seek_golden_calls":152,"read_golden_calls":689,
      "regular_retained_flow_calls":42,"seek_retained_flow_calls":48,"read_retained_flow_calls":48,
      "regular_retained_flow_count":2,"seek_retained_flow_count":2,"read_retained_flow_count":2,
      "original_read_steps_through_dispatch":23,"old_owner_setup_entries_in_read_flows":25,
      "total_standalone_read_entry_calls":0,"total_dispatch_entry_calls":1468,
      "unchanged_routed_matrix_calls":1669,"compact_directory_error_isolated_calls":135,
      "compact_directory_error_retained_flow_calls":0,"compact_directory_error_read_provider_calls":0,
      "compact_directory_error_actual_native_setup":0}.items():assert model[key]==value,key
    assert native["calls"]["attempted"]==native["calls"]["returned"]==count
    assert sum(native["calls"]["entries"].values())==count
    assert native["calls"]["entries"]==native["calls"]["attempted_entries"]==model["entries"]
    assert native["calls"]["phases"]==native["calls"]["attempted_phases"]==model["phases"]
    qualification=native["qualification"]
    assert source["qualification"]==qualification==saved["qualification"]
    for key,value in {
      "required_retained_allocation_flows":17,"retained_flow_calls":539,"required_negative_loader_controls":2,
      "required_regular_retained_flows":2,"required_new_seek_retained_flows":2,
      "required_new_read_retained_flows":2,"required_new_read_entries_in_flows":23,
      "required_old_owner_setup_entries_in_read_flows":25,"standalone_read_subject_entry_calls":0,
      "required_dispatcher_calls":1468,"required_isolated_calls":1265,
      "unchanged_directory_calls":509,"unchanged_directory_flow_calls":401,
      "regular_retained_flow_calls":42,"new_seek_retained_flow_calls":48,"new_read_retained_flow_calls":48,
      "regular_golden_calls":181,"new_seek_golden_calls":152,"lifted_read_golden_calls":689,
      "prior_matrix_calls":932,"unchanged_prior_matrix_returns":930,"versioned_prior_matrix_returns":2,
      "versioned_known_nonread_golden_returns":3,"original_routed_matrix_calls":1669,
      "compact_directory_error_isolated_calls":135,"compact_directory_error_retained_flow_calls":0,
      "compact_directory_error_read_provider_calls":0,"synthetic_comparison_controls":47,
      "retained_observer_controls":36,"retained_routed_observer_controls":44,
      "new_compact_directory_error_controls":3,"actual_usercopy_calls":0,
      "guest_executions":0}.items():assert qualification[key]==value,key
    assert qualification["native_setup_credit_scope"]=="only seventeen retained lifecycle sequences, including six regular/seek/read sequences"
    assert qualification["dispatch_read_view_indices"]==[0,1,3] and qualification["owner_operation_system_unchanged"] is True
    assert qualification["four_continuous_allocations"] and qualification["ordinary_only"]
    assert qualification["scripted_completion_fields_only"]
    assert qualification["physical_grants_or_allocator_transitions_qualified"] is False
    assert qualification["actual_usercopy_or_syscall_capture_qualified"] is False
    assert qualification["default_runtime_adopted"] is False and qualification["full_linux_acceptance"]=="HOLD"
    assert source["oracle_binding"]==native["oracle_binding"]==saved["oracle_binding"]
    contract=native["oracle_binding"]["regular_owner_model_contract"]
    assert contract["dispatcher_operation"]=="native_ext2_dir_fd_dispatch"
    assert contract["standalone_read_provider"]=="native_ext2_regular_read_owner_v1"
    assert contract["standalone_read_subject_entry_calls"]==0 and contract["read_view_indices"]==[0,1,3]
    assert contract["original_read_steps_through_dispatch"]==23 and contract["old_owner_setup_calls_in_read_flows"]==25
    assert contract["request_patch_contract"]==PATCH_CONTRACT
    assert contract["system_unchanged"] is True and contract["native_setup_credit"] is False
    assert contract["existing_oracles_or_module_globals_modified"] is False
    assert contract["standalone_ancestor_observer_imported"] is False
    assert contract["compact_error_isolated_rows"]==135 and contract["compact_error_native_setup_credit"] is False
    assert contract["compact_error_read_provider_calls"]==0
    assert len(contract["replacements"])==7
    assert model["replacement_manifest"]==qualification["replacement_manifest"]==contract["replacements"]
    assert native["library_load_attempts"]==3 and native["new_library_loads"]==2
    assert native["admitted_library_loads"]==1 and len(native["load_controls"])==2
    cohorts=validate_lifecycles(native,model)
    assert sum(flow["actual_native_calls"] for flow in native["lifecycle"])==539
    assert saved["status"]=="PASS" and saved["mode"]=="saved" and saved["calls_finalized"]
    assert saved["calls"]["attempted"]==saved["calls"]["returned"]==0
    assert saved["new_library_loads"]==saved["library_load_attempts"]==saved["admitted_library_loads"]==0
    replay=saved["replay"]
    for key,value in {
      "original_returns":1804,"retained_allocation_flows":17,"retained_flow_calls":539,"isolated_calls":1265,
      "unchanged_directory_returns":509,"regular_golden_returns":181,"seek_golden_returns":152,
      "regular_continuous_returns":42,"seek_continuous_returns":48,"read_continuous_returns":48,
      "lifted_read_golden_returns":689,"original_read_steps_through_dispatch":23,
      "old_owner_setup_returns_in_read_flows":25,"standalone_read_entry_returns":0,"dispatcher_entry_returns":1468,
      "prior_matrix_returns":932,"unchanged_prior_matrix_returns":930,"versioned_prior_matrix_returns":2,
      "versioned_known_nonread_golden_returns":3,"original_routed_matrix_returns":1669,
      "compact_directory_error_returns":135,"supplemental_215_returns":0,
      "new_native_calls":0,"new_library_loads":0,"new_compiler_processes":0,
      "actual_usercopy_calls":0,"privileged_calls":0,"guest_executions":0}.items():assert replay[key]==value,key
    assert replay["entries"]==model["entries"] and replay["phases"]==model["phases"]
    assert replay["replacement_manifest"]==contract["replacements"]
    assert replay["all_four_full_buffers_and_guards"] and replay["only_declared_caller_writes_rechecked"]
    assert saved["load_control_replay"]==dict(saved_controls=2,new_library_loads=0,new_native_calls=0)
    for report in (source,graph,native,saved):
        source_report_matches(report,rows)
    for report in (source,native,saved):
        assert report["new_hia_compiles"]==report["new_gate_calls"]==report["guest_executions"]==report["privileged_calls"]==0
        assert report["physical_access_qualified"] is False and report["default_runtime_adopted"] is False
        assert report["source_audit"]["missing"]==[]
        assert report["source_audit"]["declared_inputs"]==len(report["source_inputs"])
        assert set(report["source_audit"]["read_paths"])==set(report["source_inputs"])
        assert report["observation_controls"]["synthetic_controls"]==47
        assert report["observation_controls"]["retained_routed_controls"]==44
        assert report["observation_controls"]["new_compact_directory_error_controls"]==3
        assert report["observation_controls"]["new_native_calls"]==report["observation_controls"]["new_library_loads"]==0
    assert source["source_inputs"].keys()<native["source_inputs"].keys()
    assert all(native["source_inputs"][name]==row for name,row in source["source_inputs"].items())
    assert native["source_inputs"]==saved["source_inputs"]
    assert graph["source_inputs"].keys()<=native["source_inputs"].keys()
    graph_source_rows_match(graph["source_inputs"],native["source_inputs"],output/"graph"/"inputs")
    assert saved["original_report"]=={k:identity(output/"native/report.json")[k] for k in ("path","bytes","sha256")}
    bound={k:identity(output/"graph/report.json")[k] for k in ("path","bytes","sha256")}
    assert native["graph_report"]==saved["graph_report"]==bound
    assert saved["source_audit"]["native_library_events"]==[]
    assert len(native["source_audit"]["native_library_events"])==3
    assert native["new_decoder_processes"]==saved["new_decoder_processes"]==2
    for report in (native,saved):
        assert len(report["source_audit"]["processes"])==2
        for process in report["source_audit"]["processes"]:
            assert process["phase"]=="graph-verification"
            assert Path(process["executable"]).resolve()==Path("/usr/bin/objdump").resolve()
    return dict(new_hia_compiles=15,new_native_gate_calls=1,new_subject_host_calls=count,
      retained_native_lifecycle_calls=539,model_established_isolated_calls=1265,retained_allocation_flows=17,
      retained_flow_cohorts=cohorts,synthetic_observation_controls=47,
      direct_standalone_read_entry_calls=0,dispatcher_entry_calls=1468,
      original_read_steps_through_dispatch=23,old_owner_setup_entries_in_read_flows=25,
      new_library_load_attempts=3,new_library_loads=2,admitted_library_loads=1,
      saved_observations=1804,saved_new_subject_calls=0,saved_new_library_loads=0,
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
    result=dict(schema="heptakernel.ext2-regular-fd-read-dispatch-v1-ci.v1",status="RUNNING",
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
    report=dict(schema="heptakernel.ext2-regular-fd-read-dispatch-v1-ci-archive.v1",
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
