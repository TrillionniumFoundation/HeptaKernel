#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run retained workloads against an explicitly verified 104-object runtime.

Original mains and validators are never replaced. Positive cases use the
original run_case and observer functions. Proven early refusals use the
inverse-checked zero-header observer, reading unchanged actual guest dumps.
"""
from __future__ import annotations
import argparse,ast,hashlib,inspect,json,math,secrets,stat,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Production configuration qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_memory_commit_runtime_provider_v1 as provider
import disk_init_memory_commit_runtime_observer_v1 as early
import test_disk_init_runtime as ordinary
import test_disk_init_anon_runtime as anon
import test_disk_init_mprotect_runtime as mprotect
import test_disk_init_usercopy_runtime as usercopy
import disk_init_runtime_support as support
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,command,executable
SCHEMA="heptakernel.disk-init-memory-commit-runtime-qualification.v1"
AGGREGATE_SCHEMA=SCHEMA+".aggregate"
MODULES={"runtime":ordinary,"anon":anon,"mprotect":mprotect,"usercopy":usercopy}
PINS={
 "tools/run_disk_init_paging_config_runtime_v1.py":"d899de165a2839456f81bdd76a1a0e3d1486b993d593debf18c9f936231b91ea",
 "tools/run_disk_init_anon_config_runtime_v1.py":"75dd13849b28e93cc88744230d358cba260934ffa10ac97cd9cf16efb0cc5949",
 "tests/test_disk_init_runtime.py":"39f74f8744bc22ebf74e8df6d53174cbe4126dddce29714971fad45a032e6f22",
 "tests/test_disk_init_anon_runtime.py":"cadcc5329e80d942b88bb1f5d414f437b2aca93080e002756f11ac242663ffc1",
 "tests/test_disk_init_mprotect_runtime.py":"c1d6e28b47635b52181b423386a37db204dd3473e84827bf7ca604bb4ac12176",
 "tests/test_disk_init_usercopy_runtime.py":"327a4fdbdb8c73012dc62a6e717fc21d9471c7d5f6cf0f3f8b832123dd0730f0",
 "tests/disk_init_runtime_support.py":"3938d093adcbfe1ebda877bfd35b3ede0cf8c77bd83f99bdc5df43c6ee485328",
 "tests/disk_init_anon_observer.py":"7866d631e755848dde175bc9d34ff1763f8b3f9c575d73cb5d9e20de358b73db"}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity=provider.identity

def unique_json_pairs(rows):
    result={}
    for key,value in rows:
        assert key not in result,("duplicate JSON key",key)
        result[key]=value
    return result

def finite_json_float(raw):
    value=float(raw)
    assert math.isfinite(value),"non-finite JSON number"
    return value

def reject_json_constant(raw):
    raise ValueError("non-finite JSON constant: "+raw)

def json_loads(raw):
    return json.loads(raw,object_pairs_hook=unique_json_pairs,
        parse_float=finite_json_float,parse_constant=reject_json_constant)

def canonical_json(value):
    """Normalize JSON keys and tuples while retaining every scalar and item."""
    normalized=json_loads(json.dumps(value,allow_nan=False))
    return json.dumps(normalized,sort_keys=True,separators=(",",":"),allow_nan=False)

def save(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n")

def cases(suite):
    assert suite in MODULES
    rows=[]
    if suite=="runtime":
        for board in ("pc","q35"):
            for variant,block_size in (("a",1024),("b",4096)):
                rows.append(dict(name=board+"-"+variant,board=board,variant=variant,
                    block_size=block_size,kind="positive",ram_mib=64,
                    module_bytes=1024 if variant=="b" else 0))
            for kind in ("missing-second","bad-elf","bad-layout"):
                rows.append(dict(name=board+"-"+kind,board=board,variant="a",
                    block_size=1024,kind=kind,ram_mib=64))
        rows += [dict(name="pc-low-ram",board="pc",variant="a",block_size=1024,kind="low-ram",ram_mib=8),
            dict(name="q35-module-overlap",board="q35",variant="a",block_size=1024,
                kind="module-overlap",ram_mib=64,module_bytes=2*1024*1024)]
    else:
        rows=[dict(name=board+"-"+variant,board=board,variant=variant,kind="positive",
            ram_mib=64 if variant=="a" else 32,block_size=1024 if variant=="a" else 4096,
            module_bytes=0 if variant=="a" else 1024)
            for board in ("pc","q35") for variant in ("a","b")]
    assert len(rows)==(12 if suite=="runtime" else 4)
    assert len({r["name"] for r in rows})==len(rows)
    return rows

def total_keys(suite):
    assert suite in ("anon","mprotect","usercopy")
    tree=ast.parse(Path(MODULES[suite].__file__).read_text())
    main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="main")
    matches=[n for n in ast.walk(main) if isinstance(n,ast.Assign)
        and any(isinstance(t,ast.Name) and t.id=="totals" for t in n.targets)]
    assert len(matches)==1 and isinstance(matches[0].value,ast.DictComp)
    gens=matches[0].value.generators
    assert len(gens)==1 and isinstance(gens[0].target,ast.Name) and gens[0].target.id=="name"
    names=ast.literal_eval(gens[0].iter)
    assert type(names) is tuple and len(set(names))==len(names)
    assert all(type(n) is str for n in names)
    return names

# BEGIN MEMORY-COMMIT RUNNER DERIVATION
def runner_derivation():
    """Reverse the explicit edits and recover every byte of the frozen 103 runner."""
    prior=ROOT/"tools/run_disk_init_paging_config_runtime_v1.py"
    original=prior.read_bytes()
    assert sha(original)=="d899de165a2839456f81bdd76a1a0e3d1486b993d593debf18c9f936231b91ea"
    old_text=original.decode()
    original_start=old_text.index("def runner_derivation():\n")
    original_stop=old_text.index("\ndef ",original_start+1)
    original_proof=old_text[original_start:original_stop]
    text=Path(__file__).read_text()
    begin="# BEGIN MEMORY-COMMIT RUNNER DERIVATION"
    end="# END MEMORY-COMMIT RUNNER DERIVATION"
    assert text.count(begin+"\n")==text.count(end+"\n")==1
    start=text.index(begin+"\n")
    stop=text.index(end+"\n",start)+len(end+"\n")
    placeholder="# RETAINED RUNNER DERIVATION PLACEHOLDER\n"
    assert placeholder not in text
    recovered=text[:start]+placeholder+text[stop:]
    changes=[["Run retained workloads against an explicitly verified 103-object runtime.","Run retained workloads against an explicitly verified 104-object runtime.",1],["import disk_init_paging_config_runtime_provider_v1 as provider","import disk_init_memory_commit_runtime_provider_v1 as provider",1],["import disk_init_paging_config_runtime_observer_v1 as early","import disk_init_memory_commit_runtime_observer_v1 as early",1],["SCHEMA=\"heptakernel.disk-init-paging-config-runtime-qualification.v1\"","SCHEMA=\"heptakernel.disk-init-memory-commit-runtime-qualification.v1\"",1],["PINS={\n","PINS={\n \"tools/run_disk_init_paging_config_runtime_v1.py\":\"d899de165a2839456f81bdd76a1a0e3d1486b993d593debf18c9f936231b91ea\",\n",1],["ROOT/\"tools/run_disk_init_anon_config_runtime_v1.py\"}","ROOT/\"tools/run_disk_init_anon_config_runtime_v1.py\",\n        ROOT/\"tools/run_disk_init_paging_config_runtime_v1.py\"}",1],["view[\"native_linked_object_count\"]==103","view[\"native_linked_object_count\"]==104",2],["report[\"native_linked_object_count\"]==103","report[\"native_linked_object_count\"]==104",1],["native_linked_object_count=103,original_main_functions_executed=False,","native_linked_object_count=104,original_main_functions_executed=False,",1],["initial_six_frame_release_qualified=False,internal_configuration_calls_directly_traced=False)","initial_six_frame_release_qualified=False,internal_configuration_calls_directly_traced=False,\n        internal_memory_commit_calls_directly_traced=False)",1],["    assert canonical_json(paging_config)==canonical_json(entry[\"paging_configuration_observation\"])\n","    assert canonical_json(paging_config)==canonical_json(entry[\"paging_configuration_observation\"])\n    memory_commit=early.memory_commit_observation(case,result,view)\n    assert canonical_json(memory_commit)==canonical_json(entry[\"memory_commit_observation\"])\n",1],["configuration_observation=config,paging_configuration_observation=paging_config,observations=observed,","configuration_observation=config,paging_configuration_observation=paging_config,\n        memory_commit_observation=memory_commit,observations=observed,",1],["        assert sum(r[\"paging_configuration_observation\"][\"prepaging_zero_header_refusal\"] for r in results)==2","        assert sum(r[\"paging_configuration_observation\"][\"prepaging_zero_header_refusal\"] for r in results)==2\n        assert sum(r[\"memory_commit_observation\"][\"memory_commit_success_inferred_from_bound_call_and_actual_state\"] for r in results)==22\n        assert sum(r[\"memory_commit_observation\"][\"precommit_phase1_refusal\"] for r in results)==2",1],["        complete_24_case_matrix=keys==expected,internal_configuration_calls_directly_traced=False)","        successful_memory_commit_observations=sum(r[\"memory_commit_observation\"][\"memory_commit_success_inferred_from_bound_call_and_actual_state\"] for r in results),\n        early_memory_commit_refusals=sum(r[\"memory_commit_observation\"][\"precommit_phase1_refusal\"] for r in results),\n        complete_24_case_matrix=keys==expected,internal_configuration_calls_directly_traced=False,\n        internal_memory_commit_calls_directly_traced=False)",1],["                    paging_configuration_observation=paging_configuration_observation(case,result,view))","                    paging_configuration_observation=paging_configuration_observation(case,result,view),\n                    memory_commit_observation=early.memory_commit_observation(case,result,view))",1]]
    for before,after,count in reversed(changes):
        assert recovered.count(after)==count,("runner inverse count",before[:80])
        recovered=recovered.replace(after,before)
    assert recovered.count(placeholder)==1
    recovered=recovered.replace(placeholder,original_proof)
    assert recovered.encode()==original,"complete 103 runner inverse"
    return dict(schema=SCHEMA+".source-derivation",status="SOURCE_DERIVATION_PASS",
        retained_runner=identity(prior),derived_runner=identity(__file__),
        explicit_edit_groups=len(changes),whole_retained_source_inverse=True,
        retained_103_derivation_function_not_executed=True,
        source_proof_helper_explicitly_replaced=True,
        original_native_object_count=103,new_native_object_count=104,
        new_memory_success_observations=22,new_precommit_refusal_observations=2,
        preserved_paging_configuration_observations=22,preserved_anonymous_configuration_observations=16,
        complete_retained_workloads=24,original_guest_bytes_modified=False,
        internal_memory_commit_calls_directly_traced=False,
        new_guest_executions=0,new_native_subject_calls=0,new_compiler_invocations=0)
# END MEMORY-COMMIT RUNNER DERIVATION

def source_binding():
    receipts={}
    for name,wanted in PINS.items():
        row=identity(ROOT/name);assert row["sha256"]==wanted,("retained source drift",name)
        receipts[name]=row
    functions={}
    for suite,module in MODULES.items():
        functions[suite]=dict(run_case_sha256=sha(inspect.getsource(module.run_case).encode()),
            original_main_sha256=sha(inspect.getsource(module.main).encode()))
        if suite!="runtime":functions[suite]["original_total_keys"]=list(total_keys(suite))
    schedules={suite:cases(suite) for suite in MODULES}
    assert sum(map(len,schedules.values()))==24
    return dict(schema=SCHEMA+".source-binding",status="SOURCE_CHECK_PASS",
        retained_sources=receipts,retained_functions=functions,
        early_refusal_observer=early.source_binding(),runner_derivation=runner_derivation(),schedules=schedules,
        exact_case_counts={suite:len(rows) for suite,rows in schedules.items()},
        original_main_functions_executed=False,original_validator_functions_replaced=False,
        original_module_globals_modified=False,guest_dump_bytes_modified=False,
        compiler_invocations=0,native_subject_calls=0,guest_boots=0)

def source_paths():
    selected=set(ordinary.source_paths())|{Path(__file__).resolve(),Path(provider.__file__).resolve(),
        Path(early.__file__).resolve(),Path(early.zero_header.__file__).resolve(),
        ROOT/"tools/run_disk_init_anon_config_runtime_v1.py",
        ROOT/"tools/run_disk_init_paging_config_runtime_v1.py"}
    for module in tuple(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():selected.add(path)
    return sorted(selected)

def functions():
    return (support.runtime,provider.composition.original.verify_runtime,
        support.observe,support.observe_paging,support.anon_observer.observe,
        *(m.run_case for m in MODULES.values()),*(m.main for m in MODULES.values()))

def check_snapshot(report):
    root=Path(report["output"])
    assert report["source_binding"]==source_binding()
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row
        raw=(root/"inputs"/name).read_bytes()
        assert (len(raw),sha(raw))==(row["bytes"],row["sha256"])
    for row in report["tools"].values():assert identity(row["path"])==row

def artifact_rows(output):
    output=Path(output);rows={}
    for path in sorted(output.rglob("*")):
        mode=path.lstat().st_mode
        assert stat.S_ISREG(mode) or stat.S_ISDIR(mode),("special output",str(path))
        if path.is_file() and path not in (output/"report.json",output/"artifact-manifest.json"):
            raw=path.read_bytes();rows[path.relative_to(output).as_posix()]=dict(bytes=len(raw),sha256=sha(raw))
    return rows

def freeze_artifacts(output):
    path=Path(output)/"artifact-manifest.json";assert not path.exists()
    rows=artifact_rows(output);save(path,rows)
    return dict(**identity(path),files=len(rows))

def verify_artifacts(report):
    row=report["artifact_manifest"];actual=identity(row["path"])
    assert {k:row[k] for k in actual}==actual
    assert Path(row["path"])==Path(report["output"])/"artifact-manifest.json"
    entries=json_loads(Path(row["path"]).read_bytes())
    assert len(entries)==row["files"] and entries==artifact_rows(report["output"])

def run_early_case(output,case,args,built,frozen):
    assert case["kind"] in early.EARLY_REFUSAL_PHASES
    output.mkdir()
    report=dict(case=case,status="FAIL",runtime_image=built["executable"]["image"],
        observer_adapter=early.source_binding(),original_main_executed=False)
    def persist():save(output/"report.json",report)
    try:
        kind=case["kind"]
        program=support.user_program(output/"program",frozen,case["variant"],
            bad_magic=kind=="bad-elf",elf_kind=3 if kind=="bad-layout" else 2)
        fixture=support.make_disk(output/"disk",program,case["block_size"],frozen,
            missing_second=kind=="missing-second")
        before=Path(fixture["image"]).read_bytes();module=None
        if case.get("module_bytes"):
            module=output/"module.bin";module.write_bytes(secrets.token_bytes(case["module_bytes"]))
        report.update(program=program,fixture=fixture,module=identity(module) if module else None,
            disk_before_sha256=sha(before),
            created_after_runtime_and_observer_freeze=program["created_monotonic_ns"]>frozen)
        persist()
        machine=support.run_machine(output,case["board"],case["ram_mib"],args.qemu,built,fixture,
            module=module,readonly=False)
        report["machine"]=machine;persist()
        observations=early.observe(output,built,fixture,machine,kind,module)
        after=Path(fixture["image"]).read_bytes();assert before==after
        report.update(status="PASS",observations=observations,disk_unchanged=True,
            backing_disk_bytes_compared=len(before),disk_after_sha256=sha(after),
            external_qmp_quit=True,guest_exit_service_used=False)
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:persist()
    return report

def configuration_observation(case,result,view):
    assert view["schema"]==provider.SCHEMA and view["native_linked_object_count"]==104
    symbols=view["physical_binding"]["symbols"]
    record=result["machine"]["dumps"]["kernel-memory"]
    raw=Path(record["file"]["path"]).read_bytes()
    assert identity(record["file"]["path"])==record["file"]
    assert record["address"]==symbols["__kernel_start"] and len(raw)==record["bytes"]
    def take(address,size):
        offset=address-record["address"];assert 0<=offset and offset+size<=len(raw)
        return raw[offset:offset+size]
    request=take(symbols["anon_config_request"],32)
    assert request==struct.pack("<4Q",symbols["system_context"],symbols["pml4"],symbols["__kernel_end"],1)
    phase=struct.unpack("<Q",take(symbols["runtime_state"]+16,8))[0]
    header=take(symbols["anon_context"],256);success=case["kind"]=="positive"
    if success:
        expected=early.zero_header.words(early.zero_header.header_words(symbols))
        assert header==expected and phase==11
        assert view["configuration_binding"]["expected_initialized_header_words"]==list(struct.unpack("<32Q",expected))
    else:
        assert case["kind"] in early.EARLY_REFUSAL_PHASES
        assert phase==early.EARLY_REFUSAL_PHASES[case["kind"]]<8 and header==bytes(256)
        for name,size in (("anon_init_state",16),("anon_state",128),("anon_book",544),
                          ("anon_pt_a",4096),("anon_pt_b",4096)):
            assert take(symbols[name],size)==bytes(size)
    return dict(status="PASS",observed_phase=phase,configuration_call_phase=8,
        header_bytes_compared=256,header_sha256=sha(header),
        readonly_request_bytes_compared=32,readonly_request_sha256=sha(request),
        initial_header_zero_bound_by_final_elf=True,
        canonical_header_observed_after_bound_hia_call=success,
        preconfiguration_zero_header_refusal=not success,
        configuration_reached_inferred_from_static_path_and_actual_state=success,
        internal_configuration_calls_directly_traced=False,
        original_guest_bytes_or_registers_modified=False,
        source_schema=provider.SCHEMA,actual_kernel_dump=record["file"])

def deny_subject_execution():
    def deny(event,args):
        if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","os.system",
            "os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty"):
            raise AssertionError("Saved production replay forbids new execution: "+event)
    sys.addaudithook(deny)

def paging_configuration_observation(case,result,view):
    """Compare the complete real header and request under the bound phase path."""
    assert view["schema"]==provider.SCHEMA and view["native_linked_object_count"]==104
    symbols=view["physical_binding"]["symbols"];binding=view["paging_configuration_binding"]
    assert binding["phase_required_at_call"]==2 and binding["initial_header_zero"] is True
    assert binding["root_bytes"]==[64,8,40] and binding["full64_refusal_guard"] is True
    assert symbols["paging_request"]==symbols["system_context"]+53248
    assert symbols["user_memory_work"]==symbols["paging_request"]+64
    assert symbols["paging_config_request_end"]==symbols["paging_config_request"]+40
    record=result["machine"]["dumps"]["kernel-memory"]
    raw=Path(record["file"]["path"]).read_bytes()
    assert identity(record["file"]["path"])==record["file"]
    assert record["address"]==symbols["__kernel_start"] and len(raw)==record["bytes"]
    assert len(raw)==symbols["__kernel_end"]-symbols["__kernel_start"]
    def take(address,size):
        offset=address-record["address"];assert 0<=offset and offset+size<=len(raw)
        return raw[offset:offset+size]
    wanted_request=[symbols["paging_request"],symbols["pml4"],symbols["user_first"],symbols["__kernel_end"],1]
    wanted_header=[3,symbols["__kernel_start"],symbols["__kernel_end"],symbols["pml4"],0,0,0,symbols["user_first"]]
    assert binding["readonly_request_words"]==wanted_request
    assert binding["expected_initialized_header_words"]==wanted_header
    request=take(symbols["paging_config_request"],40)
    assert request==struct.pack("<5Q",*wanted_request)
    phase=struct.unpack("<Q",take(symbols["runtime_state"]+16,8))[0]
    assert case["kind"] in {"positive",*early.EARLY_REFUSAL_PHASES}
    before=case["kind"] in ("low-ram","module-overlap")
    expected_phase=11 if case["kind"]=="positive" else early.EARLY_REFUSAL_PHASES[case["kind"]]
    assert phase==expected_phase
    header=take(symbols["paging_request"],64)
    if before:
        assert phase==1 and header==bytes(64)
        assert take(symbols["user_memory_work"],256)==bytes(256)
    else:
        assert phase in (4,7,11) and phase>2
        assert header==struct.pack("<8Q",*wanted_header)
    return dict(status="PASS",observed_phase=phase,configuration_call_phase=2,
        header_bytes_compared=64,header_sha256=sha(header),
        readonly_request_bytes_compared=40,readonly_request_sha256=sha(request),
        initial_header_zero_bound_by_final_elf=True,
        canonical_paging_header_observed_after_bound_hia_call=not before,
        prepaging_zero_header_refusal=before,
        configuration_reached_inferred_from_static_path_and_actual_state=not before,
        appended_claim_bytes=256,appended_claim_also_checked_by_retained_full_oracle=True,
        internal_configuration_calls_directly_traced=False,
        original_guest_bytes_or_registers_modified=False,
        source_schema=provider.SCHEMA,actual_kernel_dump=record["file"])

def replay_case(entry,view,output):
    path=Path(entry["case_report"]["path"]);assert identity(path)==entry["case_report"]
    result=json_loads(path.read_bytes());suite=entry["suite"];case=entry["case"]
    assert result["status"]=="PASS" and result["case"]==case and case in cases(suite)
    assert result["runtime_image"]==view["executable"]["image"]
    for row in result["machine"]["dumps"].values():assert identity(row["file"]["path"])==row["file"]
    verify_machine(entry,result,view)
    fixture=result["fixture"];program=result["program"];assert fixture["program"]==program
    disk=Path(fixture["image"]).read_bytes()
    assert sha(disk)==result["disk_before_sha256"]==result["disk_after_sha256"]
    assert result["disk_unchanged"] and len(disk)==result["backing_disk_bytes_compared"]
    raw=Path(program["path"]).read_bytes()
    assert (len(raw),sha(raw))==(program["bytes"],program["sha256"])
    module=None
    if result.get("module"):
        assert identity(result["module"]["path"])==result["module"]
        module=Path(result["module"]["path"])
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    for name in ("debug.log","hardware.log"):
        original=path.parent/name
        (output/name).write_bytes(original.read_bytes())
    if suite=="runtime":
        observe=support.observe if case["kind"]=="positive" else early.observe
        observed=observe(output,view,fixture,result["machine"],case["kind"],module)
    else:observed=MODULES[suite].observe(output,view,fixture,result["machine"],module)
    assert canonical_json(observed)==canonical_json(result["observations"]),("saved observations differ",suite,case["name"])
    config=configuration_observation(case,result,view)
    assert canonical_json(config)==canonical_json(entry["configuration_observation"]) and identity(path)==entry["case_report"]
    paging_config=paging_configuration_observation(case,result,view)
    assert canonical_json(paging_config)==canonical_json(entry["paging_configuration_observation"])
    memory_commit=early.memory_commit_observation(case,result,view)
    assert canonical_json(memory_commit)==canonical_json(entry["memory_commit_observation"])
    return dict(suite=suite,case=case,case_report=entry["case_report"],
        configuration_observation=config,paging_configuration_observation=paging_config,
        memory_commit_observation=memory_commit,observations=observed,
        saved_semantic_observer_replayed=True,new_guest_executions=0)

def totals(results,complete):
    summary={}
    for suite in MODULES:
        rows=[r for r in results if r["suite"]==suite]
        if not rows:continue
        observations=[r["observations"] for r in rows]
        if suite=="runtime":
            value=dict(actual_syscalls=sum(r["actual_syscalls"] for r in observations),
                completed_returns=sum(r["completed_returns"] for r in observations),
                successful_programs=sum(r["case"]["kind"]=="positive" for r in rows),
                native_layout_refusals=sum(r["native_fixed_layout_refused"] for r in observations))
        else:
            value={name:sum(r[name] for r in observations) for name in total_keys(suite)}
            if suite in ("anon","mprotect"):
                assert value["anonymous_allocations"]==value["anonymous_frees"]==value["full_pages_zero_checked"]
            if suite=="usercopy" and len(rows)==4:
                assert value["actual_syscalls"]==value["completed_returns"]==116
                assert value["full_page_transfers"]==6 and value["noncontiguous_two_segment_transfers"]>0
        summary[suite]=dict(boots=len(rows),**value)
    keys={(r["suite"],r["case"]["name"]) for r in results}
    assert len(keys)==len(results)
    expected={(suite,case["name"]) for suite in MODULES for case in cases(suite)}
    if complete:
        assert keys==expected and len(results)==24
        assert sum(r["paging_configuration_observation"]["canonical_paging_header_observed_after_bound_hia_call"] for r in results)==22
        assert sum(r["paging_configuration_observation"]["prepaging_zero_header_refusal"] for r in results)==2
        assert sum(r["memory_commit_observation"]["memory_commit_success_inferred_from_bound_call_and_actual_state"] for r in results)==22
        assert sum(r["memory_commit_observation"]["precommit_phase1_refusal"] for r in results)==2
    return dict(boots=len(results),suites=summary,
        actual_syscalls=sum(r["observations"]["actual_syscalls"] for r in results),
        completed_returns=sum(r["observations"]["completed_returns"] for r in results),
        successful_configuration_observations=sum(r["configuration_observation"]["canonical_header_observed_after_bound_hia_call"] for r in results),
        early_zero_header_refusals=sum(r["configuration_observation"]["preconfiguration_zero_header_refusal"] for r in results),
        successful_paging_configuration_observations=sum(r["paging_configuration_observation"]["canonical_paging_header_observed_after_bound_hia_call"] for r in results),
        early_zero_paging_header_refusals=sum(r["paging_configuration_observation"]["prepaging_zero_header_refusal"] for r in results),
        successful_memory_commit_observations=sum(r["memory_commit_observation"]["memory_commit_success_inferred_from_bound_call_and_actual_state"] for r in results),
        early_memory_commit_refusals=sum(r["memory_commit_observation"]["precommit_phase1_refusal"] for r in results),
        complete_24_case_matrix=keys==expected,internal_configuration_calls_directly_traced=False,
        internal_memory_commit_calls_directly_traced=False)

def scope():
    return dict(provider=provider.PROVIDER,provider_schema=provider.SCHEMA,
        native_linked_object_count=104,original_main_functions_executed=False,
        original_validator_functions_replaced=False,original_module_globals_modified=False,
        old_guest_credit_transferred=False,old_runtime_report_schema_claimed=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD",
        guest_memory_or_registers_modified=False,live_guest_mutation=False,
        generic_linux_compatibility_qualified=False,scheduler_or_smp_qualified=False,
        initial_six_frame_release_qualified=False,internal_configuration_calls_directly_traced=False,
        internal_memory_commit_calls_directly_traced=False)

def verify_machine(entry,result,view):
    case=entry["case"];root=Path(entry["case_report"]["path"]).parent
    machine=result["machine"]
    assert json_loads((root/"machine.json").read_bytes())==machine
    launch=json_loads((root/"launch.json").read_bytes())
    assert all(machine[key]==value for key,value in launch.items() if key!="dumps")
    assert launch["dumps"]=={} and machine["returncode"]==0 and not machine.get("error")
    assert machine["image"]==view["executable"]["image"] and machine["readonly_media"] is False
    assert view["image_frozen_monotonic_ns"]<result["program"]["created_monotonic_ns"]<machine["started_monotonic_ns"]
    assert machine["started_monotonic_ns"]<machine["stopped_monotonic_ns"]<machine["finished_monotonic_ns"]
    assert machine["timeout_seconds"]==(180 if entry["suite"]=="runtime" else 300)
    cpu=machine["cpu_registers_snapshot"];assert identity(cpu["path"])==cpu
    assert support.cpu_registers(Path(cpu["path"]).read_bytes().decode())==machine["cpu"]
    argv=machine["command"]
    sockets=[v for v in argv if v.startswith("socket,id=qmp,fd=")]
    assert len(sockets)==1 and sockets[0].removeprefix("socket,id=qmp,fd=").isdigit()
    qemu=entry["qemu"];assert identity(qemu["path"])==qemu
    bus="pci.0" if case["board"]=="pc" else "pcie.0"
    expected=[qemu["path"],"-machine",case["board"],"-accel","tcg","-cpu","qemu64","-smp","1","-m",str(case["ram_mib"])+"M",
        "-nodefaults","-no-user-config","-display","none","-serial","none","-no-reboot",
        "-kernel",view["executable"]["image"]["path"],
        "-blockdev",json.dumps(dict(driver="file",filename=result["fixture"]["image"],**{"node-name":"ext2-file","read-only":False,"auto-read-only":False})),
        "-blockdev",json.dumps(dict(driver="raw",file="ext2-file",**{"node-name":"ext2","read-only":False,"auto-read-only":False})),
        "-device","virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus="+bus+",addr=4",
        "-chardev","file,id=debug,path="+str(root/"debug.log"),"-device","isa-debugcon,iobase=0xe9,chardev=debug",
        "-chardev",sockets[0],"-mon","chardev=qmp,mode=control","-d","int","-D",str(root/"hardware.log")]
    if result.get("module"):expected+=["-initrd",result["module"]["path"]]
    assert argv==expected,("exact actual QEMU arguments",entry["suite"],case["name"])

def initial_receipt(output,view,source,aggregate=False):
    return dict(schema=AGGREGATE_SCHEMA if aggregate else SCHEMA,status="FAIL",output=str(output),
        **scope(),build_report=view["source_report"],runtime_image=view["executable"]["image"],
        runtime_qualified=False,complete_production_matrix_qualified=False,
        source_binding=source,results=[],new_guest_executions=0,
        newly_executed_hia_compilers=0,privileged_host_executions=0,
        retained_case_oracles_reused=True,external_qmp_observation_and_termination=True,
        configuration_header_publication_inferred_from_bound_code_and_actual_state=True)

def prepare_snapshot(output,report,args):
    sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
    for name,row in sources.items():
        target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert sha(raw)==row["sha256"];target.write_bytes(raw)
    tools={name:identity(executable(name)) for name in ("as","ld","objdump")}
    tools.update(python=identity(Path(sys.executable).resolve()),
        qemu=identity(args.qemu),qemu_binary=identity(args.qemu_binary))
    for name in ("mke2fs","debugfs","e2fsck"):tools[name]=identity(fixture_tools.executable(name))
    assert tools["qemu_binary"]["sha256"]==QEMU_SHA256
    commands=[];version=command(output,"qemu-version",[args.qemu,"--version"],commands).decode()
    assert "10.0.13" in version
    report.update(source_inputs=sources,tools=tools,commands=commands)

def run(args):
    source=source_binding();original_functions=functions()
    view=provider.verify(args.build_report)
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=initial_receipt(output,view,source)
    def persist():save(output/"report.json",report)
    try:
        save(output/"provider-view.json",view)
        report["provider_view"]=identity(output/"provider-view.json")
        (output/"source-runtime-report.json").write_bytes(Path(args.build_report).read_bytes())
        assert identity(args.build_report)==report["build_report"]
        prepare_snapshot(output,report,args)
        frozen=time.monotonic_ns();assert frozen>view["image_frozen_monotonic_ns"]
        report.update(all_inputs_frozen_monotonic_ns=frozen,development_filtered=args.smoke,
            selected_suites=list(MODULES) if args.suite=="all" else [args.suite])
        persist()
        for suite in report["selected_suites"]:
            parent=output/suite;parent.mkdir()
            selected=cases(suite)[:1] if args.smoke else cases(suite)
            for case in selected:
                location=parent/case["name"]
                if suite=="runtime" and case["kind"]!="positive":
                    result=run_early_case(location,case,args,view,frozen)
                else:result=MODULES[suite].run_case(location,case,args,view,frozen)
                assert result["status"]=="PASS"
                entry=dict(suite=suite,case=case,case_report=identity(location/"report.json"),
                    qemu=report["tools"]["qemu"],
                    configuration_observation=configuration_observation(case,result,view),
                    paging_configuration_observation=paging_configuration_observation(case,result,view),
                    memory_commit_observation=early.memory_commit_observation(case,result,view))
                report["results"].append(entry)
                report["new_guest_executions"]=len(report["results"])
                persist()
        assert provider.verify(args.build_report)==view
        assert functions()==original_functions
        check_snapshot(report)
        report["new_provider_preflight_and_final_readback"]=True
        deny_subject_execution()
        replayed=[replay_case(row,view,output/"semantic-replay"/row["suite"]/row["case"]["name"])
            for row in report["results"]]
        counts=totals(replayed,complete=args.suite=="all" and not args.smoke)
        save(output/"semantic-replay.json",dict(status="PASS",results=replayed,counts=counts,
            new_guest_executions=0,new_native_subject_calls=0,new_compiler_invocations=0))
        check_snapshot(report);assert functions()==original_functions
        report.update(status="PASS",counts=counts,semantic_replay=identity(output/"semantic-replay.json"),
            runtime_qualified=not args.smoke,
            qualified_scope=("complete 24-case configuration production matrix" if counts["complete_24_case_matrix"]
                else "selected retained production workload only"),
            complete_production_matrix_qualified=counts["complete_24_case_matrix"],
            original_functions_unchanged=True,all_captured_cases_semantically_replayed=True,
            artifact_manifest=freeze_artifacts(output))
        assert report["new_guest_executions"]==counts["boots"]
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:persist()
    return report

def load_execution(path,view):
    path=Path(path).resolve();receipt=identity(path)
    report=json_loads(path.read_bytes())
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    assert Path(report["output"]).resolve()==path.parent
    assert report["build_report"]==view["source_report"]
    assert report["runtime_image"]==view["executable"]["image"]
    assert report["provider_schema"]==provider.SCHEMA and report["native_linked_object_count"]==104
    assert report["new_provider_preflight_and_final_readback"]
    assert not report["original_main_functions_executed"]
    assert not report["original_validator_functions_replaced"] and not report["original_module_globals_modified"]
    assert report["new_guest_executions"]==len(report["results"])==report["counts"]["boots"]
    assert identity(report["provider_view"]["path"])==report["provider_view"]
    assert json_loads(Path(report["provider_view"]["path"]).read_bytes())==view
    assert (path.parent/"source-runtime-report.json").read_bytes()==Path(view["source_report"]["path"]).read_bytes()
    assert identity(report["semantic_replay"]["path"])==report["semantic_replay"]
    check_snapshot(report);verify_artifacts(report)
    for entry in report["results"]:assert entry["qemu"]==report["tools"]["qemu"]
    assert identity(path)==receipt
    return report,receipt

def aggregate(args):
    source=source_binding();original_functions=functions()
    view=provider.verify(args.build_report)
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=initial_receipt(output,view,source,aggregate=True)
    def persist():save(output/"report.json",report)
    try:
        assert args.execution and len(set(Path(p).resolve() for p in args.execution))==len(args.execution)
        reports=[];receipts=[]
        for path in args.execution:
            recorded,receipt=load_execution(path,view)
            reports.append(recorded);receipts.append(receipt)
        entries=[row for recorded in reports for row in recorded["results"]]
        keys=[(row["suite"],row["case"]["name"]) for row in entries]
        expected={(suite,case["name"]) for suite in MODULES for case in cases(suite)}
        assert len(keys)==len(set(keys))==24 and set(keys)==expected,"exact 24 captured cases required"
        assert all(recorded["tools"]==reports[0]["tools"] for recorded in reports)
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row["sha256"];target.write_bytes(raw)
        save(output/"provider-view.json",view)
        (output/"source-runtime-report.json").write_bytes(Path(args.build_report).read_bytes())
        report.update(source_inputs=sources,tools=reports[0]["tools"],execution_reports=receipts,
            provider_view=identity(output/"provider-view.json"),results=entries,
            external_execution_artifacts_must_accompany_archive=True)
        persist()
        assert provider.verify(args.build_report)==view and functions()==original_functions
        report["new_provider_preflight_and_final_readback"]=True
        check_snapshot(report);deny_subject_execution()
        replayed=[replay_case(row,view,output/"semantic-replay"/row["suite"]/row["case"]["name"])
            for row in entries]
        counts=totals(replayed,complete=True)
        assert counts["successful_configuration_observations"]==16 and counts["early_zero_header_refusals"]==8
        save(output/"semantic-replay.json",dict(status="PASS",results=replayed,counts=counts,
            new_guest_executions=0,new_native_subject_calls=0,new_compiler_invocations=0))
        for recorded,receipt in zip(reports,receipts,strict=True):
            assert identity(receipt["path"])==receipt
            check_snapshot(recorded);verify_artifacts(recorded)
        check_snapshot(report);assert functions()==original_functions
        report.update(status="PASS",runtime_qualified=True,complete_production_matrix_qualified=True,
            qualified_observed_guest_boots=24,counts=counts,
            semantic_replay=identity(output/"semantic-replay.json"),
            qualified_scope="complete 24-case configuration production matrix",
            all_captured_cases_semantically_replayed=True,original_functions_unchanged=True,
            artifact_manifest=freeze_artifacts(output))
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:persist()
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report",type=Path)
    parser.add_argument("--qemu",type=Path)
    parser.add_argument("--qemu-binary",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--suite",choices=("runtime","anon","mprotect","usercopy","all"),default="all")
    parser.add_argument("--smoke",action="store_true")
    parser.add_argument("--aggregate",action="store_true")
    parser.add_argument("--execution",type=Path,action="append",default=[])
    parser.add_argument("--check-sources",action="store_true")
    args=parser.parse_args()
    if args.check_sources:
        assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke))
        result=source_binding()
        print(json.dumps(result,sort_keys=True));return
    assert args.build_report and args.output
    args.build_report=args.build_report.resolve();args.output=args.output.resolve()
    if args.aggregate:
        assert args.execution and not any((args.qemu,args.qemu_binary,args.smoke)) and args.suite=="all"
        result=aggregate(args)
    else:
        assert args.qemu and args.qemu_binary and not args.execution
        args.qemu=args.qemu.resolve();args.qemu_binary=args.qemu_binary.resolve()
        args.readonly_media=False
        result=run(args)
    print(json.dumps({key:result[key] for key in ("schema","status","runtime_qualified",
        "complete_production_matrix_qualified","new_guest_executions","counts")},sort_keys=True))

if __name__=="__main__":
    main()
