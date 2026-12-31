#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run retained workloads against an explicitly verified 109-object runtime.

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
import disk_init_umask_runtime109_provider_v1 as provider
import disk_init_umask_runtime109_guest_observer_v1 as early
import test_disk_init_runtime as ordinary
import test_disk_init_anon_runtime as anon
import test_disk_init_mprotect_runtime as mprotect
import test_disk_init_usercopy_runtime as usercopy
import disk_init_runtime_support as support
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,command,executable
SCHEMA="heptakernel.disk-init-umask-runtime109-retained-qualification.v1"
AGGREGATE_SCHEMA=SCHEMA+".aggregate"
MODULES={"runtime":ordinary,"anon":anon,"mprotect":mprotect,"usercopy":usercopy}
PINS={
 "tools/run_disk_init_user_entry_runtime_v1.py":"f5e843b13b6dd2c1e0a0b85bf1982eeea79b030f5d17b725b877f03000c83db3",
 "tools/run_disk_init_memory_commit_runtime_v1.py":"3d5cd334d390be7a6b26d9336277aff0f9c3e9033c3faae2d752e69882c7ad15",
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

# BEGIN RUNTIME109 RUNNER DERIVATION
def runner_derivation():
    original_path = ROOT / "tools/run_disk_init_user_entry_runtime_v1.py"
    raw = original_path.read_bytes()
    assert sha(raw) == "f5e843b13b6dd2c1e0a0b85bf1982eeea79b030f5d17b725b877f03000c83db3"
    original = raw.decode()
    entry = '\nif __name__=="__main__":\n    main()\n'
    assert original.endswith(entry)
    old_begin = "# BEGIN USER-ENTRY RUNNER DERIVATION\n"
    old_end = "# END USER-ENTRY RUNNER DERIVATION\n"
    old_start = original.index(old_begin)
    old_stop = original.index(old_end, old_start) + len(old_end)
    old_proof = original[old_start:old_stop]
    current = Path(__file__).read_text()
    marker = "# BEGIN RUNTIME109 CAMPAIGN\n"
    assert current.count(marker) == 1
    prefix = current[:current.index(marker)]
    begin = "# BEGIN RUNTIME109 RUNNER DERIVATION\n"
    end = "# END RUNTIME109 RUNNER DERIVATION\n"
    assert prefix.count(begin) == prefix.count(end) == 1
    start = prefix.index(begin)
    stop = prefix.index(end, start) + len(end)
    restored = prefix[:start] + old_proof + prefix[stop:]
    changes = [
        ("Run retained workloads against an explicitly verified 105-object runtime.",
         "Run retained workloads against an explicitly verified 109-object runtime.", 1),
        ("import disk_init_user_entry_runtime_provider_v1 as provider",
         "import disk_init_umask_runtime109_provider_v1 as provider", 1),
        ("import disk_init_user_entry_runtime_observer_v1 as early",
         "import disk_init_umask_runtime109_guest_observer_v1 as early", 1),
        ('SCHEMA="heptakernel.disk-init-user-entry-runtime-qualification.v1"',
         'SCHEMA="heptakernel.disk-init-umask-runtime109-retained-qualification.v1"', 1),
        ('PINS={\n', 'PINS={\n "tools/run_disk_init_user_entry_runtime_v1.py":"f5e843b13b6dd2c1e0a0b85bf1982eeea79b030f5d17b725b877f03000c83db3",\n', 1),
        ('ROOT/"tools/run_disk_init_memory_commit_runtime_v1.py"}',
         'ROOT/"tools/run_disk_init_memory_commit_runtime_v1.py",\n        ROOT/"tools/run_disk_init_user_entry_runtime_v1.py"}', 1),
        ('["native_linked_object_count"]==105', '["native_linked_object_count"]==109', 3),
        ('native_linked_object_count=105,', 'native_linked_object_count=109,', 1),
        ('complete 24-case user-entry migration matrix', 'complete 24-case runtime109 retained matrix', 2),
        ('def main():', 'def retained_main():', 1),
        ("provider.verify(args.build_report)", "retained_execution_view(args, live=not args.aggregate)", 4),
        ("view[\"image_frozen_monotonic_ns\"]", "provider.execution_freeze(view)", 2),
        ("    parser.add_argument(\"--build-report\",type=Path)\n", "    parser.add_argument(\"--build-report\",type=Path)\n    parser.add_argument(\"--execution-clock\",type=Path)\n", 1),
        ("assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke))", "assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke,args.execution_clock))", 1),
        ("    assert args.build_report and args.output\n", "    assert args.build_report and args.output and args.execution_clock\n", 1),
        ("    args.build_report=args.build_report.resolve();args.output=args.output.resolve()\n", "    args.build_report=args.build_report.resolve();args.output=args.output.resolve();args.execution_clock=args.execution_clock.resolve()\n", 1),
    ]
    for before, after, count in reversed(changes):
        assert restored.count(after) == count, ("inverse edit count", after[:80])
        restored = restored.replace(after, before)
    assert restored + entry == original, "complete runtime105 runner inverse differs"
    assert original_path.read_bytes() == raw and Path(__file__).read_text() == current
    return dict(schema="heptakernel.umask-runtime109-retained-runner-source.v1",
        status="SOURCE_DERIVATION_PASS", original_runner=identity(original_path),
        complete_retained_runner_inverse=True, original_object_count=105, current_object_count=109,
        explicit_edit_groups=len(changes), original_case_matrix=24,
        execution_clock_anchor_explicit=True, historical_image_timestamps_preserved=True,
        new_campaign_code_outside_retained_body=True, original_functions_replaced=False,
        original_module_globals_modified=False, guest_dump_bytes_modified=False,
        new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0,
        readonly_umask_transport=umask_transport_derivation())
# END RUNTIME109 RUNNER DERIVATION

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
        ROOT/"tools/run_disk_init_paging_config_runtime_v1.py",
        ROOT/"tools/run_disk_init_memory_commit_runtime_v1.py",
        ROOT/"tools/run_disk_init_user_entry_runtime_v1.py"}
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
    assert view["schema"]==provider.SCHEMA and view["native_linked_object_count"]==109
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
    assert view["schema"]==provider.SCHEMA and view["native_linked_object_count"]==109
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
    user_entry=early.user_entry_observation(case,result,view)
    assert canonical_json(user_entry)==canonical_json(entry["user_entry_observation"])
    return dict(suite=suite,case=case,case_report=entry["case_report"],
        configuration_observation=config,paging_configuration_observation=paging_config,
        memory_commit_observation=memory_commit,user_entry_observation=user_entry,observations=observed,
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
        assert sum(r["user_entry_observation"]["entry_success_inferred_from_bound_call_and_actual_state"] for r in results)==16
        assert sum(r["user_entry_observation"]["preentry_refusal"] for r in results)==8
    return dict(boots=len(results),suites=summary,
        actual_syscalls=sum(r["observations"]["actual_syscalls"] for r in results),
        completed_returns=sum(r["observations"]["completed_returns"] for r in results),
        successful_configuration_observations=sum(r["configuration_observation"]["canonical_header_observed_after_bound_hia_call"] for r in results),
        early_zero_header_refusals=sum(r["configuration_observation"]["preconfiguration_zero_header_refusal"] for r in results),
        successful_paging_configuration_observations=sum(r["paging_configuration_observation"]["canonical_paging_header_observed_after_bound_hia_call"] for r in results),
        early_zero_paging_header_refusals=sum(r["paging_configuration_observation"]["prepaging_zero_header_refusal"] for r in results),
        successful_memory_commit_observations=sum(r["memory_commit_observation"]["memory_commit_success_inferred_from_bound_call_and_actual_state"] for r in results),
        early_memory_commit_refusals=sum(r["memory_commit_observation"]["precommit_phase1_refusal"] for r in results),
        successful_user_entry_observations=sum(r["user_entry_observation"]["entry_success_inferred_from_bound_call_and_actual_state"] for r in results),
        early_user_entry_refusals=sum(r["user_entry_observation"]["preentry_refusal"] for r in results),
        complete_24_case_matrix=keys==expected,internal_configuration_calls_directly_traced=False,
        internal_memory_commit_calls_directly_traced=False,
        internal_user_entry_calls_directly_traced=False,unexpected_return_guest_path_qualified=False)

def scope():
    return dict(provider=provider.PROVIDER,provider_schema=provider.SCHEMA,
        native_linked_object_count=109,original_main_functions_executed=False,
        original_validator_functions_replaced=False,original_module_globals_modified=False,
        old_guest_credit_transferred=False,old_runtime_report_schema_claimed=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD",
        guest_memory_or_registers_modified=False,live_guest_mutation=False,
        generic_linux_compatibility_qualified=False,scheduler_or_smp_qualified=False,
        initial_six_frame_release_qualified=False,internal_configuration_calls_directly_traced=False,
        internal_memory_commit_calls_directly_traced=False,
        internal_user_entry_calls_directly_traced=False,unexpected_return_guest_path_qualified=False)

def verify_machine(entry,result,view):
    case=entry["case"];root=Path(entry["case_report"]["path"]).parent
    machine=result["machine"]
    assert json_loads((root/"machine.json").read_bytes())==machine
    launch=json_loads((root/"launch.json").read_bytes())
    assert all(machine[key]==value for key,value in launch.items() if key!="dumps")
    assert launch["dumps"]=={} and machine["returncode"]==0 and not machine.get("error")
    assert machine["image"]==view["executable"]["image"] and machine["readonly_media"] is False
    assert provider.execution_freeze(view)<result["program"]["created_monotonic_ns"]<machine["started_monotonic_ns"]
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
    view=retained_execution_view(args, live=not args.aggregate)
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=initial_receipt(output,view,source)
    def persist():save(output/"report.json",report)
    try:
        save(output/"provider-view.json",view)
        report["provider_view"]=identity(output/"provider-view.json")
        (output/"source-runtime-report.json").write_bytes(Path(args.build_report).read_bytes())
        assert identity(args.build_report)==report["build_report"]
        prepare_snapshot(output,report,args)
        frozen=time.monotonic_ns();assert frozen>provider.execution_freeze(view)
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
                    memory_commit_observation=early.memory_commit_observation(case,result,view),
                    user_entry_observation=early.user_entry_observation(case,result,view))
                report["results"].append(entry)
                report["new_guest_executions"]=len(report["results"])
                persist()
        assert retained_execution_view(args, live=not args.aggregate)==view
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
            qualified_scope=("complete 24-case runtime109 retained matrix" if counts["complete_24_case_matrix"]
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
    assert report["provider_schema"]==provider.SCHEMA and report["native_linked_object_count"]==109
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
    view=retained_execution_view(args, live=not args.aggregate)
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
        assert retained_execution_view(args, live=not args.aggregate)==view and functions()==original_functions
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
            qualified_scope="complete 24-case runtime109 retained matrix",
            all_captured_cases_semantically_replayed=True,original_functions_unchanged=True,
            artifact_manifest=freeze_artifacts(output))
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:persist()
    return report

def retained_main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report",type=Path)
    parser.add_argument("--execution-clock",type=Path)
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
        assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke,args.execution_clock))
        result=source_binding()
        print(json.dumps(result,sort_keys=True));return
    assert args.build_report and args.output and args.execution_clock
    args.build_report=args.build_report.resolve();args.output=args.output.resolve();args.execution_clock=args.execution_clock.resolve()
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
# BEGIN RUNTIME109 CAMPAIGN
import os
import subprocess

CAMPAIGN_SCHEMA = "heptakernel.disk-init-umask-runtime109-qualification.v1"
CAMPAIGN_AGGREGATE_SCHEMA = CAMPAIGN_SCHEMA + ".aggregate"
UMASK = early.umask


def retained_execution_view(args, *, live):
    assert args.execution_clock is not None
    return provider.execution_views(args.build_report, args.execution_clock, live=live)[0]



def umask_transport_derivation():
    before = inspect.getsource(verify_machine)
    expected = before.replace("def verify_machine(", "def verify_umask_machine(", 1)
    assert expected.count('machine["readonly_media"] is False') == 1
    assert expected.count('"read-only":False') == 2
    expected = expected.replace('machine["readonly_media"] is False', 'machine["readonly_media"] is True', 1)
    expected = expected.replace('"read-only":False', '"read-only":True')
    assert inspect.getsource(verify_umask_machine) == expected
    return dict(complete_qemu_invocation_validator_preserved=True,
                explicit_readonly_media_changes=3, exact_source_inverse=True)


def retained_child_environment(output, tools, library_environment):
    """Bind a minimal child environment to the actual frozen fixture tools."""
    output = Path(output).resolve()
    assert type(library_environment) is dict and set(library_environment) <= {"LD_LIBRARY_PATH"}
    environment = dict(PATH=os.defpath + ":/usr/sbin:/sbin", LC_ALL="C", LANG="C",
                       TMPDIR=str(output / "retained-temporary"))
    for name in ("mke2fs", "debugfs", "e2fsck"):
        path = tools[name]["path"]
        assert type(path) is str and Path(path).is_absolute()
        assert str(Path(path).resolve()) == path
        environment[name.upper()] = path
    if "LD_LIBRARY_PATH" in library_environment:
        value = library_environment["LD_LIBRARY_PATH"]
        assert type(value) is str and value and "\x00" not in value
        paths = value.split(":")
        assert all(part and Path(part).is_absolute() and Path(part).is_dir() for part in paths)
        environment["LD_LIBRARY_PATH"] = value
    return environment


def campaign_safe_output(output, *records):
    """Refuse overlap with source roots and recursively referenced report trees."""
    assert output is not None and records
    output = Path(output).resolve()
    protected, pending, seen = {ROOT.resolve()}, [], set()

    def walk(value, *, source=False):
        if isinstance(value, dict):
            path = value.get("path")
            if isinstance(path, str):
                target = Path(path).resolve()
                protected.add(target.parent)
                if not source and target.suffix == ".json" and all(key in value for key in ("bytes", "sha256")):
                    if target.name.endswith("report.json") or target.name in ("build.json", "runtime.json"):
                        pending.append(value)
            destination = value.get("output")
            if isinstance(destination, str):
                protected.add(Path(destination).resolve())
            for name, row in value.items():
                if name == "source_inputs":
                    assert isinstance(row, dict)
                    for label, receipt in row.items():
                        target = Path(receipt["path"]).resolve()
                        protected.add(target.parent)
                        key = Path(label)
                        if key.is_absolute():
                            assert key.resolve() == target
                        else:
                            assert key.parts and ".." not in key.parts
                            root = target
                            for _ in key.parts:
                                root = root.parent
                            assert root / key == target, ("source receipt key differs", label)
                            protected.add(root)
                        walk(receipt, source=True)
                elif name == "object_paths":
                    assert isinstance(row, list)
                    for item in row:
                        assert isinstance(item, str)
                        protected.add(Path(item).resolve().parent)
                else:
                    # Reports named by explicit report fields need not be named report.json.
                    if not source and "report" in name and isinstance(row, dict):
                        target = row.get("path")
                        if isinstance(target, str) and Path(target).suffix == ".json" \
                                and all(key in row for key in ("bytes", "sha256")):
                            pending.append(row)
                    walk(row, source=source)
        elif isinstance(value, list):
            for row in value:
                walk(row, source=source)

    for record in records:
        assert isinstance(record, dict)
        walk(record)
    while pending:
        receipt = pending.pop()
        path = Path(receipt["path"]).resolve()
        if path in seen:
            continue
        seen.add(path)
        assert len(seen) <= 4096, "Unbounded input report dependency graph"
        before = identity(path)
        assert all(receipt[key] == value for key, value in before.items())
        data = json_loads(path.read_bytes())
        assert isinstance(data, dict)
        walk(data)
        assert identity(path) == before
    assert all(not output.is_relative_to(root) and not root.is_relative_to(output)
               for root in protected), "Output overlaps source or input evidence"
    assert not output.exists(), "Output already exists"
    return output


def campaign_journal_binding(report):
    assert len(report["retained_processes"]) == 1
    row = report["retained_processes"][0]
    root = Path(report["output"])
    assert json_loads((root / "retained-runner.json").read_bytes()) == row
    expected = [report["tools"]["python"]["path"], "-I", "-S", "-B", str(Path(__file__).resolve()),
        "--retained", "--build-report", report["build_report"]["path"],
        "--execution-clock", report["execution_clock"]["path"],
        "--qemu", report["tools"]["qemu"]["path"], "--qemu-binary", report["tools"]["qemu_binary"]["path"],
        "--output", str(root / "retained"), "--suite", "all"]
    if report["development_filtered"]:
        expected.append("--smoke")
    assert row["command"] == expected and row["cwd"] == str(ROOT)
    expected_environment = retained_child_environment(root, report["tools"], report["retained_library_environment"])
    assert report["retained_child_environment"] == row["environment"] == expected_environment
    assert row["timeout_seconds"] == 14400
    assert type(row["exit_code"]) is int and row["exit_code"] == 0 and row["timed_out"] is False
    assert type(row["elapsed_seconds"]) in (int, float) and math.isfinite(row["elapsed_seconds"])
    assert 0 <= row["elapsed_seconds"] < 86400
    for name in ("stdout", "stderr"):
        assert row[name]["path"] == str(root / ("retained-runner." + name))
        assert identity(row[name]["path"]) == row[name]
    assert not Path(row["stderr"]["path"]).read_bytes().strip()
    recorded = json_loads(Path(report["retained_execution"]["report"]["path"]).read_bytes())
    expected_stdout = {name: recorded[name] for name in (
        "schema", "status", "runtime_qualified", "complete_production_matrix_qualified",
        "new_guest_executions", "counts")}
    assert json_loads(Path(row["stdout"]["path"]).read_bytes()) == expected_stdout
    return dict(exact_child_command_bound=True, saved_child_output_bound=True)

def campaign_functions():
    return functions() + early.original_functions()


def verify_umask_machine(entry,result,view):
    case=entry["case"];root=Path(entry["case_report"]["path"]).parent
    machine=result["machine"]
    assert json_loads((root/"machine.json").read_bytes())==machine
    launch=json_loads((root/"launch.json").read_bytes())
    assert all(machine[key]==value for key,value in launch.items() if key!="dumps")
    assert launch["dumps"]=={} and machine["returncode"]==0 and not machine.get("error")
    assert machine["image"]==view["executable"]["image"] and machine["readonly_media"] is True
    assert provider.execution_freeze(view)<result["program"]["created_monotonic_ns"]<machine["started_monotonic_ns"]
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
        "-blockdev",json.dumps(dict(driver="file",filename=result["fixture"]["image"],**{"node-name":"ext2-file","read-only":True,"auto-read-only":False})),
        "-blockdev",json.dumps(dict(driver="raw",file="ext2-file",**{"node-name":"ext2","read-only":True,"auto-read-only":False})),
        "-device","virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus="+bus+",addr=4",
        "-chardev","file,id=debug,path="+str(root/"debug.log"),"-device","isa-debugcon,iobase=0xe9,chardev=debug",
        "-chardev",sockets[0],"-mon","chardev=qmp,mode=control","-d","int","-D",str(root/"hardware.log")]
    if result.get("module"):expected+=["-initrd",result["module"]["path"]]
    assert argv==expected,("exact actual QEMU arguments",entry["suite"],case["name"])


def selected_cases(smoke):
    assert type(smoke) is bool
    return (UMASK.cases()[:1] if smoke else UMASK.cases(),
            [] if smoke else early.unconnected_cases())


UMASK_TOTAL_FIELDS = ('actual_syscalls','completed_returns','umask_calls','successful_umask_calls',
                      'mask_changes','repeated_masks','interleaved_legacy_calls')


def campaign_claims(report):
    """Refuse missing cases, relabeled predecessors and inflated qualification."""
    assert report["schema"] == CAMPAIGN_SCHEMA and report["status"] == "PASS"
    assert report["provider_schema"] == provider.SCHEMA and report["native_linked_object_count"] == 109
    assert report["full_linux_acceptance"] == "HOLD"
    for field in ("default_runtime_installed", "old_guest_credit_transferred",
                  "original_validator_functions_replaced", "original_module_globals_modified",
                  "guest_memory_or_registers_modified", "live_guest_mutation"):
        assert report[field] is False, field
    assert type(report["development_filtered"]) is bool
    smoke = report["development_filtered"]
    cases109, controls105 = selected_cases(smoke)
    assert [row["case"] for row in report["umask_results"]] == cases109
    assert [row["case"] for row in report["unconnected_controls"]] == controls105
    assert report["retained_case_count"] == (4 if smoke else 24)
    assert report["complete_production_matrix_qualified"] is (not smoke)
    assert report["bounded_singleton_umask_qualified"] is (not smoke)
    assert report["runtime_qualified"] is (not smoke)
    assert report["new_guest_executions"] == (5 if smoke else 45)
    assert report["positive_and_retained_boots"] == report["retained_case_count"] + len(cases109)
    assert report["separate_original_bridge_controls"] == len(controls105)
    assert report["newly_executed_hia_compilers"] == report["privileged_host_executions"] == 0
    assert report["retained_execution"]["schema"] == SCHEMA
    assert report["retained_execution"]["runtime_image"] == report["runtime_image"]
    assert report["retained_execution"]["build_report"] == report["build_report"]
    assert report["retained_execution"]["complete_24_case_matrix"] is (not smoke)
    for row in report["umask_results"]:
        assert row["runtime_image"] == report["runtime_image"]
        assert row["build_report"] == report["build_report"]
        assert row["status"] == "PASS" and row["observations"]["status"] == "PASS"
    for row in report["unconnected_controls"]:
        assert row["runtime_image"] == report["unconnected_image"]
        assert row["runtime_image"] != report["runtime_image"]
        assert row["build_report"] == report["unconnected_report"]
        observed = row["observations"]
        assert row["status"] == observed["status"] == "DETECTED"
        assert observed["positive_qualification_credit"] is False
        assert observed["all_umask_results"] == -38
        assert observed["actual_syscalls"] == observed["completed_returns"] == 16
        assert observed["umask_calls"] == 9
        assert observed['complete_private_state']['complete_private_bytes_hex'] == bytes(176).hex()
    observed = [row["observations"] for row in report["umask_results"]]
    for field in UMASK_TOTAL_FIELDS:
        assert report["umask_totals"][field] == sum(row[field] for row in observed), field
    assert report["umask_totals"]["actual_syscalls"] == report["umask_totals"]["completed_returns"] == sum(r['prefix'] for r in cases109)
    assert report["new_guest_executions"] == report["retained_case_count"] + len(cases109) + len(controls105)
    assert len(report['retained_fs_observations']) == report['retained_case_count']
    assert report['prefix_transition_observation'] == prefix_transition_observation(report['umask_results'],smoke)
    if not smoke:
        assert sum(row['observation']['initialized'] for row in report['retained_fs_observations']) == 16
        assert report['umask_totals']['actual_syscalls'] == 184
        assert report['umask_totals']['umask_calls'] == 104


def retained_process(args, output, journal, environment):
    command_line = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
                    "--retained", "--build-report", str(args.build_report),
                    "--execution-clock", str(output / "execution-clock.json"),
                    "--qemu", str(args.qemu), "--qemu-binary", str(args.qemu_binary),
                    "--output", str(output / "retained"), "--suite", "all"]
    if args.smoke:
        command_line.append("--smoke")
    assert type(environment) is dict and Path(environment["TMPDIR"]).is_dir()
    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(command_line, cwd=ROOT, env=environment,
                                   capture_output=True, timeout=14400)
        stdout, stderr, code = completed.stdout, completed.stderr, completed.returncode
    except subprocess.TimeoutExpired as error:
        stdout, stderr, code, timed_out = error.stdout or b"", error.stderr or b"", None, True
    streams = {}
    for name, data in (("stdout", stdout), ("stderr", stderr)):
        path = output / ("retained-runner." + name)
        path.write_bytes(data)
        streams[name] = identity(path)
    row = dict(command=command_line, cwd=str(ROOT), environment=environment, timeout_seconds=14400,
               elapsed_seconds=time.monotonic() - started, exit_code=code, timed_out=timed_out, **streams)
    journal.append(row)
    save(output / "retained-runner.json", row)
    assert code == 0 and not timed_out and not stderr.strip(), "runtime109 retained campaign failed"
    answer = json_loads(stdout)
    assert answer["schema"] == SCHEMA and answer["status"] == "PASS"
    return output / "retained" / "report.json"


def campaign_entry(output, case, args, view, frozen, *, control=False):
    result = UMASK.run_case(output, case, args, view, frozen, control=control)
    expected = "DETECTED" if control else "PASS"
    assert result["status"] == expected
    row = dict(case=case, status=expected, case_report=identity(output / "report.json"),
        runtime_image=view["executable"]["image"], build_report=view["source_report"],
        qemu=identity(args.qemu), observations=result["observations"])
    if not control:
        row.update(configuration_observation=configuration_observation(case, result, view),
            paging_configuration_observation=paging_configuration_observation(case, result, view),
            memory_commit_observation=early.memory_commit_observation(case, result, view),
            user_entry_observation=early.user_entry_observation(case, result, view))
    return row


def umask_replay(entry, view, output, frozen, *, control=False):
    """Replay exact complete original oracles on unmodified fresh guest dumps."""
    receipt = entry["case_report"]
    assert identity(receipt["path"]) == receipt
    original = Path(receipt["path"]).parent
    result = json_loads(Path(receipt["path"]).read_bytes())
    case = entry["case"]
    assert case in (early.unconnected_cases() if control else UMASK.cases())
    assert result["case"] == case and result["status"] == ("DETECTED" if control else "PASS")
    assert result["runtime_image"] == entry["runtime_image"] == view["executable"]["image"]
    assert entry["build_report"] == view["source_report"]
    if control:
        assert view["schema"] == provider.predecessor.SCHEMA and view["native_linked_object_count"] == 105
    else:
        assert view["schema"] == provider.SCHEMA and view["native_linked_object_count"] == 109
    for row in result["machine"]["dumps"].values():
        assert identity(row["file"]["path"]) == row["file"]
    verify_umask_machine(dict(entry, suite="unconnected" if control else "umask"), result, view)
    fixture, program = result["fixture"], result["program"]
    assert fixture["program"] == program
    assert program["frozen_monotonic_ns"] == frozen < program["created_monotonic_ns"]
    assert program["plan"] == early.umask_oracle.plan(case["variant"],case["prefix"])
    assert identity(program["path"]) == dict(path=program["path"], bytes=program["bytes"], sha256=program["sha256"])
    assert json_loads((Path(program["path"]).parent / "program.json").read_bytes()) == program
    for name in ("source", "object", "linked", "syscall_plan"):
        assert identity(program[name]["path"]) == program[name]
    assert Path(program["syscall_plan"]["path"]).read_bytes() == support.syscall_plan_bytes(program["plan"])
    disk = Path(fixture["image"]).read_bytes()
    assert result["disk_unchanged"] is True
    assert sha(disk) == result["disk_before_sha256"] == result["disk_after_sha256"]
    assert len(disk) == result["backing_disk_bytes_compared"]
    for row in fixture["files"].values():
        content = Path(row["payload_path"]).read_bytes()
        assert len(content) == row["size"] and sha(content) == row["sha256"]
    module = None
    if result.get("module"):
        assert identity(result["module"]["path"]) == result["module"]
        module = Path(result["module"]["path"])
    assert bool(module) == bool(case["module_bytes"])
    output.mkdir(parents=True, exist_ok=False)
    for name in ("debug.log", "hardware.log"):
        (output / name).write_bytes((original / name).read_bytes())
    observed = UMASK.observe(output, view, fixture, result["machine"], module, control=control)
    assert canonical_json(observed) == canonical_json(result["observations"]) == canonical_json(entry["observations"])
    if not control:
        callbacks = (("configuration_observation", configuration_observation),
            ("paging_configuration_observation", paging_configuration_observation),
            ("memory_commit_observation", early.memory_commit_observation),
            ("user_entry_observation", early.user_entry_observation))
        for field, callback in callbacks:
            assert canonical_json(callback(case, result, view)) == canonical_json(entry[field])
    assert identity(receipt["path"]) == receipt
    return dict(case=case, status=result["status"], observations=observed,
        complete_original_oracle_replayed=True, source_report=view["source_report"],
        actual_runtime_image=view["executable"]["image"], new_guest_executions=0)


def retained_summary(recorded, receipt):
    return dict(schema=recorded["schema"], report=receipt, runtime_image=recorded["runtime_image"],
        build_report=recorded["build_report"], complete_24_case_matrix=recorded["counts"]["complete_24_case_matrix"],
        new_guest_executions=recorded["new_guest_executions"], counts=recorded["counts"])


def retained_fs_observations(recorded, view):
    rows=[]
    for entry in recorded['results']:
        receipt=entry['case_report']; assert identity(receipt['path'])==receipt
        result=json_loads(Path(receipt['path']).read_bytes())
        assert result['runtime_image']==view['executable']['image']
        observed=UMASK.retained_fs_observation(entry['case'],result,view)
        assert identity(receipt['path'])==receipt
        rows.append(dict(suite=entry['suite'],case=entry['case'],case_report=receipt,observation=observed))
    return rows


def prefix_transition_observation(results, smoke):
    if smoke:
        return dict(status='DEVELOPMENT_ONLY',complete_prefix_matrix=False,observed_prefixes=0,
                    one_live_timeline_claimed=False)
    actual={row['case']['name']:row for row in results}
    prefixes=[actual[f'pc-a-prefix-{i:02d}'] for i in range(1,16)]+[actual['pc-a']]
    expected=early.umask_oracle.fs_sequence(early.umask_oracle.plan('a'))
    previous=early.umask_oracle.initial_fs();states=[]
    for index,(row,wanted) in enumerate(zip(prefixes,expected,strict=True),1):
        assert row['case']['prefix']==index and row['case']['variant']=='a' and row['case']['board']=='pc'
        observed=row['observations']['complete_private_state']
        raw=bytes.fromhex(observed['complete_private_bytes_hex'])
        assert raw==wanted['after']
        if not wanted['selected']:assert raw==previous
        states.append(dict(prefix=index,case_report=row['case_report'],
            kernel_dump=observed['actual_kernel_dump'],private_state_sha256=sha(raw),
            mask=observed['observed_mask'],revision=observed['observed_revision'],
            legacy_preservation_checked=not wanted['selected']))
        previous=raw
    return dict(status='PASS',complete_prefix_matrix=True,observed_prefixes=16,
                fresh_boot_per_prefix=True,one_live_timeline_claimed=False,
                direct_final_owner_and_adapter_bytes_compared=True,
                revision_predicted_from_stimulus=True,states=states)


def campaign_replay_cases(report, view, baseline, output):
    campaign_journal_binding(report)
    saved, receipt = load_execution(report["retained_execution"]["report"]["path"], view)
    assert retained_summary(saved, receipt) == report["retained_execution"]
    assert saved["development_filtered"] == report["development_filtered"]
    assert saved["all_inputs_frozen_monotonic_ns"] > report["all_inputs_frozen_monotonic_ns"]
    rows = [replay_case(row, view, output / "retained" / row["suite"] / row["case"]["name"])
            for row in saved["results"]]
    counts = totals(rows, complete=not report["development_filtered"])
    assert counts == saved["counts"] and counts["boots"] == report["retained_case_count"]
    fs=retained_fs_observations(saved,view)
    assert fs==report['retained_fs_observations']
    umask = [umask_replay(row, view, output / "umask" / row["case"]["name"],
             report["all_inputs_frozen_monotonic_ns"]) for row in report["umask_results"]]
    controls = [umask_replay(row, baseline, output / "controls" / row["case"]["name"],
                report["all_inputs_frozen_monotonic_ns"], control=True) for row in report["unconnected_controls"]]
    return dict(status="PASS", retained=rows, retained_counts=counts, umask=umask,
        retained_fs_observations=fs,prefix_transition_observation=prefix_transition_observation(
            report['umask_results'],report['development_filtered']),
        unconnected_controls=controls, retained_cases=len(rows), umask_cases=len(umask),
        negative_controls=len(controls), new_guest_executions=0, new_native_subject_calls=0,
        new_hia_compiler_invocations=0, original_observers_unchanged=True, full_linux_acceptance="HOLD")


def campaign_run(args):
    source = source_binding()
    untouched = campaign_functions()
    view, baseline, clock = provider.freeze_execution_bindings(args.build_report)
    output = campaign_safe_output(args.output, view, baseline)
    output.mkdir(parents=True, exist_ok=False)
    clock_path = output / "execution-clock.json"
    save(clock_path, clock)
    view, baseline = provider.clock_views(clock_path, view, baseline, live=True)
    report = initial_receipt(output, view, source)
    report.update(schema=CAMPAIGN_SCHEMA, development_filtered=args.smoke,
        umask_results=[], unconnected_controls=[], bounded_singleton_umask_qualified=False,
        unconnected_report=baseline["source_report"], unconnected_image=baseline["executable"]["image"],
        retained_case_count=0, retained_processes=[], execution_clock=identity(clock_path),
        current_execution_clock_bound=True, historical_timestamps_compared_across_clock_domains=False)
    def persist():
        save(output / "report.json", report)
    try:
        save(output / "provider-view.json", view)
        save(output / "unconnected-provider-view.json", baseline)
        report.update(provider_view=identity(output / "provider-view.json"),
            unconnected_provider_view=identity(output / "unconnected-provider-view.json"))
        (output / "source-runtime-report.json").write_bytes(Path(args.build_report).read_bytes())
        prepare_snapshot(output, report, args)
        libraries = {name: os.environ[name] for name in ("LD_LIBRARY_PATH",) if os.environ.get(name)}
        environment = retained_child_environment(output, report["tools"], libraries)
        Path(environment["TMPDIR"]).mkdir(exist_ok=False)
        report.update(retained_library_environment=libraries, retained_child_environment=environment)
        restoration = args.qemu_restoration or args.qemu.parent.parent
        qualified = UMASK.qemu_readback(restoration, output, "qualified-qemu-before", report["commands"])
        assert qualified["qemu"] == report["tools"]["qemu"]
        assert qualified["qemu_binary"] == report["tools"]["qemu_binary"]
        report["qemu_restoration_report"] = identity(restoration / "report.json")
        report["qemu_closure_before"] = qualified
        completed = provider.require_live_execution(view)
        assert provider.require_live_execution(baseline) == completed
        frozen = time.monotonic_ns()
        assert frozen > completed
        report["all_inputs_frozen_monotonic_ns"] = frozen
        persist()
        retained_path = retained_process(args, output, report["retained_processes"], environment)
        recorded, receipt = load_execution(retained_path, view)
        report["retained_execution"] = retained_summary(recorded, receipt)
        report["retained_case_count"] = len(recorded["results"])
        report['retained_fs_observations'] = retained_fs_observations(recorded, view)
        report["new_guest_executions"] = recorded["new_guest_executions"]
        persist()
        positives, controls = selected_cases(args.smoke)
        (output / "umask").mkdir()
        (output / "controls").mkdir()
        for case in positives:
            report["umask_results"].append(campaign_entry(output / "umask" / case["name"], case, args, view, frozen))
            report["new_guest_executions"] += 1
            persist()
        for case in controls:
            report["unconnected_controls"].append(campaign_entry(output / "controls" / case["name"],
                case, args, baseline, frozen, control=True))
            report["new_guest_executions"] += 1
            persist()
        assert provider.execution_views(args.build_report, clock_path, live=True) == (view, baseline)
        assert identity(baseline["source_report"]["path"]) == baseline["source_report"]
        report["qemu_closure_after"] = UMASK.qemu_readback(restoration, output, "qualified-qemu-after", report["commands"])
        assert report["qemu_closure_after"] == qualified
        assert campaign_functions() == untouched
        check_snapshot(report)
        report["new_provider_preflight_and_final_readback"] = True
        observations = [row["observations"] for row in report["umask_results"]]
        report["umask_totals"] = {name: sum(row[name] for row in observations) for name in UMASK_TOTAL_FIELDS}
        report['prefix_transition_observation'] = prefix_transition_observation(report['umask_results'], args.smoke)
        report.update(status="PASS", runtime_qualified=not args.smoke,
            bounded_singleton_umask_qualified=not args.smoke, complete_production_matrix_qualified=not args.smoke,
            positive_and_retained_boots=report["retained_case_count"] + len(report["umask_results"]),
            separate_original_bridge_controls=len(report["unconnected_controls"]),
            qualified_scope="development only" if args.smoke else "runtime109 retained24, full umask4, fresh prefix15, separate runtime105 controls2")
        campaign_claims(report)
        deny_subject_execution()
        replay = campaign_replay_cases(report, view, baseline, output / "semantic-replay")
        save(output / "semantic-replay.json", replay)
        report["semantic_replay"] = identity(output / "semantic-replay.json")
        check_snapshot(report)
        assert campaign_functions() == untouched
        report["all_captured_cases_semantically_replayed"] = True
        report["artifact_manifest"] = freeze_artifacts(output)
        campaign_claims(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), runtime_qualified=False,
                      bounded_singleton_umask_qualified=False, complete_production_matrix_qualified=False)
        raise
    finally:
        persist()
    return report


def load_campaign(path, view, baseline):
    path = path.resolve()
    before = identity(path)
    report = json_loads(path.read_bytes())
    campaign_claims(report)
    assert Path(report["output"]).resolve() == path.parent
    assert report["build_report"] == view["source_report"]
    assert report["runtime_image"] == view["executable"]["image"]
    assert report["unconnected_report"] == baseline["source_report"]
    assert report["unconnected_image"] == baseline["executable"]["image"]
    assert report["execution_clock"] == view["execution_clock"]["receipt"] == baseline["execution_clock"]["receipt"]
    assert report["execution_clock"]["path"] == str(path.parent / "execution-clock.json")
    assert report["current_execution_clock_bound"] is True
    assert report["historical_timestamps_compared_across_clock_domains"] is False
    frozen = report["all_inputs_frozen_monotonic_ns"]
    assert type(frozen) is int and frozen > provider.execution_freeze(view) == provider.execution_freeze(baseline)
    assert report["new_provider_preflight_and_final_readback"] is True
    assert report["all_captured_cases_semantically_replayed"] is True
    for key, wanted in (("provider_view", view), ("unconnected_provider_view", baseline)):
        assert identity(report[key]["path"]) == report[key]
        assert json_loads(Path(report[key]["path"]).read_bytes()) == wanted
    assert (path.parent / "source-runtime-report.json").read_bytes() == Path(view["source_report"]["path"]).read_bytes()
    assert identity(report["semantic_replay"]["path"]) == report["semantic_replay"]
    assert identity(report["qemu_restoration_report"]["path"]) == report["qemu_restoration_report"]
    assert report["qemu_closure_before"] == report["qemu_closure_after"]
    for key, directory in (("umask_results", "umask"), ("unconnected_controls", "controls")):
        for row in report[key]:
            assert Path(row["case_report"]["path"]) == path.parent / directory / row["case"]["name"] / "report.json"
            assert row["qemu"] == report["tools"]["qemu"]
    assert Path(report["retained_execution"]["report"]["path"]) == path.parent / "retained" / "report.json"
    check_snapshot(report)
    verify_artifacts(report)
    assert identity(path) == before
    return report, before


def campaign_aggregate(args):
    clock_path = args.execution[0].resolve().parent / "execution-clock.json"
    view, baseline = provider.execution_views(args.build_report, clock_path, live=False)
    report, receipt = load_campaign(args.execution[0], view, baseline)
    assert report["development_filtered"] is False, "a development smoke is not qualification"
    output = campaign_safe_output(args.output, view, baseline, report, {"source_report": receipt})
    output.mkdir(parents=True, exist_ok=False)
    untouched = campaign_functions()
    result = dict(schema=CAMPAIGN_AGGREGATE_SCHEMA, status="FAIL", output=str(output),
        execution=receipt, build_report=view["source_report"], runtime_image=view["executable"]["image"],
        native_linked_object_count=109, unconnected_report=baseline["source_report"],
        unconnected_image=baseline["executable"]["image"], execution_clock=report["execution_clock"],
        saved_execution_clock_reused=True, new_guest_executions=0,
        new_native_subject_calls=0, new_hia_compiler_invocations=0,
        complete_production_matrix_qualified=False, runtime_qualified=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    try:
        commands = []
        qualified = UMASK.qemu_readback(Path(report["qemu_restoration_report"]["path"]).parent,
                                       output, "qualified-qemu-readback", commands)
        assert qualified == report["qemu_closure_before"]
        assert identity(args.execution[0]) == receipt
        deny_subject_execution()
        replay = campaign_replay_cases(report, view, baseline, output / "semantic-replay")
        assert replay["retained_cases"] == 24 and replay["umask_cases"] == 19 and replay["negative_controls"] == 2
        assert campaign_functions() == untouched
        check_snapshot(report)
        verify_artifacts(report)
        campaign_claims(report)
        save(output / "semantic-replay.json", replay)
        result.update(status="PASS", runtime_qualified=True, complete_production_matrix_qualified=True,
            bounded_singleton_umask_qualified=True, retained_cases=24, umask_cases=19, negative_controls=2,
            positive_and_retained_boots=43, recorded_guest_executions=45, semantic_replay=identity(output / "semantic-replay.json"),
            original_observer_functions_unchanged=True, every_captured_case_semantically_replayed=True,
            qualified_qemu_readback_commands=commands, artifact_manifest=freeze_artifacts(output))
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), runtime_qualified=False,
                      complete_production_matrix_qualified=False)
        raise
    finally:
        save(output / "report.json", result)
    return result


def campaign_main():
    parser = argparse.ArgumentParser(description="Qualify actual runtime109: retained24 + full umask4 + fresh prefix15 + original105 controls2")
    for name in ("build-report", "qemu", "qemu-binary", "qemu-restoration", "output", "replay"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--aggregate", action="store_true")
    parser.add_argument("--execution", type=Path, action="append", default=[])
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--check-sources", action="store_true")
    args = parser.parse_args()
    if args.check_sources:
        assert not any((args.build_report, args.qemu, args.qemu_binary, args.qemu_restoration,
                        args.output, args.replay, args.aggregate, args.execution, args.smoke))
        print(json.dumps(source_binding(), sort_keys=True))
        return
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    args.execution = [path.resolve() for path in args.execution]
    assert args.build_report and args.output
    if args.replay:
        assert not args.aggregate and not args.execution
        args.aggregate = True
        args.execution = [args.replay]
    if args.aggregate:
        assert len(args.execution) == len(set(args.execution)) == 1
        assert not any((args.qemu, args.qemu_binary, args.qemu_restoration, args.smoke))
        result = campaign_aggregate(args)
    else:
        assert args.qemu and args.qemu_binary and not args.execution
        result = campaign_run(args)
    print(json.dumps({name: result[name] for name in (
        "schema", "status", "runtime_qualified", "complete_production_matrix_qualified",
        "new_guest_executions", "full_linux_acceptance")}, sort_keys=True))


def main():
    if "--retained" in sys.argv:
        assert sys.argv.count("--retained") == 1
        sys.argv.remove("--retained")
        retained_main()
    else:
        campaign_main()


if __name__ == "__main__":
    main()
