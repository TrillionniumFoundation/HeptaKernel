#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back saved physical-claim guests without executing new guests."""
from __future__ import annotations
import argparse, copy, gzip, json, sys, types
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Physical claim evidence replay requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tests"),str(ROOT/"tools")]
import test_guest_disk_init_workspace_claim as guest
import test_disk_init_workspace_claim as host
identity, sha = guest.identity, guest.sha


def command_binding(row, built, qemu):
    case, machine = row["case"],row["machine"]
    argv = machine["command"]
    assert all(type(value) is str for value in argv)
    assert argv[0] == qemu["wrapper"]["path"]
    def one(flag):
        assert argv.count(flag) == 1
        at = argv.index(flag)
        assert at+1 < len(argv)
        return argv[at+1]
    assert row["runtime_image"] == built["executable"]["image"]
    generation = case["initial_generation"]
    assert type(generation) is int and generation in (0,1,1<<32)
    selected = built["executable"]["image"]
    if generation:
        raw = Path(selected["path"]).read_bytes()
        encoded,binding = guest.input_image_bytes(raw,built,generation)
        selected = row["executed_image"]
        assert identity(selected["path"]) == selected
        assert Path(selected["path"]).read_bytes() == encoded
        assert row["initial_image_binding"] == dict(binding,image=selected)
    else:
        assert "initial_image_binding" not in row
    assert one("-kernel") == selected["path"]
    assert machine["image"] == row["executed_image"] == selected
    assert one("-machine") == case["board"]
    assert one("-m") == str(case["ram_mib"])+"M"
    assert one("-cpu") == "qemu64" and one("-smp") == "1" and one("-accel") == "tcg"
    assert argv.count("-S") == 1
    loaders = [argv[i+1] for i,value in enumerate(argv[:-1])
        if value == "-device" and argv[i+1].startswith("loader,")]
    expected = ["loader,file="+row["seed"]["path"]+",addr=0x61f000,force-raw=on"]
    assert loaders == expected
    assert machine["preboot_seed"] == row["seed"]
    assert machine["initial_generation"] == generation
    assert machine["readonly_media"] is True
    assert machine["observed_before_first_guest_instruction"] is True
    assert type(machine["returncode"]) is int and machine["returncode"] == 0
    assert machine["cpu_registers_snapshot"]["path"].endswith("/cpu-registers.txt")
    return dict(unique_kernel_bound=True,exact_emulator_bound=True,exact_preboot_loaders_bound=True)


def read_only_observer(case_output):
    def existing_json(path, value):
        path = Path(path).resolve()
        assert path.parent == case_output.resolve()
        assert path.name in ("expected-calls.json","observations.json")
        assert json.loads(path.read_bytes()) == json.loads(json.dumps(value))
    original = guest.support.observe
    scope = dict(original.__globals__)
    scope["write_json"] = existing_json
    pure = types.FunctionType(original.__code__,scope,original.__name__,
        original.__defaults__,original.__closure__)
    proxy = types.SimpleNamespace(**vars(guest.support))
    proxy.observe = pure
    scope = dict(guest.observe_case.__globals__)
    scope["support"] = proxy
    return types.FunctionType(guest.observe_case.__code__,scope,guest.observe_case.__name__,
        guest.observe_case.__defaults__,guest.observe_case.__closure__)


def qmp_binding(output,machine,built):
    events = [json.loads(line) for line in (output/"qmp.jsonl").read_text().splitlines()]
    times = [event["monotonic_ns"] for event in events]
    assert all(type(t) is int for t in times) and times == sorted(times)
    requests = [event["value"] for event in events if event["kind"] == "request"]
    ids = [row["id"] for row in requests]
    assert ids == list(range(1,len(ids)+1))
    answers = [event["value"] for event in events if event["kind"] == "response"
        and "id" in event["value"]]
    assert [a["id"] for a in answers] == ids
    assert all("return" in a and "error" not in a for a in answers)
    allowed = {"qmp_capabilities","query-status","human-monitor-command","cont","stop","quit"}
    assert all(row["execute"] in allowed for row in requests)
    assert requests[-1]["execute"] == "quit"
    assert any(row["execute"] == "stop" for row in requests)
    for row in requests:
        if row["execute"] != "human-monitor-command":
            continue
        cmd = row["arguments"]["command-line"]
        assert (cmd in ("info registers","info pic") or
            guest.re.fullmatch(r"xp /[0-9]+gx 0x[0-9a-f]+",cmd) or
            guest.re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"]+"',cmd)),cmd
    first = next(i for i,row in enumerate(requests) if row["execute"] == "cont")
    before = requests[:first]
    assert [r["execute"] for r in before] == ["qmp_capabilities","query-status",
        "human-monitor-command","human-monitor-command","human-monitor-command"]
    symbols = built["physical_binding"]["symbols"]
    spans = [(guest.LOW,guest.HIGH-guest.LOW,"poweron-workspace.bin"),
        (symbols["workspace_claim_control"],24640,"poweron-control.bin"),
        (symbols["pmm_metadata"],61504,"poweron-pmm.bin")]
    expected = [f'pmemsave 0x{address:x} {size} "{output/name}"' for address,size,name in spans]
    assert [r["arguments"]["command-line"] for r in before[2:]] == expected
    assert answers[1]["return"]["running"] is False
    snapshot = Path(machine["cpu_registers_snapshot"]["path"])
    assert identity(snapshot) == machine["cpu_registers_snapshot"]
    assert guest.cpu_registers(snapshot.read_bytes().decode()) == machine["cpu"]
    return dict(requests=len(requests),responses=len(answers),preinstruction_dumps=3,
        complete_saved_cpu_snapshot_parsed=True,only_read_stop_resume_quit_commands=True)


def negative_controls(row,built,qemu):
    cases = []
    def check(name,alter):
        changed = copy.deepcopy(row)
        alter(changed)
        try:
            command_binding(changed,built,qemu)
        except (AssertionError,KeyError,ValueError,FileNotFoundError):
            cases.append(dict(name=name,status="REFUSED"))
        else:
            raise AssertionError("unbound evidence admitted: "+name)
    check("wrong-kernel",lambda r:r["machine"]["command"].__setitem__(
        r["machine"]["command"].index("-kernel")+1,"/wrong/kernel.elf"))
    check("duplicate-kernel",lambda r:r["machine"]["command"].extend(
        ["-kernel",built["executable"]["image"]["path"]]))
    check("wrong-qemu",lambda r:r["machine"]["command"].__setitem__(0,"/wrong/qemu"))
    check("missing-paused-start",lambda r:r["machine"]["command"].remove("-S"))
    check("unexpected-loader",lambda r:r["machine"]["command"].extend(
        ["-device","loader,addr=0x620000,data=1,data-len=1"]))
    check("boolean-generation",lambda r:r["case"].__setitem__("initial_generation",True))
    check("wrong-runtime-digest",lambda r:r["runtime_image"].__setitem__("sha256","0"*64))
    return cases


def replay(guest_report):
    source = Path(guest_report).resolve()
    receipt_identity = identity(source)
    report = json.loads(source.read_bytes())
    assert report["schema"] == guest.GUEST_SCHEMA and report["status"] == "PASS"
    root = Path(report["output"])
    assert source == root/"report.json"
    counts = {"guest_boots":8,"completed_claim_calls":8,
        "successful_physical_zero_and_retain":4,"preseeded_generation_refusals":4,
        "total_payload_bytes_compared":8*1048576,"total_guard_bytes_compared":8*8192,
        "total_control_bytes_compared":8*24640,"completed_user_syscalls":308,
        "production_boots":4,"initialized_data_refusal_boots":4,
        "production_runtime_images":1,"negative_initialized_data_variants":2}
    for key,wanted in counts.items():
        assert type(report[key]) is int and report[key] == wanted,(key,report[key])
    assert report["runtime_qualified"] is False and report["default_profile_changed"] is False
    assert report["activation_called"] is False and report["exclusive_task_lease_granted"] is False
    assert report["single_runtime_image"] is False and report["compiled_machine_code_unique"] is True
    assert report["full_linux_acceptance"] == "HOLD"
    assert type(report["live_guest_memory_writes_by_observer"]) is int
    assert report["live_guest_memory_writes_by_observer"] == 0
    assert identity(report["runtime_report"]["path"]) == report["runtime_report"]
    built = guest.runtime.verify(json.loads(Path(report["runtime_report"]["path"]).read_bytes()))
    assert report["runtime_image"] == built["executable"]["image"]
    assert report["runner_derivation"] == guest.runner_binding()
    qemu = guest.check_qemu(report["qemu"]["wrapper"]["path"],report["qemu"]["binary"]["path"])
    assert qemu == report["qemu"]
    paths = {str(p.relative_to(ROOT)):identity(p) for p in guest.source_paths(built)}
    assert paths == report["source_inputs"]
    for name,row in paths.items():
        raw = (root/"inputs"/name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
    assert report["model_sources"] == guest.ram.verify_source_files(ROOT)
    for row in report["fixture_tools"].values():
        assert identity(row["path"]) == row
    assert guest.runtime.claim.ram.output_files(root) == report["output_files"]
    assert len(report["results"]) == 8
    observed = []
    for row in report["results"]:
        case = row["case"];output = root/case["name"]
        assert output.resolve().parent == root and row["status"] == "PASS"
        assert json.loads((output/"report.json").read_bytes()) == row
        machine = row["machine"]
        assert json.loads((output/"machine.json").read_bytes()) == machine
        launch = json.loads((output/"launch.json").read_bytes())
        assert launch["dumps"] == {}
        for key,value in launch.items():
            if key != "dumps":
                assert machine[key] == value
        command = command_binding(row,built,qemu)
        monitor = qmp_binding(output,machine,built)
        assert identity(row["seed"]["path"]) == row["seed"]
        assert Path(row["seed"]["path"]).read_bytes() == guest.seed_bytes()
        disk = Path(row["fixture"]["image"]).read_bytes()
        assert sha(disk) == row["disk_before_sha256"]
        assert len(disk) == row["complete_backing_disk_bytes_compared"]
        result = read_only_observer(output)(output,built,row["fixture"],machine,case)
        assert json.loads(json.dumps(result)) == row["observations"]
        observed.append(dict(case=case,command=command,QMP=monitor,
            complete_observation_equal=True,kind=result["kind"]))
    expected = {(board,ram,generation) for board in ("pc","q35")
        for ram,generation in ((32,0),(64,0),(64,1),(64,1<<32))}
    actual = {(r["case"]["board"],r["case"]["ram_mib"],r["case"]["initial_generation"])
        for r in report["results"]}
    assert actual == expected and len(actual) == 8
    refused = negative_controls(report["results"][0],built,qemu)
    assert guest.runtime.claim.ram.output_files(root) == report["output_files"]
    assert identity(source) == receipt_identity
    return dict(schema="heptakernel.disk-init-workspace-claim-saved-replay.v1",status="PASS",
        source_report=receipt_identity,read_only_saved_evidence=True,
        new_native_subject_entries=0,new_guest_boots=0,source_inputs=len(paths),
        complete_output_files=len(report["output_files"]),counts=counts,results=observed,
        metadata_refusal_controls=refused,all_saved_observations_recomputed=True,
        replayer=identity(__file__),observer=identity(guest.__file__),
        runtime_qualified=False,full_linux_acceptance="HOLD")


def replay_host(host_report):
    path = Path(host_report).resolve();report = json.loads(path.read_bytes())
    assert report["schema"] == "heptakernel.disk-init-workspace-claim-host.v1"
    assert report["status"] == "PASS"
    expected_counts = {"ordinary_four_object_calls":143,"protected_four_object_calls":4,
        "four_object_native_entries":147,"normally_returned_four_object_calls":145,
        "terminated_zeroing_calls":2,"substituted_provider_native_entries":6,
        "total_native_entries":153,"guest_executions":0}
    for key,wanted in expected_counts.items():
        assert type(report[key]) is int and report[key] == wanted
    root = path.parent
    assert identity(report["native_report"]["path"]) == report["native_report"]
    built = host.native.verify(json.loads(Path(report["native_report"]["path"]).read_bytes()))
    sources = set(host.native.source_paths()) | {Path(host.__file__).resolve(),
        Path(host.ram.__file__).resolve(),Path(host.ram.boot_model.__file__).resolve()}
    actual = {str(p.relative_to(ROOT)):identity(p) for p in sorted(sources)}
    assert actual == report["source_inputs"]
    for name,row in actual.items():
        raw = (root/"inputs"/name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
    assert report["model_inputs"] == host.ram.verify_source_files(ROOT)
    assert identity(report["trace"]["path"]) == report["trace"]
    trace = gzip.open(report["trace"]["path"],"rt")
    seen,uncompressed,statuses = [],0,{}
    def next_row(label):
        nonlocal uncompressed
        line = trace.readline()
        assert line
        uncompressed += len(line)
        row = json.loads(line)
        assert row["label"] == label and label not in seen
        seen.append(label)
        before = tuple(bytes.fromhex(v) for v in row["before"])
        after = tuple(bytes.fromhex(v) for v in row["after"])
        assert tuple(map(len,before)) == tuple(map(len,after)) == host.SIZES
        return row,before,after
    for label,fixture,lengths in host.fixtures():
        row,before,after = next_row(label)
        assert before == fixture and tuple(row["lengths"]) == lengths
        result,wanted = host.predict(before,lengths)
        assert type(row["result"]) is int and row["result"] == result
        assert after == wanted and row["complete_roots_equal"] is True
        assert row["guard_bytes"] == 6*host.GUARD
        statuses[str(result)] = statuses.get(str(result),0)+1
    assert len(seen) == 140 and statuses == report["fixture_statuses"]
    previous = (host.ram.boot_fixture(),bytes(64)+host.pattern(24576,11),host.pattern(1048576,31))
    for label in ("retained/first","retained/reentry","retained/does-not-rezero"):
        if label.endswith("does-not-rezero"):
            changed = bytearray(previous[2]);changed[777] = 0x77
            previous = previous[:2]+(bytes(changed),)
        row,before,after = next_row(label)
        assert before == previous and tuple(row["lengths"]) == host.SIZES
        result,wanted = host.predict(before,host.SIZES)
        assert type(row["result"]) is int and row["result"] == result
        assert after == wanted and row["complete_roots_equal"] is True
        assert row["guard_bytes"] == 6*host.GUARD
        previous = after

    for label in ("shape-no-read","busy-no-read","zero-fault-0","zero-fault-524288"):
        row,before,after = next_row(label)
        initial = [host.ram.boot_fixture(),bytes(64)+host.pattern(24576,11),host.pattern(1048576,31)]
        if label == "busy-no-read":
            control = bytearray(initial[1]);host.put(control,8,1<<32)
            initial[1] = bytes(control)
        assert before == tuple(initial)
        assert row["complete_allocation_guards_unchanged"] is True
        if label.startswith("zero-fault-"):
            at = int(label.rsplit("-",1)[1])
            status,admitted,info = host.ram.predict("admit",(before[0],before[1][64:]))
            assert status == 0 and admitted[0] == before[0]
            control = bytearray(before[1]);control[64:] = admitted[1]
            host.put(control,0,2);host.put(control,16,1);host.put(control,24,0)
            assert after == (before[0],bytes(control),bytes(at)+before[2][at:])
            assert row["signal"] == "SIGSEGV" and row["normally_returned"] is False
            assert row["completely_zeroed_prefix_bytes"] == at
            assert row["retained"] == row["generation"] == 0 and row["phase"] == 2
        else:
            expected = (-22 if label == "shape-no-read" else -16)&host.MASK
            assert after == before and row["result"] == expected
            assert row["normally_returned"] is True and row["inaccessible_roots_not_read"] is True
    for value in (0,1,1<<32,1<<63,host.MASK,0xffffffff00000000):
        row,before,after = next_row("substituted-full-u64-"+str(value))
        boot = bytearray(16384);host.put(boot,0,value)
        assert before == (bytes(boot),bytes(64)+host.pattern(24576,11),host.pattern(1048576,31))
        control = bytearray(before[1])
        for at,v in ((0,4 if value else 3),(16,1),(24,value)):
            host.put(control,at,v)
        if not value:
            for at,v in ((8,1),(32,1048576),(40,0x620000),(48,1048576),(56,1)):
                host.put(control,at,v)
        assert after == (before[0],bytes(control),before[2] if value else bytes(1048576))
        assert type(row["result"]) is int and row["result"] == value
        assert row["original_ram_provider_used"] is False and row["complete_roots_equal"] is True
        assert row["guard_bytes"] == 6*host.GUARD
    assert len(seen) == 153 and trace.readline() == ""
    trace.close()
    assert identity(report["trace"]["path"]) == report["trace"]
    assert json.loads(path.read_bytes()) == report
    return dict(status="PASS",source_report=identity(path),native_report=report["native_report"],
        trace=report["trace"],uncompressed_trace_bytes=uncompressed,
        complete_before_after_root_bytes_compared=153*sum(host.SIZES)*2,
        counts=expected_counts,trace_rows=len(seen),new_native_subject_entries=0,
        new_fault_probe_executions=0,guard_execution_assertions_preserved=True,
        guards_independently_replayed_from_raw_bytes=False,
        execution_kind_separation_preserved=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-report",type=Path,required=True)
    parser.add_argument("--host-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists()
    assert not output.is_relative_to(args.guest_report.resolve().parent)
    assert not output.is_relative_to(args.host_report.resolve().parent)
    result = replay(args.guest_report)
    result["host_trace"] = replay_host(args.host_report)
    output.parent.mkdir(parents=True,exist_ok=True)
    guest.write_json(output,result)
    assert json.loads(output.read_bytes()) == result
    print(json.dumps({k:result[k] for k in ("status","new_native_subject_entries","new_guest_boots",
        "source_inputs","complete_output_files","all_saved_observations_recomputed")}))


if __name__ == "__main__":
    main()
