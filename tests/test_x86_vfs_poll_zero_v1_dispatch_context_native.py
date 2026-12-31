#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New observed continuation of the preserved poll0 production build FAIL.

No recompilation, relinking, old-report change or substituted COMPILED status.
An independent context admission and actual host preflight precede acquisition.
Use the audited outer controller; direct CLI execution is unavailable.
"""
from __future__ import annotations
import copy, gzip, io, json, os, platform, signal, subprocess, sys, time, traceback
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import x86_vfs_poll_zero_v1_dispatch_stack_context as context
import x86_vfs_poll_zero_v1_host_stack_gate as host
base = context.original
C, adapter, transport, audit, processes = base.C, base.adapter, base.transport, base.audit, base.processes
native, elf, ALL_SEALS = base.native, base.elf, base.ALL_SEALS
identity, save, strict, require, sha, exact, event = (
    base.identity, base.save, base.strict, base.require, base.sha, base.exact, base.event)
LinkedLibrary, LoadAttempts = base.LinkedLibrary, base.LoadAttempts
verify_library_receipt = base.verify_library_receipt
expected_events, verify_events = base.expected_events, base.verify_events
increment_counts, damaged_checks = base.increment_counts, base.damaged_checks
runtime_identity, COUNT_KEYS = base.runtime_identity, base.COUNT_KEYS
SCHEMA = "heptakernel.x86-vfs-poll-zero-dispatch-context-native.v1"
ENTRY = base.ENTRY
SIGNALS = (signal.SIGINT, signal.SIGTERM)
REQUIRED = {"candidate": 90640, "original": 89824}
BOUNDARY = None
CONFIG = None
SUPPORT_NAMES = (
    "tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py",
    "tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py",
    "docs/native-x86-vfs-poll-zero-dispatch-context-v1.md",
    "tools/run_x86_vfs_poll_zero_dispatch_context_file_gates_v1.py",
    "tests/x86_vfs_poll_zero_v1_host_stack_gate.py",
    "tests/test_x86_vfs_poll_zero_v1_host_stack_gate.py",
    "docs/native-x86-vfs-poll-zero-host-stack-gate-v1.md",
    "tests/test_x86_vfs_poll_zero_v1_dispatch_context_native.py",
    "tests/test_x86_vfs_poll_zero_v1_dispatch_context_contract.py",
    "docs/native-x86-vfs-poll-zero-dispatch-context-continuation-v1.md",
    "tools/run_x86_vfs_poll_zero_dispatch_context_native_v1.py")
def configure(boundary, *, source_manifest, controller, host_preflight=None):
    global BOUNDARY, CONFIG
    require(BOUNDARY is None and boundary.active is True, "One active startup boundary required")
    require(Path(controller).resolve() == ROOT / SUPPORT_NAMES[-1], "Wrong continuation controller")
    BOUNDARY = boundary
    CONFIG = {"source_manifest": str(Path(source_manifest).resolve()),
              "controller": str(Path(controller).resolve()),
              "host_preflight": None if host_preflight is None else str(Path(host_preflight).resolve())}
def need_boundary():
    require(BOUNDARY is not None and BOUNDARY.active is True and CONFIG is not None,
            "Use the audited continuation controller")

def source_paths():
    return sorted(set(base.source_paths()) | {ROOT / name for name in SUPPORT_NAMES})
def inputs():
    rows = {}
    for path in source_paths():
        path = path.resolve()
        if path.is_relative_to(context.FROZEN_ROOT):
            name = "frozen/" + str(path.relative_to(context.FROZEN_ROOT))
        else:
            require(path.is_relative_to(ROOT), "Support dependency escaped its root")
            name = "support/" + str(path.relative_to(ROOT))
        rows[name] = context.bound_read(path)[1]
    return rows
def snapshot(output, frozen):
    for name, row in frozen.items():
        raw, actual = context.bound_read(Path(row["path"]))
        require(exact(actual, row), "Source changed before snapshot")
        path = output / "source-inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream: stream.write(raw)
        path.chmod(row["mode"])
def verify_sources(output, frozen):
    require(exact(frozen, inputs()), "Continuation source closure changed")
    for name, row in frozen.items():
        raw, actual = context.bound_read(Path(row["path"]))
        saved, observed = context.bound_read(output / "source-inputs" / name)
        require(raw == saved and observed["mode"] == actual["mode"] == row["mode"],
                "Snapshot bytes/mode changed: " + name)
def artifacts(output):
    return base.artifacts(output)
def verify_build(path):
    """Return unchanged FAIL metadata after independent context admission."""
    failed = context.verify_admission(Path(path).resolve())
    require(failed["status"] == "FAIL" and failed["error"] == "ValueError('Stack policy exceeded')",
            "Original stack-policy failure must remain explicit")
    return failed
def verify_host_preflight(path):
    require(path is not None, "Independent actual host preflight required")
    result = host.verify_preflight(Path(path).resolve())
    require(type(result) is dict and result["status"] == "HOST_GATE_PREFLIGHT_PASS",
            "Separate actual host preflight did not pass")
    return result
def saved_target_address(receipt, metadata):
    parsed = elf(Path(metadata["file"]["path"]).read_bytes())
    value = receipt["text_base"] + parsed["symbols"][ENTRY]["value"] - parsed["sections"][".text"]["address"]
    require(type(value) is int and 0 < value < 1 << 63, "Saved exact export address invalid")
    return value
def full_spans(before, library_receipts):
    result = []
    require(len(before["roots"]) == 3, "Three complete original owners required")
    for row in before["roots"]:
        description = row["description"]
        low, size = description["base"], description["bytes"]
        require(type(low) is int and type(size) is int and low > 0 and size > 0,
                "Actual complete owner interval missing")
        result.append([low, low + size])
    for name in ("candidate", "original"):
        row = library_receipts[name]
        result.append([row["text_base"], row["text_base"] + row["binding"]["text_bytes"]])
    return result
def verify_host_row(saved, row, library_receipts, libraries):
    variant = row["spec"]["variant"]
    require(type(saved) is dict and set(saved) == {"index", "variant", "receipt"} and
            exact(saved["index"], row["index"]) and saved["variant"] == variant,
            "Host gate row identity differs")
    value = host.verify_saved(saved["receipt"],
        target_address=saved_target_address(library_receipts[variant], libraries[variant]),
        argv=row["hia"]["argv"], owner_spans=full_spans(row["hia"]["before"], library_receipts),
        required_bytes=REQUIRED[variant])
    require(exact(value["value"], row["hia"]["value"]), "Host return and HIA observation differ")
    return value

GATE_COUNT_KEYS = ("gate_api_attempts", "machine_gate_attempts", "machine_gate_returns",
                   "unknown_target_entries", "unknown_target_returns")
def gate_facts(receipt):
    names = ("gate_attempted", "gate_returned", "target_entered", "target_returned")
    if type(receipt) is not dict: return {name: None for name in names}
    return {name: receipt.get(name) if type(receipt.get(name)) is bool else None for name in names}
def add_gate_facts(counts, facts):
    counts["machine_gate_attempts"] += int(facts["gate_attempted"] is True)
    counts["machine_gate_returns"] += int(facts["gate_returned"] is True)
    counts["hia_attempts"] += int(facts["target_entered"] is True)
    counts["hia_returns"] += int(facts["target_returned"] is True)
    counts["unknown_target_entries"] += int(facts["target_entered"] is None)
    counts["unknown_target_returns"] += int(facts["target_returned"] is None)
def invoke(index, library, buffers, stream, gate_stream, api_stream, counts, receipts, variant):
    need_boundary()
    audit.deny_subject_execution("poll-zero-context-real-dispatcher-entry")
    argv, before, binding = buffers.arguments(), buffers.memory(), library.check()
    function = library.functions[ENTRY]; adapter.verify_function(function)
    target = C.cast(function, C.c_void_p).value
    spans, required = full_spans(before, receipts), REQUIRED[variant]
    attempt = {"index":index, "event":"host-gate-api-attempt", "variant":variant,
               "target_address":target, "argv":argv, "owner_spans":spans,
               "required_bytes":required}
    event(api_stream, attempt); counts["gate_api_attempts"] += 1
    receipt, failure = None, None
    try:
        with BOUNDARY.permit_host_load(host.LIBC_PATH):
            receipt = host.invoke(target, argv, spans, required)
    except BaseException as error:
        failure = error
        candidate = getattr(error, "receipt", None)
        receipt = copy.deepcopy(candidate) if type(candidate) is dict else None
    facts = gate_facts(receipt); add_gate_facts(counts, facts)
    event(gate_stream, {"index":index, "variant":variant, "receipt":receipt})
    event(api_stream, {"index":index, "event":"host-gate-api-outcome", "variant":variant,
        "error":None if failure is None else repr(failure), "facts":facts,
        "receipt_status":None if receipt is None else receipt.get("status")})
    if failure is not None: raise failure
    host.verify_saved(receipt, target_address=target, argv=argv,
                      owner_spans=spans, required_bytes=required)
    value = receipt["value"]; adapter.typed_return(value)
    # These two records are deliberately persisted AFTER observed machine return.
    # The earlier API-attempt is separate and makes no target-entry claim.
    event(stream, {"index":index, "event":"attempt", "entry":ENTRY, "side":"hia",
                   "signature":adapter.signature(), "argv":argv})
    event(stream, {"index":index, "event":"return", "entry":ENTRY, "side":"hia",
                   "signature":adapter.signature(), "value":value})
    return {"called":True, "entry":ENTRY, "signature":adapter.signature(), "argv":argv,
            "before":before, "after":buffers.memory(), "value":value,
            "library_before":binding, "library_after":library.check()}
def expected_gate_api(row, gate):
    receipt = gate["receipt"]
    return [{"index":row["index"], "event":"host-gate-api-attempt",
             "variant":row["spec"]["variant"], "target_address":receipt["target_address"],
             "argv":row["hia"]["argv"], "owner_spans":receipt["owner_spans"],
             "required_bytes":receipt["required_bytes"]},
            {"index":row["index"], "event":"host-gate-api-outcome",
             "variant":row["spec"]["variant"], "error":None,
             "facts":{"gate_attempted":True,"gate_returned":True,
                      "target_entered":True,"target_returned":True},
             "receipt_status":"ADMITTED_AND_RETURNED"}]

def acquire(output, build_path, host_preflight_path):
    need_boundary()
    verify_host_preflight(host_preflight_path)
    audit.deny_subject_execution("poll-zero-dispatcher-acquisition")
    built = verify_build(build_path)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = {"schema": SCHEMA + ".acquisition", "status": "RUNNING", "output": str(output),
              "source_inputs": frozen, "context_admission": identity(build_path), "host_preflight": identity(host_preflight_path),
              "original_failed_build": identity(Path(built["output"])/"report.json"),
              "original_build_failure_preserved": True, "runtime": runtime_identity(),
              "libraries": {}, "hia_attempts": 0, "hia_returns": 0, "library_loads": 0,
              "new_compilers": 0, "new_prelink_calls": 0, "guest_executions": 0,
              "default_runtime_adopted": False, "comparison": "independent-literal-dispatcher-fixtures",
              "original_C_oracle_claimed": False, "full_linux_acceptance": "HOLD"}
    report.update({key: 0 for key in COUNT_KEYS + GATE_COUNT_KEYS}); save(output / "report.json", report)
    loaded = {}; failure = None; observer = LoadAttempts(output / "load-attempts.jsonl")
    host_observer = LoadAttempts(output / "host-load-attempts.jsonl")
    try:
        with observer:
            for name in ("candidate", "original"):
                with BOUNDARY.permit_subject_load():
                    loaded[name] = LinkedLibrary(built["libraries"][name])
                report["libraries"][name] = loaded[name].receipt(); report["library_loads"] += 1
                save(output / "report.json", report)
        report["load_attempts"] = observer.receipt()
        with host_observer, gzip.open(output / "observations.jsonl.gz", "xt") as records, \
                (output / "events.jsonl").open("x") as events, \
                (output / "host-gates.jsonl").open("x") as gates, \
                (output / "gate-api-events.jsonl").open("x") as api_events:
            for index, spec in enumerate(adapter.plan(original_control=True)):
                owner = None; row_error = None
                try:
                    owner = adapter.Buffers(spec, index); library = loaded[spec["variant"]]
                    observation = invoke(index, library, owner, events, gates, api_events,
                        report, report["libraries"], spec["variant"])
                    row = {"index": index, "spec": spec, "hia": observation,
                           "comparison": "independent-literal-dispatcher-fixtures", "original_c": None}
                    event(records, row)
                    checked = adapter.verify_row(row, spec, index, library.check())
                    increment_counts(report, checked); save(output / "report.json", report)
                except BaseException as error:
                    row_error = error; raise
                finally:
                    if owner is not None:
                        try: owner.close()
                        except BaseException as error:
                            if row_error is None: raise
                            row_error.add_note("complete-owner cleanup: " + repr(error))
        verify_sources(output, frozen)
        report.update(status="PASS", observations=identity(output / "observations.jsonl.gz"),
                      events=identity(output / "events.jsonl"),
                      host_gates=identity(output / "host-gates.jsonl"),
                      gate_api_events=identity(output / "gate-api-events.jsonl"),
                      ffi_event_timing="persisted-after-machine-return",
                      earlier_api_attempt_journal_distinct=True,
                      host_stack_entry_observation_each_call=True,
                      complete_owner_and_loaded_text_each_call=True,
                      native_access_order_equivalence_claimed=False)
    except BaseException as error:
        failure = error; report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        errors = []
        for library in loaded.values():
            try: library.close()
            except BaseException as error: errors.append(repr(error))
        if errors:
            report.update(status="FAIL", cleanup_errors=errors)
            if failure is None: failure = ValueError("Library cleanup failed: " + repr(errors))
        report["load_attempts"] = observer.receipt()
        report["host_load_attempts"] = host_observer.receipt()
        report["output_files"] = artifacts(output); save(output / "report.json", report)
    if failure is not None: raise failure
    try: verify_acquisition(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", failure_stage="final-saved-acquisition-verification",
                      error=repr(error), traceback=traceback.format_exc(), output_files=artifacts(output))
        save(output / "report.json", report); raise
    return report


def verify_acquisition(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".acquisition" and
            report["status"] == "PASS", "Incomplete real dispatcher acquisition")
    verify_sources(output, report["source_inputs"]); transport.check_identity(report["context_admission"])
    built = verify_build(report["context_admission"]["path"])
    transport.check_identity(report["host_preflight"])
    verify_host_preflight(report["host_preflight"]["path"])
    require(exact(report["original_failed_build"], identity(Path(built["output"])/"report.json")) and
            report["original_build_failure_preserved"] is True, "Original failure identity changed")
    require(exact(report["runtime"], runtime_identity()) and
            set(report["libraries"]) == {"candidate", "original"}, "Acquisition runtime/library inventory changed")
    bindings = {name: verify_library_receipt(report["libraries"][name], metadata)
                for name, metadata in built["libraries"].items()}
    require(report["libraries"]["candidate"]["sealed_path"] != report["libraries"]["original"]["sealed_path"],
            "Independent linked libraries share one descriptor")
    spans = [(row["text_base"], row["text_base"] + row["binding"]["text_bytes"])
             for row in report["libraries"].values()]
    require(spans[0][1] <= spans[1][0] or spans[1][1] <= spans[0][0], "Loaded library text overlaps")
    loads = report["load_attempts"]; transport.check_identity(loads["journal"])
    expected_loads = [{"index": i, "event": "ctypes.dlopen", "path": report["libraries"][name]["sealed_path"]}
                      for i, name in enumerate(("candidate", "original"))]
    require(exact([strict(line) for line in Path(loads["journal"]["path"]).read_bytes().splitlines()],
                  expected_loads) and exact(loads, {"attempts":2, "scope_completed":True,
                  "active":False, "journal":loads["journal"]}), "Actual acquisition loads differ")
    host_loads = report["host_load_attempts"]; transport.check_identity(host_loads["journal"])
    expected_host_loads = [{"index":i, "event":"ctypes.dlopen", "path":host.LIBC_PATH} for i in range(86)]
    require(exact([strict(line) for line in Path(host_loads["journal"]["path"]).read_bytes().splitlines()],
                  expected_host_loads) and exact(host_loads, {"attempts":86, "scope_completed":True,
                  "active":False, "journal":host_loads["journal"]}), "Actual host libc loads differ")
    for key in ("observations", "events", "host_gates", "gate_api_events"): transport.check_identity(report[key])
    counts = {key: 0 for key in COUNT_KEYS}; rows = []
    with gzip.open(report["observations"]["path"], "rt") as records, \
            Path(report["events"]["path"]).open() as stream, \
            Path(report["host_gates"]["path"]).open() as gate_stream, \
            Path(report["gate_api_events"]["path"]).open() as api_stream:
        events, gates, api_events = iter(stream), iter(gate_stream), iter(api_stream)
        for index, spec in enumerate(adapter.plan(original_control=True)):
            try: row = strict(next(records))
            except StopIteration as error: raise ValueError("Missing real dispatcher record") from error
            checked = adapter.verify_row(row, spec, index, bindings[spec["variant"]])
            try: gate = strict(next(gates))
            except StopIteration as error: raise ValueError("Missing actual host gate") from error
            verify_host_row(gate, row, report["libraries"], built["libraries"])
            for expected in expected_gate_api(row, gate):
                try: actual = strict(next(api_events))
                except StopIteration as error: raise ValueError("Missing gate API event") from error
                require(exact(actual, expected), "Actual gate API event differs")
            verify_events(events, row); increment_counts(counts, checked); rows.append(row)
        require(all(next(stream, None) is None for stream in (records, events, gates, api_events)),
                "Unexpected extra record/event/gate")
    expected = {"hia_calls":86, "original_c_calls":0, "candidate_calls":85, "nonpoll_calls":57,
                "poll_calls":28, "original_router_control_calls":1, "complete_owners_observed":258}
    require(exact(counts, expected) and exact({key:report[key] for key in COUNT_KEYS}, expected),
            "Actual complete fixture counts differ")
    require(exact({key:report[key] for key in ("hia_attempts","hia_returns","library_loads","new_compilers",
                "new_prelink_calls","guest_executions","default_runtime_adopted")},
            {"hia_attempts":86,"hia_returns":86,"library_loads":2,"new_compilers":0,
             "new_prelink_calls":0,"guest_executions":0,"default_runtime_adopted":False}),
            "Acquisition execution scope differs")
    require(exact({key:report[key] for key in GATE_COUNT_KEYS},
            {"gate_api_attempts":86,"machine_gate_attempts":86,"machine_gate_returns":86,
             "unknown_target_entries":0,"unknown_target_returns":0}), "Actual gate counts differ")
    require(report["ffi_event_timing"] == "persisted-after-machine-return" and
            report["earlier_api_attempt_journal_distinct"] is True and
            report["host_stack_entry_observation_each_call"] is True, "Entry observation timing changed")
    require(report["comparison"] == "independent-literal-dispatcher-fixtures" and
            report["original_C_oracle_claimed"] is False and report["full_linux_acceptance"] == "HOLD" and
            report["complete_owner_and_loaded_text_each_call"] is True and
            report["native_access_order_equivalence_claimed"] is False, "Acquisition claim changed")
    require(exact(report["output_files"], artifacts(output)), "Acquisition evidence inventory changed")
    return report, built, rows, bindings


def host_controls(rows, gates, library_receipts, libraries):
    require(len(rows) == len(gates) == 86, "Actual complete acquisition required for host controls")
    changes = (
        ("missing-entry-marker", ("receipt","trace","words","decision"), 1),
        ("unknown-entry", ("receipt","target_entered"), None),
        ("missing-return", ("receipt","target_returned"), False),
        ("missing-gate-attempt", ("receipt","gate_attempted"), False),
        ("missing-gate-return", ("receipt","gate_returned"), False),
        ("changed-entry-rsp", ("receipt","trace","words","entry_rsp"), 8),
        ("changed-machine-tid", ("receipt","trace","words","actual_tid"), 0),
        ("changed-required-margin", ("receipt","required_bytes"), 89824),
        ("changed-target", ("receipt","target_address"), 1),
        ("changed-result", ("receipt","value"), (rows[0]["hia"]["value"] + 1) & ((1<<64)-1)),
        ("changed-code-page", ("receipt","code","page_sha256"), "0"*64),
        ("missing-seals", ("receipt","code","seals_after"), 0),
        ("writable-executable", ("receipt","code","writable_executable_mapping_ever_requested"), True),
        ("missing-cleanup", ("receipt","cleanup_complete"), False),
        ("wrong-row-index", ("index",), 1),
        ("wrong-router-variant", ("variant",), "original"))
    output = []
    for name, path, value in changes:
        changed = copy.deepcopy(gates[0]); cursor = changed
        for key in path[:-1]: cursor = cursor[key]
        require(not exact(cursor[path[-1]], value), "Host corruption must change saved bytes")
        cursor[path[-1]] = value; failure = None
        try: verify_host_row(changed, rows[0], library_receipts, libraries)
        except (ValueError, KeyError, TypeError, AssertionError) as error: failure = error
        require(failure is not None, "Damaged host observation accepted: " + name)
        output.append({"kind":"actual-host-gate-record","control":name,"row_index":0,
            "changed":changed,"rejected":True,"error":repr(failure)})
    return output
def read_host_rows(observed):
    transport.check_identity(observed["host_gates"])
    return [strict(line) for line in Path(observed["host_gates"]["path"]).read_bytes().splitlines()]


def worker_argv(output, build_path):
    need_boundary()
    require(CONFIG["host_preflight"] is not None, "Worker needs the independent host preflight")
    return [str(Path(sys.executable).resolve()), "-I", "-S", "-B", CONFIG["controller"],
            "--mode", "acquire", "--support-root", str(ROOT),
            "--source-manifest", CONFIG["source_manifest"],
            "--admission-report", str(Path(build_path).resolve()),
            "--host-preflight", CONFIG["host_preflight"], "--output", str(output / "observed")]


def worker_process(output, build_path):
    audit.deny_subject_execution("poll-zero-dispatcher-worker")
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = worker_argv(output, build_path)
    environment = {"PATH":"/usr/bin:/bin", "LANG":"C", "LC_ALL":"C", "TMPDIR":str(output)}
    result = {"argv":argv,"cwd":str(ROOT),"environment":environment,"timeout_seconds":900,
        "start_new_session":True,"stdin":"DEVNULL","started":False,"popen_attempted":False,"pid":None,
        "exit":None,"terminal_observed":False,"process_group_stopped":False,"error":None,
        "cleanup_events":[],"signal_events":[],"pending_signals_at_cutoff":[],
        "stdout":None,"stderr":None,"capture_errors":[],"status":"PREPARING",
        "report_path":str(output / "observed/result/report.json")}
    receipt = output / "process.json"; save(receipt, result)
    process = None; failure = None; installed = {}; phase = "preparation"; began = time.monotonic_ns()
    def interrupted(number, frame):
        result["signal_events"].append({"signal":number,"phase":phase,"monotonic_ns":time.monotonic_ns()})
    try:
        for number in SIGNALS:
            installed[number] = signal.getsignal(number); signal.signal(number, interrupted)
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            if result["signal_events"]: raise InterruptedError("Cancelled before worker launch")
            with BOUNDARY.permit_worker(argv, str(ROOT), environment):
                result["popen_attempted"] = True
                process = subprocess.Popen(argv,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,
                    stdout=stdout,stderr=stderr,start_new_session=True)
            result.update(started=True,pid=process.pid,status="RUNNING"); save(receipt,result); phase="wait"
            deadline=time.monotonic()+900
            while True:
                if result["signal_events"]: raise InterruptedError("Worker cancellation requested")
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None: break
                if time.monotonic() >= deadline: raise subprocess.TimeoutExpired(argv,900)
                time.sleep(0.02)
    except BaseException as error:
        failure=error
    finally:
        phase="cleanup"
        for attempt in (1,2):
            try:
                stopped=processes.stop_process_group(process)
                result["cleanup_events"].append({"attempt":attempt,"stopped":stopped,"error":None})
                result["process_group_stopped"]=stopped; break
            except BaseException as error:
                result["cleanup_events"].append({"attempt":attempt,"stopped":False,"error":repr(error)})
                if failure is None: failure=error
                if process is None or process.returncode is not None: break
        for channel in ("stdout","stderr"):
            try:
                result[channel]=identity(output/channel) if (output/channel).is_file() else None
                require(result[channel] is not None,"Missing worker stream: "+channel)
            except BaseException as error:
                result["capture_errors"].append({"channel":channel,"error":repr(error)})
                if failure is None: failure=error
        signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
        result["pending_signals_at_cutoff"]=sorted(set(signal.sigpending())&set(SIGNALS))
        if (result["signal_events"] or result["pending_signals_at_cutoff"]) and failure is None:
            failure=InterruptedError("Cancelled before worker terminal cutoff")
        result.update(exit=None if process is None else process.returncode,
            terminal_observed=process is not None and type(process.returncode) is int,
            error=None if failure is None else repr(failure),elapsed_ns=time.monotonic_ns()-began)
        result["status"]="PASS" if failure is None and result["exit"]==0 and result["terminal_observed"] and result["process_group_stopped"] else "FAIL"
        save(receipt,result)
        for number,handler in installed.items(): signal.signal(number,handler)
        # This is a standalone CLI; keep INT/TERM blocked after terminal cutoff.
    if failure is not None: raise failure
    verify_worker(result,output,build_path)
    return result


def verify_worker(row, output, build_path):
    expected = {"argv":worker_argv(output,build_path),"cwd":str(ROOT),
        "environment":{"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(output)},
        "timeout_seconds":900,"start_new_session":True,"stdin":"DEVNULL",
        "started":True,"popen_attempted":True,"exit":0,"terminal_observed":True,
        "process_group_stopped":True,"error":None,
        "cleanup_events":[{"attempt":1,"stopped":True,"error":None}],
        "signal_events":[],"pending_signals_at_cutoff":[],"capture_errors":[],
        "status":"PASS","report_path":str(output/"observed/result/report.json")}
    require(exact({key:row[key] for key in expected},expected) and
            type(row["pid"]) is int and row["pid"] > 0 and
            type(row["elapsed_ns"]) is int and row["elapsed_ns"] >= 0,
            "Actual bounded dispatcher worker receipt differs")
    for key in ("stdout","stderr"):
        transport.check_identity(row[key])
        require(Path(row[key]["path"]) == output/key, "Worker capture path differs")
    require(Path(row["stderr"]["path"]).read_bytes() == b"", "Worker stderr not empty")
    result = strict(Path(row["stdout"]["path"]).read_bytes())
    outer_path=output/"observed/report.json"
    expected_result={"schema":BOUNDARY.outer_schema,"status":"PASS","mode":"acquire",
        "result_report":str(output/"observed/result/report.json"),"report":str(outer_path)}
    require(exact(result,expected_result),"Actual audited worker stdout summary differs")
    outer=BOUNDARY.verify_saved_report(outer_path,expected_mode="acquire")
    require(exact(outer["result_report"],identity(output/"observed/result/report.json")),
            "Actual worker outer/result binding differs")
    require(exact(strict((output/"process.json").read_bytes()),row),"Worker process receipt changed")


def campaign(output, build_path, host_preflight_path):
    need_boundary()
    require(CONFIG["host_preflight"] == str(Path(host_preflight_path).resolve()), "Host preflight routing differs")
    verify_build(build_path); verify_host_preflight(host_preflight_path)
    audit.deny_subject_execution("poll-zero-dispatcher-campaign")
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    frozen=inputs();snapshot(output,frozen)
    report={"schema":SCHEMA+".campaign","status":"RUNNING","output":str(output),
            "source_inputs":frozen,"context_admission":identity(build_path),
            "host_preflight":identity(host_preflight_path),
            "runtime":runtime_identity(),"hia_calls":0,"original_c_calls":0,
            "new_compilers":0,"new_prelink_calls":0,"subject_library_loads":0,
            "guest_executions":0,"default_runtime_adopted":False,"added_default_objects":0,
            "original_C_oracle_claimed":False,"full_linux_acceptance":"HOLD"}
    failure=None
    report["acquisition_outcome"]="NOT_STARTED"
    save(output/"report.json",report)
    try:
        report.update({key:None for key in COUNT_KEYS + GATE_COUNT_KEYS})
        report.update(subject_library_loads=None,host_library_load_attempts=None,
                      acquisition_outcome="UNKNOWN_PENDING_WORKER_OBSERVATION")
        save(output/"report.json",report)
        worker_process(output/"worker",build_path)
        report["worker_process"]=identity(output/"worker/process.json")
        report["acquisition_report"]=identity(output/"worker/observed/result/report.json")
        report["worker_outer_report"]=identity(output/"worker/observed/report.json")
        acquired=verify_acquisition(report["acquisition_report"]["path"])
        observed,built,rows,bindings=acquired
        for key in COUNT_KEYS + GATE_COUNT_KEYS:report[key]=observed[key]
        report.update(subject_library_loads=observed["library_loads"],
            host_library_load_attempts=observed["host_load_attempts"]["attempts"],
            acquisition_outcome="VERIFIED_ACTUAL_OBSERVATIONS")
        save(output/"report.json",report)
        controls=damaged_checks(rows,bindings)
        host_checks=host_controls(rows,read_host_rows(observed),observed["libraries"],built["libraries"])
        with gzip.open(output/"host-controls.jsonl.gz","xt") as stream:
            for row in host_checks:event(stream,row)
        report["host_controls"]=identity(output/"host-controls.jsonl.gz")
        with gzip.open(output/"saved-controls.jsonl.gz","xt") as stream:
            for row in controls:event(stream,row)
        report["saved_controls"]=identity(output/"saved-controls.jsonl.gz")
        report.update(ffi_events=172,saved_record_controls=32,saved_event_controls=8,
            saved_controls_count=40,host_controls_count=16,subject_library_loads=2,
            host_library_load_attempts=observed["host_load_attempts"]["attempts"],
            host_stack_entry_observation_each_call=True,status="PASS")
        verify_sources(output,frozen)
        report["output_files"]=artifacts(output);save(output/"report.json",report)
    except BaseException as error:
        failure=error
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
        raise
    finally:
        report["raw_worker_evidence"]={};report["raw_worker_capture_errors"]=[]
        for role,relative in (("process","worker/process.json"),
                ("outer","worker/observed/report.json"),
                ("acquisition","worker/observed/result/report.json")):
            path=output/relative
            try:
                if path.exists():report["raw_worker_evidence"][role]=context.bound_read(path)[1]
            except BaseException as error:
                report["raw_worker_capture_errors"].append({"role":role,"error":repr(error)})
        if report["raw_worker_capture_errors"]:
            report["status"]="FAIL"
            if failure is None:
                failure=ValueError("Raw worker evidence capture failed")
                report["error"]=repr(failure)
        report["output_files"]=artifacts(output);save(output/"report.json",report)
        if failure is not None and report["raw_worker_capture_errors"]:raise failure
    try:_verify_campaign_contents(output,report,acquired)
    except BaseException as error:
        report.update(status="FAIL",failure_stage="final-context-campaign-verification",
                      error=repr(error),traceback=traceback.format_exc())
        save(output/"report.json",report);raise
    return report


def _verify_campaign_contents(output, report, acquired):
    observed, built, rows, bindings = acquired
    require(report["schema"] == SCHEMA + ".campaign" and report["status"] == "PASS",
            "Incomplete dispatcher campaign")
    verify_sources(output,report["source_inputs"])
    require(report["acquisition_outcome"]=="VERIFIED_ACTUAL_OBSERVATIONS",
            "Campaign lacks a completely verified acquisition")
    for key in ("context_admission","acquisition_report","worker_process","worker_outer_report",
                "saved_controls","host_controls","host_preflight"):
        transport.check_identity(report[key])
    require(exact(report["context_admission"],observed["context_admission"]) and
            exact(report["host_preflight"],observed["host_preflight"]) and
            Path(report["acquisition_report"]["path"]) == output/"worker/observed/result/report.json" and
            Path(report["worker_outer_report"]["path"]) == output/"worker/observed/report.json" and
            Path(report["worker_process"]["path"]) == output/"worker/process.json",
            "Campaign phase path binding differs")
    process = strict(Path(report["worker_process"]["path"]).read_bytes())
    verify_worker(process,output/"worker",report["context_admission"]["path"])
    damaged = damaged_checks(rows,bindings)
    with gzip.open(report["saved_controls"]["path"],"rt") as stream:
        actual = [strict(line) for line in stream]
    require(exact(actual,damaged),"Saved actual corruption controls differ")
    host_damaged=host_controls(rows,read_host_rows(observed),observed["libraries"],built["libraries"])
    with gzip.open(report["host_controls"]["path"],"rt") as stream:
        host_actual=[strict(line) for line in stream]
    require(exact(host_actual,host_damaged), "Saved actual host controls differ")
    expected={"hia_calls":86,"original_c_calls":0,"candidate_calls":85,"nonpoll_calls":57,
              "poll_calls":28,"original_router_control_calls":1,"ffi_events":172,
              "saved_record_controls":32,"saved_event_controls":8,"saved_controls_count":40,
              "new_compilers":0,"new_prelink_calls":0,"subject_library_loads":2,
              "guest_executions":0,"default_runtime_adopted":False,"added_default_objects":0,
              "gate_api_attempts":86,"machine_gate_attempts":86,"machine_gate_returns":86,
              "unknown_target_entries":0,"unknown_target_returns":0,"host_controls_count":16,
              "host_library_load_attempts":86,"host_stack_entry_observation_each_call":True}
    require(exact({key:report[key] for key in expected},expected) and
            report["full_linux_acceptance"]=="HOLD" and report["original_C_oracle_claimed"] is False,
            "Campaign actual scope/counts differ")
    require(exact(report["runtime"],observed["runtime"]) and
            exact(report["source_inputs"],observed["source_inputs"]),"Campaign/worker provenance differs")
    expected_raw={"process":context.bound_read(output/"worker/process.json")[1],
                  "outer":context.bound_read(output/"worker/observed/report.json")[1],
                  "acquisition":context.bound_read(output/"worker/observed/result/report.json")[1]}
    require(exact(report["raw_worker_evidence"],expected_raw) and report["raw_worker_capture_errors"]==[],
            "Raw worker evidence receipts differ")
    require(exact(report["output_files"],artifacts(output)),"Complete campaign inventory changed")
    return report


def verify_report(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json","Campaign report path differs")
    transport.check_identity(report["acquisition_report"])
    acquired=verify_acquisition(report["acquisition_report"]["path"])
    return _verify_campaign_contents(output,report,acquired)


def saved_replay(output,path):
    need_boundary()
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result={"schema":SCHEMA+".saved-replay","status":"RUNNING",
            "campaign_report":identity(path),"new_targets":0,"new_compilers":0,
            "new_subject_library_loads":0,"new_prelink_calls":0,"guest_executions":0,
            "new_machine_gate_calls":0,"new_host_helper_calls":0,
            "default_runtime_adopted":False}
    guard=None;save(output/"report.json",result)
    try:
        report=strict(Path(path).read_bytes());transport.check_identity(report["context_admission"])
        built=strict(Path(report["context_admission"]["path"]).read_bytes())
        libraries={name:row["file"]["path"] for name,row in built["libraries"].items()}
        require(set(libraries)=={"candidate","original"},"Exact two bound linked ELF inputs required")
        guard=audit.ReplayAudit(libraries,native.trusted_decoder(),native.stack.decode,
                               event_path=output/"execution-audit.jsonl")
        with guard: verified=verify_report(path)
        receipt=guard.receipt()
        require(receipt["scope_completed"] is True and receipt["active"] is False and
                type(receipt["static_decoder_subprocess_attempts"]) is int and
                receipt["static_decoder_subprocess_attempts"]==0 and
                type(receipt["rejected_attempts"]) is int and receipt["rejected_attempts"]==0,
                "This continuation replay permits no new decoder, target, compiler or path load")
        result.update(status="PASS",replayed_hia_calls=verified["hia_calls"],
            replayed_original_c_calls=0,saved_record_controls=32,saved_event_controls=8,
            saved_host_controls=16,host_gate_observations_replayed=86,
            execution_audit=receipt,execution_audit_journal=identity(output/"execution-audit.jsonl"))
        save(output/"report.json",result);return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
        if guard is not None:result["execution_audit"]=guard.receipt()
        save(output/"report.json",result);raise


def planned():
    rows=list(adapter.plan(original_control=True))
    require(len(rows)==86 and sum(row["case"]["category"]=="poll" for row in rows)==28,
            "Original independent fixture inventory changed")
    return {"schema":SCHEMA+".plan","status":"PLAN_ONLY",
        "candidate_calls":85,"nonpoll_calls":57,"poll_calls":28,
        "original_router_control_calls":1,"hia_calls":86,"original_c_calls":0,
        "gate_api_attempts":86,"machine_gate_calls":86,"machine_gettid":86,
        "host_libc_load_attempts":86,"subject_library_loads":2,
        "ffi_events":172,"gate_api_events":172,"gate_receipts":86,
        "saved_record_controls":32,"saved_event_controls":8,"saved_host_controls":16,
        "saved_decoder_processes":0,"new_compilers":0,"new_prelinks":0,
        "required_target_entry_stack_bytes":REQUIRED.copy(),
        "default_runtime_adopted":False,"guest_executions":0,
        "separate_host_preflight_required":True,"original_failed_build_status":"FAIL",
        "scope":"existing ELF continuation after independent context and per-entry host admission"}
if __name__ == "__main__":
    raise SystemExit("Use tools/run_x86_vfs_poll_zero_dispatch_context_native_v1.py")
