#!/usr/bin/env python3
"""One bounded diagnostic of the exact second failed boot build, never a release gate.

The four formal ACTUAL_BINDING templates stay byte-identical and None.
Only frozen byte helpers, one original objdump capture primitive, the frozen
SavedDecoder, and the three original prove functions are called. No success
parent, 175-file receipt, or seven-input qualification is constructed.
"""
from __future__ import annotations
import ast, hashlib, json, os, resource, signal, stat, sys, time, traceback, zipfile
from pathlib import Path, PurePosixPath

MAX_FILE = 64 * 1024 * 1024
MAX_ALL = 128 * 1024 * 1024
RESERVE = 1024 * 1024
BASE = Path(__file__).resolve().parent
PLAN = BASE / "input-plan.json"
STARTED = time.monotonic()
STATE = {"phase": "admission", "objdump_calls": 0, "original_prove_calls": [],
         "guest_entries": 0, "compiler_calls": 0, "linker_calls": 0,
         "formal_175_qualification": None, "formal_seven_input_binding": None}
SNAPSHOTS = {}
EXT = {}
PEAK = 0
LOADED = None
OBS = None
ROOTS = None
RECORD = {}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def exact(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def read(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
         "canonical regular input: " + str(path))
    a = path.lstat()
    need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= MAX_FILE, "bounded regular input")
    raw = path.read_bytes()
    b = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    need(all(getattr(a, k) == getattr(b, k) for k in fields) and len(raw) == a.st_size,
         "stable whole read: " + str(path))
    return raw, stat.S_IMODE(a.st_mode)

def snap(path, expected=None):
    raw, mode = read(path)
    row = dict(identity(raw), mode=mode)
    if expected is not None:
        need(identity(raw) == exact(expected), "exact fixed bytes: " + str(path))
        if "mode" in expected:
            need(mode == expected["mode"], "exact fixed mode: " + str(path))
    name = str(path)
    if name in SNAPSHOTS:
        need(SNAPSHOTS[name] == row, "same original path and bytes")
    SNAPSHOTS[name] = row
    return raw

def charge(*, pending_bytes=0, external_files=(), full=False):
    global PEAK
    need(LOADED is not None, "loader is ready before storage")
    need(all(str(p) == "/usr/bin/x86_64-linux-gnu-objdump" for p in external_files),
         "only the fixed observer asks for an external tool")
    result = LOADED["enclosing"]["workflow_charge"](
        ROOTS, pending_bytes=0, external_files=external_files, full_readback=full)
    inv = result["inventory"]
    for name in sorted(EXT):
        path = Path(name)
        a = path.lstat()
        need(stat.S_ISREG(a.st_mode) and not path.is_symlink()
             and path.resolve(strict=True) == path and 0 <= a.st_size <= MAX_FILE,
             "regular actual environment file")
        row = {"bytes": a.st_size, "mode": stat.S_IMODE(a.st_mode)}
        if full:
            raw, mode = read(path)
            row = dict(identity(raw), mode=mode)
            need(row == EXT[name], "whole measured environment unchanged")
        b = path.lstat()
        need((a.st_dev, a.st_ino, a.st_mode, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
             (b.st_dev, b.st_ino, b.st_mode, b.st_size, b.st_mtime_ns, b.st_ctime_ns),
             "live measured file is stable")
        need(row["bytes"] == EXT[name]["bytes"] and row["mode"] == EXT[name]["mode"],
             "actual environment size/mode unchanged")
        if name in inv:
            need(inv[name] == row, "only identical canonical paths deduplicate")
        else:
            inv[name] = row
    total = sum(row["bytes"] for row in inv.values())
    need(type(pending_bytes) is int and pending_bytes >= 0
         and total + pending_bytes <= MAX_ALL, "whole diagnostic remains within 128 MiB")
    result.update(physical_files=len(inv), physical_bytes=total,
                  pending_output_bytes=pending_bytes, total_with_pending=total+pending_bytes,
                  maximum_total_bytes=MAX_ALL)
    PEAK = max(PEAK, total + pending_bytes)
    return result

def write(path, raw, mode=0o600):
    need(type(raw) is bytes and len(raw) <= MAX_FILE, "bounded complete output")
    path = Path(path)
    need(path.is_relative_to(BASE) and not path.exists(), "fresh task output")
    charge(pending_bytes=len(raw) + RESERVE)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        need(stream.write(raw) == len(raw), "complete persistent write")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, mode)
    saved, actual_mode = read(path)
    need(saved == raw and actual_mode == mode, "complete persistent output readback")
    return dict(identity(raw), mode=mode)

def save(name, value):
    return write(BASE / name, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())

def environment(plan, phase):
    profile = plan["actual_environment_profile"]
    rows = {}
    for supplied, expected in list(profile["nodes"].items()) + list(profile["configuration_files"].items()):
        path = Path(supplied)
        if expected.get("present") is False:
            need(not path.exists(), "original absence remains: " + supplied)
            rows[supplied] = {"present": False}
            continue
        resolved = path.resolve(strict=True)
        need(str(resolved) == expected["canonical_path"], "same actual environment resolution")
        raw = snap(resolved, expected)
        rows[supplied] = dict(identity(raw), mode=expected["mode"], canonical_path=str(resolved))
        copy = BASE / "environment" / phase / supplied.lstrip("/")
        write(copy, raw)
    return rows

def restore(plan):
    STATE["phase"] = "restore_exact_failed_artifact"
    archive = Path(plan["archive"]["path"])
    zip_raw = snap(archive, plan["archive"])
    prefix = plan["zip_prefix"]
    records, raws, paths = {}, {}, {}
    with zipfile.ZipFile(archive) as z:
        infos = [row for row in z.infolist() if not row.is_dir()]
        need(len(infos) == 172 and len({row.filename for row in infos}) == 172,
             "exact 172 original failed-archive files, never 175")
        need(sum(row.file_size for row in infos) == 22160622, "whole failed payload size")
        for info in infos:
            need(info.filename.startswith(prefix) and not info.flag_bits & 1, "fixed plain archive namespace")
            name = info.filename[len(prefix):]
            p = PurePosixPath(name)
            need(name and not p.is_absolute() and str(p) == name
                 and all(v not in ("", ".", "..") for v in p.parts), "safe whole member name")
            mode = (info.external_attr >> 16) & 0o7777
            kind = stat.S_IFMT(info.external_attr >> 16)
            need(kind in (0, stat.S_IFREG) and mode in (0o500, 0o600, 0o700)
                 and 0 <= info.file_size <= MAX_FILE, "exact original regular modes")
            raw = z.read(info)
            need(len(raw) == info.file_size, "complete member and ZIP CRC")
            target = BASE / "originals" / name
            row = write(target, raw, mode)
            records[name] = row
            raws[name] = raw
            paths[name] = target
            SNAPSHOTS[str(target)] = row
    need(identity(raws["failure.json"]) == exact(plan["original_failure"]), "unchanged actual failure")
    failure = json.loads(raws["failure.json"])
    need(failure["status"] == "FAILED"
         and failure["error"]["message"] == "all named final ELF32 symbols preserve whole values",
         "this exact original failed build only")
    need(len([n for n in raws if n.startswith("run/")]) == 171
         and "run/report.json" not in raws
         and "run/observations/whole-link-binding.json" not in raws
         and "run/observations/runtime-bindings.json" not in raws, "preserve missing success roles")
    for role, pin in plan["products"].items():
        need(identity(raws[pin["path"]]) == exact(pin), "exact original product: " + role)
    save("failed-artifact-inventory.json", {"archive": identity(zip_raw), "members": records,
         "files": 172, "bytes": 22160622, "original_status": "FAIL", "success_roles_missing": True})
    return raws, paths, failure

def prepare(plan, raws, paths):
    STATE["phase"] = "pure_byte_diagnostic_preparation"
    ctx = LOADED["context_template"]
    contract, helpers = ctx["load_helper_contract"](LOADED["helpers"])
    graph = ctx["replacement_graph_view"](
        raws["run/inputs/" + ctx["GRAPH_REPORT"]], raws["run/inputs/" + ctx["GRAPH_REVIEW"]],
        raws["run/inputs/" + ctx["COMPONENT_REPORT"]], raws["run/inputs/" + ctx["COMPONENT_REVIEW"]])
    planned = json.loads(json.dumps(contract["native_object_paths"]))
    current = {r["label"]: r for r in graph["candidate_objects"]}
    for row in planned:
        if row["identity"] is None:
            need(row["label"] in ctx["REPLACEMENT_LABELS"], "only eight exact declared replacements")
            row["identity"] = current[row["label"]]["identity"]
        need(identity(raws[row["path"]]) == exact(row["identity"])
             and stat.S_IMODE(paths[row["path"]].stat().st_mode) == row["mode"],
             "whole native object identity and mode")
    admitted = helpers["native"]["admit_objects"](
        graph, [raws[r["path"]] for r in planned[:-1]], raws[planned[-1]["path"]],
        json.loads(raws["run/inputs/" + ctx["SEED_REPORT"]]))
    admission = json.loads(raws["run/observations/object-admission.json"])
    need(admission["objects"] == [r for r, _, _ in admitted], "actual saved 100-object admission matches")
    a = ctx["ACTUAL_ROLES"]
    whole = helpers["native"]["bind_both_images"](
        raws[a["ELF64"]], raws[a["ELF32"]], raws[a["assembly"]], admitted, helpers["elf"]["elf"])
    runtime = helpers["runtime"]["bind_runtime"](paths[a["ELF64"]], paths[a["ELF32"]])
    images = [helpers["elf"]["elf"](raws[a[k]]) for k in ("ELF64", "ELF32")]
    symbols = runtime["physical_binding"]["symbols"]
    shapes = ctx["original_checker_shapes"](admitted, planned, whole, images, symbols, raws, paths, helpers)
    executable, native_rows = shapes[:2]
    decoder = ctx["boot_decode_inputs"](images, symbols, native_rows, helpers)
    save("diagnostic-whole-bytes.json", whole)
    save("diagnostic-runtime-bytes.json", runtime)
    save("diagnostic-inputs.json", {"schema": "heptakernel.failed-boot101-stack-diagnostic-inputs.v1",
         "source_run": 50261991063, "original_build_status": "FAIL",
         "native_objects": 100, "whole_original_texts": 101,
         "executable": executable, "physical_binding": runtime["physical_binding"],
         "suffix": dict(identity(decoder["suffix_raw"]), start=decoder["suffix_start"],
                        end=decoder["suffix_end"]),
         "formal_175_qualification": None, "formal_seven_input_binding": None,
         "formal_templates_bound": False, "pure_byte_admission_only": True})
    return helpers, executable, runtime["physical_binding"], decoder

def reread():
    for path, expected in SNAPSHOTS.items():
        raw, mode = read(path)
        need(dict(identity(raw), mode=mode) == expected, "whole source/input stable: " + path)
    need(all(LOADED[k]["ACTUAL_BINDING"] is None for k in ("core", "context_template", "enclosing"))
         and OBS["ACTUAL_BINDING"] is None, "all formal templates remain unbound")

def main():
    global LOADED, OBS, ROOTS
    need(not sys.flags.optimize and __debug__ and sys.version_info[:3] == (3, 13, 5),
         "exact Python and enabled byte assertions")
    plan_raw, plan_mode = read(PLAN)
    plan = json.loads(plan_raw)
    for label, path in (("METHOD", Path(__file__).resolve()), ("PLAN", PLAN)):
        raw, mode = read(path)
        expected = {"bytes": int(os.environ["BOOT_DIAG_" + label + "_BYTES"]),
                    "sha256": os.environ["BOOT_DIAG_" + label + "_SHA256"],
                    "git_blob": os.environ["BOOT_DIAG_" + label + "_GIT_BLOB"]}
        need(identity(raw) == expected and mode == 0o600, "frozen method/plan admission")
        snap(path, expected)
    need(not (BASE / "attempt-start.json").exists(), "one exclusive diagnostic attempt")
    roots = plan["roots"]
    need(Path(roots["task"]) == BASE and all(Path(p).resolve(strict=True) == Path(p) for p in roots.values())
         and len(set(roots.values())) == 3, "three exact canonical physical roots")
    ROOTS = roots
    source_root = Path(plan["source_root"])
    for pin in plan["fixed_sources"]:
        snap(source_root / pin["path"], pin)
    enclosing_pin = plan["encloser"]
    enclosing_path = source_root / enclosing_pin["path"]
    enclosing_raw = snap(enclosing_path, enclosing_pin)
    enclosing = {"__name__": "_failed_build_diagnostic_encloser", "__file__": str(enclosing_path)}
    exec(compile(enclosing_raw, str(enclosing_path), "exec", dont_inherit=True), enclosing)
    LOADED = enclosing["load_sources"](source_root, plan["tool_path"])
    LOADED["enclosing"] = enclosing
    observer_path = source_root / plan["observer"]["path"]
    observer_raw = snap(observer_path, plan["observer"])
    OBS = {"__name__": "_failed_build_diagnostic_capture_primitive", "__file__": str(observer_path)}
    exec(compile(observer_raw, str(observer_path), "exec", dont_inherit=True), OBS)
    need(enclosing["ACTUAL_BINDING"] is None and OBS["ACTUAL_BINDING"] is None
         and LOADED["core"]["ACTUAL_BINDING"] is None and LOADED["context_template"]["ACTUAL_BINDING"] is None,
         "formal admission gates are not bound or bypassed as a qualification")
    for pin in (plan["saved_review"],):
        text = snap(source_root / pin["path"], pin).decode()
        nodes = [n for n in ast.parse(text).body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "ACTUAL_BINDING" for t in n.targets)]
        need(len(nodes) == 1 and ast.literal_eval(nodes[0].value) is None, "formal saved-review None stays")
    for supplied, expected in list(plan["actual_environment_profile"]["nodes"].items()) + list(plan["actual_environment_profile"]["configuration_files"].items()):
        if expected.get("present") is False:
            need(not Path(supplied).exists(), "fixed preload absence")
            continue
        path = Path(supplied).resolve(strict=True)
        need(str(path) == expected["canonical_path"], "same canonical environment path")
        snap(path, expected)
        EXT[str(path)] = SNAPSHOTS[str(path)]
    python_path = Path(sys.executable).resolve(strict=True)
    snap(python_path, plan["python"])
    EXT[str(python_path)] = SNAPSHOTS[str(python_path)]
    charge(full=True, pending_bytes=RESERVE)
    save("attempt-start.json", {"schema": "heptakernel.failed-boot101-stack-diagnostic-start.v1",
         "source_run": 50261991063, "original_build_status": "FAIL",
         "method": identity(Path(__file__).read_bytes()), "input_plan": identity(plan_raw),
         "original_frozen_sources": LOADED["receipt"], "whole_timeout_seconds": 600,
         "objdump_timeout_seconds": 60, "maximum_file_bytes": MAX_FILE,
         "maximum_physical_bytes": MAX_ALL, "memory_bytes": 2*1024**3,
         "formal_entry_points_not_called": ["build_checker_context", "observe_saved_suffix",
                                         "analyze_saved", "review_external_stacks", "saved_review.main"],
         "four_formal_ACTUAL_BINDING_values": None})
    before = environment(plan, "before")
    raws, paths, failure = restore(plan)
    helpers, executable, physical, decoded_input = prepare(plan, raws, paths)
    observation = BASE / "observation"
    observation.mkdir(mode=0o700)
    write(observation / "suffix.bin", decoded_input["suffix_raw"])
    write(observation / "objdump.stdout", b"")
    write(observation / "objdump.stderr", b"")
    argv = [plan["tool_path"], "-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64",
            "-M", "intel", "--insn-width=16", "--adjust-vma=" + str(decoded_input["suffix_start"]),
            str(observation / "suffix.bin")]
    save("objdump-request.json", {"argv": argv, "environment": {"PATH": "", "LC_ALL": "C"},
         "timeout_seconds": 60, "image": plan["products"]["ELF64"],
         "suffix": identity(decoded_input["suffix_raw"]),
         "capture_primitive_source": plan["observer"], "capture_primitive": "capture_once",
         "one_attempt": True, "formal_observer_entry_not_called": True})
    STATE["phase"] = "original_objdump_data_observation"
    external = {path: {"identity": row} for path, row in SNAPSHOTS.items()}
    RECORD.update({"process_starts": 0, "spawn_attempts": 0})
    record, problem = OBS["capture_once"](observation, argv, external, RECORD, charge)
    STATE["objdump_calls"] = record.get("process_starts", 0)
    save("objdump-result.json", record)
    after = environment(plan, "after")
    need(before == after, "complete actual environment stable before/after original objdump")
    reread()
    if problem is not None:
        raise problem
    STATE["phase"] = "complete_saved_decoder"
    core = LOADED["core"]
    source_raws = {name: LOADED["items"][name]["raw"] for name in core["fixed_inputs"](source_root)[1]}
    boot, fault, exit_, ordinary, selection = core["load_original_modules"](
        source_root, source_raws, Path(plan["tool_path"]))
    stdout, _ = read(observation / "objdump.stdout")
    suffix, _ = read(observation / "suffix.bin")
    decoder = core["SavedDecoder"](stdout, suffix, decoded_input["suffix_start"],
                                  plan["tool_path"], boot.Instruction)
    boot.decode = decoder
    boot.prove.__globals__["decode"] = decoder
    need(fault.prove.__globals__["boot_stack"].decode is decoder
         and exit_.prove.__globals__["stack"].decode is decoder, "one original saved decoder")
    save("decoded-coverage.json", {"bytes": len(suffix), "identity": identity(suffix),
         "instructions": len(decoder.instructions), "whole_original_stdout": identity(stdout),
         "complete_byte_coverage": True, "raw_decoder_stdout_retained": True})
    results = {}
    calls = (("boot", lambda: boot.prove(executable, physical["symbols"])),
             ("fault", lambda: fault.prove(executable, physical, expected_capture_kind="hia-fault-publish-v1")),
             ("syscall", lambda: exit_.prove(executable, physical, expected_exit_kind="hia-exit-publish-v1",
                                            expected_callback_kind="hia-callback-observe-v1")))
    for name, call in calls:
        STATE["phase"] = "original_" + name + "_proof"
        STATE["original_prove_calls"].append(name)
        value = call()
        results[name] = value
        save("proofs/" + name + ".json", value)
    need([r["base"] for r in decoder.requests] ==
         [physical["symbols"]["long64"], physical["symbols"]["fatal_status"],
          physical["symbols"]["syscall_callback"]], "same three original suffix requests")
    for name, capacity in (("boot", 65536), ("fault", 16384), ("syscall", 262144)):
        value = results[name]
        need(value["status"] == "PASS" and value["configured_stack_bytes"] == capacity
             and value["minimum_capacity_multiple"] == 3 and value["additional_reserve_bytes"] == 4096
             and value["required_stack_bytes"] == 3*value["maximum_stack_bytes"]+4096 <= capacity,
             "unchanged complete proof and reserve")
    reread()
    final = charge(full=True, pending_bytes=RESERVE)
    save("diagnostic-report.json", {"schema": "heptakernel.failed-boot101-stack-diagnostic.v1",
         "status": "SAVED_FAILED_IMAGE_THREE_ORIGINAL_PROOFS_PASS",
         "source_run": 50261991063, "original_build_status": "FAIL",
         "original_failure": plan["original_failure"], "results": results,
         "decoder_requests": decoder.requests, "state": STATE,
         "formal_175_qualification": None, "formal_seven_input_binding": None,
         "guest_acceptance": None, "runtime_activation": False,
         "actual_third_build_result": None, "peak_charged_bytes": PEAK,
         "elapsed_seconds": time.monotonic()-STARTED, "final_budget": final})

if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (2*1024**3, 2*1024**3))
    resource.setrlimit(resource.RLIMIT_CPU, (600, 600))
    def alarm(signum, frame):
        raise TimeoutError("whole saved failed-build diagnostic reached 600 seconds")
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 600)
    status = 0
    try:
        main()
    except BaseException as error:
        status = 1
        signal.setitimer(signal.ITIMER_REAL, 0)
        STATE["objdump_calls"] = RECORD.get("process_starts", 0)
        failure = {"schema": "heptakernel.failed-boot101-stack-diagnostic.v1",
                   "status": "DIAGNOSTIC_FAIL", "original_build_status": "FAIL",
                   "source_run": 50261991063, "state": STATE,
                   "error": {"type": type(error).__name__, "message": str(error),
                             "traceback": traceback.format_exc()},
                   "elapsed_seconds": time.monotonic()-STARTED, "peak_charged_bytes": PEAK,
                   "formal_175_qualification": None, "formal_seven_input_binding": None,
                   "four_formal_gates_unchanged": True, "guest_acceptance": None,
                   "original_outputs_preserved": True}
        try:
            if LOADED is not None:
                reread()
                failure["original_inputs_and_sources_final_reread"] = True
                failure["final_budget"] = charge(full=True, pending_bytes=RESERVE)
                save("diagnostic-failure.json", failure)
        except BaseException as extra:
            failure["failure_retention_error"] = {"type": type(extra).__name__, "message": str(extra)}
        print(json.dumps({"status": "DIAGNOSTIC_FAIL", "phase": STATE["phase"],
                          "error": str(error), "objdump_calls": STATE["objdump_calls"],
                          "original_prove_calls": STATE["original_prove_calls"],
                          "failure_retention_error": failure.get("failure_retention_error")}), flush=True)
    else:
        print(json.dumps({"status": "SAVED_FAILED_IMAGE_THREE_ORIGINAL_PROOFS_PASS",
                          "objdump_calls": STATE["objdump_calls"],
                          "original_prove_calls": STATE["original_prove_calls"],
                          "formal_175_qualification": None, "guest_acceptance": None}), flush=True)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    raise SystemExit(status)
