#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and reread one ordinary supplied-value time64 object; never load the subject."""
from __future__ import annotations
import argparse, ast, hashlib, io, json, locale, os, shutil, struct, subprocess, sys, time, traceback
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_time64_values_v1 as author
import bootstrap_hia_link_disjoint as disjoint
import check_disk_init_boot_stack as stack
import hia_view_prelink24 as prelink24
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf, gate_call as original_gate_call
from hia_link_views_support import abi_records, bundle

SCHEMA = "heptakernel.linux-time64-values-v1-ordinary-build.v1"
LINK_SCHEMA = "heptakernel.linux-time64-values-v1-static-link.v1"
SAVED_SCHEMA = "heptakernel.linux-time64-values-v1-saved-readback.v1"
SOURCE, ABI = ROOT / author.SOURCE, ROOT / author.ABI
LINK_ORDER = ("time64",)
EXPORTS = (
    "native_linux_ns_to_timespec64_v1",
    "native_linux_timespec64_to_ns_v1",
    "native_linux_timespec64_validate_v1",
    "native_linux_timespec64_compare_v1",
    "native_linux_timespec64_add_safe_v1",
)
ROLE_EXPORTS = {"time64": EXPORTS}
ROLE_IMPORT_SITES = {"time64": []}
ROLE_RECORDS = {"time64": [
    [EXPORTS[0], 2, [1, 7], 1, 12, 3, 0, 1],
    [EXPORTS[1], 2, [6, 7], 1, 14, 4, 0, 1],
    [EXPORTS[2], 2, [6, 1], 1, 10, 3, 0, 1],
    [EXPORTS[3], 2, [6, 6, 7], 1, 14, 6, 0, 1],
    [EXPORTS[4], 2, [6, 6, 7], 1, 14, 6, 0, 1],
]}
COPIED_SOURCE = "tests/ext2_typed_openat_v1_enumeration_build_support.py"
CORE_CHECK_SOURCE = "tests/linux_dirent64_batch_support.py"
COPIED_FUNCTIONS = ("inspect_object", "text_bindings", "admit_and_link_static",
                    "measure_stack", "command", "files", "local_imports")
HELPER_PINS = {
    COPIED_SOURCE: "d2dd6e39400b05def616c8962d2b48fcc6d59404ecf850cc5d8cd0075b5eb772",
    CORE_CHECK_SOURCE: "4d29df49c0642d35869217272c9b84814b0eded419dd0ce5a1edb0d8c5e58567",
    "tools/bootstrap_hia_link_disjoint.py": "97df19ed108c05c8c265b339f2b818577e0eeda7f9c92641ad088bb3bcfdf8c5",
    "tools/check_disk_init_boot_stack.py": "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb",
    "tools/hia_view_prelink24.py": "f4574382e8f79292fbc56a7a5b670057869fd61adc36cc47706cfc72b3f03872",
    "tools/hia_object_snapshot.py": "2691a290e8f94dfda828359650fbfb0ed6f7a1c590e5050cf6881e49d492df09",
    "tests/hia_link_scalar_support.py": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
    "tests/hia_link_views_support.py": "cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455",
}
MODEL_INPUTS = (
    "tests/linux_time64_values_v1_reference.py",
    "tests/linux_time64_values_v1_cases.py",
    "tests/test_linux_time64_values_v1_models.py",
    "tests/test_author_linux_time64_values_v1.py",
    "docs/native-linux-time64-values-v1.md",
)
unified = SimpleNamespace(
    sealed_objects=sealed_objects, verify_originals=verify_originals,
    load_unified_gate=prelink24.load_gate, bundle=bundle, gate_call=original_gate_call,
    UNIFIED_GATE_SOURCE=prelink24.SOURCE, UNIFIED_GATE_LOCK=prelink24.LOCK_PATH,
)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)

def mode(path):
    path = Path(path)
    assert path.is_file() and not path.is_symlink(), str(path)
    return path.stat().st_mode & 0o777

def composition(roles):
    assert tuple(roles) == LINK_ORDER
    return dict(roles=list(LINK_ORDER), exports=list(EXPORTS), objects=1, records=5,
                relocations=0, export_count=5, metadata_bytes=1632)

def role_source(role):
    assert role == "time64"
    return SOURCE.read_bytes()

def python_function_bytes(raw, name):
    text = raw.decode()
    matches = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(matches) == 1, name
    return ast.get_source_segment(text, matches[0]).encode()

def qualify_core(core):
    core = Path(core).resolve()
    core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(core.read_bytes()) == core_lock['compiler_sha256']
    original = core.parent / 'bootstrap-report.json'
    receipt = json.loads(original.read_bytes())
    assert receipt['schema'] == 'heptakernel.hia-bootstrap.v1' and receipt['status'] == 'PASS'
    assert receipt['native_compiler_sha256'] == core_lock['compiler_sha256']
    assert receipt['native_compiler_bytes'] == core.stat().st_size
    assert receipt['compiler_source_sha256'] == core_lock['compiler_source_sha256']
    assert receipt['source']['commit'] == core_lock['commit'] and receipt['source']['worktree_clean']
    assert len(receipt['standalone_rebuilds']) == 2
    assert all(r['exit_code'] == 0 and r['sha256'] == core_lock['compiler_sha256']
               for r in receipt['standalone_rebuilds'])
    return dict(core_binary=identity(core), core_original_bootstrap=identity(original), new_bootstraps=0)

def source_binding():
    for name, expected in HELPER_PINS.items():
        assert sha((ROOT / name).read_bytes()) == expected, name
    checked = author.check(ROOT)
    assert checked["status"] == "SOURCE_BOUND"
    abi = json.loads(ABI.read_bytes())
    assert abi["profile"] == "hepta.hia.program.disjoint.v1"
    assert abi["import_count"] == 0 and abi["imports"] == []
    assert abi["export_count"] == 5 and abi["metadata_contract"] == 1
    expected = [[r["name"], 2, r["parameter_codes"], r["result_code"], r["effect_mask"],
                 r["scalar_register_words"], 0, r["metadata_contract"]] for r in abi["exports"]]
    assert expected == ROLE_RECORDS["time64"] and tuple(author.EXPORTS) == EXPORTS
    assert role_source("time64").split(b"\n", 1)[0] == b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
    limits = disjoint.load_lock()["link_payload_limits"]
    assert limits == dict(functions=128, blocks=1536, instructions=8192)
    counts = checked["authorship"]["counts"]
    assert all(0 < counts[name] <= limits[name] for name in limits)
    current = Path(__file__).read_bytes()
    original = (ROOT / COPIED_SOURCE).read_bytes()
    copies = {}
    for name in COPIED_FUNCTIONS:
        before, after = python_function_bytes(original, name), python_function_bytes(current, name)
        assert before == after, name
        copies[name] = dict(bytes=len(before), sha256=sha(before), whole_function_byte_identical=True)
    old_core = python_function_bytes((ROOT / CORE_CHECK_SOURCE).read_bytes(), "qualify").decode()
    old_prefix = old_core.split("    compiler_directory = Path(compiler_directory).resolve()\n", 1)
    assert len(old_prefix) == 2
    old_body = old_prefix[0].split("\n", 1)[1] + old_prefix[1].split("    qualified = views.validate_compiler(", 1)[0]
    new_body = python_function_bytes(current, "qualify_core").decode().split("\n", 1)[1].split("    return dict(", 1)[0]
    assert old_body == new_body
    gate_lock = prelink24.load_lock()
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    result = dict(author=checked, source=identity(SOURCE), abi=identity(ABI),
        composition=composition(LINK_ORDER), preserved_verifier_functions=copies,
        original_core_checks=dict(source=identity(ROOT / CORE_CHECK_SOURCE),
            complete_core_only_prefix_equal=True, bytes=len(old_body.encode()), sha256=sha(old_body.encode())),
        helper_modules={name:identity(ROOT / name) for name in HELPER_PINS},
        unchanged_disjoint_limits=limits, prelink_profile=gate_lock["profile"],
        source_counts=counts, standalone_only=True, supplied_values_only=True,
        subject_execution_qualified=False, syscall_or_clock_hardware_integrated=False,
        default_runtime_adopted=False, full_linux_acceptance="HOLD")
    assert json.loads(json.dumps(result, sort_keys=True)) == result
    return result

def source_paths():
    paths = {Path(__file__).resolve(), Path(author.__file__).resolve(),
             SOURCE, ABI, ROOT / author.LINUX_LOCK, ROOT / author.STORAGE_SOURCE,
             ROOT / author.COMPILER_LOCK, *(ROOT / p for p in author.LINUX_PINS),
             *(ROOT / p for p in HELPER_PINS), *(ROOT / p for p in MODEL_INPUTS),
             prelink24.SOURCE, prelink24.LOCK_PATH}
    paths.update(disjoint.input_paths())
    paths.update(stack.source_paths())
    gate_lock = json.loads(prelink24.LOCK_PATH.read_bytes())
    paths.update(ROOT / p for p in gate_lock["preserved_inputs"])
    paths.add(ROOT / gate_lock["compiler_lock"])
    # Provenance Python files above are data, not imported modules.
    paths.update(local_imports({Path(__file__).resolve()}))
    assert all(p.is_file() and p.resolve().is_relative_to(ROOT) for p in paths)
    return sorted(paths)

def qualifier_paths(compilers):
    core = Path(compilers["core"]["path"])
    directory = Path(compilers["disjoint"]["path"]).parent
    paths = [core, core.parent / "bootstrap-report.json"]
    paths.extend(directory / name for name in ("report.json", "compiler-seed", "compiler",
        "compiler-rebuilt-1", "compiler-rebuilt-2", "candidate/candidate-seed.hepta",
        "candidate/candidate-self.hepta"))
    assert len(paths) == len(set(paths)) == 9
    return paths

def qualifications(compilers):
    assert set(compilers) == {"core", "disjoint"}
    for row in compilers.values():
        assert identity(row["path"]) == row
    core = qualify_core(compilers["core"]["path"])
    directory = Path(compilers["disjoint"]["path"]).parent
    qualified = disjoint.validate_compiler(directory)
    report = json.loads((directory / "report.json").read_bytes())
    declared = {str(p.relative_to(ROOT)) for p in source_paths()}
    assert set(report["source_inputs"]) <= declared
    for name, expected in report["source_inputs"].items():
        assert sha((ROOT / name).read_bytes()) == expected
    return dict(core=core, disjoint=qualified, new_bootstraps=0,
        files={str(p):dict(**identity(p), mode=mode(p)) for p in qualifier_paths(compilers)})

def snapshot_sources(output):
    rows, modes = {}, {}
    for path in source_paths():
        raw = path.read_bytes()
        name = str(path.relative_to(ROOT))
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        modes[name] = mode(path)
        target.chmod(modes[name])
        assert target.read_bytes() == path.read_bytes() == raw and mode(target) == mode(path) == modes[name]
        rows[name] = identity(path)
    return rows, modes

def verify_sources(result):
    assert set(result["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}
    assert set(result["source_modes"]) == set(result["source_inputs"])
    output = Path(result["output"])
    for name, row in result["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
        assert mode(output / "inputs" / name) == mode(ROOT / name) == result["source_modes"][name]
    assert source_binding() == result["binding"]

def output_modes(output):
    return {str(p.relative_to(output)):mode(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p != output / "report.json"}

def compile_pair(result, output, compiler):
    directory = output / "objects"
    directory.mkdir()
    source = role_source("time64")
    input_path = directory / "time64.hepta"
    input_path.write_bytes(source)
    raws = []
    for index in range(2):
        raw = command(result, output, "time64.compile-" + str(index), [compiler],
                      input_bytes=source, env={"PATH":""}, timeout=120)
        result["commands"][-1]["stdin"] = identity(input_path)
        raws.append(raw)
    assert raws[0] == raws[1]
    path = directory / "time64.o"
    path.write_bytes(raws[0])
    section = elf(raws[0])["sections"][".text"]
    row = dict(path=str(path), object_sha256=sha(raws[0]), source_sha256=sha(source),
        compiler_sha256=sha(Path(compiler).read_bytes()), text_bytes=section["size"],
        text_sha256=sha(section["data"]), empty_PATH_identical_compiles=2, abi=abi_records(path))
    inspect_object(row, "time64")
    return row

@contextmanager
def execution_records(directory, *, compilers=None, gate_directory=None):
    """Observe original helpers; only decoder text conversion is outside them."""
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    original_run, original_gate = subprocess.run, unified.gate_call
    compiler_set = {r["path"] for r in (compilers or {}).values()}
    tool_names = ("ld", "nm", "objdump") if compilers else ("objdump",)
    tools = {name:identity(Path(shutil.which(name) or "").resolve()) for name in tool_names}
    allowed = compiler_set | {row["path"] for row in tools.values()}
    gate_path = str((Path(gate_directory) / "gate.so").resolve()) if gate_directory else None
    state = dict(schema="heptakernel.time64-execution-observation.v1", status="RUNNING",
        tools=tools, tool_modes={name:mode(row["path"]) for name,row in tools.items()}, process_events=[], run_calls=[], library_loads=[],
        gate_helper_attempts=0, gate_helper_returns=0, actual_native_gate_calls=0,
        subject_library_loads=0, subject_entry_calls=0, privileged_subject_operations=0, guest_executions=0)
    active = [True]
    def flush():
        write_json(directory / "report.json", state)
    def audit(event, args):
        if not active[0]:
            return
        if event == "ctypes.dlopen":
            name = args[0]
            resolved = None if name is None else str(Path(os.fsdecode(name)).resolve())
            assert compilers is not None and resolved in (None, gate_path), ("forbidden library", resolved)
            state["library_loads"].append(resolved)
            flush()
        elif event == "subprocess.Popen":
            executable, argv, cwd, env = args
            executable = os.fsdecode(executable)
            resolved = str(Path(executable if "/" in executable else (shutil.which(executable) or "")).resolve())
            assert resolved in allowed, ("forbidden executable", resolved)
            state["process_events"].append(dict(executable=resolved, argv=list(map(os.fsdecode, argv)),
                cwd=None if cwd is None else os.fsdecode(cwd), environment=env))
            flush()
        elif event in ("os.system", "os.exec", "pty.spawn"):
            raise AssertionError(("forbidden process operation", event))
    sys.addaudithook(audit)
    def logged_run(*args, **kwargs):
        assert len(args) == 1 and isinstance(args[0], (list, tuple))
        argv = list(map(os.fsdecode, args[0]))
        index = len(state["run_calls"])
        prefix = directory / ("run-" + str(index).zfill(3))
        original_input = kwargs.get("input")
        assert original_input is None or isinstance(original_input, bytes)
        (prefix.with_suffix(".stdin")).write_bytes(original_input or b"")
        row = dict(argv=argv, requested_environment=kwargs.get("env"), requested_cwd=kwargs.get("cwd"),
            stdin_kind="explicit-bytes" if original_input is not None else "inherited",
            stdin=identity(prefix.with_suffix(".stdin")), requested_text=bool(kwargs.get("text")),
            requested_check=bool(kwargs.get("check")), timeout_seconds=kwargs.get("timeout"),
            process_started=None, returncode=None, timed_out=False, output_capture_complete=False,
            started_unix=time.time())
        state["run_calls"].append(row)
        write_json(prefix.with_suffix(".command.json"), row)
        actual = dict(kwargs)
        is_decoder = str(Path(argv[0]).resolve()) == tools["objdump"]["path"]
        if is_decoder:
            assert argv[1:9] == ["-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64", "-M"]
            assert argv[9:11] == ["intel", "--insn-width=16"]
            assert len(argv) == 13 and argv[11].startswith("--adjust-vma=")
            assert kwargs.get("capture_output") is True and kwargs.get("text") is True and kwargs.get("check") is True
            assert kwargs.get("timeout") == 60 and "stdin" not in kwargs and original_input is None
            input_path = Path(argv[-1])
            raw_input = input_path.read_bytes()
            prefix.with_suffix(".input.bin").write_bytes(raw_input)
            row["decoder_input"] = identity(prefix.with_suffix(".input.bin"))
            row["original_decoder_input"] = dict(path=str(input_path), bytes=len(raw_input), sha256=sha(raw_input))
            actual.update(text=False, check=False, input=b"")
            row.update(stdin_kind="explicit-empty-decoder", actual_text=False,
                       byte_stream_capture=True, actual_check=False)
        row["inherited_fds"] = list(kwargs.get("pass_fds", ()))
        write_json(prefix.with_suffix(".command.json"), row)
        def retain(stdout, stderr):
            for label, raw in (("stdout", stdout), ("stderr", stderr)):
                if raw is None:
                    target = kwargs.get(label)
                    assert hasattr(target, "name") and isinstance(target.name, (str, bytes, os.PathLike))
                    raw = Path(target.name).read_bytes()
                assert isinstance(raw, bytes), type(raw)
                destination = prefix.with_suffix("." + label)
                destination.write_bytes(raw)
                row[label] = identity(destination)
        try:
            completed = original_run(argv, **actual)
            row.update(process_started=True, returncode=completed.returncode)
            retain(completed.stdout, completed.stderr)
            if is_decoder:
                assert input_path.read_bytes() == raw_input
            row["output_capture_complete"] = True
            if is_decoder:
                encoding = "utf-8" if sys.flags.utf8_mode else locale.getencoding()
                def text_stream(raw):
                    return io.TextIOWrapper(io.BytesIO(raw), encoding=encoding, errors="strict", newline=None).read()
                stdout, stderr = text_stream(completed.stdout), text_stream(completed.stderr)
                if completed.returncode:
                    raise subprocess.CalledProcessError(completed.returncode, argv, output=stdout, stderr=stderr)
                return subprocess.CompletedProcess(argv, completed.returncode, stdout, stderr)
            return completed
        except BaseException as error:
            row["error"] = repr(error)
            if isinstance(error, subprocess.TimeoutExpired):
                row.update(process_started=True, timed_out=True)
                retain(error.output or b"", error.stderr or b"")
            elif isinstance(error, FileNotFoundError):
                row["process_started"] = False
                retain(b"", b"")
            elif isinstance(error, subprocess.CalledProcessError) and not row["output_capture_complete"]:
                row.update(process_started=True, returncode=error.returncode)
                retain(error.output or b"", error.stderr or b"")
                row["output_capture_complete"] = True
            raise
        finally:
            row["finished_unix"] = time.time()
            write_json(prefix.with_suffix(".status.json"), row)
            flush()
    def observed_gate(*args):
        state["gate_helper_attempts"] += 1
        state["actual_native_gate_calls"] = None
        flush()
        result = original_gate(*args)
        state["gate_helper_returns"] += 1
        state["actual_native_gate_calls"] = state["gate_helper_returns"]
        state["last_gate_code"] = result[0]
        flush()
        return result
    subprocess.run, unified.gate_call = logged_run, observed_gate
    flush()
    try:
        yield state
        state["status"] = "PASS"
    except BaseException as error:
        state.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        subprocess.run, unified.gate_call = original_run, original_gate
        active[0] = False
        known_decoders = sum(r["process_started"] is True and "decoder_input" in r for r in state["run_calls"])
        unknown_decoders = sum(r["process_started"] is None and "decoder_input" in r for r in state["run_calls"])
        state["actual_decoder_processes"] = known_decoders if not unknown_decoders else None
        state["decoder_process_count_bounds"] = [known_decoders, known_decoders + unknown_decoders]
        state["unknown_run_starts"] = sum(r["process_started"] is None for r in state["run_calls"])
        state["tool_bytes_unchanged"] = all(identity(row["path"]) == row and mode(row["path"]) == state["tool_modes"][name]
            for name,row in tools.items())
        flush()

def check_complete(result, measured_stack):
    assert result["schema"] == SCHEMA and result["status"] == "COMPILED"
    output = Path(result["output"])
    verify_sources(result)
    assert result["qualifications"] == qualifications(result["compilers"])
    assert result["output_files"] == files(output)
    assert result["output_modes"] == output_modes(output)
    assert len(result["commands"]) == 2 and set(result["objects"]) == {"time64"}
    row = result["objects"]["time64"]
    assert (output / "objects/time64.hepta").read_bytes() == role_source("time64")
    assert row["compiler_sha256"] == result["compilers"]["disjoint"]["sha256"]
    for index in range(2):
        call = result["commands"][index]
        assert call["label"] == "time64.compile-" + str(index)
        assert call["started"] and not call["timed_out"] and call["returncode"] == 0
        assert call["environment"] == {"PATH":""} and call["argv"] == [result["compilers"]["disjoint"]["path"]]
        assert identity(call["stdin"]["path"]) == call["stdin"]
        assert Path(call["stdin"]["path"]).read_bytes() == role_source("time64")
        for stream in ("stdout", "stderr"):
            assert identity(call[stream]["path"]) == call[stream]
        assert Path(call["stdout"]["path"]).read_bytes() == Path(row["path"]).read_bytes()
        assert Path(call["stderr"]["path"]).read_bytes() == b""
    inspect_object(row, "time64")
    linked = result["graph"]["linked"]
    assert sha(Path(linked["path"]).read_bytes()) == linked["shared_sha256"]
    assert result["static_text_binding"] == text_bindings([row], linked["path"])
    assert result["stack"] == measured_stack == json.loads((output / "standalone-stack.json").read_bytes())
    measured = result["stack"]
    assert measured["status"] == "PASS"
    assert set(measured["exports"]) == set(EXPORTS)
    assert measured["complete_export_count"] == measured["export_analysis_attempts"] == 5
    assert measured["all_declared_complete_export_graphs_analyzed"] and measured["all_declared_export_analyses_attempted"]
    assert measured["analysis_failures"] == measured["policy_failures"] == {}
    assert measured["aggregate_rejection_after_all_export_attempts"]
    assert measured["required_stack_bytes"] <= 65536
    assert (measured["fixed_stack_bytes"], measured["minimum_capacity_multiple"],
            measured["additional_reserve_bytes"], measured["external_call_return_bytes"]) == (65536, 3, 4096, 8)
    assert all(r["complete_graph_analyzed"] and r["policy_passed"] and
        r["required_stack_bytes"] == 3 * (r["export_stack_bytes"] + 8) + 4096
        for r in measured["exports"].values())
    admission = output / "admission"
    gate = result["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["code"]) == (1, 5, 0, 0)
    payload = (admission / "bundle.bin").read_bytes()
    assert payload == unified.bundle([Path(row["path"]).read_bytes()])
    answer = (admission / "gate-output.bin").read_bytes()
    workspace = (admission / "gate-workspace.bin").read_bytes()
    assert len(answer) == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<4Q", answer, 8) == (1, 5, 0, 0)
    assert answer[40:] == bytes(216) and len(workspace) == 65536
    assert (gate["input_sha256"], gate["output_sha256"], gate["workspace_sha256"]) == (sha(payload), sha(answer), sha(workspace))
    lock = prelink24.load_lock()
    receipt = gate["native_gate"]
    assert receipt["lock_sha256"] == sha(prelink24.LOCK_PATH.read_bytes())
    assert (receipt["object_capacity"], receipt["output_bytes"], receipt["workspace_bytes"]) == (24, 256, 65536)
    assert receipt["compiler_sha256"] == result["compilers"]["core"]["sha256"] == lock["compiler_sha256"]
    assert (admission / "gate.hepta").read_bytes() == prelink24.SOURCE.read_bytes()
    gate_object = (admission / "gate.o").read_bytes()
    assert gate_object == (admission / "gate.stdout").read_bytes()
    assert (admission / "gate.stderr").read_bytes() == b""
    assert sha(gate_object) == receipt["object_sha256"] == lock["object_sha256"]
    raw_text = elf(gate_object)["sections"][".text"]["data"]
    assert raw_text == elf((admission / "gate.so").read_bytes())["sections"][".text"]["data"]
    assert sha(raw_text) == receipt["loaded_complete_text_sha256"] == lock["text_sha256"]
    assert receipt["loaded_complete_text_unchanged"]
    observed = json.loads((output / "execution/report.json").read_bytes())
    assert observed == result["execution"] and observed["status"] == "PASS"
    assert observed["tool_bytes_unchanged"] and not observed["unknown_run_starts"]
    for name, tool in observed["tools"].items():
        assert identity(tool["path"]) == tool and mode(tool["path"]) == observed["tool_modes"][name]
    assert observed["gate_helper_attempts"] == observed["gate_helper_returns"] == observed["actual_native_gate_calls"] == 1
    assert observed["last_gate_code"] == 0 and observed["actual_decoder_processes"] == 1
    assert observed["library_loads"] == [str((admission / "gate.so").resolve()), None]
    assert len(observed["run_calls"]) == 7 and len(observed["process_events"]) == 9
    for call in observed["run_calls"]:
        assert call["process_started"] is True and call["returncode"] == 0
        assert not call["timed_out"] and call["output_capture_complete"]
        for name in ("stdin", "stdout", "stderr"):
            assert identity(call[name]["path"]) == call[name]
        if "decoder_input" in call:
            assert identity(call["decoder_input"]["path"]) == call["decoder_input"]
            assert Path(call["decoder_input"]["path"]).read_bytes() == elf(Path(linked["path"]).read_bytes())["sections"][".text"]["data"]
    core_calls = [c for c in observed["run_calls"] if c["argv"] == [result["compilers"]["core"]["path"]]]
    assert len(core_calls) == 1 and core_calls[0]["requested_environment"] == {"PATH":""}
    assert Path(core_calls[0]["stdin"]["path"]).read_bytes() == prelink24.SOURCE.read_bytes()
    assert Path(core_calls[0]["stdout"]["path"]).read_bytes() == gate_object
    assert result["actual_hia_compiler_processes"] == 3 and result["actual_native_gate_calls"] == 1
    assert result["actual_decoder_processes"] == 1
    for name in ("subject_host_calls", "privileged_subject_operations", "guest_executions", "physical_page_accesses"):
        assert result[name] == 0
    assert not result["subject_library_loaded"] and not result["default_runtime_adopted"]
    return result

def build(output, *, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="RUNNING", output=str(output), commands=[], objects={},
        actual_hia_compiler_processes=0, actual_native_gate_calls=0, actual_decoder_processes=0,
        subject_library_loaded=False, subject_host_calls=0, privileged_subject_operations=0,
        guest_executions=0, physical_page_accesses=0, default_runtime_adopted=False,
        full_linux_acceptance="HOLD")
    observed = None
    try:
        result["binding"] = source_binding()
        result["source_inputs"], result["source_modes"] = snapshot_sources(output)
        paths = dict(core=Path(core_compiler).resolve(),
            disjoint=Path(disjoint_compiler_dir).resolve() / "compiler-rebuilt-2")
        result["compilers"] = {name:identity(path) for name, path in paths.items()}
        result["qualifications"] = qualifications(result["compilers"])
        result["python"] = identity(Path(sys.executable).resolve())
        result["python_version"] = sys.version
        admission = output / "admission"
        admission.mkdir()
        with execution_records(output / "execution", compilers=result["compilers"], gate_directory=admission) as observed:
            result["objects"]["time64"] = compile_pair(result, output, paths["disjoint"])
            rows = [result["objects"]["time64"]]
            result["graph"] = admit_and_link_static(paths["core"], admission, rows)
            result["static_text_binding"] = text_bindings(rows, result["graph"]["linked"]["path"])
            result["stack"] = measure_stack(result["graph"]["linked"]["path"], receipt_path=output / "standalone-stack.json")
        compiler_events = [e for e in observed["process_events"] if e["executable"] in {str(p) for p in paths.values()}]
        assert len(compiler_events) == 3 and all(e["environment"] == {"PATH":""} for e in compiler_events)
        result.update(execution=observed, actual_hia_compiler_processes=3, actual_native_gate_calls=1,
            actual_decoder_processes=1, status="COMPILED")
        result["output_files"], result["output_modes"] = files(output), output_modes(output)
        check_complete(result, result["stack"])
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        if observed is not None:
            result["execution"] = observed
        if result["status"] != "COMPILED":
            known = sum(c.get("started") is True for c in result["commands"])
            possible = sum(c.get("started") is not True and any(e["argv"] == c["argv"]
                for e in (observed or {}).get("process_events", [])) for c in result["commands"])
            core = result.get("compilers", {}).get("core", {}).get("path")
            for call in (observed or {}).get("run_calls", []):
                if call["argv"] == [core]:
                    known += call["process_started"] is True
                    possible += call["process_started"] is None
            result["actual_hia_compiler_processes"] = known if not possible else None
            result["hia_process_count_bounds"] = [known, known + possible]
            result["actual_native_gate_calls"] = (observed or {}).get("actual_native_gate_calls", 0)
            result["actual_decoder_processes"] = (observed or {}).get("actual_decoder_processes", 0)
        result["output_files"], result["output_modes"] = files(output), output_modes(output)
        write_json(output / "report.json", result)
    return result

def verify(report_path, *, output):
    report_path, output = Path(report_path).resolve(), Path(output).resolve()
    result = json.loads(report_path.read_bytes())
    graph = Path(result["output"]).resolve()
    assert not output.is_relative_to(graph) and not graph.is_relative_to(output)
    output.mkdir(parents=True, exist_ok=False)
    audit = dict(schema=SAVED_SCHEMA, status="RUNNING", original_report=identity(report_path),
        original_hia_compiler_processes=result.get("actual_hia_compiler_processes"),
        actual_new_hia_compiler_processes=0, actual_new_native_gate_calls=0,
        actual_new_subject_library_loads=0, actual_new_subject_calls=0,
        actual_new_privileged_operations=0, actual_new_guest_executions=0)
    observed = None
    try:
        before_files, before_modes = files(graph), output_modes(graph)
        before_source = {str(p):dict(**identity(p), mode=mode(p)) for p in source_paths()}
        before_tools = qualifications(result["compilers"])
        check_complete(result, result["stack"])
        with execution_records(output / "execution") as observed:
            measured = measure_stack(result["graph"]["linked"]["path"], receipt_path=output / "standalone-stack.json")
        assert observed["actual_decoder_processes"] == 1
        assert len(observed["process_events"]) == len(observed["run_calls"]) == 1
        assert not observed["library_loads"] and observed["actual_native_gate_calls"] == 0
        assert observed["tool_bytes_unchanged"] and not observed["unknown_run_starts"]
        check_complete(result, measured)
        assert identity(report_path) == audit["original_report"]
        assert files(graph) == before_files and output_modes(graph) == before_modes
        assert {str(p):dict(**identity(p), mode=mode(p)) for p in source_paths()} == before_source
        assert qualifications(result["compilers"]) == before_tools
        audit.update(status="PASS", new_decoder_processes=1, complete_exports=5,
            graph_files=len(before_files) + 1, source_files=len(before_source),
            qualification_files=len(before_tools["files"]), all_original_bytes_and_modes_unchanged=True,
            measured_stack=measured, execution=observed)
    except BaseException as error:
        audit.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        if observed is not None:
            audit["execution"] = observed
            audit["new_decoder_processes"] = observed.get("actual_decoder_processes")
        audit["output_files"], audit["output_modes"] = files(output), output_modes(output)
        write_json(output / "report.json", audit)
    return audit

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def command(result,output,label,argv,*,input_bytes=None,env=None,timeout=90,pass_fds=()):
    """Record process creation/return separately, including genuine failures."""
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(output),environment=env,
      launch_attempted=True,started=False,returncode=None,timed_out=False)
    result['commands'].append(row);write_json(output/'report.json',result)
    start=time.monotonic();process=None
    try:
        process=subprocess.Popen(row['argv'],cwd=output,env=env,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
          stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,pass_fds=pass_fds)
        row['started']=True;write_json(output/'report.json',result)
        try:stdout,stderr=process.communicate(input_bytes,timeout=timeout)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;process.kill();stdout,stderr=process.communicate()
        row['returncode']=process.returncode
        for stream,raw in (('stdout',stdout),('stderr',stderr)):
            p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        assert not row['timed_out'] and row['returncode']==0,row
        return stdout
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill();stdout,stderr=process.communicate();row['returncode']=process.returncode
            for stream,raw in (('stdout',stdout),('stderr',stderr)):
                p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        raise
    finally:
        row['elapsed_seconds']=time.monotonic()-start;write_json(output/'report.json',result)

def files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def local_imports(paths):
 seen=set();pending=list(paths)
 while pending:
  path=Path(pending.pop()).resolve()
  if path in seen:continue
  assert path.is_file() and path.is_relative_to(ROOT),str(path)
  seen.add(path)
  if path.suffix!=".py":continue
  for node in ast.walk(ast.parse(path.read_bytes())):
   names=[]
   if isinstance(node,ast.Import):names=[x.name for x in node.names]
   elif isinstance(node,ast.ImportFrom) and node.module:
    names=[node.module,*(node.module+"."+x.name for x in node.names)]
   for name in names:
    suffix=Path(*name.split(".")).with_suffix(".py")
    for candidate in (ROOT/suffix,ROOT/"tests"/suffix,ROOT/"tools"/suffix):
     if candidate.is_file():pending.append(candidate)
 return seen

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("core-compiler", "disjoint-compiler-dir", "output", "verify-report"):
        parser.add_argument("--" + name)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert args.output
    if args.verify_report:
        assert not args.core_compiler and not args.disjoint_compiler_dir
        result = verify(args.verify_report, output=args.output)
        summary = dict(operation="SAVED_READBACK", status=result["status"],
            new_hia_compilers=0, new_native_gates=0, new_decoders=result["new_decoder_processes"])
    else:
        assert args.core_compiler and args.disjoint_compiler_dir
        result = build(args.output, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
        summary = dict(operation="FRESH_BUILD", status=result["status"],
            new_hia_compilers=result["actual_hia_compiler_processes"],
            new_native_gates=result["actual_native_gate_calls"], new_decoders=result["actual_decoder_processes"])
    summary.update(objects=1, exports=5, subject_host_calls=0, subject_library_loads=0,
        privileged_subject_operations=0, guest_executions=0, default_runtime_adopted=False)
    print(json.dumps(summary, sort_keys=True))

if __name__ == "__main__":
    main()
