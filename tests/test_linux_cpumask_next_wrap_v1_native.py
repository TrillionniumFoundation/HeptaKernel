#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native cpumask_next_wrap qualification and strictly file-based saved replay.

Consumes one completed C reference report without rebuilding C. Every retained
row keeps actual int/unsigned-int C signatures, full HIA u64 returns, complete
independent owners, physical-domain refusals and per-side observed carry.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import ctypes as C
import gzip
import io
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time
import traceback

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Native qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_cpumask_next_wrap_v1 as author
import linux_cpumask_next_wrap_v1_cases as catalog
import linux_cpumask_next_wrap_v1_reference as reference
import linux_cpumask_next_wrap_v1_memory as memory
import hia_primitives_native as native
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes

require, sha, strict = reference.require, reference.sha, reference.strict
identity, save, same = reference.identity, reference.save, reference.same
SCHEMA = "heptakernel.linux-cpumask-next-wrap-native.v1"
EXPORTS, VARIANTS = author.EXPORTS, author.VARIANTS
SUPPORT_PINS = {
    "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
    "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c"),
}
_SIGNALS = []


def note_signal(number, _frame):
    _SIGNALS.append(number)


def checkpoint():
    if _SIGNALS:
        raise InterruptedError("Recorded termination signals: " + repr(_SIGNALS))


def event(stream, row):
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    stream.flush()


def artifact_inventory(output):
    output = Path(output)
    rows = {}
    for path in sorted(output.rglob("*")):
        if path.is_file() and path != output / "report.json":
            require(path.resolve(strict=True) == path, "Linked campaign artifact")
            rows[str(path.relative_to(output))] = dict(identity(path), mode=reference.mode(path))
    return rows


def frozen_source_contract():
    author.verify_inputs()
    require(reference.checked_lock()["exports"] == list(reference.EXPORTS), "Original exports changed")
    result = {}
    for variant in VARIANTS:
        source_name, abi_name = author.paths(variant)
        raw = (ROOT / source_name).read_bytes()
        same(strict((ROOT / abi_name).read_bytes()), author.contract(variant, raw),
             "Frozen source ABI differs: " + variant)
        result[variant] = dict(source=identity(ROOT / source_name), abi=identity(ROOT / abi_name))
    return dict(variants=result, source_generation_runs=0,
                validation="Read frozen author-r1 outputs, full source pins and ABI only")


def source_paths():
    for name, expected in SUPPORT_PINS.items():
        raw = (ROOT / name).read_bytes()
        require((len(raw), sha(raw)) == expected, "Original transport/replay helper changed")
    initial = set(author.source_paths()) | set(reference.source_paths()) | set(catalog.source_paths())
    initial.update((Path(__file__).resolve(), Path(memory.__file__).resolve(),
                    ROOT / "docs/native-linux-cpumask-next-wrap-v1.md",
                    ROOT / "compatibility/hia-toolchain-lock.json",
                    ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json",
                    native.prelink.LOCK_PATH, native.prelink.SOURCE, native.stack.POLICY,
                    *native.disjoint.input_paths()))
    lock = strict(native.prelink.LOCK_PATH.read_bytes())
    initial.update(ROOT / name for name in lock.get("source_inputs", {}))
    return sorted(transport.local_imports(initial))


def inputs():
    result = {}
    for path in source_paths():
        require(path.resolve(strict=True) == path and path.is_relative_to(ROOT), "Indirect or external source")
        result[str(path.relative_to(ROOT))] = dict(identity(path), mode=reference.mode(path))
    return result


def snapshot(output, frozen):
    for name, row in frozen.items():
        path = output / "source-inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (ROOT / name).read_bytes()
        require((len(raw), sha(raw)) == (row["bytes"], row["sha256"]), "Source changed during snapshot")
        path.write_bytes(raw)
        path.chmod(row["mode"])


def verify_sources(output, frozen):
    same(frozen, inputs(), "Native source closure changed")
    for name, row in frozen.items():
        path = Path(output) / "source-inputs" / name
        require(path.resolve(strict=True) == path and path.read_bytes() == (ROOT / name).read_bytes(),
                "Native source snapshot changed: " + name)
        same(reference.mode(path), row["mode"], "Snapshot source mode changed")


class CompilerAttempts:
    def __init__(self, output, core, directory):
        self.path = output / "compiler-attempts.jsonl"
        self.stream = self.path.open("x")
        self.gate_path = output / "prelink-attempts.jsonl"
        try:
            self.gate_stream = self.gate_path.open("x")
        except BaseException:
            self.stream.close()
            raise
        self.gate_attempts = self.gate_returns = 0
        self.original_gate = self.gate_wrapper = None
        self.compilers = {str(Path(core).resolve()): "gate",
                          str(Path(directory).resolve() / "compiler-rebuilt-2"): "subject"}
        self.active = False
        self.completed = False
        self.variant = None
        self.count = 0

    def __enter__(self):
        self.original_gate = native.gate_call
        require(Path(self.original_gate.__code__.co_filename).resolve() == ROOT / "tests/hia_link_scalar_support.py",
                "Original prelink helper source changed")
        self.gate_wrapper = self.observe_gate
        try:
            sys.addaudithook(self.observe)
            native.gate_call = self.gate_wrapper
            self.active = True
        except BaseException:
            self.stream.close()
            self.gate_stream.close()
            raise
        return self

    def observe(self, name, args):
        if not self.active or name != "subprocess.Popen":
            return
        executable, argv, _cwd, _environment = args
        executable = os.fsdecode(executable)
        if executable not in self.compilers:
            return
        event(self.stream, dict(index=self.count, variant=self.variant,
              kind=self.compilers[executable], argv=list(map(os.fsdecode, argv))))
        self.count += 1

    def observe_gate(self, function, raw):
        require(self.active, "Prelink observation scope is not active")
        checkpoint()
        index = self.gate_attempts
        event(self.gate_stream, dict(index=index, variant=self.variant, event="attempt",
              bundle_bytes=len(raw), bundle_sha256=sha(raw)))
        self.gate_attempts += 1
        result = self.original_gate(function, raw)
        self.gate_returns += 1
        code, answer, workspace = result
        event(self.gate_stream, dict(index=index, variant=self.variant, event="return",
              code=code, answer_bytes=len(answer), answer_sha256=sha(answer),
              workspace_bytes=len(workspace), workspace_sha256=sha(workspace)))
        return result

    def __exit__(self, kind, value, tb):
        self.active = False
        try:
            require(native.gate_call is self.gate_wrapper, "Prelink observer ownership changed")
            native.gate_call = self.original_gate
            self.completed = kind is None
        finally:
            self.stream.close()
            self.gate_stream.close()

    def receipt(self):
        return dict(attempted_compiler_processes=self.count,
                    scope_completed=self.completed, active=self.active,
                    journal=identity(self.path), observation="subprocess.Popen once per compiler attempt")


    def prelink_receipt(self):
        complete = self.gate_attempts == self.gate_returns
        return dict(helper_attempts=self.gate_attempts, completed_helper_returns=self.gate_returns,
                    actual_calls=self.gate_returns if complete else None,
                    count_status="COMPLETE" if complete else "UNKNOWN_AFTER_HELPER_ATTEMPT",
                    scope_completed=self.completed, active=self.active,
                    original_helper=identity(ROOT / "tests/hia_link_scalar_support.py"),
                    journal=identity(self.gate_path),
                    observation="Original helper invoked unchanged; complete return proves one call")


def build(output, core, directory):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), "Fresh external HIA build output required")
    frozen, contract = inputs(), frozen_source_contract()
    output.mkdir(parents=True, mode=0o700)
    snapshot(output, frozen)
    report = dict(schema=SCHEMA + ".build", status="BUILDING", output=str(output),
                  source_inputs=frozen, frozen_source_contract=contract, builds={},
                  hia_compiler_processes=0, native_prelink_calls=0,
                  attempted_compiler_processes=0, subject_calls=0, original_c_compilations=0,
                  guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    observer = None
    try:
        observer = CompilerAttempts(output, core, directory)
        with observer:
            for variant in VARIANTS:
                checkpoint()
                observer.variant = variant
                source = ROOT / author.paths(variant)[0]
                built = native.build(output / variant, source, EXPORTS, core, directory)
                report["builds"][variant] = identity(output / variant / "report.json")
                report["hia_compiler_processes"] += built["subject_compiler_invocations"] + built["gate_compiler_invocations"]
                report["native_prelink_calls"] = observer.gate_returns
                report["attempted_compiler_processes"] = observer.count
                save(output / "report.json", report)
        checkpoint()
        verify_sources(output, frozen)
        report.update(status="COMPILED", compiler_attempts=observer.receipt(),
                      attempted_compiler_processes=observer.count,
                      output_files=artifact_inventory(output))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        if observer is not None:
            report["compiler_attempts"] = observer.receipt()
            report["attempted_compiler_processes"] = observer.count
            report["prelink_attempts"] = observer.prelink_receipt()
            report["native_prelink_calls"] = report["prelink_attempts"]["actual_calls"]
        report["received_signals"] = list(_SIGNALS)
        if _SIGNALS:
            report["status"] = "FAIL"
        save(output / "report.json", report)
    return report


def verify_build(path):
    path = Path(path).resolve(strict=True)
    report = strict(path.read_bytes())
    output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".build"
            and report["status"] == "COMPILED", "Incomplete cpumask HIA build")
    verify_terminal(report, "build")
    verify_sources(output, report["source_inputs"])
    same(report["frozen_source_contract"], frozen_source_contract(), "Frozen HIA source contract changed")
    require(set(report["builds"]) == set(VARIANTS), "Incomplete module inventory")
    common_tools = None
    for variant in VARIANTS:
        row = report["builds"][variant]
        transport.check_identity(row)
        require(Path(row["path"]) == output / variant / "report.json", "Unexpected build child location")
        built = strict(Path(row["path"]).read_bytes())
        same(built["source"], identity(ROOT / author.paths(variant)[0]), "Compiled source changed")
        same(built["exports"], EXPORTS, "HIA exported ABI changed")
        tools = dict(core=built["core"], compiler=built["compiler"])
        if common_tools is None:
            common_tools = tools
        same(tools, common_tools, "Build modules do not share their recorded compiler inputs")
        native.verify_build(built)
        for key in ("subject_calls", "subject_library_loads", "guest_executions"):
            same(built[key], 0, "Build crossed a subject boundary")
    for key, value in (("hia_compiler_processes", 18), ("attempted_compiler_processes", 18),
                       ("native_prelink_calls", 6), ("subject_calls", 0),
                       ("original_c_compilations", 0), ("guest_executions", 0),
                       ("full_linux_acceptance", "HOLD"), ("received_signals", [])):
        same(report[key], value, "HIA build count/scope changed: " + key)
    attempts = report["compiler_attempts"]
    transport.check_identity(attempts["journal"])
    require(Path(attempts["journal"]["path"]) == output / "compiler-attempts.jsonl", "Attempt journal location changed")
    rows = [strict(line) for line in Path(attempts["journal"]["path"]).read_bytes().splitlines()]
    require(len(rows) == 18, "Incomplete actual compiler attempt journal")
    for index, row in enumerate(rows):
        same(row["index"], index, "Compiler attempt index changed")
        require(row["variant"] in VARIANTS and row["kind"] in ("gate", "subject"), "Unknown compiler attempt role")
        require(type(row["argv"]) is list and row["argv"] and all(type(x) is str for x in row["argv"]),
                "Untyped compiler attempt argv")
        child = strict(Path(report["builds"][row["variant"]]["path"]).read_bytes())
        expected_compiler = child["core" if row["kind"] == "gate" else "compiler"]["path"]
        same(row["argv"], [expected_compiler], "Actual compiler argv differs from the original single-input invocation")
    for variant in VARIANTS:
        counts = Counter(row["kind"] for row in rows if row["variant"] == variant)
        same(dict(counts), {"subject": 2, "gate": 1}, "Module compiler attempt inventory differs")
    same(attempts, dict(attempted_compiler_processes=18, scope_completed=True, active=False,
                       journal=identity(output / "compiler-attempts.jsonl"),
                       observation="subprocess.Popen once per compiler attempt"),
         "Compiler attempt audit scope changed")
    gate_receipt = report["prelink_attempts"]
    same(gate_receipt, dict(helper_attempts=6, completed_helper_returns=6,
         actual_calls=6, count_status="COMPLETE", scope_completed=True, active=False,
         original_helper=identity(ROOT / "tests/hia_link_scalar_support.py"),
         journal=identity(output / "prelink-attempts.jsonl"),
         observation="Original helper invoked unchanged; complete return proves one call"),
         "Original prelink attempt/return receipt changed")
    gate_rows = [strict(line) for line in (output / "prelink-attempts.jsonl").read_bytes().splitlines()]
    require(len(gate_rows) == 12, "Incomplete original prelink journal")
    for index, variant in enumerate(VARIANTS):
        admission = output / variant / "admission"
        bundle_raw = (admission / "bundle.bin").read_bytes()
        answer = (admission / "gate-output.bin").read_bytes()
        workspace = (admission / "gate-workspace.bin").read_bytes()
        same(gate_rows[2*index], dict(index=index, variant=variant, event="attempt",
             bundle_bytes=len(bundle_raw), bundle_sha256=sha(bundle_raw)), "Original prelink input changed")
        same(gate_rows[2*index+1], dict(index=index, variant=variant, event="return",
             code=0, answer_bytes=len(answer), answer_sha256=sha(answer),
             workspace_bytes=len(workspace), workspace_sha256=sha(workspace)),
             "Original prelink complete return changed")
    same(report["output_files"], artifact_inventory(output), "Complete HIA build artifacts changed")
    return report


def runtime_identity():
    require(sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"),
            "Linux x86-64 is required")
    require(sys.byteorder == "little" and C.sizeof(C.c_void_p) == C.sizeof(C.c_ulong) ==
            C.sizeof(C.c_uint64) == 8 and C.sizeof(C.c_int) == C.sizeof(C.c_uint) == 4,
            "Little-endian LP64 int/unsigned-int ABI required")
    require(hasattr(os, "memfd_create"), "Sealed native transport requires memfd_create")
    require(os.environ.get("LC_ALL") == os.environ.get("LANG") == "C", "Run with LC_ALL=C LANG=C")
    return dict(python=identity(Path(sys.executable).resolve()), version=sys.version,
                platform=sys.platform, machine=platform.machine(), byteorder=sys.byteorder,
                pointer_bytes=8, unsigned_long_bytes=8, int_bytes=4, unsigned_int_bytes=4,
                locale=dict(LC_ALL="C", LANG="C"))


def c_exports():
    expected = {name: dict(result="unsigned-int32", parameters=["signed-int32", "const-cpumask-pointer"],
                          original_struct_bytes=8 if capacity == 64 else 16,
                          original_struct_alignment=8)
                for name, capacity in zip(reference.EXPORTS, (64, 65), strict=True)}
    same(reference.c_signatures(), expected, "Original C ABI changed")
    return {name: ([C.c_int, C.POINTER(memory.mask_type(capacity))], C.c_uint)
            for name, capacity in zip(reference.EXPORTS, (64, 65), strict=True)}


def expected_library(path):
    raw = Path(path).read_bytes()
    text = native.elf(raw)["sections"][".text"]["data"]
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(text),
                text_sha256=sha(text), seals=sum(getattr(transport.fcntl, n) for n in transport.SEAL_NAMES))


def verify_library(receipt, path, exports, *, hia):
    require(type(receipt) is dict and set(receipt) == {"file", "sealed_path", "text_base", "binding", "exports"},
            "Wrong sealed-library receipt fields")
    same(receipt["file"], identity(path), "Sealed original library identity changed")
    same(receipt["exports"], list(exports), "Sealed export set changed")
    raw = Path(path).read_bytes()
    if hia:
        native.hia_ordinary_elf.validate(raw, native.elf(raw), list(exports))
    else:
        native.inspect_oracle_library(path, exports)
    same(receipt["binding"], expected_library(path), "Whole sealed file/text binding changed")
    catalog.integer(receipt["text_base"], 1, catalog.U64, "loaded text_base")
    require(type(receipt["sealed_path"]) is str and receipt["sealed_path"].startswith("/proc/self/fd/")
            and receipt["sealed_path"].rsplit("/", 1)[1].isdigit(), "Missing sealed loader path")


class RuntimeLoads:
    """Actual dlopen attempts, with process scope separate from subject images."""
    def __init__(self, output, expected):
        self.path = output / "library-attempts.jsonl"
        self.stream = self.path.open("x")
        self.expected = {}
        for label, path in expected.items():
            raw = Path(path).read_bytes()
            self.expected.setdefault((len(raw), sha(raw)), []).append(label)
        self.active = False
        self.completed = False
        self.subject_attempts = 0
        self.process_attempts = 0
        self.rejected = 0

    def __enter__(self):
        self.active = True
        sys.addaudithook(self.observe)
        return self

    def observe(self, name, args):
        if not self.active:
            return
        if name in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.posix_spawnp",
                    "os.fork", "os.forkpty", "pty.spawn"):
            self.rejected += 1
            event(self.stream, dict(event=name, allowed=False, reason="No child process inside target phase"))
            raise RuntimeError("Target phase attempted a process: " + name)
        if name != "ctypes.dlopen":
            return
        require(len(args) == 1, "Unexpected ctypes load event")
        path = args[0]
        if path is None:
            self.process_attempts += 1
            event(self.stream, dict(event=name, allowed=True, kind="process-scope", path=None))
            return
        try:
            require(type(path) is str and path.startswith("/proc/self/fd/")
                    and path.rsplit("/", 1)[1].isdigit(), "Unsealed target library load")
            raw = Path(path).read_bytes()
            key = (len(raw), sha(raw))
            require(key in self.expected, "Unexpected sealed target image")
        except BaseException as error:
            self.rejected += 1
            event(self.stream, dict(event=name, allowed=False, reason=repr(error)))
            raise
        self.subject_attempts += 1
        event(self.stream, dict(event=name, allowed=True, kind="subject", path=path,
              bytes=len(raw), sha256=key[1], matching_labels=sorted(self.expected[key])))

    def __exit__(self, kind, value, tb):
        self.active = False
        self.completed = kind is None
        self.stream.close()

    def receipt(self):
        return dict(subject_dlopen_attempts=self.subject_attempts,
                    process_scope_dlopen_attempts=self.process_attempts,
                    rejected_attempts=self.rejected, active=self.active,
                    scope_completed=self.completed, journal=identity(self.path))


def protected_cases():
    rows = []
    for capacity in (64, 65):
        physical = catalog.physical_bytes(capacity) * 8
        fixtures = [
            ("zero-start", (), -1), ("zero-zero", (), 0),
            ("zero-63", (), 63), ("zero-64", (), 64),
            ("zero-127", (), 127), ("zero-128", (), 128),
            ("zero-negative", (), -2), ("negative-hit", (0,), -2),
            ("last-from-start", (physical - 1,), -1),
            ("last-wrap", (physical - 1,), 127),
            ("boundary63", (63,), 62), ("two-ends", (0, physical - 1), 0),
        ]
        if capacity == 65:
            fixtures.extend((("boundary64", (64,), 63), ("tail65", (65,), 65),
                             ("tail70", (70,), 70), ("clamped-tail127", (127,), 126)))
        for label, bits, cursor in fixtures:
            rows.append(catalog.make_case("protected-n%d-%s" % (capacity, label), capacity,
                        catalog.mask_for_bits(capacity, bits), catalog.raw_for_signed(cursor, 0xBADC0FFE),
                        tags=("protected-readonly",)))
        rows.append(catalog.make_case("protected-n%d-suffix-exhaustion" % capacity,
                    capacity, bytes(catalog.physical_bytes(capacity)).hex(),
                    catalog.raw_for_signed(physical), suffix_hex="ff0102030405060708090a",
                    tags=("protected-readonly", "suffix-not-C-array")))
    return rows


def raw_null_cases():
    rows = []
    for capacity in (64, 65):
        extent = catalog.physical_bytes(capacity)
        for index, captured in enumerate((0, extent - 1, catalog.MAX_VIEW + 1, catalog.U64)):
            rows.append(catalog.make_case("null-n%d-shape-%d" % (capacity, index), capacity,
                        bytes(extent).hex(), catalog.raw_for_signed(-1),
                        captured_length=captured, tags=("raw-null", "metadata-no-access")))
        rows.append(catalog.make_case("null-n%d-int-max" % capacity, capacity, bytes(extent).hex(),
                    catalog.raw_for_signed(catalog.INT_MAX, catalog.U32),
                    tags=("raw-null", "signed-overflow-no-access")))
    return rows


def walk_plan(visit, *, protected):
    """The visitor returns actual/saved observations; only those values feed carry."""
    index = 0
    def one(kind, variant, hia_case, c_case, *, raw_null=False, carry_before=None,
            retain_key=None, allocation_index=None, stream_last=False):
        nonlocal index
        catalog.validate_case(hia_case)
        catalog.validate_case(c_case)
        spec = dict(kind=kind, variant=variant, hia_case=hia_case, c_case=c_case,
                    allocation_index=index if allocation_index is None else allocation_index,
                    raw_null=raw_null, carry_before=carry_before,
                    retain_key=retain_key, stream_last=stream_last)
        result = visit(index, spec)
        index += 1
        return result
    for case in protected_cases() if protected else catalog.cases():
        one("case", "correct", case, case)
    if protected:
        for case in raw_null_cases():
            require(case["reason"] in ("bad_view", "c_int_overflow") and not case["c_defined"],
                    "Only proven pre-load metadata refusals may use NULL")
            one("raw_null", "correct", case, case, raw_null=True)
    else:
        for variant, witness in catalog.control_witnesses().items():
            case = witness["case"]
            require(case["c_defined"], "Incorrect control must have an original defined C path")
            one("control", variant, case, case)
        for seed in catalog.stream_seeds():
            before = {"hia": None, "c": None}
            allocation_index = index
            for step in range(seed["steps"]):
                hia_case = catalog.materialize_stream_step(seed, step, side="hia", previous=before["hia"])
                c_case = catalog.materialize_stream_step(seed, step, side="c", previous=before["c"])
                require(hia_case["c_defined"] and c_case["c_defined"], "Carry fixture left the defined C domain")
                row = one("carry", "correct", hia_case, c_case, carry_before=copy.deepcopy(before),
                          retain_key=seed["id"], allocation_index=allocation_index,
                          stream_last=step + 1 == seed["steps"])
                before = {
                    "hia": catalog.carry_record(seed, step, row["hia"]["value"], "hia"),
                    "c": catalog.carry_record(seed, step, row["c"]["value"], "c"),
                }
    return index


def signature(side, capacity):
    if side == "hia":
        return dict(result="unsigned-int64", parameters=["void-pointer", "unsigned-int64", "unsigned-int64"])
    require(side == "c", "Unknown observation side")
    return reference.c_signatures()["oracle_cpumask_next_wrap_nr%d" % capacity]


def entry_name(side, capacity):
    return catalog.ENTRIES[capacity] if side == "hia" else "oracle_cpumask_next_wrap_nr%d" % capacity


def arguments(side, case, address):
    if side == "hia":
        return [address, case["captured_length"], case["raw_n"]]
    return [catalog.normalized_cursor(case["raw_n"]), address]


def typed_result(side, value):
    catalog.integer(value, 0, catalog.U64 if side == "hia" else catalog.U32, "actual " + side + " return")


OBSERVATION_KEYS = {"called", "entry", "signature", "argv", "before", "after", "value",
                    "library_before", "library_after", "skip_reason"}


def invoke(index, side, library, owner, case, events, counts, *, raw_null=False):
    audit.deny_subject_execution(side + "-entry")
    name = entry_name(side, case["capacity"])
    declared = signature(side, case["capacity"])
    called = side == "hia" or (case["c_defined"] and not raw_null)
    if not called:
        return dict(called=False, entry=name, signature=declared, argv=None, before=None, after=None,
                    value=None, library_before=None, library_after=None, skip_reason=case["reason"])
    before = None if raw_null else owner.snapshot()
    argv = arguments(side, case, 0 if raw_null else owner.address)
    binding = library.check()
    function = library.functions[name]
    expected_types, result_type = (([C.c_void_p, C.c_uint64, C.c_uint64], C.c_uint64)
                                   if side == "hia" else c_exports()[name])
    require(function.argtypes == expected_types and function.restype is result_type,
            "Actual ctypes signature changed before entry")
    event(events, dict(index=index, side=side, entry=name, signature=declared, event="attempt",
                      argv=argv, library_sha256=binding["file_sha256"]))
    counts[side + "_attempts"] += 1
    if side == "hia":
        value = function(*argv)
    else:
        value = function(argv[0], C.cast(argv[1], C.POINTER(memory.mask_type(case["capacity"]))))
    counts[side + "_returns"] += 1
    event(events, dict(index=index, side=side, entry=name, signature=declared, event="return",
                      value=value, library_sha256=binding["file_sha256"]))
    typed_result(side, value)
    return dict(called=True, entry=name, signature=declared, argv=argv, before=before,
                after=None if raw_null else owner.snapshot(), value=value,
                library_before=binding, library_after=library.check(), skip_reason=None)


def verify_observation(observed, side, case, spec, library, *, protected):
    require(type(observed) is dict and set(observed) == OBSERVATION_KEYS, "Observation fields changed")
    called = side == "hia" or (case["c_defined"] and not spec["raw_null"])
    same(observed["called"], called, "C defined-domain invocation gate changed")
    same(observed["entry"], entry_name(side, case["capacity"]), "Observed entry changed")
    same(observed["signature"], signature(side, case["capacity"]), "Observed real ABI changed")
    if not called:
        same(observed, dict(called=False, entry=entry_name(side, case["capacity"]),
             signature=signature(side, case["capacity"]), argv=None, before=None, after=None,
             value=None, library_before=None, library_after=None, skip_reason=case["reason"]),
             "Skipped C observation contains a call or fabricated value")
        return
    typed_result(side, observed["value"])
    same(observed["skip_reason"], None, "Completed entry has a skip reason")
    same(observed["library_before"], library["binding"], "Observed library binding differs")
    same(observed["library_after"], library["binding"], "Observed loaded text changed")
    if spec["raw_null"]:
        require(protected and side == "hia" and case["reason"] in ("bad_view", "c_int_overflow"),
                "NULL transport crossed its no-access scope")
        same(observed["before"], None, "NULL transport has a fabricated owner")
        same(observed["after"], None, "NULL transport has a fabricated owner")
        address = 0
    else:
        for moment in ("before", "after"):
            memory.verify_snapshot(observed[moment], case, spec["allocation_index"], side=side, protected=protected)
        same(observed["after"], observed["before"], "Complete readonly owner changed")
        address = memory.snapshot_address(observed["before"])
    same(observed["argv"], arguments(side, case, address), "Actual full raw/typed ABI argument words changed")
    expected = case["expected_u64"]
    if side == "hia" and spec["kind"] == "control":
        expected = catalog.control_witnesses()[spec["variant"]]["wrong_expected_u64"]
        require(expected != case["expected_u64"], "Incorrect control lost its witness")
    same(observed["value"], expected, "Observed target return differs")


def verify_row(row, index, spec, libraries, *, protected, prior):
    require(type(row) is dict and set(row) == {"index", "spec", "hia", "c"}, "Observation row fields changed")
    same(row["index"], index, "Observation index changed")
    same(row["spec"], spec, "Frozen case, complete raw scalar or actual-carry input changed")
    for side, label in (("hia", spec["variant"]), ("c", "c")):
        verify_observation(row[side], side, spec[side + "_case"], spec, libraries[label], protected=protected)
    if row["hia"]["called"] and row["c"]["called"] and not spec["raw_null"]:
        first, second = row["hia"]["before"], row["c"]["before"]
        require(first["allocation_base"] + first["allocation_bytes"] <= second["allocation_base"]
                or second["allocation_base"] + second["allocation_bytes"] <= first["allocation_base"],
                "Actual HIA and C complete owners overlap")
    if spec["kind"] == "control":
        require(row["hia"]["value"] != row["c"]["value"], "Incorrect HIA implementation was not distinguished")
    if spec["retain_key"] is not None:
        old = prior.get(spec["retain_key"])
        if old is not None:
            for side in ("hia", "c"):
                same(row[side]["before"], old[side]["after"], "Retained complete owner or address changed")
        prior[spec["retain_key"]] = row
        if spec["stream_last"]:
            del prior[spec["retain_key"]]
    return row


def verify_events(stream, row):
    for side in ("hia", "c"):
        observed = row[side]
        if not observed["called"]:
            continue
        base = dict(index=row["index"], side=side, entry=observed["entry"],
                    signature=observed["signature"],
                    library_sha256=observed["library_before"]["file_sha256"])
        same(strict(next(stream)), dict(base, event="attempt", argv=observed["argv"]), "Actual FFI attempt differs")
        same(strict(next(stream)), dict(base, event="return", value=observed["value"]), "Actual FFI return differs")


def library_paths(built, original, *, protected):
    result = {}
    for variant in ("correct",) if protected else VARIANTS:
        result[variant] = strict(Path(built["builds"][variant]["path"]).read_bytes())["library"]["path"]
    result["c"] = original["library"]["path"]
    return result


def release_owners(owners, errors):
    for owner in owners.values():
        try:
            owner.close()
        except BaseException as error:
            errors.append("owner: " + repr(error))


def run_part(output, build_path, reference_path, *, protected=False):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), "Fresh external observation output required")
    output.mkdir(parents=True, mode=0o700)
    counts = dict(hia_attempts=0, hia_returns=0, c_attempts=0, c_returns=0)
    report = dict(schema=SCHEMA + ".part", status="RUNNING", output=str(output), protected=protected,
                  build_report=identity(build_path), reference_report=identity(reference_path),
                  counts=counts, terminal_counters=False, observations=0,
                  library_transports_completed=dict(hia=0, c=0), libraries={},
                  new_C_compilations=0, new_HIA_compilations=0, guests=0,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    loaded, retained, prior, guard = {}, {}, {}, None
    failure, cleanup_errors = None, []
    per_capacity = {str(n): dict(hia=0, c=0) for n in (64, 65)}
    try:
        report["runtime"] = runtime_identity()
        built = verify_build(build_path)
        original = reference.verify(reference_path)
        paths = library_paths(built, original, protected=protected)
        guard = RuntimeLoads(output, paths)
        with guard:
            for label, path in paths.items():
                checkpoint()
                loaded[label] = transport.SealedLibrary(path, c_exports() if label == "c" else EXPORTS,
                                                       hia=label != "c")
                report["library_transports_completed"]["c" if label == "c" else "hia"] += 1
                report["libraries"][label] = loaded[label].receipt()
                save(output / "report.json", report)
            with (output / "ffi-events.jsonl").open("x") as events, \
                    (output / "observations.jsonl.gz").open("xb") as raw_output, \
                    gzip.GzipFile(fileobj=raw_output, mode="wb", filename="", mtime=0) as zipped, \
                    io.TextIOWrapper(zipped, encoding="utf-8", newline="\n") as observations:
                def visit(index, spec):
                    checkpoint()
                    owners = {}
                    key = spec["retain_key"]
                    try:
                        if not spec["raw_null"]:
                            if key is not None and key in retained:
                                owners = retained[key]
                            else:
                                owners["hia"] = memory.Owner(spec["hia_case"], spec["allocation_index"],
                                                             side="hia", protected=protected)
                                if spec["c_case"]["c_defined"]:
                                    owners["c"] = memory.Owner(spec["c_case"], spec["allocation_index"],
                                                               side="c", protected=protected)
                                if key is not None:
                                    retained[key] = owners
                        row = dict(index=index, spec=spec,
                            hia=invoke(index, "hia", loaded[spec["variant"]], owners.get("hia"),
                                       spec["hia_case"], events, counts, raw_null=spec["raw_null"]),
                            c=invoke(index, "c", loaded["c"], owners.get("c"),
                                     spec["c_case"], events, counts, raw_null=spec["raw_null"]))
                        event(observations, row)
                        report["observations"] += 1
                        verify_row(row, index, spec, report["libraries"], protected=protected, prior=prior)
                        for side in ("hia", "c"):
                            if row[side]["called"]:
                                per_capacity[str(spec[side + "_case"]["capacity"])][side] += 1
                        if (index + 1) % 128 == 0:
                            save(output / "report.json", report)
                        return row
                    finally:
                        if key is None or key not in retained or spec["stream_last"]:
                            if key is not None:
                                retained.pop(key, None)
                            release_owners(owners, cleanup_errors)
                total = walk_plan(visit, protected=protected)
                require(total == report["observations"] and not retained and not prior,
                        "Observation plan or retained owner completion differs")
        checkpoint()
        verify_sources(Path(built["output"]), built["source_inputs"])
        same(report["build_report"], identity(build_path), "Build report changed during execution")
        same(report["reference_report"], identity(reference_path), "C reference report changed during execution")
        require(counts["hia_attempts"] == counts["hia_returns"] == total
                and counts["c_attempts"] == counts["c_returns"], "Incomplete actual FFI returns")
        report.update(status="PASS", hia_calls=counts["hia_returns"], original_c_calls=counts["c_returns"],
                      calls_by_capacity=per_capacity)
    except BaseException as error:
        failure = error
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        for owners in retained.values():
            release_owners(owners, cleanup_errors)
        for label, library in loaded.items():
            try:
                library.close()
            except BaseException as error:
                cleanup_errors.append(label + ": " + repr(error))
        if guard is not None:
            report["load_audit"] = guard.receipt()
        report.update(terminal_counters=True, counts=counts, cleanup_errors=cleanup_errors,
                      received_signals=list(_SIGNALS))
        if cleanup_errors or _SIGNALS:
            report["status"] = "FAIL"
        report["output_files"] = artifact_inventory(output)
        save(output / "report.json", report)
    if failure is not None:
        raise failure
    require(report["status"] == "PASS", "Target phase cleanup or signal failure")
    return report


def verify_runtime(saved):
    same(saved, dict(python=identity(Path(sys.executable).resolve()), version=sys.version,
         platform=sys.platform, machine=platform.machine(), byteorder=sys.byteorder,
         pointer_bytes=8, unsigned_long_bytes=8, int_bytes=4, unsigned_int_bytes=4,
         locale=dict(LC_ALL="C", LANG="C")), "Observed interpreter/ABI environment differs")
    require(os.environ.get("LC_ALL") == os.environ.get("LANG") == "C", "Replay locale changed")


def verify_load_audit(report, paths, owner_count):
    output = Path(report["output"])
    receipt = report["load_audit"]
    expected = dict(subject_dlopen_attempts=len(paths), process_scope_dlopen_attempts=owner_count,
                    rejected_attempts=0, active=False, scope_completed=True,
                    journal=identity(output / "library-attempts.jsonl"))
    same(receipt, expected, "Actual library-load attempt scope differs")
    rows = [strict(line) for line in (output / "library-attempts.jsonl").read_bytes().splitlines()]
    require(len(rows) == len(paths) + owner_count, "Incomplete load journal")
    expected_matches = {}
    for label, path in paths.items():
        raw = Path(path).read_bytes()
        expected_matches.setdefault((len(raw), sha(raw)), []).append(label)
    for row, label in zip(rows[:len(paths)], paths, strict=True):
        library = report["libraries"][label]
        binding = library["binding"]
        same(row, dict(event="ctypes.dlopen", allowed=True, kind="subject",
             path=library["sealed_path"], bytes=binding["file_bytes"], sha256=binding["file_sha256"],
             matching_labels=sorted(expected_matches[(binding["file_bytes"], binding["file_sha256"])])),
             "Sealed subject load event differs")
    for row in rows[len(paths):]:
        same(row, dict(event="ctypes.dlopen", allowed=True, kind="process-scope", path=None),
             "Protected allocation process-scope handle differs")


def verify_part(path, built, original):
    path = Path(path).resolve(strict=True)
    report = strict(path.read_bytes())
    output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".part"
            and report["status"] == "PASS", "Incomplete target observation part")
    require(type(report["protected"]) is bool, "Untyped part protection flag")
    protected = report["protected"]
    same(report["build_report"], identity(Path(built["output"]) / "report.json"), "Part build substituted")
    same(report["reference_report"], identity(Path(original["output"]) / "report.json"), "Part C reference substituted")
    same(report["output_files"], artifact_inventory(output), "Complete observation artifacts differ")
    verify_runtime(report["runtime"])
    paths = library_paths(built, original, protected=protected)
    require(set(report["libraries"]) == set(paths), "Loaded library inventory differs")
    for label, file in paths.items():
        verify_library(report["libraries"][label], file, reference.EXPORTS if label == "c" else EXPORTS,
                       hia=label != "c")
    for key, expected in (("terminal_counters", True), ("cleanup_errors", []), ("received_signals", []),
                          ("new_C_compilations", 0), ("new_HIA_compilations", 0), ("guests", 0),
                          ("default_runtime_integrated", False), ("full_linux_acceptance", "HOLD")):
        same(report[key], expected, "Part completion or scope differs: " + key)
    same(report["library_transports_completed"], dict(hia=1 if protected else 6, c=1),
         "Completed sealed library transports differ")
    counts = dict(hia_attempts=0, hia_returns=0, c_attempts=0, c_returns=0)
    per_capacity = {str(n): dict(hia=0, c=0) for n in (64, 65)}
    prior, alignment, owner_count, first_row = {}, set(), 0, None
    with gzip.open(output / "observations.jsonl.gz", "rb") as observations, \
            (output / "ffi-events.jsonl").open("rb") as events:
        def visit(index, spec):
            nonlocal owner_count, first_row
            raw = next(observations)
            require(raw.endswith(b"\n"), "Truncated complete observation line")
            row = strict(raw)
            verify_row(row, index, spec, report["libraries"], protected=protected, prior=prior)
            verify_events(events, row)
            if first_row is None:
                first_row = copy.deepcopy(row)
            for side in ("hia", "c"):
                if row[side]["called"]:
                    counts[side + "_attempts"] += 1
                    counts[side + "_returns"] += 1
                    per_capacity[str(spec[side + "_case"]["capacity"])][side] += 1
                    if protected and not spec["raw_null"]:
                        owner_count += 1
            if not protected:
                alignment.add(memory.snapshot_address(row["hia"]["before"]) % 8)
            return row
        total = walk_plan(visit, protected=protected)
        require(observations.read() == b"" and events.read() == b"" and not prior,
                "Extra observations/events or incomplete retained owners")
    same(report["observations"], total, "Observation total differs")
    same(report["counts"], counts, "Actual complete FFI totals differ")
    same(report["hia_calls"], counts["hia_returns"], "HIA completed-call count differs")
    same(report["original_c_calls"], counts["c_returns"], "Original C completed-call count differs")
    same(report["calls_by_capacity"], per_capacity, "Per-configuration actual call totals differ")
    if not protected:
        require(alignment == set(range(8)), "Missing actual byte-alignment residue")
    verify_load_audit(report, paths, owner_count if protected else 0)
    return dict(report=identity(path), observations=total, hia_calls=counts["hia_returns"],
                original_c_calls=counts["c_returns"], protected=protected,
                actual_hia_address_mod8=sorted(alignment),
                saved_negative_controls=saved_controls(first_row, report["libraries"], protected=protected))


def saved_controls(original, libraries, *, protected):
    """Refuse typed/scope corruption of a retained actual row; make no observations."""
    require(original is not None and original["spec"]["kind"] == "case"
            and original["hia"]["called"] and original["c"]["called"],
            "Saved controls require an actual complete defined-domain row")
    expected = copy.deepcopy(original["spec"])
    controls = [
        ("bool-index", ("index",), False),
        ("float-index", ("index",), float(original["index"])),
        ("bool-hia-return", ("hia", "value"), False),
        ("float-hia-return", ("hia", "value"), float(original["hia"]["value"])),
        ("bool-c-return", ("c", "value"), False),
        ("float-c-return", ("c", "value"), float(original["c"]["value"])),
        ("integer-called-flag", ("c", "called"), 1),
        ("bool-capacity", ("spec", "hia_case", "capacity"), True),
        ("float-raw-cursor", ("spec", "hia_case", "raw_n"), float(expected["hia_case"]["raw_n"])),
        ("changed-high32-cursor", ("spec", "hia_case", "raw_n"), expected["hia_case"]["raw_n"] ^ (1 << 32)),
        ("truncated-hia-return", ("hia", "value"), original["hia"]["value"] + (1 << 32)),
        ("wrong-c-result-abi", ("c", "signature", "result"), "unsigned-int64"),
        ("integer-protection-flag", ("hia", "before", "protected"), int(protected)),
        ("float-owner-byte-count", ("hia", "before", "allocation_bytes"),
         float(original["hia"]["before"]["allocation_bytes"])),
        ("bool-loaded-byte-count", ("hia", "library_before", "file_bytes"), True),
    ]
    tail = original["hia"]["after"]["complete_hex"]
    controls.append(("changed-complete-owner", ("hia", "after", "complete_hex"),
                     tail[:-2] + ("%02x" % (int(tail[-2:], 16) ^ 1))))
    refused = []
    for name, route, replacement in controls:
        changed = copy.deepcopy(original)
        target = changed
        for key in route[:-1]:
            target = target[key]
        target[route[-1]] = replacement
        try:
            verify_row(changed, original["index"], expected, libraries, protected=protected, prior={})
        except (ValueError, TypeError, KeyError, OverflowError):
            refused.append(name)
        else:
            raise ValueError("Saved negative control was accepted: " + name)
    return dict(source="in-memory mutations of one retained actual observation",
                controls=len(controls), refused=refused, new_observations=0,
                new_target_calls=0, new_processes=0, new_library_loads=0)


def planned_budget():
    cases = catalog.cases()
    controls = catalog.control_witnesses()
    streams = catalog.stream_seeds()
    protected = protected_cases()
    raw_null = raw_null_cases()
    carry_steps = sum(seed["steps"] for seed in streams)
    result = dict(schema=SCHEMA + ".plan", configurations=[64, 65],
        modules=list(VARIANTS), exports_per_module=list(EXPORTS),
        hia_compiler_processes=18, hia_native_prelink_calls=6, new_C_compilations=0,
        existing_C_reference_required=True,
        ordinary_catalog_rows=len(cases), ordinary_defined_C_rows=sum(row["c_defined"] for row in cases),
        actual_incorrect_module_witnesses=len(controls),
        actual_independent_carry_streams=len(streams), actual_carry_steps_per_side=carry_steps,
        protected_owned_rows=len(protected),
        protected_defined_C_rows=sum(row["c_defined"] for row in protected),
        protected_NULL_metadata_refusals=len(raw_null),
        protected_child_processes=1, protected_child_timeout_seconds=300,
        saved_replay_static_decoders=6, saved_replay_new_target_calls=0,
        guest_executions=0, default_runtime_integrated=False, full_linux_acceptance="HOLD",
        preparation_only=True, actual_compiler_processes=0, actual_target_calls=0)
    result["expected_HIA_calls"] = len(cases) + len(controls) + carry_steps + len(protected) + len(raw_null)
    result["expected_C_calls"] = (sum(row["c_defined"] for row in cases) + len(controls)
                                  + carry_steps + sum(row["c_defined"] for row in protected))
    return result


def protected_argv(output, build_path, reference_path):
    return [str(Path(sys.executable).resolve()), "-I", str(Path(__file__).resolve()),
            "--protected", "--output", str(Path(output).resolve()),
            "--build-report", str(Path(build_path).resolve()),
            "--reference-report", str(Path(reference_path).resolve())]


def protected_environment():
    return dict(PATH="/usr/bin:/bin", LC_ALL="C", LANG="C",
                PYTHONHASHSEED="0", PYTHONNOUSERSITE="1")


def run_protected(output, build_path, reference_path):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), "Fresh protected process records required")
    output.mkdir(parents=True, mode=0o700)
    child_output = output.parent / "protected"
    require(not child_output.exists(), "Protected target output already exists")
    argv, environment = protected_argv(child_output, build_path, reference_path), protected_environment()
    started = time.monotonic_ns()
    report = dict(schema=SCHEMA + ".protected-process", status="RUNNING", output=str(output),
                  argv=argv, cwd=str(ROOT), environment=environment,
                  python=identity(Path(sys.executable).resolve()), timeout_seconds=300,
                  child_report=str(child_output / "report.json"), attempted=False,
                  pid=None, exit_code=None, cleanup_completed=False,
                  started_monotonic_ns=started, finished_monotonic_ns=None,
                  duration_monotonic_ns=None, error=None, cleanup_error=None,
                  received_signals=[], timed_out=False)
    save(output / "report.json", report)
    process, failure = None, None
    try:
        checkpoint()
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            try:
                report["attempted"] = True
                save(output / "report.json", report)
                process = subprocess.Popen(argv, cwd=ROOT, env=environment, stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr, start_new_session=True)
                report["pid"] = process.pid
                save(output / "report.json", report)
                deadline = time.monotonic() + report["timeout_seconds"]
                while True:
                    checkpoint()
                    result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if result is not None:
                        break
                    if time.monotonic() >= deadline:
                        report["timed_out"] = True
                        raise subprocess.TimeoutExpired(argv, report["timeout_seconds"])
                    time.sleep(0.05)
            finally:
                if process is not None:
                    try:
                        report["cleanup_completed"] = processes.stop_process_group(process)
                    except BaseException as error:
                        report["cleanup_error"] = repr(error)
                    report["exit_code"] = process.returncode
        checkpoint()
        require(report["cleanup_completed"] and report["cleanup_error"] is None,
                "Protected process group cleanup failed")
        require(report["exit_code"] == 0, "Protected process failed or faulted")
        report["status"] = "PASS"
    except BaseException as error:
        failure = error
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        finished = time.monotonic_ns()
        report.update(finished_monotonic_ns=finished, duration_monotonic_ns=finished-started,
                      received_signals=list(_SIGNALS))
        if _SIGNALS or report["cleanup_error"] is not None:
            report["status"] = "FAIL"
        report["output_files"] = artifact_inventory(output)
        save(output / "report.json", report)
    if failure is not None:
        raise failure
    require(report["status"] == "PASS", "Protected process terminal failure")
    return report


def verify_terminal(report, mode, *, pid=None):
    row = report["process_terminal"]
    require(type(row) is dict and set(row) == {"schema", "mode", "pid", "argv",
            "signals_at_seal", "pending_at_seal", "status"}, "Incomplete process terminal seal")
    same(row["schema"], SCHEMA + ".terminal", "Terminal schema differs")
    same(row["mode"], mode, "Terminal command mode differs")
    same(row["status"], "PASS", "Process did not finish successfully")
    same(row["signals_at_seal"], [], "Process received a termination signal")
    same(row["pending_at_seal"], [], "Process has pending termination signals")
    catalog.integer(row["pid"], 1, catalog.U32, "terminal pid")
    if pid is not None:
        same(row["pid"], pid, "Child terminal PID differs")
    require(type(row["argv"]) is list and row["argv"]
            and all(type(item) is str for item in row["argv"])
            and row["argv"][0] == str(Path(__file__).resolve()), "Unbound command source argv")
    if mode == "build":
        first = strict(Path(report["builds"]["correct"]["path"]).read_bytes())
        expected = {"--build": True, "--output": report["output"],
                    "--core-compiler": first["core"]["path"],
                    "--disjoint-dir": str(Path(first["compiler"]["path"]).parent)}
    else:
        require(mode in ("run", "protected"), "Unknown terminal input contract")
        expected = {"--" + mode: True, "--output": report["output"],
                    "--build-report": report["build_report"]["path"],
                    "--reference-report": report["reference_report"]["path"]}
    actual, index = {}, 1
    while index < len(row["argv"]):
        flag = row["argv"][index]
        require(flag in expected and flag not in actual, "Unknown or duplicate terminal argument")
        if flag == "--" + mode:
            actual[flag] = True
            index += 1
            continue
        require(index + 1 < len(row["argv"]), "Missing terminal argument value")
        value = row["argv"][index+1]
        require(Path(value).is_absolute(), "Terminal paths must be recorded as absolute arguments")
        actual[flag] = str(Path(value).resolve(strict=True))
        index += 2
    same(actual, expected, "Terminal argv does not bind the completed operation inputs")


def terminal_controls(original, mode):
    """Apply four argv mutations to an actual terminal; never invoke a process."""
    argv = original["process_terminal"]["argv"]
    wrong_output = list(argv)
    wrong_output[wrong_output.index("--output") + 1] = str(ROOT)
    variations = {
        "missing-mode": [part for part in argv if part != "--" + mode],
        "missing-paths": [argv[0], "--" + mode],
        "duplicate-output": argv + ["--output", original["output"]],
        "wrong-output": wrong_output,
    }
    refused = []
    for name, replacement in variations.items():
        changed = copy.deepcopy(original)
        changed["process_terminal"]["argv"] = replacement
        try:
            verify_terminal(changed, mode)
        except (ValueError, TypeError, KeyError):
            refused.append(name)
        else:
            raise ValueError("Terminal argv negative control accepted: " + name)
    return dict(source="in-memory mutations of retained actual argv", controls=4,
                refused=refused, new_processes=0, new_target_calls=0)



def verify_protected(path, part, build_path, reference_path):
    path = Path(path).resolve(strict=True)
    report = strict(path.read_bytes())
    output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".protected-process"
            and report["status"] == "PASS", "Incomplete protected process")
    same(report["argv"], protected_argv(output.parent / "protected", build_path, reference_path),
         "Protected process argv changed")
    same(report["cwd"], str(ROOT), "Protected process cwd changed")
    same(report["environment"], protected_environment(), "Protected process environment changed")
    same(report["python"], identity(Path(sys.executable).resolve()), "Child interpreter changed")
    for key, expected in (("timeout_seconds", 300), ("attempted", True), ("exit_code", 0),
                          ("cleanup_completed", True), ("error", None), ("cleanup_error", None),
                          ("received_signals", []), ("timed_out", False)):
        same(report[key], expected, "Protected completion differs: " + key)
    catalog.integer(report["pid"], 1, catalog.U32, "protected PID")
    for key in ("started_monotonic_ns", "finished_monotonic_ns", "duration_monotonic_ns"):
        catalog.integer(report[key], 1, catalog.U64, "protected " + key)
    same(report["duration_monotonic_ns"],
         report["finished_monotonic_ns"] - report["started_monotonic_ns"],
         "Protected elapsed duration changed")
    same(report["child_report"], str(Path(part["output"]) / "report.json"), "Protected part location differs")
    require(Path(part["output"]) == output.parent / "protected", "Protected child escaped campaign")
    same(part["protected"], True, "Protected process produced an ordinary part")
    verify_terminal(part, "protected", pid=report["pid"])
    same(part["process_terminal"]["argv"], report["argv"][2:], "Child terminal argv differs")
    same(report["output_files"], artifact_inventory(output), "Protected direct logs changed")
    require(set(report["output_files"]) == {"stdout", "stderr"}, "Protected log inventory differs")
    same((output / "stderr").read_bytes(), b"", "Protected process has diagnostics")
    same(strict((output / "stdout").read_bytes()), dict(status="PASS", mode="protected",
         report=identity(Path(part["output"]) / "report.json"),
         hia_calls=part["hia_calls"], original_c_calls=part["original_c_calls"]),
         "Protected actual stdout differs from its final report")
    return report


def run(output, build_path, reference_path):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), "Fresh external native campaign required")
    frozen, plan = inputs(), planned_budget()
    output.mkdir(parents=True, mode=0o700)
    started = time.monotonic_ns()
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), plan=plan,
                  source_inputs=frozen, build_report=identity(build_path),
                  reference_report=identity(reference_path), parts={}, protected_process=None,
                  terminal_counters=False, hia_calls=None, original_c_calls=None,
                  new_HIA_compilations=0, new_C_compilations=0,
                  guest_executions=0, default_runtime_integrated=False,
                  full_linux_acceptance="HOLD", started_monotonic_ns=started)
    save(output / "report.json", report)
    try:
        report["runtime"] = runtime_identity()
        ordinary = run_part(output / "ordinary", build_path, reference_path)
        report["parts"]["ordinary"] = identity(output / "ordinary" / "report.json")
        save(output / "report.json", report)
        checkpoint()
        worker = run_protected(output / "protected-process", build_path, reference_path)
        report["protected_process"] = identity(output / "protected-process" / "report.json")
        protected = strict(Path(worker["child_report"]).read_bytes())
        require(protected["schema"] == SCHEMA + ".part" and protected["status"] == "PASS",
                "Protected worker has no complete successful part")
        verify_protected(output / "protected-process" / "report.json", protected, build_path, reference_path)
        report["parts"]["protected"] = identity(output / "protected" / "report.json")
        hia_calls = ordinary["hia_calls"] + protected["hia_calls"]
        c_calls = ordinary["original_c_calls"] + protected["original_c_calls"]
        same(hia_calls, plan["expected_HIA_calls"], "Actual HIA budget differs")
        same(c_calls, plan["expected_C_calls"], "Actual original-C budget differs")
        same(inputs(), frozen, "Campaign source inputs changed")
        same(report["build_report"], identity(build_path), "Build report changed during campaign")
        same(report["reference_report"], identity(reference_path), "Original C report changed during campaign")
        checkpoint()
        report.update(status="PASS", terminal_counters=True, hia_calls=hia_calls,
                      original_c_calls=c_calls, subject_library_transports=dict(hia=7, c=2))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        finished = time.monotonic_ns()
        report.update(finished_monotonic_ns=finished, duration_monotonic_ns=finished-started,
                      received_signals=list(_SIGNALS))
        if _SIGNALS:
            report["status"] = "FAIL"
        report["output_files"] = artifact_inventory(output)
        save(output / "report.json", report)
    return report


def verify_report(path):
    path = Path(path).resolve(strict=True)
    report = strict(path.read_bytes())
    output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA
            and report["status"] == "PASS", "Incomplete native campaign")
    verify_terminal(report, "run")
    same(report["output_files"], artifact_inventory(output), "Complete campaign artifacts differ")
    same(report["source_inputs"], inputs(), "Campaign source closure differs")
    same(report["plan"], planned_budget(), "Frozen first-execution budget differs")
    verify_runtime(report["runtime"])
    for key, expected in (("terminal_counters", True), ("received_signals", []),
                          ("new_HIA_compilations", 0), ("new_C_compilations", 0),
                          ("guest_executions", 0), ("default_runtime_integrated", False),
                          ("full_linux_acceptance", "HOLD")):
        same(report[key], expected, "Campaign completion/scope differs: " + key)
    for key in ("started_monotonic_ns", "finished_monotonic_ns", "duration_monotonic_ns"):
        catalog.integer(report[key], 1, catalog.U64, "campaign " + key)
    same(report["duration_monotonic_ns"],
         report["finished_monotonic_ns"] - report["started_monotonic_ns"], "Campaign elapsed duration changed")
    for name in ("build_report", "reference_report", "protected_process"):
        same(report[name], identity(report[name]["path"]), "Campaign dependency identity differs: " + name)
    built = verify_build(report["build_report"]["path"])
    original = reference.verify(report["reference_report"]["path"])
    require(set(report["parts"]) == {"ordinary", "protected"}, "Incomplete campaign part inventory")
    parts, results = {}, {}
    for name in ("ordinary", "protected"):
        expected_path = output / name / "report.json"
        same(report["parts"][name], identity(expected_path), "Campaign part identity differs")
        parts[name] = strict(expected_path.read_bytes())
        results[name] = verify_part(expected_path, built, original)
        same(results[name]["protected"], name == "protected", "Campaign part role changed")

    process_path = output / "protected-process" / "report.json"
    same(report["protected_process"], identity(process_path), "Protected process identity differs")
    verify_protected(process_path, parts["protected"],
                     report["build_report"]["path"], report["reference_report"]["path"])
    totals = dict(hia_calls=sum(row["hia_calls"] for row in results.values()),
                  original_c_calls=sum(row["original_c_calls"] for row in results.values()))
    same(report["hia_calls"], totals["hia_calls"], "Campaign HIA total differs")
    same(report["original_c_calls"], totals["original_c_calls"], "Campaign original-C total differs")
    same(totals["hia_calls"], report["plan"]["expected_HIA_calls"], "HIA execution budget differs")
    same(totals["original_c_calls"], report["plan"]["expected_C_calls"], "Original-C execution budget differs")
    same(report["subject_library_transports"], dict(hia=7, c=2), "Campaign completed transports differ")
    return dict(report=identity(path), build_report=report["build_report"],
                reference_report=report["reference_report"], parts=results, totals=totals,
                saved_terminal_negative_controls=dict(build=terminal_controls(built, "build"),
                    run=terminal_controls(report, "run"),
                    protected=terminal_controls(parts["protected"], "protected")),
                original_hia_compiler_processes=18, original_hia_prelink_calls=6,
                reused_original_C_compilations=2, reused_original_C_driver_processes=7,
                new_HIA_compilations=0, new_C_compilations=0, new_target_calls=0,
                default_runtime_integrated=False, full_linux_acceptance="HOLD")


def saved_replay(output, report_path):
    output = Path(output).resolve()
    report_path = Path(report_path).resolve(strict=True)
    require(not output.exists() and not output.is_relative_to(ROOT), "Fresh external saved-replay output required")
    output.mkdir(parents=True, mode=0o700)
    report = dict(schema=SCHEMA + ".saved-replay", status="RUNNING", output=str(output),
                  campaign=identity(report_path), verification=None, execution_audit=None,
                  new_HIA_compilations=0, new_C_compilations=0, new_target_calls=0,
                  new_library_loads=0, new_guests=0)
    save(output / "report.json", report)
    guard = None
    try:
        checkpoint()
        candidate = strict(report_path.read_bytes())
        build_path = Path(candidate["build_report"]["path"])
        same(candidate["build_report"], identity(build_path), "Replay build report changed")
        build_report = strict(build_path.read_bytes())
        paths = {variant: strict(Path(build_report["builds"][variant]["path"]).read_bytes())["library"]["path"]
                 for variant in VARIANTS}
        guard = audit.ReplayAudit(paths, native.trusted_decoder(), native.stack.decode,
                                  event_path=output / "execution-audit.jsonl")
        with guard:
            report["verification"] = verify_report(report_path)
            checkpoint()

        receipt = guard.receipt()
        same(receipt["scope_completed"], True, "Saved replay scope did not finish")
        same(receipt["active"], False, "Saved replay scope is still active")
        same(receipt["static_decoder_subprocess_attempts"], 6, "Exactly six original static decoders are required")
        for key in ("rejected_attempts", "new_subject_compiler_processes",
                    "new_ctypes_library_loads", "new_subject_entry_calls"):
            same(receipt[key], 0, "Saved replay execution boundary changed: " + key)
        same(report["campaign"], identity(report_path), "Campaign changed during saved replay")
        report.update(status="PASS", execution_audit=receipt)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        if guard is not None:
            try:
                report["execution_audit"] = guard.receipt()
            except BaseException as error:
                report["status"] = "FAIL"
                report["audit_finalization_error"] = repr(error)
        report["received_signals"] = list(_SIGNALS)
        if _SIGNALS:
            report["status"] = "FAIL"
        report["output_files"] = artifact_inventory(output)
        save(output / "report.json", report)
    require(report["status"] == "PASS", "Saved replay finalization failed")
    return report


def main():
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, note_signal)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ("build", "run", "protected", "replay", "plan"):
        modes.add_argument("--" + mode, action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-dir", type=Path)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--reference-report", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    mode = next(mode for mode in ("build", "run", "protected", "replay", "plan") if getattr(args, mode))
    try:
        checkpoint()
        if mode == "plan":
            require(all(value is None for value in (args.output, args.core_compiler, args.disjoint_dir,
                    args.build_report, args.reference_report, args.report)), "Plan does not take execution paths")
            result = planned_budget()
            checkpoint()
            print(json.dumps(result, sort_keys=True))
            return 0
        require(args.output is not None, "A fresh output directory is required")
        if mode == "build":
            require(args.core_compiler is not None and args.disjoint_dir is not None,
                    "Core compiler and qualified disjoint directory are required")
            require(args.build_report is args.reference_report is args.report is None,
                    "Build must not consume target/reference reports")
            result = build(args.output, args.core_compiler.resolve(strict=True),
                           args.disjoint_dir.resolve(strict=True))
        elif mode in ("run", "protected"):
            require(args.build_report is not None and args.reference_report is not None,
                    "Completed HIA build and existing C reference reports are required")
            require(args.core_compiler is args.disjoint_dir is args.report is None,
                    "Target execution must not receive compiler or replay paths")
            operation = run if mode == "run" else run_part
            keywords = {} if mode == "run" else {"protected": True}
            result = operation(args.output, args.build_report.resolve(strict=True),
                               args.reference_report.resolve(strict=True), **keywords)
        else:
            require(args.report is not None, "A completed native campaign report is required")
            require(args.core_compiler is args.disjoint_dir is args.build_report is args.reference_report is None,
                    "Saved replay must not receive build or target execution inputs")
            result = saved_replay(args.output, args.report)

        # A completed operation owns this fresh directory. Failed operations
        # retain their own reports; never reopen a pre-existing output on error.
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        pending = sorted(int(number) for number in signal.sigpending()
                         if number in (signal.SIGINT, signal.SIGTERM))
        successful = result["status"] in ("PASS", "COMPILED") and not _SIGNALS and not pending
        result["process_terminal"] = dict(schema=SCHEMA + ".terminal", mode=mode, pid=os.getpid(),
            argv=list(sys.argv), signals_at_seal=list(_SIGNALS), pending_at_seal=pending,
            status="PASS" if successful else "FAIL")
        if not successful:
            result["status"] = "FAIL"
        path = Path(result["output"]) / "report.json"
        save(path, result)
        summary = dict(status=result["status"], mode=mode, report=identity(path))
        if mode in ("run", "protected"):
            summary.update(hia_calls=result.get("hia_calls"), original_c_calls=result.get("original_c_calls"))
        elif mode == "build":
            summary.update(hia_compiler_processes=result["hia_compiler_processes"],
                           native_prelink_calls=result["native_prelink_calls"], new_C_compilations=0)
        else:
            summary.update(original_totals=result["verification"]["totals"],
                           static_decoder_subprocess_attempts=result["execution_audit"]["static_decoder_subprocess_attempts"],
                           new_target_calls=0, new_compiler_processes=0, new_library_loads=0)
        print(json.dumps(summary, sort_keys=True))
        return 0 if successful else 1
    except BaseException:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
