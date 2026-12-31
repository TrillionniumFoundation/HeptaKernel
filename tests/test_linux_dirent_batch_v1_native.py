#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated native legacy-dirent observations and audited replay; no original-C claim."""
from __future__ import annotations
import argparse, copy, ctypes as C, gzip, io, json, os, platform, signal, subprocess, sys, time, traceback
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Legacy-dirent qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_dirent_batch_v1 as author
import linux_dirent_batch_v1_cases as catalog
import linux_dirent_batch_v1_native_cases as controls
import linux_dirent_batch_v1_native_adapter as adapter
import hia_primitives_native as native
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.linux-dirent-batch-v1-native.v1"
BUILD_SCHEMA = SCHEMA + ".build"
EXPORTS = {catalog.ENTRY: {"parameters": [6, 7, 7], "effects": 14}}
QUALIFIED_SUPPORT = {
 "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
 "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c")}
SIGNALS = (signal.SIGINT, signal.SIGTERM)
SOURCE_SHA = "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731"
ABI_SHA = "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b"

def exact(a, b):
    return adapter.same(a, b)

def published_source():
    raw = (ROOT / author.SOURCE).read_bytes()
    require(len(raw) == 15466 and sha(raw) == SOURCE_SHA, "Frozen legacy-dirent source changed")
    return raw.decode("utf-8")

def check_source():
    published_source()
    raw = (ROOT / author.ABI).read_bytes()
    require(len(raw) == 6336 and sha(raw) == ABI_SHA, "Frozen legacy-dirent ABI changed")
    declared = strict(raw)
    require(declared["export"] == catalog.ENTRY and
            exact(declared["parameters"], ["snapshot:readbuf", "request:mutbuf", "output:mutbuf"]) and
            type(declared["effect_mask"]) is int and declared["effect_mask"] == 14 and
            type(declared["scalar_register_words"]) is int and declared["scalar_register_words"] == 6 and
            declared["default_runtime_integrated"] is False and
            declared["qualification"]["original_c_oracle"] is False and
            exact(adapter.hia_exports(), EXPORTS), "Logical/physical legacy-dirent ABI changed")
    return {"status": "SOURCE_BYTES_BOUND", "source": identity(ROOT / author.SOURCE),
            "abi": identity(ROOT / author.ABI), "new_author_calls": 0, "new_VM_calls": 0,
            "new_compilers": 0, "new_targets": 0}

def source_paths():
    for name, (size, digest) in QUALIFIED_SUPPORT.items():
        raw = (ROOT / name).read_bytes()
        require(len(raw) == size and sha(raw) == digest, "Qualified helper changed")
    paths = set(author.source_paths(ROOT)) | {
        Path(__file__).resolve(), Path(adapter.__file__).resolve(), Path(controls.__file__).resolve(),
        Path(native.__file__).resolve(), Path(processes.__file__).resolve(),
        ROOT / "tests/test_linux_dirent_batch_v1_native_contract.py",
        ROOT / "docs/native-linux-dirent-batch-v1-qualification.md",
        ROOT / "compatibility/hia-toolchain-lock.json",
        native.prelink.LOCK_PATH, native.prelink.SOURCE, native.stack.POLICY,
        *native.disjoint.input_paths()}
    lock = strict(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT / name for name in lock.get("source_inputs", {}))
    closed = sorted(set(transport.local_imports(paths)))
    require(all(p.is_file() and p.resolve().is_relative_to(ROOT) for p in closed),
            "Incomplete local input closure")
    return closed


def inputs():
    return {str(p.relative_to(ROOT)):{**identity(p),'mode':p.stat().st_mode&0o777} for p in source_paths()}

def artifacts(output):
    return {str(p.relative_to(output)):{**identity(p),'mode':p.stat().st_mode&0o777}
            for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def snapshot(output,frozen):
    for name,row in frozen.items():
        p=output/'source-inputs'/name; p.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes()
        require(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'Input changed before snapshot')
        p.write_bytes(raw); p.chmod(row['mode'])

def verify_sources(output,frozen):
    require(exact(frozen,inputs()),'Complete source input closure changed')
    for name,row in frozen.items():
        p=output/'source-inputs'/name
        require(p.read_bytes()==(ROOT/name).read_bytes() and
                p.stat().st_mode&0o777==row['mode'],'Snapshot bytes/mode changed: '+name)


def variant_sources():
    source = published_source(); rows = list(controls.variants(source))
    require(len({name for name, _, _ in rows}) == len(rows) and all(name != "correct" for name, _, _ in rows),
            "Duplicate or reserved incorrect source identity")
    return {"correct": source, **{name: text for name, text, _ in rows}}


def public_abi(exports=None):
    exports=EXPORTS if exports is None else exports
    path=ROOT/"compatibility/hia-link-disjoint-toolchain-lock.json";lock=strict(path.read_bytes())
    require(lock["public_parameters"]=="0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six",
            "Original public ABI contract changed")
    checked={}
    for name,spec in exports.items():
        parameters=spec["parameters"];widths=[2 if kind in (6,7) else 1 for kind in parameters]
        require(len(parameters)<=6 and sum(widths)<=6,"Export exceeds original six-word public ABI: "+name)
        checked[name]=dict(parameters=parameters,physical_widths=widths,physical_words=sum(widths))
    return dict(lock=identity(path),maximum_public_words=6,exports=checked)


class CompilerAttempts:
    def __init__(self,output,core,directory):
        self.path=output/"compiler-attempts.jsonl";self.stream=self.path.open("x")
        self.compilers={str(Path(core).resolve()):"gate",str(Path(directory).resolve()/"compiler-rebuilt-2"):"subject"}
        self.active=False;self.completed=False;self.variant=None;self.count=0

    def __enter__(self):
        self.active=True;sys.addaudithook(self.observe);return self

    def observe(self,name,args):
        if not self.active or name!="subprocess.Popen":return
        executable,argv,_,_=args
        if executable not in self.compilers:return
        row=dict(index=self.count,variant=self.variant,kind=self.compilers[executable],argv=list(argv))
        self.stream.write(json.dumps(row,sort_keys=True)+"\n");self.stream.flush();self.count+=1

    def __exit__(self,kind,value,tb):
        self.active=False;self.completed=kind is None;self.stream.close()

    def receipt(self):
        return dict(attempted_compiler_processes=self.count,scope_completed=self.completed,active=self.active,
                    journal=identity(self.path),observation="subprocess.Popen audit events for the two original qualified compiler paths")


def build(output, core, compiler_dir):
    audit.deny_subject_execution('legacy-dirent-HIA-build')
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=BUILD_SCHEMA, status="BUILDING", output=str(output), source_inputs=frozen,
                  builds={}, hia_compiler_processes=0, native_prelink_calls=0,
                  attempted_compiler_processes=0,
                  hia_compiler_processes_scope="Successfully completed modules only; attempted processes are recorded separately",
                  native_prelink_calls_scope="Successfully completed modules only; partial-module gate observations remain in each original module report",
                  subject_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report);observer=None
    try:
        report["public_abi"]=public_abi();save(output/"report.json",report)
        save(output / "source-check.json", check_source())
        observer=CompilerAttempts(output,core,compiler_dir)
        with observer:
            for name, text in variant_sources().items():
                observer.variant=name;path = (ROOT/author.SOURCE)
                if name != "correct":
                    path = output / (name + ".hepta"); path.write_text(text)
                built = native.build(output / name, path, EXPORTS, core, compiler_dir)
                report["builds"][name] = identity(output / name / "report.json")
                report["hia_compiler_processes"] += built["subject_compiler_invocations"] + built["gate_compiler_invocations"]
                report["native_prelink_calls"] += 1
                save(output / "report.json", report)
        report["compiler_attempts"]=observer.receipt()
        report["attempted_compiler_processes"]=observer.count
        verify_sources(output, frozen)
        report.update(status="COMPILED", output_files=artifacts(output))
        save(output / "report.json", report); verify_build(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        if observer is not None:
            report["compiler_attempts"]=observer.receipt();report["attempted_compiler_processes"]=observer.count
        save(output / "report.json", report)
    return report


def verify_build(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == BUILD_SCHEMA and
            report["status"] == "COMPILED", "Incomplete legacy-dirent build")
    verify_sources(output, report["source_inputs"])
    require(exact(report["public_abi"],public_abi()),"Public ABI validation differs")
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == len(list(controls.variants(published_source()))) + 1, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(exact(built["exports"], EXPORTS), "Wrong exported legacy-dirent ABI")
        native.verify_build(built)
        require(all(type(built[key]) is int and built[key]==0 for key in
                ("subject_calls","subject_library_loads","guest_executions")),
                "Build executed subject code or changed exact counter types")
        require(type(built["subject_compiler_invocations"]) is int and
                type(built["gate_compiler_invocations"]) is int and
                built["subject_compiler_invocations"]==2 and built["gate_compiler_invocations"]==1,
                "Completed original compiler invocation types or counts differ")
    require(type(report["hia_compiler_processes"]) is int and type(report["native_prelink_calls"]) is int and
            report["hia_compiler_processes"] == 3 * len(variants) and report["native_prelink_calls"] == len(variants),
            "Wrong build process counts")
    require(report["hia_compiler_processes_scope"]=="Successfully completed modules only; attempted processes are recorded separately",
            "Compiler completion count scope changed")
    require(report["native_prelink_calls_scope"]=="Successfully completed modules only; partial-module gate observations remain in each original module report",
            "Prelink completion count scope changed")
    attempts=report["compiler_attempts"];transport.check_identity(attempts["journal"])
    require(type(report["attempted_compiler_processes"]) is int and
            type(attempts["attempted_compiler_processes"]) is int and
            report["attempted_compiler_processes"]==attempts["attempted_compiler_processes"]==3*len(variants) and attempts["scope_completed"] is True and attempts["active"] is False and
            Path(attempts["journal"]["path"])==output/"compiler-attempts.jsonl" and
            attempts["observation"]=="subprocess.Popen audit events for the two original qualified compiler paths",
            "Incomplete compiler attempt observations")
    rows=[strict(line) for line in Path(attempts["journal"]["path"]).read_text().splitlines()];expected=[]
    for name in variants:
        graph=strict(Path(report["builds"][name]["path"]).read_bytes())
        for kind,tool in (("subject","compiler"),("subject","compiler"),("gate","core")):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[graph[tool]["path"]]))
    require(exact(rows,expected),"Original compiler attempt order/arguments or exact types differ")
    require(type(report["subject_calls"]) is int and type(report["guest_executions"]) is int and
            report["subject_calls"] == report["guest_executions"] == 0 and
            report["full_linux_acceptance"] == "HOLD", "Changed build scope")
    require(exact(report["output_files"], artifacts(output)), "Build artifacts changed")
    return report



def runtime_identity():
    require(sys.platform=='linux' and platform.machine().lower() in ('x86_64','amd64'),'Linux x86-64 required')
    require(sys.byteorder=='little' and all(C.sizeof(t)==8 for t in
            (C.c_void_p,C.c_size_t,C.c_long,C.c_ulong,C.c_ulonglong,C.c_longlong,C.c_uint64)) and
            C.sizeof(C.c_uint)==C.sizeof(C.c_int)==4 and C.sizeof(C.c_bool)==1,'Exact little-endian GNU LP64 host types required')
    return dict(python=identity(sys.executable),version=sys.version,platform=sys.platform,
        machine=platform.machine(),byteorder=sys.byteorder,pointer_bytes=8,size_t_bytes=8,
        long_bytes=8,ulong_bytes=8,ulonglong_bytes=8,longlong_bytes=8,uint_bytes=4,int_bytes=4,bool_bytes=1)


def event(stream, row):
    stream.write(json.dumps(row, sort_keys=True) + "\n"); stream.flush()


def expected_library(path):
    raw = Path(path).read_bytes(); text = native.elf(raw)["sections"][".text"]["data"]
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(text),
                text_sha256=sha(text), seals=sum(getattr(transport.fcntl, name) for name in transport.SEAL_NAMES))


def verify_library(receipt, path, exports, *, hia):
    require(set(receipt) == {"file", "sealed_path", "text_base", "binding", "exports"}, "Wrong sealed library receipt")
    require(exact(receipt["file"],identity(path)) and exact(receipt["exports"],list(exports)), "Sealed file/export identity differs")
    raw = Path(path).read_bytes()
    if hia: native.hia_ordinary_elf.validate(raw, native.elf(raw), list(exports))
    else: native.inspect_oracle_library(path, exports)
    require(exact(receipt["binding"],expected_library(path)), "Complete sealed file/text binding differs")
    require(type(receipt["text_base"]) is int and 0 < receipt["text_base"] < 1 << 64, "Invalid loaded text address")
    require(type(receipt["sealed_path"]) is str and receipt["sealed_path"].startswith("/proc/self/fd/") and
            receipt["sealed_path"].rsplit("/", 1)[1].isdigit(), "Missing sealed loader path")

class LoadAttempts:
    def __init__(self,path):
        self.path=path; self.stream=path.open('x'); self.active=False; self.completed=False; self.rows=[]
    def __enter__(self):
        self.active=True; sys.addaudithook(self.observe); return self
    def observe(self,name,args):
        if self.active and name=='ctypes.dlopen':
            row={'index':len(self.rows),'event':name,'path':args[0]}
            event(self.stream,row); self.rows.append(row)
    def __exit__(self,kind,value,tb):
        self.active=False; self.completed=kind is None; self.stream.close()
    def receipt(self):
        return {'attempts':len(self.rows),'scope_completed':self.completed,'active':self.active,
                'journal':identity(self.path),'observation':'actual ctypes.dlopen audit attempts; success requires sealed receipts'}


def invoke(index, library, buffers, events, counts):
    audit.deny_subject_execution("legacy-dirent-native-entry")
    declared = adapter.signature()
    argv, before, binding = buffers.arguments(), buffers.memory(), library.check()
    function = library.functions[catalog.ENTRY]
    adapter.verify_function(function)
    first_error = None
    value = None
    try:
        buffers.deny_expected_payloads()
        event(events, {"index": index, "side": "hia", "entry": catalog.ENTRY,
                       "signature": declared, "event": "attempt", "argv": argv})
        counts["hia_attempts"] += 1
        value = function(*argv)
        counts["hia_returns"] += 1
        event(events, {"index": index, "side": "hia", "entry": catalog.ENTRY,
                       "signature": declared, "event": "return", "value": value})
        adapter.typed_return(value)
    except BaseException as error:
        first_error = error
    finally:
        try:
            buffers.restore_payloads()
        except BaseException as error:
            if first_error is None:
                first_error = error
            else:
                first_error.add_note("permission restoration: " + repr(error))
    if first_error is not None:
        raise first_error
    return {"called": True, "entry": catalog.ENTRY, "signature": declared, "argv": argv,
            "before": before, "after": buffers.memory(), "value": value,
            "library_before": binding, "library_after": library.check()}

def expected_events(row):
    observed = row["hia"]
    return [{"index": row["index"], "side": "hia", "entry": catalog.ENTRY,
             "signature": observed["signature"], "event": "attempt", "argv": observed["argv"]},
            {"index": row["index"], "side": "hia", "entry": catalog.ENTRY,
             "signature": observed["signature"], "event": "return", "value": observed["value"]}]

def exact_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

def verify_events(stream, row):
    for expected in expected_events(row):
        try:
            observed = strict(next(stream))
        except StopIteration as error:
            raise ValueError("Missing actual FFI event") from error
        require(exact(observed, expected), "Actual typed FFI event changed")

COUNT_KEYS = ("hia_calls", "original_c_calls", "ordinary_calls", "retained_calls",
              "retained_transitions", "caller_assignment_segments", "caller_assignment_bytes",
              "wrong_variant_calls", "protected_calls", "protected_no_access_calls",
              "permission_calls", "full_wide_return_calls", "all_capture_ends_at_guard_calls",
              "output_changed_calls", "request_changed_calls", "snapshot_changed_calls")

def observation_counts(row, checked, prior=None):
    result = {key: 0 for key in COUNT_KEYS}
    group = row["spec"]["group"]
    result["hia_calls"] = 1
    result["ordinary_calls"] = int(group == "ordinary")
    result["retained_calls"] = int(group == "retained")
    result["wrong_variant_calls"] = int(group == "incorrect")
    result["protected_calls"] = int(group == "protected")
    result["protected_no_access_calls"] = int(group == "protected" and bool(row["permission_events"]))
    result["permission_calls"] = checked["permission_calls"]
    result["full_wide_return_calls"] = int(row["hia"]["value"] > 0xFFFFFFFF)
    before = adapter.logical_roots(row["hia"]["before"])
    after = adapter.logical_roots(row["hia"]["after"])
    for role, key in enumerate(("snapshot_changed_calls", "request_changed_calls", "output_changed_calls")):
        result[key] = int(before[role] != after[role])
    require(result["snapshot_changed_calls"] == 0, "Read-only snapshot changed")
    if group == "retained":
        changes = row["spec"]["case"]["caller_updates"]
        result["caller_assignment_segments"] = len(changes)
        result["caller_assignment_bytes"] = sum(len(bytes.fromhex(x["data_hex"])) for x in changes)
        if prior is not None:
            adapter.verify_retained_transition(prior, row)
            result["retained_transitions"] = 1
    memory = row["hia"]["before"]
    if group == "protected":
        result["all_capture_ends_at_guard_calls"] = int(all(
            view["offset"] + view["length"] == root["description"]["length"]
            for view, root in zip(memory["views"], memory["roots"], strict=True)))
    return result

def planned():
    source = published_source()
    ordinary = list(adapter.plan(source))
    protected = list(adapter.plan(source, protected=True))
    variants = variant_sources()
    groups = dict(Counter(row["group"] for row in ordinary + protected))
    require(exact(groups, {"ordinary": 48, "retained": 5, "incorrect": 3, "protected": 4}) and
            len(variants) == 4, "Declared bounded native inventory changed")
    return {"schema": SCHEMA + ".plan", "status": "PLAN_ONLY",
            "ordinary_rows": len(ordinary), "protected_rows": len(protected), "groups": groups,
            "hia_calls": len(ordinary) + len(protected), "original_c_calls": 0,
            "original_c_translation_unit_available": False,
            "hia_modules": len(variants), "compiler_processes": 3 * len(variants),
            "native_prelink_calls": len(variants), "saved_decoder_processes": 3 * len(variants),
            "ffi_events": 2 * (len(ordinary) + len(protected)),
            "subject_library_loads": len(variants) + 1,
            "retained_groups": 1, "retained_transitions": 4,
            "caller_assignment_segments": 1, "caller_assignment_bytes": 8,
            "scope": "HIA versus independent hand vectors/model; no original-C target.",
            "new_target_calls": 0, "new_compilers": 0, "guest_executions": 0}


def run_part(output, build_path, *, protected=False):
    audit.deny_subject_execution("legacy-dirent-native-part")
    built = verify_build(build_path)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    frozen = inputs()
    snapshot(output, frozen)
    report = {"schema": SCHEMA + ".part", "status": "RUNNING", "output": str(output),
              "protected": protected, "build_report": identity(build_path), "source_inputs": frozen,
              "runtime": runtime_identity(), "hia_attempts": 0, "hia_returns": 0,
              "libraries": {}, "subject_library_loads": 0,
              "original_c_library_loads": 0, "new_hia_compilers": 0,
              "new_native_gate_calls": 0, "original_c_compilers": 0,
              "guest_executions": 0, "default_runtime_adopted": False,
              "comparison": "independent-hand-vectors-and-model", "full_linux_acceptance": "HOLD",
              "call_counter_scope": "hia_calls counts complete verified rows; hia_attempts/hia_returns record actual FFI boundaries even on failure"}
    report.update({key: 0 for key in COUNT_KEYS})
    save(output / "report.json", report)
    loaded, retained, prior, failure = {}, None, None, None
    observer = LoadAttempts(output / "load-attempts.jsonl")
    try:
        variants = ("correct",) if protected else tuple(variant_sources())
        with observer:
            for variant in variants:
                graph = strict(Path(built["builds"][variant]["path"]).read_bytes())
                loaded[variant] = transport.SealedLibrary(graph["library"]["path"], EXPORTS, hia=True)
                report["subject_library_loads"] += 1
                report["libraries"][variant] = loaded[variant].receipt()
                save(output / "report.json", report)
        report["load_attempts"] = observer.receipt()
        bindings = {name: library.check() for name, library in loaded.items()}
        with gzip.open(output / "observations.jsonl.gz", "xt") as journal, (output / "events.jsonl").open("x") as events:
            for index, spec in enumerate(adapter.plan(published_source(), protected=protected)):
                persistent = spec["group"] == "retained"
                owner = None
                row_failure = None
                try:
                    if persistent:
                        if spec["step"] == 0:
                            require(retained is None and prior is None and not spec["case"]["caller_updates"],
                                    "retained session did not begin cleanly")
                            retained = adapter.Buffers(spec, index)
                        else:
                            require(retained is not None and prior is not None,
                                    "retained allocation missing")
                            retained.apply_updates(spec)
                        owner = retained
                    else:
                        require(retained is None and prior is None, "retained session not finished")
                        owner = adapter.Buffers(spec, index, protected=protected)
                    actual_before = owner.logical_roots()
                    observed = invoke(index, loaded[spec["variant"]], owner, events, report)
                    row = {"index": index, "spec": spec, "hia": observed,
                           "permission_events": copy.deepcopy(owner.permission_events),
                           "comparison": "independent-hand-vectors-and-model", "original_c": None}
                    journal.write(exact_json(row) + "\n")
                    journal.flush()
                    checked = adapter.verify_row(row, spec, index, bindings[spec["variant"]],
                                                 protected=protected, allocation_index=owner.index,
                                                 before_roots=None if owner.raw else actual_before)
                    delta = observation_counts(row, checked, prior if persistent else None)
                    report.update({key: report[key] + value for key, value in delta.items()})
                    if persistent:
                        prior = row
                    save(output / "report.json", report)
                except BaseException as error:
                    row_failure = error
                    raise
                finally:
                    closing = []
                    if owner is not None and owner is not retained:
                        closing.append(owner)
                    if persistent and spec["step"] + 1 == spec["steps"] and retained is not None:
                        closing.append(retained)
                        retained, prior = None, None
                    cleanup_errors = []
                    for allocation in closing:
                        try:
                            allocation.close()
                        except BaseException as error:
                            cleanup_errors.append(repr(error))
                    if cleanup_errors:
                        if row_failure is not None:
                            row_failure.add_note("complete owner cleanup: " + repr(cleanup_errors))
                        else:
                            raise ValueError("complete owner cleanup: " + repr(cleanup_errors))
        require(retained is None and prior is None, "unfinished retained session")
        verify_sources(output, frozen)
        report.update(status="PASS", observations=identity(output / "observations.jsonl.gz"),
                      events=identity(output / "events.jsonl"),
                      complete_roots_and_loaded_text_checked_each_call=True,
                      native_access_order_equivalence_claimed=False,
                      whole_linux_syscall_C_oracle_claimed=False)
    except BaseException as error:
        failure = error
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        errors = []
        if retained is not None:
            try:
                retained.close()
            except BaseException as error:
                errors.append(repr(error))
        for library in loaded.values():
            try:
                library.close()
            except BaseException as error:
                errors.append(repr(error))
        if errors:
            report.update(status="FAIL", cleanup_errors=errors)
            if failure is None:
                failure = ValueError("native cleanup failed: " + repr(errors))
        if not observer.active:
            report["load_attempts"] = observer.receipt()
        report["output_files"] = artifacts(output)
        save(output / "report.json", report)
    if failure is not None:
        raise failure
    try:
        verify_part(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc(),
                      failure_stage="final-saved-part-verification")
        report["output_files"] = artifacts(output)
        save(output / "report.json", report)
        raise
    return report


def collect_candidates(candidates, row, checked, prior):
    spec = row["spec"]
    tags = []
    if spec["variant"] == "correct":
        tags.append("allocated")
        if row["hia"]["value"] < (1 << 63):
            tags.append("valid")
            if row["hia"]["value"] > 0:
                tags.append("written")
        else:
            tags.append("refusal")
        if spec["group"] == "protected":
            tags.append("protected")
        if row["permission_events"]:
            tags.append("permission")
        if prior is not None:
            tags.append("retained")
    else:
        tags.append("wrong")
        if row["hia"]["value"] == spec["case"]["expected_return_u64"]:
            tags.append("wrong-owner")
        if 0xFFFFFFFF < row["hia"]["value"] < (1 << 63):
            tags.append("wide")
    for tag in tags:
        if tag not in candidates:
            candidates[tag] = {"row": copy.deepcopy(row), "prior": copy.deepcopy(prior)}

def verify_part(path):
    path = Path(path).resolve()
    report = strict(path.read_bytes())
    output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".part" and
            report["status"] == "PASS", "Incomplete legacy-dirent native part")
    verify_sources(output, report["source_inputs"])
    require(exact(report["runtime"], runtime_identity()), "Native runtime identity changed")
    for key in ("build_report", "observations", "events"):
        transport.check_identity(report[key])
    require(Path(report["observations"]["path"]) == output / "observations.jsonl.gz" and
            Path(report["events"]["path"]) == output / "events.jsonl",
            "Native journal locations changed")
    require(exact(report["output_files"], artifacts(output)), "Complete part inventory changed")
    built = verify_build(report["build_report"]["path"])
    protected = report["protected"]
    require(type(protected) is bool, "Exact protected mode required")
    variants = ("correct",) if protected else tuple(variant_sources())
    require(set(report["libraries"]) == set(variants) and
            type(report["subject_library_loads"]) is int and
            report["subject_library_loads"] == len(variants), "Actual library inventory changed")
    for variant in variants:
        graph = strict(Path(built["builds"][variant]["path"]).read_bytes())
        verify_library(report["libraries"][variant], graph["library"]["path"], EXPORTS, hia=True)
    loads = report["load_attempts"]
    transport.check_identity(loads["journal"])
    require(Path(loads["journal"]["path"]) == output / "load-attempts.jsonl" and
            loads["scope_completed"] is True and loads["active"] is False and
            type(loads["attempts"]) is int and loads["attempts"] == len(variants) and
            loads["observation"] == "actual ctypes.dlopen audit attempts; success requires sealed receipts",
            "Actual sealed library-load attempts incomplete")
    expected_loads = [{"index": i, "event": "ctypes.dlopen",
                      "path": report["libraries"][name]["sealed_path"]}
                     for i, name in enumerate(variants)]
    require(exact([strict(line) for line in Path(loads["journal"]["path"]).read_text().splitlines()],
                  expected_loads), "Library-load attempt sequence changed")
    bindings = {name: row["binding"] for name, row in report["libraries"].items()}
    counts = Counter({key: 0 for key in COUNT_KEYS})
    groups, candidates = Counter(), {}
    prior, retained_index = None, None
    with gzip.open(output / "observations.jsonl.gz", "rt") as journal, (output / "events.jsonl").open() as events:
        for index, spec in enumerate(adapter.plan(published_source(), protected=protected)):
            try:
                row = strict(next(journal))
            except StopIteration as error:
                raise ValueError("Missing complete actual observation") from error
            persistent = spec["group"] == "retained"
            raw = False
            if persistent:
                if spec["step"] == 0:
                    require(prior is None and retained_index is None and
                            not spec["case"]["caller_updates"], "Retained start changed")
                    retained_index = index
                    before = list(spec["case"]["roots_hex"])
                else:
                    require(prior is not None and retained_index is not None,
                            "Missing prior actual retained observation")
                    before = adapter.updated_roots(adapter.logical_roots(prior["hia"]["after"]),
                                                   spec["case"]["caller_updates"],
                                                   request_offset=spec["case"]["views"][1]["offset"])
                allocation = retained_index
            else:
                require(prior is None and retained_index is None, "Unfinished retained session")
                before = None if raw else list(spec["case"]["roots_hex"])
                allocation = index
            checked = adapter.verify_row(row, spec, index, bindings[spec["variant"]],
                                         protected=protected, allocation_index=allocation,
                                         before_roots=before)
            verify_events(events, row)
            counts.update(observation_counts(row, checked, prior if persistent else None))
            groups[spec["group"]] += 1
            collect_candidates(candidates, row, checked, prior if persistent else None)
            if persistent:
                prior = row
                if spec["step"] + 1 == spec["steps"]:
                    prior, retained_index = None, None
        require(prior is None and retained_index is None, "Incomplete retained session")
        require(journal.read() == "" and events.read() == "", "Extra actual rows or FFI events")
    for key in COUNT_KEYS:
        require(type(report[key]) is int and report[key] == counts[key],
                "Actual observation count differs: " + key)
    require(type(report["hia_attempts"]) is int and type(report["hia_returns"]) is int and
            report["hia_attempts"] == report["hia_returns"] == counts["hia_calls"],
            "Incomplete actual HIA attempt/return pairs")
    for key in ("original_c_library_loads", "original_c_compilers", "new_hia_compilers",
                "new_native_gate_calls", "guest_executions"):
        require(type(report[key]) is int and report[key] == 0, "Native scope changed: " + key)
    require(report["complete_roots_and_loaded_text_checked_each_call"] is True and
            report["native_access_order_equivalence_claimed"] is False and
            report["whole_linux_syscall_C_oracle_claimed"] is False and
            report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD" and
            report["comparison"] == "independent-hand-vectors-and-model" and
            report["call_counter_scope"] == "hia_calls counts complete verified rows; hia_attempts/hia_returns record actual FFI boundaries even on failure",
            "Native proof scope changed")
    rejected = saved_controls(candidates, bindings, protected=protected)
    return {"status": "PASS", "counts": dict(counts), "groups": dict(groups),
            "saved_observation_controls": rejected, "new_subject_calls": 0,
            "new_original_c_calls": 0, "new_compilers": 0, "new_library_loads": 0,
            "new_guests": 0}


def _set(value, path, replacement):
    for key in path[:-1]:
        value = value[key]
    value[path[-1]] = replacement

def _flip_owner(row, when, role, *, region="body"):
    owner = row["hia"][when]["roots"][role]
    d = owner["description"]
    at = 0 if region == "prefix" else d["offset"]
    if region == "suffix":
        at = d["offset"] + d["length"]
    raw = bytearray.fromhex(owner["complete_hex"])
    require(0 <= at < len(raw), "Control must change an existing complete-owner byte")
    raw[at] ^= 1
    owner["complete_hex"] = raw.hex()

def saved_controls(candidates, bindings, *, protected):
    results = []
    def original(tag):
        require(tag in candidates, "Missing saved-control witness: " + tag)
        item = candidates[tag]
        row = item["row"]
        return item, row, row["spec"], row["hia"]["before"]["allocation_index"]
    def check(name, tag, change):
        item, row, spec, allocation = original(tag)
        altered = copy.deepcopy(row)
        change(altered)
        require(not exact(altered, row), "Saved control made no typed change: " + name)
        try:
            adapter.verify_row(altered, spec, row["index"], bindings[spec["variant"]],
                               protected=protected, allocation_index=allocation,
                               before_roots=adapter.logical_roots(row["hia"]["before"]))
        except ValueError as error:
            results.append({"name": name, "kind": "saved-record", "status": "REJECTED",
                            "witness_index": row["index"], "error": str(error)})
        else:
            raise ValueError("Saved control was accepted: " + name)
    def changed_event(name, tag, number, change):
        _, row, _, _ = original(tag)
        expected = expected_events(row)
        altered = copy.deepcopy(expected)
        change(altered[number])
        require(not exact(altered, expected), "Event control made no typed change: " + name)
        try:
            verify_events(io.StringIO("".join(exact_json(item) + "\n" for item in altered)), row)
        except ValueError as error:
            results.append({"name": name, "kind": "ffi-event", "status": "REJECTED",
                            "witness_index": row["index"], "error": str(error)})
        else:
            raise ValueError("Saved event control was accepted: " + name)


    for name, path, value in (
        ("record-index-bool", ["index"], True),
        ("record-index-float", ["index"], float(original("allocated")[1]["index"])),
        ("actual-called-false", ["hia", "called"], False),
        ("actual-entry-changed", ["hia", "entry"], "unobserved_entry"),
        ("declared-return-narrowed", ["hia", "signature", "result"], "unsigned-int32"),
        ("actual-return-bool", ["hia", "value"], True),
        ("actual-return-float", ["hia", "value"], float(original("allocated")[1]["hia"]["value"])),
        ("fabricated-original-C", ["original_c"], {"called": True, "value": 0}),
        ("comparison-caption-changed", ["comparison"], "original-C-syscall"),
        ("fabricated-permission-event", ["permission_events"], [{"return": 0}]),
    ):
        check(name, "allocated", lambda row, path=path, value=value: _set(row, path, value))
    check("actual-return-changed", "allocated",
          lambda row: _set(row, ["hia", "value"], row["hia"]["value"] ^ 1))
    check("sealed-file-binding-changed", "allocated",
          lambda row: _set(row, ["hia", "library_after", "file_sha256"], "00" * 32))
    check("loaded-text-binding-changed", "allocated",
          lambda row: _set(row, ["hia", "library_before", "text_sha256"], "00" * 32))
    for role, name in enumerate(("snapshot", "request", "output")):
        check(name + "-pointer-changed", "allocated",
              lambda row, role=role: _set(row, ["hia", "argv", 2 * role], row["hia"]["argv"][2 * role] + 1))
        check(name + "-length-changed", "allocated",
              lambda row, role=role: _set(row, ["hia", "argv", 2 * role + 1], row["hia"]["argv"][2 * role + 1] + 1))
        check(name + "-before-complete-byte", "allocated",
              lambda row, role=role: _flip_owner(row, "before", role))
        check(name + "-after-complete-byte", "allocated",
              lambda row, role=role: _flip_owner(row, "after", role))
        check(name + "-prefix-byte", "allocated",
              lambda row, role=role: _flip_owner(row, "after", role, region="prefix"))
        check(name + "-mapping-readonly-flag", "allocated",
              lambda row, role=role: _set(row, ["hia", "before", "roots", role, "description", "readonly_mapping"],
                                         not row["hia"]["before"]["roots"][role]["description"]["readonly_mapping"]))
        if not protected:
            check(name + "-suffix-byte", "allocated",
                  lambda row, role=role: _flip_owner(row, "after", role, region="suffix"))
    check("snapshot-output-pointer-order", "allocated",
          lambda row: _set(row, ["hia", "argv"],
                          row["hia"]["argv"][4:6] + row["hia"]["argv"][2:4] + row["hia"]["argv"][:2]))
    check("physical-owner-overlap", "allocated",
          lambda row: _set(row, ["hia", "before", "roots", 2, "description", "base"],
                           row["hia"]["before"]["roots"][0]["description"]["base"]))
    check("allocation-index-bool", "allocated",
          lambda row: _set(row, ["hia", "after", "allocation_index"], True))
    check("view-offset-changed", "allocated",
          lambda row: _set(row, ["hia", "after", "views", 1, "offset"],
                           row["hia"]["after"]["views"][1]["offset"] + 1))
    check("refusal-u64-truncated", "refusal",
          lambda row: _set(row, ["hia", "value"], row["hia"]["value"] & 0xFFFFFFFF))
    def flip_view_byte(row, role, offset):
        memory = row["hia"]["after"]
        owner = memory["roots"][role]
        description = owner["description"]
        at = description["offset"] + memory["views"][role]["offset"] + offset
        raw = bytearray.fromhex(owner["complete_hex"])
        require(0 <= offset < memory["views"][role]["length"] and at < len(raw),
                "Saved field control must address an existing captured byte")
        raw[at] ^= 1
        owner["complete_hex"] = raw.hex()
    for name, role, offset in (
        ("committed-cursor-byte", 1, 8), ("committed-cookie-byte", 1, 16),
        ("caller-capacity-preservation", 1, 24), ("emitted-inode-byte", 2, 0),
        ("emitted-cookie-byte", 2, 8), ("legacy-reclen-byte", 2, 16),
        ("legacy-name-offset18", 2, 18), ("appended-nul-byte", 2, 19),
        ("untouched-alignment-padding", 2, 20), ("final-byte-dtype", 2, 23),
    ):
        check(name, "written", lambda row, role=role, offset=offset:
              flip_view_byte(row, role, offset))
    for role, name in enumerate(("snapshot", "request", "output")):
        check(name + "-signature-mutability", "allocated",
              lambda row, role=role: _set(row, ["hia", "signature", "parameters", 2 * role],
                  "mutable-void-pointer" if role == 0 else "readonly-void-pointer"))
        check(name + "-signature-length-width", "allocated",
              lambda row, role=role: _set(row, ["hia", "signature", "parameters", 2 * role + 1],
                                         "unsigned-int32"))
    changed_event("ffi-attempt-index-float", "allocated", 0,
                  lambda row: row.update(index=float(row["index"])))
    changed_event("ffi-attempt-side", "allocated", 0, lambda row: row.update(side="original_c"))
    changed_event("ffi-attempt-pointer", "allocated", 0,
                  lambda row: _set(row, ["argv", 0], row["argv"][0] + 1))
    changed_event("ffi-attempt-length-float", "allocated", 0,
                  lambda row: _set(row, ["argv", 1], float(row["argv"][1])))
    changed_event("ffi-return-bool", "allocated", 1, lambda row: row.update(value=True))
    changed_event("ffi-return-full-u64", "refusal", 1,
                  lambda row: row.update(value=row["value"] & 0xFFFFFFFF))

    if protected:
        check("protected-guard-flag", "protected",
              lambda row: _set(row, ["hia", "before", "roots", 0, "description", "exact_root_end_prot_none"], False))
        check("protected-complete-span-shortened", "protected",
              lambda row: _set(row, ["hia", "after", "roots", 2, "description", "bytes"],
                               row["hia"]["after"]["roots"][2]["description"]["bytes"] - 4096))
        def guard_overlap(row):
            for when in ("before", "after"):
                memory = row["hia"][when]
                first = memory["roots"][0]["description"]
                moved = memory["roots"][2]["description"]
                moved["base"] = first["base"] + first["bytes"] + 4096
                moved["body_address"] = moved["base"] + moved["offset"]
                memory["views"][2]["address"] = moved["body_address"] + memory["views"][2]["offset"]
            row["hia"]["argv"][4] = row["hia"]["before"]["views"][2]["address"]
        check("protected-guard-pages-overlap", "protected", guard_overlap)
        check("permission-event-missing", "permission",
              lambda row: row["permission_events"].pop())
        check("permission-order-reversed", "permission",
              lambda row: row["permission_events"].reverse())
        check("permission-return-bool", "permission",
              lambda row: _set(row, ["permission_events", 0, "return"], False))
        check("permission-address-changed", "permission",
              lambda row: _set(row, ["permission_events", 0, "address"],
                               row["permission_events"][0]["address"] + 4096))
        check("permission-restored-output-readonly", "permission",
              lambda row: _set(row, ["permission_events", 3, "protection"], 1))
        check("permission-byte-span-shortened", "permission",
              lambda row: _set(row, ["permission_events", 0, "bytes"],
                               row["permission_events"][0]["bytes"] - 4096))

    else:
        check("wide-incorrect-return-truncated", "wide",
              lambda row: _set(row, ["hia", "value"], row["hia"]["value"] & 0xFFFFFFFF))
        check("incorrect-return-replaced-by-correct", "wide",
              lambda row: _set(row, ["hia", "value"], row["spec"]["case"]["expected_return_u64"]))
        def correct_owner_substitution(row):
            for owner, value in zip(row["hia"]["after"]["roots"],
                                    row["spec"]["case"]["expected_roots_after_hex"], strict=True):
                description = owner["description"]
                raw = bytearray.fromhex(owner["complete_hex"])
                start, length = description["offset"], description["length"]
                replacement = bytes.fromhex(value)
                require(len(replacement) == length, "Complete correct owner needed")
                raw[start:start + length] = replacement
                owner["complete_hex"] = raw.hex()
        check("incorrect-owner-replaced-by-correct", "wrong-owner", correct_owner_substitution)
        changed_event("wide-ffi-return-truncated", "wide", 1,
                      lambda row: row.update(value=row["value"] & 0xFFFFFFFF))
        item, row, spec, allocation = original("retained")
        prior = item["prior"]
        require(prior is not None, "Actual retained predecessor missing")
        moved = copy.deepcopy(row)
        for when in ("before", "after"):
            memory = moved["hia"][when]
            for root in memory["roots"]:
                root["description"]["base"] += 1 << 33
                root["description"]["body_address"] += 1 << 33
            for view in memory["views"]:
                view["address"] += 1 << 33
        for word_index in (0, 2, 4):
            moved["hia"]["argv"][word_index] += 1 << 33
        adapter.verify_row(moved, spec, row["index"], bindings[spec["variant"]],
                           protected=False, allocation_index=allocation,
                           before_roots=adapter.logical_roots(row["hia"]["before"]))
        try:
            adapter.verify_retained_transition(prior, moved)
        except ValueError as error:
            results.append({"name": "retained-owner-relocated-row-locally-consistent",
                            "kind": "retained-history", "status": "REJECTED",
                            "witness_index": row["index"], "row_verifier_accepted": True,
                            "error": str(error)})
        else:
            raise ValueError("Retained owner replacement was accepted")
    require(len(results) == len({row["name"] for row in results}) and
            all(row["status"] == "REJECTED" for row in results), "Saved controls incomplete")
    return results


def protected_argv(output,build_path):
    return [str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        '--protected',str(Path(build_path).resolve()),
        '--output',str(Path(output).resolve()/'observed')]

def protected_process(output,build_path):
    audit.deny_subject_execution('legacy-dirent-protected-process')
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    argv=protected_argv(output,build_path)
    environment={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(output)}
    result=dict(argv=argv,cwd=str(ROOT),environment=environment,timeout_seconds=900,
        start_new_session=True,stdin='DEVNULL',started=False,popen_attempted=False,pid=None,
        exit=None,terminal_observed=False,process_group_stopped=False,error=None,cleanup_events=[],
        signal_events=[],pending_signals_at_cutoff=[],stdout=None,stderr=None,capture_errors=[],status='PREPARING',
        report_path=str(output/'observed/report.json'))
    receipt=output/'process.json'; save(receipt,result)
    process=None; failure=None; installed={}; old_mask=None; phase='preparation'; began=time.monotonic_ns()
    def interrupted(number,frame):
        result['signal_events'].append({'signal':number,'phase':phase,'monotonic_ns':time.monotonic_ns()})
    try:
        for number in SIGNALS:
            installed[number]=signal.getsignal(number); signal.signal(number,interrupted)
        with (output/'stdout').open('xb') as stdout,(output/'stderr').open('xb') as stderr:
            if result['signal_events']: raise InterruptedError('Cancelled before protected launch')
            result['popen_attempted']=True
            process=subprocess.Popen(argv,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True)
            result.update(started=True,pid=process.pid,status='RUNNING'); save(receipt,result); phase='wait'
            deadline=time.monotonic()+900
            while True:
                if result['signal_events']: raise InterruptedError('Protected worker cancellation requested')
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None: break
                if time.monotonic()>=deadline: raise subprocess.TimeoutExpired(argv,900)
                time.sleep(0.02)
    except BaseException as error: failure=error
    finally:
        phase='cleanup'
        for attempt in (1,2):
            try:
                stopped=processes.stop_process_group(process)
                result['cleanup_events'].append({'attempt':attempt,'stopped':stopped,'error':None})
                result['process_group_stopped']=stopped; break
            except BaseException as error:
                result['cleanup_events'].append({'attempt':attempt,'stopped':False,'error':repr(error)})
                if failure is None: failure=error
                if process is None or process.returncode is not None: break
        for channel in ('stdout','stderr'):
            try:
                result[channel]=identity(output/channel) if (output/channel).is_file() else None
                require(result[channel] is not None, 'Missing protected capture: '+channel)
            except BaseException as error:
                result['capture_errors'].append({'channel':channel,'error':repr(error)})
                if failure is None: failure=error
        try:
            old_mask=signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
            result['pending_signals_at_cutoff']=sorted(set(signal.sigpending())&set(SIGNALS))
            if (result['signal_events'] or result['pending_signals_at_cutoff']) and failure is None:
                failure=InterruptedError('Protected worker cancelled before terminal cutoff')
            result.update(exit=None if process is None else process.returncode,
                terminal_observed=process is not None and type(process.returncode) is int,
                error=None if failure is None else repr(failure),elapsed_ns=time.monotonic_ns()-began)
            result['status']='PASS' if failure is None and result['exit']==0 and result['terminal_observed'] and result['process_group_stopped'] else 'FAIL'
            save(receipt,result)
        finally:
            for number,handler in installed.items(): signal.signal(number,handler)
            if old_mask is not None: signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
    if failure is not None: raise failure
    verify_protected_process(result,output,build_path)
    return result

def verify_protected_process(row,output,build_path):
    output=Path(output).resolve()
    require(exact(row['argv'],protected_argv(output,build_path)) and row['cwd']==str(ROOT) and
        exact(row['environment'],{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(output)}) and
        type(row['timeout_seconds']) is int and row['timeout_seconds']==900 and row['start_new_session'] is True and
        row['stdin']=='DEVNULL','Protected worker launch contract changed')
    require(row['started'] is True and row['popen_attempted'] is True and type(row['pid']) is int and row['pid']>0 and
        type(row['exit']) is int and row['exit']==0 and row['terminal_observed'] is True and
        row['process_group_stopped'] is True and row['status']=='PASS' and row['error'] is None,
        'Protected child lacks complete actual process success')
    require(exact(row['cleanup_events'],[{'attempt':1,'stopped':True,'error':None}]) and
        exact(row['signal_events'],[]) and exact(row['pending_signals_at_cutoff'],[]) and
        exact(row['capture_errors'],[]) and
        type(row['elapsed_ns']) is int and row['elapsed_ns']>=0,'Protected cancellation/cleanup differs')
    for key in ('stdout','stderr'):
        require(exact(row[key],identity(output/key)),'Complete protected process stream changed')
    require(not (output/'stderr').read_bytes() and row['report_path']==str(output/'observed/report.json'),
        'Protected process diagnostics or result location differs')
    require(exact(strict((output/'process.json').read_bytes()),row),'Protected saved process identity changed')


TOTAL_KEYS = (*COUNT_KEYS, "hia_attempts", "hia_returns", "subject_library_loads")

def part_progress(output):
    """Read only the two exact part receipts; unknown counts remain unknown."""
    result = []
    for name, relative in (("ordinary", "ordinary/report.json"),
                           ("protected", "protected/observed/report.json")):
        path = Path(output) / relative
        if not path.is_file():
            result.append({"part": name, "report": None, "status": "UNAVAILABLE",
                           "reported_counts": None})
            continue
        row = strict(path.read_bytes())
        result.append({"part": name, "report": identity(path), "status": row.get("status"),
                       "reported_counts": {key: row.get(key) for key in TOTAL_KEYS}})
    return result


def campaign(output, build_path):
    audit.deny_subject_execution("legacy-dirent-native-campaign")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": SCHEMA, "status": "RUNNING", "output": str(output),
              "build_report": identity(build_path), "new_hia_compilers": 0,
              "new_native_gate_calls": 0, "original_c_compilers": 0,
              "original_c_library_loads": 0, "original_c_driver_processes": 0,
              "original_c_translation_unit_available": False, "guest_executions": 0,
              "default_runtime_adopted": False, "full_linux_acceptance": "HOLD",
              "comparison": "independent-hand-vectors-and-model",
              "phase": "build-verification", "actual_counts_status": "PARTS_INCOMPLETE",
              "part_progress": []}
    report.update({key: None for key in TOTAL_KEYS})
    save(output / "report.json", report)
    try:
        verify_build(build_path)
        report["phase"] = "ordinary-acquisition"
        save(output / "report.json", report)
        ordinary = run_part(output / "ordinary", build_path)
        report["ordinary_report"] = identity(output / "ordinary/report.json")
        report["part_progress"] = part_progress(output)
        report["phase"] = "protected-acquisition"
        save(output / "report.json", report)
        child = protected_process(output / "protected", build_path)
        report["protected_process"] = identity(output / "protected/process.json")
        report["protected_report"] = identity(child["report_path"])
        protected = strict(Path(child["report_path"]).read_bytes())
        totals = {key: sum(part[key] for part in (ordinary, protected)) for key in TOTAL_KEYS}
        report.update(**totals, protected_hia_calls=protected["hia_calls"],
                      protected_original_c_calls=0, actual_counts_status="COMPLETE",
                      part_progress=part_progress(output), phase="saved-verification")
        save(output / "report.json", report)
        report.update(status="PASS", planned_inventory=planned(), output_files=artifacts(output))
        save(output / "report.json", report)
        verify_report(output / "report.json")
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        try:
            report["part_progress"] = part_progress(output)
            for name, relative in (("ordinary_report", "ordinary/report.json"),
                                   ("protected_report", "protected/observed/report.json"),
                                   ("protected_process", "protected/process.json")):
                if (output / relative).is_file():
                    report[name] = identity(output / relative)
        except BaseException as capture_error:
            report["failure_capture_error"] = repr(capture_error)
        report["output_files"] = artifacts(output)
        save(output / "report.json", report)
        raise

def verify_report(path):
    path = Path(path).resolve()
    report = strict(path.read_bytes())
    output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA and
            report["status"] == "PASS", "Incomplete actual legacy-dirent campaign")
    for key in ("build_report", "ordinary_report", "protected_report", "protected_process"):
        transport.check_identity(report[key])
    require(exact(report["output_files"], artifacts(output)), "Complete campaign inventory changed")
    built = verify_build(report["build_report"]["path"])
    parts = [strict(Path(report[key]["path"]).read_bytes())
             for key in ("ordinary_report", "protected_report")]
    verified = [verify_part(report[key]["path"]) for key in ("ordinary_report", "protected_report")]
    require(parts[0]["protected"] is False and parts[1]["protected"] is True,
            "Native part modes changed")
    for part in parts:
        require(exact(part["build_report"], report["build_report"]), "Part substituted another build")
    for key, relative in (("ordinary_report", "ordinary/report.json"),
                          ("protected_report", "protected/observed/report.json"),
                          ("protected_process", "protected/process.json")):
        require(Path(report[key]["path"]) == output / relative, "Campaign-local result changed")
    child = strict(Path(report["protected_process"]["path"]).read_bytes())
    verify_protected_process(child, output / "protected", report["build_report"]["path"])
    for key in TOTAL_KEYS:
        require(type(report[key]) is int and report[key] == sum(part[key] for part in parts),
                "Actual campaign count differs: " + key)
    require(report["hia_calls"] == report["hia_attempts"] == report["hia_returns"],
            "Actual FFI attempt/return pairs incomplete")
    require(report["subject_library_loads"] == len(variant_sources()) + 1,
            "Actual HIA library-load inventory incomplete")
    for key in ("new_hia_compilers", "new_native_gate_calls", "original_c_compilers",
                "original_c_library_loads", "original_c_driver_processes", "guest_executions"):
        require(type(report[key]) is int and report[key] == 0, "Campaign scope changed: " + key)
    require(type(report["protected_hia_calls"]) is int and
            report["protected_hia_calls"] == parts[1]["hia_calls"] and
            type(report["protected_original_c_calls"]) is int and
            report["protected_original_c_calls"] == 0, "Protected count changed")
    require(report["actual_counts_status"] == "COMPLETE" and report["phase"] == "saved-verification" and
            exact(report["part_progress"], part_progress(output)), "Actual part count attribution changed")
    require(exact(report["planned_inventory"], planned()) and
            report["hia_calls"] == report["planned_inventory"]["hia_calls"] and
            report["original_c_calls"] == 0, "Actual campaign did not complete the plan")
    require(report["default_runtime_adopted"] is False and report["full_linux_acceptance"] == "HOLD" and
            report["original_c_translation_unit_available"] is False and
            report["comparison"] == "independent-hand-vectors-and-model", "Campaign claim changed")
    return {"schema": SCHEMA + ".replay", "status": "PASS", "original_report": identity(path),
            "replayed_hia_calls": report["hia_calls"], "replayed_original_c_calls": 0,
            "parts": verified, "hia_build_processes": built["hia_compiler_processes"],
            "new_subject_calls": 0, "new_original_c_calls": 0, "new_compilers": 0,
            "new_library_loads": 0, "new_guests": 0, "default_runtime_adopted": False,
            "full_linux_acceptance": "HOLD"}


def saved_replay(output,path):
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    result={'schema':SCHEMA+'.replay','status':'RUNNING','original_report':identity(path)}
    save(output/'report.json',result); guard=None
    try:
        campaign_report=strict(Path(path).read_bytes()); transport.check_identity(campaign_report['build_report'])
        built=strict(Path(campaign_report['build_report']['path']).read_bytes()); libraries={}
        for variant,row in built['builds'].items():
            transport.check_identity(row)
            libraries[variant]=strict(Path(row['path']).read_bytes())['library']['path']
        require(set(libraries)==set(variant_sources()),'Incomplete static-decoder inventory')
        guard=audit.ReplayAudit(libraries,native.trusted_decoder(),native.stack.decode,event_path=output/'execution-audit.jsonl')
        with guard: result=verify_report(path)
        receipt=guard.receipt()
        require(type(receipt['static_decoder_subprocess_attempts']) is int and
                type(receipt['rejected_attempts']) is int and
                receipt['static_decoder_subprocess_attempts']==3*len(libraries) and receipt['rejected_attempts']==0 and
                receipt['scope_completed'] is True and receipt['active'] is False,'Audited saved execution boundary changed')
        result['execution_audit']=receipt; result['execution_audit_journal']=identity(output/'execution-audit.jsonl')
        save(output/'report.json',result); return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        if guard is not None: result['execution_audit']=guard.receipt()
        save(output/'report.json',result); raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--build", action="store_true")
    mode.add_argument("--run", type=Path)
    mode.add_argument("--replay", type=Path)
    mode.add_argument("--protected", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "Use -I -S -B Python")
    installed = {}
    def interrupted(number, frame):
        raise InterruptedError("legacy-dirent qualification interrupted by signal " + str(number))
    try:
        for number in SIGNALS:
            installed[number] = signal.getsignal(number)
            signal.signal(number, interrupted)
        if args.plan:
            result = planned()
        else:
            require(args.output is not None, "Fresh external output directory required")
            if args.build:
                require(args.core_compiler and args.disjoint_compiler_dir,
                        "Existing qualified compiler paths required")
                result = build(args.output, args.core_compiler, args.disjoint_compiler_dir)
            elif args.run:
                result = campaign(args.output, args.run)
            elif args.protected:
                result = run_part(args.output, args.protected, protected=True)
            else:
                result = saved_replay(args.output, args.replay)
        print(json.dumps(result if args.plan else {key: result[key] for key in
              ("schema", "status", "hia_calls", "original_c_calls",
               "replayed_hia_calls", "replayed_original_c_calls") if key in result}, sort_keys=True))
    finally:
        for number, handler in installed.items():
            signal.signal(number, handler)

if __name__ == "__main__":
    main()
