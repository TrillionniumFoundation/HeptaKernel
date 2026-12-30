#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute and independently replay the preserved scalar HIA hweight against original C."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import traceback
from collections import Counter
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Native hweight qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_hweight_v2 as author
import hia_primitives_native as native
import linux_hweight_v2_cases as catalog
import linux_hweight_v2_reference as reference
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.linux-hweight-native.v2"
BUILD_SCHEMA = SCHEMA + ".build"
EXPORTS = author.EXPORTS
C_EXPORTS = {catalog.EXPORTS["hweight"+str(width)]:"oracle_hweight"+str(width) for width in (8,16,32,64)}
C_SIGNATURES = {"oracle_hweight"+str(width):dict(parameters=["unsigned-long-long64" if width==64 else "unsigned-int32"],result="unsigned-long64" if width==64 else "unsigned-int32") for width in (8,16,32,64)}
QUALIFIED_SUPPORT = {
    "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
    "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c"),
}


def verify_workflow_paths(paths):
    workflow=ROOT/".github/workflows/native-linux-hweight-v2.yml"
    text=workflow.read_text()
    capsule="validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/**"
    expected=sorted({str(path.relative_to(ROOT)) for path in paths}|{capsule})
    events={}
    for event_name in ("push","pull_request"):
        blocks=list(re.finditer(r"(?m)^  "+event_name+r":\n((?: {4,}[^\n]*\n|\n)*)",text))
        require(len(blocks)==1,"Missing or duplicate workflow event: "+event_name)
        lines=blocks[0].group(1).splitlines()
        require(lines.count("    paths:")==1,"Missing exact event dependency filter")
        rows=lines[lines.index("    paths:")+1:]
        while rows and not rows[-1]:rows.pop()
        actual=[]
        for line in rows:
            match=re.fullmatch(r"      - '([^'\n]+)'",line)
            require(match is not None,"Noncanonical event path entry")
            actual.append(match.group(1))
        require(actual==expected,"Workflow paths differ from complete frozen source dependencies")
        events[event_name]=len(actual)
    return dict(source_files=len(paths),event_path_entries=events,compiler_capsule_glob=capsule,
                complete_source_dependency_filters=True)


def source_paths():
    for name, (length, checksum) in QUALIFIED_SUPPORT.items():
        raw = (ROOT / name).read_bytes()
        require(len(raw) == length and sha(raw) == checksum, "Qualified transport or replay boundary changed")
    paths = set(author.source_paths()) | set(reference.source_paths()) | {
        Path(__file__).resolve(), Path(catalog.__file__).resolve(),
        ROOT / "tests/test_linux_hweight_v2_cases.py", ROOT / "tests/test_linux_hweight_v2_reference.py",
        ROOT / "docs/native-linux-hweight-v2.md", ROOT / ".github/workflows/native-linux-hweight-v2.yml",
        ROOT / "tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py",
        ROOT / "compatibility/hia-toolchain-lock.json", native.prelink.LOCK_PATH,
        ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json",
        *native.disjoint.input_paths(), native.stack.POLICY, native.prelink.SOURCE}
    lock = strict(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT / name for name in lock.get("source_inputs", {}))
    closed=sorted(transport.local_imports(paths))
    verify_workflow_paths(closed)
    return closed


def inputs():
    return {str(path.relative_to(ROOT)):identity(path) for path in source_paths()}


def artifacts(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}


def snapshot(output, frozen):
    for name, row in frozen.items():
        path = output / "source-inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (ROOT / name).read_bytes()
        require(sha(raw) == row["sha256"], "Input changed before snapshot")
        path.write_bytes(raw); path.chmod((ROOT / name).stat().st_mode & 0o777)


def verify_sources(output, frozen):
    require(frozen == inputs(), "Qualification input closure changed")
    for name, row in frozen.items():
        path = output / "source-inputs" / name
        require(path.read_bytes() == (ROOT / name).read_bytes(), "Saved source changed: " + name)
        require(path.stat().st_mode & 0o777 == (ROOT / name).stat().st_mode & 0o777,
                "Saved source mode changed: " + name)


def variant_sources():
    source = author.render()
    return {"correct":source, **{name:text for name, text, _ in catalog.variants(source)}}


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

    def __exit__(self,*unused):
        self.active=False;self.completed=True;self.stream.close()

    def receipt(self):
        return dict(attempted_compiler_processes=self.count,scope_completed=self.completed,active=self.active,
                    journal=identity(self.path),observation="subprocess.Popen audit events for the two original qualified compiler paths")


def build(output, core, compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=BUILD_SCHEMA, status="BUILDING", output=str(output), source_inputs=frozen,
                  builds={}, hia_compiler_processes=0, native_prelink_calls=0,
                  attempted_compiler_processes=0,
                  hia_compiler_processes_scope="Successfully completed modules only; attempted processes are recorded separately",
                  subject_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report);observer=None
    try:
        report["public_abi"]=public_abi();save(output/"report.json",report)
        save(output / "source-check.json", author.check())
        observer=CompilerAttempts(output,core,compiler_dir)
        with observer:
            for name, text in variant_sources().items():
                observer.variant=name;path = author.SOURCE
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
            report["status"] == "COMPILED", "Incomplete hweight build")
    verify_sources(output, report["source_inputs"])
    require(report["public_abi"]==public_abi(),"Public ABI validation differs")
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == 26, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(built["exports"] == EXPORTS, "Wrong exported hweight ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build executed subject code")
    require(report["hia_compiler_processes"] == 78 and report["native_prelink_calls"] == 26,
            "Wrong build process counts")
    require(report["hia_compiler_processes_scope"]=="Successfully completed modules only; attempted processes are recorded separately",
            "Compiler completion count scope changed")
    attempts=report["compiler_attempts"];transport.check_identity(attempts["journal"])
    require(report["attempted_compiler_processes"]==attempts["attempted_compiler_processes"]==78 and attempts["scope_completed"] is True and attempts["active"] is False and
            Path(attempts["journal"]["path"])==output/"compiler-attempts.jsonl" and
            attempts["observation"]=="subprocess.Popen audit events for the two original qualified compiler paths",
            "Incomplete compiler attempt observations")
    rows=[strict(line) for line in Path(attempts["journal"]["path"]).read_text().splitlines()];expected=[]
    for name in variants:
        graph=strict(Path(report["builds"][name]["path"]).read_bytes())
        for kind,tool in (("subject","compiler"),("subject","compiler"),("gate","core")):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[graph[tool]["path"]]))
    require(rows==expected,"Original compiler attempt order/arguments differ")
    require(report["subject_calls"] == report["guest_executions"] == 0 and
            report["full_linux_acceptance"] == "HOLD", "Changed build scope")
    require(report["output_files"] == artifacts(output), "Build artifacts changed")
    return report


def runtime_identity():
    require(sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"), "Linux x86-64 required")
    require(sys.byteorder == "little" and C.sizeof(C.c_void_p) == C.sizeof(C.c_size_t) == C.sizeof(C.c_ulong) == 8
            and C.sizeof(C.c_ulonglong) == 8 and C.sizeof(C.c_int) == C.sizeof(C.c_uint32) == 4, "Little-endian LP64 with separate unsigned-long64 and uint32 result bridges required")
    return dict(python=identity(sys.executable), version=sys.version, platform=sys.platform,
                machine=platform.machine(), byteorder=sys.byteorder, pointer_bytes=C.sizeof(C.c_void_p),
                size_t_bytes=C.sizeof(C.c_size_t), ulong_bytes=C.sizeof(C.c_ulong), int_bytes=C.sizeof(C.c_int), uint32_bytes=C.sizeof(C.c_uint32), ulonglong_bytes=C.sizeof(C.c_ulonglong), native_ilp32_abi_executed=False,fast_multiplier_branch_executed=False)


def event(stream, row):
    stream.write(json.dumps(row, sort_keys=True) + "\n"); stream.flush()


def expected_library(path):
    raw = Path(path).read_bytes(); text = native.elf(raw)["sections"][".text"]["data"]
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(text),
                text_sha256=sha(text), seals=sum(getattr(transport.fcntl, name) for name in transport.SEAL_NAMES))


def verify_library(receipt, path, exports, *, hia):
    require(set(receipt) == {"file", "sealed_path", "text_base", "binding", "exports"}, "Wrong sealed library receipt")
    require(receipt["file"] == identity(path) and receipt["exports"] == list(exports), "Sealed file/export identity differs")
    raw = Path(path).read_bytes()
    if hia: native.hia_ordinary_elf.validate(raw, native.elf(raw), list(exports))
    else: native.inspect_oracle_library(path, exports)
    require(receipt["binding"] == expected_library(path), "Complete sealed file/text binding differs")
    require(type(receipt["text_base"]) is int and 0 < receipt["text_base"] < 1 << 64, "Invalid loaded text address")
    require(type(receipt["sealed_path"]) is str and receipt["sealed_path"].startswith("/proc/self/fd/") and
            receipt["sealed_path"].rsplit("/", 1)[1].isdigit(), "Missing sealed loader path")


def c_exports():
    require(reference.c_signatures()==C_SIGNATURES,"Original software hweight ABI changed")
    return {"oracle_hweight"+str(width):([C.c_ulonglong],C.c_ulong) if width==64 else ([C.c_uint32],C.c_uint32)
            for width in (8,16,32,64)}


def corpus_binding():
    original=list(catalog.original.selected_cases());adapted=list(catalog.cases())
    require(len(original)==len(adapted)==79700 and len({row["id"] for row in adapted})==79700,
            "The complete original labeled corpus is required")
    for old,row in zip(original,adapted,strict=True):
        require(row==dict(id=old["id"],entry=old["entry"],value=old["args"][0]) and old["output_index"] is None,
                "Original row ordering or scalar mapping changed")
    raw={(row["entry"],row["value"]) for row in adapted}
    c_words={(row["entry"],catalog.model(row)["original_c_args"][0]) for row in adapted}
    counted={(row["entry"],row["value"]&((1<<catalog.WIDTHS[row["entry"]])-1)) for row in adapted}
    by_entry={};exhaustive={}
    for entry in EXPORTS:
        rows=[row for row in adapted if row["entry"]==entry];width=catalog.WIDTHS[entry];count=catalog.EXPECTED_COUNTS[entry]
        raw_values={row["value"] for row in rows};c_values={catalog.model(row)["original_c_args"][0] for row in rows}
        counted_values={row["value"]&((1<<width)-1) for row in rows}
        require(len(rows)==count,"Changed original per-export labeled corpus")
        by_entry[entry]=dict(original_rows=count,unique_raw_values=len(raw_values),repeated_raw_rows=count-len(raw_values),
            unique_c_argument_values=len(c_values),repeated_c_argument_rows=count-len(c_values),
            unique_counted_values=len(counted_values),repeated_counted_rows=count-len(counted_values),counted_bits=width)
        if width in (8,16):
            require(counted_values==set(range(1<<width)),"Missing complete selected input domain")
            exhaustive[entry]=dict(counted_bits=width,distinct_selected_values=len(counted_values),complete_selected_domain=True,
                                   complete_physical_u32_argument_domain=False)
    require(len(adapted)-len(raw)==1668,"Changed original repeated raw stimulus count")
    encoded=lambda rows:json.dumps(rows,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    return dict(original_source=identity(catalog.original.__file__),original_rows=79700,unique_labels=79700,
                original_complete_rows_sha256=sha(encoded(original)),adapted_complete_rows_sha256=sha(encoded(adapted)),
                unique_entry_raw_values=len(raw),repeated_entry_raw_rows=79700-len(raw),
                unique_entry_c_argument_values=len(c_words),repeated_entry_c_argument_rows=79700-len(c_words),
                unique_entry_counted_values=len(counted),repeated_entry_counted_rows=79700-len(counted),
                by_entry=by_entry,exhaustive_selected_domains=exhaustive,
                labels_order_and_repeated_stimuli_preserved=True,memory_arguments=0,retained_mutable_state=0)


def plan():
    for case in catalog.cases():yield dict(group="ordinary",variant="correct",case=case)
    for name,_,case in catalog.variants(author.render()):yield dict(group="incorrect",variant=name,case=case)


def outcomes(spec):
    correct=catalog.model(spec["case"])
    require(correct["original_c_return_type"]==catalog.RETURN_TYPES[spec["case"]["entry"]],"Original result type differs")
    wanted=correct if spec["variant"]=="correct" else catalog.incorrect_outcome(spec["variant"],spec["case"])
    if spec["variant"]!="correct":require(wanted["return_u64"]!=correct["return_u64"],"Wrong module has no distinguishing result")
    return correct,wanted


def argument_words(case,*,c_reference=False):
    wanted=catalog.model(case)
    return wanted["original_c_args"] if c_reference else [case["value"]]


def invoke(index,side,library,case,events,counts):
    audit.deny_subject_execution(side+"-entry")
    entry=call_entry(case,side);argv=argument_words(case,c_reference=side=="original_c")
    signature=abi_signature(case,side);arguments,result=ffi_types(case,side);function=library.functions[entry]
    require(function.argtypes==arguments and function.restype is result,"Actual configured scalar FFI types changed")
    before=library.check()
    event(events,dict(index=index,side=side,entry=entry,event="attempt",argv=argv,signature=signature))
    counts[side+"_attempts"]+=1
    value=function(*argv)
    counts[side+"_returns"]+=1
    event(events,dict(index=index,side=side,entry=entry,event="return",value=value,result_type=signature["result"]))
    return dict(entry=entry,argv=argv,signature=signature,value=value,library_before=before,library_after=library.check())


def verify_row(row,spec,index,libraries):
    require(type(row) is dict and set(row)=={"index","spec","hia","original_c"}
            and type(row["index"]) is int and row["index"]==index
            and json.dumps(row["spec"],sort_keys=True,allow_nan=False)==json.dumps(spec,sort_keys=True,allow_nan=False),
            "Changed exact scalar case plan or row index")
    case=spec["case"];correct,wanted=outcomes(spec)
    for side in ("hia","original_c"):
        observed=row[side];c_side=side=="original_c"
        require(type(observed) is dict and set(observed)=={"entry","argv","signature","value","library_before","library_after"},
                "Missing or changed scalar call observation")
        binding=libraries["original_c" if c_side else spec["variant"]]
        require(observed["library_before"]==observed["library_after"]==binding,"Complete sealed file/text binding changed")
        argument_bound,result_bound=c_bounds(case) if c_side else (catalog.MASK,catalog.MASK)
        require(observed["entry"]==call_entry(case,side) and observed["signature"]==abi_signature(case,side),
                "Actual export or per-entry scalar ABI differs")
        require(type(observed["argv"]) is list and len(observed["argv"])==1
                and all(type(word) is int and 0<=word<=argument_bound for word in observed["argv"])
                and observed["argv"]==argument_words(case,c_reference=c_side),"Actual scalar argument word differs")
        expected=correct["original_c_return"] if c_side else wanted["return_u64"]
        require(type(observed["value"]) is int and 0<=observed["value"]<=result_bound and observed["value"]==expected,
                "Actual unsigned scalar return or full-width wrong result differs")
    require(row["original_c"]["argv"]==correct["original_c_args"],"Original selected-value conversion differs")
    if spec["variant"]=="correct":
        require(row["hia"]["value"]==row["original_c"]["value"]<=catalog.WIDTHS[case["entry"]],
                "Correct HIA/original-C bit count differs")
    return correct


def verify_events(stream,row,side):
    observed=row[side];attempted,returned=strict(next(stream)),strict(next(stream));case=row["spec"]["case"]
    argument_bound,result_bound=c_bounds(case) if side=="original_c" else (catalog.MASK,catalog.MASK)
    require(type(attempted["index"]) is int and type(returned["index"]) is int,"Noninteger FFI event index")
    require(type(attempted["argv"]) is list and len(attempted["argv"])==1
            and all(type(word) is int and 0<=word<=argument_bound for word in attempted["argv"]),"Wrong actual scalar FFI argument type")
    require(type(returned["value"]) is int and 0<=returned["value"]<=result_bound,"Wrong actual unsigned FFI return type")
    entry=call_entry(case,side);signature=abi_signature(case,side)
    require(attempted==dict(index=row["index"],side=side,entry=entry,event="attempt",argv=observed["argv"],signature=signature),
            "Missing or changed exact scalar FFI attempt")
    require(returned==dict(index=row["index"],side=side,entry=entry,event="return",value=observed["value"],result_type=signature["result"]),
            "Missing or changed exact scalar FFI return")


OBSERVATION_KEYS = ('hia_calls','original_c_calls','correct_calls','incorrect_calls','hweight8_calls','hweight16_calls','hweight32_calls','hweight64_calls','c_unsigned_long64_calls','c_uint32_calls','hweight8_high_carrier_calls','hweight16_high_carrier_calls','hweight32_high_carrier_calls','hweight8_c_upper_bits_calls','hweight16_c_upper_bits_calls','hweight64_above_u32_input_calls','counted_zero_input_calls','counted_all_one_input_calls','counted_one_bit_input_calls','hia_zero_returns','original_c_zero_returns','hia_returns_above_u32')
TOTAL_KEYS=OBSERVATION_KEYS+("hia_attempts","hia_returns","original_c_attempts","original_c_returns",
                            "subject_library_loads","original_c_library_loads")


def observation_counts(row,spec,correct):
    case=spec["case"];width=catalog.WIDTHS[case["entry"]];mask=(1<<width)-1;selected=case["value"]&mask
    hia=row["hia"]["value"];original=row["original_c"]["value"];c_arg=row["original_c"]["argv"][0]
    return dict(hia_calls=1,original_c_calls=1,correct_calls=int(spec["variant"]=="correct"),incorrect_calls=int(spec["variant"]!="correct"),
                hweight8_calls=int(width==8),hweight16_calls=int(width==16),hweight32_calls=int(width==32),hweight64_calls=int(width==64),
                c_unsigned_long64_calls=int(width==64),c_uint32_calls=int(width!=64),
                hweight8_high_carrier_calls=int(width==8 and case["value"]>catalog.U32),
                hweight16_high_carrier_calls=int(width==16 and case["value"]>catalog.U32),
                hweight32_high_carrier_calls=int(width==32 and case["value"]>catalog.U32),
                hweight8_c_upper_bits_calls=int(width==8 and c_arg>mask),hweight16_c_upper_bits_calls=int(width==16 and c_arg>mask),
                hweight64_above_u32_input_calls=int(width==64 and case["value"]>catalog.U32),
                counted_zero_input_calls=int(selected==0),counted_all_one_input_calls=int(selected==mask),
                counted_one_bit_input_calls=int(selected!=0 and selected&(selected-1)==0),
                hia_zero_returns=int(hia==0),original_c_zero_returns=int(original==0),hia_returns_above_u32=int(hia>catalog.U32))


def run_part(output,build_path,reference_path):
    built=verify_build(build_path);ref=reference.verify(reference_path)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False);frozen=inputs();snapshot(output,frozen)
    report=dict(schema=SCHEMA+".part",status="RUNNING",output=str(output),isolation="separate-scalar-worker",
                build_report=identity(build_path),reference_report=identity(reference_path),source_inputs=frozen,
                runtime=runtime_identity(),worker_pid=os.getpid(),corpus=corpus_binding(),hia_attempts=0,hia_returns=0,original_c_attempts=0,original_c_returns=0,
                libraries={},new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,memory_arguments=0,memory_outputs=0,
                retained_mutable_state=0,native_ilp32_abi_executed=False,fast_multiplier_branch_executed=False,default_runtime_adopted=False,full_linux_acceptance="HOLD")
    report.update({key:0 for key in OBSERVATION_KEYS});save(output/"report.json",report);loaded={}
    try:
        for variant in variant_sources():
            graph=strict(Path(built["builds"][variant]["path"]).read_bytes())
            loaded[variant]=transport.SealedLibrary(graph["library"]["path"],EXPORTS,hia=True)
        loaded["original_c"]=transport.SealedLibrary(ref["library"]["path"],c_exports(),hia=False)
        report["libraries"]={name:library.receipt() for name,library in loaded.items()}
        bindings={name:library.check() for name,library in loaded.items()}
        with gzip.open(output/"observations.jsonl.gz","xt") as journal,(output/"events.jsonl").open("x") as events:
            for index,spec in enumerate(plan()):
                case=spec["case"]
                hia=invoke(index,"hia",loaded[spec["variant"]],case,events,report)
                original=invoke(index,"original_c",loaded["original_c"],case,events,report)
                row=dict(index=index,spec=spec,hia=hia,original_c=original)
                journal.write(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n");journal.flush()
                correct=verify_row(row,spec,index,bindings)
                for key,value in observation_counts(row,spec,correct).items():report[key]+=value
                if index%512==0:save(output/"report.json",report)
        verify_sources(output,frozen)
        report.update(status="PASS",observations=identity(output/"observations.jsonl.gz"),events=identity(output/"events.jsonl"),
                      subject_library_loads=26,original_c_library_loads=1,complete_loaded_file_and_text_checked_each_call=True)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
    finally:
        try:
            for library in loaded.values():library.close()
        except BaseException as error:
            report.update(status="FAIL",cleanup_error=repr(error),cleanup_traceback=traceback.format_exc());raise
        finally:report["output_files"]=artifacts(output);save(output/"report.json",report)
    verify_part(output/"report.json");return report


def verify_part(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json" and report["schema"]==SCHEMA+".part" and report["status"]=="PASS",
            "Incomplete hweight scalar worker")
    verify_sources(output,report["source_inputs"]);require(report["runtime"]==runtime_identity(),"Runtime changed")
    require(report["corpus"]==corpus_binding(),"Original complete corpus identity changed")
    for key in ("build_report","reference_report","observations","events"):transport.check_identity(report[key])
    require(Path(report["observations"]["path"])==output/"observations.jsonl.gz" and Path(report["events"]["path"])==output/"events.jsonl",
            "Changed worker-local journal path")
    require(report["output_files"]==artifacts(output),"Complete scalar worker artifact inventory changed")
    built=verify_build(report["build_report"]["path"]);ref=reference.verify(report["reference_report"]["path"])
    variants=variant_sources();require(set(report["libraries"])==set(variants)|{"original_c"},"Wrong loaded scalar library inventory")
    for variant in variants:
        graph=strict(Path(built["builds"][variant]["path"]).read_bytes())
        verify_library(report["libraries"][variant],graph["library"]["path"],EXPORTS,hia=True)
    verify_library(report["libraries"]["original_c"],ref["library"]["path"],c_exports(),hia=False)
    bindings={name:row["binding"] for name,row in report["libraries"].items()}
    counts=Counter();variants_seen=Counter();entry_seen=Counter();candidates={};raw_seen={};c_seen=set();counted_seen=set();labels=[];actual_rows=[]
    selected_values={entry:set() for entry in EXPORTS}
    limits={entry:{side:[None,None] for side in ("hia","original_c")} for entry in EXPORTS}
    with gzip.open(output/"observations.jsonl.gz","rt") as journal,(output/"events.jsonl").open() as events:
        for index,spec in enumerate(plan()):
            row=strict(next(journal));correct=verify_row(row,spec,index,bindings);case=spec["case"];entry=case["entry"]
            for side in ("hia","original_c"):
                verify_events(events,row,side);value=row[side]["value"];bounds=limits[entry][side]
                bounds[0]=value if bounds[0] is None else min(bounds[0],value)
                bounds[1]=value if bounds[1] is None else max(bounds[1],value)
            counts.update(observation_counts(row,spec,correct));variants_seen[spec["variant"]]+=1;entry_seen[entry]+=1
            collect_candidates(candidates,row,spec,index,raw_seen)
            if spec["variant"]=="correct":
                labels.append(case["id"]);actual_rows.append(case);c_seen.add((entry,correct["original_c_args"][0]))
                selected=case["value"]&((1<<catalog.WIDTHS[entry])-1);counted_seen.add((entry,selected));selected_values[entry].add(selected)
        require(journal.read()=="" and events.read()=="","Trailing or missing scalar observations/events")
    require(len(labels)==len(set(labels))==79700 and variants_seen==Counter({"correct":79700,**{name:1 for name in variants if name!="correct"}}),
            "Original corpus or wrong-subject call inventory changed")
    expected_entries=Counter(catalog.EXPECTED_COUNTS)
    expected_entries.update(case["entry"] for _,_,case in catalog.variants(author.render()))
    require(entry_seen==expected_entries,"Per-export complete call inventory changed")
    require(sha(json.dumps(actual_rows,sort_keys=True,separators=(",",":"),allow_nan=False).encode())==report["corpus"]["adapted_complete_rows_sha256"],
            "Original labels, order or repeated scalar stimuli changed")
    require(len(raw_seen)==report["corpus"]["unique_entry_raw_values"] and len(c_seen)==report["corpus"]["unique_entry_c_argument_values"]
            and len(counted_seen)==report["corpus"]["unique_entry_counted_values"],"Complete entry/raw/C-argument/counted inventory differs")
    domains={}
    for entry,values in selected_values.items():
        width=catalog.WIDTHS[entry]
        if width in (8,16):require(values==set(range(1<<width)),"Missing actual complete 8/16-bit selected domain")
        domains[entry]=dict(counted_bits=width,distinct_selected_values=len(values),complete_selected_domain=width in (8,16),
                           complete_physical_argument_domain=False)
    for key in OBSERVATION_KEYS:require(type(report[key]) is int and report[key]==counts[key],"Scalar observation count differs: "+key)
    for side in ("hia","original_c"):
        require(type(report[side+"_attempts"]) is int and type(report[side+"_returns"]) is int
                and report[side+"_attempts"]==report[side+"_returns"]==counts[side+"_calls"]==79725,"Missing scalar attempt or return")
    require(type(report["subject_library_loads"]) is int and report["subject_library_loads"]==26
            and type(report["original_c_library_loads"]) is int and report["original_c_library_loads"]==1,"Wrong actual library load count")
    require(type(report["worker_pid"]) is int and report["worker_pid"]>0 and report["isolation"]=="separate-scalar-worker"
            and report["complete_loaded_file_and_text_checked_each_call"] is True
            and report["memory_arguments"]==report["memory_outputs"]==report["retained_mutable_state"]==0
            and report["new_hia_compilers"]==report["new_native_gate_calls"]==report["guest_executions"]==0
            and report["native_ilp32_abi_executed"] is False and report["fast_multiplier_branch_executed"] is False
            and report["default_runtime_adopted"] is False and report["full_linux_acceptance"]=="HOLD","Changed scalar qualification scope")
    controls=saved_controls(candidates,bindings)
    require(len(controls)==96 and sum(name.startswith("event-") for name in controls)==32,"Saved control scope changed")
    return dict(status="PASS",counts=dict(counts),variant_calls=dict(variants_seen),entry_calls=dict(entry_seen),actual_return_limits=limits,
                actual_selected_domains=domains,corpus=report["corpus"],saved_observation_controls=controls,
                memory_arguments=0,retained_mutable_state=0,native_ilp32_abi_executed=False,fast_multiplier_branch_executed=False,
                new_subject_calls=0,new_original_c_calls=0,new_compilers=0,new_library_loads=0,new_guests=0)


def saved_controls(candidates,libraries):
    definitions=[
        ("row-index","first"),("row-index-boolean","first"),("original-label","first"),("original-entry","first"),
        ("variant-identity","incorrect"),("missing-hia-call","first"),("missing-c-call","first"),("hia-value-word","first"),
        ("hia-extra-argument","first"),("c-extra-argument","first"),("hia-missing-argument","first"),("c-missing-argument","first"),
        ("hia-entry","first"),("c-entry","first"),("hia-abi-return","first"),("hia-abi-argument","first"),
        ("hia-result","first"),("hia-boolean-result","zero8"),("hia-negative-result","first"),("hia-return-over-u64","first"),
        ("complete-text-hash","first"),("complete-file-hash","first"),("wrong-subject-library","incorrect"),
        ("c-library-substitution","first"),("wrong-hia-u32-narrowed","wide-result")]
    for width in (8,16,32,64):
        suffix=str(width)
        definitions.extend((("repeated"+suffix+"-label","repeated"+suffix),("hia-wide"+suffix+"-word","wide"+suffix),
            ("c"+suffix+"-argument","wide"+suffix),("c"+suffix+"-abi-return","entry"+suffix),
            ("c"+suffix+"-abi-argument","entry"+suffix),("c"+suffix+"-result","entry"+suffix),
            ("c"+suffix+"-boolean-result","zero"+suffix),("c"+suffix+"-negative-result","entry"+suffix),
            ("c"+suffix+"-upper-return-word","entry"+suffix)))
    definitions.extend((("c8-unused-upper-argument","c-upper8"),("c16-unused-upper-argument","c-upper16"),
                        ("c64-return-over-u64","entry64")))
    definitions.extend((("event-hia-full-word","wide8"),("event-hia-boolean-result","zero8"),("event-entry","first"),
        ("event-index-boolean","first"),("event-argument-boolean","first"),("event-missing-return","first"),
        ("event-extra-field","first"),("event-wrong-hia-narrowed","wide-result"),("event-hia-return-over-u64","first")))
    for width in (8,16,32,64):
        suffix=str(width)
        definitions.extend((("event-c"+suffix+"-argument","wide"+suffix),("event-c"+suffix+"-boolean-result","zero"+suffix),
            ("event-c"+suffix+"-signature","entry"+suffix),("event-c"+suffix+"-return-type","entry"+suffix),
            ("event-c"+suffix+"-result","entry"+suffix)))
    definitions.extend((("event-c8-unused-upper-argument","c-upper8"),("event-c16-unused-upper-argument","c-upper16"),
                        ("event-c64-return-over-u64","entry64")))
    require(len(definitions)==96 and len({name for name,_ in definitions})==96,"Wrong scalar control inventory")
    rejected=[]
    for name,key in definitions:
        require(key in candidates,"Missing scalar saved-control witness: "+key)
        original,spec,index,related=candidates[key];row=copy.deepcopy(original);width=catalog.WIDTHS[spec["case"]["entry"]]
        if name.startswith("event-"):
            side="original_c" if name.startswith("event-c") else "hia";observed=row[side];case=spec["case"]
            attempted=dict(index=index,side=side,entry=call_entry(case,side),event="attempt",argv=observed["argv"],signature=observed["signature"])
            returned=dict(index=index,side=side,entry=call_entry(case,side),event="return",value=observed["value"],result_type=observed["signature"]["result"])
            baseline=json.dumps([attempted,returned],sort_keys=True)
            if name=="event-hia-full-word":attempted["argv"][0]^=1<<63
            elif name.endswith("-unused-upper-argument"):attempted["argv"][0]&=(1<<width)-1
            elif name.startswith("event-c") and name.endswith("-argument"):
                attempted["argv"][0]=attempted["argv"][0]&catalog.U32 if width==64 else attempted["argv"][0]+(1<<32)
            elif name.endswith("-boolean-result"):returned["value"]=False
            elif name.endswith("-return-over-u64"):returned["value"]=1<<64
            elif name=="event-entry":attempted["entry"]+="_changed"
            elif name=="event-index-boolean":attempted["index"]=False
            elif name=="event-argument-boolean":attempted["argv"][0]=False
            elif name=="event-extra-field":attempted["fabricated"]=True
            elif name=="event-wrong-hia-narrowed":returned["value"]&=catalog.U32
            elif name.startswith("event-c") and name.endswith("-signature"):
                attempted["signature"]["result"]="unsigned-int32" if width==64 else "unsigned-long64"
            elif name.startswith("event-c") and name.endswith("-return-type"):
                returned["result_type"]="unsigned-int32" if width==64 else "unsigned-long64"
            elif name.startswith("event-c") and name.endswith("-result"):returned["value"]^=1
            elif name!="event-missing-return":raise ValueError("Unimplemented scalar event corruption: "+name)
            records=[attempted] if name=="event-missing-return" else [attempted,returned]
            require(json.dumps(records,sort_keys=True)!=baseline,"Saved event corruption changed nothing")
            stream=io.StringIO("".join(json.dumps(record)+"\n" for record in records))
            try:verify_events(stream,original,side)
            except (ValueError,AssertionError,KeyError,IndexError,StopIteration):rejected.append(name)
            else:raise ValueError("Changed scalar FFI event admitted: "+name)
            continue
        if name=="row-index":row["index"]+=1
        elif name=="row-index-boolean":row["index"]=False
        elif name=="original-label":row["spec"]["case"]["id"]+="_changed"
        elif name=="original-entry":row["spec"]["case"]["entry"]=next(entry for entry in EXPORTS if entry!=spec["case"]["entry"])
        elif name.startswith("repeated") and name.endswith("-label"):row["spec"]["case"]["id"]=related
        elif name=="variant-identity":row["spec"]["variant"]="correct"
        elif name=="missing-hia-call":row["hia"]=None
        elif name=="missing-c-call":row["original_c"]=None
        elif name=="hia-value-word":row["hia"]["argv"][0]^=1
        elif name.startswith("hia-wide"):row["hia"]["argv"][0]^=1<<63
        elif name.endswith("-unused-upper-argument"):row["original_c"]["argv"][0]&=(1<<width)-1
        elif name.startswith("c") and name.endswith("-argument") and "-abi-" not in name and name!="c-extra-argument" and name!="c-missing-argument":
            row["original_c"]["argv"][0]=row["original_c"]["argv"][0]&catalog.U32 if width==64 else row["original_c"]["argv"][0]+(1<<32)
        elif name in ("hia-extra-argument","c-extra-argument"):
            side="hia" if name.startswith("hia-") else "original_c";row[side]["argv"].append(0)
        elif name in ("hia-missing-argument","c-missing-argument"):
            side="hia" if name.startswith("hia-") else "original_c";row[side]["argv"].clear()
        elif name=="hia-entry":row["hia"]["entry"]=next(entry for entry in EXPORTS if entry!=spec["case"]["entry"])
        elif name=="c-entry":row["original_c"]["entry"]=next(entry for entry in C_SIGNATURES if entry!=row["original_c"]["entry"])
        elif name in ("hia-abi-return","hia-abi-argument"):
            row["hia"]["signature"]["result" if name.endswith("return") else "parameters"]="unsigned-int32" if name.endswith("return") else ["unsigned-int32"]
        elif name.startswith("c") and name.endswith("-abi-return"):
            row["original_c"]["signature"]["result"]="unsigned-int32" if width==64 else "unsigned-long64"
        elif name.startswith("c") and name.endswith("-abi-argument"):
            row["original_c"]["signature"]["parameters"]=["unsigned-int32" if width==64 else "unsigned-long-long64"]
        elif name.endswith("-boolean-result"):row["hia" if name.startswith("hia-") else "original_c"]["value"]=False
        elif name.endswith("-negative-result"):row["hia" if name.startswith("hia-") else "original_c"]["value"]=-1
        elif name.endswith("-return-over-u64"):row["hia" if name.startswith("hia-") else "original_c"]["value"]=1<<64
        elif name.startswith("c") and name.endswith("-upper-return-word"):row["original_c"]["value"]+=1<<32
        elif name=="hia-result" or name.startswith("c") and name.endswith("-result"):
            row["hia" if name.startswith("hia-") else "original_c"]["value"]^=1
        elif name=="wrong-hia-u32-narrowed":row["hia"]["value"]&=catalog.U32
        elif name=="complete-text-hash":row["hia"]["library_after"]["text_sha256"]="0"*64
        elif name=="complete-file-hash":row["hia"]["library_after"]["file_sha256"]="0"*64
        elif name=="wrong-subject-library":
            for when in ("library_before","library_after"):row["hia"][when]=copy.deepcopy(libraries["correct"])
        elif name=="c-library-substitution":
            for when in ("library_before","library_after"):row["original_c"][when]=copy.deepcopy(libraries["correct"])
        else:raise ValueError("Unimplemented scalar corruption: "+name)
        require(json.dumps(row,sort_keys=True,allow_nan=False)!=json.dumps(original,sort_keys=True,allow_nan=False),
                "Saved scalar corruption did not change an observation")
        try:verify_row(row,spec,index,libraries)
        except (ValueError,AssertionError,KeyError,IndexError):rejected.append(name)
        else:raise ValueError("Changed saved scalar observation admitted: "+name)
    return rejected


def worker_process(output, build_path, reference_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--worker", str(Path(build_path).resolve()), "--reference-report", str(Path(reference_path).resolve()),
            "--output", str(output / "observed")]
    process = None; failure = None; stopped = False
    try:
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True)
            processes.wait_without_reaping(process, 900)
    except BaseException as error: failure = error
    finally:
        stopped = processes.stop_process_group(process)
        result = dict(argv=argv, timeout_seconds=900, pid=None if process is None else process.pid, parent_pid=os.getpid(), exit=None if process is None else process.returncode,
                      process_group_stopped=stopped, error=None if failure is None else repr(failure),
                      stdout=identity(output / "stdout"), stderr=identity(output / "stderr"),
                      report_path=str(output / "observed/report.json"))
        save(output / "process.json", result)
    if failure is not None: raise failure
    require(result["exit"] == 0 and stopped and not (output / "stderr").read_bytes(), "Isolated hweight scalar worker failed")
    verify_part(output / "observed/report.json")
    return result


def saved_replay(output, path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA + ".replay", status="RUNNING", original_report=identity(path))
    save(output / "report.json", result); guard = None
    try:
        campaign_report = strict(Path(path).read_bytes()); transport.check_identity(campaign_report["build_report"])
        built = strict(Path(campaign_report["build_report"]["path"]).read_bytes()); libraries = {}
        for variant, row in built["builds"].items():
            transport.check_identity(row); libraries[variant] = strict(Path(row["path"]).read_bytes())["library"]["path"]
        require(set(libraries) == set(variant_sources()) and len(libraries) == 26, "Incomplete saved decoder inventory")
        guard = audit.ReplayAudit(libraries, native.trusted_decoder(), native.stack.decode,
                                 event_path=output / "execution-audit.jsonl")
        with guard: result = verify_report(path)
        receipt = guard.receipt()
        require(receipt["static_decoder_subprocess_attempts"] == 52 and receipt["rejected_attempts"] == 0 and
                receipt["scope_completed"] is True and receipt["active"] is False, "Saved replay execution boundary differs")
        result["execution_audit"] = receipt; result["execution_audit_journal"] = identity(output / "execution-audit.jsonl")
        save(output / "report.json", result); return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if guard is not None: result["execution_audit"] = guard.receipt()
        save(output / "report.json", result); raise


def campaign(output,build_path):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="RUNNING",output=str(output),launcher_pid=os.getpid(),build_report=identity(build_path),
                new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,memory_arguments=0,memory_outputs=0,
                retained_mutable_state=0,native_ilp32_abi_executed=False,fast_multiplier_branch_executed=False,default_runtime_adopted=False,full_linux_acceptance="HOLD")
    save(output/"report.json",report)
    try:
        verify_build(build_path);original=reference.build(output/"linux-reference")
        report["reference_report"]=identity(output/"linux-reference/report.json")
        child=worker_process(output/"worker",build_path,report["reference_report"]["path"])
        report["worker_process"]=identity(output/"worker/process.json");report["worker_report"]=identity(child["report_path"])
        worker=strict(Path(child["report_path"]).read_bytes())
        report.update(status="PASS",**{key:worker[key] for key in TOTAL_KEYS},corpus=worker["corpus"],
                      original_c_compilations=original["original_c_compilations"],output_files=artifacts(output))
        save(output/"report.json",report);verify_report(output/"report.json");return report
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());save(output/"report.json",report);raise


def verify_report(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json" and report["schema"]==SCHEMA and report["status"]=="PASS","Incomplete hweight campaign")
    for key in ("build_report","reference_report","worker_report","worker_process"):transport.check_identity(report[key])
    require(report["output_files"]==artifacts(output),"Complete scalar campaign artifact inventory changed")
    built=verify_build(report["build_report"]["path"]);original=reference.verify(report["reference_report"]["path"])
    worker=strict(Path(report["worker_report"]["path"]).read_bytes());verified=verify_part(report["worker_report"]["path"])
    require(worker["build_report"]==report["build_report"] and worker["reference_report"]==report["reference_report"],
            "Worker substituted another independently valid build or reference")
    for key,relative in (("worker_report","worker/observed/report.json"),("worker_process","worker/process.json"),
                         ("reference_report","linux-reference/report.json")):
        require(Path(report[key]["path"])==output/relative,"Changed exact scalar campaign-local path")
    child=strict(Path(report["worker_process"]["path"]).read_bytes())
    for key in ("stdout","stderr"):transport.check_identity(child[key])
    require(Path(child["stdout"]["path"])==output/"worker/stdout" and Path(child["stderr"]["path"])==output/"worker/stderr",
            "Changed scalar worker process stream paths")
    require(type(child["pid"]) is int and child["pid"]==worker["worker_pid"]>0 and type(report["launcher_pid"]) is int
            and type(child["parent_pid"]) is int and child["parent_pid"]==report["launcher_pid"]>0 and child["pid"]!=child["parent_pid"],
            "Original scalar worker process identities differ")
    require(type(child["exit"]) is int and child["exit"]==0 and child["error"] is None and child["process_group_stopped"] is True
            and child["timeout_seconds"]==900 and child["report_path"]==report["worker_report"]["path"]
            and not Path(child["stderr"]["path"]).read_bytes(),"Scalar child did not complete successfully")
    argv=[str(Path(sys.executable).resolve()),"-I","-S","-B",str(Path(__file__).resolve()),"--worker",report["build_report"]["path"],
          "--reference-report",report["reference_report"]["path"],"--output",worker["output"]]
    require(child["argv"]==argv,"Changed exact scalar worker invocation")
    for key in TOTAL_KEYS:require(type(report[key]) is int and report[key]==worker[key],"Scalar campaign count differs: "+key)
    require(report["corpus"]==worker["corpus"]==corpus_binding(),"Campaign original corpus identity differs")
    require(report["hia_calls"]==report["hia_attempts"]==report["hia_returns"]==79725
            and report["original_c_calls"]==report["original_c_attempts"]==report["original_c_returns"]==79725,
            "Missing complete scalar calls or FFI returns")
    require(report["original_c_compilations"]==original["original_c_compilations"]==2 and report["subject_library_loads"]==26
            and report["original_c_library_loads"]==1,"Wrong scalar build/load scope")
    require(report["memory_arguments"]==report["memory_outputs"]==report["retained_mutable_state"]==0
            and report["new_hia_compilers"]==report["new_native_gate_calls"]==report["guest_executions"]==0
            and report["native_ilp32_abi_executed"] is False and report["fast_multiplier_branch_executed"] is False and report["default_runtime_adopted"] is False and report["full_linux_acceptance"]=="HOLD","Changed scalar campaign scope")
    return dict(schema=SCHEMA+".replay",status="PASS",original_report=identity(path),replayed_hia_calls=report["hia_calls"],
                replayed_original_c_calls=report["original_c_calls"],worker=verified,corpus=report["corpus"],
                hia_build_processes=built["hia_compiler_processes"],memory_arguments=0,retained_mutable_state=0,
                new_subject_calls=0,new_original_c_calls=0,new_compilers=0,new_library_loads=0,new_guests=0,
                native_ilp32_abi_executed=False,fast_multiplier_branch_executed=False,default_runtime_adopted=False,full_linux_acceptance="HOLD")


def call_entry(case,side):
    return C_EXPORTS[case["entry"]] if side=="original_c" else case["entry"]


def abi_signature(case,side):
    if side=="original_c":return copy.deepcopy(C_SIGNATURES[call_entry(case,side)])
    return dict(parameters=["unsigned-int64"],result="unsigned-int64")


def ffi_types(case,side):
    if side=="original_c":return c_exports()[call_entry(case,side)]
    return ([C.c_uint64],C.c_uint64)


def c_bounds(case):
    return (catalog.MASK,catalog.MASK) if catalog.WIDTHS[case["entry"]]==64 else (catalog.U32,catalog.U32)


def collect_candidates(candidates,row,spec,index,raw_seen):
    case=spec["case"];width=str(catalog.WIDTHS[case["entry"]]);record=(row,spec,index,None)
    candidates.setdefault("first",record);candidates.setdefault("entry"+width,record)
    if spec["variant"]=="correct":
        key=(case["entry"],case["value"])
        if key in raw_seen:candidates.setdefault("repeated"+width,(row,spec,index,raw_seen[key]))
        else:raw_seen[key]=case["id"]
        if row["original_c"]["value"]==0:candidates.setdefault("zero"+width,record)
        if case["value"]>catalog.U32:candidates.setdefault("wide"+width,record)
        if width in ("8","16") and row["original_c"]["argv"][0]>((1<<int(width))-1):
            candidates.setdefault("c-upper"+width,record)
    else:
        candidates.setdefault("incorrect",record)
        if row["hia"]["value"]>catalog.U32:candidates.setdefault("wide-result",record)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build",action="store_true");mode.add_argument("--run");mode.add_argument("--worker");mode.add_argument("--replay")
    parser.add_argument("--core-compiler");parser.add_argument("--disjoint-compiler-dir");parser.add_argument("--reference-report")
    parser.add_argument("--output",required=True);args=parser.parse_args()
    if args.build:
        require(args.core_compiler and args.disjoint_compiler_dir,"Both original compiler locations are required")
        result=build(args.output,args.core_compiler,args.disjoint_compiler_dir)
    elif args.run:result=campaign(args.output,args.run)
    elif args.worker:
        require(args.reference_report,"The scalar worker needs its exact original-C report")
        result=run_part(args.output,args.worker,args.reference_report)
    else:result=saved_replay(args.output,args.replay)
    print(json.dumps({key:result[key] for key in ("schema","status","hia_calls","original_c_calls","replayed_hia_calls","replayed_original_c_calls")
                      if key in result},sort_keys=True))


if __name__=="__main__":main()
