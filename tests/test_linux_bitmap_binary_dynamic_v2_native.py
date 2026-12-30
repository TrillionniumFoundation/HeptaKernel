#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute and independently replay dynamic LE64 bitmap and/or/xor/andnot."""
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
    raise SystemExit("Native bitmap_binary_dynamic qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_bitmap_binary_dynamic_v2 as author
import hia_primitives_native as native
import linux_bitmap_binary_dynamic_v2_cases as catalog
import linux_bitmap_binary_dynamic_v2_reference as reference
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.linux-bitmap-binary-dynamic-native.v2"
BUILD_SCHEMA = SCHEMA + ".build"
EXPORTS = author.EXPORTS
C_EXPORTS = {name:"oracle_bitmap_"+name for name in ("and","or","xor","andnot")}
BOOL_OPERATIONS=("and","andnot")
QUALIFIED_SUPPORT = {
    "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
    "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c"),
}


def verify_workflow_paths(paths):
    workflow=ROOT/".github/workflows/native-linux-bitmap-binary-dynamic-v2.yml"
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
        ROOT / "tests/test_linux_bitmap_binary_dynamic_v2_cases.py", ROOT / "tests/test_linux_bitmap_binary_dynamic_v2_reference.py",
        ROOT / "docs/native-linux-bitmap-binary-dynamic-v2.md", ROOT / ".github/workflows/native-linux-bitmap-binary-dynamic-v2.yml",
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
            report["status"] == "COMPILED", "Incomplete bitmap_binary_dynamic build")
    verify_sources(output, report["source_inputs"])
    require(report["public_abi"]==public_abi(),"Public ABI validation differs")
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == 9, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(built["exports"] == EXPORTS, "Wrong exported bitmap_binary_dynamic ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build executed subject code")
    require(report["hia_compiler_processes"] == 27 and report["native_prelink_calls"] == 9,
            "Wrong build process counts")
    require(report["hia_compiler_processes_scope"]=="Successfully completed modules only; attempted processes are recorded separately",
            "Compiler completion count scope changed")
    attempts=report["compiler_attempts"];transport.check_identity(attempts["journal"])
    require(report["attempted_compiler_processes"]==attempts["attempted_compiler_processes"]==27 and attempts["scope_completed"] is True and attempts["active"] is False and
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
            and C.sizeof(C.c_int) == 4 and C.sizeof(C.c_bool)==1, "Little-endian LP64 and signed int32 reference bridge required")
    return dict(python=identity(sys.executable), version=sys.version, platform=sys.platform,
                machine=platform.machine(), byteorder=sys.byteorder, pointer_bytes=C.sizeof(C.c_void_p),
                size_t_bytes=C.sizeof(C.c_size_t), ulong_bytes=C.sizeof(C.c_ulong), int_bytes=C.sizeof(C.c_int), bool_bytes=C.sizeof(C.c_bool))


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


def verify_events(stream,row,side):
    observed=row[side]
    if observed is None or not observed["called"]:return
    attempted,returned=strict(next(stream)),strict(next(stream));operation=row["spec"]["case"]["operation"]
    require(type(attempted["index"]) is int and type(returned["index"]) is int,"Wrong FFI event index type")
    if side=="original_c":
        require(type(returned["value"]) is bool if operation in BOOL_OPERATIONS else returned["value"] is None,
                "Original C bool8/void event return type differs")
    else:require(type(returned["value"]) is int,"HIA event must preserve its unsigned scalar result")
    require(type(attempted["argv"]) is list and all(type(word) is int for word in attempted["argv"]),"Noninteger FFI argument words")
    entry=catalog.EXPORTS[operation] if side=="hia" else C_EXPORTS[operation]
    require(attempted==dict(index=row["index"],side=side,entry=entry,event="attempt",argv=observed["argv"]),"Missing or changed exact FFI attempt")
    require(returned==dict(index=row["index"],side=side,entry=entry,event="return",value=observed["value"]),"Missing or changed exact FFI return")


def protected_process(output, build_path, reference_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--protected", str(Path(build_path).resolve()), "--reference-report", str(Path(reference_path).resolve()),
            "--output", str(output / "observed")]
    process = None; failure = None; stopped = False
    try:
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True)
            processes.wait_without_reaping(process, 300)
    except BaseException as error: failure = error
    finally:
        stopped = processes.stop_process_group(process)
        result = dict(argv=argv, timeout_seconds=300, exit=None if process is None else process.returncode,
                      process_group_stopped=stopped, error=None if failure is None else repr(failure),
                      stdout=identity(output / "stdout"), stderr=identity(output / "stderr"),
                      report_path=str(output / "observed/report.json"))
        save(output / "process.json", result)
    if failure is not None: raise failure
    require(result["exit"] == 0 and stopped and not (output / "stderr").read_bytes(), "Protected bitmap_binary_dynamic worker failed")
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
        require(set(libraries) == set(variant_sources()) and len(libraries) == 9, "Incomplete saved decoder inventory")
        guard = audit.ReplayAudit(libraries, native.trusted_decoder(), native.stack.decode,
                                 event_path=output / "execution-audit.jsonl")
        with guard: result = verify_report(path)
        receipt = guard.receipt()
        require(receipt["static_decoder_subprocess_attempts"] == 27 and receipt["rejected_attempts"] == 0 and
                receipt["scope_completed"] is True and receipt["active"] is False, "Saved replay execution boundary differs")
        result["execution_audit"] = receipt; result["execution_audit_journal"] = identity(output / "execution-audit.jsonl")
        save(output / "report.json", result); return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if guard is not None: result["execution_audit"] = guard.receipt()
        save(output / "report.json", result); raise


def c_exports():
    expected={C_EXPORTS[name]:dict(result="bool8" if name in BOOL_OPERATIONS else "void",
              parameters=["ulong-pointer","const-ulong-pointer","const-ulong-pointer","unsigned-int32"])
              for name in catalog.EXPORTS}
    require(reference.c_signatures()==expected,"Original dynamic binary C ABI changed")
    return {name:([C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32],C.c_bool if row["result"]=="bool8" else None)
            for name,row in expected.items()}


def plan(protected=False):
    if protected:
        for case in catalog.protected_cases():yield dict(group="protected",variant="correct",case=case)
        for case in catalog.raw_pointer_cases():yield dict(group="raw-pointer",variant="correct",case=case)
        return
    for case in catalog.cases():yield dict(group="ordinary",variant="correct",case=case)
    for case in catalog.persistent_cases():yield dict(group="persistent",variant="correct",case=case)
    for name,_,case in catalog.variants(author.render()):yield dict(group="incorrect",variant=name,case=case)





def root_phase(case,role):
    return case["views"][role]["offset"]%8





def expected_projection(case,correct,argv,*,raw=False):
    if raw:return None
    if not correct["admitted"]:return "extent-refusal"
    if case["right_offset"]>case["views"][1]["length"]:return "zero-count-offset-outside-capture"
    if case["right_offset"]%8:return "readonly-offset-phase-skip"
    return "aligned-c-projection" if argv[0]%8 or argv[4]%8 else "equally-aligned-shared-pair"


def argument_words(case,addresses,*,c_reference=False,raw=False,called=True):
    if raw:
        require(not c_reference,"Raw-null C calls are not admitted")
        shape=catalog.admission(case["lengths"],case["nbits"],case["right_offset"])
        require(shape["no_access"] and case["expected_return"]==(0 if shape["admitted"] else catalog.BAD),
                "Raw-null metadata would permit access or has an incorrect status")
        return [0,case["lengths"][1],case["nbits"],case["right_offset"],0,case["lengths"][0]]
    if c_reference and not called:return None
    dst=addresses[0]+case["views"][0]["offset"];left=addresses[1]+case["views"][1]["offset"]
    if c_reference:
        require(case["right_offset"]<=case["views"][1]["length"],"Cannot derive an original-C pointer outside the captured pair")
        right=left+case["right_offset"]
        require(dst%8==left%8==right%8==0,"Original C effective binary views are not aligned")
        return [dst,left,right,case["nbits"]&catalog.U32]
    return [left,case["views"][1]["length"],case["nbits"],case["right_offset"],dst,case["views"][0]["length"]]


class Buffers:
    def __init__(self,case,index,*,c_reference=False,protected=False,raw=False):
        require(not(c_reference and raw),"No fabricated raw C transport")
        self.index=index;self.c_reference=c_reference;self.raw=raw;self.case=case;self.roots={}
        values={} if raw else {role:bytes.fromhex(text) for role,text in enumerate(case["roots_hex"])}
        for role,logical in values.items():
            extra=7 if c_reference else 0;phase=root_phase(case,role)
            padding=(len(logical)+extra-phase)%8 if c_reference and protected else 0
            payload=bytes([0xC7])*padding+logical+bytes([0xC7])*(extra-padding)
            owned=transport.Allocation(payload,index,role,protected=protected,readonly=protected and role!=0)
            if c_reference and not protected:
                padding=(-owned.address-phase)%8
                owned.update(bytes([0xC7])*padding+logical+bytes([0xC7])*(extra-padding))
            self.roots[role]=dict(owned=owned,padding=padding,length=len(logical))
        if c_reference and catalog.model(case)["original_c_admitted"]:
            require(all(pointer%8==0 for pointer in self.arguments(case)[:-1]),"Original C joint owner projection failed")

    def logical_roots(self):
        return {role:row["owned"].body()[row["padding"]:row["padding"]+row["length"]].hex()
                for role,row in self.roots.items()}

    def memory(self):
        return dict(allocation_index=self.index,c_reference=self.c_reference,raw_null=self.raw,
                    roots=[dict(role=role,description=row["owned"].description(),logical_offset=row["padding"],
                                logical_bytes=row["length"],complete_hex=row["owned"].complete().hex())
                           for role,row in self.roots.items()])

    def arguments(self,case,*,called=True):
        addresses={role:row["owned"].address+row["padding"] for role,row in self.roots.items()}
        return argument_words(case,addresses,c_reference=self.c_reference,raw=self.raw,called=called)

    def apply_updates(self,case):
        require(not self.raw and [(v["root"],v["offset"]) for v in case["views"]]==
                [(v["root"],v["offset"]) for v in self.case["views"]],"Retained logical view geometry changed")
        for change in case["caller_updates"]:
            row=self.roots[change["root"]];payload=bytearray(row["owned"].body())
            require(0<=change["offset"]<row["length"] and 0<=change["value"]<=255,"Caller update escapes root")
            payload[row["padding"]+change["offset"]]=change["value"];row["owned"].update(bytes(payload))
        logical=[self.logical_roots()[role] for role in range(2)]
        if self.c_reference:
            require(logical[1:]==case["roots_hex"][1:] and len(logical[0])==len(case["roots_hex"][0]),
                    "Retained C readonly inputs or destination extent differ")
        else:require(logical==case["roots_hex"],"Retained HIA complete logical input differs")
        self.case=case

    def close(self):
        for row in self.roots.values():row["owned"].close()


def outcomes(spec):
    case=spec["case"]
    if spec["group"]=="raw-pointer":
        argument_words(case,{},raw=True)
        correct=dict(return_u64=case["expected_return"],roots_after_hex=[],original_c_admitted=False,
                     expected_c_return=None,**catalog.admission(case["lengths"],case["nbits"],case["right_offset"]))
    else:correct=catalog.model(case)
    wanted=correct if spec["variant"]=="correct" else catalog.incorrect_outcome(spec["variant"],case)
    if spec["variant"]!="correct":
        require((wanted["return_u64"],wanted["roots_after_hex"])!=(correct["return_u64"],correct["roots_after_hex"]),
                "Incorrect subject has no distinguishing status/state outcome")
    return correct,wanted


def c_after_roots(case,before,correct):
    result=list(before)
    if correct["original_c_admitted"]:
        view=case["views"][0];at=view["offset"];length=correct["required_bytes"]
        destination=bytearray.fromhex(before[0]);wanted=bytes.fromhex(correct["roots_after_hex"][0])
        destination[at:at+length]=wanted[at:at+length];result[0]=destination.hex()
    return result


def invoke(index,side,library,buffers,case,events,counts,*,called=True):
    audit.deny_subject_execution(side+"-entry")
    entry=catalog.EXPORTS[case["operation"]] if side=="hia" else C_EXPORTS[case["operation"]]
    argv=buffers.arguments(case,called=called);before=buffers.memory();binding=library.check();value=None
    if called:
        event(events,dict(index=index,side=side,entry=entry,event="attempt",argv=argv));counts[side+"_attempts"]+=1
        value=library.functions[entry](*argv)
        counts[side+"_returns"]+=1;event(events,dict(index=index,side=side,entry=entry,event="return",value=value))
    return dict(called=called,argv=argv,before=before,after=buffers.memory(),value=value,
                library_before=binding,library_after=library.check())


def verify_memory(memory,case,logical_roots,index,*,protected,c_reference,raw=False):
    require(type(memory) is dict and set(memory)=={"allocation_index","c_reference","raw_null","roots"},
            "Wrong complete memory schema")
    require(type(memory["allocation_index"]) is int and 0<=memory["allocation_index"]<=index and
            memory["c_reference"] is c_reference and memory["raw_null"] is raw,"Wrong transport identity")
    roles=() if raw else tuple(range(2))
    require(len(memory["roots"])==len(roles)==len(logical_roots),"Wrong complete root inventory")
    addresses={};spans=[]
    for role,root,encoded in zip(roles,memory["roots"],logical_roots,strict=True):
        logical=bytes.fromhex(encoded);desc=root["description"]
        require(logical.hex()==encoded and set(root)=={"role","description","logical_offset","logical_bytes","complete_hex"},
                "Noncanonical complete logical root")
        require(type(root["role"]) is int and root["role"]==role and type(root["logical_bytes"]) is int and
                root["logical_bytes"]==len(logical) and type(root["logical_offset"]) is int,"Wrong logical root geometry")
        require(set(desc)=={"base","body_address","offset","length","bytes","protected","readonly_mapping","exact_root_end_prot_none"}
                and all(type(desc[key]) is int for key in ("base","body_address","offset","length","bytes")),
                "Wrong complete allocation description")
        extra=7 if c_reference else 0;physical_length=len(logical)+extra
        if protected:
            size=((physical_length+64+4095)//4096)*4096;offset=size-physical_length
            require(desc["base"]%4096==0,"Protected mapping is not page aligned")
        else:offset=64+(memory["allocation_index"]*3+role*5)%16;size=offset+physical_length+64
        require(0<desc["base"]<desc["base"]+size<1<<64 and desc["body_address"]==desc["base"]+offset and
                desc["offset"]==offset and desc["length"]==physical_length and desc["bytes"]==size,
                "Complete physical allocation geometry differs")
        physical_start=desc["base"]-(4096 if protected else 0)
        physical_end=desc["base"]+size+(4096 if protected else 0)
        require(0<physical_start<physical_end<1<<64 and
                all(physical_end<=start or end<=physical_start for start,end in spans),
                "Distinct complete owners, including inaccessible guard pages, overlap")
        spans.append((physical_start,physical_end))
        pad=(-desc["body_address"]-root_phase(case,role))%8 if c_reference else 0
        require(root["logical_offset"]==pad,"Original-C whole-owner alignment projection offset differs")
        expected=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:expected+=bytes([0xB1+role])*64
        require(root["complete_hex"]==expected.hex(),"Complete backing bytes, alignment padding or canaries differ")
        readonly=protected and role!=0
        require(desc["protected"] is protected and desc["exact_root_end_prot_none"] is protected and
                desc["readonly_mapping"] is readonly,"Wrong actual mapping protection")
        addresses[role]=desc["body_address"]+pad
    return addresses,spans


def memory_logical(memory,role):
    root=memory["roots"][role];start=root["description"]["offset"]+root["logical_offset"]
    return bytes.fromhex(root["complete_hex"])[start:start+root["logical_bytes"]]


def verify_row(row,spec,index,libraries,c_before,*,protected=False):
    require(set(row)=={"index","spec","c_before_roots_hex","hia","original_c","c_projection"} and
            type(row["index"]) is int and row["index"]==index and
            json.dumps(row["spec"],sort_keys=True,allow_nan=False)==json.dumps(spec,sort_keys=True,allow_nan=False),
            "Changed exact native case plan")
    case=spec["case"];raw=spec["group"]=="raw-pointer";correct,wanted=outcomes(spec)
    h_before=[] if raw else case["roots_hex"]
    require(row["c_before_roots_hex"]==c_before,"Original-C retained input projection differs")
    if raw:
        require(c_before is None and row["original_c"] is None and row["c_projection"] is None,"Raw case fabricated C execution")
    else:
        require(len(c_before)==2 and c_before[1:]==case["roots_hex"][1:] and
                len(bytes.fromhex(c_before[0]))==len(bytes.fromhex(case["roots_hex"][0])),
                "Original-C complete readonly inputs or destination extent differ")
    observed_spans={}
    for side in ("hia","original_c"):
        if raw and side=="original_c":continue
        observed=row[side];c_side=side=="original_c"
        require(type(observed) is dict and set(observed)=={"called","argv","before","after","value","library_before","library_after"},
                "Wrong exact call schema")
        binding=libraries["original_c" if c_side else spec["variant"]]
        require(observed["library_before"]==observed["library_after"]==binding,"Loaded complete file/text changed")
        called=correct["original_c_admitted"] if c_side else True
        require(observed["called"] is called,"Changed C eligibility or missing HIA call")
        before=c_before if c_side else h_before
        after=c_after_roots(case,c_before,correct) if c_side else wanted["roots_after_hex"]
        addresses,spans=verify_memory(observed["before"],case,before,index,protected=protected,c_reference=c_side,raw=raw)
        after_addresses,after_spans=verify_memory(observed["after"],case,after,index,protected=protected,c_reference=c_side,raw=raw)
        require(addresses==after_addresses and spans==after_spans and
                observed["before"]["allocation_index"]==observed["after"]["allocation_index"],"Backing identity changed during call")
        argv=argument_words(case,addresses,c_reference=c_side,raw=raw,called=called)
        if called:
            require(type(observed["argv"]) is list and all(type(word) is int and 0<=word<=catalog.MASK for word in observed["argv"])
                    and observed["argv"]==argv,"Actual complete ABI arguments differ")
            if c_side:
                if case["operation"] in BOOL_OPERATIONS:
                    require(type(observed["value"]) is type(correct["expected_c_return"]) is bool and
                            observed["value"]==correct["expected_c_return"],"Actual original bool8 return differs")
                else:require(observed["value"] is None and correct["expected_c_return"] is None,"Original void call fabricated a value")
                require(argv[2]-argv[1]==case["right_offset"],"Actual readonly aliases were split or shifted")
            else:
                require(type(observed["value"]) is int and 0<=observed["value"]<=catalog.MASK and
                        observed["value"]==wanted["return_u64"],"Native status/full-width carrier differs")
        else:require(observed["argv"] is None and observed["value"] is None,"Skipped C call fabricated arguments or return")
        observed_spans[side]=spans
    if not raw:
        require(all(end<=other or other_end<=start for start,end in observed_spans["hia"]
                    for other,other_end in observed_spans["original_c"]),"HIA and original-C complete physical allocations overlap")
        require(row["c_projection"]==expected_projection(case,correct,row["hia"]["argv"]),"C eligibility/alignment projection differs")
        if spec["variant"]=="correct" and correct["original_c_admitted"]:
            if case["operation"] in BOOL_OPERATIONS:
                require(row["hia"]["value"]==int(row["original_c"]["value"]),"Actual HIA scalar differs from original bool8")
            else:require(row["hia"]["value"]==0 and row["original_c"]["value"] is None,"HIA status or original void result differs")
            at=case["views"][0]["offset"];length=correct["required_bytes"]
            require(memory_logical(row["hia"]["after"],0)[at:at+length]==
                    memory_logical(row["original_c"]["after"],0)[at:at+length],
                    "Actual dynamic binary destination words differ between HIA and C")
    return correct








def alias_shape(case,correct):
    length=correct["required_bytes"] if correct["admitted"] else 0;right=case["right_offset"]
    return dict(exact=bool(length and right==0),partial=bool(length and 0<right<length))


def unused_pair_byte(case,correct):
    begin=case["views"][1]["offset"];length=correct["required_bytes"];right=case["right_offset"]
    ranges=[(begin,begin+length),(begin+right,begin+right+length)]
    return next((i for i in range(len(bytes.fromhex(case["roots_hex"][1])))
                 if all(not(start<=i<end) for start,end in ranges)),None)


OBSERVATION_KEYS=("hia_calls","original_c_calls","raw_pointer_calls","raw_no_access_hia_calls",
    "persistent_calls","incorrect_calls","aligned_c_projection_calls","unaligned_hia_destination_calls",
    "unaligned_hia_pair_calls","allocated_admission_c_skips","incompatible_phase_c_skips","out_of_pool_zero_c_skips",
    "no_access_hia_calls","no_access_c_calls","boolean_c_calls","true_boolean_c_calls","false_boolean_c_calls",
    "void_c_calls","readonly_exact_alias_hia_calls","readonly_exact_alias_c_calls",
    "readonly_partial_alias_hia_calls","readonly_partial_alias_c_calls","one_mib_hia_calls","one_mib_c_calls")


def observation_counts(row,spec,correct):
    result=Counter();raw=spec["group"]=="raw-pointer";case=spec["case"]
    original=row["original_c"];called=original is not None and original["called"]
    result["hia_calls"]+=1;result["original_c_calls"]+=called;result["raw_pointer_calls"]+=raw
    result["persistent_calls"]+=spec["group"]=="persistent";result["incorrect_calls"]+=spec["group"]=="incorrect"
    boolean=called and case["operation"] in BOOL_OPERATIONS
    result["boolean_c_calls"]+=boolean;result["void_c_calls"]+=called and not boolean
    result["true_boolean_c_calls"]+=boolean and original["value"] is True
    result["false_boolean_c_calls"]+=boolean and original["value"] is False
    result["aligned_c_projection_calls"]+=called and row["c_projection"]=="aligned-c-projection"
    result["unaligned_hia_destination_calls"]+=not raw and row["hia"]["argv"][4]%8!=0
    result["unaligned_hia_pair_calls"]+=not raw and row["hia"]["argv"][0]%8!=0
    zero=correct["admitted"] and correct["normalized_nbits"]==0
    result["raw_no_access_hia_calls"]+=raw and zero
    result["no_access_hia_calls"]+=zero;result["no_access_c_calls"]+=called and zero
    result["allocated_admission_c_skips"]+=not raw and not correct["admitted"]
    result["incompatible_phase_c_skips"]+=not raw and row["c_projection"]=="readonly-offset-phase-skip"
    result["out_of_pool_zero_c_skips"]+=not raw and row["c_projection"]=="zero-count-offset-outside-capture"
    large=not raw and correct["admitted"] and correct["required_bytes"]==1048576
    result["one_mib_hia_calls"]+=large;result["one_mib_c_calls"]+=called and large
    if not raw:
        shape=alias_shape(case,correct)
        for label in ("exact","partial"):
            result["readonly_"+label+"_alias_hia_calls"]+=shape[label]
            result["readonly_"+label+"_alias_c_calls"]+=called and shape[label]
    return result


def run_part(output,build_path,reference_path,*,protected=False):
    built=verify_build(build_path);ref=reference.verify(reference_path)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    frozen=inputs();snapshot(output,frozen)
    report=dict(schema=SCHEMA+".part",status="RUNNING",output=str(output),protected=protected,
                build_report=identity(build_path),reference_report=identity(reference_path),source_inputs=frozen,
                runtime=runtime_identity(),hia_calls=0,original_c_calls=0,hia_attempts=0,hia_returns=0,
                original_c_attempts=0,original_c_returns=0,
                hia_by_operation={name:0 for name in catalog.EXPORTS},c_by_operation={name:0 for name in catalog.EXPORTS},
                libraries={},new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
                default_runtime_adopted=False,full_linux_acceptance="HOLD")
    report.update({key:0 for key in OBSERVATION_KEYS})
    save(output/"report.json",report);loaded={};retained=None
    try:
        variants=("correct",) if protected else tuple(variant_sources())
        for variant in variants:
            graph=strict(Path(built["builds"][variant]["path"]).read_bytes())
            loaded[variant]=transport.SealedLibrary(graph["library"]["path"],EXPORTS,hia=True)
        loaded["original_c"]=transport.SealedLibrary(ref["library"]["path"],c_exports(),hia=False)
        report["libraries"]={name:library.receipt() for name,library in loaded.items()}
        bindings={name:library.check() for name,library in loaded.items()}
        with gzip.open(output/"observations.jsonl.gz","xt") as journal,(output/"events.jsonl").open("x") as events:
            for index,spec in enumerate(plan(protected)):
                case=spec["case"];raw=spec["group"]=="raw-pointer";correct,_=outcomes(spec)
                if raw:owned=[Buffers(case,index,protected=protected,raw=True)]
                elif spec["group"]=="persistent":
                    if retained is None:retained=[Buffers(case,index),Buffers(case,index,c_reference=True)]
                    else:
                        for buffers in retained:buffers.apply_updates(case)
                    owned=retained
                else:owned=[Buffers(case,index,protected=protected),Buffers(case,index,c_reference=True,protected=protected)]
                try:
                    c_before=None if raw else [owned[1].logical_roots()[role] for role in range(2)]
                    hia=invoke(index,"hia",loaded[spec["variant"]],owned[0],case,events,report)
                    original_c=None if raw else invoke(index,"original_c",loaded["original_c"],owned[1],case,events,report,
                                                       called=correct["original_c_admitted"])
                    projection=expected_projection(case,correct,hia["argv"],raw=raw)
                    row=dict(index=index,spec=spec,c_before_roots_hex=c_before,hia=hia,original_c=original_c,c_projection=projection)
                    journal.write(json.dumps(row,separators=(",",":"),sort_keys=True)+"\n");journal.flush()
                    for key,value in observation_counts(row,spec,correct).items():report[key]+=value
                    report["hia_by_operation"][case["operation"]]+=1
                    report["c_by_operation"][case["operation"]]+=int(original_c is not None and original_c["called"])
                    verify_row(row,spec,index,bindings,c_before,protected=protected)
                    if index%512==0:save(output/"report.json",report)
                finally:
                    if owned is not retained:
                        for buffers in owned:buffers.close()
        verify_sources(output,frozen)
        report.update(status="PASS",observations=identity(output/"observations.jsonl.gz"),events=identity(output/"events.jsonl"),
                      subject_library_loads=len(loaded)-1,original_c_library_loads=1,
                      complete_roots_and_loaded_text_checked_each_call=True,native_access_order_equivalence_claimed=False)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
    finally:
        try:
            if retained is not None:
                for buffers in retained:buffers.close()
            for library in loaded.values():library.close()
        except BaseException as error:
            report.update(status="FAIL",cleanup_error=repr(error),cleanup_traceback=traceback.format_exc());raise
        finally:
            report["output_files"]=artifacts(output);save(output/"report.json",report)
    verify_part(output/"report.json");return report


def updated_logical_roots(roots,updates):
    changed=[bytearray.fromhex(raw) for raw in roots]
    for update in updates:
        require(set(update)=={"root","offset","value"} and all(type(v) is int for v in update.values()),"Wrong caller update")
        require(0<=update["root"]<len(changed) and 0<=update["offset"]<len(changed[update["root"]]) and
                0<=update["value"]<=255,"Caller update escapes logical root")
        changed[update["root"]][update["offset"]]=update["value"]
    return [raw.hex() for raw in changed]


def verify_retained_transition(previous,row,case):
    for side in ("hia","original_c"):
        expected=copy.deepcopy(previous[side]["after"])
        for update in case["caller_updates"]:
            root=expected["roots"][update["root"]]
            require(root["role"]==update["root"] and 0<=update["offset"]<root["logical_bytes"],"Caller update root differs")
            raw=bytearray.fromhex(root["complete_hex"])
            raw[root["description"]["offset"]+root["logical_offset"]+update["offset"]]=update["value"]
            root["complete_hex"]=raw.hex()
        require(row[side]["before"]==expected,"Retained allocation identity or exact after/update/before continuity changed")


def correct_stage(spec,correct):
    if spec["group"]=="raw-pointer":return "raw-zero-count" if correct["admitted"] else "raw-refusal"
    if not correct["admitted"]:return "extent-refusal"
    if correct["normalized_nbits"]==0:return "zero-count"
    operation=spec["case"]["operation"]
    return operation+("-nonzero" if correct["return_u64"] else "-zero") if operation in BOOL_OPERATIONS else operation


def verify_part(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json" and report["schema"]==SCHEMA+".part" and report["status"]=="PASS","Incomplete dynamic binary native part")
    verify_sources(output,report["source_inputs"]);require(report["runtime"]==runtime_identity(),"Runtime changed")
    for key in ("build_report","reference_report","observations","events"):transport.check_identity(report[key])
    require(Path(report["observations"]["path"])==output/"observations.jsonl.gz" and Path(report["events"]["path"])==output/"events.jsonl",
            "Changed part-local journal path")
    require(report["output_files"]==artifacts(output),"Native part artifact inventory changed")
    built=verify_build(report["build_report"]["path"]);ref=reference.verify(report["reference_report"]["path"])
    protected=report["protected"];require(type(protected) is bool,"Explicit protected mode required")
    variants=("correct",) if protected else tuple(variant_sources())
    require(set(report["libraries"])==set(variants)|{"original_c"} and report["subject_library_loads"]==len(variants)
            and report["original_c_library_loads"]==1,"Wrong loaded library inventory")
    for variant in variants:
        graph=strict(Path(built["builds"][variant]["path"]).read_bytes())
        verify_library(report["libraries"][variant],graph["library"]["path"],EXPORTS,hia=True)
    verify_library(report["libraries"]["original_c"],ref["library"]["path"],c_exports(),hia=False)
    bindings={name:row["binding"] for name,row in report["libraries"].items()}
    counts=Counter();stages=Counter();retained=None;retained_index=None;c_state=None;candidates={}
    hia_ops={name:0 for name in catalog.EXPORTS};c_ops=dict(hia_ops)
    with gzip.open(output/"observations.jsonl.gz","rt") as journal,(output/"events.jsonl").open() as events:
        for index,spec in enumerate(plan(protected)):
            case=spec["case"];raw=spec["group"]=="raw-pointer";row=strict(next(journal))
            if spec["group"]=="persistent":
                if retained_index is None:retained_index=index;c_state=list(case["roots_hex"])
                else:c_state=updated_logical_roots(c_state,case["caller_updates"])
                c_before=c_state
            else:c_before=None if raw else list(case["roots_hex"])
            correct=verify_row(row,spec,index,bindings,c_before,protected=protected)
            allocation_index=retained_index if spec["group"]=="persistent" else index
            for side in ("hia","original_c"):
                if row[side] is not None:
                    require(row[side]["before"]["allocation_index"]==allocation_index,"Wrong isolated/retained allocation generation")
                verify_events(events,row,side)
            called=row["original_c"] is not None and row["original_c"]["called"]
            counts.update(observation_counts(row,spec,correct));counts["original_c_skips"]+=not called
            counts["group/"+spec["group"]]+=1;hia_ops[case["operation"]]+=1;c_ops[case["operation"]]+=called
            counts["low32_nbits_carriers"]+=case["nbits"]>catalog.U32
            stages[correct_stage(spec,correct)]+=1
            counts["full_u64_right_offset_carriers"]+=case["right_offset"]>catalog.U32
            if protected and called:
                dst,pair=row["original_c"]["before"]["roots"];length=correct["required_bytes"]
                d_end=dst["logical_offset"]+case["views"][0]["offset"]+length
                l_end=pair["logical_offset"]+case["views"][1]["offset"]+length
                r_end=l_end+case["right_offset"]
                exact=[d_end==dst["description"]["length"],l_end==pair["description"]["length"],r_end==pair["description"]["length"]]
                counts["c_all_three_required_view_ends_at_guard_calls"]+=all(exact)
                for role,at_guard in enumerate(exact):counts["c_required_view_end_at_guard/"+str(role)]+=at_guard
            if spec["group"]=="persistent":
                if retained is not None:
                    verify_retained_transition(retained,row,case);counts["persistent_transitions"]+=1
                    counts["persistent_caller_byte_assignments"]+=len(case["caller_updates"])
                    if len(case["caller_updates"])>=2:
                        candidates.setdefault("retained",(copy.deepcopy(row),copy.deepcopy(spec),index,copy.deepcopy(retained)))
                retained=row;c_state=c_after_roots(case,c_before,correct)
            if spec["variant"]=="correct":
                if raw:
                    candidates.setdefault("raw",(row,spec,index,None))
                    candidates.setdefault("raw-empty" if correct["admitted"] else "raw-refusal",(row,spec,index,None))
                    continue
                candidates.setdefault("first",(row,spec,index,None))
                if not correct["admitted"] and len(bytes.fromhex(case["roots_hex"][0])):
                    candidates.setdefault("refusal",(row,spec,index,None))
                if correct["admitted"]:
                    shape=alias_shape(case,correct)
                    if shape["partial"]:candidates.setdefault("partial",(row,spec,index,None))
                    if row["c_projection"]=="zero-count-offset-outside-capture":candidates.setdefault("zero-outside",(row,spec,index,None))
                    if row["c_projection"]=="readonly-offset-phase-skip" and correct["normalized_nbits"]:
                        candidates.setdefault("phase",(row,spec,index,None))
                if called:
                    out=case["views"][0];length=correct["required_bytes"]
                    candidates.setdefault("called",(row,spec,index,None))
                    if case["operation"] in BOOL_OPERATIONS:
                        candidates.setdefault("bool-true" if row["original_c"]["value"] else "bool-false",(row,spec,index,None))
                    else:candidates.setdefault("void",(row,spec,index,None))
                    if case["nbits"]>catalog.U32:candidates.setdefault("scalar",(row,spec,index,None))
                    if shape["exact"]:candidates.setdefault("shared",(row,spec,index,None))
                    if length:
                        candidates.setdefault("nonempty",(row,spec,index,None));candidates.setdefault("last-byte",(row,spec,index,None))
                    if length and correct["normalized_nbits"]%64:candidates.setdefault("padding",(row,spec,index,None))
                    if len(bytes.fromhex(case["roots_hex"][0]))>out["offset"]+length:
                        candidates.setdefault("tail",(row,spec,index,None))
                    if "unused" not in candidates and unused_pair_byte(case,correct) is not None:
                        candidates.setdefault("unused",(row,spec,index,None))
        require(journal.read()=="" and events.read()=="","Trailing or missing native observations")
    for key in OBSERVATION_KEYS:require(report[key]==counts[key],"Native count differs: "+key)
    require(report["hia_by_operation"]==hia_ops and report["c_by_operation"]==c_ops,"Per-operation counts differ")
    for side in ("hia","original_c"):
        require(report[side+"_attempts"]==report[side+"_returns"]==counts[side+"_calls"],"FFI attempt/return totals differ")
    require(report["complete_roots_and_loaded_text_checked_each_call"] is True and report["native_access_order_equivalence_claimed"] is False
            and report["new_hia_compilers"]==report["new_native_gate_calls"]==report["guest_executions"]==0
            and report["default_runtime_adopted"] is False and report["full_linux_acceptance"]=="HOLD","Changed native qualification scope")
    controls=saved_controls(candidates,bindings,protected=protected)
    return dict(status="PASS",counts=dict(counts),correct_model_stages=dict(stages),hia_by_operation=hia_ops,c_by_operation=c_ops,
                persistent_sequences=int(retained_index is not None),saved_observation_controls=controls,
                new_subject_calls=0,new_original_c_calls=0,new_compilers=0,new_library_loads=0,new_guests=0)



def saved_controls(candidates,libraries,*,protected):
    definitions=(
        ("raw-pair-pointer","raw"),("raw-pair-length","raw"),("raw-full-nbits","raw"),
        ("raw-full-right-offset","raw"),("raw-destination-pointer","raw"),("raw-destination-length","raw"),
        ("raw-empty-status","raw-empty"),("raw-refusal-status","raw-refusal")) if protected else (
        ("hia-status","first"),("bool-c-value","bool-true"),("bool-c-integer","bool-true"),("void-c-return","void"),
        ("destination-byte","first"),("left-byte","nonempty"),("right-byte","nonempty"),("unused-pair-byte","unused"),
        ("destination-tail-byte","tail"),("destination-padding-bit","padding"),("destination-last-byte","last-byte"),
        ("original-c-destination-byte","called"),("original-c-left-byte","nonempty"),("original-c-right-byte","nonempty"),
        ("original-c-unused-pair-byte","unused"),("owner-prefix-canary","first"),("c-alignment-padding","called"),
        ("c-unaligned-pointer","called"),("hia-full-nbits","scalar"),("c-nbits-normalization","scalar"),
        ("hia-full-right-offset","zero-outside"),("c-right-pointer","nonempty"),
        ("hia-shared-alias-offset","shared"),("c-shared-alias-pointer","shared"),("hia-partial-alias-offset","partial"),
        ("c-phase-skip-called","phase"),("c-phase-skip-argv","phase"),("zero-outside-c-called","zero-outside"),
        ("metadata-refusal-write","refusal"),("metadata-skipped-c-call","refusal"),("metadata-skipped-c-argv","refusal"),
        ("cross-side-overlap","called"),("sealed-text","first"),("retained-address","retained"),
        ("retained-caller-update","retained"),("retained-readonly-update","retained"),("retained-c-state","retained"),
        ("export-event","first"),("bool-return-event","bool-true"),("bool-false-return-event","bool-false"),
        ("void-return-event","void"),("full-nbits-event","scalar"),("full-right-offset-event","zero-outside"),
        ("c-right-pointer-event","nonempty"))
    rejected=[]
    raw_indices={"raw-pair-pointer":0,"raw-pair-length":1,"raw-full-nbits":2,"raw-full-right-offset":3,
                 "raw-destination-pointer":4,"raw-destination-length":5}
    for name,key in definitions:
        require(key in candidates,"Missing saved-control witness: "+key)
        original,spec,index,previous=candidates[key];row=copy.deepcopy(original);case=spec["case"]
        if name.endswith("-event"):
            side="original_c" if name in ("void-return-event","bool-return-event","bool-false-return-event","c-right-pointer-event") else "hia"
            observed=row[side];require(observed is not None and observed["called"],"Event control needs an actual call")
            entry=C_EXPORTS[case["operation"]] if side=="original_c" else catalog.EXPORTS[case["operation"]]
            attempted=dict(index=index,side=side,entry=entry,event="attempt",argv=observed["argv"])
            returned=dict(index=index,side=side,entry=entry,event="return",value=observed["value"])
            if name=="export-event":attempted["entry"]+="_changed"
            elif name=="void-return-event":returned["value"]=0
            elif name in ("bool-return-event","bool-false-return-event"):returned["value"]=int(returned["value"])
            elif name=="full-nbits-event":attempted["argv"][2]^=1<<63
            elif name=="full-right-offset-event":attempted["argv"][3]^=1<<63
            else:attempted["argv"][2]+=8
            stream=io.StringIO(json.dumps(attempted)+"\n"+json.dumps(returned)+"\n")
            try:verify_events(stream,original,side)
            except (ValueError,AssertionError,KeyError,IndexError):rejected.append(name)
            else:raise ValueError("Changed FFI event admitted: "+name)
            continue
        if name in raw_indices:row["hia"]["argv"][raw_indices[name]]^=1 if name.endswith("pointer") else 1<<63
        elif name in ("raw-empty-status","raw-refusal-status","hia-status"):row["hia"]["value"]^=1
        elif name=="bool-c-value":row["original_c"]["value"]=not row["original_c"]["value"]
        elif name=="bool-c-integer":row["original_c"]["value"]=int(row["original_c"]["value"])
        elif name=="void-c-return":row["original_c"]["value"]=0
        elif name=="c-unaligned-pointer":row["original_c"]["argv"][0]+=1
        elif name=="hia-full-nbits":row["hia"]["argv"][2]^=1<<63
        elif name in ("hia-full-right-offset","hia-shared-alias-offset","hia-partial-alias-offset"):row["hia"]["argv"][3]^=1<<63
        elif name=="c-nbits-normalization":row["original_c"]["argv"][3]+=1<<32
        elif name in ("c-right-pointer","c-shared-alias-pointer"):row["original_c"]["argv"][2]+=8
        elif name in ("metadata-skipped-c-call","c-phase-skip-called","zero-outside-c-called"):row["original_c"]["called"]=True
        elif name in ("metadata-skipped-c-argv","c-phase-skip-argv"):row["original_c"]["argv"]=[0,0,0,0]
        elif name=="cross-side-overlap":
            hbase=row["hia"]["before"]["roots"][0]["description"]["base"]
            cbase=row["original_c"]["before"]["roots"][0]["description"]["base"]
            delta=hbase+(cbase-hbase)%8-cbase
            for when in ("before","after"):
                desc=row["original_c"][when]["roots"][0]["description"];desc["base"]+=delta;desc["body_address"]+=delta
            row["original_c"]["argv"][0]+=delta
        elif name=="sealed-text":row["hia"]["library_after"]["text_sha256"]="0"*64
        elif name=="retained-address":row["hia"]["before"]["roots"][0]["description"]["base"]+=1
        else:
            side="original_c" if name.startswith("original-c-") or name in ("c-alignment-padding","retained-c-state") else "hia"
            when="before" if name.startswith("retained-") else "after";role=0;mask=1
            if name in ("left-byte","right-byte","unused-pair-byte","original-c-left-byte","original-c-right-byte","original-c-unused-pair-byte"):role=1
            elif name in ("retained-caller-update","retained-readonly-update"):
                wanted_role=1 if name=="retained-readonly-update" else 0
                update=next(change for change in case["caller_updates"] if change["root"]==wanted_role);role=update["root"]
            root=row[side][when]["roots"][role];raw=bytearray.fromhex(root["complete_hex"])
            origin=root["description"]["offset"]+root["logical_offset"]
            if name=="owner-prefix-canary":at=0
            elif name=="c-alignment-padding":at=root["description"]["offset"] if root["logical_offset"] else origin+root["logical_bytes"]
            elif name=="destination-tail-byte":at=origin+root["logical_bytes"]-1
            elif name=="destination-padding-bit":
                bits=case["nbits"]&catalog.U32;at=origin+case["views"][0]["offset"]+bits//8;mask=1<<(bits%8)
            elif name=="destination-last-byte":at=origin+case["views"][0]["offset"]+catalog.model(case)["required_bytes"]-1
            elif name in ("left-byte","original-c-left-byte"):at=origin+case["views"][1]["offset"]
            elif name in ("right-byte","original-c-right-byte"):at=origin+case["views"][1]["offset"]+case["right_offset"]
            elif name in ("unused-pair-byte","original-c-unused-pair-byte"):
                offset=unused_pair_byte(case,catalog.model(case));require(offset is not None,"Missing unused readonly pair byte")
                at=origin+offset
            elif name in ("retained-caller-update","retained-readonly-update"):at=origin+update["offset"]
            else:at=origin
            require(0<=at<len(raw),"Saved-control byte escapes complete root")
            raw[at]^=mask;root["complete_hex"]=raw.hex()
        require(json.dumps(row,sort_keys=True,allow_nan=False)!=json.dumps(original,sort_keys=True,allow_nan=False),
                "Saved corruption did not alter an exact typed JSON observation")
        try:
            if name.startswith("retained-"):verify_retained_transition(previous,row,case)
            else:verify_row(row,spec,index,libraries,row["c_before_roots_hex"],protected=protected)
        except (ValueError,AssertionError,KeyError,IndexError):rejected.append(name)
        else:raise ValueError("Changed saved observation admitted: "+name)
    return rejected


TOTAL_KEYS=OBSERVATION_KEYS+("hia_attempts","hia_returns","original_c_attempts","original_c_returns",
                             "subject_library_loads","original_c_library_loads")


def campaign(output,build_path):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="RUNNING",output=str(output),build_report=identity(build_path),
                new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
                default_runtime_adopted=False,full_linux_acceptance="HOLD")
    save(output/"report.json",report)
    try:
        verify_build(build_path);original=reference.build(output/"linux-reference")
        report["reference_report"]=identity(output/"linux-reference/report.json")
        ordinary=run_part(output/"ordinary",build_path,report["reference_report"]["path"])
        report["ordinary_report"]=identity(output/"ordinary/report.json")
        child=protected_process(output/"protected",build_path,report["reference_report"]["path"])
        report["protected_process"]=identity(output/"protected/process.json");report["protected_report"]=identity(child["report_path"])
        protected=strict(Path(child["report_path"]).read_bytes());parts=(ordinary,protected)
        totals={key:sum(part[key] for part in parts) for key in TOTAL_KEYS}
        operation_totals={key:{name:sum(part[key][name] for part in parts) for name in catalog.EXPORTS}
                          for key in ("hia_by_operation","c_by_operation")}
        report.update(status="PASS",**totals,**operation_totals,protected_hia_calls=protected["hia_calls"],protected_original_c_calls=protected["original_c_calls"],
                      original_c_compilations=original["original_c_compilations"],output_files=artifacts(output))
        save(output/"report.json",report);verify_report(output/"report.json");return report
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());save(output/"report.json",report);raise


def verify_report(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json" and report["schema"]==SCHEMA and report["status"]=="PASS","Incomplete bitmap campaign")
    for key in ("build_report","reference_report","ordinary_report","protected_report","protected_process"):transport.check_identity(report[key])
    require(report["output_files"]==artifacts(output),"Complete campaign artifact inventory changed")
    built=verify_build(report["build_report"]["path"]);original=reference.verify(report["reference_report"]["path"])
    parts=[strict(Path(report[key]["path"]).read_bytes()) for key in ("ordinary_report","protected_report")]
    verified=[verify_part(report[key]["path"]) for key in ("ordinary_report","protected_report")]
    require(parts[0]["protected"] is False and parts[1]["protected"] is True,"Wrong native part modes")
    for part in parts:
        require(part["build_report"]==report["build_report"] and part["reference_report"]==report["reference_report"],
                "Part substituted another build/reference")
    for key,relative in (("ordinary_report","ordinary/report.json"),("protected_report","protected/observed/report.json"),
                         ("protected_process","protected/process.json"),("reference_report","linux-reference/report.json")):
        require(Path(report[key]["path"])==output/relative,"Campaign-local artifact path differs")
    child=strict(Path(report["protected_process"]["path"]).read_bytes())
    for key in ("stdout","stderr"):transport.check_identity(child[key])
    require(child["exit"]==0 and child["error"] is None and child["process_group_stopped"] is True and child["timeout_seconds"]==300
            and child["report_path"]==report["protected_report"]["path"] and not Path(child["stderr"]["path"]).read_bytes(),
            "Protected child did not complete successfully")
    argv=[str(Path(sys.executable).resolve()),"-I","-S","-B",str(Path(__file__).resolve()),"--protected",report["build_report"]["path"],
          "--reference-report",report["reference_report"]["path"],"--output",parts[1]["output"]]
    require(child["argv"]==argv,"Changed protected child command")
    for key in TOTAL_KEYS:require(report[key]==sum(part[key] for part in parts),"Campaign count differs: "+key)
    for key in ("hia_by_operation","c_by_operation"):
        require(report[key]=={name:sum(part[key][name] for part in parts) for name in catalog.EXPORTS},
                "Campaign per-operation totals differ")
    require(report["hia_calls"]==report["hia_attempts"]==report["hia_returns"] and
            report["original_c_calls"]==report["original_c_attempts"]==report["original_c_returns"],"Missing complete FFI returns")
    require(report["original_c_compilations"]==original["original_c_compilations"]==2 and report["subject_library_loads"]==10
            and report["original_c_library_loads"]==2 and report["protected_hia_calls"]==parts[1]["hia_calls"]
            and report["protected_original_c_calls"]==parts[1]["original_c_calls"],"Wrong build/load/protected scope")
    require(report["new_hia_compilers"]==report["new_native_gate_calls"]==report["guest_executions"]==0
            and report["default_runtime_adopted"] is False and report["full_linux_acceptance"]=="HOLD","Changed campaign scope")
    return dict(schema=SCHEMA+".replay",status="PASS",original_report=identity(path),replayed_hia_calls=report["hia_calls"],
                replayed_original_c_calls=report["original_c_calls"],parts=verified,hia_build_processes=built["hia_compiler_processes"],
                new_subject_calls=0,new_original_c_calls=0,new_compilers=0,new_library_loads=0,new_guests=0,
                default_runtime_adopted=False,full_linux_acceptance="HOLD")


def main():
    parser=argparse.ArgumentParser(description=__doc__);mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build",action="store_true");mode.add_argument("--run",type=Path);mode.add_argument("--replay",type=Path)
    mode.add_argument("--protected",type=Path);parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--core-compiler",type=Path);parser.add_argument("--disjoint-compiler-dir",type=Path);parser.add_argument("--reference-report",type=Path)
    args=parser.parse_args()
    if args.build:
        require(args.core_compiler and args.disjoint_compiler_dir,"Original qualified compiler paths required")
        result=build(args.output,args.core_compiler,args.disjoint_compiler_dir)
    elif args.run:result=campaign(args.output,args.run)
    elif args.protected:
        require(args.reference_report,"Protected worker needs original C reference")
        result=run_part(args.output,args.protected,args.reference_report,protected=True)
    else:result=saved_replay(args.output,args.replay)
    print(json.dumps({key:result[key] for key in ("schema","status","hia_calls","original_c_calls","replayed_hia_calls","replayed_original_c_calls") if key in result},sort_keys=True))


if __name__=="__main__":main()
