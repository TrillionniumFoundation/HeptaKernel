#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute and independently replay the bounded LE64 bitmap word access."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import traceback
from collections import Counter
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Native bitmap_word_access qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_bitmap_word_access_v1 as author
import hia_primitives_native as native
import linux_bitmap_word_access_v1_cases as catalog
import linux_bitmap_value_v1_reference as reference
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.linux-bitmap-word-access-native.v1"
BUILD_SCHEMA = SCHEMA + ".build"
EXPORTS = author.ABI["exports"]
C_NAMES = {"read":"oracle_bitmap_read", "write":"oracle_bitmap_write",
           "get8":"oracle_bitmap_get_value8", "set8":"oracle_bitmap_set_value8"}
QUALIFIED_SUPPORT = {
    "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
    "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c"),
}


def source_paths():
    for name, (length, checksum) in QUALIFIED_SUPPORT.items():
        raw = (ROOT / name).read_bytes()
        require(len(raw) == length and sha(raw) == checksum, "Qualified transport or replay boundary changed")
    paths = set(author.source_paths()) | set(reference.source_paths()) | {
        Path(__file__).resolve(), Path(catalog.__file__).resolve(),
        ROOT / "tests/test_linux_bitmap_word_access_v1_cases.py", ROOT / "tests/test_linux_bitmap_value_v1_reference.py",
        ROOT / "docs/native-linux-bitmap-word-access-v1.md", ROOT / ".github/workflows/native-linux-bitmap-word-access-v1.yml",
        ROOT / "compatibility/hia-toolchain-lock.json", native.prelink.LOCK_PATH,
        ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json",
        *native.disjoint.input_paths(), native.stack.POLICY, native.prelink.SOURCE}
    lock = strict(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT / name for name in lock.get("source_inputs", {}))
    return sorted(transport.local_imports(paths))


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


def build(output, core, compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=BUILD_SCHEMA, status="BUILDING", output=str(output), source_inputs=frozen,
                  builds={}, hia_compiler_processes=0, native_prelink_calls=0,
                  subject_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        save(output / "source-check.json", author.check())
        for name, text in variant_sources().items():
            path = author.SOURCE
            if name != "correct":
                path = output / (name + ".hepta"); path.write_text(text)
            built = native.build(output / name, path, EXPORTS, core, compiler_dir)
            report["builds"][name] = identity(output / name / "report.json")
            report["hia_compiler_processes"] += built["subject_compiler_invocations"] + built["gate_compiler_invocations"]
            report["native_prelink_calls"] += 1
            save(output / "report.json", report)
        verify_sources(output, frozen)
        report.update(status="COMPILED", output_files=artifacts(output))
        save(output / "report.json", report); verify_build(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        save(output / "report.json", report)
    return report


def verify_build(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == BUILD_SCHEMA and
            report["status"] == "COMPILED", "Incomplete bitmap_word_access build")
    verify_sources(output, report["source_inputs"])
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == 6, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(built["exports"] == EXPORTS, "Wrong exported bitmap_word_access ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build executed subject code")
    require(report["hia_compiler_processes"] == 18 and report["native_prelink_calls"] == 6,
            "Wrong build process counts")
    require(report["subject_calls"] == report["guest_executions"] == 0 and
            report["full_linux_acceptance"] == "HOLD", "Changed build scope")
    require(report["output_files"] == artifacts(output), "Build artifacts changed")
    return report


def runtime_identity():
    require(sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"), "Linux x86-64 required")
    require(sys.byteorder == "little" and C.sizeof(C.c_void_p) == C.sizeof(C.c_size_t) == C.sizeof(C.c_ulong) == 8
            and C.sizeof(C.c_int) == 4, "Little-endian LP64 and signed int32 reference bridge required")
    return dict(python=identity(sys.executable), version=sys.version, platform=sys.platform,
                machine=platform.machine(), byteorder=sys.byteorder, pointer_bytes=C.sizeof(C.c_void_p),
                size_t_bytes=C.sizeof(C.c_size_t), ulong_bytes=C.sizeof(C.c_ulong), int_bytes=C.sizeof(C.c_int))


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


def verify_events(stream, row, side):
    observed = row[side]
    if observed is None or not observed["called"]: return
    attempted, returned = strict(next(stream)), strict(next(stream))
    require(type(attempted["index"]) is int and type(returned["index"]) is int and
            (returned["value"] is None or type(returned["value"]) is int), "Wrong actual FFI return type")
    require(type(attempted["argv"]) is list and all(type(word) is int for word in attempted["argv"]),
            "Noninteger FFI argument words")
    operation=row["spec"]["case"]["operation"]
    entry=catalog.EXPORTS[operation] if side=="hia" else C_NAMES[operation]
    require(attempted == dict(index=row["index"], side=side, entry=entry, event="attempt", argv=observed["argv"]),
            "Missing or changed exact FFI attempt")
    require(returned == dict(index=row["index"], side=side, entry=entry, event="return", value=observed["value"]),
            "Missing or changed exact FFI return")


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
    require(result["exit"] == 0 and stopped and not (output / "stderr").read_bytes(), "Protected bitmap_word_access worker failed")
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
        require(set(libraries) == set(variant_sources()) and len(libraries) == 6, "Incomplete saved decoder inventory")
        guard = audit.ReplayAudit(libraries, native.trusted_decoder(), native.stack.decode,
                                 event_path=output / "execution-audit.jsonl")
        with guard: result = verify_report(path)
        receipt = guard.receipt()
        require(receipt["static_decoder_subprocess_attempts"] == 18 and receipt["rejected_attempts"] == 0 and
                receipt["scope_completed"] is True and receipt["active"] is False, "Saved replay execution boundary differs")
        result["execution_audit"] = receipt; result["execution_audit_journal"] = identity(output / "execution-audit.jsonl")
        save(output / "report.json", result); return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if guard is not None: result["execution_audit"] = guard.receipt()
        save(output / "report.json", result); raise


def c_exports():
    signatures = reference.c_signatures()
    expected = {
        "oracle_bitmap_read":dict(result="unsigned-long64", parameters=["const-ulong-pointer", "unsigned-long64", "unsigned-long64"]),
        "oracle_bitmap_write":dict(result="void", parameters=["ulong-pointer", "unsigned-long64", "unsigned-long64", "unsigned-long64"]),
        "oracle_bitmap_get_value8":dict(result="unsigned-long64", parameters=["const-ulong-pointer", "unsigned-long64"]),
        "oracle_bitmap_set_value8":dict(result="void", parameters=["ulong-pointer", "unsigned-long64", "unsigned-long64"]),
    }
    require(signatures == expected, "Original unsigned-long/void C ABI changed")
    return {name:([C.c_void_p] + [C.c_ulong] * (len(row["parameters"])-1),
                  None if row["result"] == "void" else C.c_ulong) for name, row in signatures.items()}


def plan(protected=False):
    if protected:
        for case in catalog.protected_cases(): yield dict(group="protected", variant="correct", case=case)
        for case in catalog.raw_pointer_cases(): yield dict(group="raw-pointer", variant="correct", case=case)
        return
    for case in catalog.cases(): yield dict(group="ordinary", variant="correct", case=case)
    for case in catalog.persistent_cases(): yield dict(group="persistent", variant="correct", case=case)
    for name, _, case in catalog.variants(author.render()): yield dict(group="incorrect", variant=name, case=case)


def argument_words(case, addresses, *, c_reference=False, raw=False):
    operation = case["operation"]
    if raw:
        pointer, length = 0, case["map_length"]
        output, output_length = addresses[1], case["result_length"]
    else:
        pointer = addresses[0] + case["views"][0]["offset"]
        length = case["views"][0]["length"]
        output = addresses[1] + case["views"][1]["offset"]
        output_length = case["views"][1]["length"]
    if c_reference:
        require(not raw, "Raw-pointer C calls are not admitted")
        require(pointer % 8 == 0, "C bitmap view is not unsigned-long aligned")
        if operation == "read": return [pointer, case["start"], case["nbits"]]
        if operation == "write": return [pointer, case["value"], case["start"], case["nbits"]]
        if operation == "get8": return [pointer, case["start"]]
        return [pointer, case["value"], case["start"]]
    if operation == "read": return [pointer, length, output, output_length, case["start"], case["nbits"]]
    if operation == "get8": return [pointer, length, output, output_length, case["start"]]
    if operation == "write": return [pointer, length, case["value"], case["start"], case["nbits"]]
    return [pointer, length, case["value"], case["start"]]


class Buffers:
    def __init__(self, case, index, *, c_reference=False, protected=False, raw=False):
        require(not (c_reference and raw), "No fabricated raw C transport")
        self.index=index; self.c_reference=c_reference; self.raw=raw; self.case=case; self.roots={}
        values={1:bytes([0xD3])*8} if raw else {role:bytes.fromhex(text) for role,text in enumerate(case["roots_hex"])}
        for role, logical in values.items():
            extra=7 if c_reference and role==0 else 0
            view_offset=case["views"][0]["offset"] if extra else 0
            padding=(len(logical)+extra-view_offset)%8 if extra and protected else 0
            payload=bytes([0xC7])*padding+logical+bytes([0xC7])*(extra-padding)
            owned=transport.Allocation(payload,index,role,protected=protected,
                                       readonly=role==0 and case["operation"] in catalog.READS)
            if extra and not protected:
                padding=(-owned.address-view_offset)%8
                owned.update(bytes([0xC7])*padding+logical+bytes([0xC7])*(extra-padding))
            self.roots[role]=dict(owned=owned,padding=padding,length=len(logical))
        if c_reference: require(self.arguments(case)[0]%8==0,"Aligned C projection failed")

    def logical_roots(self):
        return {role:row["owned"].body()[row["padding"]:row["padding"]+row["length"]].hex()
                for role,row in self.roots.items()}

    def memory(self):
        return dict(allocation_index=self.index,c_reference=self.c_reference,raw_bitmap=self.raw,
                    roots=[dict(role=role,description=row["owned"].description(),logical_offset=row["padding"],
                                logical_bytes=row["length"],complete_hex=row["owned"].complete().hex())
                           for role,row in self.roots.items()])

    def arguments(self,case):
        addresses={role:row["owned"].address+row["padding"] for role,row in self.roots.items()}
        return argument_words(case,addresses,c_reference=self.c_reference,raw=self.raw)

    def apply_updates(self,case):
        require(not self.raw and [v["offset"] for v in case["views"]]==[v["offset"] for v in self.case["views"]],
                "Retained logical offsets changed")
        for change in case["caller_updates"]:
            row=self.roots[change["root"]]; payload=bytearray(row["owned"].body())
            require(0<=change["offset"]<row["length"] and 0<=change["value"]<=255,"Caller update escapes root")
            payload[row["padding"]+change["offset"]]=change["value"];row["owned"].update(bytes(payload))
        actual=self.logical_roots()
        require(actual[0]==case["roots_hex"][0],"Retained bitmap input differs")
        if not self.c_reference:require(actual[1]==case["roots_hex"][1],"Retained HIA result input differs")
        self.case=case

    def close(self):
        for row in self.roots.values():row["owned"].close()


def outcomes(spec):
    case=spec["case"]
    if spec["group"]=="raw-pointer":
        correct=dict(status=case["expected_status"],roots_after_hex=[case["expected_result_hex"]],
                     value=0 if case["operation"]=="read" and case["expected_status"]==0 else None,
                     original_c_admitted=False)
    else:correct=catalog.model(case)
    wanted=correct if spec["variant"]=="correct" else catalog.incorrect_outcome(spec["variant"],case)
    if spec["variant"]!="correct":
        require((wanted["status"],wanted["roots_after_hex"])!=(correct["status"],correct["roots_after_hex"]),
                "Incorrect subject has no observable distinguishing outcome")
    return correct,wanted


def c_after_roots(case,before,correct):
    after=list(before)
    if correct["original_c_admitted"] and case["operation"] not in catalog.READS:
        after[0]=correct["roots_after_hex"][0]
    return after


def invoke(index,side,library,buffers,case,events,counts,*,called=True):
    audit.deny_subject_execution(side+"-entry")
    entry=catalog.EXPORTS[case["operation"]] if side=="hia" else C_NAMES[case["operation"]]
    argv=buffers.arguments(case);before=buffers.memory();binding=library.check();value=None
    if called:
        event(events,dict(index=index,side=side,entry=entry,event="attempt",argv=argv));counts[side+"_attempts"]+=1
        value=library.functions[entry](*argv)
        counts[side+"_returns"]+=1;event(events,dict(index=index,side=side,entry=entry,event="return",value=value))
    return dict(called=called,argv=argv,before=before,after=buffers.memory(),value=value,
                library_before=binding,library_after=library.check())


def verify_memory(memory,case,logical_roots,index,*,protected,c_reference,raw=False):
    require(type(memory) is dict and set(memory)=={"allocation_index","c_reference","raw_bitmap","roots"},
            "Wrong complete memory schema")
    require(type(memory["allocation_index"]) is int and 0<=memory["allocation_index"]<=index and
            memory["c_reference"] is c_reference and memory["raw_bitmap"] is raw,"Wrong transport identity")
    roles=(1,) if raw else (0,1)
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
        extra=7 if c_reference and role==0 else 0;physical_length=len(logical)+extra
        if protected:
            size=((physical_length+64+4095)//4096)*4096;offset=size-physical_length
            require(desc["base"]%4096==0,"Protected mapping is not page aligned")
        else:offset=64+(memory["allocation_index"]*3+role*5)%16;size=offset+physical_length+64
        require(0<desc["base"]<desc["base"]+size<1<<64 and desc["body_address"]==desc["base"]+offset and
                desc["offset"]==offset and desc["length"]==physical_length and desc["bytes"]==size,
                "Complete physical allocation geometry differs")
        require(all(desc["base"]+size<=start or end<=desc["base"] for start,end in spans),"Distinct physical roots overlap")
        spans.append((desc["base"],desc["base"]+size))
        pad=(-desc["body_address"]-case["views"][0]["offset"])%8 if extra else 0
        require(root["logical_offset"]==pad,"Aligned C projection offset differs")
        expected=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:expected+=bytes([0xB1+role])*64
        require(root["complete_hex"]==expected.hex(),"Complete backing bytes, alignment padding or canaries differ")
        readonly=protected and role==0 and case["operation"] in catalog.READS
        require(desc["protected"] is protected and desc["exact_root_end_prot_none"] is protected and
                desc["readonly_mapping"] is readonly,"Wrong actual mapping protection")
        addresses[role]=desc["body_address"]+pad
    return addresses,spans


def verify_row(row,spec,index,libraries,c_before,*,protected=False):
    require(set(row)=={"index","spec","c_before_roots_hex","hia","original_c","c_projection"} and
            type(row["index"]) is int and row["index"]==index and
            json.dumps(row["spec"],sort_keys=True,allow_nan=False)==json.dumps(spec,sort_keys=True,allow_nan=False),
            "Changed exact native case plan")
    case=spec["case"];raw=spec["group"]=="raw-pointer";correct,wanted=outcomes(spec)
    h_before=[(bytes([0xD3])*8).hex()] if raw else case["roots_hex"]
    require(row["c_before_roots_hex"]==c_before,"Original-C retained input projection differs")
    if raw:require(c_before is None and row["original_c"] is None and row["c_projection"] is None,"Raw case fabricated C execution")
    else:
        require(len(c_before)==2 and c_before[0]==case["roots_hex"][0] and
                len(bytes.fromhex(c_before[1]))==len(bytes.fromhex(case["roots_hex"][1])),"Original-C logical inputs differ")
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
        argv=argument_words(case,addresses,c_reference=c_side,raw=raw)
        require(type(observed["argv"]) is list and all(type(word) is int and 0<=word<=catalog.MASK for word in observed["argv"])
                and observed["argv"]==argv,"Actual complete ABI words differ")
        expected=(correct["value"] if called and case["operation"] in catalog.READS else None) if c_side else wanted["status"]
        if expected is None:require(observed["value"] is None,"Void or skipped C call fabricated a return value")
        else:require(type(observed["value"]) is int and 0<=observed["value"]<=catalog.MASK and observed["value"]==expected,
                     "Native status or actual original-C scalar differs")
        observed_spans[side]=spans
    if not raw:
        require(all(end<=other or other_end<=start for start,end in observed_spans["hia"]
                    for other,other_end in observed_spans["original_c"]),"HIA and original-C physical allocations overlap")
        expected_projection="aligned-c-projection" if row["hia"]["argv"][0]%8 else "equally-aligned-disjoint-copy"
        require(row["c_projection"]==expected_projection and row["original_c"]["argv"][0]%8==0,"C alignment projection differs")
        if spec["variant"]=="correct" and correct["original_c_admitted"] and case["operation"] in catalog.READS:
            output=row["hia"]["after"]["roots"][1];at=output["description"]["offset"]+case["views"][1]["offset"]
            actual=int.from_bytes(bytes.fromhex(output["complete_hex"])[at:at+8],"little")
            require(actual==row["original_c"]["value"],"Actual HIA result bytes do not match the actual C scalar")
    return correct


def run_part(output,build_path,reference_path,*,protected=False):
    built=verify_build(build_path);ref=reference.verify(reference_path)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    frozen=inputs();snapshot(output,frozen)
    report=dict(schema=SCHEMA+".part",status="RUNNING",output=str(output),protected=protected,
                build_report=identity(build_path),reference_report=identity(reference_path),source_inputs=frozen,
                runtime=runtime_identity(),hia_calls=0,original_c_calls=0,hia_attempts=0,hia_returns=0,
                original_c_attempts=0,original_c_returns=0,raw_pointer_calls=0,persistent_calls=0,incorrect_calls=0,
                aligned_c_projection_calls=0,unaligned_hia_map_calls=0,c_scalar_calls=0,c_void_calls=0,
                hia_by_operation={name:0 for name in catalog.EXPORTS},c_by_operation={name:0 for name in catalog.EXPORTS},
                libraries={},new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
                default_runtime_adopted=False,full_linux_acceptance="HOLD")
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
                    c_before=None if raw else [owned[1].logical_roots()[role] for role in (0,1)]
                    hia=invoke(index,"hia",loaded[spec["variant"]],owned[0],case,events,report)
                    original_c=None if raw else invoke(index,"original_c",loaded["original_c"],owned[1],case,events,report,
                                                       called=correct["original_c_admitted"])
                    projection=None if raw else ("aligned-c-projection" if hia["argv"][0]%8 else "equally-aligned-disjoint-copy")
                    row=dict(index=index,spec=spec,c_before_roots_hex=c_before,hia=hia,original_c=original_c,c_projection=projection)
                    journal.write(json.dumps(row,separators=(",",":"),sort_keys=True)+"\n");journal.flush()
                    report["hia_calls"]+=1;report["hia_by_operation"][case["operation"]]+=1
                    called=original_c is not None and original_c["called"]
                    report["original_c_calls"]+=int(called);report["c_by_operation"][case["operation"]]+=int(called)
                    report["aligned_c_projection_calls"]+=int(called and projection=="aligned-c-projection")
                    report["unaligned_hia_map_calls"]+=int(not raw and hia["argv"][0]%8!=0)
                    report["c_scalar_calls"]+=int(called and case["operation"] in catalog.READS)
                    report["c_void_calls"]+=int(called and case["operation"] not in catalog.READS)
                    for key,group in (("raw_pointer_calls","raw-pointer"),("persistent_calls","persistent"),("incorrect_calls","incorrect")):
                        report[key]+=int(spec["group"]==group)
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


def verify_part(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json" and report["schema"]==SCHEMA+".part" and report["status"]=="PASS","Incomplete bitmap native part")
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
    counts=Counter();hia_ops=Counter({name:0 for name in catalog.EXPORTS});c_ops=Counter({name:0 for name in catalog.EXPORTS})
    retained=None;retained_index=None;c_state=None;candidates={}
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
            counts["hia_calls"]+=1;counts["original_c_calls"]+=called;counts["original_c_skips"]+=not called
            counts["raw_pointer_calls"]+=raw;counts["persistent_calls"]+=spec["group"]=="persistent"
            counts["incorrect_calls"]+=spec["group"]=="incorrect";counts["group/"+spec["group"]]+=1
            counts["aligned_c_projection_calls"]+=called and row["c_projection"]=="aligned-c-projection"
            counts["unaligned_hia_map_calls"]+=not raw and row["hia"]["argv"][0]%8!=0
            counts["c_scalar_calls"]+=called and case["operation"] in catalog.READS
            counts["c_void_calls"]+=called and case["operation"] not in catalog.READS
            counts["correct_model_refusals"]+=correct["status"]==catalog.BAD
            counts["implementation_only_invalid_width_read_calls"]+=called and case["operation"]=="read" and not 1<=case["nbits"]<=64
            hia_ops[case["operation"]]+=1;c_ops[case["operation"]]+=called
            if protected and called:
                root=row["original_c"]["before"]["roots"][0]
                counts["c_logical_map_end_at_guard_calls"]+=root["logical_offset"]+root["logical_bytes"]==root["description"]["length"]
            if spec["group"]=="persistent":
                if retained is not None:
                    verify_retained_transition(retained,row,case);counts["persistent_transitions"]+=1
                    counts["persistent_caller_updates"]+=len(case["caller_updates"])
                    candidates.setdefault("retained",(copy.deepcopy(row),copy.deepcopy(spec),index,list(c_before),copy.deepcopy(retained)))
                counts["retained_independent_c_result_inputs"]+=c_before[1]!=case["roots_hex"][1]
                if c_before[1]!=case["roots_hex"][1]:
                    candidates.setdefault("retained-c",(copy.deepcopy(row),copy.deepcopy(spec),index,list(c_before),copy.deepcopy(retained)))
                retained=row;c_state=c_after_roots(case,c_before,correct)
            if spec["variant"]=="correct":
                candidates.setdefault("first",(row,spec,index,c_before,None))
                if raw:
                    candidates.setdefault("raw",(row,spec,index,None,None))
                    if case["map_length"]>=1<<63:candidates.setdefault("raw-width",(row,spec,index,None,None))
                    if correct["status"]==0 and case["operation"]=="read":candidates.setdefault("raw-output",(row,spec,index,None,None))
                else:
                    if not called:candidates.setdefault("refusal",(row,spec,index,c_before,None))
                    if called and case["operation"] not in catalog.READS:candidates.setdefault("void",(row,spec,index,c_before,None))
                    if called and case["operation"] in catalog.READS:
                        candidates.setdefault("read",(row,spec,index,c_before,None))
                        if correct["value"]==catalog.BAD:candidates.setdefault("carrier",(row,spec,index,c_before,None))
                    if case["start"]>=1<<32:candidates.setdefault("start",(row,spec,index,c_before,None))
                    if case["operation"] in ("read","write") and case["nbits"]>=1<<32:
                        candidates.setdefault("width",(row,spec,index,c_before,None))
        require(journal.read()=="" and events.read()=="","Trailing or missing native observations")
    for key in ("hia_calls","original_c_calls","raw_pointer_calls","persistent_calls","incorrect_calls",
                "aligned_c_projection_calls","unaligned_hia_map_calls","c_scalar_calls","c_void_calls"):
        require(report[key]==counts[key],"Native count differs: "+key)
    require(report["hia_by_operation"]==dict(hia_ops) and report["c_by_operation"]==dict(c_ops),"Export call inventory differs")
    for side in ("hia","original_c"):
        require(report[side+"_attempts"]==report[side+"_returns"]==counts[side+"_calls"],"FFI attempt/return totals differ")
    require(report["complete_roots_and_loaded_text_checked_each_call"] is True and report["native_access_order_equivalence_claimed"] is False
            and report["new_hia_compilers"]==report["new_native_gate_calls"]==report["guest_executions"]==0
            and report["default_runtime_adopted"] is False and report["full_linux_acceptance"]=="HOLD","Changed native qualification scope")
    controls=saved_controls(candidates,bindings,protected=protected)
    return dict(status="PASS",counts=dict(counts),hia_by_operation=dict(hia_ops),c_by_operation=dict(c_ops),
                persistent_sequences=int(retained_index is not None),saved_observation_controls=controls,
                new_subject_calls=0,new_original_c_calls=0,new_compilers=0,new_library_loads=0,new_guests=0)


def saved_controls(candidates,libraries,*,protected):
    definitions=(("raw-map-length","raw-width"),("raw-result-word","raw"),("raw-output-byte","raw-output")) if protected else (
        ("hia-status","first"),("c-scalar-as-status","carrier"),("c-unsigned-scalar","carrier"),
        ("c-void-return","void"),("read-output-byte","read"),("write-bitmap-byte","void"),
        ("result-tail","read"),("c-result-fabrication","carrier"),("enclosing-canary","first"),
        ("alignment-padding","first"),("c-unaligned-pointer","first"),("distinct-root-overlap","first"),
        ("full-start-word","start"),("full-width-word","width"),("skipped-c-call","refusal"),
        ("sealed-text","first"),("retained-address","retained"),("retained-byte-update","retained"),
        ("retained-c-publication","retained-c"))
    rejected=[]
    for name,key in definitions:
        require(key in candidates,"Missing saved-control witness: "+key)
        original,spec,index,c_before,previous=candidates[key];row=copy.deepcopy(original);case=spec["case"]
        if name=="hia-status":row["hia"]["value"]^=1
        elif name=="c-scalar-as-status":row["original_c"]["value"]=0
        elif name=="c-unsigned-scalar":row["original_c"]["value"]-=1<<64
        elif name=="c-void-return":row["original_c"]["value"]=0
        elif name=="skipped-c-call":row["original_c"]["called"]=True
        elif name=="sealed-text":row["hia"]["library_after"]["text_sha256"]="0"*64
        elif name=="c-unaligned-pointer":row["original_c"]["argv"][0]+=1
        elif name=="full-start-word":row["hia"]["argv"][4 if case["operation"] in catalog.READS else 3]&=(1<<32)-1
        elif name=="full-width-word":row["hia"]["argv"][-1]&=(1<<32)-1
        elif name=="raw-map-length":row["hia"]["argv"][1]&=catalog.MAX_EXTENT
        elif name=="raw-result-word":row["hia"]["argv"][3]+=1
        elif name=="distinct-root-overlap":
            for phase in ("before","after"):
                roots=row["original_c"][phase]["roots"];desc=roots[1]["description"]
                desc["base"]=roots[0]["description"]["base"];desc["body_address"]=desc["base"]+desc["offset"]
        elif name=="retained-address":
            desc=row["hia"]["before"]["roots"][0]["description"];desc["base"]+=1;desc["body_address"]+=1
        else:
            side="original_c" if name in ("c-result-fabrication","alignment-padding","retained-c-publication") else "hia"
            phase="before" if name.startswith("retained-") else "after"
            role=1 if name in ("read-output-byte","result-tail","c-result-fabrication","retained-byte-update","retained-c-publication") else 0
            root=row[side][phase]["roots"][role];raw=bytearray.fromhex(root["complete_hex"])
            origin=root["description"]["offset"]+root["logical_offset"]
            if name=="c-result-fabrication":raw[origin:origin+8]=catalog.BAD.to_bytes(8,"little")
            elif name=="retained-c-publication":raw[origin:origin+root["logical_bytes"]]=bytes.fromhex(case["roots_hex"][1])
            else:
                if name=="enclosing-canary":at=0
                elif name=="alignment-padding":at=root["description"]["offset"]+(0 if root["logical_offset"] else root["logical_bytes"])
                elif name=="result-tail":
                    require(case["views"][1]["offset"]+8<root["logical_bytes"],"No output-tail witness")
                    at=origin+case["views"][1]["offset"]+8
                elif name=="retained-byte-update":at=origin+14
                elif name=="raw-output-byte":at=origin
                else:at=origin+case["views"][role]["offset"]
                raw[at]^=1
            root["complete_hex"]=raw.hex()
        require(row!=original,"Saved corruption did not alter an observation")
        try:
            if name.startswith("retained-"):verify_retained_transition(previous,row,case)
            else:verify_row(row,spec,index,libraries,c_before,protected=protected)
        except (ValueError,AssertionError,KeyError,IndexError):rejected.append(name)
        else:raise ValueError("Changed saved observation admitted: "+name)
    return rejected


TOTAL_KEYS=("hia_calls","original_c_calls","hia_attempts","hia_returns","original_c_attempts","original_c_returns",
            "raw_pointer_calls","persistent_calls","incorrect_calls","aligned_c_projection_calls","unaligned_hia_map_calls",
            "c_scalar_calls","c_void_calls","subject_library_loads","original_c_library_loads")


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
        for side in ("hia","c"):
            totals[side+"_by_operation"]={operation:sum(part[side+"_by_operation"][operation] for part in parts) for operation in catalog.EXPORTS}
        report.update(status="PASS",**totals,protected_hia_calls=protected["hia_calls"],protected_original_c_calls=protected["original_c_calls"],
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
    for side in ("hia","c"):
        require(report[side+"_by_operation"]=={operation:sum(part[side+"_by_operation"][operation] for part in parts) for operation in catalog.EXPORTS},
                "Campaign export call totals differ")
    require(report["hia_calls"]==report["hia_attempts"]==report["hia_returns"] and
            report["original_c_calls"]==report["original_c_attempts"]==report["original_c_returns"],"Missing complete FFI returns")
    require(report["original_c_compilations"]==original["original_c_compilations"]==2 and report["subject_library_loads"]==7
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


