#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, execute and replay CRC8 byte ownership, original C and independent retained CRC states."""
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
    raise SystemExit("Native CRC8 qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_crc8_v1 as author
import hia_primitives_native as native
import linux_crc8_v1_cases as catalog
import linux_crc8_v1_reference as reference
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.linux-crc8-native.v1"
BUILD_SCHEMA = SCHEMA + ".build"
EXPORTS = author.EXPORTS
C_EXPORTS = {"populate_msb":"oracle_crc8_populate_msb", "populate_lsb":"oracle_crc8_populate_lsb", "checksum":"oracle_crc8"}
SCALAR_FIELDS = ("raw_polynomial", "table_offset", "data_offset", "nbytes", "raw_crc")
QUALIFIED_SUPPORT = {
    "tests/linux_ucs2_v1_native_support.py": (16440, "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3"),
    "tests/linux_ucs2_v1_replay_audit.py": (9850, "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c"),
}


def verify_workflow_paths(paths):
    workflow=ROOT/".github/workflows/native-linux-crc8-v1.yml"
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
        ROOT / "tests/test_linux_crc8_v1_cases.py", ROOT / "tests/test_linux_crc8_v1_reference.py",
        ROOT / "docs/native-linux-crc8-v1-qualification.md", ROOT / ".github/workflows/native-linux-crc8-v1.yml",
        ROOT / "tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py",
        ROOT / "tests/test_linux_crc8_v1_source.py", ROOT / "tests/linux_crc8_v1_text.py",
        ROOT / "docs/native-linux-crc8-v1.md",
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
    source = author.render(); rows = list(catalog.variants(source))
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
            report["status"] == "COMPILED", "Incomplete CRC8 build")
    verify_sources(output, report["source_inputs"])
    require(report["public_abi"]==public_abi(),"Public ABI validation differs")
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == len(list(catalog.variants(author.render()))) + 1, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(built["exports"] == EXPORTS, "Wrong exported CRC8 ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build executed subject code")
    require(report["hia_compiler_processes"] == 3 * len(variants) and report["native_prelink_calls"] == len(variants),
            "Wrong build process counts")
    require(report["hia_compiler_processes_scope"]=="Successfully completed modules only; attempted processes are recorded separately",
            "Compiler completion count scope changed")
    attempts=report["compiler_attempts"];transport.check_identity(attempts["journal"])
    require(report["attempted_compiler_processes"]==attempts["attempted_compiler_processes"]==3*len(variants) and attempts["scope_completed"] is True and attempts["active"] is False and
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
            and C.sizeof(C.c_int) == 4 and C.sizeof(C.c_ubyte)==1, "Little-endian LP64 and unsigned-byte and size_t reference bridge required")
    return dict(python=identity(sys.executable), version=sys.version, platform=sys.platform,
                machine=platform.machine(), byteorder=sys.byteorder, pointer_bytes=C.sizeof(C.c_void_p),
                size_t_bytes=C.sizeof(C.c_size_t), ulong_bytes=C.sizeof(C.c_ulong), int_bytes=C.sizeof(C.c_int), ubyte_bytes=C.sizeof(C.c_ubyte))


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


def protected_process(output, build_path, reference_path):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--protected", str(Path(build_path).resolve()), "--reference-report", str(Path(reference_path).resolve()),
            "--output", str(output / "observed")]
    process = None; failure = None; stopped = False
    try:
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True)
            processes.wait_without_reaping(process, 900)
    except BaseException as error: failure = error
    finally:
        stopped = processes.stop_process_group(process)
        result = dict(argv=argv, timeout_seconds=900, exit=None if process is None else process.returncode,
                      process_group_stopped=stopped, pid=None if process is None else process.pid, error=None if failure is None else repr(failure),
                      stdout=identity(output / "stdout"), stderr=identity(output / "stderr"),
                      report_path=str(output / "observed/report.json"))
        save(output / "process.json", result)
    if failure is not None: raise failure
    require(result["exit"] == 0 and stopped and not (output / "stderr").read_bytes(), "Protected CRC8 worker failed")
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
        require(set(libraries) == set(variant_sources()) , "Incomplete saved decoder inventory")
        guard = audit.ReplayAudit(libraries, native.trusted_decoder(), native.stack.decode,
                                 event_path=output / "execution-audit.jsonl")
        with guard: result = verify_report(path)
        receipt = guard.receipt()
        require(receipt["static_decoder_subprocess_attempts"] == 3 * len(libraries) and receipt["rejected_attempts"] == 0 and
                receipt["scope_completed"] is True and receipt["active"] is False, "Saved replay execution boundary differs")
        result["execution_audit"] = receipt; result["execution_audit_journal"] = identity(output / "execution-audit.jsonl")
        save(output / "report.json", result); return result
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if guard is not None: result["execution_audit"] = guard.receipt()
        save(output / "report.json", result); raise


def c_exports():
    expected = {
        C_EXPORTS['populate_msb']: dict(parameters=['void-pointer', 'unsigned-char8'], result='void'),
        C_EXPORTS['populate_lsb']: dict(parameters=['void-pointer', 'unsigned-char8'], result='void'),
        C_EXPORTS['checksum']: dict(parameters=['const-void-pointer', 'const-void-pointer', 'unsigned-size_t64', 'unsigned-char8'], result='unsigned-char8')}
    require(reference.c_signatures() == expected and tuple(reference.EXPORTS) == tuple(C_EXPORTS.values()),
            'Original CRC8 C ABI changed')
    return {C_EXPORTS['populate_msb']: ([C.c_void_p, C.c_ubyte], None),
            C_EXPORTS['populate_lsb']: ([C.c_void_p, C.c_ubyte], None),
            C_EXPORTS['checksum']: ([C.c_void_p, C.c_void_p, C.c_size_t, C.c_ubyte], C.c_ubyte)}


def signature(side, case):
    require(side in ('hia', 'original_c'), 'Unknown observation side')
    if side == 'original_c': return reference.c_signatures()[C_EXPORTS[case['operation']]]
    return dict(result='unsigned-int64', parameters=['void-pointer', 'unsigned-int64'] +
                ['unsigned-int64'] * (1 if case['operation'].startswith('populate_') else 4))


def typed_return(value, side, case):
    if side == 'hia':
        require(type(value) is int and 0 <= value <= catalog.MASK, 'HIA return is not a complete unsigned 64-bit integer')
    elif case['operation'].startswith('populate_'):
        require(value is None, 'Actual original C populate return must be void/None')
    else:
        require(type(value) is int and 0 <= value <= 255, 'Actual original C checksum return must be unsigned char, not bool')


def verify_function(function, side, case):
    if side == 'original_c': types, result = c_exports()[C_EXPORTS[case['operation']]]
    else:
        types = [C.c_void_p] + [C.c_uint64] * (2 if case['operation'].startswith('populate_') else 5)
        result = C.c_uint64
    require(function.argtypes == types and function.restype is result, 'Actual ctypes entry signature differs before invocation')


def plan(protected=False):
    if protected:
        for case in catalog.protected_cases(): yield dict(group='protected', variant='correct', case=case)
        for case in catalog.raw_pointer_cases(): yield dict(group='raw-pointer', variant='correct', case=case)
    else:
        for case in catalog.cases(): yield dict(group='ordinary', variant='correct', case=case)
        for case in catalog.persistent_cases(): yield dict(group='persistent', variant='correct', case=case)
        for name, _, case in catalog.variants(author.render()): yield dict(group='incorrect', variant=name, case=case)


def exact_scalars(case):
    require(tuple(catalog.SCALAR_FIELDS) == SCALAR_FIELDS, 'CRC scalar field order changed')
    for name in SCALAR_FIELDS:
        require(type(case[name]) is int and 0 <= case[name] <= catalog.MASK, 'Non-u64 scalar: ' + name)
    return {name:case[name] for name in SCALAR_FIELDS}


def effective_crc(case, carry):
    require(type(case.get('crc_from_previous', False)) is bool, 'Carry marker is not boolean')
    if case.get('crc_from_previous', False):
        require(case['operation'] == 'checksum' and type(carry) is int and 0 <= carry <= 255,
                'Retained checksum lacks its side-specific actual previous result')
        return carry
    return case['raw_crc']


def raw_result(case):
    values = exact_scalars(case)
    require(case['entry'] == catalog.EXPORTS[case['operation']] and case['null_pointer'] is True and
            type(case['lengths']) is list and len(case['lengths']) == 1, 'Wrong raw NULL plan')
    shape = catalog.admission(case['operation'], case['lengths'][0], **values)
    require(shape['no_access'], 'Raw NULL metadata would permit a memory access')
    result = values['raw_crc'] % 256 if shape['admitted'] else catalog.BAD
    if 'expected_return' in case: require(case['expected_return'] == result, 'Raw expected return differs')
    return dict(return_u64=result, roots_after_hex=[], original_c_admitted=False, original_c_return=None,
                effective_raw_crc=values['raw_crc'], **shape)


def argument_words(case, addresses, *, c_reference=False, raw=False, called=True, crc=None):
    exact_scalars(case); operation = case['operation']; populate = operation.startswith('populate_')
    raw_crc = case['raw_crc'] if crc is None else crc
    require(type(raw_crc) is int and 0 <= raw_crc <= catalog.MASK, 'Invalid complete CRC argument')
    if raw:
        require(not c_reference, 'Raw NULL C execution is not admitted'); raw_result(case)
        pointer, length = 0, case['lengths'][0]
    else:
        if c_reference and not called: return None
        pointer = addresses[0] + case['views'][0]['offset']; length = case['views'][0]['length']
    if c_reference:
        if populate: return [pointer, case['raw_polynomial'] % 256]
        require(case['table_offset'] <= length and case['data_offset'] <= length,
                'Cannot derive an original C pointer outside the captured byte pool')
        return [pointer + case['table_offset'], pointer + case['data_offset'], case['nbytes'], raw_crc % 256]
    return [pointer, length, case['raw_polynomial']] if populate else [
        pointer, length, case['table_offset'], case['data_offset'], case['nbytes'], raw_crc]


class Buffers:
    def __init__(self, case, index, *, c_reference=False, protected=False, raw=False):
        require(not(c_reference and raw), 'No fabricated raw C transport')
        self.case, self.index, self.c_reference, self.raw = case, index, c_reference, raw
        self.roots = {}
        if not raw:
            logical = bytes.fromhex(case['roots_hex'][0])
            self.roots[0] = transport.Allocation(logical, index, 0, protected=protected,
                readonly=protected and case['operation'] == 'checksum')

    def logical_roots(self): return [root.body().hex() for root in self.roots.values()]

    def memory(self):
        return dict(allocation_index=self.index, c_reference=self.c_reference, raw_null=self.raw,
            roots=[dict(role=role, description=root.description(), logical_offset=0,
                        logical_bytes=root.length, complete_hex=root.complete().hex()) for role, root in self.roots.items()])

    def arguments(self, case, *, called=True, crc=None):
        return argument_words(case, {role:root.address for role, root in self.roots.items()},
                              c_reference=self.c_reference, raw=self.raw, called=called, crc=crc)

    def apply_updates(self, case):
        require(not self.raw and len(case['views']) == 1 and case['views'][0]['root'] == 0 and
                len(case['roots_hex']) == 1 and len(bytes.fromhex(case['roots_hex'][0])) == self.roots[0].length,
                'Retained view changed its complete physical owner')
        payload = updated_logical_roots(self.logical_roots(), case['caller_updates'])
        self.roots[0].update(bytes.fromhex(payload[0])); self.case = case

    def close(self):
        for root in self.roots.values(): root.close()


def empty_carry(): return {'hia':None, 'original_c':None}


def validate_carry(value):
    require(type(value) is dict and set(value) == {'hia', 'original_c'}, 'Wrong independent CRC state schema')
    for carry in value.values():
        require(carry is None or type(carry) is int and 0 <= carry <= 255, 'CRC state must be an actual byte return or absent')


def outcomes(spec, carries, c_before):
    case = spec['case']; validate_carry(carries)
    if spec['group'] == 'raw-pointer': return raw_result(case), raw_result(case), None
    h_crc = effective_crc(case, carries['hia'])
    correct = catalog.model(case, crc_override=h_crc if case['operation'] == 'checksum' else None)
    wanted = correct if spec['variant'] == 'correct' else catalog.incorrect_outcome(spec['variant'], case)
    require(c_before is not None and len(c_before) == 1, 'Missing independent C owner state')
    original_case = copy.deepcopy(case); original_case['roots_hex'] = c_before
    c_crc = effective_crc(case, carries['original_c'])
    c_correct = catalog.model(original_case, crc_override=c_crc if case['operation'] == 'checksum' else None)
    if spec['variant'] != 'correct':
        require(not case.get('crc_from_previous', False) and
                (wanted['return_u64'], wanted['roots_after_hex']) != (correct['return_u64'], correct['roots_after_hex']),
                'Incorrect source lacks a distinguishing isolated return/state witness')
    return correct, wanted, c_correct


def advance_carry(before, row, correct):
    after = dict(before); case = row['spec']['case']
    if row['spec']['group'] == 'persistent' and case['operation'] == 'checksum':
        if correct['admitted']:
            value = row['hia']['value']; require(type(value) is int and 0 <= value <= 255, 'Successful HIA checksum is not a byte')
            after['hia'] = value
        original = row['original_c']
        if original is not None and original['called']:
            typed_return(original['value'], 'original_c', case); after['original_c'] = original['value']
    return after


def c_transport(case, correct, *, raw=False):
    if raw: return None
    if not correct['admitted']: return 'metadata-refusal'
    if not correct['original_c_admitted']: return 'zero-count-offset-outside-capture'
    return 'byte-table' if case['operation'].startswith('populate_') else 'shared-byte-pool'


def invoke(index, side, library, buffers, case, events, counts, *, called=True, crc=None):
    audit.deny_subject_execution(side + '-entry')
    entry = catalog.EXPORTS[case['operation']] if side == 'hia' else C_EXPORTS[case['operation']]
    declared = signature(side, case); argv = buffers.arguments(case, called=called, crc=crc)
    before = buffers.memory(); binding = library.check(); value = None
    if called:
        function = library.functions[entry]; verify_function(function, side, case)
        event(events, dict(index=index, side=side, entry=entry, signature=declared, event='attempt', argv=argv))
        counts[side + '_attempts'] += 1
        value = function(*argv)
        counts[side + '_returns'] += 1
        event(events, dict(index=index, side=side, entry=entry, signature=declared, event='return', value=value))
        typed_return(value, side, case)
    return dict(called=called, entry=entry, signature=declared, argv=argv, before=before, after=buffers.memory(),
                value=value, library_before=binding, library_after=library.check())


def verify_events(stream, row, side):
    observed = row[side]
    if observed is None or not observed['called']: return
    attempted, returned = strict(next(stream)), strict(next(stream)); case = row['spec']['case']
    require(type(attempted['index']) is int and type(returned['index']) is int, 'Wrong FFI event index type')
    require(type(attempted['argv']) is list and all(type(word) is int for word in attempted['argv']), 'Noninteger FFI argument word')
    typed_return(returned['value'], side, case)
    expected_attempt = dict(index=row['index'], side=side, entry=observed['entry'], signature=signature(side, case), event='attempt', argv=observed['argv'])
    expected_return = dict(index=row['index'], side=side, entry=observed['entry'], signature=signature(side, case), event='return', value=observed['value'])
    require(exact_json(attempted) == exact_json(expected_attempt) and exact_json(returned) == exact_json(expected_return),
            'Missing or changed exact typed FFI events')


def exact_json(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def verify_memory(memory, case, logical_roots, index, *, protected, c_reference, raw=False):
    require(type(memory) is dict and set(memory) == {'allocation_index', 'c_reference', 'raw_null', 'roots'},
            'Wrong complete memory schema')
    require(type(memory['allocation_index']) is int and 0 <= memory['allocation_index'] <= index and
            memory['c_reference'] is c_reference and memory['raw_null'] is raw, 'Wrong transport identity')
    require(type(memory['roots']) is list and len(memory['roots']) == len(logical_roots) == (0 if raw else 1),
            'Wrong complete byte-owner inventory')
    addresses, spans = {}, []
    for root, encoded in zip(memory['roots'], logical_roots, strict=True):
        logical = bytes.fromhex(encoded); desc = root['description']
        require(logical.hex() == encoded and set(root) == {'role', 'description', 'logical_offset', 'logical_bytes', 'complete_hex'},
                'Noncanonical complete byte owner')
        require(type(root['role']) is int and root['role'] == 0 and type(root['logical_offset']) is int and root['logical_offset'] == 0 and
                type(root['logical_bytes']) is int and root['logical_bytes'] == len(logical), 'Wrong byte-owner origin or extent')
        require(set(desc) == {'base', 'body_address', 'offset', 'length', 'bytes', 'protected', 'readonly_mapping', 'exact_root_end_prot_none'} and
                all(type(desc[key]) is int for key in ('base', 'body_address', 'offset', 'length', 'bytes')), 'Wrong complete allocation description')
        if protected:
            size = ((len(logical) + 64 + 4095) // 4096) * 4096; offset = size - len(logical)
            require(desc['base'] % 4096 == 0, 'Protected mapping is not page aligned')
        else:
            offset = 64 + (memory['allocation_index'] * 3) % 16; size = offset + len(logical) + 64
        require(0 < desc['base'] < desc['base'] + size < 1 << 64 and desc['body_address'] == desc['base'] + offset and
                desc['offset'] == offset and desc['length'] == len(logical) and desc['bytes'] == size,
                'Complete physical byte-owner geometry differs')
        start = desc['base'] - (4096 if protected else 0); end = desc['base'] + size + (4096 if protected else 0)
        require(0 < start < end < 1 << 64, 'Invalid complete physical owner span')
        expected = bytes([0x91]) * offset + logical + (b'' if protected else bytes([0xB1]) * 64)
        require(root['complete_hex'] == expected.hex(), 'Complete byte owner, prefix, or suffix canary differs')
        require(desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected and
                desc['readonly_mapping'] is (protected and case['operation'] == 'checksum'), 'Wrong actual mapping protection')
        addresses[0] = desc['body_address']; spans.append((start, end))
    return addresses, spans


def memory_logical(memory, role=0):
    root = memory['roots'][role]; start = root['description']['offset'] + root['logical_offset']
    return bytes.fromhex(root['complete_hex'])[start:start + root['logical_bytes']]


def verify_row(row, spec, index, libraries, c_before, carries, *, protected=False):
    require(set(row) == {'index', 'spec', 'c_before_roots_hex', 'crc_state_before', 'crc_state_after', 'hia', 'original_c', 'c_transport'} and
            type(row['index']) is int and row['index'] == index and exact_json(row['spec']) == exact_json(spec), 'Changed exact native case plan')
    case = spec['case']; raw = spec['group'] == 'raw-pointer'
    require(exact_json(row['crc_state_before']) == exact_json(carries), 'Previous side-specific actual CRC state differs')
    validate_carry(row['crc_state_before']); validate_carry(row['crc_state_after'])
    if spec['group'] != 'persistent': require(carries == empty_carry(), 'Isolated call inherited retained CRC state')
    correct, wanted, c_correct = outcomes(spec, carries, c_before)
    require(row['c_before_roots_hex'] == c_before, 'Original C retained owner state differs')
    if raw:
        require(c_before is None and row['original_c'] is None and row['c_transport'] is None, 'Raw NULL case fabricated C transport')
    else:
        require(type(c_before) is list and len(c_before) == 1 and len(bytes.fromhex(c_before[0])) == len(bytes.fromhex(case['roots_hex'][0])),
                'Original C complete owner extent differs')
    observed_spans = {}
    for side in ('hia', 'original_c'):
        if raw and side == 'original_c': continue
        observed = row[side]; c_side = side == 'original_c'
        require(type(observed) is dict and set(observed) == {'called', 'entry', 'signature', 'argv', 'before', 'after', 'value', 'library_before', 'library_after'},
                'Wrong exact call schema')
        entry = C_EXPORTS[case['operation']] if c_side else catalog.EXPORTS[case['operation']]
        require(observed['entry'] == entry and exact_json(observed['signature']) == exact_json(signature(side, case)), 'Wrong entry or real ABI signature')
        binding = libraries['original_c' if c_side else spec['variant']]
        require(observed['library_before'] == observed['library_after'] == binding, 'Loaded complete file or text changed')
        called = c_correct['original_c_admitted'] if c_side else True
        require(observed['called'] is called, 'Changed C eligibility or missing HIA call')
        before = c_before if c_side else ([] if raw else case['roots_hex'])
        after = (c_correct['roots_after_hex'] if called else c_before) if c_side else wanted['roots_after_hex']
        addresses, spans = verify_memory(observed['before'], case, before, index, protected=protected, c_reference=c_side, raw=raw)
        end_addresses, end_spans = verify_memory(observed['after'], case, after, index, protected=protected, c_reference=c_side, raw=raw)
        require(addresses == end_addresses and spans == end_spans and
                observed['before']['allocation_index'] == observed['after']['allocation_index'], 'Physical owner changed during invocation')
        crc = case['raw_crc'] if raw else effective_crc(case, carries[side])
        argv = argument_words(case, addresses, c_reference=c_side, raw=raw, called=called, crc=crc)
        if called:
            require(type(observed['argv']) is list and all(type(word) is int and 0 <= word <= catalog.MASK for word in observed['argv']) and
                    observed['argv'] == argv, 'Actual complete ABI argument words differ')
            typed_return(observed['value'], side, case)
            expected_value = c_correct['original_c_return'] if c_side else wanted['return_u64']
            require(type(observed['value']) is type(expected_value) and observed['value'] == expected_value, 'Actual full-width HIA or byte/void C return differs')
            if c_side and case['operation'] == 'checksum':
                require(observed['argv'][1] - observed['argv'][0] == case['data_offset'] - case['table_offset'], 'Actual C table and data aliases were split or shifted')
        else:
            require(observed['argv'] is None and observed['value'] is None, 'Skipped C call fabricated arguments or a return')
            require(observed['before'] == observed['after'], 'Skipped C transport changed captured memory')
        if case['operation'] == 'checksum' or not (c_correct['admitted'] if c_side else wanted['admitted']):
            require(observed['before'] == observed['after'], 'Readonly checksum or metadata refusal changed complete memory')
        observed_spans[side] = spans
    if not raw:
        require(all(end <= other or other_end <= start for start, end in observed_spans['hia'] for other, other_end in observed_spans['original_c']),
                'HIA and original C complete physical owners overlap')
        require(row['c_transport'] == c_transport(case, c_correct), 'C byte-owner eligibility changed')
        same_crc = case['operation'] != 'checksum' or effective_crc(case, carries['hia']) % 256 == effective_crc(case, carries['original_c']) % 256
        if spec['variant'] == 'correct' and c_correct['original_c_admitted'] and c_before == case['roots_hex'] and same_crc:
            if case['operation'] == 'checksum': require(row['hia']['value'] == row['original_c']['value'], 'Matching actual CRC inputs returned different bytes')
            else: require(row['hia']['value'] == 0 and row['original_c']['value'] is None, 'Populate status/void bridge differs')
            require(memory_logical(row['hia']['after']) == memory_logical(row['original_c']['after']), 'Matching complete input owners produced different state')
    require(exact_json(row['crc_state_after']) == exact_json(advance_carry(carries, row, correct)), 'Independent actual CRC state continuation differs')
    return correct, wanted, c_correct


def updated_logical_roots(roots, updates):
    changed = [bytearray.fromhex(raw) for raw in roots]
    for update in updates:
        require(set(update) == {'root', 'offset', 'value'} and all(type(v) is int for v in update.values()), 'Wrong caller update')
        require(update['root'] == 0 and 0 <= update['offset'] < len(changed[0]) and 0 <= update['value'] <= 255, 'Caller update escapes the complete owner')
        changed[0][update['offset']] = update['value']
    return [raw.hex() for raw in changed]


def verify_retained_transition(previous, row, case):
    require(exact_json(row['crc_state_before']) == exact_json(previous['crc_state_after']), 'Retained CRC return state was replaced')
    for side in ('hia', 'original_c'):
        expected = copy.deepcopy(previous[side]['after'])
        for update in case['caller_updates']:
            root = expected['roots'][update['root']]
            require(update['root'] == root['role'] == 0 and 0 <= update['offset'] < root['logical_bytes'], 'Caller update root differs')
            raw = bytearray.fromhex(root['complete_hex']); raw[root['description']['offset'] + update['offset']] = update['value']
            root['complete_hex'] = raw.hex()
        require(row[side]['before'] == expected, 'Retained owner identity or exact after/update/before continuity changed')


def used_ranges(case, correct):
    if not correct['admitted']: return []
    if case['operation'].startswith('populate_'): return [(0, 256)]
    if not case['nbytes']: return []
    return [(case['table_offset'], case['table_offset'] + 256), (case['data_offset'], case['data_offset'] + case['nbytes'])]


def alias_shape(case, correct):
    ranges = used_ranges(case, correct)
    if case['operation'] != 'checksum' or len(ranges) != 2: return dict(exact=False, partial=False, same_start=False)
    left, right = ranges; exact = left == right
    overlap = max(left[0], right[0]) < min(left[1], right[1])
    return dict(exact=exact, partial=overlap and not exact, same_start=left[0] == right[0])


OBSERVATION_KEYS = ('hia_calls', 'original_c_calls', 'raw_pointer_calls', 'raw_admitted_no_access_hia_calls',
    'persistent_calls', 'incorrect_calls', 'void_c_calls', 'byte_c_calls', 'zero_byte_c_calls',
    'metadata_c_skips', 'zero_offset_c_skips', 'no_access_hia_calls', 'no_access_c_calls',
    'exact_alias_hia_calls', 'exact_alias_c_calls', 'partial_alias_hia_calls', 'partial_alias_c_calls',
    'same_start_alias_hia_calls', 'same_start_alias_c_calls', 'carry_consuming_hia_calls', 'carry_consuming_c_calls',
    'carry_state_divergent_calls', 'carry_inputs_divergent_calls', 'long_message_hia_calls', 'long_message_c_calls')


def observation_counts(row, spec, correct):
    result = Counter(); case = spec['case']; raw = spec['group'] == 'raw-pointer'
    original = row['original_c']; called = original is not None and original['called']; checksum = case['operation'] == 'checksum'
    result['hia_calls'] = 1; result['original_c_calls'] = int(called); result['raw_pointer_calls'] = int(raw)
    result['persistent_calls'] = int(spec['group'] == 'persistent'); result['incorrect_calls'] = int(spec['group'] == 'incorrect')
    result['raw_admitted_no_access_hia_calls'] = int(raw and correct['admitted'])
    result['void_c_calls'] = int(called and not checksum); result['byte_c_calls'] = int(called and checksum)
    result['zero_byte_c_calls'] = int(called and checksum and original['value'] == 0)
    result['metadata_c_skips'] = int(not raw and row['c_transport'] == 'metadata-refusal')
    result['zero_offset_c_skips'] = int(not raw and row['c_transport'] == 'zero-count-offset-outside-capture')
    result['no_access_hia_calls'] = int(spec['variant'] == 'correct' and correct['no_access'])
    result['no_access_c_calls'] = int(called and checksum and case['nbytes'] == 0)
    carry = case.get('crc_from_previous', False)
    result['carry_consuming_hia_calls'] = int(carry); result['carry_consuming_c_calls'] = int(carry and called)
    result['carry_state_divergent_calls'] = int(spec['group'] == 'persistent' and row['crc_state_before']['hia'] != row['crc_state_before']['original_c'])
    result['carry_inputs_divergent_calls'] = int(carry and called and row['hia']['argv'][-1] % 256 != original['argv'][-1])
    long_message = spec['variant'] == 'correct' and correct['admitted'] and checksum and case['nbytes'] >= 65536
    result['long_message_hia_calls'] = int(long_message); result['long_message_c_calls'] = int(long_message and called)
    if not raw and spec['variant'] == 'correct':
        for name, present in alias_shape(case, correct).items():
            result[name + '_alias_hia_calls'] = int(present); result[name + '_alias_c_calls'] = int(present and called)
    return result


def correct_stage(spec, correct):
    if spec['group'] == 'raw-pointer': return 'raw-empty-checksum' if correct['admitted'] else 'raw-refusal'
    if not correct['admitted']: return 'metadata-refusal'
    if spec['case']['operation'] == 'checksum' and not spec['case']['nbytes']: return 'empty-checksum'
    return spec['case']['operation']


def run_part(output, build_path, reference_path, *, protected=False):
    built = verify_build(build_path); ref = reference.verify(reference_path)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=SCHEMA + '.part', status='RUNNING', output=str(output), protected=protected,
        build_report=identity(build_path), reference_report=identity(reference_path), source_inputs=frozen,
        runtime=runtime_identity(), hia_attempts=0, hia_returns=0, original_c_attempts=0, original_c_returns=0,
        hia_by_operation={name:0 for name in catalog.EXPORTS}, c_by_operation={name:0 for name in catalog.EXPORTS},
        libraries={}, new_hia_compilers=0, new_native_gate_calls=0, guest_executions=0,
        default_runtime_adopted=False, full_linux_acceptance='HOLD')
    report.update({key:0 for key in OBSERVATION_KEYS}); save(output / 'report.json', report)
    loaded, retained, carries = {}, None, empty_carry()
    try:
        variants = ('correct',) if protected else tuple(variant_sources())
        for variant in variants:
            graph = strict(Path(built['builds'][variant]['path']).read_bytes())
            loaded[variant] = transport.SealedLibrary(graph['library']['path'], EXPORTS, hia=True)
        loaded['original_c'] = transport.SealedLibrary(ref['library']['path'], c_exports(), hia=False)
        report['libraries'] = {name:library.receipt() for name, library in loaded.items()}
        bindings = {name:library.check() for name, library in loaded.items()}
        with gzip.open(output / 'observations.jsonl.gz', 'xt') as journal, (output / 'events.jsonl').open('x') as events:
            for index, spec in enumerate(plan(protected)):
                case = spec['case']; raw = spec['group'] == 'raw-pointer'; persistent = spec['group'] == 'persistent'
                if raw: owned = [Buffers(case, index, protected=protected, raw=True)]
                elif persistent:
                    if retained is None:
                        require(not case['caller_updates'], 'Initial retained case has unapplied caller updates')
                        retained = [Buffers(case, index), Buffers(case, index, c_reference=True)]
                    else:
                        for buffers in retained: buffers.apply_updates(case)
                    owned = retained
                    require(owned[0].logical_roots() == case['roots_hex'], 'Actual retained HIA state differs before the next call')
                else: owned = [Buffers(case, index, protected=protected), Buffers(case, index, c_reference=True, protected=protected)]
                try:
                    before_carry = dict(carries) if persistent else empty_carry()
                    c_before = None if raw else owned[1].logical_roots()
                    correct, wanted, c_correct = outcomes(spec, before_carry, c_before)
                    h_crc = case['raw_crc'] if raw else effective_crc(case, before_carry['hia'])
                    c_crc = None if raw else effective_crc(case, before_carry['original_c'])
                    hia = invoke(index, 'hia', loaded[spec['variant']], owned[0], case, events, report, crc=h_crc)
                    original_c = None if raw else invoke(index, 'original_c', loaded['original_c'], owned[1], case, events, report,
                        called=c_correct['original_c_admitted'], crc=c_crc)
                    row = dict(index=index, spec=spec, c_before_roots_hex=c_before, crc_state_before=before_carry,
                               hia=hia, original_c=original_c, c_transport=c_transport(case, c_correct, raw=raw))
                    row['crc_state_after'] = advance_carry(before_carry, row, correct)
                    journal.write(exact_json(row) + '\n'); journal.flush()
                    for key, value in observation_counts(row, spec, correct).items(): report[key] += value
                    report['hia_by_operation'][case['operation']] += 1
                    report['c_by_operation'][case['operation']] += int(original_c is not None and original_c['called'])
                    verify_row(row, spec, index, bindings, c_before, before_carry, protected=protected)
                    if persistent: carries = dict(row['crc_state_after'])
                    if index % 512 == 0: save(output / 'report.json', report)
                finally:
                    if owned is not retained:
                        for buffers in owned: buffers.close()
        verify_sources(output, frozen)
        report.update(status='PASS', observations=identity(output / 'observations.jsonl.gz'), events=identity(output / 'events.jsonl'),
            subject_library_loads=len(loaded) - 1, original_c_library_loads=1,
            complete_roots_and_loaded_text_checked_each_call=True, independent_actual_crc_states=True,
            native_access_order_equivalence_claimed=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc()); raise
    finally:
        try:
            if retained is not None:
                for buffers in retained: buffers.close()
            for library in loaded.values(): library.close()
        except BaseException as error:
            report.update(status='FAIL', cleanup_error=repr(error), cleanup_traceback=traceback.format_exc()); raise
        finally:
            report['output_files'] = artifacts(output); save(output / 'report.json', report)
    verify_part(output / 'report.json'); return report


def collect_control_candidates(candidates, row, spec, index, c_before, before_carry, prior, correct, wanted, called):
    case = spec['case']; raw = spec['group'] == 'raw-pointer'; persistent = spec['group'] == 'persistent'
    def keep(key):
        if key not in candidates:
            candidates[key] = dict(row=copy.deepcopy(row), spec=copy.deepcopy(spec), index=index,
                c_before=copy.deepcopy(c_before), carries=copy.deepcopy(before_carry), previous=copy.deepcopy(prior))
    if raw:
        keep('raw-populate' if case['operation'].startswith('populate_') else 'raw-checksum')
        keep('raw-empty' if correct['admitted'] else 'raw-refusal')
        return
    keep('first')
    if spec['variant'] != 'correct':
        if wanted['return_u64'] > catalog.U32 and wanted['return_u64'] != catalog.BAD: keep('wide-wrong')
        return
    if not correct['admitted']: keep('refusal')
    if row['c_transport'] == 'zero-count-offset-outside-capture': keep('zero-outside')
    if called:
        keep('called')
        if case['operation'].startswith('populate_'): keep('populate')
        else:
            keep('checksum')
            if case['nbytes']: keep('nonempty')
            else: keep('empty')
            if alias_shape(case, correct)['partial']: keep('partial')
            if alias_shape(case, correct)['exact']: keep('exact')
    if persistent and prior is not None:
        keep('retained')
        if case['caller_updates']: keep('retained-update')
        if case.get('crc_from_previous'): keep('carry')
        if case.get('crc_from_previous') and called and row['hia']['argv'][-1] % 256 != row['original_c']['argv'][-1]: keep('carry-divergent')
        if case['operation'].startswith('populate_') and any(v is not None for v in before_carry.values()): keep('carry-populate')


def verify_part(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report['output'])
    require(path == output / 'report.json' and report['schema'] == SCHEMA + '.part' and report['status'] == 'PASS', 'Incomplete CRC8 native part')
    verify_sources(output, report['source_inputs']); require(report['runtime'] == runtime_identity(), 'Runtime changed')
    for key in ('build_report', 'reference_report', 'observations', 'events'): transport.check_identity(report[key])
    require(Path(report['observations']['path']) == output / 'observations.jsonl.gz' and Path(report['events']['path']) == output / 'events.jsonl',
            'Changed part-local journal path')
    require(report['output_files'] == artifacts(output), 'Native part artifact inventory changed')
    built = verify_build(report['build_report']['path']); ref = reference.verify(report['reference_report']['path'])
    protected = report['protected']; require(type(protected) is bool, 'Explicit protected mode required')
    variants = ('correct',) if protected else tuple(variant_sources())
    require(set(report['libraries']) == set(variants) | {'original_c'} and report['subject_library_loads'] == len(variants) and
            report['original_c_library_loads'] == 1, 'Wrong loaded library inventory')
    for variant in variants:
        graph = strict(Path(built['builds'][variant]['path']).read_bytes())
        verify_library(report['libraries'][variant], graph['library']['path'], EXPORTS, hia=True)
    verify_library(report['libraries']['original_c'], ref['library']['path'], c_exports(), hia=False)
    bindings = {name:row['binding'] for name, row in report['libraries'].items()}
    counts, stages = Counter(), Counter(); retained = retained_index = c_state = None
    carries = empty_carry(); candidates = {}; checksums = {'hia':set(), 'original_c':set()}
    polynomials = {side:{name:set() for name in ('populate_msb', 'populate_lsb')} for side in ('hia', 'original_c')}
    hia_ops = {name:0 for name in catalog.EXPORTS}; c_ops = dict(hia_ops)
    with gzip.open(output / 'observations.jsonl.gz', 'rt') as journal, (output / 'events.jsonl').open() as events:
        for index, spec in enumerate(plan(protected)):
            case = spec['case']; raw = spec['group'] == 'raw-pointer'; persistent = spec['group'] == 'persistent'
            row = strict(next(journal)); prior = retained if persistent else None
            if persistent:
                if retained_index is None:
                    require(not case['caller_updates'], 'Initial retained case updates differ')
                    retained_index = index; c_state = list(case['roots_hex'])
                else: c_state = updated_logical_roots(c_state, case['caller_updates'])
                c_before, before_carry = c_state, dict(carries)
            else: c_before, before_carry = (None if raw else list(case['roots_hex'])), empty_carry()
            correct, wanted, c_correct = verify_row(row, spec, index, bindings, c_before, before_carry, protected=protected)
            allocation_index = retained_index if persistent else index
            for side in ('hia', 'original_c'):
                observed = row[side]
                if observed is not None:
                    require(observed['before']['allocation_index'] == allocation_index, 'Wrong isolated/retained allocation generation')
                verify_events(events, row, side)
                if observed is not None and observed['called'] and spec['variant'] == 'correct':
                    if case['operation'] == 'checksum' and correct['admitted']: checksums[side].add(observed['value'])
                    elif case['operation'] != 'checksum' and correct['admitted']: polynomials[side][case['operation']].add(case['raw_polynomial'] % 256)
            called = row['original_c'] is not None and row['original_c']['called']
            counts.update(observation_counts(row, spec, correct)); counts['original_c_skips'] += not called
            counts['group/' + spec['group']] += 1; stages[correct_stage(spec, correct)] += 1
            hia_ops[case['operation']] += 1; c_ops[case['operation']] += called
            for name in SCALAR_FIELDS: counts['above_u32/' + name] += case[name] > catalog.U32
            if protected and not raw and spec['variant'] == 'correct':
                ranges = used_ranges(case, correct)
                for side in ('hia', 'original_c'):
                    observed = row[side]
                    if not observed['called'] or not ranges: continue
                    owner = observed['before']['roots'][0]; start = case['views'][0]['offset']
                    exact = [start + end == owner['description']['length'] for _, end in ranges]
                    counts[side + '_all_active_ends_at_guard_calls'] += all(exact)
                    for role, at_guard in enumerate(exact): counts[side + '_active_end_at_guard/' + str(role)] += at_guard
            if persistent:
                if retained is not None:
                    verify_retained_transition(retained, row, case); counts['persistent_transitions'] += 1
                    counts['persistent_caller_byte_assignments'] += len(case['caller_updates'])
                if case['operation'] != 'checksum':
                    require(row['crc_state_before'] == row['crc_state_after'], 'Populate overwrote checksum carries')
                    counts['persistent_populate_kept_carry_calls'] += any(value is not None for value in row['crc_state_before'].values())
                if case['operation'] == 'checksum' and correct['admitted'] and not called:
                    counts['persistent_hia_only_carry_updates'] += 1
                retained = row; carries = dict(row['crc_state_after'])
                c_state = list(c_correct['roots_after_hex'] if called else c_before)
            collect_control_candidates(candidates, row, spec, index, c_before, before_carry, prior, correct, wanted, called)
        require(journal.read() == '' and events.read() == '', 'Trailing or missing native observations')
    for key in OBSERVATION_KEYS: require(report[key] == counts[key], 'Native count differs: ' + key)
    require(report['hia_by_operation'] == hia_ops and report['c_by_operation'] == c_ops, 'Per-operation call counts differ')
    for side in ('hia', 'original_c'):
        require(report[side + '_attempts'] == report[side + '_returns'] == counts[side + '_calls'], 'FFI attempts or returns are missing')
    require(report['complete_roots_and_loaded_text_checked_each_call'] is True and report['independent_actual_crc_states'] is True and
            report['native_access_order_equivalence_claimed'] is False and report['new_hia_compilers'] == report['new_native_gate_calls'] == report['guest_executions'] == 0 and
            report['default_runtime_adopted'] is False and report['full_linux_acceptance'] == 'HOLD', 'Changed native qualification scope')
    controls = saved_controls(candidates, bindings, protected=protected)
    return dict(status='PASS', counts=dict(counts), correct_model_stages=dict(stages), hia_by_operation=hia_ops, c_by_operation=c_ops,
        persistent_sequences=int(retained_index is not None), saved_observation_controls=controls,
        checksum_returns={side:sorted(values) for side, values in checksums.items()},
        populated_polynomials={side:{name:sorted(values) for name, values in rows.items()} for side, rows in polynomials.items()},
        new_subject_calls=0, new_original_c_calls=0, new_compilers=0, new_library_loads=0, new_guests=0)


def control_definitions(protected):
    if protected:
        return (
            ('raw-pointer', 'raw-checksum'), ('raw-extent', 'raw-checksum'), ('raw-polynomial', 'raw-populate'),
            ('raw-table-offset', 'raw-checksum'), ('raw-data-offset', 'raw-checksum'), ('raw-count', 'raw-checksum'),
            ('raw-crc', 'raw-checksum'), ('raw-populate-arity', 'raw-populate'), ('raw-empty-return', 'raw-empty'),
            ('raw-refusal-return', 'raw-refusal'), ('raw-fabricated-c', 'raw-empty'),
            ('protected-readonly', 'checksum'), ('protected-writable', 'populate'), ('protected-guard-size', 'called'),
            ('event-hia-argv', 'raw-checksum'), ('event-hia-signature', 'raw-checksum'), ('event-hia-return', 'raw-empty'))
    return (
        ('index-bool', 'first'), ('changed-label', 'first'), ('changed-unused-scalar', 'populate'),
        ('hia-return', 'first'), ('hia-return-bool', 'first'), ('hia-wide-truncated', 'wide-wrong'),
        ('c-void-integer', 'populate'), ('c-byte-bool', 'checksum'), ('c-byte-value', 'checksum'), ('c-byte-wide', 'checksum'),
        ('hia-entry', 'first'), ('c-entry', 'called'), ('hia-signature', 'first'), ('c-signature', 'called'),
        ('hia-pointer', 'first'), ('hia-extent', 'first'), ('hia-polynomial', 'populate'),
        ('hia-table-offset', 'checksum'), ('hia-data-offset', 'checksum'), ('hia-count', 'checksum'), ('hia-crc', 'checksum'),
        ('c-polynomial', 'populate'), ('c-table-pointer', 'checksum'), ('c-data-pointer', 'checksum'), ('c-count', 'checksum'), ('c-crc', 'checksum'),
        ('populate-extra-hia-argument', 'populate'), ('populate-extra-c-argument', 'populate'),
        ('owner-prefix', 'first'), ('owner-body', 'first'), ('owner-suffix', 'first'), ('c-owner-body', 'called'),
        ('owner-logical-offset', 'first'), ('owner-allocation-generation', 'first'), ('cross-side-overlap', 'called'),
        ('checksum-readonly-byte', 'nonempty'), ('alias-exact-pointer', 'exact'), ('alias-partial-pointer', 'partial'),
        ('refusal-write', 'refusal'), ('refusal-c-called', 'refusal'), ('refusal-c-argv', 'refusal'),
        ('zero-outside-c-called', 'zero-outside'), ('zero-outside-c-argv', 'zero-outside'), ('zero-outside-c-value', 'zero-outside'),
        ('loaded-text', 'first'), ('c-loaded-text', 'called'), ('c-before-projection', 'called'),
        ('retained-owner-relocated', 'retained'), ('retained-c-owner-relocated', 'retained'), ('retained-caller-update', 'retained-update'),
        ('carry-before-type', 'carry'), ('carry-after-type', 'carry'), ('carry-hia-argument', 'carry'), ('carry-c-argument', 'carry'),
        ('carry-copy-hia-to-c', 'carry-divergent'), ('carry-copy-c-to-hia', 'carry-divergent'), ('carry-populate-overwrite', 'carry-populate'),
        ('event-hia-argv', 'first'), ('event-hia-signature', 'first'), ('event-hia-return', 'first'),
        ('event-hia-return-bool', 'first'), ('event-c-argv', 'called'), ('event-c-signature', 'called'),
        ('event-c-void', 'populate'), ('event-c-byte-bool', 'checksum'), ('event-c-byte-wide', 'checksum'),
        ('event-wide-hia-truncated', 'wide-wrong'), ('event-carry-c-argument', 'carry-divergent'))


def change_memory_byte(row, side, when, position):
    root = row[side][when]['roots'][0]; raw = bytearray.fromhex(root['complete_hex'])
    at = position(root)
    require(type(at) is int and 0 <= at < len(raw), 'Saved control byte escapes the complete owner')
    raw[at] ^= 1; root['complete_hex'] = raw.hex()


def shift_saved_owner(row, side, delta):
    for when in ('before', 'after'):
        desc = row[side][when]['roots'][0]['description']; desc['base'] += delta; desc['body_address'] += delta
    count = 2 if side == 'original_c' and row['spec']['case']['operation'] == 'checksum' else 1
    if row[side]['argv'] is not None:
        for index in range(count): row[side]['argv'][index] += delta


def saved_controls(candidates, libraries, *, protected):
    rejected = []
    for name, key in control_definitions(protected):
        require(key in candidates, 'Missing saved-control witness: ' + key)
        context = candidates[key]; original = context['row']; row = copy.deepcopy(original)
        spec, index = context['spec'], context['index']; case = spec['case']; event_control = name.startswith('event-')
        if event_control:
            side = 'original_c' if name.startswith('event-c-') or name == 'event-carry-c-argument' else 'hia'
            observed = original[side]; require(observed is not None and observed['called'], 'Event control requires an actual call')
            attempted = dict(index=index, side=side, entry=observed['entry'], signature=copy.deepcopy(observed['signature']), event='attempt', argv=list(observed['argv']))
            returned = dict(index=index, side=side, entry=observed['entry'], signature=copy.deepcopy(observed['signature']), event='return', value=observed['value'])
            before = [copy.deepcopy(attempted), copy.deepcopy(returned)]
            if name.endswith('-signature'): attempted['signature']['result'] = 'changed-result-type'
            elif name in ('event-hia-argv', 'event-c-argv'): attempted['argv'][0] ^= 1
            elif name == 'event-carry-c-argument': attempted['argv'][-1] ^= 1
            elif name in ('event-hia-return-bool', 'event-c-byte-bool'): returned['value'] = bool(returned['value'])
            elif name == 'event-c-void': returned['value'] = 0
            elif name == 'event-c-byte-wide': returned['value'] += 256
            elif name == 'event-wide-hia-truncated': returned['value'] &= catalog.U32
            else: returned['value'] ^= 1
            changed = [attempted, returned]
            require(exact_json(before) != exact_json(changed), 'FFI corruption did not change typed observations')
            stream = io.StringIO(exact_json(attempted) + '\n' + exact_json(returned) + '\n')
            try: verify_events(stream, original, side)
            except (ValueError, AssertionError, KeyError, IndexError, TypeError) as error:
                rejected.append(dict(name=name, kind='ffi-event', index=index, label=case['label'],
                    original_sha256=sha(exact_json(before).encode()), changed_sha256=sha(exact_json(changed).encode()),
                    rejection=type(error).__name__, message=str(error)))
            else: raise ValueError('Changed actual FFI events were admitted: ' + name)
            continue
        if name == 'index-bool': row['index'] = bool(row['index'])
        elif name == 'changed-label': row['spec']['case']['label'] += '/changed'
        elif name == 'changed-unused-scalar': row['spec']['case']['data_offset'] ^= 1 << 63
        elif name in ('hia-return', 'raw-empty-return', 'raw-refusal-return'): row['hia']['value'] ^= 1
        elif name == 'hia-return-bool': row['hia']['value'] = bool(row['hia']['value'])
        elif name == 'hia-wide-truncated': row['hia']['value'] &= catalog.U32
        elif name == 'c-void-integer': row['original_c']['value'] = 0
        elif name == 'c-byte-bool': row['original_c']['value'] = bool(row['original_c']['value'])
        elif name == 'c-byte-value': row['original_c']['value'] ^= 1
        elif name == 'c-byte-wide': row['original_c']['value'] += 256
        elif name in ('hia-entry', 'c-entry'): row['hia' if name.startswith('hia') else 'original_c']['entry'] += '_changed'
        elif name in ('hia-signature', 'c-signature'): row['hia' if name.startswith('hia') else 'original_c']['signature']['result'] = 'changed'
        elif name in ('hia-pointer', 'raw-pointer'): row['hia']['argv'][0] ^= 1
        elif name in ('hia-extent', 'raw-extent'): row['hia']['argv'][1] ^= 1 << 63
        elif name in ('hia-polynomial', 'raw-polynomial'): row['hia']['argv'][2] ^= 1 << 63
        elif name in ('hia-table-offset', 'raw-table-offset'): row['hia']['argv'][2] ^= 1 << 63
        elif name in ('hia-data-offset', 'raw-data-offset'): row['hia']['argv'][3] ^= 1 << 63
        elif name in ('hia-count', 'raw-count'): row['hia']['argv'][4] ^= 1 << 63
        elif name in ('hia-crc', 'raw-crc', 'carry-hia-argument'): row['hia']['argv'][-1] ^= 1 << 63
        elif name in ('c-polynomial', 'c-crc', 'carry-c-argument'): row['original_c']['argv'][-1] ^= 1
        elif name == 'c-count': row['original_c']['argv'][2] ^= 1 << 63
        elif name == 'c-table-pointer': row['original_c']['argv'][0] += 1
        elif name in ('c-data-pointer', 'alias-exact-pointer', 'alias-partial-pointer'): row['original_c']['argv'][1] += 1
        elif name in ('populate-extra-hia-argument', 'raw-populate-arity'): row['hia']['argv'].append(case['raw_crc'])
        elif name == 'populate-extra-c-argument': row['original_c']['argv'].append(case['raw_crc'])
        elif name == 'owner-prefix': change_memory_byte(row, 'hia', 'after', lambda root:0)
        elif name in ('owner-body', 'checksum-readonly-byte', 'refusal-write'): change_memory_byte(row, 'hia', 'after', lambda root:root['description']['offset'])
        elif name == 'owner-suffix': change_memory_byte(row, 'hia', 'after', lambda root:root['description']['offset'] + root['logical_bytes'])
        elif name == 'c-owner-body': change_memory_byte(row, 'original_c', 'after', lambda root:root['description']['offset'])
        elif name == 'owner-logical-offset': row['hia']['after']['roots'][0]['logical_offset'] += 1
        elif name == 'owner-allocation-generation': row['hia']['after']['allocation_index'] += 1
        elif name == 'cross-side-overlap':
            delta = row['hia']['before']['roots'][0]['description']['base'] - row['original_c']['before']['roots'][0]['description']['base']
            shift_saved_owner(row, 'original_c', delta)
        elif name in ('refusal-c-called', 'zero-outside-c-called'): row['original_c']['called'] = True
        elif name in ('refusal-c-argv', 'zero-outside-c-argv'): row['original_c']['argv'] = []
        elif name == 'zero-outside-c-value': row['original_c']['value'] = 0
        elif name in ('loaded-text', 'c-loaded-text'): row['original_c' if name.startswith('c-') else 'hia']['library_after']['text_sha256'] = '0' * 64
        elif name == 'c-before-projection':
            value = bytearray.fromhex(row['c_before_roots_hex'][0]); value[0] ^= 1; row['c_before_roots_hex'][0] = value.hex()
        elif name in ('retained-owner-relocated', 'retained-c-owner-relocated'):
            shift_saved_owner(row, 'original_c' if name.startswith('retained-c-') else 'hia', 1 << 40)
        elif name == 'retained-caller-update':
            change_memory_byte(row, 'hia', 'before', lambda root:root['description']['offset'] + case['caller_updates'][0]['offset'])
        elif name == 'carry-before-type': row['crc_state_before']['hia'] = bool(row['crc_state_before']['hia'])
        elif name == 'carry-after-type': row['crc_state_after']['hia'] = bool(row['crc_state_after']['hia'])
        elif name == 'carry-copy-hia-to-c': row['crc_state_before']['original_c'] = row['crc_state_before']['hia']
        elif name == 'carry-copy-c-to-hia': row['crc_state_before']['hia'] = row['crc_state_before']['original_c']
        elif name == 'carry-populate-overwrite': row['crc_state_after']['hia'] ^= 1
        elif name == 'raw-fabricated-c': row['original_c'] = {}
        elif name == 'protected-readonly': row['hia']['before']['roots'][0]['description']['readonly_mapping'] = False
        elif name == 'protected-writable': row['hia']['before']['roots'][0]['description']['readonly_mapping'] = True
        elif name == 'protected-guard-size': row['hia']['before']['roots'][0]['description']['bytes'] += 4096
        else: raise ValueError('Unknown saved control: ' + name)
        require(exact_json(original) != exact_json(row), 'Saved corruption did not change a typed observation: ' + name)
        try:
            verify_row(row, spec, index, libraries, context['c_before'], context['carries'], protected=protected)
            if name.startswith('retained-'):
                require(context['previous'] is not None, 'Retained control lacks its actual predecessor')
                verify_retained_transition(context['previous'], row, case)
        except (ValueError, AssertionError, KeyError, IndexError, TypeError) as error:
            rejected.append(dict(name=name, kind='saved-record', index=index, label=case['label'],
                original_sha256=sha(exact_json(original).encode()), changed_sha256=sha(exact_json(row).encode()),
                rejection=type(error).__name__, message=str(error)))
        else: raise ValueError('Changed saved observation was admitted: ' + name)
    require(len({row['name'] for row in rejected}) == len(rejected), 'Duplicate saved corruption control')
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
    require(path==output/"report.json" and report["schema"]==SCHEMA and report["status"]=="PASS","Incomplete CRC8 campaign")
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
    require(child["exit"]==0 and child["error"] is None and child["process_group_stopped"] is True and child["timeout_seconds"]==900
            and child["report_path"]==report["protected_report"]["path"] and not Path(child["stderr"]["path"]).read_bytes(),
            "Protected child did not complete successfully")
    require(type(child["pid"]) is int and child["pid"] > 0, "Missing actual protected worker PID")
    argv=[str(Path(sys.executable).resolve()),"-I","-S","-B",str(Path(__file__).resolve()),"--protected",report["build_report"]["path"],
          "--reference-report",report["reference_report"]["path"],"--output",parts[1]["output"]]
    require(child["argv"]==argv,"Changed protected child command")
    for key in TOTAL_KEYS:require(report[key]==sum(part[key] for part in parts),"Campaign count differs: "+key)
    for key in ("hia_by_operation","c_by_operation"):
        require(report[key]=={name:sum(part[key][name] for part in parts) for name in catalog.EXPORTS},
                "Campaign per-operation totals differ")
    require(report["hia_calls"]==report["hia_attempts"]==report["hia_returns"] and
            report["original_c_calls"]==report["original_c_attempts"]==report["original_c_returns"],"Missing complete FFI returns")
    require(report["original_c_compilations"]==original["original_c_compilations"]==2 and report["subject_library_loads"]==len(variant_sources())+1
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
