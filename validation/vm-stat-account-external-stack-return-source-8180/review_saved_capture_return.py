#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved historical capture regression, not a new runtime/guest observation."""
import ast
import dataclasses
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import types
import zipfile

ROOT = Path("/tmp/heptakernel-8180-caller-stack")
OLD = Path("/tmp/heptakernel-8180-original98-stack-recovery")
OUT = ROOT / "capture-saved-data-regression-02"
if sys.flags.optimize or not __debug__:
    raise SystemExit("assertions required")

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def selected(path, expected_blob, names, namespace):
    raw = path.read_bytes()
    need(identity(raw)["git_blob"] == expected_blob, "fixed source mismatch: " + str(path))
    tree = ast.parse(raw, filename=str(path))
    nodes, seen = [], set()
    for node in tree.body:
        targets = ([node.name] if isinstance(node, (ast.FunctionDef, ast.ClassDef))
                   else [x.id for x in node.targets if isinstance(x, ast.Name)]
                   if isinstance(node, ast.Assign) else [])
        if set(targets) & set(names):
            need(set(targets) <= set(names), "partial multiple-target source selection")
            nodes.append(node); seen.update(targets)
    need(seen == set(names), "missing exact named original AST nodes")
    module = types.ModuleType("_saved_capture_" + expected_blob)
    module.__dict__.update(namespace)
    sys.modules[module.__name__] = module
    try:
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path),
                     "exec", dont_inherit=True, optimize=0), module.__dict__)
    finally:
        del sys.modules[module.__name__]
    need(path.read_bytes() == raw, "original source changed during AST loading")
    return module, identity(raw)

OUT.mkdir(mode=0o700)
stack, stack_id = selected(ROOT / "inputs/original_boot_stack.py.txt",
    "21dc285a6edaff200e0207a59ad6c95a097646c6",
    ["ProofError", "require", "Instruction", "direct_target", "CONDITIONAL", "REG64"],
    {"dataclass": dataclasses.dataclass, "re": re})
elfmod, elf_id = selected(ROOT / "inputs/original_elf_support.py.txt",
    "18c7dcabc9fbd29844ea570496ee3b1d55f5159e", ["elf"], {"struct": struct})
original, exit_id = selected(ROOT / "inputs/original_syscall_exit_stack.py.txt",
    "4bd6b995a65e885eb4e35f6afe9570f6731bad13",
    ["CAPTURE_EXPORT", "GPRS", "SAVED", "compact", "EntryCursor", "frame_guards", "capture_entry"],
    {"stack": stack, "require": stack.require})
path = ROOT / "source/check_disk_init_vm_account_syscall_return_bytes.py.in"
candidate_raw = path.read_bytes()
candidate = types.ModuleType("_reviewed_capture_return_candidate")
exec(compile(candidate_raw, str(path), "exec", dont_inherit=True, optimize=0), candidate.__dict__)

outer_raw = (OLD / "original-artifact.zip").read_bytes()
need(identity(outer_raw)["sha256"] ==
     "73011d4f0e8673dfe7a79de18906e282aa2d2608846a1794349b623e43b58a3b",
     "complete saved original old5 artifact differs")
with zipfile.ZipFile(io.BytesIO(outer_raw)) as outer:
    member, = [row for row in outer.infolist() if row.filename.endswith("/original.zip")]
    inner_raw = outer.read(member)
    with zipfile.ZipFile(io.BytesIO(inner_raw)) as inner:
        def get(suffix):
            row, = [r for r in inner.infolist() if r.filename.endswith(suffix)]
            return inner.read(row)
        image_raw = get("/run/inspection/inputs/analysis.elf")
        stdout = get("/run/inspection/objdump.stdout")
        report_raw = get("/run/inspection/report.json")
        report = json.loads(report_raw)
        need(identity(report_raw)["git_blob"] == "6d9a5660f7fa5f8983b72b7d48afd978b928d56f",
             "original inspection report differs")
        need(identity(image_raw) == report["image"] and identity(stdout) == report["stdout"]
             and report["status"] == "PASS" and report["command"]["exit_code"] == 0,
             "complete original image/disassembly bindings required")
        need(report["objdump"]["git_blob"] == "adf9d6cfa9d6d590a505ed5f842327a0b0a90209",
             "original fixed decoder changed")
parsed = elfmod.elf(image_raw)
text = parsed["sections"][".text"]
entry = parsed["symbols"]["native_syscall_capture"]["value"]
base, size = entry - 24, 640
whole_capture = text["data"][base - text["address"]:base - text["address"] + size]
need(hashlib.sha256(whole_capture).hexdigest() == candidate.CAPTURE_TEXT_SHA256,
     "complete original capture release differs")
instructions, cursor, all_count = {}, text["address"], 0
pattern = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$")
for line in stdout.decode("ascii").splitlines():
    match = pattern.match(line)
    if match is None:
        continue
    address, octets = int(match[1], 16), bytes.fromhex(match[2])
    parts = match[3].split("#", 1)[0].strip().split(None, 1)
    offset = address - text["address"]
    need(address == cursor and 0 < len(octets) <= 15 and parts
         and octets == text["data"][offset:offset + len(octets)],
         "full saved disassembly did not cover original bytes contiguously")
    if base <= address < base + size:
        instructions[address] = stack.Instruction(address, octets, parts[0],
                                                  parts[1] if len(parts) == 2 else "")
    cursor += len(octets); all_count += 1
need(cursor == text["address"] + len(text["data"]), "incomplete original whole text")
symbols = {"native_syscall_capture": entry, "syscall_top": 0x500000,
           "syscall_callback": 0x100000}
capture = original.capture_entry(instructions, symbols)
# Both copies below are saved old ET_DYN text, not a new ELF32/ELF64 runtime pair.
images = [parsed, parsed]
native_rows = [{"text_base": base, "text_bytes": size,
                "original_text_sha256": candidate.CAPTURE_TEXT_SHA256,
                "loaded_text_sha256": candidate.CAPTURE_TEXT_SHA256,
                "exports": {"native_syscall_capture": entry}, "relocations": []}]
positive = candidate.bind_capture_return(images, symbols, capture, instructions,
                                         original, native_rows)
need(positive["maximum_debt"] == 168 and positive["remaining_before_IRET"] == 40
     and positive["after_IRET_kernel_frame_debt"] == 0, "wrong saved-capture debt")
controls = []
def rejects(name, **changes):
    values = dict(images=images, symbols=symbols, capture=capture,
                  instructions=instructions, original=original, native_rows=native_rows)
    values.update(changes)
    try:
        candidate.bind_capture_return(**values)
    except (ValueError, KeyError) as error:
        controls.append({"name": name, "rejected": True, "error": str(error)})
    else:
        raise ValueError("mutation accepted: " + name)
def changed_image():
    changed = dict(parsed)
    changed["sections"] = dict(parsed["sections"])
    changed["sections"][".text"] = dict(text)
    raw = bytearray(text["data"]); raw[base - text["address"] + 639] ^= 1
    changed["sections"][".text"]["data"] = bytes(raw)
    return changed

bad = changed_image()
rejects("complete capture byte change in both image copies", images=[bad, bad])
rejects("image copies disagree", images=[parsed, bad])
rejects("wrong export anchor", native_rows=[{**native_rows[0],
        "exports": {"native_syscall_capture": base}}])
rejects("shortened original object", native_rows=[{**native_rows[0], "text_bytes": 639}])
rejects("duplicate capture object", native_rows=native_rows * 2)
rejects("invented relocation", native_rows=[{**native_rows[0], "relocations": [{}]}])
rejects("unaligned syscall top", symbols={**symbols, "syscall_top": symbols["syscall_top"] + 8})
rejects("wrong captured frame extent", capture={**capture, "captured_frame_bytes": 168})
rejects("shifted saved return site", capture={**capture, "callback_return": capture["callback_return"] + 1})
pop_address = next(r["address"] for r in positive["steps"] if r["label"] == "restore_r15")
ins = instructions[pop_address]
rejects("changed saved pop mnemonic", instructions={**instructions, pop_address:
        stack.Instruction(ins.address, ins.raw, "push", ins.operands)})
rejects("omitted original pop", instructions={a: i for a, i in instructions.items() if a != pop_address})
guard_address = positive["guards"][0]["address"]
ins = instructions[guard_address]
rejects("changed guard branch encoding", instructions={**instructions, guard_address:
        stack.Instruction(ins.address, ins.raw[:1] + b"\x03", ins.operation, ins.operands)})
iret_address = positive["iret_address"]
ins = instructions[iret_address]
rejects("wrong IRET operand width", instructions={**instructions, iret_address:
        stack.Instruction(ins.address, b"\xcf", ins.operation, ins.operands)})
need(path.read_bytes() == candidate_raw and len(controls) == 13,
     "source changed or missing mutation controls")
result = {
    "schema": "heptakernel.vm-account-capture-return-saved-data-regression.v1",
    "status": "HISTORICAL_CAPTURE_BYTES_AND13_NEGATIVE_CONTROLS_PASS",
    "source": identity(candidate_raw), "method": identity(Path(__file__).read_bytes()),
    "original_sources": {"Analyzer_selected_definitions": stack_id,
                         "exit_selected_definitions": exit_id, "ELF_parser": elf_id},
    "original_outer_ZIP": identity(outer_raw), "original_inner_ZIP": identity(inner_raw),
    "original_inspection_report": identity(report_raw), "original_image": identity(image_raw),
    "original_complete_objdump_stdout": identity(stdout),
    "complete_original_text_bytes_checked": len(text["data"]),
    "complete_original_instructions_checked": all_count,
    "original_capture_text_bytes": size, "capture_export_offset": 24,
    "capture_result": positive, "negative_controls": controls,
    "context_is_data_test_fixture": True, "test_symbols": symbols,
    "same_old_ET_DYN_text_used_for_two_data_arguments": True,
    "actual_new101_ELF_pair_review": None, "actual_normal_callback_tail_review": None,
    "actual_whole_external_caller_stack_result": None,
    "new_objdump_calls": 0, "new_Analyzer_function_calls": 0,
    "new_compiler_calls": 0, "new_linker_calls": 0, "native_entries": 0, "guest_entries": 0,
    "full_linux_acceptance": "HOLD",
}
out_raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
(OUT / "report.json").write_bytes(out_raw)
need((OUT / "report.json").read_bytes() == out_raw, "saved report readback")
print(json.dumps({"status": result["status"], "report": identity(out_raw),
                  "whole_text_bytes": len(text["data"]), "negative_controls": len(controls),
                  "maximum_postcallback_debt": positive["maximum_debt"],
                  "actual_new101": None}, sort_keys=True))
