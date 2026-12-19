#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join already saved f12 boundary values to retained private frame cells.
This program reads data only. It does not import prior methods, interpret
instructions, evaluate saved arithmetic, or transfer the atomic instruction.
"""
import copy
import hashlib
import json
import os
import stat
import sys
import traceback

BASE = "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01"
ROOT = "/tmp/heptakernel-8180-f12-boundary-join-root-01"
LIMIT = 5 * 1024 * 1024
PINS = {
    "result": (BASE + "/data-01/f12-pre-atomic-proof-result.json", 3831708,
        "42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe", "5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"),
    "execution": (ROOT + "/original-executions.json", 47118,
        "8a2801e2221969b4709717e949d0068de68b68e5b0ae0a2a649893b23c42a5ac", "66c73843a036e3987ce728c925ca4729816c0b82"),
    "checker": (BASE + "/prove-f12-pre-atomic.mjs", 79892,
        "e56039ffd962ab3cf654ea18a4b2914195f598644a43ec663b09a8417035b6b0", "96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2"),
    "observer": (BASE + "/observe-f12-pre-atomic-once.mjs", 24271,
        "5e28470b28a24df2f9fa73af4b737dbb7cef7d2820f55d12a55ef3e6581c2532", "4717903655ee9823e6758738176a8eb7890d6c0d"),
    "source": (BASE + "/inputs/stack-source.hepta", 85613,
        "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5", "d4de068775008199b30699cd89f756220d5b8f6a"),
    "object": (BASE + "/inputs/stack-object.data", 73120,
        "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469", "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"),
    "suffix": (BASE + "/inputs/suffix-decoded-report.json", 780468,
        "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861", "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"),
}
SCOPE = {"saved_data_only": True, "prior_method_calls": 0, "arithmetic_evaluations": 0,
         "machine_instruction_transfers": 0, "atomic_transfers": 0, "target_execution": 0,
         "object_loads": 0, "compiler_calls": 0, "guest_boots": 0, "ref_writes": 0}

class Refusal(ValueError):
    pass

def need(ok, message):
    if not ok:
        raise Refusal(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def triple(record):
    return {k: record[k] for k in ("bytes", "sha256", "git_blob")}

def pin(role):
    p, n, sha, git = PINS[role]
    return {"bytes": n, "sha256": sha, "git_blob": git}

def stable_read(path, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= LIMIT, "bounded regular input")
        pieces, size = [], 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            pieces.append(part)
            size += len(part)
            need(size <= LIMIT, "whole byte limit")
        b = os.fstat(fd)
        keys = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(a, k) == getattr(b, k) for k in keys), "stable whole read")
    finally:
        os.close(fd)
    raw = b"".join(pieces)
    need(len(raw) == a.st_size, "complete input")
    got = identity(raw)
    need(expected is None or got == expected, "fixed whole identity")
    return raw, got

def unique(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, "unique JSON keys")
        result[k] = v
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_int=int,
                      parse_constant=lambda v: (_ for _ in ()).throw(Refusal("nonfinite JSON")))

def one(rows, predicate, message):
    selected = [x for x in rows if predicate(x)]
    need(len(selected) == 1, message)
    return selected[0]

def ptr(offset):
    return {"k": "ptr", "region": "frame", "offset": offset}

def overlap(write, low, high):
    address = write["address"]
    if address["region"] != "frame":
        return False
    need(type(write["width"]) is int and write["width"] > 0 and write["width"] % 8 == 0,
         "whole memory access width")
    return address["offset"] < high and low < address["offset"] + write["width"] // 8

def substitute_saved(value, bindings):
    """Rename a saved expression tree; no arithmetic simplification or evaluation."""
    if isinstance(value, dict):
        if value.get("k") == "var" and value["name"] in bindings:
            return copy.deepcopy(bindings[value["name"]])
        return {k: substitute_saved(v, bindings) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute_saved(v, bindings) for v in value]
    return value

def local_boundary(block):
    p = one(block["machine_paths"], lambda p: p["kind"] == "atomic_boundary",
            "one saved local atomic-boundary path")
    need(block["machine_paths"].index(p) == 3 and len(p["trace"]) == 40, "fixed saved local path")
    traces = p["trace"]
    need(len({t["offset"] for t in traces}) == 40, "no duplicate local trace offset")
    by_at = {t["offset"]: t for t in traces}
    boundary = by_at[24882]
    need(traces[-1] == boundary and boundary["end"] == 24887, "terminal preinstruction record")
    marker = boundary["atomic_preinstruction_boundary"]
    need(marker["argument_registers"] == ["rdx", "rax", "rcx"]
         and marker["LOCK_instruction_transferred"] is False
         and marker["target_memory_read_or_written"] is False, "untransferred atomic boundary")
    args = marker["argument_values"]
    need(p["args"] == args and len(args) == 3, "saved path and terminal agree")
    expected_write = one(by_at[24823]["memory_writes"],
                         lambda w: w["address"] == ptr(-1552), "expected cell written at 24823")
    expected_read = one(by_at[24868]["memory_reads"],
                        lambda r: r["address"] == ptr(-1552), "expected cell read at 24868")
    rax = one(by_at[24868]["register_writes"], lambda w: w["register"] == "rax", "actual RAX definition")
    need(expected_write["width"] == expected_read["width"] == rax["operand_width"] == 64,
         "whole expected qword retained")
    need(expected_write["value"] == expected_read["value"] == rax["value"] == args[1],
         "saved expected cell and boundary RAX are the same expression")
    for t in traces:
        for w in t["memory_writes"]:
            need(w["address"]["region"] == "frame", "only local private writes before atomic cut")
            need(all(not overlap(w, x, x + 8) for x in (-8, 0, 8)),
                 "saved output and both control cells not overwritten")
            if t["offset"] > 24823:
                need(not overlap(w, -1552, -1544), "expected cell not overwritten after definition")
        need(not any(w["register"] in ("rbp", "rsp") for w in t["register_writes"]),
             "local boundary path does not change frame registers")
        if t["offset"] > 24868:
            need(not any(w["register"] == "rax" for w in t["register_writes"]),
                 "RAX retains expected value until cut")
    need(boundary["memory_reads"] == boundary["memory_writes"] == boundary["register_writes"] == [],
         "LOCK has no transferred effect")
    for at, reg, cell, arg in ((24854, "rdx", -1376, 0), (24875, "rcx", -1568, 2)):
        read = one(by_at[at]["memory_reads"], lambda r: r["address"] == ptr(cell), "actual argument cell")
        defined = one(by_at[at]["register_writes"], lambda r: r["register"] == reg, "actual argument register")
        need(read["width"] == defined["operand_width"] == 64
             and read["value"] == defined["value"] == args[arg], "actual argument reload and boundary agree")
    match = one(block["all_matches"], lambda x: x["kind"] == "atomic_boundary", "one saved source/machine match")
    need(match["machine_path"] == 3 and match["source_path"] == 2
         and match["all_assignment_values_equal"] is True
         and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True, "saved matched local relation")
    return p, expected_write["value"]

def run(raw):
    proof, original, suffix = parse(raw["result"]), parse(raw["execution"]), parse(raw["suffix"])
    need(original["status"] == "ONE_NEW_PURE_DATA_OBSERVATION_COMPLETED"
         and original["new_author_observations"] == 1, "one actual original proof")
    need(original["original_initial"]["chunk_id"] == "21b5c0"
         and original["original_initial"]["session_id"] == original["session"] == 34689
         and original["original_terminal"]["chunk_id"] == "5e3dbb"
         and original["original_terminal"]["exit_code"] == 0, "original initial/session/terminal")
    need(original["successful_original_exit"] is True and original["failure_json_absent_after_terminal"] is True,
         "actual successful original process and no failure marker")
    for role in ("checker", "observer", "result"):
        need(triple(original[role]) == pin(role), "original method/result binding")
    for role in ("stdout", "stderr"):
        need(identity(original[role]["complete_text"].encode()) == triple(original[role]), "complete original stream")
    need(original["stderr"]["complete_text"] == "", "original complete stderr is empty")
    terminal = parse(original["stdout"]["complete_text"])
    need(terminal["output"] == pin("result") and terminal["atomic_transferred"] is False
         and terminal["complete_postreads_equal"] is True, "complete stdout result binding")
    need(proof["status"] == terminal["status"] == "CONDITIONAL_FIXED_F12_PRE_ATOMIC_REFINEMENT_PASS",
         "saved proof success scope")
    for role, saved in (("checker", "checker"), ("observer", "self"), ("source", "source"),
                        ("object", "object"), ("suffix", "suffix")):
        need(triple(proof["observer"]["inputs"][saved]) == pin(role), "proof input binding")
    need(len(proof["observer"]["inputs"]) == len(original["fixed_input_postreads"]) == 22
         and all(v["complete_postread_equal"] is True for v in proof["observer"]["inputs"].values())
         and all(v["complete_postread_equal"] is True for v in original["fixed_input_postreads"]),
         "complete original 22 postreads")
    source = raw["checker"].decode()
    invariant = """function liveBlockInvariant(s,fun){
  const w=WITNESS[fun.name];
  need(!s.left&&!s.returned&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"live block frame registers preserved");
  need(eqx(s.mem["frame:-8"],ptr("output",0))&&eqx(s.mem["frame:0"],ptr("caller_bp",0))&&eqx(s.mem["frame:8"],ptr("return_ip",0)),"live block output and saved-control cells preserved");
  need(s.writes.every(x=>x.address.region!=="output"),"no result write before a return path");
}"""
    need(source.count(invariant) == 1
         and 'if(control.kind!=="ret")liveBlockInvariant(s,fun);' in source,
         "exact already-reviewed proof retains live control invariant at atomic cut")
    need(proof["complete_activation_memory"]["covered_span"] == [-4432, 16]
         and proof["layout"]["frame_bytes"] == 2224, "same complete activation")
    need(proof["callee_contract"]["preserved_registers"] == ["rbp", "rsp"]
         and proof["callee_contract"]["footprint"]["only_parent_cell_written_by_helper"] == [-1712, -1704],
         "saved helper interface preserves required private cells and frame registers")
    layout = one(proof["layout"]["ranges"], lambda r: r.get("name") == "afterword", "expected source slot")
    need(layout == {"kind": "value", "name": "afterword", "low": -1552, "high": -1544, "type": "u64"},
         "complete saved declaration-derived expected cell")
    block = one(proof["blocks"], lambda b: b["name"] == "compensate", "one compensate block")
    path, local_expected = local_boundary(block)
    decoded = {r["text_offset"]: r for r in suffix["instructions"]}
    raw_bindings = []
    for t in path["trace"]:
        row = decoded[t["offset"]]
        need(row["next_offset"] == t["end"]
             and raw["object"][64 + t["offset"]:64 + t["end"]].hex() == row["raw_hex"],
             "complete saved trace row joined to whole fixed object bytes")
        raw_bindings.append({"offset": t["offset"], "end": t["end"], "raw_hex": row["raw_hex"]})
    routes = [p for p in proof["entry_relation"]["entry_to_terminal_paths"] if p["kind"] == "atomic_boundary"]
    need(len(routes) == 2 and {p["algebra"]["source_path"] for p in routes} == {"empty", "claim"},
         "exact two saved global entry-to-boundary routes")
    joined = []
    for route in routes:
        need(route["offset"] == 24882 and route["atomic_operations_transferred"] == 0
             and route["target_memory_accessed"] is False and route["source_and_machine_equal"] is True,
             "saved global path stops before atomic event")
        last = route["relations"][-1]
        need(last["block"] == "compensate" and last["source_path"] == 2 and last["machine_path"] == 3,
             "global relation refers to checked local path")
        declared = one(last["instantiated_assignments"], lambda a: a["name"] == "afterword",
                       "one instantiated expected assignment")
        expected = substitute_saved(local_expected, last["parameter_bindings"])
        need(declared["offset"] == -1552 and declared["value"] == expected
             and expected == route["source_arguments"][1] == route["machine_argument_registers"]["RAX"]
             == route["algebra"]["expected"], "global expected private cell equals source and machine expected")
        args = [substitute_saved(x, last["parameter_bindings"]) for x in path["args"]]
        need(args == route["source_arguments"]
             == [route["machine_argument_registers"][reg] for reg in ("RDX", "RAX", "RCX")],
             "all three saved arguments commute with recorded parameter substitutions")
        joined.append({"route": route["route"], "kind": route["algebra"]["source_path"],
                       "condition": route["condition"], "source_arguments": args,
                       "expected_cell": {"region": "frame", "offset": -1552, "bytes": 8, "value": expected},
                       "source_assignment": declared, "complete_saved_relation_indices": last,
                       "expected_cell_equals_RAX_before_LOCK": True})
    controls = []
    for label in ("wrong_expected_read", "overwritten_expected_cell", "overwritten_output_pointer"):
        mutated = copy.deepcopy(block)
        p = next(x for x in mutated["machine_paths"] if x["kind"] == "atomic_boundary")
        tr = {t["offset"]: t for t in p["trace"]}
        if label == "wrong_expected_read":
            tr[24868]["memory_reads"][0]["value"] = copy.deepcopy(p["args"][2])
        else:
            off = -1552 if label == "overwritten_expected_cell" else -8
            tr[24875]["memory_writes"].append({"address": ptr(off), "width": 64, "value": p["args"][2]})
        try:
            local_boundary(mutated)
        except Refusal as error:
            controls.append({"name": label, "result": "REJECT", "reason": str(error)})
        else:
            raise Refusal("boundary mutation unexpectedly accepted")
    need(len(controls) == 3, "three concrete saved-state mismatch controls")
    return {"schema": "heptakernel.f12-saved-boundary-frame-join.v1",
            "status": "SAVED_PRE_ATOMIC_EXPECTED_CELL_AND_CONTROL_INTERFACE_JOIN_PASS",
            "inputs": {k: pin(k) for k in PINS}, "original_terminal": original["original_terminal"],
            "complete_original_streams": {"stdout": original["stdout"], "stderr": original["stderr"]},
            "boundary_offset": 24882, "LOCK_transferred": False, "raw_trace_bindings": raw_bindings,
            "local_expected_cell": {"offset": -1552, "bytes": 8, "value": local_expected,
                                    "defining_store": 24823, "RAX_reload": 24868,
                                    "no_later_saved_write_before_cut": True},
            "routes": joined, "retained_control_interface": {
                "RBP": "P", "RSP": "P-2224", "frame[-8]": "saved output pointer",
                "frame[0]": "saved caller BP", "frame[8]": "original incoming return PC",
                "basis": "The exact reviewed successful preproof enforces liveBlockInvariant at every local exit, including the atomic preinstruction cut. This join does not reexecute that proof.",
                "complete_activation": [-4432, 16], "private_mapping_and_ownership_are_premises": True},
            "complete_preproof_preconditions_retained": proof["preconditions"],
            "additional_primitive_bridge_required": [
                "Normal fixed LOCK completion must preserve the private frame/control cells by physical nonaliasing.",
                "Normal primitive result supplies RAX=q at 24887; this join does not transfer LOCK or qualify target memory.",
                "A separate post-CAS tail relation and normal fence/epilogue premises remain necessary.",
                "All stronger preproof interference and ownership premises remain retained during composition."],
            "negative_controls": controls, "scope": SCOPE}

def new_file(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    need(len(raw) <= LIMIT, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            n = os.write(fd, raw[pos:])
            need(n > 0, "output progress")
            pos += n
        os.fsync(fd)
    finally:
        os.close(fd)
    need(stable_read(path)[0] == raw, "complete output readback")
    return identity(raw)

def main():
    need(sys.platform == "linux" and sys.implementation.name == "cpython"
         and sys.flags.isolated == sys.flags.ignore_environment == sys.flags.no_site
         == sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0,
         "CPython -I -S -B without optimization")
    output = ROOT + "/data-01"
    os.mkdir(output, 0o700)
    try:
        own, own_id = stable_read(os.path.abspath(__file__))
        raw = {role: stable_read(spec[0], pin(role))[0] for role, spec in PINS.items()}
        report = run(raw)
        for role, spec in PINS.items():
            need(stable_read(spec[0], pin(role))[0] == raw[role], "whole fixed input postread")
        need(stable_read(os.path.abspath(__file__))[0] == own, "whole source postread")
        report["method"] = own_id
        report["complete_input_and_method_postreads_equal"] = True
        result = new_file(output + "/boundary-frame-join.json", report)
        print(json.dumps({"status": report["status"], "result": result, "routes": 2,
                          "local_trace_records": 40, "negative_controls": 3,
                          "complete_postreads_equal": True, "scope": SCOPE}, sort_keys=True))
    except BaseException as error:
        try:
            new_file(output + "/failure.json", {"status": "FAIL", "error": str(error),
                     "type": type(error).__name__, "traceback": traceback.format_exc(), "scope": SCOPE})
        except BaseException:
            sys.stderr.write("failure retention unavailable\n")
        raise

if __name__ == "__main__":
    main()
