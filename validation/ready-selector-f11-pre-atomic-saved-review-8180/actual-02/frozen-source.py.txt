#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""New saved-data review of one fixed f11 pre-atomic proof.
Input source is data. This file never imports or invokes an author module,
decoder, proof engine, compiler, object, target, or archive member.
The result is a structural evidence/trace join, not a second semantic engine.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import sys
import time
import traceback
from decimal import Decimal

FIXED = json.loads(r'''{
  "observer": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/observe-f11-pre-atomic.mjs",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335"
  },
  "baseline": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  "disassembly": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "stack": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-delta-report.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode_ready_f11.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "decoder_stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder_launch": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
  },
  "proof": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/data-01/f11-pre-atomic-proof-result.json",
    "bytes": 3625689,
    "sha256": "9d42000d22bed4373a7e809fa532bb8c16dee02e5c9374f7b453b7c6395b9a6b",
    "git_blob": "f6cceff6c0b0b3e297f76bd9ae3822159711224e"
  },
  "original": {
    "path": "/tmp/heptakernel-8180-f11-saved-review-k-01/inputs/proof-original.json",
    "bytes": 27552,
    "sha256": "cfcf47e4f4df16359520c551a57566af07ed0ffc6a1c590f0566b6e8f6669937",
    "git_blob": "080627bf5be6805b490a1a72c47d03c50933f48d"
  },
  "recipe": {
    "path": "/tmp/heptakernel-8180-f11-saved-review-k-01/inputs/proof-recipe.json",
    "bytes": 6439,
    "sha256": "1d9475297b6455c4c36de34326aca468fafb9586bcf5c292bc9553b0c6a3d4c3",
    "git_blob": "bdb01835a3820caac8ae4884da12adb243fbac22"
  },
  "stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/proof-01.stdout",
    "bytes": 486,
    "sha256": "eaef0aacdf9eb59811c125846fd573dd969672ebcff8b2d2e564db94b9f9c055",
    "git_blob": "f3085ed854160672a846a996422d63615ab6eb55"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/proof-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  }
}''')
BASE = Path("/tmp/heptakernel-8180-f11-saved-review-k-01")
OUTPUT = BASE / "data-02"
MAX_INPUT = 4 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024
FUNC = {"bytes": 2657, "sha256": "e8cb5fddaf3fdf816d36e7bcbd86e8aba6b782443b133f4fb1d54e193309a808",
        "git_blob": "8bba145527f2972924150e4f396132d20e67c4b9"}
TEXT = {"bytes": 72470, "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a",
        "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be"}
FRAGMENT = {"bytes": 1919, "sha256": "23bd392902baed5b883f7a2aa84a5eceaaedfaf07efda19ec08ea581d430c8ae",
            "git_blob": "718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0"}
BLOCKS = {"start": (18175, 18869), "decode": (18869, 19524),
          "compensate": (19524, 19816), "invalid": (19922, 19962)}
STATUS = "SAVED_F11_PRE_ATOMIC_INDEPENDENT_DATA_JOIN_PASS"

class Refusal(Exception):
    pass

def need(ok, reason):
    if not ok:
        raise Refusal(reason)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def tri(row):
    need(isinstance(row, dict), "identity is an object")
    out = {k: row[k] for k in ("bytes", "sha256", "git_blob")}
    need(type(out["bytes"]) is int and out["bytes"] >= 0, "identity exact byte count")
    need(re.fullmatch(r"[0-9a-f]{64}", out["sha256"]) is not None, "identity SHA256")
    need(re.fullmatch(r"[0-9a-f]{40}", out["git_blob"]) is not None, "identity Git")
    return out

def duplicate_free(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, "duplicate JSON key: " + k)
        out[k] = v
    return out

def integer(token):
    need(len(token) <= 256, "bounded exact integer token")
    return int(token)

def parse(raw, metadata=False):
    need(type(raw) is bytes and len(raw) <= MAX_INPUT, "bounded JSON raw bytes")
    def fractional(token):
        need(metadata and len(token) <= 128, "fractional token outside execution metadata")
        value = Decimal(token)
        need(value.is_finite(), "finite metadata decimal")
        return value
    def nonfinite(token):
        raise Refusal("nonfinite JSON token " + token)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=duplicate_free,
                      parse_int=integer, parse_float=fractional, parse_constant=nonfinite)

def dump(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")

def data_id(value):
    return identity(dump(value))

def stat_data(s):
    return {"dev": str(s.st_dev), "ino": str(s.st_ino), "size": str(s.st_size),
            "mode": str(s.st_mode), "mtime_ns": str(s.st_mtime_ns), "ctime_ns": str(s.st_ctime_ns)}

def plain_parents(path):
    need(path.is_absolute() and ".." not in path.parts, "absolute fixed path")
    for parent in reversed(path.parents):
        s = parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode), "non-symlink ancestry")

def read_whole(path, expected):
    path = Path(path)
    plain_parents(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600, "0600 regular input")
    need(before.st_size == expected["bytes"] <= MAX_INPUT, "fixed bounded whole input size")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_data(opened) == stat_data(before), "open/lstat same input")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(65536, expected["bytes"] + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            need(total <= expected["bytes"], "input did not grow")
        raw = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    need(stat_data(before) == stat_data(after) == stat_data(path.lstat()), "stable complete input read")
    need(identity(raw) == tri(expected), "complete input identity: " + path.name)
    return raw, {"path": str(path), **identity(raw), "stat": stat_data(after)}

def write_new(path, raw):
    need(len(raw) <= MAX_REPORT, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            n = os.write(fd, raw[pos:])
            need(n > 0, "output write makes progress")
            pos += n
        os.fsync(fd)
    finally:
        os.close(fd)
    current, _ = read_whole(path, identity(raw))
    need(current == raw, "complete output readback")
    return identity(raw)

def ptr(region, offset=0):
    return {"k": "ptr", "region": region, "offset": offset}

def var(name, bits=64):
    return {"k": "var", "name": name, "b": bits}

def eq_const(value, n):
    return value == {"k": "const", "v": str(n), "b": n.bit_length()}

def edge_pairs(rows):
    need(isinstance(rows, list), "edge list")
    result = []
    for row in rows:
        need(type(row["from"]) is int and (type(row["to"]) is int or row["to"] in ("return", "#UD", "pre_LOCK_boundary")), "edge exact integer/terminal")
        result.append((row["from"], row["to"]))
    need(len(result) == len(set(result)), "unique edge pair list")
    return set(result)

def decoder_edge_pairs(rows):
    """Normalize only the three frozen decoder RET endpoint spellings."""
    need(isinstance(rows, list), "decoder edge list")
    mapped, returns = [], set()
    for row in rows:
        need(type(row["from"]) is int, "decoder edge origin exact integer")
        need(row["to"] != "return", "decoder must retain its original RET spelling")
        if row["to"] == "return_to_caller":
            need(set(row) == {"from","to","kind","coverage","target_decoded_here","return_address_and_CET_validity_proved"},
                 "complete frozen decoder RET record fields")
            need(row["from"] in (19921,19961,20001) and row["from"] not in returns
                 and row["kind"] == "return" and row["coverage"] == "architectural_return_boundary"
                 and row["target_decoded_here"] is False
                 and row["return_address_and_CET_validity_proved"] is False,
                 "exact original RET boundary and retained normal-return/CET limitations")
            returns.add(row["from"])
            mapped.append({**row,"to":"return"})
        else:
            mapped.append(row)
    need(returns == {19921,19961,20001}, "all three original decoder RET records")
    return edge_pairs(mapped)

def original_binding(raw, proof, decoder):
    ex, recipe = parse(raw["original"], True), parse(raw["recipe"], True)
    need(ex["schema"] == "heptakernel.ready-f11-pre-atomic-original-execution.v1"
         and ex["status"] == "UNIQUE_FIRST_DATA_PROOF_ORIGINAL_EXIT_ZERO", "original schema/status")
    for role in ("checker", "observer", "recipe"):
        need(tri(ex[role]) == tri(FIXED[role]), "original whole " + role)
    need(ex["invocation"] == recipe["invocation"], "exact original frozen launch")
    terminal = ex["original_terminal"]
    need(terminal["chunk_id"] == "95fb61" and type(terminal["exit_code"]) is int and terminal["exit_code"] == 0
         and terminal["output"] == "", "unique original external terminal")
    need(ex["original_initial"] == terminal and ex["initial_and_terminal_same_tool_return"] is True
         and ex["session"] is None and ex["unique_new_f11_proof_invocations"] == 1, "single synchronous original call")
    for role in ("stdout", "stderr"):
        need(tri(ex[role]) == tri(FIXED[role]) and ex[role]["text"].encode("utf-8") == raw[role], "complete original stream " + role)
    need(raw["stderr"] == b"" and ex["failure_marker_absent_after_terminal"] is True
         and ex["complete_postreads_equal"] is True, "original terminal/custody success")
    need(tri(ex["report"]) == tri(FIXED["proof"]), "complete original proof result")
    summary = parse(raw["stdout"])
    need(summary["status"] == proof["status"] == "CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS"
         and tri(summary["output"]) == tri(FIXED["proof"]), "original stdout/result")
    for key, value in {"full_instructions":334, "selected_records":307, "transferred_instructions":306,
                       "transferred_bytes":1768, "atomic_boundary_offset":19811, "HIA_blocks":4,
                       "CFG_edges":316, "negative_controls":3, "target_execution":0}.items():
        need(type(summary[key]) is int and summary[key] == value, "original stdout integer " + key)
    need(summary["atomic_transferred"] is False and summary["complete_postreads_equal"] is True, "original stdout cut")
    roles = set(FIXED) - {"proof", "original", "recipe", "stdout", "stderr"}
    old, receipts = ex["complete_input_and_self_receipts"], proof["observer"]["inputs"]
    need(set(old) == set(receipts) == ((roles - {"observer"}) | {"self"}), "exact thirteen original roles")
    for oldrole, item in receipts.items():
        role = "observer" if oldrole == "self" else oldrole
        need(item == old[oldrole] and tri(item) == tri(FIXED[role])
             and item["path"] == FIXED[role]["path"] and item["complete_postread_equal"] is True,
             "complete original receipt and postread: " + role)
    need(ex["prepared_input_file_count"] == 13, "original thirteen receipts")
    observer = proof["observer"]
    need(observer["schema"] == "heptakernel.ready-f11-pre-atomic-proof-observation.v1", "observer schema")
    for key in ("all_whole_inputs_and_used_instruction_bytes_bound", "complete_raw_graph_partition_bound",
                "selected_decoded_edges_match_preinstruction_cut", "complete_postreads_equal",
                "requires_successful_original_process_terminal", "complete_prior_stdout_and_stderr_bound"):
        need(observer[key] is True, "original observer relation " + key)
    need(observer["full_raw_CFG_edge_count"] == 344, "original full graph count")
    need(tri(observer["text_identity"]) == TEXT and tri(observer["complete_function_identity"]) == FRAGMENT
         and tri(observer["complete_source_function_identity"]) == FUNC, "whole source/text binding")
    dex = parse(raw["decoder_execution"], True)
    need(dex["original_terminal"]["chunk_id"] == "2198e4" and dex["original_terminal"]["exit_code"] == 0
         and dex["original_terminal"]["output"] == "" and dex["successful_original_exit"] is True
         and dex["failure_marker_absent_after_terminal"] is True and dex["new_decoder_invocations"] == 1,
         "prior original decoder external completion")
    need(tri(dex["source"]) == tri(FIXED["decoder_source"]) and tri(dex["report"]) == tri(FIXED["decoder"])
         and dex["frozen_launch_git_blob"] == FIXED["decoder_launch"]["git_blob"], "prior whole producer binding")
    dlaunch = parse(raw["decoder_launch"], True)
    need(dex["launch"]["cmd"] == dlaunch["command"], "complete prior launch command")
    for role in ("stdout", "stderr"):
        need(tri(dex[role]) == tri(FIXED["decoder_" + role])
             and dex[role]["text"].encode() == raw["decoder_" + role], "prior complete stream " + role)
    ds = parse(raw["decoder_stdout"])
    need(raw["decoder_stderr"] == b"" and tri(ds["report"]) == tri(FIXED["decoder"])
         and ds["status"] == decoder["status"] and ds["postreads_equal"] is True, "prior decoder stdout/result")
    chain = observer["original_record"]["decoder"]
    need(chain["chunk_id"] == "2198e4" and chain["exit_code"] == 0, "observer decoder terminal")
    for field, role in (("record","decoder_execution"),("source","decoder_source"),("result","decoder"),("frozen_launch","decoder_launch")):
        need(tri(chain[field]) == tri(FIXED[role]), "observer prior chain " + field)
    return {"original_chunk": "95fb61", "prior_decoder_chunk": "2198e4", "complete_original_roles": 13,
            "complete_original_streams_bound": True, "current_reads_do_not_recreate_producer": True}

def source_join(raw, proof):
    module = raw["source"].decode("ascii")
    definitions = list(re.finditer(r"^fn (f[0-9]+)\([^\n]*\n.*?^end\n", module, re.M | re.S))
    need(len(definitions) == 32 and len({m.group(1) for m in definitions}) == 32, "whole source unique functions")
    matched = [m for m in definitions if m.group(1) == "f11"]
    need(len(matched) == 1, "one complete source f11")
    m = matched[0]
    fn = m.group(0)
    need(m.start() == 22640 and identity(fn.encode("ascii")) == FUNC, "complete source f11 bytes and offset")
    need(fn.splitlines()[0] == "fn f11(slot:u64,before:u64,count:u64,depart:u64,chosen:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)", "fixed public declaration")
    blocks, slots, active = {}, [], None
    for line in fn.splitlines()[1:-1]:
        label = re.fullmatch(r"block ([a-z_]+)\(([^)]*)\)", line)
        if label:
            name, text = label.groups()
            need(name not in blocks, "unique source block")
            params = [] if not text else [item.split(":") for item in text.split(",")]
            need(all(len(p) == 2 and p[1] in ("u64","bool","u32") for p in params), "typed source block parameters")
            blocks[name] = {"parameters": [{"name":n,"type":t} for n,t in params], "operations": [], "terminator": None}
            for n,t in params:
                slots.append({"name":n,"type":t,"low":-32-16*len(slots)})
            active = blocks[name]
            continue
        need(active is not None, "source body within block")
        assignment = re.fullmatch(r"  ([A-Za-z_]\w*):(u64|u32|bool) = ([\w.]+)\(([^)]*)\)(?: (.*))?", line)
        ignored = re.fullmatch(r"  _ = ([\w.]+)\(([^)]*)\)", line)
        if assignment:
            n,t,op,args,attrs = assignment.groups()
            slots.append({"name":n,"type":t,"low":-32-16*len(slots)})
            active["operations"].append({"name":n,"type":t,"op":op,"args":[] if not args else args.split(","),"attributes":attrs,"raw":line})
        elif ignored:
            op,args = ignored.groups()
            active["operations"].append({"name":None,"type":None,"op":op,"args":[] if not args else args.split(","),"attributes":None,"raw":line})
        else:
            branch = re.fullmatch(r"  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)", line)
            ret = re.fullmatch(r"  ret\((\w+)\)", line)
            need(active["terminator"] is None and (branch or ret), "complete source statement/terminator inventory")
            if ret:
                active["terminator"] = {"kind":"ret","value":ret.group(1)}
            else:
                value, yes, ya, no, na = branch.groups()
                active["terminator"] = {"kind":"branch","value":value,
                    "yes":{"target":yes,"args":[] if not ya else ya.split(",")},
                    "no":{"target":no,"args":[] if not na else na.split(",")}}
    need(list(blocks) == ["start","decode","compensate","success","invalid","stale"]
         and len(slots) == 70 and len({v["name"] for v in slots}) == 70, "all six blocks and seventy source SSA slots")
    slotmap = {v["name"]:v for v in slots}
    need([slotmap[n]["low"] for n in ("addr","afterword","rollbackword")] == [-816,-1040,-1056], "source-derived boundary slots")
    layout = proof["layout"]
    expected_values = [{"kind":"value",**v,"high":v["low"]+8} for v in slots]
    need(layout["frame_bytes"] == 1712 and layout["ranges"][:70] == expected_values, "every source SSA slot agrees with saved layout")
    expected_extra = [{"kind":"saved_output","low":-8,"high":0}]
    expected_extra += [{"kind":"scratch","low":-1712+16*i,"high":-1704+16*i} for i in range(5)]
    need(layout["ranges"][70:] == expected_extra and layout["saved_BP"] == {"low":0,"high":8}
         and layout["return_address"] == {"low":8,"high":16}, "complete frame/control layout")
    allranges = layout["ranges"] + [dict(kind="saved_BP",low=0,high=8),dict(kind="RET",low=8,high=16)]
    for i,a in enumerate(allranges):
        need(-1712 <= a["low"] < a["high"] <= 16 and a["high"]-a["low"] == 8 and a["low"]%8 == 0, "bounded qword cell")
        for b in allranges[:i]:
            need(a["high"] <= b["low"] or b["high"] <= a["low"], "distinct named cells are disjoint")
    need(layout["unnamed_gap"] == {"low":-16,"high":-8,"used_as_a_source_value":False}, "unnamed gap remains unmodeled")
    need([b["name"] for b in proof["blocks"]] == list(BLOCKS), "four saved selected source blocks")
    selected_ops = {}
    for b in proof["blocks"]:
        original = blocks[b["name"]]
        ops = original["operations"]
        term = original["terminator"]
        if b["name"] == "compensate":
            need(len(ops) == 13 and ops[11]["op"] == "x86.atomic.cmpxchg64"
                 and ops[11]["args"] == ["addr","afterword","rollbackword"], "sole exact source LOCK cut")
            ops = ops[:11]
            term = {"kind":"atomic_boundary","operation":"x86.atomic.cmpxchg64","args":["addr","afterword","rollbackword"]}
        need(len(b["source_operations"]) == len(ops), "complete selected source operations")
        for saved, actual in zip(b["source_operations"],ops):
            for key in ("name","type","op","args","attributes","raw"):
                need(saved[key] == actual[key], "literal source operation " + b["name"] + "." + str(actual["name"]))
            need(saved["attrs"] == actual["attributes"], "retained attribute bytes")
            if actual["op"] == "const":
                literal = parse(actual["attributes"].encode("ascii"))
                need(type(literal["value"]) is int and 0 <= literal["value"] < 1<<64
                     and saved["value"] == str(literal["value"]), "exact constant integer")
        need(b["source_terminator"] == term, "literal source terminator or explicit cut")
        need(b["typed_parameters"] == [{"name":v["name"],"type":v["type"],"slot":slotmap[v["name"]]["low"]} for v in original["parameters"]], "complete typed block parameters")
        selected_ops[b["name"]] = ops
    allops = [op for b in blocks.values() for op in b["operations"]]
    need(sum(op["op"].endswith(".checked") for op in allops) == 6 and
         sum(op["op"] == "x86.atomic.cmpxchg64" for op in allops) == 1 and
         sum(op["op"] == "x86.fence.mfence" for op in allops) == 1 and
         all(op["op"] != "call" for op in allops), "source six shifts, one atomic, one fence, no call")
    source = raw["checker"].decode("ascii")
    match = re.search(r"^const PRECONDITIONS=(\[.*?\]);$", source, re.M | re.S)
    need(match is not None and parse(match.group(1).encode("ascii")) == proof["preconditions"]
         and len(proof["preconditions"]) == 11, "all eleven original preconditions retained verbatim")
    return blocks, slotmap, {"whole_source":tri(FIXED["source"]),"function":FUNC,"function_byte_offset":22640,
            "source_blocks":6,"selected_blocks":4,"SSA_slots":70,"slot_table":slots,
            "selected_source_operation_count":sum(len(x) for x in selected_ops.values()),
            "original_preconditions":proof["preconditions"],"unnamed_padding_initialized":False}

def selected(at):
    return 18083 <= at < 19816 or 19922 <= at < 19962

def raw_successors(row):
    at, end = row["text_offset"], row["next_offset"]
    raw = bytes.fromhex(row["raw_hex"])
    mnemonic, control = row["mnemonic"], row["control"]
    need(control["call_fallthrough_requires_normal_return"] is False, "no f11 CALL edge")
    if raw == b"\xc3":
        need(mnemonic == "ret" and control["kind"] == "return"
             and control["fallthrough"] is None and control["target"] is None, "raw RET control")
        return ["return"]
    if raw == b"\x0f\x0b":
        need(mnemonic == "ud2" and control["kind"] == "trap"
             and control["trap"] == "#UD" and control["fallthrough"] is None, "raw UD2 control")
        return ["#UD"]
    if raw[:1] == b"\xe9":
        need(len(raw) == 5 and mnemonic == "jmp", "raw relative JMP")
        target = end + int.from_bytes(raw[1:], "little", signed=True)
        need(control["kind"] == "direct_jump" and control["target"] == target and control["fallthrough"] is None, "raw JMP target")
        return [target]
    if raw[:2] in (b"\x0f\x84",b"\x0f\x82"):
        need(len(raw) == 6, "raw near conditional length")
        code, disp = raw[1], raw[2:]
        need(mnemonic == ("je" if code == 0x84 else "jb"), "raw near conditional kind")
    elif raw[:1] in (b"\x74",b"\x72"):
        need(len(raw) == 2, "raw short conditional length")
        code, disp = raw[0], raw[1:]
        need(mnemonic == ("je" if code == 0x74 else "jb"), "raw short conditional kind")
    else:
        need(mnemonic in ("push","mov","movabs","movzbl","lea","sub","add","and","or","xor","cmp",
                         "test","sete","setne","setb","setbe","shl","shr","leave","cmpxchg","mfence"),
             "fixed non-control opcode family only")
        need(control["kind"] == "fallthrough" and control["fallthrough"] == end
             and control["target"] is None and control["trap"] is None, "normal completion fallthrough")
        return [end]
    target = end + int.from_bytes(disp,"little",signed=True)
    need(control["kind"] == "conditional_branch" and control["target"] == target
         and control["fallthrough"] == end, "raw relative conditional targets")
    return [target,end]

def raw_graph_join(raw, proof, decoder):
    whole = raw["object"]
    need(whole[:7] == b"\x7fELF\x02\x01\x01" and len(whole) == 73120, "fixed ELF64 little endian data framing")
    text = whole[64:64+72470]
    need(identity(text) == TEXT and identity(text[18083:20002]) == FRAGMENT, "whole .text and complete f11 fragment")
    need(decoder["schema"] == "heptakernel.ready-selector-f11-full-data-decode.v1"
         and decoder["status"] == "FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"
         and decoder["complete_postreads_equal"] is True, "original decoder result status")
    need(tri(decoder["inputs"]["object"]) == tri(FIXED["object"])
         and tri(decoder["inputs"]["source"]) == tri(FIXED["source"])
         and tri(decoder["method"]) == tri(FIXED["decoder_source"]), "decoder input and method identities")
    need(tri(decoder["text_section"]) == TEXT and decoder["text_section"]["file_offset"] == 64, "fixed data text interval")
    rows = decoder["instructions"]
    need(len(rows) == decoder["instruction_count"] == 334, "complete 334 saved raw rows")
    index, successors, edges, at = {}, {}, set(), 18083
    for row in rows:
        n = row["size"]
        need(type(n) is int and 1 <= n <= 15 and row["text_offset"] == at
             and row["next_offset"] == at+n and row["function"] == "f11", "continuous raw row framing")
        need(re.fullmatch(r"(?:[0-9a-f]{2})+",row["raw_hex"]) is not None
             and len(row["raw_hex"]) == 2*n and bytes.fromhex(row["raw_hex"]) == text[at:at+n], "each complete raw instruction from fixed object")
        need(row["mnemonic"] != "call", "complete f11 has no call")
        index[at] = row
        successors[at] = raw_successors(row)
        edges.update((at,target) for target in successors[at])
        at += n
    need(at == 20002 and len(edges) == 344 and edges == decoder_edge_pairs(decoder["graph"]["edges"]), "every complete raw CFG edge")
    for a,b in edges:
        need(type(b) is not int or b in index, "full f11 graph normal edges land on whole instructions")
    chosen = {a for a in index if selected(a)}
    outside = set(index)-chosen
    need(len(chosen) == 307 and sum(index[a]["size"] for a in chosen) == 1773
         and len(outside) == 27 and sum(index[a]["size"] for a in outside) == 146, "complete selected/postatomic partition")
    cut = {(a,"pre_LOCK_boundary" if a == 19811 else b) for a,b in edges if a in chosen}
    need(len(cut) == 316 and cut == edge_pairs(proof["complete_selected_CFG_edges"]), "all 316 saved preinstruction cut edges")
    need(proof["control"]["selected_instruction_offsets"] == sorted(chosen)
         and proof["control"]["excluded_post_atomic_instruction_offsets"] == sorted(outside), "saved complete partition")
    for a,b in cut:
        need(type(b) is not int or b in chosen, "no selected escape except explicit cut/terminal")
    need(not any(type(b) is int and b in chosen for a,b in edges if a in outside), "postatomic code cannot enter selected scope")
    prologue = {a for a in chosen if a < 18175}
    preds = {a:[] for a in index}
    for a,b in edges:
        if type(b) is int: preds[b].append(a)
    need(preds[18083] == [] and all(preds[a] == [p] for p,a in zip(sorted(prologue),sorted(prologue)[1:]+[18175])), "straight prologue only incoming route")
    for a,b in cut:
        if type(b) is not int or b < 18175:
            continue
        sa = next((name for name,(lo,hi) in BLOCKS.items() if lo <= a < hi), None)
        sb = next((name for name,(lo,hi) in BLOCKS.items() if lo <= b < hi), None)
        need(sa == sb or b in [lo for lo,_ in BLOCKS.values()], "cross-block edges land only at declared entry")
    lock = index[19811]
    need(lock["raw_hex"] == "f0480fb10a" and lock["size"] == 5 and lock["mnemonic"] == "cmpxchg"
         and lock["encoding"]["legacy_prefixes"] == ["f0"], "exact untransferred LOCK")
    need(proof["boundary_instructions"] == [{"offset":19811,"bytes":5,"raw_hex":"f0480fb10a","status":"DECODED_BUT_NOT_TRANSFERRED"}], "explicit preinstruction boundary")
    need(proof["control"]["atomic_preinstruction_cut"] == {"from":19811,"next_encoding":19816,"transfer_of_instruction":False}, "saved cut semantics")
    shifts = decoder["graph"]["checked_shifts"]
    need(len(shifts) == 6 and len({x["UD2"] for x in shifts}) == 6, "six saved guard/trap sites")
    for item in shifts:
        cmpat, jbat, trap, shift = [item[k] for k in ("CMP","JB","UD2","shift")]
        need(index[cmpat]["raw_hex"] == "4883f940" and index[jbat]["raw_hex"] == "7202"
             and index[trap]["raw_hex"] == "0f0b" and successors[jbat] == [shift,trap]
             and successors[cmpat] == [jbat] and index[shift]["mnemonic"] == item["operation"],
             "each raw checked-shift guard/control interval")
    need({a for a,r in index.items() if r["mnemonic"] == "ud2"} == {x["UD2"] for x in shifts}|{19795}, "six source traps plus alignment trap")
    return index, successors, cut, {"whole_object":tri(FIXED["object"]),"whole_text":TEXT,"complete_fragment":FRAGMENT,
            "full_instructions":334,"full_bytes":1919,"full_edges":344,
            "selected_instructions":307,"selected_bytes":1773,"transferred_instructions":306,"transferred_bytes":1768,
            "untransferred_LOCK":19811,"excluded_postatomic_instructions":27,"excluded_postatomic_bytes":146,
            "selected_edges":[{"from":a,"to":b} for a,b in sorted(cut,key=lambda x:(x[0],str(x[1])))],
            "six_raw_checked_shift_sites":shifts,"normal_fallthrough_requires_normal_instruction_completion":True,
            "ELF_load_admission":False}

def signature(path):
    result = {"kind":path["kind"], "condition":path["condition"], "assigned":path["assigned"]}
    if path["kind"] == "goto":
        result.update(target=path["target"], args=path["args"])
    elif path["kind"] == "ret":
        result["value"] = path["value"]
    elif path["kind"] == "atomic_boundary":
        result["args"] = path["args"]
    return result

def trace_join(proof, index, successors, cut, slotmap):
    flags_rows, graph, summaries, boundary = [], set(), [], None
    normalize = {"movabs":"mov","movzbl":"movzx","sete":"setcc","setne":"setcc",
                 "setb":"setcc","setbe":"setcc","je":"jcc","jb":"jcc"}
    paths = [("prologue",0,{"trace":proof["entry"]["trace"],"kind":"goto","target":"start"},18083,18175,[])]
    for block in proof["blocks"]:
        name = block["name"]
        need((block["start"],block["end"]) == BLOCKS[name], "fixed source/machine block bounds")
        need(block["instruction_offsets"] == [a for a in index if BLOCKS[name][0] <= a < BLOCKS[name][1]], "complete block raw inventory")
        need(block["instruction_count"] == len(block["instruction_offsets"]), "block raw count")
        used_source, used_machine = set(), set()
        for match in block["all_matches"]:
            si, mi = match["source_path"], match["machine_path"]
            need(type(si) is int and type(mi) is int and si not in used_source and mi not in used_machine
                 and 0 <= si < len(block["source_paths"]) and 0 <= mi < len(block["machine_paths"]), "source/machine path bijection")
            sp, mp = block["source_paths"][si], block["machine_paths"][mi]
            need(signature(sp) == signature(mp) and match["kind"] == mp["kind"]
                 and match["condition"] == mp["condition"] and match["all_assignment_values_equal"] is True
                 and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True, "every saved source/path signature equality")
            used_source.add(si); used_machine.add(mi)
        need(used_source == set(range(len(block["source_paths"]))), "every saved source path accounted")
        extras = block["extra_architectural_paths"]
        if name == "compensate":
            need(len(extras) == 1 and extras[0]["machine_path"] == 2 and extras[0]["offset"] == 19795
                 and extras[0]["kind"] == "alignment_trap" and extras[0]["global_entry_discharge_required"] is True
                 and extras[0]["status"] == "LOCALLY_IMPOSSIBLE_UNDER_ENTRY_INVARIANT"
                 and extras[0]["condition"] == [{"k":"const","v":"0","b":0}], "conditional alignment-only extra path")
            used_machine.add(2)
        else:
            need(extras == [], "no other dropped machine paths")
        need(used_machine == set(range(len(block["machine_paths"]))), "all machine paths covered")
        for pi,path in enumerate(block["machine_paths"]):
            paths.append((name,pi,path,block["start"],block["end"],block["typed_parameters"]))
    memory_rows = []
    for name, pi, path, lo, hi, params in paths:
        trace = path["trace"]
        need(trace and trace[0]["offset"] == lo and len(trace) <= 334, "nonempty bounded trace from declared entry")
        seen, local_edges = set(), set()
        flags, writers = {}, {}
        registers = {"rbp":ptr("frame",0),"rsp":ptr("frame",-1712)}
        memory = {("frame",-8):ptr("output",0),("frame",0):ptr("caller_bp",0),("frame",8):ptr("return_ip",0)}
        if name == "prologue":
            registers = {"rbp":ptr("caller_bp",0),"rsp":ptr("frame",8)}
            memory.pop(("frame",-8)); memory.pop(("frame",0))
            memory[("frame",-1712)] = {"k":"arbitrary_accessible_stack_qword","b":64}
            for i,arg in enumerate(("slot","before","count","depart","chosen")):
                memory[("arguments",i*16)] = var("f11.start."+arg)
        else:
            for param in params:
                memory[("frame",param["slot"])] = var("f11."+name+"."+param["name"],1 if param["type"]=="bool" else 64)
        path_reads, write_count, output_writes = 0, 0, 0
        for pos, event in enumerate(trace):
            at = event["offset"]
            need(type(at) is int and lo <= at < hi and at in index and at not in seen, "whole acyclic trace instruction")
            seen.add(at)
            rawrow = index[at]
            need(event["end"] == rawrow["next_offset"] and event["op"] == normalize.get(rawrow["mnemonic"],rawrow["mnemonic"]), "trace op/extent bound to raw row")
            reads = event["flags_read"]
            need([r["flag"] for r in reads] == rawrow["flags"]["read"], "all raw CF/ZF uses recorded")
            for read in reads:
                flag = read["flag"]
                need(flag in ("CF","ZF") and flag in flags and read["writer"] == writers[flag]
                     and read["value"] == flags[flag], "saved flag consumer matches latest local trace writer")
                flags_rows.append({"function":"f11","block":name,"path":pi,"instruction":at,
                                   "flag":flag,"writer":read["writer"],"value":read["value"]})
                path_reads += 1
            if "flags_written" in event:
                need(event["flags_source"] == at, "fresh flags source equals writer instruction")
                for flag in ("CF","ZF"):
                    if flag in event["flags_written"]:
                        need(flag in rawrow["flags"]["defined"] or flag in rawrow["flags"]["constant"], "saved flag writer supported by decoded effect")
                        flags[flag] = event["flags_written"][flag]; writers[flag] = at
            if "flags_forget" in event:
                need(event["op"] in ("shl","shr") and event["flags_forget"]["CF"] is True
                     and event["flags_forget"]["ZF"] is True, "conservative shift forget including zero-count case")
                flags.clear(); writers.clear()
            for item in event["memory_reads"]:
                address = item["address"]
                need(item["width"] == 64 and address["k"] == "ptr", "exact qword saved read")
                key = (address["region"],address["offset"])
                need(key in memory and memory[key] == item["value"], "saved read-after-write/block-parameter consistency")
                memory_rows.append({"block":name,"path":pi,"instruction":at,"region":key[0],"offset":key[1],"value_identity":data_id(item["value"])})
            for item in event["memory_writes"]:
                address = item["address"]
                need(item["width"] == 64 and address["k"] == "ptr" and type(address["offset"]) is int, "exact qword saved write")
                key = (address["region"],address["offset"])
                if key[0] == "frame":
                    need(-1712 <= key[1] <= 0 and key[1]%8 == 0, "bounded owned frame write")
                    if name != "prologue":
                        need(key[1] not in (-8,0), "selected body never overwrites saved output or BP")
                    need(key[1] != -16, "unnamed padding is not assigned a fictitious source value")
                else:
                    need(key == ("output",0) and path["kind"] == "ret", "only pre-atomic invalid output qword")
                    output_writes += 1
                memory[key] = item["value"]; write_count += 1
            for item in event["register_writes"]:
                need(item["operand_width"] in (8,32,64), "saved register width annotation")
                registers[item["register"]] = item["value"]
            if pos+1 < len(trace):
                target = trace[pos+1]["offset"]
                need(target in successors[at], "adjacent trace rows use a raw CFG edge")
            elif path["kind"] == "goto":
                target = BLOCKS[path["target"]][0]
                need(target in successors[at], "saved source edge uses raw CFG edge")
            elif path["kind"] == "trap":
                target = "#UD"; need(successors[at] == ["#UD"], "trap is exact raw UD2")
            elif path["kind"] == "ret":
                target = "return"; need(successors[at] == ["return"], "normal return is exact raw RET")
            else:
                need(path["kind"] == "atomic_boundary" and at == 19811, "only declared LOCK preinstruction stop")
                target = "pre_LOCK_boundary"
            local_edges.add((at,target))
        graph.update(local_edges)
        if name != "prologue":
            for assignment in path["assigned"]:
                need(assignment["name"] in slotmap and assignment["offset"] == slotmap[assignment["name"]]["low"]
                     and memory[("frame",assignment["offset"])] == assignment["value"], "every saved source assignment matches final trace slot")
        need(memory[("frame",-8)] == ptr("output",0) and memory[("frame",0)] == ptr("caller_bp",0)
             and memory[("frame",8)] == ptr("return_ip",0), "saved output/BP/RET preserved on every trace")
        if path["kind"] == "ret":
            need(eq_const(path["value"],65) and eq_const(memory[("output",0)],65) and output_writes == 1
                 and registers["rbp"] == ptr("caller_bp",0) and registers["rsp"] == ptr("frame",16), "normal invalid output and epilogue data")
        else:
            need(output_writes == 0 and registers["rbp"] == ptr("frame",0)
                 and registers["rsp"] == ptr("frame",-1712), "non-return live frame/control data")
        if name != "prologue":
            b = next(b for b in proof["blocks"] if b["name"] == name)
            need({e for e in local_edges if type(e[1]) is int} <= edge_pairs(b["all_CFG_edges"]), "path normal edges in block saved graph")
        if path["kind"] == "atomic_boundary":
            need(boundary is None, "one local atomic boundary path")
            note = trace[-1]["atomic_preinstruction_boundary"]
            need(trace[-1]["register_writes"] == trace[-1]["memory_reads"] == trace[-1]["memory_writes"] == trace[-1]["flags_read"] == [], "LOCK is recorded but untransferred")
            need(note["source_operation"] == "x86.atomic.cmpxchg64"
                 and note["argument_registers"] == ["rdx","rax","rcx"]
                 and note["argument_values"] == path["args"] == [registers[r] for r in ("rdx","rax","rcx")],
                 "saved pre-LOCK argument registers")
            need(note["LOCK_instruction_transferred"] is False and note["target_memory_read_or_written"] is False
                 and note["atomic_or_fence_semantics_adopted"] is False, "untransferred primitive scope")
            expected = {"RBP":ptr("frame",0),"RSP":ptr("frame",-1712)}
            for label, offset, region in (("saved_output_pointer",-8,"output"),("saved_RBP",0,"caller_bp"),("incoming_return_address",8,"return_ip")):
                expected[label] = {"address":ptr("frame",offset),"value":ptr(region,0)}
            for label, offset in (("address_cell",-816),("expected_cell",-1040),("desired_cell",-1056)):
                expected[label] = {"address":ptr("frame",offset),"value":memory[("frame",offset)]}
            saved = note["preserved_frame_and_control"]
            for label,value in expected.items():
                need(saved[label] == value, "atomic saved frame/control snapshot " + label)
            need(saved["no_external_output_write"] is True and saved["no_prospective_atomic_target_access"] is True,
                 "boundary excludes target access/output")
            need([saved[k]["value"] for k in ("address_cell","expected_cell","desired_cell")] == path["args"], "A/E/D persistent cells equal pre-LOCK registers")
            boundary = {"block":name,"path":pi,"trace_state":expected,
                        "last_reads":[{"instruction":e["offset"],"reads":e["memory_reads"],"writes":e["register_writes"]} for e in trace if e["offset"] in (19783,19797,19804)]}
        summaries.append({"block":name,"path":pi,"kind":path["kind"],"instructions":len(trace),"edges":len(local_edges),
                          "flag_reads":path_reads,"saved_qword_writes":write_count,"output_writes":output_writes,
                          "complete_trace_identity":data_id(trace)})
    need(graph == cut and len(graph) == 316, "all traces/prologue cover every cut edge exactly as a set")
    need(flags_rows == proof["flags_read_relations"] and len(flags_rows) == 59, "every saved path flag read and value/writer relation")
    need(boundary is not None, "complete local pre-LOCK snapshot found")
    for block in proof["blocks"]:
        coverage = set(t["offset"] for p in block["machine_paths"] for t in p["trace"])
        need(coverage == set(block["instruction_offsets"]), "all block instruction bytes appear in saved traces")
    return {"path_summaries":summaries,"flag_reads":flags_rows,"flag_path_reads":len(flags_rows),
            "unique_flag_sites":len({x["instruction"] for x in flags_rows}),
            "saved_memory_read_consistency":memory_rows,"boundary":boundary,
            "saved_trace_chain_is_not_instruction_semantics_reexecution":True}

def substitute_saved(value, bindings, budget, depth=0):
    # Structural replacement of saved variables only. No operation evaluation.
    budget[0] += 1
    need(budget[0] <= 20000 and depth <= 128, "bounded saved structural substitution")
    if isinstance(value, list):
        return [substitute_saved(v,bindings,budget,depth+1) for v in value]
    if isinstance(value, dict):
        if value.get("k") == "var":
            need(value["name"] in bindings, "every local boundary variable has saved entry binding")
            return bindings[value["name"]]
        return {k:substitute_saved(v,bindings,budget,depth+1) for k,v in value.items()}
    need(value is None or type(value) in (str,int,bool), "exact saved expression leaf")
    return value

def entry_and_scope_join(proof, trace_result):
    expected_numbers = {"full_decoded_instruction_count":334,"full_function_bytes":1919,
        "selected_instruction_count":307,"selected_bytes":1773,"transferred_instruction_count":306,
        "transferred_bytes":1768,"HIA_blocks":4,"full_source_blocks":6,"source_statement_count":51,"CFG_edge_count":316}
    for key,value in expected_numbers.items():
        need(type(proof[key]) is int and proof[key] == value, "saved proof integer " + key)
    for key in ("all_selected_source_assignments_and_parallel_edges_equal",
                "all_entry_to_atomic_return_or_source_trap_relations_equal","no_source_or_machine_CALL",
                "persistent_expected_word_and_saved_control_bound","atomic_address_expected_desired_registers_equal_source_arguments",
                "alignment_rejection_excluded_by_derived_source_guard","all_selected_instruction_bytes_and_edges_accounted",
                "checked_shift_traps_matched"):
        need(proof[key] is True, "saved original asserted relation " + key)
    for key in ("target_pointer_mapping_or_permission_assumed_from_numeric_guard","all_source_traps_unreachable_claimed",
                "undefined_or_forgotten_flags_observed","atomic_memory_or_fence_effects_qualified"):
        need(proof[key] is False, "preserve original limitation " + key)
    need(proof["callee_contract"] is None and proof["normal_return_values_before_atomic"] == ["65"]
         and proof["post_atomic_return_values_not_qualified"] == ["0","66"], "no hidden callee/postatomic qualification")
    need(all(type(n) is int and n == 0 for n in proof["scope"].values()), "original scope counters zero")
    activation = proof["complete_activation_memory"]
    need(activation["function_locals"] == [-1712,0] and activation["saved_BP"] == [0,8]
         and activation["incoming_return"] == [8,16] and activation["nested_activations"] == []
         and activation["covered_span"] == [-1712,16], "complete activation includes incoming RET")
    paths = proof["entry_relation"]["entry_to_terminal_paths"]
    need(len(paths) == 6 and [x["kind"] for x in paths].count("ret") == 2
         and [x["kind"] for x in paths].count("trap") == 3 and [x["kind"] for x in paths].count("atomic_boundary") == 1,
         "retain two invalid returns, three conditional source traps and one event route")
    byname = {b["name"]:b for b in proof["blocks"]}
    records, entry_boundary = [], None
    for ti, path in enumerate(paths):
        route = path["route"]
        need(route[0] == "start" and len(route) == len(set(route)) == len(path["relations"])
             and route[-1] == path["source_block"] and path["source_and_machine_equal"] is True, "acyclic saved entry route")
        need(path["callee_calls"] == 0, "entry route has no call")
        for name, relation in zip(route,path["relations"]):
            b = byname[name]
            need(relation["block"] == name, "entry relation block order")
            si,mi = relation["source_path"],relation["machine_path"]
            need(any(m["source_path"]==si and m["machine_path"]==mi for m in b["all_matches"]), "entry route cites matched local path")
            template = b["machine_paths"][mi]["assigned"]
            inst = relation["instantiated_assignments"]
            need(len(inst) == len(template) and [(x["name"],x["offset"]) for x in inst] == [(x["name"],x["offset"]) for x in template],
                 "saved entry assignments retain all local source slots")
            expected = {"f11."+name+"."+p["name"] for p in b["typed_parameters"]}
            need(set(relation["parameter_bindings"]) == expected, "complete local parameter bindings")
        if path["kind"] == "ret":
            need(eq_const(path["source_value"],65) and path["machine_result_qword"] == path["source_value"]
                 and path["atomic_operations"] == path["fence_operations"] == 0
                 and path["original_RBP_RSP_and_return_address_restored"] is True, "two normal invalid-65 routes only")
        elif path["kind"] == "trap":
            need(path["machine_trap_offset"] in (18996,19062,19094) and path["atomic_operations"] == 0
                 and path["exception_handler_effects_outside_model"] is True, "conditional count/depart/chosen trap paths remain explicit")
        else:
            need(path["offset"] == 19811 and path["source_operation"] == "x86.atomic.cmpxchg64"
                 and path["atomic_operations_transferred"] == 0 and path["target_memory_accessed"] is False
                 and path["mapping_or_permission_established"] is False and path["entry_address_is_unchanged"] is True,
                 "entry event remains a preinstruction boundary")
            last = path["relations"][-1]
            local = byname["compensate"]["machine_paths"][last["machine_path"]]
            need(local["kind"] == "atomic_boundary", "entry route ends in actual local event path")
            binding, budget = last["parameter_bindings"], [0]
            args = substitute_saved(local["args"],binding,budget)
            need(args == path["source_arguments"] == [path["machine_argument_registers"][r] for r in ("RDX","RAX","RCX")], "structural entry substitution for three boundary arguments")
            saved_local = local["trace"][-1]["atomic_preinstruction_boundary"]["preserved_frame_and_control"]
            lifted = substitute_saved(saved_local,binding,budget)
            need(lifted == path["preserved_frame_and_control"], "entire persistent frame/control snapshot survives entry substitution")
            assigned = substitute_saved(local["assigned"],binding,budget)
            need(assigned == last["instantiated_assignments"], "compensate assignments including E/D survive entry substitution")
            need(args[0] == var("f11.entry.slot"), "target address remains exact source entry slot")
            for label,value in trace_result["boundary"]["trace_state"].items():
                need(saved_local[label] == value, "entry event references independently checked local saved-state chain")
            entry_boundary = {"offset":19811,"route":route,"argument_registers":path["machine_argument_registers"],
                              "source_arguments":args,"preserved_frame_and_control":lifted,
                              "saved_alignment_derivation":path["alignment_guard_derived"],
                              "structural_substitution_nodes":budget[0],"condition_identity":data_id(path["condition"])}
        records.append({"path":ti,"kind":path["kind"],"route":route,"whole_saved_path_identity":data_id(path),
                        **({"trap":path["machine_trap_offset"]} if path["kind"]=="trap" else {})})
    need(entry_boundary is not None, "one entry pre-LOCK boundary")
    controls = proof["semantic_negative_controls"]
    need([(c["name"],c["offset"],c["status"]) for c in controls] == [
        ("replace_remove_XOR_with_OR",19538,"REFUSED"),
        ("load_bitmap_instead_of_atomic_address",19783,"REFUSED"),
        ("load_desired_word_instead_of_expected_word",19797,"REFUSED")], "original controls recorded, not rerun")
    return {"entry_path_records":records,"entry_boundary":entry_boundary,"complete_activation":activation,
            "original_semantic_controls_observed_not_repeated":3,
            "conditional_shift_traps_retained":3,"all_source_traps_proved_unreachable_by_this_reader":False,
            "saved_entry_assignment_and_boundary_substitution_checked":True,
            "original_symbolic_expression_semantics_reexecuted":False}

def new_data_controls(index):
    results = []
    cases = [
        ("duplicate_JSON_key",lambda:parse(b'{"a":1,"a":2}')),
        ("fractional_token_in_proof_JSON",lambda:parse(b'{"x":1.5}')),
    ]
    row = dict(index[18938])
    row["control"] = {**row["control"],"target":row["control"]["target"]+1}
    cases.append(("decoded_target_disagrees_with_original_rel8",lambda:raw_successors(row)))
    for name, test in cases:
        reason = None
        try:
            test()
        except Refusal as exc:
            reason = str(exc)
        need(reason is not None, "new pure metadata control refused: " + name)
        results.append({"name":name,"status":"REFUSED","reason":reason,"changed_target_or_author_method_run":False})
    return results

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-sha256", required=True)
    parser.add_argument("--self-git", required=True)
    parser.add_argument("--self-bytes", required=True, type=int)
    args = parser.parse_args()
    expected_self = tri({"bytes":args.self_bytes,"sha256":args.self_sha256,"git_blob":args.self_git})
    need(expected_self["bytes"] <= 128 * 1024, "bounded new method source")
    need(sys.implementation.name == "cpython" and sys.platform == "linux" and
         sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and sys.flags.no_site == 1 and
         sys.dont_write_bytecode and sys.flags.optimize == 0 and __debug__, "isolated unoptimized CPython/Linux data process")
    need(signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK,set()), "hard deadline signal is unblocked")
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    started = time.monotonic_ns()
    signal.setitimer(signal.ITIMER_REAL,45.0)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_REPORT,MAX_REPORT))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    method_path = Path(__file__).absolute()
    need(method_path == BASE/"review_saved_f11_v2.py", "fixed new method path")
    need(len(FIXED) == 18 and sum(r["bytes"] for r in FIXED.values()) == 5938043
         and len({r["path"] for r in FIXED.values()}) == 18, "fixed eighteen inputs and total bytes")
    need(sum(r["bytes"] for r in FIXED.values())+args.self_bytes <= MAX_TOTAL, "aggregate input budget")
    plain_parents(OUTPUT)
    need(not OUTPUT.exists() and not OUTPUT.is_symlink(), "exclusive fresh observation directory")
    OUTPUT.mkdir(mode=0o700)
    snapshots, data, postreads, first_failure = {}, {}, {}, None
    result, stage = None, "complete new source and eighteen input reads"
    try:
        method_raw, method_receipt = read_whole(method_path,expected_self)
        snapshots["new_method"] = (method_raw,method_receipt)
        for role, expected in FIXED.items():
            source, receipt = read_whole(expected["path"],expected)
            snapshots[role] = (source,receipt)
            data[role] = source
        stage = "strict saved JSON and original external terminals"
        proof, decoder = parse(data["proof"]), parse(data["decoder"])
        need(proof["schema"] == "heptakernel.ready-selector-f11-pre-atomic-block-relation.v1", "fixed saved proof schema")
        origin = original_binding(data,proof,decoder)
        stage = "complete source and raw graph joins"
        blocks, slots, source_relation = source_join(data,proof)
        index, successors, cut, raw_relation = raw_graph_join(data,proof,decoder)
        stage = "every saved path, flag reader and private qword chain"
        paths = trace_join(proof,index,successors,cut,slots)
        stage = "saved complete-entry boundary and scope"
        entry = entry_and_scope_join(proof,paths)
        stage = "new finite metadata refusals"
        controls = new_data_controls(index)
        result = {"schema":"heptakernel.f11-pre-atomic-independent-saved-data-review.v1","status":STATUS,
                  "originals":origin,"source":source_relation,"raw_graph":raw_relation,
                  "saved_path_relations":paths,"entry_relation":entry,"new_metadata_refusals":controls,
                  "scope":{"author_proof_calls":0,"author_observer_calls":0,"decoder_calls":0,
                           "compiler_calls":0,"target_execution":0,"CPU_emulation":0,"guest_calls":0,
                           "refs_written":0,"new_hardware_or_atomic_qualification":False,
                           "independent_instruction_semantics_engine":False,
                           "original_symbolic_semantic_result_accepted_under_its_exact_preconditions":True},
                  "remaining_obligations":[
                    "This joins saved bytes, raw branch targets, original termination, trace data and source slots; it does not rerun the symbolic proof or independently establish every arithmetic instruction transfer.",
                    "The three saved conditional checked-shift trap routes remain explicit. Any entry-wide exclusion requires its own saved-data range argument.",
                    "LOCK CMPXCHG, target mapping/physical nonaliasing, post-atomic 0/66 and MFENCE remain outside this preinstruction result.",
                    "All eleven original noninterference, accessible-memory, no-wrap, CET/exception and ownership premises remain required.",
                    "Composition under f10 additionally needs prospective atomic target isolation from the complete live parent frame [-1808,16), outer arguments/results and code; child isolation alone is insufficient.",
                    "Original tool records are retained evidence, not a cryptographic attestation of the host or provenance authority."],
                  "requires_successful_external_terminal_complete_streams_and_no_failure_marker":True}
    except Exception as exc:
        first_failure = {"stage":stage,"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
    finally:
        for role,(raw,receipt) in snapshots.items():
            try:
                after, current = read_whole(receipt["path"],tri(receipt))
                need(after == raw and current == receipt, "complete postread and stat equality: " + role)
                postreads[role] = {"before":receipt,"after":current,"equal":True}
            except Exception as exc:
                postreads[role] = {"equal":False,"error_type":type(exc).__name__,"error":str(exc)}
                if first_failure is None:
                    first_failure = {"stage":"complete postreads","role":role,"type":type(exc).__name__,
                                     "message":str(exc),"traceback":traceback.format_exc()}
    if first_failure is not None:
        failure = {"schema":"heptakernel.f11-pre-atomic-saved-data-review-failure.v1","status":"FAILED",
                   "first_failure":first_failure,"loaded_inputs":{r:receipt for r,(_,receipt) in snapshots.items()},
                   "postreads":postreads,"all_nineteen_postreads_completed":len(postreads)==19 and all(x["equal"] for x in postreads.values()),
                   "author_methods_called":0,"target_execution":0,"elapsed_ns":str(time.monotonic_ns()-started)}
        try:
            write_new(OUTPUT/"failure.json",dump(failure))
        except Exception as retention:
            failure["failure_retention_error"] = str(retention)
        sys.stderr.write(dump(failure).decode("ascii")); sys.stderr.flush()
        return 1
    try:
        need(len(postreads) == 19 and all(x["equal"] for x in postreads.values()), "all eighteen inputs plus new method postread")
        result["new_method"] = tri(snapshots["new_method"][1])
        result["input_and_method_receipts"] = postreads
        result["complete_postreads_equal"] = True
        result["elapsed_ns"] = str(time.monotonic_ns()-started)
        result_id = write_new(OUTPUT/"saved-data-review.json",dump(result))
        summary = {"status":STATUS,"result":result_id,"original_chunk":"95fb61","full_instructions":334,
                   "full_raw_edges":344,"cut_edges":316,"source_SSA_slots":70,
                   "path_flag_reads":len(paths["flag_reads"]),"new_metadata_refusals":len(controls),
                   "whole_postreads":19,"author_method_calls":0,"target_execution":0}
        sys.stdout.write(json.dumps(summary,sort_keys=True,separators=(",",":"))+"\n");sys.stdout.flush()
        return 0
    except Exception as exc:
        failure = {"schema":"heptakernel.f11-pre-atomic-saved-data-review-failure.v1","status":"FAILED",
                   "first_failure":{"stage":"new result retention or stdout","type":type(exc).__name__,
                                    "message":str(exc),"traceback":traceback.format_exc()},
                   "success_file_may_exist_but_is_not_an_accepted_handoff":True,
                   "complete_postreads":postreads,"author_methods_called":0,"target_execution":0}
        try:
            write_new(OUTPUT/"failure.json",dump(failure))
        except Exception as retention:
            failure["failure_retention_error"] = str(retention)
        sys.stderr.write(dump(failure).decode("ascii"));sys.stderr.flush()
        return 1

if __name__ == "__main__":
    sys.exit(main())
