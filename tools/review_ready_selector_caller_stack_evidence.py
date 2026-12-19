#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed saved-data caller-path/stack-budget audit. No project code is imported."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

BASE = Path(__file__).resolve().parent
PINS = {
  "stack": {
    "file": "inputs/stack-result.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-next-nine-compile-01/pairs/stack_bounded_dispatch/input.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-next-nine-compile-01/pairs/stack_bounded_dispatch/output-1",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "listing": {
    "path": "/tmp/heptakernel-8180-ready-static-data-k-02/data-01/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "geometry": {
    "file": "inputs/geometry-source-review.json",
    "bytes": 18293,
    "sha256": "fb0c71e5576d49d9a6a1c5b6b09ae9e9f407ebdf9fe0de1173a5416fbea7c692",
    "git_blob": "fd5cb496e9510640a9b1ac2d666e7b0f51cd8230"
  },
  "activation_join": {
    "path": "/tmp/heptakernel-8180-machine-flags-join-k-01/data-01/join-report.json",
    "bytes": 87930,
    "sha256": "c2fd6034b2db00ae76f8ef536306f998c62863a8cd5244e60b753fbb62c2db2c",
    "git_blob": "444dd3a27dd943dcad523e91123d0a6f5fe3f2e5"
  }
}
ROOT = "export_wrapper_f0"
TARGETS = {"f12": 23659, "f10": 27047, "f31": 57738}

class Refusal(Exception):
    pass

def need(ok, why):
    if not ok:
        raise Refusal(why)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def triple(x):
    return {k: x[k] for k in ("bytes", "sha256", "git_blob")}

def pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out

def read_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_int=int,
                      parse_float=lambda value: {"timing_decimal_metadata": value},
                      parse_constant=lambda value: (_ for _ in ()).throw(Refusal("nonfinite number")))

def stable_read(path):
    def key(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    before = os.lstat(path)
    need(stat.S_ISREG(before.st_mode) and before.st_size <= 4 * 1024 * 1024, "bounded regular data")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(key(opened) == key(before), "open identity")
        raw = bytearray()
        while len(raw) <= before.st_size:
            chunk = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        need(len(raw) == before.st_size and key(os.fstat(fd)) == key(opened), "complete stable read")
    finally:
        os.close(fd)
    need(key(os.lstat(path)) == key(before), "postread stat")
    return bytes(raw)

def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        position = 0
        while position < len(raw):
            amount = os.write(fd, raw[position:])
            need(amount > 0, "output write")
            position += amount
        os.fsync(fd)
    finally:
        os.close(fd)
    need(stable_read(path) == raw, "output full readback")

def unique(rows, field):
    result = {}
    for row in rows:
        need(row[field] not in result, "duplicate " + field)
        result[row[field]] = row
    return result

def whole_bytes_and_source(raw, saved):
    need(saved["schema"] == "heptakernel.next-nine-stack-object-differential-review.v1" and
         saved["status"] == "EXACT_THREE_CALL_OPERAND_DELTA_CONDITIONAL_STACK_LIMIT_MET",
         "fixed stack-result schema/status")
    need(saved["all_19_inputs_and_origins_postread_equal"] is True and
         saved["whole_object_bytes_reconstructed"] == PINS["object"]["bytes"] and
         saved["reverse_object_reconstruction_equal"] is True, "prior full custody checks")
    need(triple(saved["new_object"]) == triple(PINS["object"]) and
         triple(saved["input_identities"]["new-source.hepta"]) == triple(PINS["source"]) and
         triple(saved["input_identities"]["old-disassembly.stdout"]) == triple(PINS["listing"]),
         "same complete fixed source/object/listing")
    need(raw["object"][:6] == b"\x7fELF\x02\x01", "ELF64 little-endian data")
    layout = saved["ELF_layout"]
    need(layout["text_offset"] == 64 and layout["text_bytes"] == 72470, "fixed text layout")
    text = raw["object"][64:64 + 72470]
    need(ident(text) == triple(saved["new_text"]), "full current text identity")

    records = []
    for line in raw["listing"].decode("ascii").splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)", line)
        if match:
            records.append({"at": int(match[1], 16), "raw": bytes.fromhex(match[2]),
                            "assembly": match[3], "mnemonic": match[3].split()[0]})
    need(len(records) == saved["complete_old_disassembly_instruction_count"] == 12069,
         "complete saved listing records")
    cursor = 0
    for record in records:
        need(record["at"] == cursor and record["raw"], "complete raw listing coverage")
        cursor += len(record["raw"])
    old_text = b"".join(x["raw"] for x in records)
    need(cursor == 72470 and ident(old_text) == triple(saved["old_text"]), "complete old text identity")
    patched = bytearray(old_text)
    reverse = bytearray(raw["object"])
    need(len(saved["operand_patches"]) == 3, "exact three operand patches")
    for patch in saved["operand_patches"]:
        at = patch["text_call_address"]
        old, new = bytes.fromhex(patch["old_instruction_hex"]), bytes.fromhex(patch["new_instruction_hex"])
        need(at == TARGETS[patch["caller"]] and len(old) == len(new) == 5 and old[0] == new[0] == 0xe8,
             "fixed rel32-only patch")
        need(old_text[at:at + 5] == old and text[at:at + 5] == new, "complete declared patch bytes")
        need(at + 5 + int.from_bytes(new[1:], "little", signed=True) == 70373,
             "new direct selector target")
        patched[at + 1:at + 5] = new[1:]
        reverse[64 + at + 1:64 + at + 5] = old[1:]
    need(bytes(patched) == text and ident(bytes(reverse)) == triple(saved["old_object"]),
         "full forward text and reverse object equality")
    index = unique(records, "at")
    source = raw["source"]
    starts = list(re.finditer(rb"(?m)^fn (f[0-9]+)\(", source))
    need(len(starts) == 32 and source[:starts[0].start()] ==
         b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n",
         "fixed whole source header/public export")
    functions, source_calls = {}, {}
    for i, match in enumerate(starts):
        name = match[1].decode("ascii")
        body = source[match.start():starts[i + 1].start() if i + 1 < len(starts) else len(source)]
        functions[name] = body
        block = None
        calls = []
        for line in body.decode("ascii").splitlines():
            if line.startswith("block "):
                block = line[6:line.index("(")]
            if " = call(" in line:
                found = re.fullmatch(r'\s+([A-Za-z0-9_]+):(u64|u32|bool) = call\(([^()]*)\) \{"function":"(f[0-9]+)"\}', line)
                need(found is not None and block is not None, "complete source CALL syntax")
                calls.append({"block": block, "result": found[1], "return_type": found[2],
                              "arguments": found[3].split(",") if found[3] else [],
                              "target": found[4], "source_line": line})
        source_calls[name] = calls
    frozen = unique(saved["source_functions"], "name")
    need(set(frozen) == set(functions), "same complete source definitions")
    for name, body in functions.items():
        need(ident(body) == triple(frozen[name]["new_definition"]), "whole source function " + name)
        need([x["target"] for x in source_calls[name]] == frozen[name]["new_calls"],
             "complete source call order " + name)
    need(sum(map(len, source_calls.values())) == saved["source_call_count"] == 41,
         "all 41 source calls")
    return text, records, index, functions, source_calls

def frame_graph(text, records, index, functions, source_calls, saved):
    frames = unique(saved["all_frame_records"], "name")
    need(len(frames) == saved["machine_frame_count"] == 33 and ROOT in frames, "33 complete frames")
    cursor, return_count = 0, 0
    frame_evidence = []
    for frame in sorted(frames.values(), key=lambda x: x["address"]):
        name, at, end, allocation = frame["name"], frame["address"], frame["end"], frame["allocation_bytes"]
        need(at == cursor and end == at + frame["bytes"] and end > at, "complete frame partition")
        need(text[at:at + 7] == bytes.fromhex("554889e54881ec") and
             int.from_bytes(text[at + 7:at + 11], "little") == allocation,
             "fixed push RBP / establish RBP / allocate frame")
        need(index[at]["raw"] == b"\x55" and index[at + 1]["raw"] == bytes.fromhex("4889e5") and
             index[at + 4]["raw"] == text[at + 4:at + 11], "saved prologue boundaries")
        need(frame["entry_return_and_saved_rbp_bytes"] == 16 and
             frame["one_frame_bound_bytes"] == allocation + 16, "two control qwords once per frame")
        frame_records = [r for r in records if at <= r["at"] < end]
        need(len(frame_records) == frame["instruction_count"], "complete frame instruction count")
        returns = []
        for i, record in enumerate(frame_records):
            if record["mnemonic"].startswith("ret"):
                need(record["mnemonic"] == "ret" and record["raw"] == b"\xc3" and i > 0,
                     "ordinary near RET")
                before = frame_records[i - 1]
                need(before["raw"] == b"\xc9" and before["at"] + 1 == record["at"],
                     "saved LEAVE immediately restores frame before RET")
                returns.append(record["at"])
        need(len(returns) == frame["return_sites_checked"], "all saved RET counts match")
        return_count += len(returns)
        frame_evidence.append({"name": name, "entry": at, "end": end,
                               "allocation_bytes": allocation, "CALL_return_address_bytes": 8,
                               "saved_RBP_bytes": 8, "one_activation_bytes": allocation + 16,
                               "prologue_raw_hex": text[at:at + 11].hex(),
                               "return_sites": returns,
                               "normal_RSP_CFG_balance": "Inherited from pinned unchanged-frame analysis; not reexecuted."})
        cursor = end
    need(cursor == len(text) and return_count == 104, "all text and 104 returns belong to saved frames")
    vectors = saved["complete_old_new_call_vectors"]
    calls = unique(vectors, "address")
    listing_calls = [r for r in records if r["mnemonic"].startswith("call")]
    need(len(listing_calls) == len(calls) == saved["machine_call_count"] == 42 and
         {x["at"] for x in listing_calls} == set(calls), "complete 42 machine CALL records")
    call_rows, outgoing = [], {name: [] for name in frames}
    for address, call in sorted(calls.items()):
        caller, vector = call["caller"], call["new"]
        need(caller in frames and frames[caller]["address"] <= address < frames[caller]["end"],
             "CALL within caller frame")
        target = vector["target_name"]
        need(target in frames and vector["target_address"] == frames[target]["address"],
             "CALL target frame")
        raw_call = text[address:address + 5]
        need(raw_call[0] == 0xe8 and address + 5 + int.from_bytes(raw_call[1:], "little", signed=True)
             == frames[target]["address"], "complete current direct rel32 CALL")
        need(vector["address"] == address and vector["argument_count"] >= 1 and
             vector["argument_read_extent"] == 16 * (vector["argument_count"] - 1) + 8 and
             vector["return_write_extent"] == 8, "16-byte vector stride and complete result qword")
        need(vector["argument_and_result_spans_in_frame_and_disjoint"] is True and
             vector["call_vector_initialization_dominates_call"] is True, "saved vector obligations")
        low = -frames[caller]["allocation_bytes"]
        arg, argend = vector["argument_offset_from_RBP"], vector["argument_offset_from_RBP"] + vector["argument_read_extent"]
        result, resultend = vector["return_offset_from_RBP"], vector["return_offset_from_RBP"] + 8
        need(low <= arg < argend <= 0 and low <= result < resultend <= 0 and
             (argend <= result or resultend <= arg), "complete argument/result span within caller allocation")
        header = functions[target].split(b"\n", 1)[0].decode("ascii")
        signature = re.fullmatch(r"fn f[0-9]+\(([^()]*)\) -> \((u64|u32)\).*", header)
        need(signature is not None and len(signature[1].split(",")) == vector["argument_count"] and
             signature[2] == vector["callee_return_type"], "typed target parameter/return signature")
        row = {"address": address, "caller": caller, "target": target,
               "target_entry": vector["target_address"], "argument_count": vector["argument_count"],
               "argument_cells_relative_caller_RBP":
                   [[arg + 16 * i, arg + 16 * i + 8] for i in range(vector["argument_count"])],
               "argument_span": [arg, argend], "result_cell": [result, resultend],
               "vector_and_result_are_already_in_caller_allocation": True}
        outgoing[caller].append(row)
        call_rows.append(row)
    for name in frames:
        need([x["target"] for x in outgoing[name]] == frames[name]["new_calls"], "full machine call ordering")
        if name != ROOT:
            need(len(outgoing[name]) == len(source_calls[name]), "source/machine CALL count")
            for machine_call, source_call in zip(outgoing[name], source_calls[name]):
                need(machine_call["target"] == source_call["target"] and
                     machine_call["argument_count"] == len(source_call["arguments"]),
                     "ordered complete source/machine call relationship")
                machine_call["source_block"] = source_call["block"]
                machine_call["source_argument_names"] = source_call["arguments"]
                machine_call["source_line"] = source_call["source_line"]
    need(len(outgoing[ROOT]) == 1 and outgoing[ROOT][0]["target"] == "f0",
         "one exact external wrapper entry to public f0")
    return frames, outgoing, call_rows, frame_evidence, return_count

def weighted_paths(frames, outgoing, saved):
    memo, visiting = {}, set()
    def bound(name):
        if name in memo:
            return memo[name]
        need(name not in visiting, "no recursive call cycle")
        visiting.add(name)
        child = max((bound(x["target"]) for x in outgoing[name]), default=0)
        memo[name] = frames[name]["one_frame_bound_bytes"] + child
        visiting.remove(name)
        return memo[name]
    for name in frames:
        bound(name)
    for name, frame in frames.items():
        recorded = frame["new_recursive"]
        need(memo[name] == recorded["bytes"], "exact saved recursive value: " + name)
        chain = recorded["chain"]
        need(chain and chain[0] == name and not outgoing[chain[-1]], "saved bound chain endpoints")
        for parent, child in zip(chain, chain[1:]):
            need(any(x["target"] == child for x in outgoing[parent]), "saved bound chain edge")
        need(sum(frames[x]["one_frame_bound_bytes"] for x in chain) == memo[name],
             "saved chain weighted sum")
    budget = saved["declared_budget"]
    need(budget["usable_bytes"] == 16376 and budget["canary_reserve_bytes"] == 512 and
         budget["external_overhead_reserve_bytes"] == 512 and
         budget["fixed_frame_limit_bytes"] == 15352 and
         budget["budget_unchanged"] is True, "unchanged declared 15352-byte limit")
    need(memo[ROOT] == saved["new_conditional_export_bound"]["bytes"] == 15136 and
         budget["fixed_frame_limit_bytes"] - memo[ROOT] == saved["margin_bytes"] == 216,
         "same complete conditional export bound")

    def describe(names, call_rows):
        need(len(call_rows) == len(names) - 1, "path edge count")
        sp, details, allocations = 0, [], 0
        for i, name in enumerate(names):
            frame = frames[name]
            allocation = frame["allocation_bytes"]
            rbp = sp - 16
            low = rbp - allocation
            details.append({"name": name, "allocation": allocation,
                            "incoming_CALL_return": [sp - 8, sp],
                            "saved_RBP": [sp - 16, sp - 8],
                            "RBP": rbp, "locals": [low, rbp],
                            "next_call_SP": low,
                            "outgoing_call": call_rows[i]["address"] if i < len(call_rows) else None})
            allocations += allocation
            sp = low
        need(-sp == sum(frames[x]["one_frame_bound_bytes"] for x in names), "path interval/weight sum")
        return {"chain": names, "CALL_text_offsets": [x["address"] for x in call_rows],
                "bytes": -sp, "allocation_bytes": allocations,
                "control_qwords": 2 * len(names), "control_bytes": 16 * len(names),
                "reference": "External SP immediately before the CALL into export_wrapper_f0; coordinate 0.",
                "frames": details,
                "scope": "Syntactic callgraph path, not a proved jointly feasible execution path."}

    def maximizing(name, names, edges):
        selected = [edge for edge in outgoing[name]
                    if frames[name]["one_frame_bound_bytes"] + memo[edge["target"]] == memo[name]]
        if not selected:
            return [describe(names, edges)]
        results = []
        for edge in selected:
            results.extend(maximizing(edge["target"], names + [edge["target"]], edges + [edge]))
        need(len(results) <= 64, "bounded maximum witness count")
        return results
    longest = maximizing(ROOT, [ROOT], [])
    need(all(x["bytes"] == 15136 for x in longest), "all maximum witnesses")

    def prefixes(target, node, names, edges):
        if node == target:
            return [(names, edges)]
        result = []
        for edge in outgoing[node]:
            result.extend(prefixes(target, edge["target"], names + [edge["target"]], edges + [edge]))
        need(len(result) <= 64, "bounded upstream path count")
        return result
    target_paths = {}
    for caller, site in TARGETS.items():
        selected = [x for x in outgoing[caller] if x["address"] == site]
        need(len(selected) == 1 and selected[0]["target"] == "f38", "exact requested selector site")
        helper = outgoing["f38"]
        need(len(helper) == 1 and helper[0]["target"] == "f39" and helper[0]["address"] == 71764,
             "exact helper nested call")
        all_paths = [describe(names + ["f38", "f39"], edges + selected + helper)
                     for names, edges in prefixes(caller, ROOT, [ROOT], [])]
        need(all_paths, "target site syntactically reachable from export")
        target_paths[caller] = {
            "site": site, "local_direct_selector_peak": frames[caller]["one_frame_bound_bytes"] + memo["f38"],
            "complete_caller_recursive_peak": memo[caller],
            "maximum_export_path_through_this_exact_site": max(x["bytes"] for x in all_paths),
            "all_upstream_callsite_paths": sorted(all_paths, key=lambda x: (-x["bytes"], x["CALL_text_offsets"]))
        }
    need({k: v["maximum_export_path_through_this_exact_site"] for k, v in target_paths.items()} ==
         {"f12": 13568, "f10": 11328, "f31": 9504}, "three exact site path maxima")
    need(target_paths["f10"]["local_direct_selector_peak"] == 4032 and
         target_paths["f10"]["complete_caller_recursive_peak"] == 6272,
         "direct f10 selector call is distinguished from f10-to-f12 recursion")
    return {"all_33_recursive_values_recomputed": [{"name": n, "bytes": memo[n]} for n in frames],
            "no_recursion_in_complete_saved_callgraph": True,
            "complete_export_bound": memo[ROOT], "declared_limit": 15352, "margin": 216,
            "maximizing_callsite_witnesses": longest, "target_sites": target_paths,
            "recurrence": "B(f)=allocation(f)+8 entry return+8 saved RBP+max child B",
            "RET_accounting": "RET consumes the already-counted entry-return qword. It does not allocate a second return qword.",
            "argument_and_result_accounting": "Caller-owned vectors/results are inside its allocation; they are not added a second time.",
            "branch_feasibility_established": False}, memo

def connect_geometry(saved, geometry, activation, frames, outgoing, bounds, call_rows):
    need(geometry["schema"] == "heptakernel.ready-selector-three-callers-independent-geometry.v1" and
         geometry["status"] == "CONDITIONAL_ABI_GEOMETRY_REVIEWED", "saved geometry review status")
    need(triple(geometry["prior_complete_object_differential_result"]) == triple(PINS["stack"]),
         "geometry binds same complete stack result")
    for key, role in (("object", "object"), ("source", "source"), ("old_listing", "listing")):
        need(triple(geometry["source_and_raw_window_evidence"]["inputs"][key]) == triple(PINS[role]),
             "geometry same whole input " + role)
    need(activation["status"] == "FIXED_MACHINE_PATHS_AND_FLAGS_ORIGINS_CONSISTENT" and
         activation["complete_input_and_method_postreads_equal"] is True, "saved complete activation join")
    need(triple(activation["bindings"]["shared_inputs"]["source"]) == triple(PINS["source"]) and
         triple(activation["bindings"]["shared_inputs"]["object"]) == triple(PINS["object"]),
         "activation whole source/object binding")
    need(triple(geometry["helper_saved_actual_result"]) == triple(activation["bindings"]["machine_result"]) and
         triple(geometry["helper_contract_source"]) == triple(activation["bindings"]["machine_source"]),
         "same revised helper proof/contract")
    span = activation["activation_join"]["f38_and_nested_f39"]["covered_half_open_span"]
    need(span == [-2192, 16] and span[1] - span[0] == bounds["f38"] == 2208 and
         bounds["f39"] == 816, "same complete helper activation versus recursive bound")
    sites = unique(geometry["sites"], "caller")
    need(set(sites) == set(TARGETS), "three fixed caller sites")
    joined = []
    for caller, address in TARGETS.items():
        record = sites[caller]
        call = next(x for x in outgoing[caller] if x["address"] == address)
        allocation = frames[caller]["allocation_bytes"]
        child_rbp = -allocation - 16
        child_span = [child_rbp + span[0], child_rbp + span[1]]
        need(record["call"] == address and record["F"] == allocation and
             record["pre_call_SP"] == -allocation and record["callee_RBP"] == child_rbp,
             "caller frame to helper frame-base relation")
        need(record["complete_child_activation_interval"] == child_span ==
             [-allocation - bounds["f38"], -allocation], "complete nested child activation/stack cost")
        need(record["argument_cells"] == call["argument_cells_relative_caller_RBP"] and
             record["argument_convex_hull"] == call["argument_span"] and
             record["output_cell"] == call["result_cell"] and
             record["argument_actual_read_bytes"] == 24, "all three argument qwords and output cell")
        need(record["slot_labels"] == call["source_argument_names"], "source argument names in exact order")
        partitions = sorted(x["interval"] for x in record["child_partitions"])
        need(partitions[0][0] == child_span[0] and partitions[-1][1] == child_span[1] and
             all(a[1] == b[0] for a, b in zip(partitions, partitions[1:])),
             "six complete helper activation partitions without gaps/overlaps")
        need(all(low >= child_span[1] and high <= 0 for low, high in
                 record["argument_cells"] + [record["output_cell"]]) and
             record["caller_control_interval"] == [0, 16], "geometric stack/vector/control separation")
        joined.append({
            "caller": caller, "block": call["source_block"], "site": address,
            "argument_names": call["source_argument_names"],
            "source_call_line": call["source_line"],
            "caller_frame_allocation": allocation, "caller_RBP_coordinate": 0,
            "pre_CALL_RSP": -allocation, "helper_RBP": child_rbp,
            "helper_complete_activation": child_span,
            "helper_control_and_local_partitions": record["child_partitions"],
            "argument_cells": record["argument_cells"], "argument_hull": record["argument_convex_hull"],
            "argument_actual_bytes": 24, "argument_stride": 16, "output_cell": record["output_cell"],
            "caller_saved_control": [0, 16],
            "local_direct_selector_peak_before_caller_entry_CALL": allocation + 16 + bounds["f38"],
            "prior_value_and_callsite_reachability_are_retained_preconditions": True
        })
    all_vector_separations = []
    for call in call_rows:
        caller, child = call["caller"], call["target"]
        allocation = frames[caller]["allocation_bytes"]
        interval = [-allocation - bounds[child], -allocation]
        need(all(low >= interval[1] for low, high in
                 call["argument_cells_relative_caller_RBP"] + [call["result_cell"]]),
             "each compiler vector/result lies above the full child stack interval")
        all_vector_separations.append({"call": call["address"], "caller": caller, "callee": child,
                                       "child_full_recursive_interval_relative_caller_RBP": interval,
                                       "compiler_vector_and_result_separate": True})
    return {"same_callee_complete_activation_length_and_recursive_bound": True,
            "helper_bytes_including_four_control_qwords": 2208,
            "target_sites": joined, "all_42_saved_vector_separations": all_vector_separations,
            "window_method_reexecuted": False,
            "geometry_source_value_preconditions": geometry["preconditions"],
            "geometry_not_established": geometry["not_established"]}

def run():
    need(sys.implementation.name == "cpython" and sys.flags.isolated and sys.flags.ignore_environment and
         sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize and
         __debug__ and len(sys.argv) == 1, "fixed isolated pure-data invocation")
    method = stable_read(Path(__file__))
    raw, paths = {}, {}
    for role, pin in PINS.items():
        path = Path(pin["path"]) if "path" in pin else BASE / pin["file"]
        paths[role] = path
        raw[role] = stable_read(path)
        need(ident(raw[role]) == triple(pin), "whole pinned input " + role)
    saved, geometry, activation = (read_json(raw[name]) for name in ("stack", "geometry", "activation_join"))
    text, records, index, functions, source_calls = whole_bytes_and_source(raw, saved)
    frames, outgoing, calls, frame_evidence, return_count = frame_graph(text, records, index, functions, source_calls, saved)
    weighted, bounds = weighted_paths(frames, outgoing, saved)
    connection = connect_geometry(saved, geometry, activation, frames, outgoing, bounds, calls)
    for role, path in paths.items():
        need(stable_read(path) == raw[role], "complete input postread " + role)
    need(stable_read(Path(__file__)) == method, "complete method postread")
    return {
        "schema": "heptakernel.ready-selector-caller-stack-evidence-link.v1",
        "status": "CONDITIONAL_CALLGRAPH_STACK_AND_SELECTOR_SITE_LINK_PASS",
        "method": ident(method), "inputs": {role: triple(pin) for role, pin in PINS.items()},
        "summary": {"source_functions": 32, "machine_frames": 33,
                    "source_calls": 41, "machine_calls": len(calls), "ordinary_RET_sites": return_count,
                    "saved_listing_instructions": len(records), "whole_text_bytes": len(text),
                    "complete_export_upper_bound_bytes": weighted["complete_export_bound"],
                    "declared_fixed_frame_limit_bytes": weighted["declared_limit"], "margin_bytes": weighted["margin"],
                    "maximizing_callsite_paths": len(weighted["maximizing_callsite_witnesses"]),
                    "target_site_maxima": {k: v["maximum_export_path_through_this_exact_site"]
                                           for k, v in weighted["target_sites"].items()},
                    "control_qwords_per_activation": 2, "new_data_checks": 1,
                    "old_analyzer_or_decoder_or_window_method_calls": 0, "target_execution": 0},
        "whole_saved_source_listing_and_object_relation": {
            "source_header": "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf",
            "public_exports": ["f0"], "all_32_full_source_function_identities_equal": True,
            "all_41_source_calls_match_ordered_machine_vector_records": True,
            "whole_old_listing_raw_text_plus_three_frozen_rel32_replacements_equals_new_text": True,
            "reverse_complete_old_object_identity_equal": True,
            "all_33_prologues_and_104_LEAVE_RET_pairs_bound_to_current_bytes": True,
            "normal_internal_RSP_CFG_balance_inherited_from_saved_analysis": True},
        "complete_frame_records": frame_evidence,
        "complete_call_records": calls,
        "weighted_callgraph": weighted, "caller_geometry_connection": connection,
        "retained_stack_model_conditions": saved["model_conditions"],
        "retained_stack_qualification": saved["qualification"],
        "observed_source_context": {
            "public_f0_x86_operations": sorted({x.decode("ascii") for x in re.findall(rb"= (x86\.[A-Za-z0-9_.]+)\(", functions["f0"])}),
            "public_f0_has_no_new_user_mode_runtime_qualification": True,
            "f32_call_blocks": [{"block": x["block"], "target": x["target"]} for x in source_calls["f32"]],
            "f17_call_blocks": [{"block": x["block"], "target": x["target"]} for x in source_calls["f17"]],
            "f10_call_blocks": [{"block": x["block"], "target": x["target"]} for x in source_calls["f10"]]},
        "findings": [
            "No omitted CALL return or saved-RBP qword was found in the saved recurrence; each complete activation contributes allocation+16 bytes.",
            "The 15136-byte global callgraph maximum is on the f9/f6/f4 rollback branch; the three requested selector-site maxima are lower.",
            "The f10 direct selector site has a 4032-byte caller-local peak, while its complete recursive 6272-byte bound is through f12.",
            "Callgraph maxima and paths are syntactic upper-bound witnesses; their branch predicates have not been proved jointly feasible.",
            "Vector containment is relative stack geometry, not concrete virtual/physical nonaliasing or proof of prior caller values.",
            "The 216-byte margin uses unchanged declared 512-byte canary and 512-byte external-overhead reserves; neither reserve has been measured by this check."
        ],
        "complete_input_and_method_postreads_equal": True,
        "scope": {"saved_data_and_source_only": True, "new_instruction_decoder": False,
                  "old_checker_or_analyzer_reexecution": False, "three_window_method_reexecution": False,
                  "compiler_execution": False, "CPU_emulation": False, "target_execution": False,
                  "guest_execution": False, "runtime_stack_qualification": False,
                  "historical_196_case_reuse": False, "refs_written": False}
    }

def main():
    output = BASE / "data-01"
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        result = run()
        raw = (json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
        write_new(output / "stack-link-report.json", raw)
        print(json.dumps({"status": result["status"], "report": ident(raw), "summary": result["summary"],
                          "complete_postreads_equal": True}, sort_keys=True), flush=True)
        return 0
    except BaseException as exc:
        failure = {"status": "FAIL", "type": type(exc).__name__, "message": str(exc),
                   "successful_report_if_present_is_invalid": True}
        try:
            write_new(output / "failure.json", (json.dumps(failure, indent=2, sort_keys=True) + "\n").encode("ascii"))
        except BaseException as marker:
            print("failure marker error: " + str(marker), file=sys.stderr)
        print("FAILED " + type(exc).__name__ + ": " + str(exc), file=sys.stderr, flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
