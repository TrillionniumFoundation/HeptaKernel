#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Must-defined flag-origin analysis of three frozen caller-prefix data records.

This tool reads saved bytes/JSON only. It does not import project code, invoke a decoder,
evaluate a CPU state, or invoke a compiler, target, or guest.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import stat
import sys
import traceback

REPORT_PIN = {"bytes": 2384272, "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520",
              "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378"}
DECODER_PIN = {"bytes": 53756, "git_blob": "e50502bd71132f7e8d4d973bb912dc99105fb20c",
               "sha256": "5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349"}
SOURCE_PIN = {"bytes": 85613, "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a",
              "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5"}
OBJECT_PIN = {"bytes": 73120, "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
              "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469"}
PREFIXES = (
    {"name": "f12", "start": 22013, "end": 23664, "call": 23659,
     "full_end": 25073, "instructions": 274, "boundary_edges": 4, "traps": 3},
    {"name": "f10", "start": 25073, "end": 27052, "call": 27047,
     "full_end": 27612, "instructions": 309, "boundary_edges": 6, "traps": 0},
    {"name": "f31", "start": 56698, "end": 57743, "call": 57738,
     "full_end": 58697, "instructions": 177, "boundary_edges": 2, "traps": 6},
)
FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
READS = {"setb": ("CF",), "setbe": ("CF", "ZF"),
         "sete": ("ZF",), "setne": ("ZF",), "jb": ("CF",), "je": ("ZF",)}
PRESERVING = frozenset(("push", "mov", "movabs", "lea", "movzbl",
                       "setb", "setbe", "sete", "setne", "jb", "je", "jmp"))
ARITHMETIC = frozenset(("cmp", "sub"))
LOGICAL = frozenset(("and", "test"))
SHIFTS = frozenset(("shl", "shr"))
TERMINALS = frozenset(("call", "ud2"))
ALLOWED = PRESERVING | ARITHMETIC | LOGICAL | SHIFTS | TERMINALS
MAX_SOURCE = 128 * 1024
MAX_OUTPUT = 8 * 1024 * 1024
MAX_QUEUE_STEPS = 100000
SCOPE = {
    "saved_data_only": True, "CPU_execution": False, "CPU_emulation": False,
    "decoder_or_old_flags_method_invoked": False, "compiler_invoked": False,
    "target_or_guest_invoked": False, "flag_values_computed": False,
    "branch_feasibility_proved": False, "HIA_value_equivalence_proved": False,
    "boundary_exit_reentry_covered": False, "callee_or_return_flags_qualified": False,
    "full_caller_or_kernel_qualified": False,
}

class Refusal(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise Refusal(message)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def whole_read(path, limit, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= limit,
                "bounded regular input required")
        pieces, total = [], 0
        while True:
            part = os.read(fd, min(65536, limit + 1 - total))
            if not part:
                break
            pieces.append(part)
            total += len(part)
            require(total <= limit, "input exceeds whole-read bound")
        after = os.fstat(fd)
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size,
                            s.st_mtime_ns, s.st_ctime_ns)
        require(fields(before) == fields(after) and total == before.st_size,
                "input changed during whole read")
        raw = b"".join(pieces)
        require(expected is None or ident(raw) == expected, "whole input identity mismatch")
        return raw
    finally:
        os.close(fd)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def forbidden_json_number(value):
    raise Refusal("non-integer JSON number or constant: " + value)

def exact_json(raw):
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique_object,
                      parse_int=int, parse_float=forbidden_json_number,
                      parse_constant=forbidden_json_number)

def small_int(value, lo, hi, label):
    require(type(value) is int and lo <= value <= hi, "bad bounded integer: " + label)
    return value

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

def new_file(path, raw):
    require(len(raw) <= MAX_OUTPUT, "output cap")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        done = 0
        while done < len(raw):
            count = os.write(fd, raw[done:])
            require(count > 0, "short output write")
            done += count
        os.fsync(fd)
    finally:
        os.close(fd)
    require(whole_read(path, MAX_OUTPUT, ident(raw)) == raw, "output readback")
    return ident(raw)

def expected_annotation(mnemonic):
    # Independent declarative flag table, not imported from the decoder.
    row = {"read": list(READS.get(mnemonic, ())), "defined": [],
           "constant": {}, "undefined": [], "preserved": list(FLAGS),
           "conditional": None}
    if mnemonic in ARITHMETIC:
        row.update(defined=list(FLAGS), preserved=[])
    elif mnemonic in LOGICAL:
        row.update(defined=["PF", "ZF", "SF"], constant={"CF": 0, "OF": 0},
                   undefined=["AF"], preserved=[])
    elif mnemonic in SHIFTS:
        row.update(preserved=[], conditional={
            "effective_count": "CL & 63",
            "count_zero": {"preserved": list(FLAGS)},
            "count_nonzero": {"defined": ["CF", "PF", "ZF", "SF"], "undefined": ["AF"]},
            "count_one": {"OF": "MSB(result) xor CF" if mnemonic == "shl" else "MSB(original_operand)"},
            "count_gt_one": {"undefined": ["OF"]}})
    return row

def validate_row(row, prefix, expected_offset):
    require(type(row) is dict and row["prefix"] == prefix["name"], "instruction prefix")
    at = small_int(row["text_offset"], prefix["start"], prefix["end"] - 1, "offset")
    size = small_int(row["size"], 1, 15, "instruction size")
    require(at == expected_offset and row["next_offset"] == at + size <= prefix["end"],
            "contiguous complete instruction span")
    raw_hex = row["raw_hex"]
    require(type(raw_hex) is str and re.fullmatch(r"[0-9a-f]{2,30}", raw_hex) is not None
            and len(raw_hex) == size * 2, "complete lowercase raw instruction hex")
    mnemonic = row["mnemonic"]
    require(mnemonic in ALLOWED and row["flags"] == expected_annotation(mnemonic),
            "independent flag annotation table mismatch")
    if mnemonic in ARITHMETIC | LOGICAL | SHIFTS:
        require(row["operand_width"] == 64, "flag-generating width")
    if mnemonic in SHIFTS:
        operands = row["operands"]
        require(row["raw_hex"] == ("48d3e0" if mnemonic == "shl" else "48d3e8") and len(operands) == 2,
                "fixed 64-bit CL shift encoding")
        require(operands[0]["kind"] == "register" and operands[0]["name"] == "rax"
                and operands[0]["width"] == 64 and operands[1]["kind"] == "register"
                and operands[1]["name"] == "cl" and operands[1]["width"] == 8,
                "64-bit count mask premise")
    return bytes.fromhex(raw_hex)

def edge_projection(edge):
    keys = ("from", "to", "kind", "coverage", "target_instruction_decoded_here")
    require(all(key in edge for key in keys), "complete saved CFG edge")
    require(type(edge["from"]) is int and
            (type(edge["to"]) is int or edge["to"] == "#UD"), "CFG endpoint type")
    require(type(edge["target_instruction_decoded_here"]) is bool, "coverage bool")
    return tuple(edge[key] for key in keys)

def reconstruct_cfg(prefix, body, saved):
    nodes = {row["text_offset"]: row for row in body}
    successors = {at: [] for at in nodes}
    predecessors = {at: [] for at in nodes}
    edges = []
    def add(at, target, kind, special=None):
        if special is not None:
            coverage = special
            decoded = False
        elif target in nodes:
            coverage, decoded = "within_decoded_prefix", True
        else:
            require(type(target) is int and prefix["end"] <= target < prefix["full_end"],
                    "outside edge must be explicit later same-function boundary")
            coverage, decoded = "boundary_exit", False
        edge = {"from": at, "to": target, "kind": kind, "coverage": coverage,
                "target_instruction_decoded_here": decoded}
        edges.append(edge)
        if decoded:
            require(kind not in ("direct_call", "normal_call_return_continuation"),
                    "no CALL or return continuation propagation")
            successors[at].append(target)
            predecessors[target].append(at)
    for row in body:
        at, end, op = row["text_offset"], row["next_offset"], row["mnemonic"]
        control = row["control"]
        if op in ("jb", "je", "jmp", "call"):
            raw = bytes.fromhex(row["raw_hex"])
            if op in ("call", "jmp"):
                require(len(raw) == 5 and raw[0] == (0xe8 if op == "call" else 0xe9),
                        "direct-control framing")
                displacement = int.from_bytes(raw[1:], "little", signed=True)
            elif op == "jb":
                require(len(raw) == 2 and raw[0] == 0x72, "JB framing")
                displacement = int.from_bytes(raw[1:], "little", signed=True)
            else:
                require(len(raw) == 6 and raw[:2] == b"\x0f\x84", "JE framing")
                displacement = int.from_bytes(raw[2:], "little", signed=True)
            target = end + displacement
            require(control["target"] == target and len(row["operands"]) == 1
                    and row["operands"][0]["kind"] == "relative_target"
                    and row["operands"][0]["text_offset"] == target,
                    "raw displacement and saved target")
        else:
            target = None
            require(control["target"] is None, "non-control target")
        if op == "call":
            require(at == prefix["call"] and end == prefix["end"] and target == 70373,
                    "only final CALL to f38")
            expected = {"kind": "direct_call", "target": target, "fallthrough": end,
                        "call_fallthrough_requires_normal_return": True, "trap": None}
            add(at, target, "direct_call", "callee_outside_decoded_prefix")
            add(at, end, "normal_call_return_continuation", "boundary_exit")
        elif op == "ud2":
            require(row["raw_hex"] == "0f0b", "UD2 framing")
            expected = {"kind": "trap", "target": None, "fallthrough": None,
                        "call_fallthrough_requires_normal_return": False, "trap": "#UD"}
            add(at, "#UD", "trap_terminal", "architectural_terminal")
        elif op == "jmp":
            expected = {"kind": "direct_jump", "target": target, "fallthrough": None,
                        "call_fallthrough_requires_normal_return": False, "trap": None}
            add(at, target, "direct_jump")
        elif op in ("je", "jb"):
            expected = {"kind": "conditional_branch", "target": target, "fallthrough": end,
                        "call_fallthrough_requires_normal_return": False, "trap": None}
            add(at, target, "conditional_branch")
            add(at, end, "fallthrough")
        else:
            expected = {"kind": "fallthrough", "target": None, "fallthrough": end,
                        "call_fallthrough_requires_normal_return": False, "trap": None}
            require(end in nodes, "ordinary instruction cannot silently leave prefix")
            add(at, end, "fallthrough")
        require(control == expected, "complete saved control record differs")
    actual_keys = [edge_projection(edge) for edge in edges]
    saved_keys = [edge_projection(edge) for edge in saved["edges"]]
    require(len(set(actual_keys)) == len(actual_keys) and len(set(saved_keys)) == len(saved_keys)
            and set(actual_keys) == set(saved_keys), "complete independently reconstructed CFG")
    boundary = [edge for edge in edges if edge["coverage"] == "boundary_exit"]
    calls = [edge for edge in edges if edge["kind"] == "direct_call"]
    traps = [edge["from"] for edge in edges if edge["to"] == "#UD"]
    require(len(boundary) == prefix["boundary_edges"] and len(calls) == 1
            and len(traps) == prefix["traps"], "fixed boundary inventory")
    require({edge_projection(x) for x in boundary} ==
            {edge_projection(x) for x in saved["boundary_exits"]}, "all saved boundaries")
    require({edge_projection(x) for x in calls} ==
            {edge_projection(x) for x in saved["direct_calls"]}, "all saved CALLs")
    require(sorted(traps) == sorted(saved["trap_sites"]), "all saved traps")
    return nodes, successors, predecessors, edges

def admit_report(report):
    require(report["schema"] == "heptakernel.ready-selector-three-caller-prefix-data-decode.v1"
            and report["status"] == "FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS",
            "fixed successful data report schema/status")
    require(report["method"] == DECODER_PIN and report["inputs"]["source"] == SOURCE_PIN
            and report["inputs"]["object"] == OBJECT_PIN, "source/object/decoder binding")
    require(report["complete_postreads_equal"] is True
            and report["requires_successful_original_terminal"] is True,
            "fixed report custody assertions")
    require(report["instruction_count"] == 760 and report["prefix_bytes"] == 4675,
            "fixed report total")
    require(all(value is False for value in report["scope"].values()),
            "decoder report did not assert source or execution qualifications")
    require(len(report["instructions"]) == 760 and len(report["prefixes"]) == 3
            and len(report["graph"]["prefixes"]) == 3, "complete prefix records")
    saved_ranges = {p["name"]: p for p in report["prefixes"]}
    saved_graphs = {p["name"]: p for p in report["graph"]["prefixes"]}
    require(set(saved_ranges) == set(saved_graphs) == {"f12", "f10", "f31"}, "unique prefix names")
    groups = []
    expected_names = []
    for prefix in PREFIXES:
        name = prefix["name"]
        body = [row for row in report["instructions"] if row["prefix"] == name]
        require(len(body) == prefix["instructions"], "complete body count")
        at, fragments = prefix["start"], []
        for row in body:
            fragments.append(validate_row(row, prefix, at))
            at = row["next_offset"]
            expected_names.append(name)
        require(at == prefix["end"], "complete final instruction")
        declared = saved_ranges[name]
        require(all(declared[k] == prefix[k] for k in ("start", "end", "call", "full_end", "instructions"))
                and declared["identity"] == ident(b"".join(fragments)), "whole prefix raw identity")
        saved = saved_graphs[name]
        require(saved["name"] == name and saved["start"] == prefix["start"]
                and saved["end"] == prefix["end"], "saved graph interval")
        graph = reconstruct_cfg(prefix, body, saved)
        groups.append((prefix, body, graph))
    require([row["prefix"] for row in report["instructions"]] == expected_names,
            "full ordered prefix partition")
    require(sum(len(READS.get(row["mnemonic"], ())) for row in report["instructions"]) == 46
            and sum(bool(READS.get(row["mnemonic"], ())) for row in report["instructions"]) == 43,
            "all fixed CF/ZF consumer sites and reads")
    require(sum(row["mnemonic"] in SHIFTS for row in report["instructions"]) == 9,
            "all fixed shifts")
    return groups

def build_rules(prefix, body):
    catalog = {}
    def origin(at, flag, kind, condition, constant=None):
        token = prefix["name"] + ":" + ("entry" if at is None else str(at)) + ":" + flag + ":" + kind + ":" + condition
        record = {"token": token, "prefix": prefix["name"], "flag": flag,
                  "writer_offset": at, "kind": kind, "condition": condition,
                  "constant_value": constant, "is_defined": kind in ("DEFINED", "CONSTANT")}
        require(token not in catalog or catalog[token] == record, "origin identity collision")
        catalog[token] = record
        return token
    seed = tuple(frozenset((origin(None, flag, "UNKNOWN_ENTRY", "entry"),)) for flag in FLAGS)
    rules = {}
    for row in body:
        at, op = row["text_offset"], row["mnemonic"]
        if op in TERMINALS:
            rules[at] = None
            continue
        per_flag = []
        for flag in FLAGS:
            preserve, generated = True, []
            if op in ARITHMETIC:
                preserve = False
                generated.append(origin(at, flag, "DEFINED", "normal"))
            elif op in LOGICAL:
                preserve = False
                if flag in ("CF", "OF"):
                    generated.append(origin(at, flag, "CONSTANT", "normal", 0))
                elif flag == "AF":
                    generated.append(origin(at, flag, "UNDEFINED", "normal"))
                else:
                    generated.append(origin(at, flag, "DEFINED", "normal"))
            elif op in SHIFTS:
                # Count zero preserves every incoming origin. All possible
                # 64-bit CL counts remain: 0, 1, and 2..63. No value is guessed.
                if flag in ("CF", "PF", "ZF", "SF"):
                    generated.append(origin(at, flag, "DEFINED", "count_1_to_63"))
                elif flag == "AF":
                    generated.append(origin(at, flag, "UNDEFINED", "count_1_to_63"))
                else:
                    generated.append(origin(at, flag, "DEFINED", "count_1"))
                    generated.append(origin(at, flag, "UNDEFINED", "count_2_to_63"))
            else:
                require(op in PRESERVING, "unaccounted flag semantics")
            per_flag.append((preserve, frozenset(generated)))
        rules[at] = tuple(per_flag)
    return catalog, seed, rules

def merge_states(left, right):
    if left is None:
        return right
    if right is None:
        return left
    return tuple(a | b for a, b in zip(left, right))

def apply_rules(incoming, rules):
    if incoming is None or rules is None:
        return None
    require(len(incoming) == len(rules) == len(FLAGS) and all(incoming),
            "reachable state has one nonempty set per flag")
    return tuple((incoming[i] if preserve else frozenset()) | generated
                 for i, (preserve, generated) in enumerate(rules))

def structural_reachability(entry, successors):
    seen, todo = set(), [entry]
    while todo:
        at = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        todo.extend(successors[at])
    return seen

def forward_fixed_point(entry, nodes, successors, predecessors, seed, rules):
    incoming = {at: None for at in nodes}
    outgoing = {at: None for at in nodes}
    incoming[entry] = seed
    queue, queued = collections.deque((entry,)), {entry}
    steps = 0
    while queue:
        at = queue.popleft()
        queued.remove(at)
        steps += 1
        require(steps <= MAX_QUEUE_STEPS, "finite data-flow work bound exceeded")
        after = apply_rules(incoming[at], rules[at])
        if outgoing[at] == after:
            continue
        outgoing[at] = after
        for target in successors[at]:
            merged = merge_states(incoming[target], after)
            if merged != incoming[target]:
                incoming[target] = merged
                if target not in queued:
                    queue.append(target)
                    queued.add(target)
    reachable = structural_reachability(entry, successors)
    require({at for at in nodes if incoming[at] is not None} == reachable,
            "forward reachability differs from independent graph walk")
    for at in nodes:
        expected = seed if at == entry else None
        for pred in predecessors[at]:
            expected = merge_states(expected, outgoing[pred])
        require(expected == incoming[at], "fixed-point predecessor/seed equation")
        require(apply_rules(incoming[at], rules[at]) == outgoing[at], "fixed-point transfer equation")
        if rules[at] is None:
            require(not successors[at] and outgoing[at] is None, "CALL/UD2 is a hard endpoint")
    return incoming, outgoing, reachable, steps

def backward_origins(entry, site, flag_index, predecessors, reachable, seed, rules):
    # Separate backwards kill/gen search. No forward flag set is consulted.
    pending, visited, found = [site], set(), set()
    while pending:
        at = pending.pop()
        if at in visited:
            continue
        visited.add(at)
        if at == entry:
            found.update(seed[flag_index])
        for pred in predecessors[at]:
            if pred not in reachable:
                continue
            rule = rules[pred]
            require(rule is not None, "backwards walk cannot cross CALL/UD2")
            preserve, generated = rule[flag_index]
            found.update(generated)
            if preserve:
                pending.append(pred)
    return frozenset(found), sorted(visited)

def origin_witness(origin, site, flag_index, entry, successors, incoming, outgoing, rules):
    # Conservative CFG path, not a feasible CPU trace or value evaluation.
    token, writer = origin["token"], origin["writer_offset"]
    queue, paths = collections.deque(), {}
    if writer is None:
        require(token in incoming[entry][flag_index], "entry-origin seed")
        queue.append(entry)
        paths[entry] = [entry]
    else:
        require(rules[writer] is not None and token in rules[writer][flag_index][1],
                "origin is generated at writer")
        for target in successors[writer]:
            if incoming[target] is not None and token in incoming[target][flag_index] and target not in paths:
                paths[target] = [writer, target]
                queue.append(target)
    while queue:
        at = queue.popleft()
        if at == site:
            return paths[at]
        after = outgoing[at]
        if after is None or token not in after[flag_index]:
            continue
        for target in successors[at]:
            if incoming[target] is not None and token in incoming[target][flag_index] and target not in paths:
                paths[target] = paths[at] + [target]
                queue.append(target)
    raise Refusal("no conservative origin-propagation witness")

def encoded_state(state):
    if state is None:
        return None
    return {flag: sorted(state[i]) for i, flag in enumerate(FLAGS)}

def check_prefix(prefix, body, graph):
    nodes, successors, predecessors, edges = graph
    catalog, seed, rules = build_rules(prefix, body)
    incoming, outgoing, reachable, steps = forward_fixed_point(
        prefix["start"], nodes, successors, predecessors, seed, rules)
    consumers, states, shifts, endpoints = [], [], [], []
    for row in body:
        at, op = row["text_offset"], row["mnemonic"]
        states.append({
            "offset": at, "size": row["size"], "raw_hex": row["raw_hex"], "mnemonic": op,
            "structurally_reachable": at in reachable,
            "predecessors": sorted(set(predecessors[at])),
            "normal_internal_successors": sorted(set(successors[at])),
            "incoming_flags": encoded_state(incoming[at]),
            "outgoing_flags": encoded_state(outgoing[at]),
            "outgoing_null_reason": ("CALL range boundary; no callee/return propagation"
                                     if op == "call" else "UD2 endpoint") if op in TERMINALS else
                                    ("structurally unreachable" if at not in reachable else None)})
        for flag in READS.get(op, ()):
            index = FLAGS.index(flag)
            if at not in reachable:
                consumers.append({"prefix": prefix["name"], "offset": at, "mnemonic": op,
                                  "flag": flag, "status": "STRUCTURALLY_UNREACHABLE",
                                  "must_defined": None, "origins": [], "witnesses": []})
                continue
            origins = incoming[at][index]
            reverse, visited = backward_origins(
                prefix["start"], at, index, predecessors, reachable, seed, rules)
            require(reverse == origins and bool(origins), "forward/backward exact origin agreement")
            records = [catalog[token] for token in sorted(origins)]
            defined = all(record["is_defined"] for record in records)
            consumers.append({
                "prefix": prefix["name"], "offset": at, "mnemonic": op, "flag": flag,
                "status": "MUST_DEFINED" if defined else "HOLD_UNKNOWN_OR_UNDEFINED",
                "must_defined": defined, "origins": records,
                "witnesses": [{"origin": record["token"],
                              "conservative_path_offsets": origin_witness(
                                  record, at, index, prefix["start"], successors, incoming, outgoing, rules)}
                             for record in records],
                "backward_origin_search_equals_forward": True,
                "backward_nodes_visited": visited,
                "entry_seed": sorted(seed[index]) if at == prefix["start"] else [],
                "incoming_predecessor_origins": [
                    {"offset": pred, "origins": sorted(outgoing[pred][index])}
                    for pred in sorted(set(predecessors[at])) if pred in reachable],
                "condition_value_or_path_feasibility_proved": False})
        if op in SHIFTS:
            shifts.append({
                "offset": at, "mnemonic": op, "effective_count": "CL & 63",
                "possible_counts_kept": {"zero": [0], "one": [1], "many_inclusive": [2, 63]},
                "count_zero": {"preserves": list(FLAGS)},
                "count_one": {"defined": ["CF", "PF", "ZF", "SF", "OF"], "undefined": ["AF"]},
                "count_many": {"defined": ["CF", "PF", "ZF", "SF"], "undefined": ["AF", "OF"]},
                "CF_width_note": "For this verified 64-bit form, every nonzero effective count is below operand width.",
                "input_value_analysis_or_guard_filtering": False,
                "incoming_flags": encoded_state(incoming[at]),
                "outgoing_flags": encoded_state(outgoing[at])})
        if op in TERMINALS:
            endpoints.append({
                "offset": at, "mnemonic": op, "incoming_flags": encoded_state(incoming[at]),
                "normal_internal_successors": [],
                "after_callee_return_flags": {flag: "UNKNOWN_OUTSIDE_RANGE" for flag in FLAGS}
                    if op == "call" else None,
                "note": ("CALL itself has no arithmetic flag definition; no callee/return effect is propagated."
                         if op == "call" else "No normal continuation through this UD2 is assumed.")})
    failures = [row for row in consumers if row["must_defined"] is False]
    return {
        "prefix": prefix["name"], "interval": [prefix["start"], prefix["end"]],
        "instruction_count": len(body), "reachable_instruction_count": len(reachable),
        "unreachable_instruction_offsets": sorted(set(nodes) - reachable),
        "consumer_sites": len({row["offset"] for row in consumers}),
        "consumer_flag_pairs": len(consumers),
        "reachable_consumer_flag_pairs": sum(row["must_defined"] is not None for row in consumers),
        "all_reachable_consumer_reads_must_defined": not failures,
        "origin_catalog": [catalog[token] for token in sorted(catalog)],
        "independently_reconstructed_edges": edges,
        "normal_internal_edge_count": sum(len(x) for x in successors.values()),
        "outside_edges": [edge for edge in edges if edge["coverage"] != "within_decoded_prefix"],
        "data_flow_work_steps": steps, "fixed_point_equations_checked": True,
        "entry_flags_unknown": encoded_state(seed), "instruction_flag_states": states,
        "consumers": consumers, "shift_cases": shifts, "terminal_boundaries": endpoints,
        "failures": failures,
        "path_model": "All internal branch alternatives retained; no feasibility pruning; no outside-range reentry."}

def finite_data_controls():
    # Abstract origin sets only: these are not instruction/CPU executions.
    prefix = {"name": "synthetic_data_only"}
    body = [{"text_offset": 0, "mnemonic": "cmp"},
            {"text_offset": 1, "mnemonic": "shr"},
            {"text_offset": 2, "mnemonic": "call"}]
    catalog, seed, rules = build_rules(prefix, body)
    compared, shifted = apply_rules(seed, rules[0]), apply_rules(seed, rules[1])
    require(all(all(catalog[t]["is_defined"] for t in group) for group in compared),
            "control: comparison defines all six")
    for i, flag in enumerate(FLAGS):
        require(seed[i] <= shifted[i], "control: count zero preserves unknown origin")
    require(any(catalog[t]["kind"] == "UNDEFINED" and catalog[t]["condition"] == "count_2_to_63"
                for t in shifted[FLAGS.index("OF")]), "control: many-count OF remains undefined")
    require(any(catalog[t]["kind"] == "UNDEFINED" for t in shifted[FLAGS.index("AF")]),
            "control: nonzero AF remains undefined")
    merged = merge_states(compared, seed)
    require(any(not catalog[t]["is_defined"] for t in merged[FLAGS.index("CF")])
            and any(catalog[t]["is_defined"] for t in merged[FLAGS.index("CF")]),
            "control: join cannot discard unknown predecessor")
    require(apply_rules(compared, rules[2]) is None, "control: CALL has no returned state")
    return [
        {"name": "zero_and_many_shift_alternatives", "status": "PASS_DATA",
         "meaning": "Unknown zero-count input and undefined OF/AF alternatives remain."},
        {"name": "branch_join_keeps_unknown_origin", "status": "PASS_DATA",
         "meaning": "One defined predecessor does not make an unknown predecessor defined."},
        {"name": "CALL_boundary_stops_propagation", "status": "PASS_DATA",
         "meaning": "No callee-return flags are manufactured from CALL entry."}]

def run(decoded_path, output):
    method_path = os.path.abspath(__file__)
    method_raw = whole_read(method_path, MAX_SOURCE)
    decoded_raw = whole_read(decoded_path, REPORT_PIN["bytes"], REPORT_PIN)
    decoded = exact_json(decoded_raw)
    groups = admit_report(decoded)
    results = [check_prefix(prefix, body, graph) for prefix, body, graph in groups]
    controls = finite_data_controls()
    require(whole_read(decoded_path, REPORT_PIN["bytes"], REPORT_PIN) == decoded_raw,
            "whole saved-report postread changed")
    require(whole_read(method_path, MAX_SOURCE, ident(method_raw)) == method_raw,
            "whole checker source postread changed")
    passed = all(row["all_reachable_consumer_reads_must_defined"] for row in results)
    report = {
        "schema": "heptakernel.ready-caller-prefix-flags-reaching-definitions.v1",
        "status": "ALL_REACHABLE_CF_ZF_READS_MUST_DEFINED" if passed else "HOLD_UNKNOWN_OR_UNDEFINED_CF_ZF",
        "method": ident(method_raw), "decoded_report": REPORT_PIN,
        "upstream_identities_from_fixed_report": {
            "decoder": DECODER_PIN, "source": SOURCE_PIN, "object": OBJECT_PIN},
        "analysis": {
            "type": "Finite may-reaching-origin sets with must-defined consumer check",
            "entry": "Each of the six arithmetic flags starts UNKNOWN separately in each prefix.",
            "join": "Union retains every origin from every normal internal predecessor.",
            "shifts": "Unknown 64-bit effective count retains 0, 1, and 2..63 alternatives.",
            "CF_shift_width": "All nonzero effective 64-bit counts are less than the 64-bit operand width.",
            "undefined": "AF undefined after nonzero shifts; OF undefined after counts 2..63; logical AF undefined.",
            "CALL": "End of range. No callee, return-state or outside-range propagation.",
            "UD2": "Architectural endpoint, not an assumed unreachable instruction.",
            "branch_conditions": "Both internal alternatives retained without input-value filtering.",
            "backward_check": "Independent backwards CFG kill/gen search equals each forward consumer origin set.",
            "witnesses": "Conservative origin-propagation paths, not input-feasible machine traces.",
            "decoded_record_trust": "The fixed decoder report supplies operand fields. Only direct-control raw displacements are independently rechecked; no decoder program is invoked.",
            "whole_input_and_method_postreads_equal": True},
        "counts": {
            "prefixes": 3, "instructions": 760, "prefix_bytes": 4675,
            "consumer_sites": sum(x["consumer_sites"] for x in results),
            "consumer_flag_pairs": sum(x["consumer_flag_pairs"] for x in results),
            "reachable_consumer_flag_pairs": sum(x["reachable_consumer_flag_pairs"] for x in results),
            "consumer_failures": sum(len(x["failures"]) for x in results),
            "shifts": sum(len(x["shift_cases"]) for x in results),
            "all_reconstructed_edges": sum(len(x["independently_reconstructed_edges"]) for x in results),
            "normal_internal_edges": sum(x["normal_internal_edge_count"] for x in results),
            "boundary_exit_edges": sum(e["coverage"] == "boundary_exit" for x in results for e in x["outside_edges"]),
            "callee_edges_not_traversed": sum(e["kind"] == "direct_call" for x in results for e in x["outside_edges"]),
            "UD2_endpoints": sum(e["to"] == "#UD" for x in results for e in x["outside_edges"])},
        "prefixes": results, "new_finite_data_controls": controls,
        "scope": SCOPE,
        "normal_instruction_model_assumptions": [
            "Fixed decoded opcode/operand and architectural flag rules accurately describe these instructions.",
            "Control enters the declared prefix entry, with no outside-range jump into its middle.",
            "Only modeled normal internal control-flow edges are followed; no interrupt, exception handler, debugger, signal or other asynchronous flag change.",
            "Nonterminal modeled instructions complete normally; this report does not establish actual memory validity.",
            "No value, branch-feasibility, full caller, callee or kernel-runtime qualification is inferred."],
        "original_custody_note": "This checker binds a fixed saved report. Original producer exit/stream provenance remains in its separately retained execution packet.",
        "requires_original_exit_zero_and_no_failure_marker": True}
    result_id = new_file(os.path.join(output, "flags-report.json"), json_bytes(report))
    summary = {"schema": "heptakernel.ready-caller-prefix-flags-terminal.v1",
               "status": report["status"], "report": result_id, "counts": report["counts"],
               "whole_postreads_equal": True, "scope": SCOPE,
               "requires_original_exit_zero_and_no_failure_marker": True,
               "exit_code": 0 if passed else 2}
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    sys.stdout.flush()
    return 0 if passed else 2

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decoded-report", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.implementation.name == "cpython" and sys.platform == "linux",
            "CPython/Linux required")
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1
            and sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1
            and sys.flags.optimize == 0 and __debug__, "python3 -I -S -B required")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        return run(os.path.abspath(args.decoded_report), output)
    except BaseException as error:
        failure = {
            "schema": "heptakernel.ready-caller-prefix-flags-failure.v1",
            "status": "FAIL", "error_type": type(error).__name__, "message": str(error),
            "traceback": traceback.format_exc(), "any_success_file_is_not_authoritative": True,
            "scope": SCOPE}
        try:
            new_file(os.path.join(output, "failure.json"), json_bytes(failure))
        except BaseException as retention_error:
            sys.stderr.write("failure-retention-error: " + type(retention_error).__name__ + "\n")
        traceback.print_exc(file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
