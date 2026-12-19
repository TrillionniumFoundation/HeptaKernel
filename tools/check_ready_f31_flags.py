#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Must-defined flag origins for one complete fixed f31 saved-data graph.

Read saved raw bytes and exact JSON only. No decoder, prior flags program,
compiler, target CPU, guest or input module is invoked. Normal callee return
is a conditional edge on which every arithmetic flag becomes unknown.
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

PINS = {
  "prefix": {
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "suffix": {
    "bytes": 514666,
    "git_blob": "56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8",
    "sha256": "eb76083e7dfb4fb6b6f373cab5f210d2982f6ef13b89056dd9034cc9517aa41f"
  },
  "object": {
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "source": {
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "baseline": {
    "bytes": 37224,
    "git_blob": "41b7c655912c0cc88f907cf143a74074ddc0520b",
    "sha256": "237aac7e1d1a225922587bd060f49afe319254229069e1c91a3cebed3d013096"
  }
}
PREFIX_DECODER = {"bytes": 53756, "git_blob": "e50502bd71132f7e8d4d973bb912dc99105fb20c",
                  "sha256": "5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349"}
SUFFIX_DECODER = {"bytes": 51416, "git_blob": "6a521ac96722ef354d09f2fbe154b505fe611ce3",
                  "sha256": "54cafa7d1db8dafb36a062879f9e359a7a66e5013e54b63d87985ff0753fc979"}
TEXT_PIN = {"bytes": 72470, "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be",
            "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a"}
FUNCTION_PIN = {"bytes": 2097, "git_blob": "b498735c3f13f44a891156606db9bc8be05bcdb6",
                "sha256": "b927332bcbd4abb3bb33af0ed64c32c6b637c7b44d924357a440c1de77b0f5a7"}
FUNCTION = {"name": "f31", "start": 56698, "end": 58697, "call": 57738,
            "continuation": 57743, "callee": 70373, "instructions": 331}
FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
READS = {"setb": ("CF",), "setbe": ("CF", "ZF"),
         "sete": ("ZF",), "setne": ("ZF",), "jb": ("CF",), "je": ("ZF",)}
PRESERVING = frozenset(("push", "mov", "movabs", "lea", "movzbl", "leave",
                       "setb", "setbe", "sete", "setne", "jb", "je", "jmp"))
ARITHMETIC = frozenset(("cmp", "sub"))
LOGICAL = frozenset(("and", "or", "test"))
SHIFTS = frozenset(("shl", "shr"))
TERMINALS = frozenset(("ret", "ud2"))
ALLOWED = PRESERVING | ARITHMETIC | LOGICAL | SHIFTS | TERMINALS | frozenset(("call",))
MAX_SOURCE = 128 * 1024
MAX_OUTPUT = 8 * 1024 * 1024
MAX_QUEUE_STEPS = 100000
SCOPE = {
    "saved_data_only": True, "CPU_execution": False, "CPU_emulation": False,
    "decoder_or_old_flags_method_invoked": False, "compiler_invoked": False,
    "target_or_guest_invoked": False, "flag_values_computed": False,
    "branch_feasibility_proved": False, "HIA_value_equivalence_proved": False,
    "callee_completion_or_correctness_qualified": False,
    "actual_return_or_memory_validity_qualified": False,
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

def build_rules(prefix, body):
    catalog = {}
    def origin(at, flag, kind, condition, constant=None):
        token = prefix["name"] + ":" + ("entry" if at is None else str(at)) + ":" + flag + ":" + kind + ":" + condition
        record = {"token": token, "function": prefix["name"], "flag": flag,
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
            if op == "call":
                preserve = False
                generated.append(origin(at, flag, "UNKNOWN_CALLEE_RETURN", "normal_return"))
            elif op in ARITHMETIC:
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
            require(not successors[at] and outgoing[at] is None, "RET/UD2 is a hard endpoint")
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
            require(rule is not None, "backwards walk cannot cross RET/UD2")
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

def validate_whole_row(row, expected_offset):
    require(type(row) is dict and
            row.get("prefix", row.get("function")) == "f31",
            "instruction belongs to the fixed function")
    if "prefix" in row and "function" in row:
        require(row["prefix"] == row["function"] == "f31", "unambiguous function label")
    at = small_int(row["text_offset"], FUNCTION["start"], FUNCTION["end"] - 1, "offset")
    size = small_int(row["size"], 1, 15, "instruction size")
    require(at == expected_offset and row["next_offset"] == at + size <= FUNCTION["end"],
            "complete contiguous instruction framing")
    raw_hex = row["raw_hex"]
    require(type(raw_hex) is str and re.fullmatch(r"[0-9a-f]{2,30}", raw_hex) is not None
            and len(raw_hex) == size * 2, "complete raw hex")
    op = row["mnemonic"]
    require(op in ALLOWED and row["flags"] == expected_annotation(op),
            "independent architectural flag annotation table")
    if op in ARITHMETIC | LOGICAL | SHIFTS:
        require(row["operand_width"] == 64, "flag-generating operation width")
    if op in SHIFTS:
        operands = row["operands"]
        require(raw_hex == ("48d3e0" if op == "shl" else "48d3e8") and len(operands) == 2,
                "fixed 64-bit CL shift")
        require(operands[0]["kind"] == "register" and operands[0]["name"] == "rax"
                and operands[0]["width"] == 64 and operands[1]["kind"] == "register"
                and operands[1]["name"] == "cl" and operands[1]["width"] == 8,
                "effective shift count is CL masked to 6 bits")
    if op == "or":
        operands = row["operands"]
        require(at == 58549 and raw_hex == "4809c8" and len(operands) == 2,
                "only the new fixed OR encoding")
        require(operands[0]["kind"] == operands[1]["kind"] == "register"
                and operands[0]["name"] == "rax" and operands[1]["name"] == "rcx"
                and operands[0]["width"] == operands[1]["width"] == 64
                and operands[0]["access"] == "read_write" and operands[1]["access"] == "read",
                "OR operand roles and widths")
    if op in ("leave", "ret"):
        require(raw_hex == ("c9" if op == "leave" else "c3"), "fixed epilogue framing")
    return bytes.fromhex(raw_hex)

def saved_edge_union(prefix_graph, suffix_graph):
    edges, boundary_conversions = [], []
    for original in prefix_graph["edges"]:
        at, to, kind = original["from"], original["to"], original["kind"]
        require(type(at) is int and FUNCTION["start"] <= at < FUNCTION["continuation"],
                "prior prefix edge source")
        if kind == "direct_call":
            require((at, to) == (57738, 70373) and
                    original["coverage"] == "callee_outside_decoded_prefix" and
                    original["target_instruction_decoded_here"] is False, "saved callee edge")
        elif to == "#UD":
            require(kind == "trap_terminal" and original["coverage"] == "architectural_terminal"
                    and original["target_instruction_decoded_here"] is False, "saved prefix trap")
        elif original["coverage"] == "boundary_exit":
            require((at, to, kind) in ((57677, 58657, "direct_jump"),
                    (57738, 57743, "normal_call_return_continuation")) and
                    original["target_instruction_decoded_here"] is False, "exact old boundary")
            if kind == "normal_call_return_continuation":
                require(original["requires_callee_normal_return"] is True, "conditional normal return")
            boundary_conversions.append({"original_edge": original,
                                         "new_coverage": "within_complete_function"})
        else:
            require(original["coverage"] == "within_decoded_prefix" and
                    original["target_instruction_decoded_here"] is True and type(to) is int and
                    FUNCTION["start"] <= to < FUNCTION["continuation"], "saved prefix normal edge")
        edges.append((at, to, kind))
    require(len(boundary_conversions) == 2, "both old prefix exits now covered")
    for original in suffix_graph["edges"]:
        at, to, kind = original["from"], original["to"], original["kind"]
        require(type(at) is int and FUNCTION["continuation"] <= at < FUNCTION["end"],
                "suffix edge source")
        if kind == "return":
            require(to == "return_to_caller" and
                    original["coverage"] == "architectural_return_boundary" and
                    original["target_decoded_here"] is False, "saved return boundary")
            kind = "return_terminal"
        elif kind == "trap":
            require(to == "#UD" and original["coverage"] == "architectural_trap_boundary"
                    and original["target_decoded_here"] is False, "saved suffix trap")
            kind = "trap_terminal"
        else:
            require(original["coverage"] == "within_new_suffix" and
                    original["target_decoded_here"] is True and type(to) is int and
                    FUNCTION["continuation"] <= to < FUNCTION["end"], "saved suffix normal edge")
        edges.append((at, to, kind))
    require(len(edges) == len(set(edges)) == 343, "complete saved edge union")
    require({(x["from"], x["to"], x["kind"]) for x in prefix_graph["boundary_exits"]} ==
            {(57677, 58657, "direct_jump"), (57738, 57743, "normal_call_return_continuation")},
            "complete historical boundary list")
    require(sorted(suffix_graph["returns"]) == [58656, 58696] and
            suffix_graph["traps"] == [58476], "saved suffix endpoints")
    return set(edges), boundary_conversions

def admit_complete_reports(inputs):
    prefix, suffix = exact_json(inputs["prefix"]), exact_json(inputs["suffix"])
    require(prefix["schema"] == "heptakernel.ready-selector-three-caller-prefix-data-decode.v1"
            and prefix["status"] == "FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS",
            "fixed successful prior prefix report")
    require(suffix["schema"] == "heptakernel.ready-selector-f31-suffix-data-decode.v1" and
            suffix["status"] == "FIXED_F31_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS",
            "fixed successful suffix report")
    require(prefix["method"] == PREFIX_DECODER and suffix["method"] == SUFFIX_DECODER,
            "two complete decoder source identities")
    for report in (prefix, suffix):
        require(report["inputs"]["source"] == PINS["source"] and
                report["inputs"]["object"] == PINS["object"], "same complete source and object")
        require(report["complete_postreads_equal"] is True and
                report["requires_successful_original_terminal"] is True, "saved custody assertions")
        require(all(value is False for value in report["scope"].values()),
                "saved decoder has no execution or semantic qualification")
        require({key: report["text_section"][key] for key in ("bytes", "sha256", "git_blob")} ==
                TEXT_PIN and report["text_section"]["file_offset"] == 64, "same whole text slice")
    require(suffix["inputs"]["prefix"] == PINS["prefix"] and
            suffix["inputs"]["baseline"] == PREFIX_DECODER, "exact saved prefix handoff")
    require(len(prefix["instructions"]) == prefix["instruction_count"] == 760 and
            len(suffix["instructions"]) == suffix["instruction_count"] == 154,
            "complete fixed reports")
    before = [row for row in prefix["instructions"] if row["prefix"] == "f31"]
    after = suffix["instructions"]
    require(len(before) == 177 and all(row["function"] == "f31" for row in after),
            "fixed prefix/suffix partition")
    raw_object = inputs["object"]
    require(raw_object[:7] == b"\x7fELF\x02\x01\x01" and len(raw_object) == 73120,
            "fixed whole-object framing")
    text = raw_object[64:64 + TEXT_PIN["bytes"]]
    require(ident(text) == TEXT_PIN, "complete text from fixed raw object")
    body, at, fragments = before + after, FUNCTION["start"], []
    for row in body:
        fragment = validate_whole_row(row, at)
        require(text[at:at + len(fragment)] == fragment, "every saved instruction matches raw object")
        fragments.append(fragment)
        at = row["next_offset"]
    require(at == FUNCTION["end"] and len(body) == 331, "complete function framing")
    whole = b"".join(fragments)
    require(len(whole) == 1999 and whole == text[FUNCTION["start"]:FUNCTION["end"]],
            "complete contiguous function raw bytes")
    ranges = [row for row in prefix["prefixes"] if row["name"] == "f31"]
    graphs = [row for row in prefix["graph"]["prefixes"] if row["name"] == "f31"]
    require(len(ranges) == len(graphs) == 1, "unique prior f31 range and graph")
    require(ranges[0]["start"] == FUNCTION["start"] and ranges[0]["end"] == 57743 and
            ranges[0]["identity"] == ident(b"".join(fragments[:177])), "whole saved prefix bytes")
    require(suffix["interval"]["start"] == 57743 and suffix["interval"]["end"] == FUNCTION["end"] and
            suffix["interval"]["identity"] == ident(b"".join(fragments[177:])), "whole suffix bytes")
    prior_join = suffix["saved_prefix_join"]
    require(prior_join["prefix_report"] == PINS["prefix"] and
            prior_join["prefix_method"] == PREFIX_DECODER and
            prior_join["complete_function_raw_identity"] == ident(whole) and
            prior_join["combined_raw_bytes"] == 1999 and prior_join["combined_instruction_count"] == 331,
            "same saved full-function byte join")
    require(prior_join["prior_decoder_reexecuted"] is False and
            prior_join["prior_execution_or_terminal_reverified_here"] is False,
            "do not invent prior producer revalidation")
    source = inputs["source"].decode("ascii")
    starts = list(re.finditer(r"(?m)^fn f31\(", source))
    require(len(starts) == 1, "unique f31 declaration")
    begin = starts[0].start()
    end = source.find("\nend\n", begin)
    require(end >= 0 and ident(source[begin:end + 5].encode("ascii")) == FUNCTION_PIN,
            "same complete HIA function")
    source_bindings = [row for row in prefix["source_bindings"] if row["name"] == "f31"]
    require(len(source_bindings) == 1 and
            source_bindings[0]["whole_function_identity"] == FUNCTION_PIN and
            source_bindings[0]["complete_machine_function"] == [56698, 58697] and
            suffix["source_binding"]["whole_function_identity"] == FUNCTION_PIN,
            "whole function bound by both saved stages")
    require(sum(bool(READS.get(row["mnemonic"], ())) for row in body) == 21 and
            sum(len(READS.get(row["mnemonic"], ())) for row in body) == 21,
            "all complete-function CF/ZF consumption sites")
    require(sum(row["mnemonic"] in SHIFTS for row in body) == 7 and
            sum(row["mnemonic"] == "or" for row in body) == 1 and
            sum(row["mnemonic"] == "call" for row in body) == 1,
            "seven shifts, one narrow OR and one CALL")
    saved_edges, conversions = saved_edge_union(graphs[0], suffix["graph"])
    return body, saved_edges, conversions, {
        "source_function": FUNCTION_PIN, "source_byte_offset": begin,
        "raw_function": ident(whole), "object": PINS["object"], "whole_text": TEXT_PIN,
        "prefix_records": 177, "suffix_records": 154, "all_records_equal_current_raw_object": True,
        "source_operation_or_value_semantics_proved_here": False}

def reconstruct_complete_cfg(body, saved_edges):
    nodes = {row["text_offset"]: row for row in body}
    require(len(nodes) == 331, "unique complete instruction starts")
    successors = {at: [] for at in nodes}
    predecessors = {at: [] for at in nodes}
    edges = []
    def add(at, to, kind, external=False):
        if external:
            coverage = "callee_not_traversed" if kind == "direct_call" else "architectural_terminal"
        else:
            require(type(to) is int and to in nodes, "normal successor must be decoded")
            coverage = "within_complete_function"
            successors[at].append(to)
            predecessors[to].append(at)
        edge = {"from": at, "to": to, "kind": kind, "coverage": coverage,
                "normal_data_flow_edge": not external}
        if kind == "normal_call_return_continuation":
            edge.update(requires_callee_normal_return=True, returned_flags="all six UNKNOWN")
        edges.append(edge)
    for row in body:
        at, end, op = row["text_offset"], row["next_offset"], row["mnemonic"]
        control = row["control"]
        if op in ("jb", "je", "jmp", "call"):
            raw = bytes.fromhex(row["raw_hex"])
            if op in ("call", "jmp"):
                require(len(raw) == 5 and raw[0] == (0xe8 if op == "call" else 0xe9),
                        "E8/E9 direct-control framing")
                displacement = int.from_bytes(raw[1:], "little", signed=True)
            elif op == "jb":
                require(len(raw) == 2 and raw[0] == 0x72, "JB framing")
                displacement = int.from_bytes(raw[1:], "little", signed=True)
            else:
                require(len(raw) == 6 and raw[:2] == b"\x0f\x84", "JE framing")
                displacement = int.from_bytes(raw[2:], "little", signed=True)
            target = end + displacement
            require(control["target"] == target and len(row["operands"]) == 1 and
                    row["operands"][0]["kind"] == "relative_target" and
                    row["operands"][0]["text_offset"] == target, "raw/saved direct target")
        else:
            target = None
            require(control["target"] is None, "non-control has no direct target")
        if op == "call":
            require(at == FUNCTION["call"] and end == FUNCTION["continuation"] and
                    target == FUNCTION["callee"], "sole CALL to fixed f38 entry")
            expected = {"kind": "direct_call", "target": target, "fallthrough": end,
                        "call_fallthrough_requires_normal_return": True, "trap": None}
            add(at, target, "direct_call", True)
            add(at, end, "normal_call_return_continuation")
        elif op == "ud2":
            require(row["raw_hex"] == "0f0b", "UD2 raw framing")
            expected = {"kind": "trap", "target": None, "fallthrough": None,
                        "call_fallthrough_requires_normal_return": False, "trap": "#UD"}
            add(at, "#UD", "trap_terminal", True)
        elif op == "ret":
            require(row["raw_hex"] == "c3", "RET raw framing")
            expected = {"kind": "return", "target": None, "fallthrough": None,
                        "call_fallthrough_requires_normal_return": False, "trap": None}
            add(at, "return_to_caller", "return_terminal", True)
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
            add(at, end, "fallthrough")
        require(control == expected, "complete saved control record")
    keys = [(edge["from"], edge["to"], edge["kind"]) for edge in edges]
    require(len(keys) == len(set(keys)) == 343 and set(keys) == saved_edges,
            "all raw-reconstructed edges equal all saved-stage edges")
    require(sum(edge["normal_data_flow_edge"] for edge in edges) == 333 and
            sum(edge["kind"] == "direct_call" for edge in edges) == 1 and
            sum(edge["kind"] == "normal_call_return_continuation" for edge in edges) == 1 and
            sum(edge["to"] == "#UD" for edge in edges) == 7 and
            [edge["from"] for edge in edges if edge["kind"] == "return_terminal"] == [58656, 58696],
            "complete normal/conditional-return/callee/terminal partition")
    return nodes, successors, predecessors, edges

def check_function(function, body, graph):
    nodes, successors, predecessors, edges = graph
    catalog, seed, rules = build_rules(function, body)
    incoming, outgoing, reachable, steps = forward_fixed_point(
        function["start"], nodes, successors, predecessors, seed, rules)
    consumers, states, shifts, endpoints, returned_calls = [], [], [], [], []
    for row in body:
        at, op = row["text_offset"], row["mnemonic"]
        states.append({
            "offset": at, "size": row["size"], "raw_hex": row["raw_hex"], "mnemonic": op,
            "structurally_reachable": at in reachable,
            "predecessors": sorted(set(predecessors[at])),
            "normal_internal_successors": sorted(set(successors[at])),
            "incoming_flags": encoded_state(incoming[at]),
            "outgoing_flags": encoded_state(outgoing[at]),
            "outgoing_null_reason": ("RET architectural endpoint"
                                     if op == "ret" else "UD2 endpoint") if op in TERMINALS else
                                    ("structurally unreachable" if at not in reachable else None)})
        for flag in READS.get(op, ()):
            index = FLAGS.index(flag)
            if at not in reachable:
                consumers.append({"function": function["name"], "offset": at, "mnemonic": op,
                                  "flag": flag, "status": "STRUCTURALLY_UNREACHABLE",
                                  "must_defined": None, "origins": [], "witnesses": []})
                continue
            origins = incoming[at][index]
            reverse, visited = backward_origins(
                function["start"], at, index, predecessors, reachable, seed, rules)
            require(reverse == origins and bool(origins), "forward/backward exact origin agreement")
            records = [catalog[token] for token in sorted(origins)]
            defined = all(record["is_defined"] for record in records)
            consumers.append({
                "function": function["name"], "offset": at, "mnemonic": op, "flag": flag,
                "status": "MUST_DEFINED" if defined else "HOLD_UNKNOWN_OR_UNDEFINED",
                "must_defined": defined, "origins": records,
                "witnesses": [{"origin": record["token"],
                              "conservative_path_offsets": origin_witness(
                                  record, at, index, function["start"], successors, incoming, outgoing, rules)}
                             for record in records],
                "backward_origin_search_equals_forward": True,
                "backward_nodes_visited": visited,
                "entry_seed": sorted(seed[index]) if at == function["start"] else [],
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
            require(not successors[at] and outgoing[at] is None, "RET/UD2 has no propagated state")
            endpoints.append({
                "offset": at, "mnemonic": op, "incoming_flags": encoded_state(incoming[at]),
                "normal_internal_successors": [],
                "actual_return_address_validity_or_trap_unreachability_proved": False})
        if op == "call":
            require(successors[at] == [FUNCTION["continuation"]], "one conditional normal return")
            if at in reachable:
                for i, flag in enumerate(FLAGS):
                    require(outgoing[at][i] == rules[at][i][1] and not rules[at][i][0]
                            and len(outgoing[at][i]) == 1,
                            "CALL return kills all incoming flag origins")
                    record = catalog[next(iter(outgoing[at][i]))]
                    require(record["kind"] == "UNKNOWN_CALLEE_RETURN" and not record["is_defined"],
                            "every returned arithmetic flag is unknown")
            returned_calls.append({
                "CALL_offset": at, "callee_entry": FUNCTION["callee"],
                "normal_return_continuation": FUNCTION["continuation"],
                "requires_callee_normal_return": True,
                "incoming_flags": encoded_state(incoming[at]),
                "conditional_returned_flags": encoded_state(outgoing[at]),
                "continuation_incoming_flags": encoded_state(incoming[FUNCTION["continuation"]]),
                "callee_flags_preserved_or_computed": False,
                "callee_or_actual_return_correctness_proved": False})
    failures = [row for row in consumers if row["must_defined"] is False]
    return {
        "function": function["name"], "interval": [function["start"], function["end"]],
        "instruction_count": len(body), "reachable_instruction_count": len(reachable),
        "unreachable_instruction_offsets": sorted(set(nodes) - reachable),
        "consumer_sites": len({row["offset"] for row in consumers}),
        "consumer_flag_pairs": len(consumers),
        "reachable_consumer_flag_pairs": sum(row["must_defined"] is not None for row in consumers),
        "all_reachable_consumer_reads_must_defined": not failures,
        "origin_catalog": [catalog[token] for token in sorted(catalog)],
        "independently_reconstructed_edges": edges,
        "normal_internal_edge_count": sum(len(x) for x in successors.values()),
        "outside_edges": [edge for edge in edges if not edge["normal_data_flow_edge"]],
        "data_flow_work_steps": steps, "fixed_point_equations_checked": True,
        "entry_flags_unknown": encoded_state(seed), "instruction_flag_states": states,
        "consumers": consumers, "shift_cases": shifts, "terminal_boundaries": endpoints,
        "conditional_normal_return_flag_states": returned_calls,
        "failures": failures,
        "path_model": "All complete-function branch alternatives retained. Normal callee return is conditional with all flags unknown. RET/UD2 terminate; no outside jump into the function."}
def finite_complete_function_controls():
    # Abstract origin-set checks only, never instruction or CPU execution.
    descriptor = {"name": "synthetic_origin_sets"}
    body = [{"text_offset": 0, "mnemonic": "cmp"},
            {"text_offset": 1, "mnemonic": "shr"},
            {"text_offset": 2, "mnemonic": "call"},
            {"text_offset": 3, "mnemonic": "or"},
            {"text_offset": 4, "mnemonic": "ret"}]
    catalog, seed, rules = build_rules(descriptor, body)
    compared = apply_rules(seed, rules[0])
    shifted = apply_rules(seed, rules[1])
    returned = apply_rules(compared, rules[2])
    logical = apply_rules(returned, rules[3])
    require(all(all(catalog[token]["is_defined"] for token in group) for group in compared),
            "comparison defines all six origin classes")
    for i, flag in enumerate(FLAGS):
        require(seed[i] <= shifted[i], "zero shift keeps unknown incoming origin")
        require(not (compared[i] & returned[i]) and len(returned[i]) == 1 and
                all(catalog[token]["kind"] == "UNKNOWN_CALLEE_RETURN" and
                    not catalog[token]["is_defined"] for token in returned[i]),
                "normal CALL return kills and replaces every flag")
    require(any(catalog[token]["kind"] == "UNDEFINED" and
                catalog[token]["condition"] == "count_2_to_63" for token in shifted[FLAGS.index("OF")])
            and any(catalog[token]["kind"] == "UNDEFINED" for token in shifted[FLAGS.index("AF")]),
            "shift OF/AF undefined alternatives retained")
    joined = merge_states(compared, returned)
    require(any(catalog[token]["is_defined"] for token in joined[FLAGS.index("CF")]) and
            any(not catalog[token]["is_defined"] for token in joined[FLAGS.index("CF")]),
            "join must not discard unknown callee origin")
    for flag in ("CF", "OF"):
        group = logical[FLAGS.index(flag)]
        require(len(group) == 1 and
                all(catalog[token]["kind"] == "CONSTANT" and
                    catalog[token]["constant_value"] == 0 for token in group),
                "OR clears CF and OF regardless of callee flags")
    require(all(catalog[token]["kind"] == "UNDEFINED" for token in logical[FLAGS.index("AF")]),
            "OR leaves AF undefined")
    for flag in ("PF", "ZF", "SF"):
        require(all(catalog[token]["is_defined"] for token in logical[FLAGS.index(flag)]),
                "OR defines its result flags")
    require(apply_rules(logical, rules[4]) is None, "RET propagates no outside state")
    return [
        {"name": "shift_zero_one_many_alternatives", "status": "PASS_DATA",
         "meaning": "Unknown zero-count inputs and undefined many-count OF/nonzero AF remain."},
        {"name": "normal_CALL_return_all_six_unknown", "status": "PASS_DATA",
         "meaning": "Every incoming flag origin is killed and replaced with a non-defined return origin."},
        {"name": "join_retains_unknown_return_origin", "status": "PASS_DATA",
         "meaning": "A defined alternative cannot remove an unknown alternative."},
        {"name": "OR_flag_rule", "status": "PASS_DATA",
         "meaning": "CF/OF become constant zero; PF/ZF/SF defined; AF undefined."},
        {"name": "RET_terminal", "status": "PASS_DATA",
         "meaning": "The analysis has no state after the architectural function return."}
    ]

def run(paths, output):
    method_path = os.path.abspath(__file__)
    method_raw = whole_read(method_path, MAX_SOURCE)
    inputs = {role: whole_read(paths[role], pin["bytes"], pin) for role, pin in PINS.items()}
    body, saved_edges, boundary_conversions, binding = admit_complete_reports(inputs)
    graph = reconstruct_complete_cfg(body, saved_edges)
    result = check_function(FUNCTION, body, graph)
    controls = finite_complete_function_controls()
    for role, pin in PINS.items():
        require(whole_read(paths[role], pin["bytes"], pin) == inputs[role],
                "complete input postread changed: " + role)
    require(whole_read(method_path, MAX_SOURCE, ident(method_raw)) == method_raw,
            "complete new source postread changed")
    passed = result["all_reachable_consumer_reads_must_defined"]
    report = {
        "schema": "heptakernel.ready-f31-flags-reaching-definitions.v1",
        "status": "ALL_COMPLETE_F31_CF_ZF_READS_MUST_DEFINED" if passed else
                  "HOLD_COMPLETE_F31_UNKNOWN_OR_UNDEFINED_CF_ZF",
        "method": ident(method_raw), "inputs": PINS, "whole_function_binding": binding,
        "analysis": {
            "type": "Finite may-reaching-origin sets; every reachable CF/ZF consumption requires all origins defined.",
            "entry": "All six arithmetic flags are independently UNKNOWN at the complete f31 entry.",
            "join": "Union retains every origin from every modeled normal predecessor.",
            "CALL": "The callee edge is not traversed. On a conditional normal return all six flags become UNKNOWN.",
            "CALL_intrinsic_vs_callee": "Saved CALL instruction annotations alone preserve arithmetic flags; this analysis deliberately forgets them across the unknown callee return.",
            "RET_and_UD2": "Architectural endpoints without propagated continuation state.",
            "shifts": "Unknown 64-bit effective CL count keeps zero, one and 2..63 alternatives.",
            "CF_shift_width": "Each nonzero effective count is below the independently checked 64-bit operand width.",
            "undefined": "Logical AF, nonzero-shift AF and many-count-shift OF remain undefined origins.",
            "OR": "Exact 48 09 c8 has CF=OF=0, defined PF/ZF/SF, undefined AF.",
            "branch_conditions": "Both alternatives retained; no input-value or feasibility filtering.",
            "backward_check": "Separate backwards CFG kill/gen search equals each forward consumer origin set.",
            "witnesses": "Conservative graph origin-propagation paths, not input-feasible CPU traces.",
            "saved_record_trust": "Fixed decoded operand fields are read as data. Raw control displacements, instruction bytes and independent flag rules are checked here; no decoder is invoked.",
            "complete_method_and_five_input_postreads_equal": True
        },
        "counts": {
            "functions": 1, "instructions": len(body), "function_bytes": 1999,
            "consumer_sites": result["consumer_sites"],
            "consumer_flag_pairs": result["consumer_flag_pairs"],
            "reachable_consumer_flag_pairs": result["reachable_consumer_flag_pairs"],
            "consumer_failures": len(result["failures"]),
            "shifts": len(result["shift_cases"]), "OR_sites": 1,
            "all_reconstructed_edges": len(graph[3]),
            "normal_internal_edges": result["normal_internal_edge_count"],
            "conditional_normal_call_returns": len(result["conditional_normal_return_flag_states"]),
            "callee_edges_not_traversed": sum(edge["kind"] == "direct_call" for edge in graph[3]),
            "UD2_endpoints": sum(edge["to"] == "#UD" for edge in graph[3]),
            "RET_endpoints": sum(edge["kind"] == "return_terminal" for edge in graph[3])
        },
        "function": result, "historical_prefix_boundary_conversions": boundary_conversions,
        "new_finite_data_controls": controls, "scope": SCOPE,
        "normal_instruction_model_assumptions": [
            "The fixed decoded opcode/operand fields and architectural flag rules describe these bytes.",
            "Control enters f31 at 56698. No external jump into an intermediate instruction is admitted.",
            "Each nonterminal modeled instruction completes normally; memory validity is not established.",
            "The code remains fixed and only modeled control edges are followed; there is no asynchronous interrupt, exception handler, signal, debugger or other flag modification.",
            "If the sole callee returns normally to 57743, its returned flags are arbitrary. Callee completion, return-address validity, memory effects and correctness are not proved.",
            "RET and UD2 terminate this normal-flow model. No full return correctness, HIA values or kernel runtime is inferred."
        ],
        "original_custody_note": "Both saved reports are pinned. Their original successful producer terminals and complete streams remain separately retained provenance, not re-executed or reverified here.",
        "producer_execution_record_references_not_reverified": {
            "prefix": "6edb18d1d22be6c58f84b9bb83906a0b42f92b8f",
            "suffix": "b216d093c0a86939fa5bb07ceb98f3036660146b"},
        "requires_original_exit_zero_and_no_failure_marker": True
    }
    report_id = new_file(os.path.join(output, "flags-report.json"), json_bytes(report))
    summary = {
        "schema": "heptakernel.ready-f31-flags-terminal.v1", "status": report["status"],
        "report": report_id, "counts": report["counts"], "whole_postreads_equal": True,
        "scope": SCOPE, "requires_original_exit_zero_and_no_failure_marker": True,
        "exit_code": 0 if passed else 2}
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    sys.stdout.flush()
    return 0 if passed else 2

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument("--" + role, required=True)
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
        return run({role: os.path.abspath(getattr(args, role)) for role in PINS}, output)
    except BaseException as error:
        failure = {
            "schema": "heptakernel.ready-f31-flags-failure.v1",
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
    raise SystemExit(main())
