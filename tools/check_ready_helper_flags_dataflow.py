#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite static reaching-origin analysis for fixed helper condition flags.

Only original data is read. No decoder/project module is imported or executed,
and no object, compiler, emulator, disassembler, or guest is invoked.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import stat
import struct
import sys
import traceback

FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
BOUNDS = (("f38", 70373, 71924), ("f39", 71924, 72371))
PINS = {
    "object": {"bytes": 73120, "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
               "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},
    "source": {"bytes": 85613, "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
               "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"},
    "decoded": {"bytes": 788972, "sha256": "4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",
                "git_blob": "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"},
}
DECODER_ID = {"bytes": 40262, "sha256": "9ad307d15c7ffe539bda6a2df765dc05da86ffbcd143a3c152b41a71525d423c",
              "git_blob": "69b9caa12ccec206af3151a5be086e4911b900a8"}
RANGE_ID = {"bytes": 1998, "sha256": "a1249f61b79a4ce9dff8d6b18aa165ec79a014d0f0354d2187e52361679f6bd1",
            "git_blob": "9dd92c21f4cf0c11ec2b83274b4789dd39b533d6"}
CONSUMER_FLAGS = {"setb": ("CF",), "setbe": ("CF", "ZF"), "sete": ("ZF",), "setne": ("ZF",),
                  "jb": ("CF",), "je": ("ZF",)}
PRESERVING = frozenset(("push", "mov", "movabs", "movzbl", "lea", "leave",
                       "setb", "setbe", "sete", "setne", "jb", "je", "jmp"))
SCOPE = {
    "target_execution": False, "CPU_emulation": False, "decoder_reexecution": False,
    "compiler_invocation": False, "old_project_method_execution": False,
    "guest_execution": False, "disassembler_invocation": False,
    "HIA_boolean_predicate_equivalence": False, "machine_or_kernel_runtime_qualification": False,
}
MAX_FILE = 4 * 1024 * 1024


class Refusal(ValueError):
    pass


def require(value, message):
    if not value:
        raise Refusal(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def read_whole(path, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        limit = expected["bytes"] if expected else MAX_FILE
        require(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= limit, "invalid whole input")
        parts, total = [], 0
        while True:
            piece = os.read(fd, min(65536, limit + 1 - total))
            if not piece:
                break
            total += len(piece)
            require(total <= limit, "whole input exceeded bound")
            parts.append(piece)
        b = os.fstat(fd)
        require((a.st_dev, a.st_ino, a.st_mode, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                (b.st_dev, b.st_ino, b.st_mode, b.st_size, b.st_mtime_ns, b.st_ctime_ns) and total == a.st_size,
                "whole input changed while reading")
        raw = b"".join(parts)
        got = identity(raw)
        require(expected is None or got == expected, "whole input identity mismatch")
        return raw, got
    finally:
        os.close(fd)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise Refusal("nonfinite JSON value: " + value)


def exact_json(raw):
    # CPython int retains all original 64-bit immediate tokens exactly.
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique_pairs,
                      parse_constant=reject_constant)


def state_union(states):
    require(states, "empty reachable-state union")
    return tuple(frozenset().union(*(state[i] for state in states)) for i in range(len(FLAGS)))


def serial_state(state):
    if state is None:
        return None
    return {flag: sorted(state[i]) for i, flag in enumerate(FLAGS)}


def event(events, kind, at, flag, reason, value=None):
    key = "%s:%s:%s:%s" % (kind, at, flag, reason)
    record = {"state": "DEFINED" if kind == "D" else "UNDEFINED",
              "at": at, "flag": flag, "reason": reason, "constant_value": value}
    if key in events:
        require(events[key] == record, "origin identity collision")
    else:
        events[key] = record
    return frozenset((key,))


def entry_state(events, name):
    return tuple(event(events, "U", "entry:" + name, f, "caller_flags_not_assumed") for f in FLAGS)


def transfer(node, incoming, events):
    """Transfer only flag-origin sets; never compute CPU register or memory values."""
    kind, at = node["transfer"], node["at"]
    if kind in ("trap_terminal", "return_terminal"):
        return None
    if kind == "preserve":
        return incoming
    if kind == "arithmetic_define":
        return tuple(event(events, "D", at, f, node["mnemonic"] + "_normal_flags") for f in FLAGS)
    if kind == "logical_define":
        result = []
        for f in FLAGS:
            if f == "AF":
                result.append(event(events, "U", at, f, node["mnemonic"] + "_AF_undefined"))
            elif f in ("CF", "OF"):
                result.append(event(events, "D", at, f, node["mnemonic"] + "_constant_zero", 0))
            else:
                result.append(event(events, "D", at, f, node["mnemonic"] + "_normal_flags"))
        return tuple(result)
    if kind == "opaque_call_return":
        return tuple(event(events, "U", at, f, "opaque_callee_may_clobber") for f in FLAGS)
    if kind == "conditional_shift":
        result = []
        for i, f in enumerate(FLAGS):
            # count=0: retain incoming origins; no concrete count is evaluated.
            origins = incoming[i]
            if f == "AF":
                origins |= event(events, "U", at, f, "masked_count_1_to_63_AF_undefined")
            elif f == "OF":
                origins |= event(events, "D", at, f, "masked_count_1_OF_defined")
                origins |= event(events, "U", at, f, "masked_count_2_to_63_OF_undefined")
            else:
                origins |= event(events, "D", at, f, "masked_count_1_to_63_defined")
            result.append(origins)
        return tuple(result)
    raise Refusal("unrecognized static transfer class")


def analyze(nodes, entries):
    require(1 <= len(nodes) <= 400, "node count outside finite bound")
    require(set(entries).issubset(nodes), "entry outside node map")
    predecessors = {at: [] for at in nodes}
    for at, node in nodes.items():
        require(at == node["at"] and len(node["successors"]) <= 2, "invalid node")
        require(len(set(node["successors"])) == len(node["successors"]), "duplicate successor")
        for successor in node["successors"]:
            require(successor in nodes, "successor outside graph")
            predecessors[successor].append(at)
    events = {}
    seeds = {at: entry_state(events, name) for at, name in entries.items()}
    incoming = {at: None for at in nodes}
    outgoing = {at: None for at in nodes}
    visits = collections.Counter()
    queue = collections.deque(sorted(entries))
    queued = set(queue)
    iterations = 0
    while queue:
        at = queue.popleft()
        queued.remove(at)
        iterations += 1
        require(iterations <= 10000, "fixed-point iteration bound exceeded")
        sources = [outgoing[p] for p in predecessors[at] if outgoing[p] is not None]
        if at in seeds:
            sources.append(seeds[at])
        if not sources:
            continue
        new_in = state_union(sources)
        new_out = transfer(nodes[at], new_in, events)
        visits[at] += 1
        changed = new_in != incoming[at] or new_out != outgoing[at]
        incoming[at], outgoing[at] = new_in, new_out
        if changed:
            for successor in nodes[at]["successors"]:
                if successor not in queued:
                    queue.append(successor)
                    queued.add(successor)
    # Verify all solved equations, not merely an empty work queue.
    for at, node in nodes.items():
        sources = [outgoing[p] for p in predecessors[at] if outgoing[p] is not None]
        if at in seeds:
            sources.append(seeds[at])
        expected_in = state_union(sources) if sources else None
        require(expected_in == incoming[at], "fixed-point incoming equation failed")
        expected_out = transfer(node, expected_in, events) if expected_in is not None else None
        require(expected_out == outgoing[at], "fixed-point outgoing equation failed")
    consumers, violations = [], []
    for at in sorted(nodes):
        node, state = nodes[at], incoming[at]
        required = node["flags_read"]
        if not required:
            continue
        if state is None:
            consumers.append({"at": at, "mnemonic": node["mnemonic"], "reachable": False,
                              "required": required, "obligations": [], "status": "UNREACHABLE_IN_STATIC_GRAPH"})
            continue
        obligations = []
        for f in required:
            ids = state[FLAGS.index(f)]
            bad = sorted(key for key in ids if events[key]["state"] != "DEFINED")
            obligation = {"flag": f, "origins": sorted(ids), "undefined_origins": bad,
                          "all_reaching_origins_defined": bool(ids) and not bad}
            obligations.append(obligation)
            if not obligation["all_reaching_origins_defined"]:
                violations.append({"at": at, "mnemonic": node["mnemonic"], **obligation})
        consumers.append({"at": at, "mnemonic": node["mnemonic"], "reachable": True,
                          "required": required, "obligations": obligations,
                          "status": "ALL_REQUIRED_FLAGS_DEFINED" if all(o["all_reaching_origins_defined"]
                                    for o in obligations) else "UNDEFINED_FLAG_MAY_REACH"})
    states = []
    for at in sorted(nodes):
        node, state = nodes[at], incoming[at]
        must = [f for i, f in enumerate(FLAGS) if state is not None and state[i] and
                all(events[key]["state"] == "DEFINED" for key in state[i])]
        states.append({"at": at, "mnemonic": node["mnemonic"], "transfer": node["transfer"],
                       "predecessors": sorted(predecessors[at]), "successors": node["successors"],
                       "incoming_origins": serial_state(state), "outgoing_origins": serial_state(outgoing[at]),
                       "must_be_defined_on_entry": must, "reachable": state is not None,
                       "fixed_point_visits": visits[at], "flags_read": node["flags_read"]})
    return {"origin_events": dict(sorted(events.items())), "states": states,
            "consumers": consumers, "violations": violations, "iterations": iterations,
            "reachable_nodes": sum(value is not None for value in incoming.values()),
            "fixed_point_equations_verified": True,
            "required_flag_uses": sum(len(c["required"]) for c in consumers if c["reachable"]),
            "reachable_consumer_instructions": sum(c["reachable"] for c in consumers)}


def framing_and_sources(object_raw, source_raw, decoded):
    require(decoded["schema"] == "heptakernel.ready-helper-restricted-x86-data-decode.v1" and
            decoded["status"] == "FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS", "wrong saved decoder result")
    require(decoded["method"] == DECODER_ID, "saved result refers to another decoder")
    require(decoded["inputs"]["object"] == PINS["object"] and decoded["inputs"]["source"] == PINS["source"],
            "saved result input identities disagree")
    require(decoded["complete_postreads_equal"] is True, "saved decoder postreads absent")
    require(object_raw[:7] == b"\x7fELF\x02\x01\x01" and
            struct.unpack_from("<HH", object_raw, 16) == (1, 62), "bad fixed ELF format")
    shoff = struct.unpack_from("<Q", object_raw, 40)[0]
    stride, count, names_index = struct.unpack_from("<HHH", object_raw, 58)
    require(stride == 64 and count == 7 and names_index < count and shoff + 64 * count == len(object_raw),
            "bad fixed section-table frame")
    sections = [struct.unpack_from("<IIQQQQIIQQ", object_raw, shoff + 64 * i) for i in range(count)]
    names_section = sections[names_index]
    names = object_raw[names_section[4]:names_section[4] + names_section[5]]
    matches = []
    for s in sections:
        end = names.find(b"\0", s[0])
        require(0 <= s[0] <= end < len(names), "bad section name")
        if names[s[0]:end] == b".text":
            matches.append(s)
    require(len(matches) == 1, "text section not unique")
    s = matches[0]
    require(s[1] == 1 and s[2] == 6 and s[4] == 64 and s[5] == 72470, "fixed text frame changed")
    text = object_raw[s[4]:s[4] + s[5]]
    require(identity(text[70373:72371]) == RANGE_ID, "raw interval identity mismatch")
    require(decoded["text_section"]["sha256"] == identity(text)["sha256"], "full text identity mismatch")
    source = source_raw.decode("ascii")
    bindings = []
    for name, begin, end in BOUNDS:
        starts = [m.start() for m in re.finditer(r"(?m)^fn " + name + r"\(", source)]
        require(len(starts) == 1, "HIA helper not unique")
        a = starts[0]
        b = source.find("\nend\n", a)
        require(b >= 0, "unterminated HIA helper")
        body = source[a:b + 5].encode("ascii")
        saved = [item for item in decoded["source_bindings"] if item["name"] == name]
        require(len(saved) == 1 and saved[0]["identity"] == identity(body), "HIA helper binding mismatch")
        blocks = re.findall(r"(?m)^block ([a-z_]+)\(", body.decode("ascii"))
        require(len(blocks) == (9 if name == "f38" else 4), "unexpected helper block count")
        bindings.append({"name": name, "identity": identity(body), "machine_interval": [begin, end],
                         "block_names": blocks, "HIA_operations_evaluated": False})
    return text, bindings


def flag_class(row, raw):
    """Cross-check opcode family and flag annotation, without calling a decoder."""
    prefix_len = 1 if raw[0] == 0x48 else 0
    require(row["encoding"]["legacy_prefixes"] == [], "unexpected legacy prefix")
    expected_rex = {"byte": 72, "W": 1, "R": 0, "X": 0, "B": 0} if prefix_len else None
    require(row["encoding"]["rex"] == expected_rex, "REX/raw mismatch")
    first = raw[prefix_len]
    opcode_size = 2 if first == 0x0f else 1
    opcode = raw[prefix_len:prefix_len + opcode_size].hex()
    require(row["encoding"]["opcode_hex"] == opcode, "saved opcode/raw mismatch")
    ordinary = {"55": "push", "89": "mov", "8b": "mov", "b8": "movabs", "39": "cmp", "21": "and",
                "85": "test", "01": "add", "29": "sub", "8d": "lea", "e8": "call", "e9": "jmp",
                "72": "jb", "c9": "leave", "c3": "ret", "0f92": "setb", "0f96": "setbe",
                "0f94": "sete", "0f95": "setne", "0fb6": "movzbl", "0f84": "je", "0f0b": "ud2"}
    if opcode in ("81", "83", "d3"):
        modrm = raw[prefix_len + opcode_size]
        extension = (modrm >> 3) & 7
        require(row["encoding"]["modrm"]["byte"] == modrm and
                row["encoding"]["modrm"]["reg"] == extension, "group extension/raw mismatch")
        choices = {4: "shl", 5: "shr"} if opcode == "d3" else {4: "and", 5: "sub", 7: "cmp"}
        require(extension in choices, "unsupported group effect")
        mnemonic = choices[extension]
    else:
        require(opcode in ordinary, "opcode has no admitted flag effect")
        mnemonic = ordinary[opcode]
    require(row["mnemonic"] == mnemonic, "mnemonic/raw family mismatch")
    reads = list(CONSUMER_FLAGS.get(mnemonic, ()))
    expected = {"read": reads, "defined": [], "constant": {}, "undefined": [],
                "preserved": list(FLAGS), "conditional": None}
    if mnemonic in ("cmp", "add", "sub"):
        kind = "arithmetic_define"
        expected.update(defined=list(FLAGS), preserved=[])
    elif mnemonic in ("and", "test"):
        kind = "logical_define"
        expected.update(defined=["PF", "ZF", "SF"], constant={"CF": 0, "OF": 0}, undefined=["AF"], preserved=[])
    elif mnemonic in ("shl", "shr"):
        kind = "conditional_shift"
        require(row["operand_width"] == 64 and
                row["operands"][1]["name"] == "cl" and row["operands"][1]["width"] == 8,
                "shift profile is not the specified 64-bit CL form")
        expected.update(preserved=[], conditional={
            "effective_count": "CL & 63",
            "count_zero": {"preserved": list(FLAGS)},
            "count_nonzero": {"defined": ["CF", "PF", "ZF", "SF"], "undefined": ["AF"]},
            "count_one": {"OF": "MSB(result) xor CF" if mnemonic == "shl" else "MSB(original_operand)"},
            "count_gt_one": {"undefined": ["OF"]},
        })
    elif mnemonic == "call":
        # CALL itself preserves flags; an opaque returning callee does not promise that.
        kind = "opaque_call_return"
    elif mnemonic == "ud2":
        kind = "trap_terminal"
    elif mnemonic == "ret":
        kind = "return_terminal"
    else:
        require(mnemonic in PRESERVING, "unknown flag behavior")
        kind = "preserve"
    require(row["flags"] == expected, "decoder flags annotation disagrees with static effect table")
    return kind, reads


def make_graph(text, decoded):
    rows = decoded["instructions"]
    require(len(rows) == 328, "wrong instruction count")
    cursor, nodes, details = 70373, {}, []
    for row in rows:
        at, size = row["text_offset"], row["size"]
        require(type(at) is int and type(size) is int and at == cursor and 1 <= size <= 15,
                "instruction gap, duplicate, or invalid size")
        next_offset = at + size
        require(row["next_offset"] == next_offset <= 72371, "bad instruction end")
        raw = bytes.fromhex(row["raw_hex"])
        require(len(raw) == size and text[at:next_offset] == raw, "raw instruction differs from fixed object")
        owner = [bound for bound in BOUNDS if bound[1] <= at < bound[2]]
        require(len(owner) == 1 and next_offset <= owner[0][2], "instruction crosses fixed function boundary")
        name, begin, end = owner[0]
        kind, reads = flag_class(row, raw)
        mnemonic = row["mnemonic"]
        target, flow, successors = None, "fallthrough", [next_offset]
        if mnemonic in ("je", "jb", "jmp", "call"):
            nbytes, opcode_size = (1, 1) if mnemonic == "jb" else (4, 2 if mnemonic == "je" else 1)
            require(size == nbytes + opcode_size, "relative-control size mismatch")
            displacement = int.from_bytes(raw[opcode_size:], "little", signed=True)
            target = next_offset + displacement
            flow = {"je": "conditional_branch", "jb": "conditional_branch",
                    "jmp": "direct_jump", "call": "direct_call"}[mnemonic]
            require(row["operands"][0]["text_offset"] == target, "saved control operand/raw mismatch")
            if mnemonic == "call":
                require(name == "f38" and target == 71924, "unexpected helper call relation")
                successors = [next_offset]
            elif mnemonic == "jmp":
                successors = [target]
            else:
                successors = [next_offset, target]
        elif mnemonic in ("ud2", "ret"):
            successors = []
            flow = "trap" if mnemonic == "ud2" else "return"
        expected_flow = {"kind": flow, "target": target,
                         "fallthrough": next_offset if flow in ("fallthrough", "conditional_branch", "direct_call") else None,
                         "call_fallthrough_requires_normal_return": mnemonic == "call",
                         "trap": "#UD" if mnemonic == "ud2" else None}
        require(row["control"] == expected_flow, "saved control/raw mismatch")
        require(all(begin <= dst < end for dst in successors), "static continuation crosses function boundary")
        nodes[at] = {"at": at, "function": name, "mnemonic": mnemonic, "transfer": kind,
                     "flags_read": reads, "successors": successors}
        details.append({"at": at, "size": size, "raw_hex": row["raw_hex"], "function": name,
                        "mnemonic": mnemonic, "transfer": kind, "flags_read": reads,
                        "successors": successors, "direct_call_target": target if mnemonic == "call" else None})
        cursor = next_offset
    require(cursor == 72371 and 71924 in nodes, "incomplete helper interval")
    for node in nodes.values():
        require(all(dst in nodes for dst in node["successors"]), "edge enters middle of instruction")
    return nodes, details


def domain_controls():
    # Small abstract graphs validate the join/kill/terminal machinery.
    # They are not x86 instruction execution, emulation, or HIA evaluation.
    cases = [
        ("unknown_entry_rejected", False, [
            (0, "synthetic_CF_read", "preserve", ["CF"], [])]),
        ("comparison_defines_required_flags", True, [
            (0, "cmp", "arithmetic_define", [], [1]),
            (1, "synthetic_CF_ZF_read", "preserve", ["CF", "ZF"], [])]),
        ("join_keeps_undefined_predecessor", False, [
            (0, "synthetic_split", "preserve", [], [1, 2]),
            (1, "cmp", "arithmetic_define", [], [3]),
            (2, "mov", "preserve", [], [3]),
            (3, "synthetic_CF_read", "preserve", ["CF"], [])]),
        ("shift_zero_can_preserve_unknown_CF", False, [
            (0, "shr", "conditional_shift", [], [1]),
            (1, "synthetic_CF_read", "preserve", ["CF"], [])]),
        ("shift_gt_one_can_leave_OF_undefined", False, [
            (0, "cmp", "arithmetic_define", [], [1]),
            (1, "shl", "conditional_shift", [], [2]),
            (2, "synthetic_OF_read", "preserve", ["OF"], [])]),
        ("opaque_call_kills_prior_definitions", False, [
            (0, "cmp", "arithmetic_define", [], [1]),
            (1, "call", "opaque_call_return", [], [2]),
            (2, "synthetic_CF_ZF_read", "preserve", ["CF", "ZF"], [])]),
        ("new_writer_after_call_suffices", True, [
            (0, "call", "opaque_call_return", [], [1]),
            (1, "test", "logical_define", [], [2]),
            (2, "synthetic_CF_ZF_read", "preserve", ["CF", "ZF"], [])]),
        ("trap_has_no_normal_join_edge", True, [
            (0, "synthetic_split", "preserve", [], [1, 2]),
            (1, "ud2", "trap_terminal", [], []),
            (2, "cmp", "arithmetic_define", [], [3]),
            (3, "synthetic_CF_read", "preserve", ["CF"], [])]),
        ("loop_cannot_erase_undefined_entry_path", False, [
            (0, "synthetic_split", "preserve", [], [1, 2]),
            (1, "cmp", "arithmetic_define", [], [0]),
            (2, "synthetic_CF_read", "preserve", ["CF"], [])]),
    ]
    reports = []
    for name, expected_pass, specification in cases:
        nodes = {at: {"at": at, "mnemonic": mnemonic, "transfer": kind, "flags_read": flags,
                      "successors": successors} for at, mnemonic, kind, flags, successors in specification}
        result = analyze(nodes, {0: name})
        got = not result["violations"]
        require(got == expected_pass, "abstract dataflow control failed: " + name)
        reports.append({"name": name, "expected_all_required_flags_defined": expected_pass,
                        "actual_all_required_flags_defined": got,
                        "nodes": [nodes[at] for at in sorted(nodes)], "analysis": result})
    return reports


def dump_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def write_new(path, raw):
    require(len(raw) <= MAX_FILE, "output exceeds fixed bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        cursor = 0
        while cursor < len(raw):
            n = os.write(fd, raw[cursor:])
            require(n > 0, "short output write")
            cursor += n
        os.fsync(fd)
    finally:
        os.close(fd)
    back, result = read_whole(path, identity(raw))
    require(back == raw, "written output readback mismatch")
    return result


def run(paths, output):
    method_raw, method_id = read_whole(os.path.abspath(__file__))
    raw_inputs, input_ids = {}, {}
    for role in ("object", "source", "decoded"):
        raw_inputs[role], input_ids[role] = read_whole(paths[role], PINS[role])
    saved = exact_json(raw_inputs["decoded"])
    text, source_bindings = framing_and_sources(raw_inputs["object"], raw_inputs["source"], saved)
    nodes, instruction_relations = make_graph(text, saved)
    analysis = analyze(nodes, {begin: name for name, begin, end in BOUNDS})
    controls = domain_controls()
    # Report a failed analysis before raising; failure marker and terminal stay authoritative.
    all_defined = not analysis["violations"]
    for role in ("object", "source", "decoded"):
        back, _ = read_whole(paths[role], input_ids[role])
        require(back == raw_inputs[role], "whole input postread differs")
    back_method, _ = read_whole(os.path.abspath(__file__), method_id)
    require(back_method == method_raw, "method source changed during analysis")
    summary = {
        "instructions": len(nodes), "reachable_instructions": analysis["reachable_nodes"],
        "reachable_consumers": analysis["reachable_consumer_instructions"],
        "required_flag_uses": analysis["required_flag_uses"],
        "undefined_use_violations": len(analysis["violations"]),
        "conditional_shifts": sum(n["transfer"] == "conditional_shift" for n in nodes.values()),
        "opaque_call_return_clobbers": sum(n["transfer"] == "opaque_call_return" for n in nodes.values()),
        "trap_terminals": sum(n["transfer"] == "trap_terminal" for n in nodes.values()),
        "return_terminals": sum(n["transfer"] == "return_terminal" for n in nodes.values()),
        "fixed_point_iterations": analysis["iterations"],
        "abstract_control_cases": len(controls),
        "all_required_flags_defined_under_stated_model": all_defined,
    }
    report = {
        "schema": "heptakernel.ready-helper-flags-reaching-origins.v1",
        "status": "ALL_CONSUMERS_HAVE_DEFINED_FLAGS_UNDER_STATED_MODEL" if all_defined else "UNDEFINED_FLAGS_MAY_REACH_CONSUMER",
        "requires_original_successful_terminal": True, "method": method_id,
        "inputs": input_ids, "saved_decoder_method": DECODER_ID,
        "interval": {"start": 70373, "end": 72371, "function_boundary": 71924, **RANGE_ID},
        "source_bindings": source_bindings, "summary": summary,
        "instruction_relations": instruction_relations, "dataflow": analysis, "abstract_controls": controls,
        "complete_input_and_method_postreads_equal": True,
        "model": {
            "domain": "For each flag, a may-set of last definition or undefined-origin events. Must-defined means every reaching origin is defined.",
            "join": "Union over every syntactic predecessor; no branch feasibility pruning.",
            "initialization": "Bottom/unreachable everywhere, unknown caller flags at each of the two legitimate function entries.",
            "fixed_point": "Finite monotone worklist; full incoming/outgoing equations checked after convergence.",
            "arithmetic": "CMP/ADD/SUB define all six tracked condition flags on normal completion.",
            "logic": "AND/TEST define PF/ZF/SF and constant-zero CF/OF; AF is undefined.",
            "shift": "Union count=0 preservation, count=1 definitions, and count=2..63 alternatives. AF undefined for nonzero; OF undefined for counts greater than one.",
            "call": "Only the normal-return continuation is modeled; all six flags become unknown across the opaque callee. The CALL instruction's intrinsic preservation is not used as a callee summary.",
            "terminals": "UD2 and RET have no normal intraprocedural successor. No exception-handler edge is invented.",
            "independence": "The saved decoder is not reexecuted. This tool separately matches opcode/effect families and recomputes relative-control targets from fixed bytes.",
        },
        "conditions": [
            "Execution starts at a legitimate helper entry, not at an arbitrary interior instruction.",
            "Fixed bytes and admitted x86-64 normal instruction semantics remain applicable.",
            "Each nonterminal instruction considered along a normal edge completes normally; memory validity is not established here.",
            "A modeled CALL continuation means the callee returned normally to that exact continuation; no preservation of condition flags is assumed.",
            "Asynchronous handlers, nonlocal transfers, corrupted return control, code mutation and exception recovery are outside this graph.",
            "The property concerns availability of CF/PF/AF/ZF/SF/OF definitions, not the numerical truth of any predicate or HIA equivalence.",
        ],
        "scope": SCOPE,
    }
    result_id = write_new(os.path.join(output, "flags-report.json"), dump_bytes(report))
    sys.stdout.write(json.dumps({"status": report["status"], "report": result_id,
                                 "summary": summary, "scope": SCOPE}, sort_keys=True) + "\n")
    sys.stdout.flush()
    require(all_defined, "undefined flag origin may reach a consumer")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--decoded", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux required")
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and sys.flags.no_site == 1 and
            sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "run python3 -I -S -B without optimization")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        run({"object": os.path.abspath(args.object), "source": os.path.abspath(args.source),
             "decoded": os.path.abspath(args.decoded)}, output)
    except BaseException as error:
        failure = {"status": "FAIL", "error_type": type(error).__name__, "message": str(error),
                   "traceback": traceback.format_exc(), "any_success_file_is_not_authoritative": True,
                   "scope": SCOPE}
        try:
            write_new(os.path.join(output, "failure.json"), dump_bytes(failure))
        except BaseException as secondary:
            sys.stderr.write("failure retention error: " + type(secondary).__name__ + "\n")
        raise


if __name__ == "__main__":
    main()
