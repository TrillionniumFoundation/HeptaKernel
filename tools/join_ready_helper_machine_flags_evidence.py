#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join fixed saved machine-path and flags-origin evidence; never execute inputs."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

BASE = Path(__file__).resolve().parent
PINS = {
  "machine-result": {
    "file": "machine-result.json",
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  },
  "machine-source": {
    "file": "machine-source.txt",
    "bytes": 51446,
    "sha256": "73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",
    "git_blob": "d97d78b9836e50188774209b9b6ef3957c18847e"
  },
  "machine-wrapper": {
    "file": "machine-wrapper.txt",
    "bytes": 7871,
    "sha256": "6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853",
    "git_blob": "0817112bbe58f414c63e306022aaa8bb86254ea9"
  },
  "machine-executions": {
    "file": "machine-executions.json",
    "bytes": 8985,
    "sha256": "b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",
    "git_blob": "cf9fac7904fca5dc6b6f699a2ff9001b709271a6"
  },
  "machine-stdout": {
    "file": "machine-stdout.txt",
    "bytes": 358,
    "sha256": "21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a",
    "git_blob": "12f2581f6816023088a927e542bebebda200585f"
  },
  "machine-stderr": {
    "file": "machine-stderr.txt",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "flags-result": {
    "file": "flags-result.json",
    "bytes": 719163,
    "sha256": "f2c9f87da2aecc19860b3c238137e289c5af3633715a2ff72ca9b9d26b3ed0c8",
    "git_blob": "57e24f8a2072752974eb5a3c61941baa2e52a24c"
  },
  "flags-stdout": {
    "file": "flags-stdout.txt",
    "bytes": 911,
    "sha256": "005b063b75fb743300df9c402b07afa3bc09bfeb9c368d00067b6edea09d426d",
    "git_blob": "b2a166060b5902db05b223134e0a4338d1ab2692"
  },
  "flags-executions": {
    "file": "flags-executions.json",
    "bytes": 4994,
    "sha256": "f9e6cc715ca9980ad416285d13cad1b0664dfe54e657e71c43186000359f8bdd",
    "git_blob": "8bc67a3aa8836bb2a4b519485386350a2b2a2910"
  }
}
FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
TRACKED = ("CF", "ZF")
START, BOUNDARY, END = 70373, 71924, 72371

class Refusal(Exception):
    pass

class FloatMetadata(str):
    pass

def need(ok, message):
    if not ok:
        raise Refusal(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def triple(value):
    need(isinstance(value, dict), "identity is a dictionary")
    return {key: value[key] for key in ("bytes", "sha256", "git_blob")}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

def unique_pairs(items):
    answer = {}
    for key, value in items:
        need(key not in answer, "duplicate JSON key: " + key)
        answer[key] = value
    return answer

def bad_constant(value):
    raise Refusal("nonfinite JSON number: " + value)

def exact_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                      parse_int=int, parse_float=FloatMetadata, parse_constant=bad_constant)

def metadata_floats(value, role, path=()):
    result = []
    if isinstance(value, FloatMetadata):
        need(role in ("machine-executions", "flags-executions") and
             path and path[-1] == "wall_time_seconds", "float outside timing metadata")
        result.append({"role": role, "path": list(path), "decimal_token": str(value),
                       "used_for_semantic_comparison": False})
    elif isinstance(value, dict):
        for key, item in value.items():
            result.extend(metadata_floats(item, role, path + (key,)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            result.extend(metadata_floats(item, role, path + (index,)))
    return result

def stat_key(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)

def read_whole(path, cap=4 * 1024 * 1024):
    before = os.lstat(path)
    need(stat.S_ISREG(before.st_mode) and before.st_size <= cap, "bounded regular input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_key(before) == stat_key(opened), "open changed input identity")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, cap + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            need(total <= cap, "input exceeds cap")
        raw = b"".join(chunks)
        need(len(raw) == before.st_size, "incomplete input read")
        need(stat_key(opened) == stat_key(os.fstat(fd)), "input changed while reading")
    finally:
        os.close(fd)
    need(stat_key(before) == stat_key(os.lstat(path)), "input changed after read")
    return raw

def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        position = 0
        while position < len(raw):
            amount = os.write(fd, raw[position:])
            need(amount > 0, "short output write")
            position += amount
        os.fsync(fd)
    finally:
        os.close(fd)
    need(read_whole(path) == raw, "output whole readback")

def bind_inputs(data, blobs):
    m, f = data["machine-result"], data["flags-result"]
    need(m["schema"] == "heptakernel.ready-helper-machine-block-relation.v1", "machine schema")
    need(m["status"] == "CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS", "machine status")
    need((m["instruction_count"], m["bytes"], m["HIA_blocks"], m["CFG_edge_count"])
         == (328, 1998, 13, 339), "machine dimensions")
    need(m["undefined_or_forgotten_flags_observed"] is False, "machine forgotten flags")
    need(f["schema"] == "heptakernel.ready-helper-flags-reaching-origins.v1", "flags schema")
    need(f["status"] == "ALL_CONSUMERS_HAVE_DEFINED_FLAGS_UNDER_STATED_MODEL", "flags status")
    need(f["complete_input_and_method_postreads_equal"] is True and
         f["requires_original_successful_terminal"] is True, "flags original handoff")
    summary = f["summary"]
    need((summary["instructions"], summary["reachable_consumers"], summary["required_flag_uses"],
          summary["return_terminals"], summary["trap_terminals"], summary["undefined_use_violations"])
         == (328, 19, 20, 4, 3, 0), "flags dimensions")
    observer = m["observer"]
    need(observer["schema"] == "heptakernel.ready-helper-block-proof-observation.v1", "observer schema")
    need(observer["all_inputs_and_instruction_bytes_bound"] is True and
         observer["complete_postreads_equal"] is True and
         observer["requires_successful_original_process_terminal"] is True, "observer handoff")
    for role, input_role in (("machine-source", "checker"), ("machine-wrapper", "self")):
        need(triple(observer["inputs"][input_role]) == triple(PINS[role]),
             "new machine source/wrapper binding: " + role)
    for role, input_role in (("source", "source"), ("object", "object"), ("decoded", "decoder")):
        need(triple(observer["inputs"][input_role]) == triple(f["inputs"][role]),
             "same complete " + role + " input")
    need(all(x["complete_postread_equal"] is True for x in observer["inputs"].values()),
         "all machine input postreads")
    need(triple(observer["fragment_identity"]) == triple(f["interval"]), "same complete fragment")
    need((f["interval"]["start"], f["interval"]["function_boundary"], f["interval"]["end"])
         == (START, BOUNDARY, END), "fragment boundaries")
    need(all(type(v) is int and v == 0 for v in m["scope"].values()), "machine scope counters")
    need(all(v is False for v in f["scope"].values()), "flags scope counters")

    execution = data["machine-executions"]
    need(len(execution["attempts"]) == 3, "three preserved original machine attempts")
    current = execution["attempts"][2]
    need(current["ordinal"] == 3 and current["status"] == "REVISED_CONTRACT_FIRST_STATIC_DATA_PASS",
         "current original attempt")
    for key, role in (("checker", "machine-source"), ("driver", "machine-wrapper"),
                      ("result", "machine-result"), ("stdout", "machine-stdout"),
                      ("stderr", "machine-stderr")):
        need(triple(current[key]) == triple(PINS[role]), "current execution binding: " + key)
    need(current["original_terminal"]["chunk_id"] == "16cc19" and
         current["original_terminal"]["exit_code"] == 0 and
         current["original_terminal"]["output"] == "", "machine original successful terminal")
    need(current["proof_invocations"] == 1 and execution["old_results_modified"] is False,
         "current new version is separate from old saved attempts")
    need(observer["runtime"]["argv"][-1] in current["launch"]["cmd"],
         "current wrapper argv is in original launch text")
    machine_stdout = data["machine-stdout"]
    need(machine_stdout["status"] == m["status"] and
         triple(machine_stdout["output"]) == triple(PINS["machine-result"]), "machine stdout binding")
    need((machine_stdout["instructions"], machine_stdout["bytes"], machine_stdout["HIA_blocks"],
          machine_stdout["CFG_edges"]) == (328, 1998, 13, 339), "machine stdout counts")
    need(machine_stdout["complete_postreads_equal"] is True and
         machine_stdout["target_execution"] == 0 and blobs["machine-stderr"] == b"",
         "machine original empty stderr and scope")

    previous = data["flags-executions"]
    need(previous["schema"] == "heptakernel.ready-helper-flags-original-execution.v1",
         "flags execution schema")
    need(triple(previous["report"]) == triple(PINS["flags-result"]) and
         triple(previous["source"]) == triple(f["method"]), "flags result and method execution join")
    need(triple(previous["stdout"]) == triple(PINS["flags-stdout"]) and
         triple(previous["stderr"]) == triple(PINS["machine-stderr"]), "flags stream whole identities")
    need(previous["original_terminal"]["chunk_id"] == "12467b" and
         previous["original_terminal"]["exit_code"] == 0 and
         previous["original_terminal"]["output"] == "", "flags original terminal")
    flag_stdout = data["flags-stdout"]
    need(flag_stdout["status"] == f["status"] and flag_stdout["summary"] == summary and
         triple(flag_stdout["report"]) == triple(PINS["flags-result"]), "flags stdout result join")
    need(previous["actual_summary"] == summary, "flags original summary join")
    return {
        "machine_source": triple(PINS["machine-source"]),
        "machine_wrapper": triple(PINS["machine-wrapper"]),
        "machine_result": triple(PINS["machine-result"]),
        "flags_method": triple(f["method"]),
        "flags_result": triple(PINS["flags-result"]),
        "shared_inputs": f["inputs"],
        "fragment": observer["fragment_identity"],
        "machine_original_terminal": {"chunk_id": "16cc19", "exit_code": 0},
        "flags_original_terminal": {"chunk_id": "12467b", "exit_code": 0},
        "both_saved_original_stdout_and_empty_stderr_bound": True,
        "current_source_and_wrapper_bound_not_superseded_version": True,
        "original_terminal_custody_limit":
            "Fixed saved execution records are checked as data; this new checker does not independently contact the execution service."
    }

def edge_key(edge):
    source, target = edge
    return (source, 0 if type(target) is int else 1, target)

def edge_set(records, label):
    pairs = []
    for item in records:
        need(set(item) == {"from", "to"}, label + " exact edge keys")
        source, target = item["from"], item["to"]
        need(type(source) is int and (type(target) is int or target in ("return", "#UD")),
             label + " edge endpoints")
        pairs.append((source, target))
    need(len(pairs) == len(set(pairs)), label + " duplicate edge")
    return set(pairs)

def map_unique(values, key, label):
    result = {}
    for item in values:
        value = item[key]
        need(value not in result, label + " duplicate key")
        result[value] = item
    return result

def graph_and_obligations(machine, flags):
    relations = map_unique(flags["instruction_relations"], "at", "instruction")
    states = map_unique(flags["dataflow"]["states"], "at", "flags state")
    consumers = map_unique(flags["dataflow"]["consumers"], "at", "consumer")
    need(len(relations) == 328 and set(states) == set(relations), "328 instruction/state identities")
    need(flags["dataflow"]["fixed_point_equations_verified"] is True and
         flags["dataflow"]["violations"] == [], "saved flags equations/violations")
    normal, callees, terminals = set(), set(), set()
    predecessor = {at: set() for at in relations}
    cursor, fragments = START, []
    for at, relation in sorted(relations.items()):
        need(at == cursor and type(relation["size"]) is int and relation["size"] > 0,
             "contiguous instruction boundaries")
        need(relation["function"] == ("f38" if at < BOUNDARY else "f39"), "instruction function")
        raw = bytes.fromhex(relation["raw_hex"])
        need(len(raw) == relation["size"], "instruction whole raw length")
        fragments.append(raw)
        cursor += len(raw)
        state = states[at]
        need(state["mnemonic"] == relation["mnemonic"] and
             state["transfer"] == relation["transfer"] and
             state["successors"] == relation["successors"] and
             state["flags_read"] == relation["flags_read"] and state["reachable"] is True,
             "state instruction relation")
        need(len(relation["successors"]) == len(set(relation["successors"])), "duplicate successor")
        for target in relation["successors"]:
            need(target in relations and relation["function"] == relations[target]["function"],
                 "normal edge stays in complete function")
            normal.add((at, target))
            predecessor[target].add(at)
        call_target = relation["direct_call_target"]
        if call_target is not None:
            need(relation["mnemonic"] == "call" and relation["transfer"] == "opaque_call_return",
                 "call relation")
            callees.add((at, call_target))
        if relation["transfer"] in ("trap_terminal", "return_terminal"):
            need(relation["successors"] == [], "terminal has no normal continuation")
            terminals.add((at, "#UD" if relation["transfer"] == "trap_terminal" else "return"))
        else:
            need(len(relation["successors"]) in (1, 2), "normal successor arity")
    need(cursor == END and identity(b"".join(fragments)) == triple(flags["interval"]),
         "full 1998 raw bytes match shared fragment")
    for at in relations:
        need(set(states[at]["predecessors"]) == predecessor[at], "complete predecessor relation")
    complete = edge_set(machine["complete_CFG_edges"], "machine CFG")
    need(len(normal) == 331 and callees == {(71764, 71924)}, "331 normal plus one callee edge")
    expected_terminals = {(70960, "#UD"), (71465, "#UD"), (71843, "return"),
                          (71883, "return"), (71923, "return"),
                          (72249, "#UD"), (72370, "return")}
    need(terminals == expected_terminals, "exact seven RET/UD2 terminal edges")
    need(not (normal & callees or normal & terminals or callees & terminals), "edge classes disjoint")
    need(complete == normal | callees | terminals and len(complete) == 339,
         "complete edge-by-edge 339 = 331 + 1 + 7")
    expected_consumers = {at for at, r in relations.items() if r["flags_read"]}
    need(set(consumers) == expected_consumers and len(consumers) == 19, "exact consumer set")
    obligations = {}
    for at, consumer in sorted(consumers.items()):
        required = relations[at]["flags_read"]
        need(consumer["mnemonic"] == relations[at]["mnemonic"] and
             consumer["reachable"] is True and consumer["required"] == required and
             consumer["status"] == "ALL_REQUIRED_FLAGS_DEFINED", "consumer full relation")
        need(len(required) == len(set(required)) and set(required) <= set(TRACKED),
             "consumer distinct tracked flags")
        items = map_unique(consumer["obligations"], "flag", "flag obligation")
        need(set(items) == set(required), "all and only required obligations")
        for flag, item in items.items():
            need(item["all_reaching_origins_defined"] is True and item["undefined_origins"] == [],
                 "defined flag obligation")
            need(item["origins"] == states[at]["incoming_origins"][flag] and
                 len(item["origins"]) == 1 and flag in states[at]["must_be_defined_on_entry"],
                 "precise singleton incoming definition")
            events = []
            for event_id in item["origins"]:
                event = flags["dataflow"]["origin_events"][event_id]
                need(event["state"] == "DEFINED" and event["flag"] == flag and
                     event["at"] in relations and relations[event["at"]]["mnemonic"] in ("cmp", "test"),
                     "concrete CMP/TEST definition")
                events.append({"id": event_id, **event})
            obligations[(at, flag)] = {"at": at, "mnemonic": relations[at]["mnemonic"],
                                     "flag": flag, "origins": events, "occurrences": []}
    need(len(obligations) == 20, "exact twenty site/flag obligations")
    return relations, states, complete, normal, callees, terminals, obligations

def normalized_op(mnemonic):
    if mnemonic in ("setb", "setbe", "sete", "setne"):
        return "setcc"
    if mnemonic in ("je", "jb"):
        return "jcc"
    if mnemonic == "movabs":
        return "mov"
    if mnemonic == "movzbl":
        return "movzx"
    return mnemonic

def join_all_traces(machine, flags, relations, states, complete, obligations):
    functions = map_unique(machine["functions"], "name", "function")
    need(set(functions) == {"f38", "f39"}, "two named functions")
    covered, witnessed, resets, trace_reports = set(), set(), [], []
    origin_events = flags["dataflow"]["origin_events"]
    total_steps = 0
    for function_name in ("f38", "f39"):
        fn = functions[function_name]
        blocks = map_unique(fn["blocks"], "name", "block")
        need(len(blocks) == (9 if function_name == "f38" else 4), "source block count")
        expected_entry, expected_end, expected_frame = ((START, BOUNDARY, 1376)
            if function_name == "f38" else (BOUNDARY, END, 800))
        need(fn["entry"]["entry"] == expected_entry and fn["entry"]["frame_bytes"] == expected_frame,
             "function entry/frame")
        need(fn["entry"]["end"] == blocks["start"]["start"], "prologue to first block")
        traces = [("<entry>", 0, fn["entry"]["trace"], None)]
        block_offsets = {}
        for block in fn["blocks"]:
            need(isinstance(block["all_matches"], list) and block["all_matches"] and
                 all(x["all_assignment_values_equal"] is True and
                     x["all_edge_arguments_or_return_equal"] is True
                     for x in block["all_matches"]), "saved block match status")
            block_offsets[block["name"]] = set()
            for path_index, path in enumerate(block["machine_paths"]):
                traces.append((block["name"], path_index, path["trace"], path))
        for block_name, path_index, trace, path in traces:
            need(isinstance(trace, list) and trace, "nonempty complete saved trace")
            expected_start = expected_entry if path is None else blocks[block_name]["start"]
            need(trace[0]["offset"] == expected_start, "trace begins at recorded entry/block")
            last = {flag: None for flag in TRACKED}
            read_count = 0
            local_events = []
            for index, item in enumerate(trace):
                at = item["offset"]
                need(at in relations, "trace instruction in graph")
                relation = relations[at]
                need(relation["function"] == function_name and item["end"] == at + relation["size"] and
                     item["op"] == normalized_op(relation["mnemonic"]), "trace length/op/function")
                need(expected_entry <= at < expected_end, "trace inside named function")
                if path is not None:
                    need(blocks[block_name]["start"] <= at < blocks[block_name]["end"],
                         "trace instruction inside its block")
                    block_offsets[block_name].add(at)
                covered.add(at)
                total_steps += 1
                if index:
                    edge = (trace[index - 1]["offset"], at)
                    need(edge in complete, "consecutive saved path edge")
                    witnessed.add(edge)
                reads = item["flags_read"]
                need(isinstance(reads, list), "explicit flags-read list")
                read_flags = [x["flag"] for x in reads]
                need(len(read_flags) == len(set(read_flags)) and
                     set(read_flags) == set(relation["flags_read"]), "each trace flags-read set")
                for read in reads:
                    need(set(read) == {"flag", "value"}, "exact read fields")
                    flag = read["flag"]
                    writer = last[flag]
                    need(writer is not None, "trace reads unknown/forgotten/call-clobbered flag")
                    need(read["value"] == writer["value"], "read symbolic value equals last writer")
                    obligation = obligations[(at, flag)]
                    allowed = [x["id"] for x in obligation["origins"]]
                    need(writer["origins"] == allowed and
                         all(x["at"] == writer["at"] for x in obligation["origins"]),
                         "trace last writer equals exact independent reaching origin")
                    need(states[at]["incoming_origins"][flag] == allowed,
                         "consumer state relation unchanged")
                    occurrence = {"function": function_name, "block": block_name, "path": path_index,
                                  "trace_index": index, "writer": writer["at"],
                                  "writer_trace_index": writer["trace_index"],
                                  "value_identity": identity(canonical(read["value"]))}
                    obligation["occurrences"].append(occurrence)
                    read_count += 1
                    local_events.append([at, flag, writer["at"]])

                transfer = relation["transfer"]
                is_writer = transfer in ("arithmetic_define", "logical_define")
                need(("flags_written" in item) == is_writer and
                     ("flags_source" in item) == is_writer, "explicit modeled writer presence")
                need(("flags_forget" in item) == (transfer == "conditional_shift"),
                     "shift forgetting marker presence")
                need(("callee_summary" in item) == (transfer == "opaque_call_return"),
                     "call summary marker presence")
                if is_writer:
                    written = item["flags_written"]
                    need(set(written) == {"CF", "ZF", "other_flags"} and item["flags_source"] == at,
                         "modeled writer fields and source")
                    for flag in TRACKED:
                        ids = states[at]["outgoing_origins"][flag]
                        need(len(ids) == 1 and origin_events[ids[0]]["state"] == "DEFINED" and
                             origin_events[ids[0]]["at"] == at and origin_events[ids[0]]["flag"] == flag,
                             "writer's independent outgoing origin")
                        last[flag] = {"at": at, "value": written[flag],
                                      "trace_index": index, "origins": ids}
                elif transfer == "conditional_shift":
                    forget = item["flags_forget"]
                    need(set(forget) == {"CF", "ZF", "reason"} and
                         forget["CF"] is True and forget["ZF"] is True and
                         isinstance(forget["reason"], str), "conservative shift forgetting")
                    last = {flag: None for flag in TRACKED}
                    resets.append({"function": function_name, "block": block_name,
                                   "path": path_index, "at": at, "reason": "shift_unknown"})
                elif transfer == "opaque_call_return":
                    call = item["callee_summary"]
                    need(call["offset"] == at and call["target"] == relation["direct_call_target"],
                         "call summary exact target")
                    witnessed.add((at, call["target"]))
                    last = {flag: None for flag in TRACKED}
                    resets.append({"function": function_name, "block": block_name,
                                   "path": path_index, "at": at, "reason": "callee_clobber"})
                else:
                    need(transfer in ("preserve", "trap_terminal", "return_terminal"),
                         "known remaining transfer")
                if transfer in ("trap_terminal", "return_terminal"):
                    need(index == len(trace) - 1, "terminal is last instruction of saved path")

            final = trace[-1]["offset"]
            if path is None:
                edge = (final, fn["entry"]["end"])
            elif path["kind"] == "goto":
                need(path["target"] in blocks, "complete source block target")
                edge = (final, blocks[path["target"]]["start"])
            elif path["kind"] == "ret":
                need(relations[final]["transfer"] == "return_terminal", "return path terminal")
                edge = (final, "return")
            else:
                need(path["kind"] == "trap" and relations[final]["transfer"] == "trap_terminal",
                     "trap path terminal")
                edge = (final, "#UD")
            need(edge in complete, "saved path final edge")
            witnessed.add(edge)
            trace_reports.append({"function": function_name, "block": block_name,
                                  "path": path_index, "instructions": len(trace),
                                  "trace_identity": identity(canonical(trace)),
                                  "flag_reads": local_events, "flag_read_occurrences": read_count,
                                  "exit_edge": list(edge),
                                  "every_read_has_exact_local_writer_and_saved_origin": True})
        for block in fn["blocks"]:
            need(block_offsets[block["name"]] == set(block["instruction_offsets"]) and
                 len(block_offsets[block["name"]]) == block["instruction_count"],
                 "complete per-block instruction coverage")
    need(covered == set(relations), "all 328 instructions covered by saved traces")
    need(witnessed == complete, "every one of 339 edges witnessed by complete saved paths")
    need(len(trace_reports) == 25, "two prologues and 23 complete block paths")
    need(all(x["occurrences"] for x in obligations.values()), "all twenty required reads witnessed")
    need({x["at"] for x in resets if x["reason"] == "shift_unknown"} == {70962, 71467, 72251},
         "three shift sites reset tracked flags")
    need({x["at"] for x in resets if x["reason"] == "callee_clobber"} == {71764},
         "one opaque callee clobber site")
    return {"trace_count": len(trace_reports), "block_paths": len(trace_reports) - 2,
            "instruction_occurrences": total_steps, "unique_instructions": len(covered),
            "unique_consumer_instructions": len({key[0] for key in obligations}),
            "unique_site_flag_reads": len(obligations),
            "flag_read_occurrences": sum(x["flag_read_occurrences"] for x in trace_reports),
            "all_complete_edges_witnessed": True,
            "traces": trace_reports,
            "consumers": [obligations[key] for key in sorted(obligations)],
            "conservative_reset_occurrences": resets,
            "comparison_limit":
                "Symbolic flag values are compared structurally to the saved local writer; their arithmetic truth and the machine proof are not re-evaluated."}

def activation_join(machine):
    activation = machine["complete_activation_memory"]
    combined = activation["f38_and_nested_f39"]
    standalone = activation["standalone_f39"]
    expected_parent = {
        "parent_locals": [-1376, 0], "parent_saved_BP": [0, 8],
        "parent_incoming_return": [8, 16], "nested_CALL_return": [-1384, -1376],
        "nested_saved_parent_BP": [-1392, -1384], "nested_f39_locals": [-2192, -1392]
    }
    expected_child = {"locals": [-800, 0], "saved_BP": [0, 8], "incoming_return": [8, 16]}
    def partition(record, expected, span):
        for name, interval in expected.items():
            need(record[name] == interval, "activation component: " + name)
        ordered = sorted(expected.values())
        need(ordered[0][0] == span[0] and ordered[-1][1] == span[1] and
             all(left[1] == right[0] for left, right in zip(ordered, ordered[1:])),
             "complete activation has no gap or overlap")
        need(record["covered_span"] == span, "complete activation covered span")
    partition(combined, expected_parent, [-2192, 16])
    partition(standalone, expected_child, [-800, 16])
    need(combined["coordinates"] == "relative to f38 RBP" and
         standalone["coordinates"] == "relative to f39 RBP", "activation coordinate systems")
    geometry = machine["internal_call_memory_geometry"]
    expected_geometry = {
        "parent_frame_bytes": 1376, "child_frame_bytes": 800,
        "return_slot": [-1384, -1376], "saved_parent_BP": [-1392, -1384],
        "child_frame": [-2192, -1392], "argument": [-1376, -1368], "result": [-864, -856]
    }
    need(geometry == expected_geometry, "exact internal call geometry")
    need(geometry["child_frame"][1] - geometry["child_frame"][0] == 800 and
         geometry["return_slot"][1] == -geometry["parent_frame_bytes"],
         "child frame and CALL return geometry")
    for key in ("argument", "result"):
        low, high = geometry[key]
        need(-1376 <= low < high <= 0 and high - low == 8, "nested input/result stays in parent locals")
    need(geometry["argument"][1] <= geometry["result"][0], "nested input/result disjoint")
    returns, accesses = [], 0
    for fn in machine["functions"]:
        name = fn["name"]
        span = [-2192, 16] if name == "f38" else [-800, 16]
        need(fn["entry"]["argument_stride_bytes"] == 16 and
             fn["entry"]["result_slot_bytes_written"] == 8 and
             fn["layout"]["frame_bytes"] == (1376 if name == "f38" else 800),
             "entry vector/frame agreement")
        need(fn["layout"]["saved_BP"] == {"low": 0, "high": 8} and
             fn["layout"]["return_address"] == {"low": 8, "high": 16},
             "layout control cells")
        all_traces = [fn["entry"]["trace"]] + [
            path["trace"] for block in fn["blocks"] for path in block["machine_paths"]]
        for trace in all_traces:
            for item in trace:
                for access_kind in ("memory_reads", "memory_writes"):
                    for access in item[access_kind]:
                        address = access["address"]
                        if address.get("k") == "ptr" and address.get("region") == "frame":
                            need(type(access["width"]) is int and access["width"] > 0 and
                                 access["width"] % 8 == 0, "frame access whole bytes")
                            low, high = address["offset"], address["offset"] + access["width"] // 8
                            need(span[0] <= low < high <= span[1], "saved frame access inside full activation")
                            if access_kind == "memory_writes":
                                need(high <= 8, "incoming RET cell is read-only")
                            accesses += 1
                if item["op"] == "ret":
                    need(item["memory_writes"] == [] and len(item["memory_reads"]) == 1,
                         "RET reads a control cell without writing it")
                    read = item["memory_reads"][0]
                    need(read["address"] == {"k": "ptr", "region": "frame", "offset": 8} and
                         read["width"] == 64 and
                         read["value"] == {"k": "ptr", "region": "return_ip", "offset": 0},
                         "RET reads exact incoming [8,16) cell")
                    returns.append({"function": name, "at": item["offset"],
                                    "read_only_control_cell": [8, 16]})
    need(len(returns) == 4 and {x["at"] for x in returns} == {71843, 71883, 71923, 72370},
         "four exact saved RET control reads")
    footprint = machine["combined_may_write_footprint"]
    need("parent_incoming_return" not in footprint and "incoming_return" not in footprint,
         "full activation is explicitly broader than may-write set")
    return {"f38_and_nested_f39": {"coordinates": combined["coordinates"],
                                  "components": expected_parent, "covered_half_open_span": [-2192, 16]},
            "standalone_f39": {"coordinates": standalone["coordinates"],
                               "components": expected_child, "covered_half_open_span": [-800, 16]},
            "internal_call_memory_geometry": geometry,
            "saved_frame_access_occurrences_checked": accesses,
            "incoming_return_read_only_sites": sorted(returns, key=lambda x: x["at"]),
            "external_disjointness_is_retained_precondition_not_runtime_observation": True,
            "complete_activation_not_replaced_by_may_write_footprint": True}

def run():
    need(sys.implementation.name == "cpython" and sys.flags.isolated and
         sys.flags.ignore_environment and sys.flags.no_site and sys.flags.dont_write_bytecode and
         sys.flags.optimize == 0 and __debug__, "CPython -I -S -B ordinary exact data mode")
    need(len(sys.argv) == 1, "fixed local invocation has no extra arguments")
    method_before = read_whole(Path(__file__))
    blobs, data, floats = {}, {}, []
    for role, pin in PINS.items():
        raw = read_whole(BASE / "inputs" / pin["file"])
        need(identity(raw) == triple(pin), "whole input pin: " + role)
        blobs[role] = raw
        if role not in ("machine-source", "machine-wrapper", "machine-stderr"):
            data[role] = exact_json(raw)
            floats.extend(metadata_floats(data[role], role))
    bindings = bind_inputs(data, blobs)
    machine, flags = data["machine-result"], data["flags-result"]
    relations, states, complete, normal, callees, terminals, obligations = graph_and_obligations(machine, flags)
    traces = join_all_traces(machine, flags, relations, states, complete, obligations)
    memory = activation_join(machine)
    for role, pin in PINS.items():
        need(read_whole(BASE / "inputs" / pin["file"]) == blobs[role],
             "complete input postread: " + role)
    need(read_whole(Path(__file__)) == method_before, "complete method postread")
    edge_rows = [{"from": source, "to": target,
                  "kind": "normal" if (source, target) in normal else
                          "callee" if (source, target) in callees else "terminal"}
                 for source, target in sorted(complete, key=edge_key)]
    summary = {
        "instructions": 328, "normal_edges": len(normal), "callee_edges": len(callees),
        "terminal_edges": len(terminals), "complete_edges": len(complete),
        "complete_saved_block_paths": traces["block_paths"], "prologues": 2,
        "trace_instruction_occurrences": traces["instruction_occurrences"],
        "unique_consumer_instructions": traces["unique_consumer_instructions"],
        "unique_site_flag_reads": traces["unique_site_flag_reads"],
        "path_flag_read_occurrences": traces["flag_read_occurrences"],
        "undefined_or_mismatched_read_occurrences": 0,
        "f38_complete_activation_half_open": [-2192, 16],
        "f39_complete_activation_half_open": [-800, 16],
        "new_saved_data_join_invocations": 1,
        "old_proof_or_decoder_invocations": 0, "target_execution": 0
    }
    result = {
        "schema": "heptakernel.ready-helper-machine-flags-saved-data-join.v1",
        "status": "FIXED_MACHINE_PATHS_AND_FLAGS_ORIGINS_CONSISTENT",
        "method": identity(method_before), "inputs": {role: triple(pin) for role, pin in PINS.items()},
        "bindings": bindings, "summary": summary,
        "edge_join": {"exact_disjoint_decomposition": "339 = 331 normal + 1 callee + 7 RET/UD2",
                      "every_edge_compared": True, "every_edge_witnessed_in_saved_paths": True,
                      "complete_edges": edge_rows, "canonical_edge_identity": identity(canonical(edge_rows))},
        "trace_flag_join": traces, "activation_join": memory,
        "retained_machine_preconditions": machine["preconditions"],
        "retained_flags_conditions": flags["conditions"],
        "exact_integer_parsing": True, "timing_float_tokens_preserved_only_as_metadata": floats,
        "complete_input_and_method_postreads_equal": True,
        "requires_original_successful_terminal_and_empty_stderr": True,
        "not_proved": [
            "No symbolic predicate is solved or re-proved by this join.",
            "No original decoder, flags analyzer or machine proof function is reexecuted.",
            "The source-to-machine proof remains conditional on its complete saved premises.",
            "The checker does not establish concrete mapping, permissions, physical nonaliasing, CET state, lifetime, asynchronous behavior or runtime safety.",
            "No whole caller, scheduler, kernel or full Linux rewrite qualification follows."
        ],
        "scope": {"new_saved_data_join": True, "BDD_reexecution": False, "decoder_reexecution": False,
                  "flags_analyzer_reexecution": False, "machine_proof_reexecution": False,
                  "compiler_invocation": False, "object_loading": False, "CPU_emulation": False,
                  "target_execution": False, "guest_execution": False, "refs_written": False}
    }
    return result

def main():
    output = BASE / "data-01"
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        started = time.monotonic_ns()
        result = run()
        result["new_data_check_elapsed_ns"] = str(time.monotonic_ns() - started)
        raw = (json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
        write_new(output / "join-report.json", raw)
        summary = {"status": result["status"], "report": identity(raw),
                   "summary": result["summary"], "complete_postreads_equal": True}
        print(json.dumps(summary, sort_keys=True, ensure_ascii=True), flush=True)
        return 0
    except BaseException as exc:
        failure = {"schema": "heptakernel.ready-helper-machine-flags-join-failure.v1",
                   "status": "FAIL", "type": type(exc).__name__, "message": str(exc),
                   "successful_report_if_present_is_invalid": True}
        try:
            write_new(output / "failure.json", (json.dumps(failure, sort_keys=True, indent=2) + "\n").encode("ascii"))
        except BaseException as marker_error:
            print("FAILURE_MARKER_ERROR " + type(marker_error).__name__ + ": " + str(marker_error), file=sys.stderr)
        print("FAILED " + type(exc).__name__ + ": " + str(exc), file=sys.stderr, flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
