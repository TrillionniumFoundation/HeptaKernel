#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join fixed complete-f31 proof, flags, raw bytes and original data records.

No proof, decoder, flags program or target is invoked. Trace expressions are
compared as saved data, never evaluated. A compatible join retains all premises.
"""
import argparse
import collections
import decimal
import hashlib
import json
import os
import re
import stat
import sys
import traceback

PINS = {
  "proof": {
    "bytes": 4908144,
    "sha256": "70207b15e7f0494dad2761b9d726514e8c15b58154a766151b9650b0083b4062",
    "git_blob": "65e5bfdeeba1a6ced8c4911daa83ca8c6545cc05"
  },
  "flags": {
    "bytes": 640771,
    "git_blob": "8adf9c0efeb26c48bf81fe9ed897e52623aa8753",
    "sha256": "fe4bf79e4a23f294e476eb010334f5c135e620382938cb708977be5e42c834ee"
  },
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
  "proof_execution": {
    "bytes": 9612,
    "sha256": "20f2cb33b9f5ac36b919758e51b47dfbfae7b130ae338d4865a2167c467012cb",
    "git_blob": "3a66c9c156aa6b3cfcd15fcbfbc97abaf7af7904"
  },
  "flags_execution": {
    "bytes": 24920,
    "sha256": "aa6545054fd82a77aaf31ae11c4f13e16dd3782837f13659ea3a91aad8243e60",
    "git_blob": "52127780a66251c829c3e1db872e6b244506c766"
  },
  "proof_stdout": {
    "bytes": 355,
    "sha256": "0c31a60c93d377deafc8f7ee008b9ce23cf71faba5d28049608d90318ac93daa",
    "git_blob": "71a54f921292e029c43be9b9b419277458c9ed78"
  },
  "proof_stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  }
}
PROOF_CHECKER = {"bytes":66638,"sha256":"a9d91e460356274d7a860bc5125b2dccbdaa65c701959ec65b2a461c5c60be64","git_blob":"67586fcfbdeccd764d5949a23d3ca8f50bf7aeaf"}
PROOF_OBSERVER = {"bytes":21421,"sha256":"7935a5a5929a79650d307ad6532e3ef81c208afb4a536d1bbcd784d58246eb64","git_blob":"4663342ca6c8c91605b0bfb1aa286d6e3d8253b5"}
FLAGS_CHECKER = {"bytes":48111,"sha256":"13edaea7781c0ae03ec143f6bc1109b7eab0b1eceea5c7db736ac2890804d806","git_blob":"0f14a20190671cabe1882dabf16267955e05b2fc"}
PREFIX_DECODER = "e50502bd71132f7e8d4d973bb912dc99105fb20c"
SUFFIX_DECODER = "6a521ac96722ef354d09f2fbe154b505fe611ce3"
TEXT_PIN = {"bytes": 72470, "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be",
            "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a"}
RAW_FUNCTION_PIN = {"bytes": 1999, "git_blob": "03f119586aad55f1032355a0ec9b15d23e0b4468",
                    "sha256": "c077be81798409f35362c435cf6839b5a79a62f9c3b189895bfb68fafa0d3c84"}
HIA_FUNCTION_PIN = {"bytes": 2097, "git_blob": "b498735c3f13f44a891156606db9bc8be05bcdb6",
                    "sha256": "b927332bcbd4abb3bb33af0ed64c32c6b637c7b44d924357a440c1de77b0f5a7"}
START, END, CALL, CONTINUATION, CALLEE = 56698, 58697, 57738, 57743, 70373
BLOCKS = (("start", 56748, 57682), ("choose", 57682, 58082),
          ("nopeer", 58082, 58379), ("comparepick", 58379, 58617),
          ("yes", 58617, 58657), ("invalid", 58657, 58697))
FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
READS = {"jb": ["CF"], "je": ["ZF"], "setb": ["CF"],
         "setbe": ["CF", "ZF"], "sete": ["ZF"], "setne": ["ZF"]}
FLAG_WRITERS = frozenset(("cmp", "sub", "and", "or", "test"))
SHIFTS = frozenset(("shl", "shr"))
MAX_OUTPUT = 4 * 1024 * 1024
SCOPE = {
    "saved_data_join_only": True, "proof_program_rerun": False,
    "flags_program_rerun": False, "decoder_rerun": False,
    "target_or_CPU_emulator_invoked": False, "compiler_or_guest_invoked": False,
    "symbolic_expressions_evaluated": False, "new_HIA_or_machine_proof": False,
    "callee_or_memory_or_return_validity_proved": False, "kernel_qualified": False,
}

class Refusal(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise Refusal(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def triple(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def whole_read(path, maximum, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
                "bounded regular data input")
        parts, total = [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - total))
            if not part:
                break
            parts.append(part)
            total += len(part)
            require(total <= maximum, "input exceeds bound")
        after = os.fstat(fd)
        attrs = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size,
                           s.st_mtime_ns, s.st_ctime_ns)
        require(attrs(before) == attrs(after) and total == before.st_size, "stable whole input")
        raw = b"".join(parts)
        require(expected is None or identity(raw) == expected, "whole identity mismatch")
        return raw
    finally:
        os.close(fd)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def forbidden_number(value):
    raise Refusal("noninteger JSON number: " + value)

def parse_json(raw, metadata=False):
    result = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object, parse_int=int,
                        parse_float=decimal.Decimal if metadata else forbidden_number,
                        parse_constant=forbidden_number)
    if metadata:
        pending = [(None, result)]
        while pending:
            key, value = pending.pop()
            if isinstance(value, decimal.Decimal):
                require(key == "wall_time_seconds" and value.is_finite() and value >= 0,
                        "decimals only in original terminal duration metadata")
            elif isinstance(value, dict):
                pending.extend(value.items())
            elif isinstance(value, list):
                pending.extend((key, item) for item in value)
    return result

def small_integer(value, lower, upper, label):
    require(type(value) is int and lower <= value <= upper, "integer bound: " + label)
    return value

def value_identity(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return {"representation": "canonical exact JSON value; no expression evaluation", **identity(raw)}

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

def write_new(path, raw):
    require(len(raw) <= MAX_OUTPUT, "output bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            require(count > 0, "short output write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    require(whole_read(path, MAX_OUTPUT, identity(raw)) == raw, "complete output readback")
    return identity(raw)

def admit_reports(inputs):
    proof, flags = parse_json(inputs["proof"]), parse_json(inputs["flags"])
    prefix, suffix = parse_json(inputs["prefix"]), parse_json(inputs["suffix"])
    require(proof["schema"] == "heptakernel.ready-selector-complete-f31-block-relation.v1"
            and proof["status"] == "CONDITIONAL_FIXED_COMPLETE_F31_REFINEMENT_PASS",
            "fixed conditional proof schema/status")
    require(flags["schema"] == "heptakernel.ready-f31-flags-reaching-definitions.v1" and
            flags["status"] == "ALL_COMPLETE_F31_CF_ZF_READS_MUST_DEFINED",
            "fixed complete-function flags schema/status")
    require(proof["function"] == "f31" and proof["instruction_count"] == 331 and
            proof["bytes"] == 1999 and proof["CFG_edge_count"] == 343 and
            proof["HIA_blocks"] == 6, "complete proof scope")
    require(flags["method"] == FLAGS_CHECKER and flags["function"]["function"] == "f31",
            "new complete-function flags source")
    observer = proof["observer"]
    require(observer["schema"] == "heptakernel.ready-complete-f31-proof-observation.v1" and
            triple(observer["inputs"]["checker"]) == PROOF_CHECKER and
            triple(observer["inputs"]["self"]) == PROOF_OBSERVER,
            "successful revised proof source and observer identities")
    for role in ("prefix", "suffix", "object", "source"):
        require(triple(observer["inputs"][role]) == flags["inputs"][role] == PINS[role] and
                observer["inputs"][role]["complete_postread_equal"] is True,
                "same full inputs in both results: " + role)
    require(observer["complete_postreads_equal"] is True and
            observer["all_whole_inputs_and_used_instruction_bytes_bound"] is True and
            observer["complete_decoded_CFG_edges_joined"] is True and
            observer["requires_successful_original_process_terminal"] is True,
            "proof whole-data custody assertions")
    require(flags["analysis"]["complete_method_and_five_input_postreads_equal"] is True and
            flags["requires_original_exit_zero_and_no_failure_marker"] is True,
            "flags whole-data custody assertions")
    require(observer["complete_function_identity"] == RAW_FUNCTION_PIN and
            observer["text_identity"] == TEXT_PIN and
            observer["complete_source_function_identities"]["f31"] == HIA_FUNCTION_PIN,
            "proof complete raw/source function identity")
    binding = flags["whole_function_binding"]
    require(binding["raw_function"] == RAW_FUNCTION_PIN and
            binding["source_function"] == HIA_FUNCTION_PIN and
            binding["object"] == PINS["object"] and binding["whole_text"] == TEXT_PIN,
            "flags complete raw/source binding")
    require(all(type(value) is int and value == 0 for value in proof["scope"].values()),
            "proof did not execute targets or old methods")
    require(flags["scope"]["saved_data_only"] is True and
            all(value is False for key, value in flags["scope"].items() if key != "saved_data_only"),
            "flags qualification remains limited")
    require(prefix["schema"] == "heptakernel.ready-selector-three-caller-prefix-data-decode.v1" and
            prefix["status"] == "FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS" and
            prefix["method"]["git_blob"] == PREFIX_DECODER, "fixed prefix producer")
    require(suffix["schema"] == "heptakernel.ready-selector-f31-suffix-data-decode.v1" and
            suffix["status"] == "FIXED_F31_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS" and
            suffix["method"]["git_blob"] == SUFFIX_DECODER and
            suffix["inputs"]["prefix"] == PINS["prefix"], "fixed suffix producer")
    for report in (prefix, suffix):
        require(report["inputs"]["object"] == PINS["object"] and
                report["inputs"]["source"] == PINS["source"] and
                report["complete_postreads_equal"] is True, "same saved raw decoder inputs")
    require(proof["all_raw_instructions_and_edges_covered"] is True and
            proof["all_entry_to_return_or_trap_relations_equal"] is True and
            proof["undefined_or_forgotten_flags_observed"] is False,
            "selected proof result assertions")
    return proof, flags, prefix, suffix

def producer_records(inputs, proof, flags):
    p = parse_json(inputs["proof_execution"], metadata=True)
    f = parse_json(inputs["flags_execution"], metadata=True)
    require(p["schema"] == "heptakernel.complete-f31-refinement-original-executions.v1" and
            p["current_checker"] == PROOF_CHECKER["git_blob"] and
            p["current_observer"] == PROOF_OBSERVER["git_blob"], "original revised proof record")
    require(len(p["attempts"]) == 2 and
            p["attempts"][0]["original_terminal"]["chunk_id"] == "e0211c" and
            p["attempts"][0]["original_terminal"]["exit_code"] == 1,
            "earlier failed version remains failed")
    current = p["attempts"][1]
    require(current["ordinal"] == 2 and
            current["status"] == "REVISED_SOURCE_FIRST_COMPLETE_STATIC_DATA_PASS" and
            triple(current["checker"]) == PROOF_CHECKER and
            triple(current["observer"]) == PROOF_OBSERVER and
            triple(current["result"]) == PINS["proof"], "current successful original result")
    require(current["original_initial"]["chunk_id"] == "d7810c" and
            current["original_initial"]["session_id"] == 30491 and
            current["original_terminal"]["chunk_id"] == "cdb803" and
            current["original_terminal"]["exit_code"] == 0 and
            current["original_terminal"]["output"] == "", "proof original launch/terminal")
    require(triple(current["stdout"]) == PINS["proof_stdout"] and
            triple(current["stderr"]) == PINS["proof_stderr"] and inputs["proof_stderr"] == b"",
            "complete original proof streams")
    summary = parse_json(inputs["proof_stdout"])
    require(summary["status"] == proof["status"] and summary["output"] == PINS["proof"] and
            summary["instructions"] == 331 and summary["bytes"] == 1999 and
            summary["CFG_edges"] == 343 and summary["complete_postreads_equal"] is True,
            "proof original stdout/report relation")
    require(current["new_version_entry_invocations"] == 1 and
            current["old_helper_proof_calls"] == current["old_decoder_calls"] ==
            current["target_execution"] == 0, "original proof limited execution counts")
    require(f["schema"] == "heptakernel.ready-f31-flags-original-executions.v1" and
            f["source"] == FLAGS_CHECKER and len(f["actual_attempts"]) == 1,
            "new flags original execution record")
    actual = f["actual_attempts"][0]
    require(actual["original_initial"] == actual["original_terminal"] and
            actual["original_terminal"]["chunk_id"] == "1f6f02" and
            actual["original_terminal"]["exit_code"] == 0 and
            actual["original_terminal"]["output"] == "", "one completed original flags tool result")
    require(triple(actual["invocation"]["source"]) == FLAGS_CHECKER and
            triple(actual["outputs"]["report"]) == PINS["flags"] and
            actual["failure_marker_observed"] is False and
            actual["observed_output_directory_entries"] == ["flags-report.json"],
            "flags source/result/no-failure record")
    for role in ("stdout", "stderr"):
        raw = actual["complete_" + role].encode("ascii")
        require(identity(raw) == triple(actual["outputs"][role]), "complete original flags stream")
    require(actual["complete_stderr"] == "", "empty original flags stderr")
    flag_summary = parse_json(actual["complete_stdout"].encode("ascii"))
    require(flag_summary["status"] == flags["status"] and
            flag_summary["report"] == PINS["flags"] and flag_summary["counts"] == flags["counts"]
            and flag_summary["exit_code"] == 0, "flags original stdout/report relation")
    require(actual["new_flags_program_invocations"] == 1 and
            actual["old_program_invocations"] == actual["target_invocations"] == 0,
            "flags original execution scope")
    return {
        "proof_record": PINS["proof_execution"], "proof_checker": PROOF_CHECKER,
        "proof_observer": PROOF_OBSERVER, "proof_initial": "d7810c", "proof_session": 30491,
        "proof_terminal": "cdb803", "proof_exit": 0,
        "prior_failure_terminal": "e0211c", "prior_failure_exit": 1,
        "prior_failure_payloads_not_reverified_here": True,
        "flags_record": PINS["flags_execution"], "flags_source": FLAGS_CHECKER,
        "flags_terminal": "1f6f02", "flags_exit": 0,
        "all_selected_original_report_and_stream_relations_match": True,
        "original_tools_not_replayed": True,
        "duration_decimals_parsed_exactly_as_metadata_only": True}

def collect_raw(prefix, suffix, object_raw, source_raw):
    prefix_rows = [row for row in prefix["instructions"] if row["prefix"] == "f31"]
    suffix_rows = suffix["instructions"]
    require(len(prefix_rows) == 177 and len(suffix_rows) == 154,
            "two fixed decoded partitions")
    text = object_raw[64:64 + TEXT_PIN["bytes"]]
    require(identity(text) == TEXT_PIN and identity(text[START:END]) == RAW_FUNCTION_PIN,
            "complete object text and complete f31 bytes")
    matches = list(re.finditer(rb"^fn f31\([^\n]*\n.*?^end\n",
                               source_raw, re.MULTILINE | re.DOTALL))
    require(len(matches) == 1 and identity(matches[0].group()) == HIA_FUNCTION_PIN,
            "complete unique HIA f31 bytes")
    nodes, cursor = {}, START
    for row in prefix_rows + suffix_rows:
        offset = small_integer(row["text_offset"], START, END - 1, "instruction offset")
        size = small_integer(row["size"], 1, 15, "instruction size")
        require(offset == cursor and offset not in nodes and row["next_offset"] == offset + size,
                "complete contiguous raw instruction partition")
        encoded = row["raw_hex"]
        require(type(encoded) is str and re.fullmatch(r"[0-9a-f]+", encoded) is not None and
                len(encoded) == 2 * size, "canonical complete raw hex")
        require(bytes.fromhex(encoded) == text[offset:offset + size],
                "each decoded row equals actual full object bytes")
        require(row["flags"]["read"] == READS.get(row["mnemonic"], []),
                "fixed required flags per decoded consumer")
        nodes[offset] = row
        cursor += size
    require(cursor == END and len(nodes) == 331 and
            prefix_rows[-1]["next_offset"] == CONTINUATION and
            suffix_rows[0]["text_offset"] == CONTINUATION,
            "full function closes exactly at final return")
    return nodes, {"whole_object": PINS["object"], "whole_text": TEXT_PIN,
                   "complete_raw_function": RAW_FUNCTION_PIN,
                   "complete_HIA_function": HIA_FUNCTION_PIN,
                   "HIA_byte_offset": matches[0].start(),
                   "prefix_rows": 177, "suffix_rows": 154,
                   "all_331_saved_rich_rows_match_current_object_bytes": True,
                   "no_instruction_decoder_invoked": True}

def raw_edges(nodes):
    edges = []
    for offset, row in nodes.items():
        raw, end, op = bytes.fromhex(row["raw_hex"]), row["next_offset"], row["mnemonic"]
        control = row["control"]
        def add(target, category, kind):
            if category == "normal":
                require(type(target) is int and target in nodes, "normal edge hits instruction start")
            edges.append({"from": offset, "to": target, "category": category, "kind": kind})
        if op in ("call", "jmp", "jb", "je"):
            expected = {"call": (b"\xe8", 5), "jmp": (b"\xe9", 5),
                        "jb": (b"\x72", 2), "je": (b"\x0f\x84", 6)}[op]
            opcode, length = expected
            require(len(raw) == length and raw.startswith(opcode), "direct control encoding")
            target = end + int.from_bytes(raw[len(opcode):], "little", signed=True)
            require(control["target"] == target and row["operands"][0]["text_offset"] == target,
                    "saved target equals signed raw displacement")
            if op == "call":
                require((offset, target, end, raw.hex()) == (CALL, CALLEE, CONTINUATION, "e856310000")
                        and control["kind"] == "direct_call" and
                        control["call_fallthrough_requires_normal_return"] is True and
                        control["fallthrough"] == end, "unique fixed conditional call continuation")
                add(target, "callee", "direct_call")
                add(end, "normal", "normal_call_return_continuation")
            elif op == "jmp":
                require(control["kind"] == "direct_jump" and control["fallthrough"] is None,
                        "unconditional branch control")
                add(target, "normal", "direct_jump")
            else:
                require(control["kind"] == "conditional_branch" and control["fallthrough"] == end,
                        "conditional branch control")
                add(target, "normal", "conditional_branch")
                add(end, "normal", "fallthrough")
        elif op == "ud2":
            require(raw == b"\x0f\x0b" and control["kind"] == "trap" and
                    control["trap"] == "#UD" and control["fallthrough"] is None,
                    "explicit UD2 terminal")
            add("#UD", "trap", "trap_terminal")
        elif op == "ret":
            require(raw == b"\xc3" and control["kind"] == "return" and
                    control["fallthrough"] is None, "explicit return terminal")
            add("return_to_caller", "return", "return_terminal")
        else:
            require(control["kind"] == "fallthrough" and control["target"] is None and
                    control["fallthrough"] == end and control["trap"] is None,
                    "ordinary fixed sequential control")
            add(end, "normal", "fallthrough")
    keys = [(row["from"], row["to"]) for row in edges]
    require(len(keys) == len(set(keys)) == 343 and
            collections.Counter(row["category"] for row in edges) ==
            {"normal": 333, "callee": 1, "trap": 7, "return": 2}, "complete distinct CFG")
    return edges

def join_edges(proof, flags, edges):
    expected = {(row["from"], row["to"]): row for row in edges}
    proof_rows, flags_rows = proof["complete_CFG_edges"], flags["function"]["independently_reconstructed_edges"]
    require(len(proof_rows) == len(flags_rows) == len(expected), "full reported edge cardinalities")
    seen_proof, seen_flags = set(), set()
    proof_classes = {"normal": "within_full_f31", "callee": "bound_callee_contract",
                     "trap": "architectural_trap_boundary", "return": "normal_function_return"}
    for row in proof_rows:
        target = "return_to_caller" if row["to"] == "return" else row["to"]
        key = (row["from"], target)
        require(key in expected and key not in seen_proof and row["function"] == "f31",
                "each proof edge has a unique exact raw counterpart")
        require(row["coverage"] == proof_classes[expected[key]["category"]],
                "proof boundary semantics match raw endpoint")
        seen_proof.add(key)
    for row in flags_rows:
        key = (row["from"], row["to"])
        require(key in expected and key not in seen_flags, "each flags edge has exact raw counterpart")
        raw = expected[key]
        category = raw["category"]
        coverage = ("within_complete_function" if category == "normal" else
                    "callee_not_traversed" if category == "callee" else "architectural_terminal")
        require(row["kind"] == raw["kind"] and row["coverage"] == coverage and
                row["normal_data_flow_edge"] is (category == "normal"),
                "flags edge kind and data-flow coverage")
        if row["kind"] == "normal_call_return_continuation":
            require(row["requires_callee_normal_return"] is True and
                    row["returned_flags"] == "all six UNKNOWN", "call continuation is conditional")
        seen_flags.add(key)
    require(seen_proof == seen_flags == set(expected), "all 343 exact edges agree")
    return {(row["from"], row["to"]) for row in edges if row["category"] == "normal"}

def flags_consumers(flags, nodes, normal_edges):
    function = flags["function"]
    states = {row["offset"]: row for row in function["instruction_flag_states"]}
    require(len(states) == len(function["instruction_flag_states"]) == len(nodes) and
            set(states) == set(nodes), "all saved flags instruction states")
    predecessors = {offset: set() for offset in nodes}
    successors = {offset: set() for offset in nodes}
    for start, end in normal_edges:
        predecessors[end].add(start)
        successors[start].add(end)
    for offset, row in states.items():
        raw = nodes[offset]
        require(row["size"] == raw["size"] and row["raw_hex"] == raw["raw_hex"] and
                row["mnemonic"] == raw["mnemonic"] and row["structurally_reachable"] is True,
                "flags state belongs to exact raw instruction")
        require(row["predecessors"] == sorted(predecessors[offset]) and
                row["normal_internal_successors"] == sorted(successors[offset]),
                "flags state graph agrees with independently reconstructed raw CFG")
    catalog = {row["token"]: row for row in function["origin_catalog"]}
    require(len(catalog) == len(function["origin_catalog"]), "distinct flags origin tokens")
    wanted = {(offset, flag) for offset, row in nodes.items()
              for flag in READS.get(row["mnemonic"], [])}
    consumers = {}
    for row in function["consumers"]:
        key = (row["offset"], row["flag"])
        require(key in wanted and key not in consumers and row["function"] == "f31" and
                row["status"] == "MUST_DEFINED" and row["must_defined"] is True and
                row["backward_origin_search_equals_forward"] is True,
                "unique successful forward/backward consumer claim")
        require(row["mnemonic"] == nodes[key[0]]["mnemonic"] and len(row["origins"]) == 1,
                "this fixed result has one exact origin per read")
        origin = row["origins"][0]
        require(origin == catalog[origin["token"]] and origin["flag"] == key[1] and
                origin["function"] == "f31" and origin["is_defined"] is True and
                origin["kind"] in ("DEFINED", "CONSTANT") and origin["condition"] == "normal",
                "consumer origin is catalogued and fully defined")
        require(states[key[0]]["incoming_flags"][key[1]] == [origin["token"]],
                "consumer origin equals complete incoming state")
        writer = nodes[origin["writer_offset"]]
        require(key[1] in writer["flags"]["defined"] or
                key[1] in writer["flags"]["constant"], "saved writer is a raw defined-flag instruction")
        require(writer["mnemonic"] in FLAG_WRITERS, "no unknown-call or count-dependent writer used")
        consumers[key] = row
    require(len(consumers) == len(wanted) == 21 and set(consumers) == wanted,
            "all and only 21 complete-function CF/ZF sites")
    call_rows = function["conditional_normal_return_flag_states"]
    require(len(call_rows) == 1, "one conditional callee normal return")
    call = call_rows[0]
    require(call["CALL_offset"] == CALL and call["callee_entry"] == CALLEE and
            call["normal_return_continuation"] == CONTINUATION and
            call["requires_callee_normal_return"] is True and
            call["callee_flags_preserved_or_computed"] is False and
            call["callee_or_actual_return_correctness_proved"] is False,
            "flags contract makes no callee-validity claim")
    require(call["conditional_returned_flags"] == call["continuation_incoming_flags"] ==
            states[CALL]["outgoing_flags"] == states[CONTINUATION]["incoming_flags"],
            "all returned flags reach the continuation as unknown")
    require(set(call["conditional_returned_flags"]) == set(FLAGS), "all six hardware flags present")
    for flag in FLAGS:
        tokens = call["conditional_returned_flags"][flag]
        require(len(tokens) == 1 and tokens[0] in catalog, "one unknown return origin per flag")
        origin = catalog[tokens[0]]
        require(origin["kind"] == "UNKNOWN_CALLEE_RETURN" and origin["is_defined"] is False and
                origin["writer_offset"] == CALL and origin["flag"] == flag and
                origin["condition"] == "normal_return", "explicit six-flag call kill")
    return consumers, call

def trace_operation(mnemonic):
    if mnemonic == "movabs":
        return "mov"
    if mnemonic == "movzbl":
        return "movzx"
    if mnemonic in ("setb", "setbe", "sete", "setne"):
        return "setcc"
    if mnemonic in ("jb", "je"):
        return "jcc"
    return mnemonic

def check_read_relation(read, offset, latest, consumer):
    flag = read["flag"]
    require(flag in ("CF", "ZF") and latest[flag] is not None,
            "every path read has a writer after entry/forget/call")
    writer, value = latest[flag]
    require(type(read["writer"]) is int and read["writer"] == writer and
            read["value"] == value, "saved path value and writer equal latest saved definition")
    require(consumer["offset"] == offset and consumer["flag"] == flag and
            consumer["origins"][0]["writer_offset"] == writer,
            "path writer equals independent all-CFG reaching origin")

def check_call_contract(contract):
    require(contract["call_offset"] == CALL and contract["target"] == CALLEE and
            contract["normal_return_continuation"] == CONTINUATION and
            contract["source_function"] == "f38" and
            contract["cleared_flags"] == ["CF", "ZF"] and
            contract["cleared_registers"] == ["rax", "rcx", "rdx", "rdi", "rsi"],
            "proof path discards all modeled flags and volatile GPRs after callee")
    require(contract["helper_result"] == "3936f807a7b4217057fb47cd8006eef3a29215f6" and
            contract["callsite_result"] == "e37934c7f9205f8322307a1d0319294975a1342c" and
            contract["original_terminal"] == "16cc19" and
            contract["result_interval_assumed"] == ["0", "18446744073709551615"],
            "same prior conditional callee theorem; no assumed narrow result range")

def trace_join(proof, nodes, normal_edges, consumers):
    blocks = proof["blocks"]
    require([(row["name"], row["start"], row["end"]) for row in blocks] == list(BLOCKS),
            "six exact source block ranges")
    entry = proof["entry"]
    require(entry["entry"] == START and entry["end"] == BLOCKS[0][1] and
            entry["frame_bytes"] == 1584 and entry["instruction_count"] == 9,
            "fixed complete entry range")
    paths = [("entry", 0, START, BLOCKS[0][1], entry["trace"])]
    for block in blocks:
        expected_offsets = [offset for offset in nodes if block["start"] <= offset < block["end"]]
        require(block["instruction_offsets"] == expected_offsets and
                block["instruction_count"] == len(expected_offsets), "block complete raw partition")
        require(1 <= len(block["machine_paths"]) <= 8, "bounded fixed saved path count")
        for index, path in enumerate(block["machine_paths"]):
            paths.append((block["name"], index, block["start"], block["end"], path["trace"]))
    require([len(row["machine_paths"]) for row in blocks] == [8, 2, 2, 3, 1, 1],
            "all seventeen fixed block paths plus entry")
    seen_nodes, shift_sites, call_occurrences = set(), set(), []
    flattened, details, path_summaries = [], [], []
    for block, path_index, start, end, trace in paths:
        require(0 < len(trace) <= 331 and trace[0]["offset"] == start,
                "path starts at its exact declared block entry")
        latest = {"CF": None, "ZF": None}
        offsets, writer_events, forget_events = [], [], []
        for index, row in enumerate(trace):
            offset = small_integer(row["offset"], start, end - 1, "path instruction")
            require(offset in nodes and offset not in offsets, "bounded acyclic saved trace")
            raw = nodes[offset]
            require(row["end"] == raw["next_offset"] and row["op"] == trace_operation(raw["mnemonic"]),
                    "each saved trace op/end agrees with fixed decoded raw instruction")
            if index:
                require((offsets[-1], offset) in normal_edges,
                        "each adjacent saved trace step is a raw normal CFG edge")
            offsets.append(offset)
            seen_nodes.add(offset)
            reads = row["flags_read"]
            require([read["flag"] for read in reads] == READS.get(raw["mnemonic"], []),
                    "each saved path observes exactly the raw required flags")
            for read in reads:
                consumer = consumers[(offset, read["flag"])]
                check_read_relation(read, offset, latest, consumer)
                flat = {"function": "f31", "block": block, "path": path_index,
                        "instruction": offset, "flag": read["flag"],
                        "writer": read["writer"], "value": read["value"]}
                flattened.append(flat)
                details.append({"function": "f31", "block": block, "path": path_index,
                                "instruction": offset, "raw_hex": raw["raw_hex"],
                                "raw_mnemonic": raw["mnemonic"], "flag": read["flag"],
                                "writer": read["writer"],
                                "writer_raw_hex": nodes[read["writer"]]["raw_hex"],
                                "writer_raw_mnemonic": nodes[read["writer"]]["mnemonic"],
                                "origin_token": consumer["origins"][0]["token"],
                                "saved_value_identity": value_identity(read["value"]),
                                "same_saved_value_as_last_path_writer": True,
                                "writer_is_independent_forward_and_backward_origin": True})
            op = raw["mnemonic"]
            if op in FLAG_WRITERS:
                written = row.get("flags_written", {})
                require(set(written) == {"CF", "ZF", "other_flags"} and
                        row.get("flags_source") == offset and "flags_forget" not in row and
                        "callee_contract" not in row, "explicit saved writer metadata")
                for flag in ("CF", "ZF"):
                    require(flag in raw["flags"]["defined"] or flag in raw["flags"]["constant"],
                            "saved writer agrees with raw flag effect")
                    if flag in raw["flags"]["constant"]:
                        require(written[flag].get("k") == "const" and
                                written[flag].get("v") == str(raw["flags"]["constant"][flag]),
                                "saved constant flag agrees with raw instruction")
                    latest[flag] = (offset, written[flag])
                writer_events.append(offset)
            elif op in SHIFTS:
                forgotten = row.get("flags_forget", {})
                require(forgotten.get("CF") is True and forgotten.get("ZF") is True and
                        type(forgotten.get("reason")) is str and
                        "flags_written" not in row and "callee_contract" not in row,
                        "proof conservatively forgets shift flags, including count zero")
                latest = {"CF": None, "ZF": None}
                shift_sites.add(offset)
                forget_events.append({"offset": offset, "reason": "saved proof shift over-approximation"})
            elif op == "call":
                require("flags_written" not in row and "flags_forget" not in row,
                        "callee does not inherit intrinsic CALL flag preservation")
                check_call_contract(row["callee_contract"])
                latest = {"CF": None, "ZF": None}
                call_occurrences.append({"block": block, "path": path_index,
                                         "offset": offset, "continuation": CONTINUATION,
                                         "modeled_CF_ZF_discarded": True})
                forget_events.append({"offset": offset, "reason": "conditional callee normal return"})
            else:
                require("flags_written" not in row and "flags_source" not in row and
                        "flags_forget" not in row and "callee_contract" not in row,
                        "no undeclared effect on saved path flags")
                require(raw["flags"]["defined"] == [] and raw["flags"]["constant"] == {} and
                        raw["flags"]["undefined"] == [], "ordinary preserving instruction")
            if op in ("ret", "ud2"):
                require(index == len(trace) - 1, "architectural terminal ends saved trace")
        path_summaries.append({"block": block, "path": path_index,
                               "instruction_count": len(offsets), "instruction_offsets": offsets,
                               "saved_writer_events": writer_events,
                               "forget_or_call_events": forget_events,
                               "all_reads_joined_to_current_path_definition": True})
    require(seen_nodes == set(nodes), "complete 331-node raw coverage across entry and all paths")
    require(shift_sites == {offset for offset, row in nodes.items() if row["mnemonic"] in SHIFTS}
            and len(shift_sites) == 7, "all seven shift sites conservatively forgotten")
    require(len(call_occurrences) == 2, "one CALL in each of two saved choose paths")
    top = proof["flags_read_relations"]
    def key(row):
        return (row["function"], row["block"], row["path"], row["instruction"], row["flag"])
    actual_rows = {key(row): row for row in flattened}
    reported_rows = {key(row): row for row in top}
    require(len(flattened) == len(top) == len(actual_rows) == len(reported_rows) == 66 and
            actual_rows == reported_rows, "all 66 path reads and full saved values equal top-level relation")
    require({(row["instruction"], row["flag"]) for row in flattened} == set(consumers),
            "all 21 independent consumer sites are represented by saved proof paths")
    contract = proof["callee_contract"]
    require(contract["status"] == "BOUND_PRIOR_CONDITIONAL_HELPER_RELATION" and
            contract["call_offset"] == CALL and contract["selector_entry"] == CALLEE and
            contract["normal_return_continuation"] == CONTINUATION and
            contract["clobbered_model_flags"] == ["CF", "ZF"],
            "top-level callee contract agrees with path flag kills")
    return {"path_count_including_entry": len(paths), "path_read_occurrences": 66,
            "consumer_sites": 21, "all_331_raw_nodes_covered": True,
            "all_66_saved_expression_values_compared_without_evaluation": True,
            "all_path_reads": details, "all_path_instruction_and_definition_sequences": path_summaries,
            "all_seven_shift_forget_sites": sorted(shift_sites),
            "normal_callee_return_path_occurrences": call_occurrences,
            "condition_feasibility_or_expression_truth_not_reproved": True}

def finite_rejection_controls(proof, flags, edges, consumers):
    result = []
    first = next(iter(consumers.values()))
    origin = first["origins"][0]
    literal_value = {"k": "const", "b": 1, "v": "1"}
    latest = {"CF": None, "ZF": None}
    latest[first["flag"]] = (origin["writer_offset"], literal_value)
    wrong_read = {"flag": first["flag"], "writer": origin["writer_offset"] + 1,
                  "value": literal_value}
    call_trace = next(row for block in proof["blocks"] for path in block["machine_paths"]
                      for row in path["trace"] if row["op"] == "call")
    wrong_call = dict(call_trace["callee_contract"])
    wrong_call["cleared_flags"] = ["CF"]
    wrong_proof = dict(proof)
    wrong_proof["complete_CFG_edges"] = [dict(row) for row in proof["complete_CFG_edges"]]
    changed = next(row for row in wrong_proof["complete_CFG_edges"] if row["to"] == "return")
    changed["to"] = "#UD"
    checks = (
        ("changed_writer_is_rejected",
         lambda: check_read_relation(wrong_read, first["offset"], latest, first)),
        ("missing_ZF_call_kill_is_rejected", lambda: check_call_contract(wrong_call)),
        ("return_relabelled_as_trap_is_rejected", lambda: join_edges(wrong_proof, flags, edges)),
    )
    for name, check in checks:
        try:
            check()
        except Refusal as error:
            result.append({"name": name, "status": "REJECTED_AS_REQUIRED", "reason": str(error)})
        else:
            raise Refusal("negative data control accepted: " + name)
    return result

def run(args, method_raw, output):
    paths = {role: getattr(args, role) for role in PINS}
    inputs = {role: whole_read(paths[role], pin["bytes"], pin) for role, pin in PINS.items()}
    proof, flags, prefix, suffix = admit_reports(inputs)
    producers = producer_records(inputs, proof, flags)
    nodes, binding = collect_raw(prefix, suffix, inputs["object"], inputs["source"])
    edges = raw_edges(nodes)
    normal_edges = join_edges(proof, flags, edges)
    consumers, call = flags_consumers(flags, nodes, normal_edges)
    paths_join = trace_join(proof, nodes, normal_edges, consumers)
    controls = finite_rejection_controls(proof, flags, edges, consumers)
    for role in PINS:
        require(whole_read(paths[role], PINS[role]["bytes"], PINS[role]) == inputs[role],
                "complete input postread: " + role)
    require(whole_read(__file__, 128 * 1024, identity(method_raw)) == method_raw,
            "complete method postread")
    proof_observer = proof["observer"]
    result = {
        "schema": "heptakernel.ready-f31-proof-flags-saved-data-join.v1",
        "status": "COMPLETE_F31_PROOF_FLAGS_AND_RAW_DATA_AGREE",
        "method": identity(method_raw), "inputs": PINS,
        "complete_inputs_and_method_postread_equal": True,
        "original_producer_records": producers,
        "binding": binding,
        "counts": {"instructions": 331, "function_bytes": 1999, "source_blocks": 6,
                   "complete_CFG_edges": 343, "normal_CFG_edges": 333,
                   "conditional_callee_edges": 1, "UD2_terminals": 7, "RET_terminals": 2,
                   "path_read_occurrences": 66, "unique_consumer_flag_sites": 21,
                   "shift_sites": 7, "OR_sites": 1, "new_rejection_controls": len(controls)},
        "complete_CFG_edges": edges,
        "complete_raw_instruction_join": [
            {"offset": offset, "size": row["size"], "raw_hex": row["raw_hex"],
             "mnemonic": row["mnemonic"], "required_flags": READS.get(row["mnemonic"], [])}
            for offset, row in nodes.items()],
        "consumer_sites": [
            {"offset": key[0], "flag": key[1], "raw_hex": nodes[key[0]]["raw_hex"],
             "origin": consumers[key]["origins"][0],
             "saved_forward_and_backward_origins_equal": True}
            for key in sorted(consumers)],
        "saved_proof_path_join": paths_join,
        "conditional_normal_call_return": {
            "CALL": CALL, "callee": CALLEE, "continuation": CONTINUATION,
            "proof_modeled_flags_discarded": ["CF", "ZF"],
            "independent_flags_result_discards": list(FLAGS),
            "independent_unknown_return_origins": call["conditional_returned_flags"],
            "all_six_unknown_at_first_continuation_instruction": True,
            "callee_or_actual_return_correctness_reproved": False,
            "other_four_flags_not_modeled_by_proof": ["PF", "AF", "SF", "OF"]},
        "shift_treatment": {
            "proof": "The saved block paths forget CF/ZF at all seven shifts and require fresh writers before later reads.",
            "flags_result": "The independently saved result retains count-zero preservation and separate one/many count origins; this join does not rerun that analysis.",
            "comparison": "Every observed CF/ZF read in these fixed paths is after a new exact writer, so the two different conservative treatments agree at all 21 sites.",
            "not_claimed": "No input shift count, condition feasibility or symbolic expression is evaluated here."},
        "preserved_proof_preconditions": proof["preconditions"],
        "preserved_proof_not_proved": proof["not_proved"],
        "preserved_proof_trust_boundary": proof["trust_boundary"],
        "preserved_flags_assumptions": flags["normal_instruction_model_assumptions"],
        "prior_callee_report_references": {
            "helper_result": proof["callee_contract"]["prior_helper_result"],
            "callsite_result": proof["callee_contract"]["prior_callsite_result"],
            "their_complete_original_bytes_in_this_join": False,
            "proof_observer_selected_complete_input_join": {
                role: triple(row) for role, row in proof_observer["inputs"].items()},
            "no_new_callee_qualification": True},
        "new_finite_data_controls": controls,
        "requires_original_exit_zero_and_no_failure_marker": True,
        "failure_marker": "join-failure.json",
        "qualification": "A saved-data consistency result under the retained premises; not a new machine-equivalence proof, runtime observation or kernel qualification.",
        "scope": SCOPE,
    }
    report_id = write_new(os.path.join(output, "join-report.json"), json_bytes(result))
    summary = {"status": result["status"], "report": report_id, "counts": result["counts"],
               "complete_postreads_equal": True, "exit_code": 0, "scope": SCOPE}
    print(json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=True), flush=True)
    return 0

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument("--" + role.replace("_", "-"), dest=role, required=True)
    parser.add_argument("--method-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = None
    try:
        require(sys.implementation.name == "cpython" and sys.platform.startswith("linux") and
                sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and
                sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1 and
                sys.flags.optimize == 0 and __debug__, "require CPython Linux with -I -S -B")
        method_raw = whole_read(__file__, 128 * 1024)
        require(re.fullmatch(r"[0-9a-f]{64}", args.method_sha256) is not None and
                identity(method_raw)["sha256"] == args.method_sha256, "fixed method source SHA256")
        os.mkdir(args.output, 0o700)
        output = args.output
        return run(args, method_raw, output)
    except Exception as error:
        failure = {"schema": "heptakernel.ready-f31-proof-flags-data-join-failure.v1",
                   "status": "FAIL", "exception": type(error).__name__,
                   "message": str(error),
                   "success_receipt_if_present_is_invalid": True,
                   "scope": SCOPE}
        if output is not None:
            try:
                write_new(os.path.join(output, "join-failure.json"), json_bytes(failure))
            except Exception as marker_error:
                print("Failure marker could not be retained: " + type(marker_error).__name__ +
                      ": " + str(marker_error), file=sys.stderr, flush=True)
        traceback.print_exc(file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
