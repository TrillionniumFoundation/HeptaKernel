#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join fixed, already saved f12 conditional results; no prior code is run.
This is a data/evidence composition, not a hardware experiment or a fresh
instruction semantics proof. The written normal primitive remains a premise.
"""
import copy
import hashlib
import json
import os
import re
import resource
import stat
import sys
import traceback
from decimal import Decimal

ROOT = "/tmp/heptakernel-8180-f12-composition-k-01"
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
FLAGS = ("CF", "PF", "AF", "ZF", "SF", "OF")
PINS = {
  "pre": {
    "file": "pre.json",
    "bytes": 3831708,
    "sha256": "42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe",
    "git_blob": "5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"
  },
  "pre_execution": {
    "file": "pre_execution.json",
    "bytes": 47118,
    "sha256": "8a2801e2221969b4709717e949d0068de68b68e5b0ae0a2a649893b23c42a5ac",
    "git_blob": "66c73843a036e3987ce728c925ca4729816c0b82"
  },
  "boundary": {
    "file": "boundary.json",
    "bytes": 98566,
    "sha256": "3ebab30e9882f064361cc6d62f049970ecfd197035f9cef6969b10dfdbf42127",
    "git_blob": "d184176c8cf1925673b484e03de719756b36c0b6"
  },
  "boundary_execution": {
    "file": "boundary_execution.json",
    "bytes": 120269,
    "sha256": "933989c782cb0badeafc46ac6e5d15bee950c9b746fefda92e988fa696c16911",
    "git_blob": "d36f849e40902f1b692fe60f904a128d6fc4f352"
  },
  "sixshift": {
    "file": "sixshift.json",
    "bytes": 85260,
    "sha256": "5306b91ac1990b45a2bbf04d7b27c8668aa7fec765b2104c6e49738f5756c5cf",
    "git_blob": "a460cc1680c01c3caf8c2a716f1733cd60d3762d"
  },
  "sixshift_execution": {
    "file": "sixshift_execution.json",
    "bytes": 62247,
    "sha256": "50ea00baf2e62fb5c8b78f7bb5c0259506a4a6939be65f97ac880d7a09cf7f6e",
    "git_blob": "6371ba0e2570d7aaedd4a9faa52cd1dc214b9ac5"
  },
  "sixshift_guards": {
    "file": "sixshift_guards.json",
    "bytes": 93119,
    "sha256": "c6500592244f19535fa5fcc97bb1a6b0172fd0705acbdef0514ba803fc99d4b4",
    "git_blob": "f323b1872a9c7f4ae7e4266153f2b53667e51eea"
  },
  "source": {
    "file": "source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "file": "object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "prefix": {
    "file": "prefix.json",
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "suffix": {
    "file": "suffix.json",
    "bytes": 780468,
    "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  },
  "pre_checker": {
    "file": "pre_checker.txt",
    "bytes": 79892,
    "sha256": "e56039ffd962ab3cf654ea18a4b2914195f598644a43ec663b09a8417035b6b0",
    "git_blob": "96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2"
  },
  "pre_observer": {
    "file": "pre_observer.txt",
    "bytes": 24271,
    "sha256": "5e28470b28a24df2f9fa73af4b737dbb7cef7d2820f55d12a55ef3e6581c2532",
    "git_blob": "4717903655ee9823e6758738176a8eb7890d6c0d"
  },
  "boundary_source": {
    "file": "boundary_source.txt",
    "bytes": 19391,
    "sha256": "7b158cb4d54da6e84ff74df57e6381b4ffb90c2797ca3a36fa2f28320d48067a",
    "git_blob": "935589e1a755220dc5eb64f0ceb027b9bab12a43"
  },
  "sixshift_source": {
    "file": "sixshift_source.txt",
    "bytes": 17570,
    "sha256": "4da25184c4dd4eee95852459ea4227ef50dfe421667686ea92497c8556b27620",
    "git_blob": "902de56aaa3e02a789eb247712cd92b18552d51c"
  },
  "sixshift_paper": {
    "file": "sixshift_paper.txt",
    "bytes": 9266,
    "sha256": "dc0167f124b1622af65ae50866bd15423650a91ea5ae8db308cf008636a39bed",
    "git_blob": "a7db5d238b35ee80704be63e3bfe684b2abb3e4f"
  },
  "tail": {
    "file": "tail.json",
    "bytes": 136276,
    "sha256": "29a41ae374869d84586ac6545c29cc356518cae5d5477ee0879e6673a869e07a",
    "git_blob": "b1026932c2a4bd447191c7f9217ba13bfc9b5d36"
  },
  "tail_execution": {
    "file": "tail_execution.json",
    "bytes": 9456,
    "sha256": "25822bda2360594528ebb95aeca6d36d1d4c011b4a823125ce35f922c0a920bb",
    "git_blob": "224380175c38253f55e1028e82613c6e6c270f2b"
  },
  "tail_source": {
    "file": "tail_source.txt",
    "bytes": 55185,
    "sha256": "24f411c275ee6e3512cfecf1886638a35e7a53ecfe0c93cd5779e81d14e60154",
    "git_blob": "3d9d5f57236b183f8df47764485b3e2c41935919"
  },
  "primitive": {
    "file": "primitive.json",
    "bytes": 8815,
    "sha256": "e084de60c2762414d8f5165bb5aa3b29bfd09af58ade17b8830e1635575a1dcf",
    "git_blob": "522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65"
  }
}
SCOPE = {
    "saved_data_join_only": True,
    "prior_checker_decoder_or_proof_calls": 0,
    "new_instruction_transfer_or_CPU_emulation": 0,
    "atomic_instruction_execution_or_transfer": 0,
    "compiler_calls": 0, "object_loads": 0, "target_calls": 0,
    "guest_boots": 0, "git_ref_writes": 0,
    "hardware_atomicity_or_ordering_verified": False,
    "actual_mapping_or_permission_verified": False,
    "SMP_or_scheduler_protocol_qualified": False,
    "unconditional_caller_or_whole_kernel_qualified": False,
}
PRE_STATUS = "CONDITIONAL_FIXED_F12_PRE_ATOMIC_REFINEMENT_PASS"
BOUNDARY_STATUS = "SAVED_PRE_ATOMIC_EXPECTED_CELL_AND_CONTROL_INTERFACE_JOIN_PASS"
SHIFT_STATUS = "SIX_CHECKED_SHIFT_UD2_EXCLUDED_UNDER_UNCHANGED_PREMISES"
TAIL_STATUS = "CONDITIONAL_POST_CAS_TAIL_RELATION_PASS"
STATUS = "SAVED_CONDITIONAL_F12_COMPOSITION_JOIN_PASS"

class Refusal(ValueError):
    pass

def need(condition, message):
    if not condition:
        raise Refusal(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                    + b"\0" + raw).hexdigest()}

def triple(record):
    need(isinstance(record, dict), "identity object")
    return {key: record[key] for key in ("bytes", "sha256", "git_blob")}

def pin(role):
    return triple(PINS[role])

def same(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(same(a, b) for a, b in zip(left, right))
    return left == right

def equal(left, right, message):
    need(same(left, right), message)

def integer(value, low, high, message):
    need(type(value) is int and low <= value <= high, message)
    return value

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def reject_constant(value):
    raise Refusal("nonfinite JSON number: " + value)

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_int=int,
                      parse_float=Decimal, parse_constant=reject_constant)

def one(rows, predicate, message):
    selected = [row for row in rows if predicate(row)]
    need(len(selected) == 1, message)
    return selected[0]

def stable_read(path, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= MAX_FILE,
             "bounded regular data file")
        need(stat.S_IMODE(before.st_mode) == 0o600, "input/source mode 0600")
        chunks, size = [], 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            size += len(part)
            need(size <= MAX_FILE, "whole read byte bound")
            chunks.append(part)
        after = os.fstat(fd)
        attrs = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(before, k) == getattr(after, k) for k in attrs),
             "stable whole descriptor read")
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    need(len(raw) == before.st_size, "complete descriptor bytes")
    if expected is not None:
        equal(identity(raw), expected, "complete fixed input identity: " + path)
    return raw

def semantic_copy(value):
    """Do not silently export metadata Decimal values as semantic integers."""
    if isinstance(value, Decimal):
        raise Refusal("metadata floating point in selected semantic data")
    if isinstance(value, dict):
        return {k: semantic_copy(v) for k, v in value.items()}
    if isinstance(value, list):
        return [semantic_copy(v) for v in value]
    need(value is None or type(value) in (str, int, bool), "finite JSON semantic type")
    return value

def terminal(record, chunk):
    need(record["chunk_id"] == chunk and type(record["exit_code"]) is int
         and record["exit_code"] == 0, "exact successful original terminal " + chunk)
    need(isinstance(record["output"], str), "complete saved tool output text")
    return {"chunk_id": chunk, "exit_code": 0,
            "complete_tool_output_identity": identity(record["output"].encode("utf-8"))}

def streams(record, field):
    result = {}
    for role in ("stdout", "stderr"):
        saved = record[role]
        text = saved[field]
        need(isinstance(text, str), "original complete stream text")
        equal(identity(text.encode("utf-8")), triple(saved), "original whole " + role)
        result[role] = triple(saved)
    need(record["stderr"][field] == "", "original stderr complete and empty")
    return parse(record["stdout"][field]), result

def original_bindings(data):
    pre = data["pre"]; run = data["pre_execution"]
    need(run["schema"] == "heptakernel.ready-f12-pre-atomic-original-execution.v1"
         and run["status"] == "ONE_NEW_PURE_DATA_OBSERVATION_COMPLETED"
         and run["new_author_observations"] == 1, "original preproof version")
    need(run["original_initial"]["chunk_id"] == "21b5c0"
         and run["original_initial"]["session_id"] == run["session"] == 34689,
         "original preproof initial and session")
    out = {"pre": {"terminal": terminal(run["original_terminal"], "5e3dbb")}}
    need(run["successful_original_exit"] is True
         and run["failure_json_absent_after_terminal"] is True, "original preproof exit and marker")
    for name, role in (("checker", "pre_checker"), ("observer", "pre_observer"),
                       ("result", "pre")):
        equal(triple(run[name]), pin(role), "original preproof source/result whole identity")
    summary, saved_streams = streams(run, "complete_text")
    equal(summary["output"], pin("pre"), "original preproof stdout result")
    need(summary["status"] == pre["status"] == PRE_STATUS
         and summary["atomic_transferred"] is False
         and summary["complete_postreads_equal"] is True, "preproof complete terminal summary")
    out["pre"]["streams"] = saved_streams
    observer = pre["observer"]
    need(observer["complete_postreads_equal"] is True
         and observer["complete_prior_stdout_and_stderr_bound"] is True
         and observer["all_whole_inputs_and_used_instruction_bytes_bound"] is True,
         "saved preproof complete original evidence")
    need(len(observer["inputs"]) == len(run["fixed_input_postreads"]) == 22,
         "complete preproof twenty-two inputs")
    by_role = {x["role"]: x for x in run["fixed_input_postreads"]}
    need(len(by_role) == 22, "unique original preproof postread roles")
    for name, record in observer["inputs"].items():
        need(record["complete_postread_equal"] is True
             and by_role[name]["complete_postread_equal"] is True,
             "original preproof whole postread flags")
        equal(triple(record), triple(by_role[name]), "original observer/execution input join")
    for name, role in (("checker", "pre_checker"), ("self", "pre_observer"),
                       ("source", "source"), ("object", "object"),
                       ("prefix", "prefix"), ("suffix", "suffix")):
        equal(triple(observer["inputs"][name]), pin(role), "preproof fixed source/data closure")
    bound = data["boundary"]; run = data["boundary_execution"]
    need(run["schema"] == "heptakernel.f12-saved-boundary-original-execution.v1"
         and run["new_join_invocations"] == 1 and run["failure_marker_absent"] is True,
         "original boundary version and completion")
    equal(triple(run["source"]), pin("boundary_source"), "boundary method provenance")
    equal(triple(run["result"]), pin("boundary"), "boundary result provenance")
    summary, saved_streams = streams(run, "complete_text")
    equal(summary["result"], pin("boundary"), "boundary original stdout binding")
    need(summary["status"] == bound["status"] == BOUNDARY_STATUS
         and summary["complete_postreads_equal"] is True
         and bound["complete_input_and_method_postreads_equal"] is True,
         "original boundary success scope")
    equal(triple(bound["method"]), pin("boundary_source"), "boundary actual method identity")
    out["boundary"] = {"terminal": terminal(run["original_terminal"], "5c9ffa"),
                       "streams": saved_streams}
    equal(bound["original_terminal"], data["pre_execution"]["original_terminal"],
          "boundary adopts exact original preproof terminal")
    for name in ("stdout", "stderr"):
        equal(bound["complete_original_streams"][name], data["pre_execution"][name],
              "boundary adopts complete preproof streams")
    for name, role in (("result", "pre"), ("execution", "pre_execution"),
                       ("checker", "pre_checker"), ("observer", "pre_observer"),
                       ("source", "source"), ("object", "object"), ("suffix", "suffix")):
        equal(bound["inputs"][name], pin(role), "boundary fixed full input relation")
    shift = data["sixshift"]; run = data["sixshift_execution"]
    need(run["schema"] == "heptakernel.f12-six-shift-independent-proof-join-executions.v1"
         and run["status"] == "SECOND_VERSION_PASS_FIRST_VERSION_FAILURE_PRESERVED",
         "six-shift original version history")
    need(run["first"]["original_terminal"]["chunk_id"] == "56168d"
         and run["first"]["original_terminal"]["exit_code"] == 1,
         "six-shift first failure remains part of custody")
    actual = run["second"]
    equal(triple(actual["source"]), pin("sixshift_source"), "actual six-shift source")
    equal(triple(actual["result"]), pin("sixshift"), "actual six-shift result")
    shift_terminal = terminal(actual["original_terminal"], "e6a1c1")
    equal(actual["original_initial"], actual["original_terminal"],
          "single completed original six-shift observation")
    summary = parse(actual["original_terminal"]["output"])
    equal(summary["report"], pin("sixshift"), "whole saved six-shift tool stream")
    need(summary["status"] == shift["status"] == SHIFT_STATUS
         and summary["author_or_target_calls"] == 0
         and shift["all_review_input_postreads_equal"] is True, "six-shift result status")
    equal(triple(shift["method"]), pin("sixshift_source"), "six-shift actual method binding")
    equal(shift["original_terminal"], data["pre_execution"]["original_terminal"],
          "six-shift joins exact original preproof terminal")
    equal(shift["original_initial"], data["pre_execution"]["original_initial"],
          "six-shift joins exact original preproof initial")
    for name, role in (("proof", "pre"), ("execution", "pre_execution"),
                       ("checker", "pre_checker"), ("observer", "pre_observer"),
                       ("guards", "sixshift_guards"), ("paper", "sixshift_paper")):
        equal(shift["fixed_primary_inputs"][name], pin(role), "six-shift whole primary data")
    out["sixshift"] = {
        "terminal": shift_terminal, "prior_failed_terminal": "56168d",
        "stdout_and_stderr_separate_capture_claimed": False,
        "complete_combined_tool_stream_bound": True}
    tail = data["tail"]; run = data["tail_execution"]
    need(run["schema"] == "heptakernel.ready-selector-f12-post-cas-tail-original-execution.v1"
         and run["status"] == "FIRST_NEW_CONDITIONAL_DATA_RELATION_COMPLETED"
         and run["new_checker_invocations"] == 1
         and run["old_method_invocations"] == run["target_invocations"] == 0,
         "actual unique tail observation")
    need(run["successful_original_exit"] is True
         and run["failure_marker_absent_in_readback"] is True, "tail complete successful process")
    equal(triple(run["launch"]["source"]), pin("tail_source"), "original tail source")
    equal(triple(run["report"]), pin("tail"), "original tail result")
    equal(triple(tail["method"]), pin("tail_source"), "tail report method")
    summary, saved_streams = streams(run, "text")
    equal(summary["report"], pin("tail"), "complete tail stdout binding")
    need(summary["status"] == tail["status"] == TAIL_STATUS
         and summary["complete_postreads_equal"] is True
         and tail["complete_input_and_source_postreads_equal"] is True, "tail terminal status")
    equal(summary["scope"], tail["scope"], "original tail finite qualification")
    out["tail"] = {"terminal": terminal(run["original_terminal"], "f73273"),
                   "streams": saved_streams}
    equal(run["original_initial"], run["original_terminal"], "single completed tail observation")
    for name, role in (("source", "source"), ("object", "object"),
                       ("decoder", "suffix"), ("primitive", "primitive")):
        equal(tail["inputs"][name], pin(role), "tail complete source/data join")
    for role in ("pre", "boundary", "sixshift", "tail"):
        out[role]["result_identity"] = pin(role)
        out[role]["original_execution_identity"] = pin(role + "_execution")
    return out

def edge_key(record):
    origin, target = record["from"], record["to"]
    integer(origin, 0, 100000, "edge source integer")
    if type(target) is int:
        integer(target, 0, 100000, "edge target integer")
    else:
        need(target in ("#UD", "return", "return_to_caller", "pre_LOCK_boundary"),
             "explicit finite boundary token")
        if target == "return_to_caller":
            target = "return"
    return origin, target

def edge_set(records):
    keys = [edge_key(row) for row in records]
    need(len(keys) == len(set(keys)), "no duplicate complete CFG edge")
    return set(keys)

def edges_from_saved_row(row):
    """Read the saved control fields; never decode/execute an instruction."""
    at = row["text_offset"]; c = row["control"]; kind = c["kind"]
    if kind == "fallthrough":
        equal(c["fallthrough"], row["next_offset"], "saved normal fallthrough")
        return {(at, c["fallthrough"])}
    if kind in ("conditional_branch", "direct_call"):
        equal(c["fallthrough"], row["next_offset"], "saved branch/call continuation")
        need(type(c["target"]) is int, "saved target integer")
        if kind == "direct_call":
            need(c["call_fallthrough_requires_normal_return"] is True,
                 "call continuation requires prior normal callee theorem")
        return {(at, c["target"]), (at, c["fallthrough"])}
    if kind == "direct_jump":
        need(c["fallthrough"] is None and type(c["target"]) is int, "saved direct jump")
        return {(at, c["target"])}
    if kind == "return":
        need(c["fallthrough"] is None, "RET has no normal encoded continuation")
        return {(at, "return")}
    if kind == "trap":
        need(c["fallthrough"] is None and c["trap"] == "#UD", "UD2 terminal")
        return {(at, "#UD")}
    raise Refusal("unsupported saved control kind: " + str(kind))

def sorted_edges(edges):
    return [{"from": a, "to": b} for a, b in
            sorted(edges, key=lambda x: (x[0], isinstance(x[1], str), str(x[1])))]

def whole_source_and_rows(raw, data):
    source = raw["source"]
    matches = list(re.finditer(rb"(?m)^fn f12\(", source))
    need(len(matches) == 1 and matches[0].start() == 27355, "one fixed complete f12 source")
    start = matches[0].start(); end = source.find(b"\nend\n", start)
    need(end >= 0, "complete f12 source terminator")
    function = source[start:end + 5]
    expected = {"bytes": 3613,
                "sha256": "5ca9990d135a3eac720a5374914cbd2d53f4fcf0c44ad8f63a4547b3b70509f8",
                "git_blob": "d2ca96708288209b36773c066e6fdb644f098555"}
    equal(identity(function), expected, "whole f12 function identity")
    equal(data["pre"]["observer"]["complete_source_function_identities"]["f12"], expected,
          "preproof complete source function")
    equal(data["tail"]["source"]["whole_function"], expected, "tail complete source function")
    equal(data["tail"]["source"]["whole_module"], pin("source"), "tail complete source module")
    equal(data["tail"]["source"]["full_function_text"].encode("utf-8"), function,
          "tail preserved full function bytes")
    for name, role in (("whole_hia_source", "source"), ("whole_object", "object")):
        equal(data["primitive"]["fixed_evidence"][name], pin(role), "primitive fixed whole evidence")
    equal(data["primitive"]["fixed_evidence"]["f12_function"], expected, "primitive source function")
    need(raw["object"][:4] == b"\x7fELF" and len(raw["object"]) == 73120, "fixed whole ELF data")
    text = raw["object"][64:64 + 72470]
    equal(identity(text), data["pre"]["observer"]["text_identity"], "fixed whole .text identity")
    equal(identity(text), data["tail"]["text"]["identity"], "tail same whole .text")
    prefix = [r for r in data["prefix"]["instructions"] if r["prefix"] == "f12"]
    suffix = data["suffix"]["instructions"]
    need(len(prefix) == 274 and len(suffix) == 231, "two complete saved decode intervals")
    rows = prefix + suffix
    need(len(rows) == 505, "complete f12 raw record count")
    previous, by_at = 22013, {}
    for index, row in enumerate(rows):
        at = integer(row["text_offset"], 22013, 25072, "instruction origin")
        size = integer(row["size"], 1, 15, "instruction length")
        need(at == previous and at not in by_at, "complete contiguous raw f12 coverage")
        need(row["next_offset"] == at + size, "raw row endpoint")
        need(isinstance(row["raw_hex"], str) and len(row["raw_hex"]) == 2 * size,
             "whole hexadecimal row")
        equal(bytes.fromhex(row["raw_hex"]), text[at:at + size], "every instruction whole raw bytes")
        if index < 274:
            need(row["prefix"] == "f12", "prefix function identity")
        else:
            need(row["function"] == "f12", "suffix function identity")
        by_at[at] = row; previous += size
    need(previous == 25073 and prefix[-1]["next_offset"] == 23664
         and suffix[0]["text_offset"] == 23664, "complete disjoint raw intervals")
    equal(identity(text[22013:25073]), data["pre"]["observer"]["complete_function_identity"],
          "complete 3060-byte function machine identity")
    for decoder in ("prefix", "suffix"):
        for role in ("source", "object"):
            equal(triple(data[decoder]["inputs"][role]), pin(role), "decode source/object identity")
    equal(data["tail"]["intervals"], [[24887, 24993], [25033, 25073]], "tail exact intervals")
    tail_rows = [r for r in rows if 24887 <= r["text_offset"] < 24993
                 or 25033 <= r["text_offset"] < 25073]
    equal(tail_rows, data["tail"]["instructions"], "all tail raw rich records equal suffix")
    selected = [r["text_offset"] for r in rows if r not in tail_rows]
    equal(data["pre"]["control"]["selected_instruction_offsets"], selected, "pre exact selected rows")
    tail_offsets = [r["text_offset"] for r in tail_rows]
    equal(data["pre"]["control"]["excluded_post_atomic_instruction_offsets"], tail_offsets,
          "pre excluded rows are precisely the complete tail")
    equal(data["tail"]["conditional_relation"]["complete_instruction_coverage"], tail_offsets,
          "tail actual complete coverage")
    equal(data["pre"]["boundary_instructions"],
          [{"offset": 24882, "bytes": 5, "raw_hex": "f0480fb10a",
            "status": "DECODED_BUT_NOT_TRANSFERRED"}], "single untouched LOCK cut")
    need(by_at[24882]["raw_hex"] == "f0480fb10a" and by_at[24950]["raw_hex"] == "0faef0",
         "exact normal primitive/fence bytes")
    transferred = set(selected) - {24882}
    need(len(transferred) == 477 and len(tail_rows) == 27
         and sum(by_at[x]["size"] for x in transferred) == 2909
         and sum(r["size"] for r in tail_rows) == 146,
         "disjoint 477 plus one plus 27 and 2909 plus 5 plus 146")
    return function, rows, by_at, transferred, tail_offsets

def complete_graph(data, rows, transferred, tail_offsets):
    raw_edges = set()
    for row in rows:
        raw_edges |= edges_from_saved_row(row)
    need(len(raw_edges) == 520, "complete raw CFG cardinality")
    prefix_graph = one(data["prefix"]["graph"]["prefixes"], lambda x: x["name"] == "f12",
                       "one original f12 prefix graph")
    saved_raw = edge_set(prefix_graph["edges"]) | edge_set(data["suffix"]["graph"]["edges"])
    need(raw_edges == saved_raw, "every saved control edge equals both original decoded graphs")
    selected_edges = edge_set(data["pre"]["complete_selected_CFG_edges"])
    tail_edges = edge_set(data["tail"]["complete_CFG_edges"])
    need(len(selected_edges) == 492 and len(tail_edges) == 28, "complete pre and tail graphs")
    need((24882, "pre_LOCK_boundary") in selected_edges
         and (24882, 24887) not in selected_edges, "pre theorem stops before atomic effect")
    equal(data["pre"]["control"]["atomic_preinstruction_cut"],
          {"from": 24882, "next_encoding": 24887, "transfer_of_instruction": False}, "exact pre cut")
    need({a for a, _ in selected_edges} == transferred | {24882}, "all and only pre origins")
    need({a for a, _ in tail_edges} == set(tail_offsets), "all and only tail origins")
    need(not selected_edges & tail_edges, "graph ownership disjoint by origin")
    replacement = (selected_edges - {(24882, "pre_LOCK_boundary")}) | {(24882, 24887)}
    need(replacement | tail_edges == raw_edges, "all 520 edges match after explicit normal-LOCK bridge")
    need(replacement == {e for e in raw_edges if e[0] in transferred | {24882}},
         "pre/primitive graph exactly agrees edge-by-edge")
    need(tail_edges == {e for e in raw_edges if e[0] in set(tail_offsets)},
         "tail graph exactly agrees edge-by-edge")
    external = {(a, b) for a, b in raw_edges if type(b) is int and b not in {r["text_offset"] for r in rows}}
    equal(external, {(23659, 70373)}, "only external numeric edge is the bound helper")
    need((23659, 23664) in raw_edges, "normal helper continuation is retained")
    need({a for a, b in raw_edges if b == "return"} == {24992, 25032, 25072},
         "all three normal returns retained")
    need({a for a, b in raw_edges if b == "#UD"} ==
         {22911, 23184, 23311, 24490, 24762, 24794, 24866}, "all seven UD2 edges retained")
    cross = sorted_edges({(a, b) for a, b in raw_edges if type(b) is int
                          and ((a in transferred) != (b in transferred))})
    need({(a, b) for a, b in raw_edges if a in set(tail_offsets) and type(b) is int
          and b not in set(tail_offsets)} == set(), "tail never reenters pre or any other code")
    need({(a, b) for a, b in raw_edges if a not in set(tail_offsets)
          and b in set(tail_offsets)} == {(24882, 24887)}, "normal LOCK is the sole tail entry")
    return {"raw_edges": sorted_edges(raw_edges), "raw_CFG_edge_count": 520,
            "pre_saved_edge_count": 492, "tail_saved_edge_count": 28,
            "pre_cut_replaced_only_conditionally": {"from": 24882,
                "saved_to": "pre_LOCK_boundary", "normal_primitive_to": 24887},
            "complete_partition_crossings": cross,
            "helper_call_and_normal_return": {"call": 23659, "callee": 70373,
                                               "normal_continuation": 23664},
            "three_RET_and_seven_UD2_boundaries_retained": True}
def trace_coverage(data, by_at, transferred):
    pre = data["pre"]; blocks = {b["name"]: b for b in pre["blocks"]}
    need(len(blocks) == 9 and set(blocks) ==
         {"start", "decode", "check", "choose", "enter", "claim", "remove", "compensate", "invalid"},
         "all nine original preproof blocks")
    graph = edge_set(pre["complete_selected_CFG_edges"])
    covered, used_edges, records = set(), set(), []
    need(pre["all_entry_to_atomic_return_or_source_trap_relations_equal"] is True
         and pre["all_selected_instruction_bytes_and_edges_accounted"] is True,
         "complete original conditional relation is affirmative")
    groups = [("entry", pre["entry"]["trace"], "goto", "start")]
    for block in pre["blocks"]:
        need(len(set(block["instruction_offsets"])) == block["instruction_count"],
             "complete block instruction inventory")
        for match in block["all_matches"]:
            si = integer(match["source_path"], 0, len(block["source_paths"]) - 1, "source path index")
            mi = integer(match["machine_path"], 0, len(block["machine_paths"]) - 1, "machine path index")
            need(match["all_assignment_values_equal"] is True
                 and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True,
                 "saved complete local relation is affirmative")
            need(block["source_paths"][si]["kind"] == block["machine_paths"][mi]["kind"]
                 == match["kind"], "original local match path kinds")
        for index, path in enumerate(block["machine_paths"]):
            groups.append((block["name"] + ":" + str(index), path["trace"],
                           path["kind"], path.get("target")))
    for label, trace, kind, target in groups:
        need(len(trace) > 0, "nonempty saved trace")
        offsets = [t["offset"] for t in trace]
        need(len(set(offsets)) == len(offsets), "finite local acyclic saved trace")
        for t in trace:
            row = by_at[t["offset"]]
            need(t["end"] == row["next_offset"], "saved trace complete row endpoint")
            need(t["offset"] in transferred or t["offset"] == 24882, "only selected pre rows")
            if t["offset"] != 24882:
                covered.add(t["offset"])
            if row["control"]["kind"] == "direct_call":
                need((t["offset"], row["control"]["target"]) in graph, "bound external callee edge")
                used_edges.add((t["offset"], row["control"]["target"]))
        for left, right in zip(offsets, offsets[1:]):
            need((left, right) in graph, "every saved trace adjacency is an original graph edge")
            used_edges.add((left, right))
        last = offsets[-1]
        if kind == "goto":
            need(target in blocks and (last, blocks[target]["start"]) in graph,
                 "saved block exit goes to the exact next block entry")
            used_edges.add((last, blocks[target]["start"]))
        elif kind == "trap":
            need((last, "#UD") in graph, "saved source/architectural trap edge")
            used_edges.add((last, "#UD"))
        elif kind == "ret":
            need((last, "return") in graph and last == 25032, "pre invalid RET")
            used_edges.add((last, "return"))
        elif kind == "atomic_boundary":
            need(last == 24882 and (last, "pre_LOCK_boundary") in graph, "preinstruction cut trace")
            used_edges.add((last, "pre_LOCK_boundary"))
        else:
            raise Refusal("unknown original pre trace kind")
        records.append({"saved_path": label, "kind": kind, "instruction_offsets": offsets,
                        "edges_bound_without_reexecuting_trace": True})
    need(covered == transferred, "every one of 477 transferred rows is covered by saved traces")
    need(used_edges == graph, "every one of 492 saved pre-cut graph edges is joined to complete traces or the bound callee")
    global_paths = pre["entry_relation"]["entry_to_terminal_paths"]
    need(len(global_paths) == 10, "all ten original conservative terminal paths")
    for route in global_paths:
        need(route["source_and_machine_equal"] is True, "complete original global relation")
        equal([x["block"] for x in route["relations"]], route["route"], "full relation route")
        for relation in route["relations"]:
            block = blocks[relation["block"]]
            one(block["all_matches"], lambda m: m["source_path"] == relation["source_path"]
                and m["machine_path"] == relation["machine_path"], "every global step binds complete local match")
    invalid = blocks["invalid"]
    need(len(invalid["machine_paths"]) == 1, "one saved invalid local path")
    equal(invalid["machine_paths"][0]["value"], {"k": "const", "v": "65", "b": 7},
          "invalid local source/machine value")
    returns = [p for p in pre["entry_relation"]["entry_to_terminal_paths"] if p["kind"] == "ret"]
    need(len(returns) == 5, "five original entry-to-invalid routes")
    for route in returns:
        equal(route["source_value"], {"k": "const", "v": "65", "b": 7}, "source invalid return 65")
        equal(route["machine_result_qword"], route["source_value"], "invalid full result qword")
        need(route["source_block"] == "invalid" and route["route"][-1] == "invalid"
             and route["source_and_machine_equal"] is True
             and route["original_RBP_RSP_and_return_address_restored"] is True
             and route["atomic_operations"] == route["fence_operations"] == 0,
             "invalid route is independent of normal primitive and fence")
        for relation in route["relations"]:
            block = blocks[relation["block"]]
            one(block["all_matches"],
                lambda m: m["source_path"] == relation["source_path"]
                and m["machine_path"] == relation["machine_path"],
                "invalid entry relation binds an actual complete local relation")
    return {"path_coverage": records,
            "invalid_routes": [{"route": p["route"], "condition": p["condition"],
                                "result_qword": p["machine_result_qword"], "normal_RET": 25032,
                                "atomic_events": 0, "source_fences": 0,
                                "controls_restored_under_original_premises": True}
                               for p in returns]}

def source_controls(raw, pre):
    checker = raw["pre_checker"].decode("utf-8")
    invariant = '''function liveBlockInvariant(s,fun){
  const w=WITNESS[fun.name];
  need(!s.left&&!s.returned&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"live block frame registers preserved");
  need(eqx(s.mem["frame:-8"],ptr("output",0))&&eqx(s.mem["frame:0"],ptr("caller_bp",0))&&eqx(s.mem["frame:8"],ptr("return_ip",0)),"live block output and saved-control cells preserved");
  need(s.writes.every(x=>x.address.region!=="output"),"no result write before a return path");
}'''
    need(checker.count(invariant) == 1
         and checker.count('if(control.kind!=="ret")liveBlockInvariant(s,fun);') == 1,
         "exact previously reviewed live control assertion at the saved cut")
    need(pre["layout"]["frame_bytes"] == 2224, "fixed f12 local frame")
    equal(pre["complete_activation_memory"]["covered_span"], [-4432, 16], "complete activation")
    equal(pre["callee_contract"]["preserved_registers"], ["rbp", "rsp"], "bound helper registers")
    equal(pre["callee_contract"]["footprint"]["only_parent_cell_written_by_helper"],
          [-1712, -1704], "bound helper output is outside retained expected/control cells")
    need(pre["callee_contract"]["call_offset"] == 23659
         and pre["callee_contract"]["normal_return_continuation"] == 23664
         and pre["callee_contract"]["selector_result_interval_not_strengthened"]
             == ["0", "18446744073709551615"]
         and pre["callee_contract"]["result_type"] == "u64"
         and pre["callee_contract"]["result_bits"] == 64
         and pre["selector_result_not_narrowed_below_u64"] is True,
         "same full-u64 helper contract retained")
    return {"assertion_source": pin("pre_checker"), "assertion_text": invariant,
            "not_an_exported_preboundary_state_snapshot": True,
            "authority": "The fixed successful original preproof checked this assertion. This join checks its exact source presence and saved result provenance without reexecuting it.",
            "callee_contract": pre["callee_contract"]}
def substitute_saved(value, bindings):
    """Only replace saved variable leaves. No arithmetic or machine evaluation."""
    if isinstance(value, dict):
        if value.get("k") == "var" and value["name"] in bindings:
            return copy.deepcopy(bindings[value["name"]])
        return {k: substitute_saved(v, bindings) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute_saved(v, bindings) for v in value]
    return value

def six_shift_join(data, by_at):
    pre, saved, guards, paper = (data[k] for k in
                                ("pre", "sixshift", "sixshift_guards", "sixshift_paper"))
    blocks = {b["name"]: b for b in pre["blocks"]}
    need(saved["status"] == SHIFT_STATUS and saved["original_observer_22_inputs_verified"] is True,
         "actual finite six-shift result")
    equal(saved["unchanged_original_preconditions"], pre["preconditions"],
          "six-shift did not weaken original preconditions")
    equal(paper["source"], pin("source"), "fixed written shift argument same source")
    equal(paper["function"], pre["observer"]["complete_source_function_identities"]["f12"],
          "fixed written shift argument same function")
    for role in ("source", "object", "prefix", "suffix"):
        equal(guards["inputs"][role], pin(role), "all guard data belongs to this source/object")
    need(guards["complete_f12_raw_rows_joined"] == 505 and guards["postreads_equal"] is True,
         "all guard raw rows originally joined")
    sites = saved["six_local_guard_joins"]
    need(len(sites) == len(guards["windows"]) == len(paper["ranges"]) == 6, "six complete sites")
    need({x["UD2"] for x in sites} == {22911, 23184, 23311, 24490, 24762, 24794},
         "exact six source shift rejection addresses")
    joined = []
    row_fields = ("text_offset", "size", "next_offset", "raw_hex", "mnemonic", "encoding",
                  "operands", "implicit_operands", "control", "flags")
    for item in sites:
        window = one(guards["windows"], lambda x: x["UD2"] == item["UD2"], "one full guard window")
        need(len(window["complete_saved_rows"]) == 7, "complete seven-row guard window")
        for record in window["complete_saved_rows"]:
            decoded = by_at[record["text_offset"]]
            equal({k: record[k] for k in row_fields}, {k: decoded[k] for k in row_fields},
                  "whole saved guard operand/control data agrees with decode")
        block = blocks[item["block"]]
        source_path = block["source_paths"][item["source_path"]]
        machine_path = block["machine_paths"][item["machine_path"]]
        match = one(block["all_matches"],
                    lambda x: x["source_path"] == item["source_path"]
                    and x["machine_path"] == item["machine_path"], "same complete local guard relation")
        need(match["all_assignment_values_equal"] is True
             and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True
             and item["local_match_complete"] is True, "complete guard local match")
        equal(item["local_trap_condition"], source_path["condition"], "saved local guard condition")
        equal(source_path["condition"], machine_path["condition"], "matched guard predicate")
        equal(item["source_assignments_before_trap"], source_path["assigned"],
              "all source assignments before guard failure")
        equal(source_path["assigned"], machine_path["assigned"], "all saved machine assignments")
        need(source_path["kind"] == machine_path["kind"] == "trap"
             and machine_path["trace"][-1]["offset"] == item["UD2"], "exact trap path end")
        operation = one(block["source_operations"], lambda x: x["name"] == item["source_result"],
                        "unique complete source checked shift")
        equal(item["source_operation"], operation, "saved checked-shift source statement")
        domain = one(paper["ranges"], lambda x: x["source"] == item["block"] + "." + item["source_result"],
                     "written argument for this exact source shift")
        equal(item["range"], domain["domain"], "exact written source count range")
        need(0 <= item["range"][0] <= item["range"][1] <= 63, "finite count range below ISA rejection")
        observations = []
        for index, path in enumerate(block["machine_paths"]):
            traces = {t["offset"]: t for t in path["trace"]}
            if window["CMP"] not in traces:
                continue
            comparison = traces[window["CMP"]]
            branch = traces[window["JB"]]
            load = traces[window["CMP"] - 7]
            equal(load["register_writes"],
                  [{"register": "rcx", "operand_width": 64, "value": item["RCX"]}],
                  "whole RCX guard count expression")
            equal(branch["flags_read"],
                  [{"flag": "CF", "value": comparison["flags_written"]["CF"],
                    "writer": window["CMP"]}], "guard CF exact saved writer/value")
            need(comparison["flags_source"] == window["CMP"], "fresh guard writer")
            observations.append({"machine_path": index, "CF_writer": window["CMP"],
                                 "CF_read": window["JB"],
                                 "normal_shift_reached": window["shift"] in traces})
        equal(observations, item["saved_path_reads"], "every saved CF consumer path joined")
        joined.append({"block": item["block"], "source_result": item["source_result"],
                       "UD2": item["UD2"], "count_range": item["range"],
                       "raw_window_offsets": [r["text_offset"] for r in window["complete_saved_rows"]],
                       "saved_CF_path_reads": observations,
                       "count_expression": item["RCX"], "written_reason": domain["reason"]})
    traps = [p for p in pre["entry_relation"]["entry_to_terminal_paths"] if p["kind"] == "trap"]
    exclusions = saved["three_nonconstant_entry_exclusions"]
    need(len(traps) == len(exclusions) == 3, "all variable-count terminal paths")
    for excluded in exclusions:
        path = one(traps, lambda p: p["machine_trap_offset"] == excluded["UD2"],
                   "same original entry-to-shift trap")
        equal(excluded["route"], path["route"], "exact entry route for shift exclusion")
        equal(excluded["complete_entry_condition"], path["condition"], "complete original entry condition")
        equal(excluded["source_shift"], path["source_shift"], "same source shift")
        bindings = path["relations"][-1]["parameter_bindings"]
        equal(excluded["final_parameter_bindings"], bindings, "all final phi bindings")
        site = one(sites, lambda x: x["UD2"] == excluded["UD2"], "shift for entry exclusion")
        equal(excluded["entry_count"], substitute_saved(site["RCX"], bindings),
              "entry count is the saved local count with exact variable substitution")
        need(excluded["unreachable_under_original_premises"] is True
             and isinstance(excluded["independent_integer_argument"], str)
             and excluded["independent_integer_argument"], "fixed written conditional exclusion")
    equal(saved["five_constant_excluded_instances"], pre["entry_relation"]["constant_excluded_paths"],
          "all five constant-false path instances retained")
    need(len(saved["five_constant_excluded_instances"]) == 5, "five constant path instances")
    for path in saved["five_constant_excluded_instances"]:
        need(path["kind"] == "trap"
             and {"k": "const", "v": "0", "b": 0} in path["condition"],
             "literal false condition in each constant exclusion")
    alignment = saved["separate_alignment"]
    need(alignment["UD2"] == 24866 and alignment["not_one_of_six_source_checked_shifts"] is True
         and alignment["independently_reproved_here"] is False, "alignment is a distinct prior derivation")
    equal(alignment["author_derived_entry_invariants"], pre["entry_relation"]["derived_block_invariants"],
          "complete original alignment derivation retained without reproof")
    need(len(alignment["author_derived_entry_invariants"]) == 2
         and pre["alignment_rejection_excluded_by_derived_source_guard"] is True,
         "both admitted entry-to-atomic alignment routes")
    need(all(value is False for value in saved["original_scope_preserved"].values()),
         "no shift argument upgrades hardware/IRQ/runtime scope")
    return {"six_sites": joined, "three_entry_exclusions": exclusions,
            "five_constant_instances": saved["five_constant_excluded_instances"],
            "separate_alignment_derivation": alignment,
            "arithmetic_or_proof_reexecution": False,
            "scope": "Data joins to the already saved conditional count arguments and original alignment derivation; hardware exceptions remain outside the theorem."}

def frame_pointer(offset):
    return {"k": "ptr", "region": "frame", "offset": offset}

def overlap_write(write, low, high):
    address = write["address"]
    need(type(write["width"]) is int and write["width"] > 0 and write["width"] % 8 == 0,
         "complete saved memory width")
    return address["region"] == "frame" and address["offset"] < high \
        and low < address["offset"] + write["width"] // 8

def boundary_glue(data, by_at):
    pre, bound, tail = data["pre"], data["boundary"], data["tail"]
    equal(bound["complete_preproof_preconditions_retained"], pre["preconditions"],
          "boundary retains every original premise and scope sentence")
    need(len(pre["preconditions"]) == 11, "all eleven original strong preconditions")
    need(bound["boundary_offset"] == 24882 and bound["LOCK_transferred"] is False,
         "boundary stops before same LOCK")
    controls = bound["retained_control_interface"]
    equal({k: controls[k] for k in ("RBP", "RSP", "frame[-8]", "frame[0]", "frame[8]")},
          {"RBP": "P", "RSP": "P-2224", "frame[-8]": "saved output pointer",
           "frame[0]": "saved caller BP", "frame[8]": "original incoming return PC"},
          "complete saved control interface")
    equal(controls["complete_activation"], [-4432, 16], "same transitive activation and incoming RET")
    need(controls["private_mapping_and_ownership_are_premises"] is True,
         "geometry does not silently grant mapping or physical ownership")
    block = one(pre["blocks"], lambda x: x["name"] == "compensate", "one compensate block")
    path = one(block["machine_paths"], lambda x: x["kind"] == "atomic_boundary", "one local atomic path")
    traces = {t["offset"]: t for t in path["trace"]}
    need(len(path["trace"]) == len(traces) == 40 and path["trace"][-1]["offset"] == 24882,
         "complete saved local pre-LOCK trace")
    marker = traces[24882]["atomic_preinstruction_boundary"]
    equal(marker["argument_registers"], ["rdx", "rax", "rcx"], "actual atomic argument registers")
    equal(marker["argument_values"], path["args"], "actual boundary arguments")
    need(marker["LOCK_instruction_transferred"] is False
         and marker["target_memory_read_or_written"] is False, "untransferred and untouched atomic target")
    local_e = bound["local_expected_cell"]
    need(local_e["offset"] == -1552 and local_e["bytes"] == 8
         and local_e["defining_store"] == 24823 and local_e["RAX_reload"] == 24868
         and local_e["no_later_saved_write_before_cut"] is True, "complete expected-cell provenance")
    store = one(traces[24823]["memory_writes"], lambda w: w["address"] == frame_pointer(-1552),
                "actual expected qword defining store")
    read = one(traces[24868]["memory_reads"], lambda w: w["address"] == frame_pointer(-1552),
               "actual expected qword reload")
    rax = one(traces[24868]["register_writes"], lambda w: w["register"] == "rax", "actual full RAX reload")
    need(store["width"] == read["width"] == rax["operand_width"] == 64, "expected complete qword")
    for value in (store["value"], read["value"], rax["value"], path["args"][1]):
        equal(value, local_e["value"], "same expected expression before atomic event")
    equal(bound["raw_trace_bindings"],
          [{"offset": t["offset"], "end": t["end"], "raw_hex": by_at[t["offset"]]["raw_hex"]}
           for t in path["trace"]], "all forty boundary trace rows bind raw object")
    for t in path["trace"]:
        for w in t["memory_writes"]:
            need(w["address"]["region"] == "frame", "pre cut writes only private frame")
            need(not any(overlap_write(w, a, a + 8) for a in (-8, 0, 8)),
                 "pre cut does not overwrite saved output or either control qword")
            if t["offset"] > 24823:
                need(not overlap_write(w, -1552, -1544), "expected last-writer retained through cut")
        need(not any(w["register"] in ("rbp", "rsp") for w in t["register_writes"]),
             "local trace retains frame registers")
    need(traces[24882]["memory_reads"] == traces[24882]["memory_writes"]
         == traces[24882]["register_writes"] == [], "LOCK has no preproof transferred effect")
    atomic_routes = [p for p in pre["entry_relation"]["entry_to_terminal_paths"]
                     if p["kind"] == "atomic_boundary"]
    need(len(atomic_routes) == len(bound["routes"]) == 2
         and {r["algebra"]["source_path"] for r in atomic_routes} == {"empty", "claim"},
         "both global admitted source routes")
    joined = []
    for route in atomic_routes:
        record = one(bound["routes"], lambda x: x["kind"] == route["algebra"]["source_path"],
                     "one boundary join per admitted route")
        need(route["source_and_machine_equal"] is True and route["entry_address_is_unchanged"] is True
             and isinstance(route["alignment_guard_derived"], dict)
             and route["alignment_guard_derived"]["rule"] == "positive_conjunct"
             and route["atomic_operations_transferred"] == 0
             and route["target_memory_accessed"] is False
             and route["mapping_or_permission_established"] is False,
             "original route scope and precise argument relation")
        equal(record["route"], route["route"], "complete route identity")
        equal(record["condition"], route["condition"], "complete admitted route condition")
        equal(record["source_arguments"], route["source_arguments"], "same source a/e/d expressions")
        equal(record["complete_saved_relation_indices"], route["relations"][-1],
              "boundary provenance is exact full final local relation")
        equal(record["expected_cell"]["value"], route["source_arguments"][1], "global expected cell e")
        need(record["expected_cell"]["offset"] == -1552 and record["expected_cell"]["bytes"] == 8
             and record["expected_cell_equals_RAX_before_LOCK"] is True, "complete expected bridge")
        equal(route["source_arguments"], [route["machine_argument_registers"][r]
                                          for r in ("RDX", "RAX", "RCX")], "global exact RDX/RAX/RCX")
        equal(record["source_assignment"],
              one(route["relations"][-1]["instantiated_assignments"],
                  lambda x: x["name"] == "afterword", "one global afterword assignment"),
              "global source slot provenance")
        equal(record["source_assignment"]["value"], route["source_arguments"][1],
              "global source expected equals e")
        equal(route["algebra"]["expected"], route["source_arguments"][1], "written source e relation")
        equal(route["algebra"]["desired"], route["source_arguments"][2], "written source d relation")
        equal([substitute_saved(x, route["relations"][-1]["parameter_bindings"]) for x in path["args"]],
              route["source_arguments"], "local-to-entry a/e/d substitution")
        joined.append({"kind": record["kind"], "route": record["route"],
                       "condition": record["condition"], "source_arguments": record["source_arguments"],
                       "expected_cell": record["expected_cell"],
                       "source_expected_assignment": record["source_assignment"],
                       "source_algebra": route["algebra"],
                       "original_alignment_derivation": route["alignment_guard_derived"]})
    premises = tail["explicit_premises"]
    need(premises["entry_text_offset"] == 24887, "tail entry is exact normal LOCK continuation")
    equal(premises["complete_activation_half_open"], controls["complete_activation"],
          "tail uses same complete private activation")
    equal({k: premises["registers"][k] for k in ("RAX", "RBP", "RSP")},
          {"RAX": "q", "RBP": controls["RBP"], "RSP": controls["RSP"]}, "tail required frame interface")
    equal(premises["private_qwords"],
          [{"bytes": 8, "offset": -1552, "value": "e"},
           {"bytes": 8, "offset": -8, "value": "saved external result pointer"},
           {"bytes": 8, "offset": 0, "value": "saved caller BP"},
           {"bytes": 8, "offset": 8, "value": "original incoming return PC"}],
          "all four tail private/control qwords explicitly required")
    return {"pre_cut": 24882, "normal_primitive_continuation": 24887,
            "local_expected_cell": local_e, "retained_control_interface": controls,
            "complete_routes": joined,
            "postprimitive_required_interface": premises,
            "before_to_after_memory_preservation_is_conditional": True}

def normal_primitive_bridge(data, by_at):
    primitive, tail, pre = data["primitive"], data["tail"], data["pre"]
    need(primitive["schema"] == "heptakernel.f12-normal-atomic-fence-contract.v1"
         and primitive["status"] == "CONDITIONAL_NORMAL_PRIMITIVE_CONTRACT_DRAFT"
         and primitive["scope"]["documentation_only"] is True, "written primitive remains conditional")
    event = primitive["normal_cmpxchg64"]
    equal(event["prestate"], {"RDX": "a", "RAX": "e", "RCX": "d"}, "primitive exact entry registers")
    need(event["encoding"] == "f0 48 0f b1 0a" and by_at[24882]["raw_hex"] == "f0480fb10a",
         "written contract attached to exact fixed LOCK")
    equal(event["cases"],
          [{"when": "q==e", "destination_write": "d", "RAX": "q (equal to e)", "ZF": 1},
           {"when": "q!=e", "destination_write": "q", "RAX": "q", "ZF": 0}],
          "both normal event outcomes explicitly supply full RAX=q")
    need(event["registers"] ==
         "For this exact normal instruction, every GPR other than RAX is unchanged; in particular RDX/RCX/RSP/RBP are unchanged.",
         "primitive preserves frame registers as a written assumption")
    env = primitive["environment"]
    equal(env["f12_stack"]["complete_activation_half_open"],
          pre["complete_activation_memory"]["covered_span"], "event physical separation includes full activation")
    need("S is physically disjoint from code, complete caller/helper activation and control cells, external arguments/results and other private proof-owned cells."
         in env["target_memory"], "strong physical nonaliasing explicitly required")
    need("Code, private frames and input/result ownership are preserved; asynchronous interference with these invariants is excluded."
         in env["concurrency"], "primitive private frame/control noninterference premise")
    need(tail["original_data_evidence"]["primitive_is_adopted_only_as_explicit_conditional_premise"] is True,
         "tail uses primitive only as assumption")
    equal(tail["original_data_evidence"]["primitive_contract"], pin("primitive"), "same written primitive")
    need(tail["explicit_premises"]["primitive_runtime_admission"] is False,
         "no actual primitive admission claim")
    equal(tail["conditional_relation"]["CAS_flags_at_entry"],
          {name: "UNKNOWN" for name in FLAGS}, "all prior CAS flags forgotten")
    need(tail["conditional_relation"]["CAS_flags_consumed"] is False, "tail uses no primitive flags")
    return {
        "kind": "EXPLICIT_WRITTEN_NORMAL_ISA_ASSUMPTION",
        "contract": pin("primitive"), "contract_status_unchanged": primitive["status"],
        "exact_event_offset": 24882, "normal_next_offset": 24887,
        "instantiation": {"a": "route.source_arguments[0]", "e": "route.source_arguments[1]",
                          "d": "route.source_arguments[2]", "q": "arbitrary u64 event-read value"},
        "event_relation": event,
        "private_frame_rule": {
            "retained_cells": [-1552, -8, 0, 8], "bytes_per_cell": 8,
            "retained_registers": ["RBP", "RSP"],
            "reason": "Only S is written by the assumed normal event; S must be physically disjoint from the complete activation and all private cells. Stable ownership and every stronger original preproof interference restriction remain required.",
            "numeric_address_guard_is_not_mapping_or_separation": True},
        "written_environment_exact": env,
        "normal_MFENCE_contract_exact": primitive["normal_mfence"],
        "no_runtime_observation_or_unconditional_qualification": True,
        "no_relaxation_to_the_wider_concurrency_language_of_the_contract": True,
        "shared_cell_at_return_unconstrained": True,
        "later_fault_does_not_imply_normal_return_or_rollback": True}
def tail_join(data, by_at):
    tail = data["tail"]; relation = tail["conditional_relation"]
    need(len(relation["routes"]) == 2 and relation["distinct_ZF_consumers"] == 2,
         "two complete universal tail partitions")
    equal(relation["ZF_writer_relation"],
          [{"consumer": 24911, "writer": 24908}, {"consumer": 24934, "writer": 24931}],
          "both fresh post-CAS ZF definitions")
    source_tail = relation["source_tail"]
    equal(source_tail["source_derived_slots"],
          {"afterword": -1552, "restored": -1568, "seen": -1584, "same": -1600,
           "result": -1616, "bad": -1632, "retry": -1648}, "same actual source-derived tail slots")
    equal(source_tail["branch"],
          {"condition": "same", "false": "stale", "false_args": [], "kind": "branch",
           "true": "success", "true_args": []}, "same source comparison branches")
    need(source_tail["primitive_line"] ==
         "  seen:u64 = x86.atomic.cmpxchg64(address,afterword,restored)"
         and source_tail["comparison_line"] == "  same:bool = compare.eq(seen,afterword)",
         "source returns test the original returned old value")
    routes = []; coverage = set(); used_edges = set()
    graph = edge_set(tail["complete_CFG_edges"])
    q = ["variable64", "q"]; e = ["variable64", "e"]
    expected_flags = [
        {"flag": "ZF", "instruction": 24911, "value": ["eq64", q, e], "writer": 24908},
        {"flag": "ZF", "instruction": 24934, "value": ["not", ["eq64", q, e]], "writer": 24931}]
    for partition, source_block, value, ret, fences, count in (
            ("q == e", "success", 0, 24992, [24950], 19),
            ("q != e", "stale", 66, 25072, [], 18)):
        route = one(relation["routes"], lambda x: x["partition"] == partition, "one exact tail partition")
        need(route["source_block"] == source_block and route["source_return_constant"] == value
             and route["instructions_on_path"] == len(route["trace"]) == count,
             "tail source branch and complete trace")
        equal(route["normal_fences"], fences, "normal MFENCE only on zero-return route")
        equal(route["flags_read"], expected_flags, "tail consumes exactly the two fresh ZF expressions")
        need(route["no_return_is_asserted_if_fence_or_epilogue_fails"] is True
             and route["no_shared_value_at_return_is_inferred"] is True,
             "normal-completion and shared-return limitations retained")
        trace = route["trace"]; offsets = [x["offset"] for x in trace]
        need(len(set(offsets)) == len(offsets) and offsets[0] == 24887 and offsets[-1] == ret,
             "complete acyclic post-CAS route from exact entry to RET")
        for index, t in enumerate(trace):
            row = by_at[t["offset"]]
            need(t["raw_hex"] == row["raw_hex"] and t["op"] == row["mnemonic"], "tail whole raw row")
            successor = offsets[index + 1] if index + 1 < len(offsets) else "return"
            equal(t["next"], successor, "actual saved tail path successor")
            need((t["offset"], successor) in graph, "tail path edge belongs to original graph")
            used_edges.add((t["offset"], successor)); coverage.add(t["offset"])
            for write in t["memory_writes"]:
                need(write["region"] in ("private_activation", "external_result"), "no tail access to shared S")
                if write["region"] == "private_activation":
                    need(not any(write["offset"] < a + 8 and a < write["offset"] + write["bytes"]
                                 for a in (-1552, -8, 0, 8)), "tail does not overwrite retained cells")
        first = trace[0]
        equal(first["register_reads"], [{"register": "rax", "value": q}], "normal primitive RAX=q consumed")
        equal(first["memory_writes"],
              [{"bytes": 8, "offset": -1584, "region": "private_activation", "value": q}],
              "full event value becomes source seen qword")
        reload = one(trace, lambda x: x["offset"] == 24901, "tail expected reload")
        equal(reload["memory_reads"],
              [{"bytes": 8, "offset": -1552, "region": "private_activation",
                "value": e, "writer": "preserved_postprimitive_premise"}],
              "tail reads exactly preserved e, not target memory")
        control_reads = [x for t in trace for x in t["memory_reads"] if x["region"] == "control"]
        equal(control_reads,
              [{"bytes": 8, "offset": 0, "region": "control",
                "value": ["variable64", "saved_caller_BP"], "writer": "preserved_control_premise"},
               {"bytes": 8, "offset": 8, "region": "control",
                "value": ["variable64", "saved_return_PC"], "writer": "preserved_control_premise"}],
              "both saved control qwords are explicit normal epilogue reads")
        equal(route["returned"],
              {"caller_BP": ["variable64", "saved_caller_BP"],
               "post_RET_RSP": ["frame_address", "P", 16], "ret_offset": ret,
               "return_pc": ["variable64", "saved_return_PC"]}, "complete normal return interface")
        output = route["output_write"]
        need(output["bytes"] == 8 and output["region"] == "external_result"
             and output["physical_nonaliasing_is_explicit_premise"] is True,
             "complete output qword and unchanged physical premise")
        equal(output["pointer"], ["symbolic_pointer", "saved_output"], "same saved output pointer")
        equal(output["value"], ["constant", 64, value], "complete return qword")
        routes.append({"partition": partition, "source_block": source_block,
                       "return_qword": value, "normal_RET": ret,
                       "requires_normal_fences": fences, "instruction_offsets": offsets,
                       "output": output, "returned": route["returned"],
                       "fresh_ZF_reads": route["flags_read"],
                       "conditional_result_only": True})
    need(coverage == set(relation["complete_instruction_coverage"]) and used_edges == graph,
         "two partitions cover all 27 rows and 28 edges, not samples")
    return {"routes": routes, "source_tail": source_tail,
            "q_and_e_universal_u64_partitions": True, "CAS_flags_consumed": False,
            "normal_epilogue_and_ownership_premises_retained": True}

def negative_controls(data, rows, by_at, transferred, tail_offsets):
    """New metadata refusal checks only. No original result file is changed."""
    controls = []
    def rejected(label, role, mutate, check):
        changed = dict(data)
        changed[role] = copy.deepcopy(data[role])
        mutate(changed[role])
        try:
            check(changed)
        except Refusal as error:
            controls.append({"name": label, "status": "REJECT", "reason": str(error),
                             "scope": "synthetic saved-data metadata mutation"})
        else:
            raise Refusal("synthetic mismatch unexpectedly accepted: " + label)
    rejected("missing_complete_tail_edge", "tail",
             lambda x: x["complete_CFG_edges"].pop(),
             lambda x: complete_graph(x, rows, transferred, tail_offsets))
    def premature(value):
        row = one(value["complete_selected_CFG_edges"], lambda e: e["from"] == 24882, "test cut")
        row["to"] = 24887
    rejected("preproof_falsely_crosses_LOCK", "pre", premature,
             lambda x: complete_graph(x, rows, transferred, tail_offsets))
    rejected("wrong_expected_cell_value", "boundary",
             lambda x: x["local_expected_cell"].__setitem__("value", {"k": "const", "v": "0", "b": 0}),
             lambda x: boundary_glue(x, by_at))
    rejected("incoming_return_cell_relabelled_as_padding", "boundary",
             lambda x: x["retained_control_interface"].__setitem__("frame[8]", "padding"),
             lambda x: boundary_glue(x, by_at))
    rejected("one_strong_original_premise_removed", "pre",
             lambda x: x["preconditions"].pop(5), lambda x: boundary_glue(x, by_at))
    rejected("success_route_normal_fence_removed", "tail",
             lambda x: x["conditional_relation"]["routes"][0].__setitem__("normal_fences", []),
             lambda x: tail_join(x, by_at))
    rejected("guard_CF_writer_misbinding", "sixshift",
             lambda x: x["six_local_guard_joins"][0]["saved_path_reads"][0].__setitem__("CF_writer", 22906),
             lambda x: six_shift_join(x, by_at))
    rejected("tail_uses_primitive_flags", "tail",
             lambda x: x["conditional_relation"].__setitem__("CAS_flags_consumed", True),
             lambda x: normal_primitive_bridge(x, by_at))
    need(len(controls) == 8, "eight data mismatch controls")
    return controls

def composed_routes(pre_coverage, glue, tail):
    routes = []
    for source_route in glue["complete_routes"]:
        for ending in tail["routes"]:
            routes.append({
                "source_route_kind": source_route["kind"],
                "source_blocks_before_event": source_route["route"],
                "complete_pre_event_condition": source_route["condition"],
                "pre_event_source_arguments": source_route["source_arguments"],
                "expected_private_qword": source_route["expected_cell"],
                "event_partition": ending["partition"],
                "event_q_domain": "arbitrary u64 read at the single admitted atomic event",
                "event_destination_write": ("source_arguments[2]" if ending["return_qword"] == 0 else "q"),
                "normal_tail": ending,
                "conditional_normal_source_and_result_qword": ending["return_qword"],
                "no_output_or_return_claim_if_event_fence_or_epilogue_faults": True,
                "no_shared_cell_value_at_return_claim": True,
                "requires_all_inherited_and_continuation_premises": True})
    need(len(routes) == 4, "two admitted routes times two exact event equality cases")
    return {"five_invalid_routes": pre_coverage["invalid_routes"],
            "two_event_routes_with_two_tail_cases_each": routes,
            "normal_result_set_under_all_premises": [0, 65, 66],
            "each_invalid_route_has_zero_atomic_events": True,
            "each_normal_event_route_has_one_assumed_atomic_event": True,
            "all_result_statements_include_normal_result_store_LEAVE_RET": True}

def run_join(raw):
    text_roles = {"pre_checker", "pre_observer", "boundary_source", "sixshift_source", "tail_source"}
    data = {role: parse(value) for role, value in raw.items()
            if role not in text_roles and role not in ("source", "object")}
    need(all(isinstance(value, dict) for value in data.values()), "complete JSON input objects")
    originals = original_bindings(data)
    function, rows, by_at, transferred, tail_offsets = whole_source_and_rows(raw, data)
    graph = complete_graph(data, rows, transferred, tail_offsets)
    pre_coverage = trace_coverage(data, by_at, transferred)
    controls_source = source_controls(raw, data["pre"])
    shift = six_shift_join(data, by_at)
    glue = boundary_glue(data, by_at)
    event = normal_primitive_bridge(data, by_at)
    tail = tail_join(data, by_at)
    paths = composed_routes(pre_coverage, glue, tail)
    refusals = negative_controls(data, rows, by_at, transferred, tail_offsets)
    pre = data["pre"]
    need(pre["atomic_memory_or_fence_effects_qualified"] is False
         and pre["target_pointer_mapping_or_permission_assumed_from_numeric_guard"] is False,
         "original qualification limits retained")
    return semantic_copy({
        "schema": "heptakernel.ready-selector-f12-saved-conditional-composition.v1",
        "status": STATUS,
        "evidence_kind": "Composition of fixed saved conditional relations and an explicit written normal ISA assumption; no new machine semantics or hardware observation.",
        "inputs": {role: pin(role) for role in PINS},
        "original_successful_observations": originals,
        "function": {"name": "f12", "source": identity(function), "object": pin("object"),
                     "text_interval": [22013, 25073], "instructions": 505, "bytes": 3060},
        "complete_instruction_partition": {
            "pre_transferred": {"count": 477, "bytes": 2909, "offsets": sorted(transferred)},
            "untransferred_LOCK": {"count": 1, "bytes": 5, "offset": 24882, "raw_hex": "f0480fb10a"},
            "saved_tail_transferred": {"count": 27, "bytes": 146, "offsets": tail_offsets},
            "all_rows_disjoint_and_complete": True,
            "new_instruction_transfers": 0},
        "complete_CFG_join": graph,
        "all_saved_pre_trace_coverage": pre_coverage["path_coverage"],
        "source_control_assertion_binding": controls_source,
        "six_shift_and_alignment_saved_join": shift,
        "pre_to_normal_event_to_tail_glue": glue,
        "normal_primitive_written_bridge": event,
        "complete_tail_saved_join": tail,
        "conditional_entry_to_normal_return_composition": paths,
        "unchanged_original_preproof_preconditions_and_scope_sentences": pre["preconditions"],
        "all_original_strong_premises_retained": True,
        "continuation_premises": [
            "The original code, frame, argument, result, physical isolation, mapping, lifetime, normal-access, noninterference and CET premises continue through the entire claimed normal return.",
            "The written normal primitive contract is assumed for the exact LOCK event; all target permissions, coherent-memory and physical nonaliasing conditions must actually hold.",
            "The primitive memory exception allows only its one S event. It does not relax the preproof's stronger restrictions on any concurrent or asynchronous modification.",
            "Success 0 additionally requires normal MFENCE at 24950 and all remaining output/control accesses. Stale 66 requires its normal output/LEAVE/RET. Invalid 65 follows its separate original normal-return relation.",
            "No result is promised after an event, fence, stack, output, control or instruction fault; no rollback is inferred from a later failure.",
            "q is the event-read value, not before or entry memory. No fixed value of S at return is concluded, even though stronger ownership assumptions may hold in an application."],
        "remaining_unproved": [
            "Actual hardware mappings, physical separation, memory permissions, cache/memory-type premises and real normal completion.",
            "Hardware execution, atomicity, ordering, IRQ/SMP behavior, caller protocol, ABA prevention or scheduler correctness.",
            "Unconditional f12 refinement, execution of any modified kernel module, full Linux functionality or whole-kernel qualification."],
        "data_refusal_controls": refusals, "scope": SCOPE,
        "requires_successful_original_process_terminal_and_complete_stderr": True,
        "failure_marker_overrides_any_success_report": True})
def write_new(path, raw):
    need(len(raw) <= MAX_FILE, "bounded new output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        position = 0
        while position < len(raw):
            written = os.write(fd, raw[position:])
            need(written > 0, "output write progress")
            position += written
        os.fsync(fd)
    finally:
        os.close(fd)
    equal(stable_read(path), raw, "complete new output readback")
    return identity(raw)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("utf-8")

def main():
    need(sys.platform == "linux" and sys.implementation.name == "cpython"
         and sys.flags.isolated == sys.flags.ignore_environment == sys.flags.no_site
         == sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
         "CPython/Linux -I -S -B without optimization")
    need(len(sys.argv) == 5 and sys.argv[1] == "--output"
         and sys.argv[2] == ROOT + "/data-02" and sys.argv[3] == "--method-sha256"
         and re.fullmatch(r"[0-9a-f]{64}", sys.argv[4]) is not None,
         "exact frozen input root and new output recipe")
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (45, 45))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    own_path = os.path.abspath(__file__)
    own = stable_read(own_path)
    own_id = identity(own)
    need(own_id["sha256"] == sys.argv[4], "frozen new method identity")
    output = sys.argv[2]
    os.mkdir(output, 0o700)
    try:
        raw = {role: stable_read(ROOT + "/inputs/" + spec["file"], pin(role))
               for role, spec in PINS.items()}
        need(len(raw) == 20 and sum(map(len, raw.values())) == 8021882
             and sum(map(len, raw.values())) <= MAX_TOTAL, "complete fixed twenty-input boundary")
        report = run_join(raw)
        for role, spec in PINS.items():
            equal(stable_read(ROOT + "/inputs/" + spec["file"], pin(role)), raw[role],
                  "complete fixed input postread")
        equal(stable_read(own_path), own, "complete fixed method postread")
        report["method"] = own_id
        report["complete_twenty_input_and_method_postreads_equal"] = True
        report["original_invocation_terminal_is_external_evidence"] = True
        result = write_new(output + "/conditional-composition-report.json", json_bytes(report))
        summary = {
            "schema": "heptakernel.ready-selector-f12-saved-conditional-composition-terminal.v1",
            "status": STATUS, "report": result, "instructions": 505, "bytes": 3060,
            "CFG_edges": 520, "pre_transferred": 477, "untransferred_LOCK": 1,
            "tail_transferred": 27, "invalid_routes": 5, "pre_event_routes": 2,
            "event_partitions_per_route": 2, "data_refusal_controls": 8,
            "complete_postreads_equal": True, "original_preproof_preconditions_retained": 11,
            "requires_original_exit_zero_complete_stderr_and_no_failure_marker": True,
            "scope": SCOPE}
        sys.stdout.write(json.dumps(summary, sort_keys=True, allow_nan=False) + "\n")
        sys.stdout.flush()
    except BaseException as error:
        message, full_trace = str(error), traceback.format_exc()
        failure = {
            "schema": "heptakernel.ready-selector-f12-saved-conditional-composition-failure.v1",
            "status": "FAIL", "error_type": type(error).__name__,
            "error": message[:4096], "complete_error_identity": identity(message.encode("utf-8")),
            "traceback": full_trace[:32768],
            "complete_traceback_identity": identity(full_trace.encode("utf-8")),
            "success_report_if_present_is_invalid": True, "scope": SCOPE}
        try:
            write_new(output + "/failure.json", json_bytes(failure))
        except BaseException:
            sys.stderr.write("FAILURE_MARKER_UNAVAILABLE; terminal/stderr remain authoritative\n")
        raise

if __name__ == "__main__":
    main()
