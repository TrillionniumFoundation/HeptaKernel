# SPDX-License-Identifier: MIT
"""Source-stage pure saved-relation composition; no runnable entry point.

The eventual frozen observer must verify every complete input identity and
original successful execution before calling compose_saved_relations once.
This module performs structural substitution and frame/write-set joins only.
It never executes HIA, machine instructions, earlier producers or targets.
"""
import hashlib
import json

class JoinRefusal(Exception):
    pass

def need(value, label):
    if not value:
        raise JoinRefusal(label)

def data_identity(value):
    raw = (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode("ascii")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def only(rows, predicate, label):
    found = [r for r in rows if predicate(r)]
    need(len(found) == 1, label)
    return found[0]

def const(n):
    need(type(n) is int and 0 <= n < (1 << 64), "u64 constant")
    return {"k": "const", "v": str(n), "b": n.bit_length()}

def var(name):
    return {"k": "var", "name": name, "b": 64}

def expr(op, *args, bits=64):
    return {"k": op, "a": list(args), "b": bits}

def ptr(region, offset=0):
    return {"k": "ptr", "region": region, "offset": offset}

def validate_expression(value, allowed_variables, depth=0, budget=None):
    """Check saved expression syntax and widths, without evaluating operators."""
    if budget is None:
        budget = [0]
    budget[0] += 1
    need(depth <= 96 and budget[0] <= 200000, "bounded saved expression")
    need(type(value) is dict and type(value.get("k")) is str, "expression object")
    k = value["k"]
    need(type(value.get("b")) is int and 0 <= value["b"] <= 64, "exact expression width")
    if k == "var":
        need(set(value) == {"k", "name", "b"} and value["b"] == 64
             and value["name"] in allowed_variables, "known full-u64 entry variable")
        return
    if k == "const":
        need(set(value) == {"k", "v", "b"} and type(value["v"]) is str
             and value["v"].isdigit() and len(value["v"]) <= 20, "exact constant spelling")
        n = int(value["v"])
        need(value == const(n), "canonical exact integer constant")
        return
    arities = {"not": 1, "bool_and": 2, "eq": 2, "lt": 2, "le": 2,
               "and64": 2, "or64": 2, "xor64": 2, "add64": 2, "sub64": 2,
               "shl64": 2, "shr64": 2, "call_f38": 3}
    if k == "normal_call_result":
        need(set(value) == {"k", "activation", "site", "callee", "event", "a", "b"}
             and value["b"] == 64
             and (value["site"], value["callee"]) in ((27047, "f38"), (27404, "f11"), (27530, "f12"))
             and value["activation"] == "one arbitrary paired f10 invocation"
             and value["event"] == "one matched source/machine call event at this site",
             "same full-u64 caller invocation witness")
        count = 3 if value["callee"] == "f38" else 5
    else:
        need(k in arities and set(value) == {"k", "a", "b"}, "fixed saved operator")
        count = arities[k]
        if k in ("not", "bool_and", "eq", "lt", "le"):
            need(value["b"] == 1, "Boolean expression width")
        if k in ("add64", "sub64", "shl64", "shr64", "call_f38"):
            need(value["b"] == 64, "full-u64 operation result")
    need(type(value["a"]) is list and len(value["a"]) == count, "exact saved arity")
    for arg in value["a"]:
        validate_expression(arg, allowed_variables, depth + 1, budget)

def substitute_expression(value, bindings, allowed_after):
    """Substitute only exact variable leaves; retain every operation and width."""
    validate_expression(value, set(bindings))
    def walk(node):
        if node["k"] == "var":
            return bindings[node["name"]]
        if "a" in node:
            return {**node, "a": [walk(x) for x in node["a"]]}
        return dict(node)
    answer = walk(value)
    validate_expression(answer, allowed_after)
    return answer

def substituted_conditions(conditions, bindings, allowed_after):
    need(type(conditions) is list and 0 < len(conditions) <= 64, "complete condition array")
    return [substitute_expression(x, bindings, allowed_after) for x in conditions]

def interval(value):
    need(type(value) is list and len(value) == 2 and all(type(x) is int for x in value)
         and value[0] < value[1], "half-open integer interval")
    return value

def translated(span, base):
    lo, hi = interval(span)
    need(type(base) is int, "exact frame displacement")
    return [base + lo, base + hi]

def disjoint(left, right):
    a, b = interval(left)
    c, d = interval(right)
    return b <= c or d <= a

ENTRY_NAMES = ("slot", "before", "count", "current", "selected", "reason")
ENTRY = [var("f10.entry." + x) for x in ENTRY_NAMES]
ENTRY_DOMAIN = {x["name"] for x in ENTRY}
CALL_SIGNATURES = {27047: ("f38", 70373, 27052),
                   27404: ("f11", 18083, 27409),
                   27530: ("f12", 22013, 27535)}
CHILD_SPANS = {"f38": [-2192, 16], "f11": [-1712, 16], "f12": [-4432, 16]}
PARENT = [-1808, 16]
RESULT = [-1296, -1288]
CHILD_BP = -1824

def check_caller(caller):
    need(caller["status"] == "CONDITIONAL_FIXED_F10_FULL_CALLER_REFINEMENT_PASS", "fixed complete caller")
    for key, count in (("full_decoded_instruction_count", 400), ("full_function_bytes", 2539),
                       ("CFG_edge_count", 409), ("HIA_blocks", 9),
                       ("ordinary_instruction_transfers", 397), ("conditional_normal_callee_steps", 3)):
        need(type(caller[key]) is int and caller[key] == count, "complete caller " + key)
    need(len(caller["preconditions"]) == 13
         and caller["all_source_assignments_parallel_edges_and_call_arguments_equal"] is True
         and caller["all_instruction_bytes_and_CFG_edges_accounted"] is True
         and caller["complete_f11_or_f12_behavior_or_return_codes_proved_here"] is False,
         "prior caller implication remains conditional")
    memory = caller["complete_activation_memory"]
    need(memory["parent_covered_span"] == PARENT and memory["parent_incoming_return"] == [8, 16]
         and memory["parent_saved_BP"] == [0, 8]
         and memory["conservative_union_span"] == [-6256, 16], "complete parent control cells")
    traces = caller["call_contract_traces"]
    need(len(traces) == 4 and sorted(x["offset"] for x in traces) == [27047, 27047, 27404, 27530],
         "four local traces at three sites")
    for trace in traces:
        c = trace["contract"]
        site = trace["offset"]
        name, target, continuation = CALL_SIGNATURES[site]
        need((c["site"], c["callee"], c["direct_target"], c["normal_continuation"])
             == (site, name, target, continuation), "call destination and continuation")
        need(c["before"] == {"RBP": ptr("frame"), "RSP": ptr("frame", -1808),
                              "RDI": ptr("frame", -1808), "RSI": ptr("frame", -1296)},
             "actual call argument/result registers")
        g = c["control_geometry"]
        need(g["CALL_return"] == [-1816, -1808] and g["callee_saved_parent_BP"] == [-1824, -1816]
             and g["callee_BP"] == CHILD_BP and g["parent_complete_span"] == PARENT
             and g["child_complete_span"] == translated(CHILD_SPANS[name], CHILD_BP),
             "entire child activation translated at CALL")
        need(disjoint(g["child_complete_span"], PARENT)
             and g["child_complete_span"][1] == PARENT[0], "numerical child/parent boundary")
        payloads = c["argument_payload_reads"]
        count = 3 if name == "f38" else 5
        need(len(payloads) == len(c["args"]) == count and c["argument_payload_bytes"] == 8 * count
             and c["argument_stride"] == 16 and c["padding_read_or_initialized_claimed"] is False,
             "only ordered payload qwords")
        for i, row in enumerate(payloads):
            need(row["address"] == ptr("frame", -1808 + 16 * i)
                 and row["width"] == 64 and row["value"] == c["args"][i], "whole ordered payload")

        need(c["result_write"] == {"address": ptr("frame", -1296), "width": 64, "value": c["result"]}
             and c["whole_u64_result"] is True and c["no_upper_bit_zeroing_or_return_code_assumed"] is True,
             "whole caller result witness")
        need(c["normal_after"] == {"RBP": ptr("frame"), "RSP": ptr("frame", -1808),
                                   "continuation": continuation, "result": c["result"]},
             "normal continuation and stack restoration")
        protected = c["parent_preservation"]
        need(protected["complete_activation"] == PARENT and protected["exception_result_qword"] == RESULT
             and protected["saved_output_pointer"] == [-8, 0] and protected["saved_BP"] == [0, 8]
             and protected["incoming_return"] == [8, 16], "entire parent obligation")
        outer = c["enclosing_region_preservation"]
        need(all(outer[x] is True for x in ("caller_argument_payloads", "caller_external_output_qword", "immutable_code")),
             "outer argument/output/code obligation")
        need(trace["register_forget"]["registers"] == ["rax", "rcx", "rdx", "rdi", "rsi"]
             and all(trace["flags_forget"][flag] is True for flag in ("CF", "PF", "AF", "ZF", "SF", "OF")),
             "callee clobbers all scratch registers and arithmetic flags")

    paths = caller["entry_relation"]["entry_to_normal_return_paths"]
    expected_routes = [
        ["start", "invalid"],
        ["start", "topology", "runningmode", "checkblock", "invalid"],
        ["start", "topology", "runningmode", "checkblock", "blockpath"],
        ["start", "topology", "runningmode", "preempt", "invalid"],
        ["start", "topology", "runningmode", "preempt", "compensate"],
        ["start", "topology", "idlemode", "invalid"],
        ["start", "topology", "idlemode", "blockpath"],
    ]
    need(len(paths) == 7 and [x["route"] for x in paths] == expected_routes, "all seven caller paths")
    a, w, n, c, s, reason = ENTRY
    reduced = expr("sub64", n, const(1))
    ordered = {"f38": [expr("and64", w, const(0xffffffff), bits=32), reduced, c],
               "f11": [a, w, reduced, c, s], "f12": [a, w, n, c, s]}
    sequences = [[], [], ["f12"], ["f38"], ["f38", "f11"], [], ["f12"]]
    for i, path in enumerate(paths):
        need([x["callee"] for x in path["calls"]] == sequences[i], "exact call sequence")
        need(path["kind"] == "ret" and path["source_and_machine_equal_under_explicit_normal_callee_contracts"] is True
             and path["source_value"] == path["machine_result_qword"] and path["normal_return_output_bytes"] == 8
             and path["original_RBP_RSP_and_return_address_restored"] is True, "complete caller normal return")
        for condition in path["condition"]:
            validate_expression(condition, ENTRY_DOMAIN)
        validate_expression(path["source_value"], ENTRY_DOMAIN)

        for call in path["calls"]:
            name = call["callee"]
            need(call["args"] == ordered[name] and CALL_SIGNATURES[call["site"]][0] == name,
                 "entry-substituted ordered arguments")
            result = call["result"]
            validate_expression(result, ENTRY_DOMAIN)
            need(result["k"] == "normal_call_result" and result["a"] == call["args"]
                 and result["site"] == call["site"] and result["callee"] == name, "same invocation witness")
        if i in (0, 1, 3, 5):
            need(path["source_value"] == const(65), "caller invalid full result")
        else:
            need(path["source_value"] == path["calls"][-1]["result"], "caller returns same callee witness")
    return paths

def check_f11_cases(full, pre):
    need(full["status"] == "SAVED_CONDITIONAL_F11_COMPOSITION_JOIN_PASS"
         and full["unchanged_original_eleven_preconditions"] == pre["preconditions"]
         and len(pre["preconditions"]) == 11, "fixed f11 complete relation and unchanged premises")
    original = pre["entry_relation"]["entry_to_terminal_paths"]
    invalid = [x for x in original if x["kind"] == "ret"]
    event = only(original, lambda x: x["kind"] == "atomic_boundary", "one f11 pre-event path")
    relation = full["normal_return_composition"]
    need(len(invalid) == len(relation["invalid_65_paths"]) == 2, "two f11 invalid cases")
    cases = []
    for old, record in zip(invalid, relation["invalid_65_paths"]):
        need(old["source_value"] == old["machine_result_qword"] == const(65)
             and old["original_RBP_RSP_and_return_address_restored"] is True
             and old["atomic_operations"] == old["fence_operations"] == 0, "f11 invalid original return")
        need(record["route"] == old["route"] and record["entry_condition"] == old["condition"]
             and record["normal_return"] == 65 and record["original_saved_path_identity"] == data_identity(old)
             and record["atomic_events"] == record["source_fences"] == 0, "whole f11 invalid binding")
        cases.append({"conditions": old["condition"], "source_route": old["route"], "result": 65,
                      "atomic_event": None, "normal_fences": [], "original_case": data_identity(record)})
    boundary = full["entry_to_preinstruction"]["entry_boundary"]
    need(boundary["condition_identity"] == data_identity(event["condition"])
         and boundary["source_arguments"] == event["source_arguments"]
         and boundary["offset"] == event["offset"] == 19811
         and event["atomic_operations_transferred"] == 0 and event["target_memory_accessed"] is False,
         "same complete f11 event condition and operands")
    need(full["entry_to_preinstruction"]["complete_activation"]["covered_span"] == [-1712, 16],
         "f11 activation includes incoming return")

    tails = relation["normal_event_tail_paths"]
    need(len(tails) == 2 and relation["ordinary_return_set_under_all_stated_normal_and_noninterference_premises"] == [0, 65, 66]
         and relation["no_event_q_is_equated_to_function_entry_memory_or_before_argument"] is True,
         "f11 full event domain and conditional return set")
    for record, spec in zip(tails, (("q == e", 0, 19921, [19879]), ("q != e", 66, 20001, []))):
        partition, value, ret, fences = spec
        need((record["partition"], record["normal_return"], record["normal_RET"], record["normal_fences_required"])
             == (partition, value, ret, fences), "f11 complementary normal tail")
        need(record["output_write"]["bytes"] == 8
             and record["output_write"]["value"] == ["constant", 64, value]
             and record["output_write"]["pointer"] == ["symbolic_pointer", "saved_output"],
             "f11 complete result output")
        need(record["restored_controls"] == {"caller_BP": ["variable64", "saved_caller_BP"],
             "post_RET_RSP": ["frame_address", "P", 16], "ret_offset": ret,
             "return_pc": ["variable64", "saved_return_PC"]}, "f11 normal epilogue")
        cases.append({"conditions": event["condition"], "source_route": event["route"],
                      "result": value, "atomic_event": {"operands": event["source_arguments"],
                      "partition": partition, "instruction": 19811}, "normal_fences": fences,
                      "original_case": data_identity(record)})
    need(len(cases) == 4, "complete four f11 cases")
    return cases

def check_f12_cases(full, pre):
    need(full["status"] == "SAVED_CONDITIONAL_F12_COMPOSITION_JOIN_PASS",
         "fixed complete f12 conditional result")
    need(full["unchanged_original_preproof_preconditions_and_scope_sentences"] == pre["preconditions"]
         and len(pre["preconditions"]) == 11, "f12 original premises retained")
    paths = pre["entry_relation"]["entry_to_terminal_paths"]
    invalid = [p for p in paths if p["kind"] == "ret"]
    events = [p for p in paths if p["kind"] == "atomic_boundary"]
    relation = full["conditional_entry_to_normal_return_composition"]
    need(len(invalid) == len(relation["five_invalid_routes"]) == 5 and len(events) == 2,
         "five invalid and two f12 pre-event paths")
    need(relation["normal_result_set_under_all_premises"] == [0, 65, 66]
         and relation["all_result_statements_include_normal_result_store_LEAVE_RET"] is True,
         "complete f12 conditional normal returns")
    cases = []
    for old, record in zip(invalid, relation["five_invalid_routes"]):
        need(old["source_value"] == old["machine_result_qword"] == const(65)
             and old["original_RBP_RSP_and_return_address_restored"] is True,
             "f12 original invalid full result and controls")
        need(record["condition"] == old["condition"] and record["route"] == old["route"]
             and record["result_qword"] == const(65) and record["atomic_events"] == record["source_fences"] == 0
             and record["controls_restored_under_original_premises"] is True, "entire f12 invalid case")
        cases.append({"conditions": old["condition"], "source_route": old["route"], "result": 65,
                      "atomic_event": None, "normal_fences": [], "original_case": data_identity(record)})

    tail_cases = relation["two_event_routes_with_two_tail_cases_each"]
    need(len(tail_cases) == 4, "all four f12 event partitions")
    used = set()
    for record in tail_cases:
        old = only(events, lambda p: p["route"] == record["source_blocks_before_event"]
                   and p["condition"] == record["complete_pre_event_condition"]
                   and p["source_arguments"] == record["pre_event_source_arguments"], "entire f12 pre-event join")
        need(old["offset"] == 24882 and old["atomic_operations_transferred"] == 0
             and old["target_memory_accessed"] is False, "f12 normal primitive remains a separate assumption")
        partition = record["event_partition"]
        need(partition in ("q == e", "q != e"), "exhaustive equality partition")
        value, fences, ret = (0, [24950], 24992) if partition == "q == e" else (66, [], 25072)
        tail = record["normal_tail"]
        need(record["conditional_normal_source_and_result_qword"] == value
             and record["expected_private_qword"]["value"] == old["source_arguments"][1]
             and record["requires_all_inherited_and_continuation_premises"] is True
             and record["no_output_or_return_claim_if_event_fence_or_epilogue_faults"] is True
             and record["no_shared_cell_value_at_return_claim"] is True,
             "f12 full event result retains its premises")
        need(tail["return_qword"] == value and tail["normal_RET"] == ret
             and tail["requires_normal_fences"] == fences and tail["partition"] == partition
             and tail["output"]["bytes"] == 8 and tail["output"]["value"] == ["constant", 64, value],
             "f12 complete output and retained success fence")
        need(tail["returned"] == {"caller_BP": ["variable64", "saved_caller_BP"],
             "post_RET_RSP": ["frame_address", "P", 16], "ret_offset": ret,
             "return_pc": ["variable64", "saved_return_PC"]}, "f12 complete normal control return")
        key = (tuple(old["route"]), partition)
        need(key not in used, "unique f12 path and equality class")
        used.add(key)
        cases.append({"conditions": old["condition"], "source_route": old["route"],
                      "result": value, "atomic_event": {"operands": old["source_arguments"],
                      "partition": partition, "instruction": 24882}, "normal_fences": fences,
                      "original_case": data_identity(record)})
    need(used == {(tuple(p["route"]), partition) for p in events for partition in ("q == e", "q != e")}
         and len(cases) == 9, "all nine f12 normal cases")
    return cases

def bytes_identity(raw):
    need(type(raw) is bytes, "complete bytes input")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def full_raw_index(rows, start, end, expected_count, object_bytes):
    need(type(rows) is list and len(rows) == expected_count, "complete raw row count")
    out = {}
    cursor = start
    for row in rows:
        at, size = row["text_offset"], row["size"]
        need(type(at) is int and type(size) is int and at == cursor and 1 <= size <= 15
             and row["next_offset"] == at + size and at not in out, "complete raw partition")
        need(bytes.fromhex(row["raw_hex"]) == object_bytes[64 + at:64 + at + size],
             "whole saved instruction equals fixed object")
        out[at] = row
        cursor += size
    need(cursor == end, "complete function interval")
    return out

def memory_destinations(row):
    return [x for x in row["operands"] if x["kind"] == "memory" and "write" in x["access"]]

def check_f11_footprint(full, raw_index):
    footprint = full["ordinary_write_footprint"]
    expected = {a for a, row in raw_index.items() if a != 19811 and
                (row["mnemonic"] == "push" or memory_destinations(row))}
    need(len(expected) == 85 and footprint["ordinary_raw_write_sites"] == sorted(expected),
         "complete f11 ordinary destination inventory")
    records = footprint["all_saved_path_write_records"]
    need(len(records) == 177 and {r["instruction"] for r in records} == expected,
         "complete saved f11 writes cover exactly the raw sites")
    for record in records:
        at = record["instruction"]
        row = raw_index[at]
        dest = memory_destinations(row)
        span = interval(record["half_open"])
        need(span[1] - span[0] == 8 and record["raw_hex"] == row["raw_hex"],
             "complete f11 write width and bytes")
        if record["abstract_region"] == "frame":
            need(-1712 <= span[0] and span[1] <= 8 and span[0] % 8 == 0, "f11 private write range")
            if at == 18083:
                need(row["raw_hex"] == "55" and span == [0, 8] and dest == [], "f11 saved BP")
            else:
                need(row["mnemonic"] == "mov" and len(dest) == 1 and span[0] < 0
                     and dest[0]["base"] == "rbp" and dest[0]["index"] is None
                     and dest[0]["displacement"] == span[0] and dest[0]["width"] == 64,
                     "f11 exact private qword destination")
        else:
            need(record["abstract_region"] == "output" and span == [0, 8]
                 and at in (19913, 19953, 19993) and len(dest) == 1
                 and dest[0]["base"] == "rdx" and dest[0]["index"] is None
                 and dest[0]["displacement"] == 0 and dest[0]["width"] == 64,
                 "f11 only declared output")
    need(footprint["incoming_RET_qword_is_never_written_by_ordinary_code"] is True
         and footprint["no_additional_ordinary_memory_write_site_in_the_fixed_decoded_function"] is True,
         "f11 incoming control preserved by ordinary writes")
    need(footprint["unique_shared_write"]["instruction"] == 19811
         and footprint["unique_shared_write"]["bytes"] == 8
         and footprint["unique_shared_write"]["executed_or_physically_validated_here"] is False,
         "f11 shared write remains separate normal primitive")
    return {"ordinary_private_overapproximation": [-1712, 8], "complete_activation": [-1712, 16],
            "declared_output": [0, 8], "raw_write_sites": sorted(expected),
            "saved_write_records": len(records), "nested_calls": [],
            "ordinary_incoming_RET_writes": 0, "shared_event_instruction": 19811}

def check_nested_helper(pre, helper):
    h = helper["combined_may_write_footprint"]
    need(helper["complete_activation_memory"]["f38_and_nested_f39"]["covered_span"] == [-2192, 16]
         and helper["complete_activation_memory"]["standalone_f39"]["covered_span"] == [-800, 16],
         "complete transitive helper control span")
    expected = {"parent_locals": [-1376, 0], "parent_saved_BP": [0, 8],
                "nested_CALL_return": [-1384, -1376], "nested_saved_parent_BP": [-1392, -1384],
                "nested_f39_locals": [-2192, -1392], "nested_result": [-864, -856]}
    need(all(h[k] == v for k, v in expected.items())
         and h["external_result"] == {"region": "output", "offset": 0, "bytes": 8},
         "complete adopted helper write footprint")
    contract = pre["callee_contract"]
    need(contract["prior_helper_result"] == "3936f807a7b4217057fb47cd8006eef3a29215f6"
         and contract["prior_helper_preconditions"] == helper["preconditions"]
         and len(helper["preconditions"]) == 9
         and contract["call_offset"] == 23659 and contract["selector_entry"] == 70373
         and contract["normal_return_continuation"] == 23664
         and contract["result_bits"] == 64
         and contract["selector_result_interval_not_strengthened"] == ["0", "18446744073709551615"],
         "same complete full-u64 helper theorem and all premises")
    fp = contract["footprint"]
    mapped = {"complete_helper_activation": [-4432, -2224], "CALL_return_slot": [-2232, -2224],
              "saved_caller_BP": [-2240, -2232], "f38_locals": [-3616, -2240],
              "nested_f39_CALL_return": [-3624, -3616], "nested_f39_saved_BP": [-3632, -3624],
              "nested_f39_locals": [-4432, -3632], "result_cell": [-1712, -1704],
              "complete_caller_and_child_activation": [-4432, 16],
              "only_parent_cell_written_by_helper": [-1712, -1704]}
    need(all(fp[k] == v for k, v in mapped.items())
         and fp["argument_cells"] == [[-2224, -2216], [-2208, -2200], [-2192, -2184]],
         "all nested helper cells translated into f12")
    need(translated([-2192, 16], -2240) == fp["complete_helper_activation"],
         "nested activation arithmetic")
    return fp

def check_f12_footprint(pre, tail, raw_index, helper):
    nested = check_nested_helper(pre, helper)
    need(pre["complete_activation_memory"]["covered_span"] == [-4432, 16],
         "full f12 transitive activation")
    traces = [("pre", "prologue", 0, pre["entry"]["trace"])]
    for block in pre["blocks"]:
        traces.extend(("pre", block["name"], i, p["trace"]) for i, p in enumerate(block["machine_paths"]))
    traces.extend(("tail", p["source_block"], i, p["trace"])
                  for i, p in enumerate(tail["conditional_relation"]["routes"]))
    covered, sites, records, calls = set(), set(), [], []
    for phase, block, number, steps in traces:
        for step in steps:
            at = step["offset"]
            need(at in raw_index, "f12 trace lies in fixed function")
            row = raw_index[at]
            covered.add(at)
            need(step["end"] == row["next_offset"] if phase == "pre" else step["raw_hex"] == row["raw_hex"],
                 "f12 complete trace/raw instruction binding")
            if at == 24882:
                need(phase == "pre" and step["memory_writes"] == []
                     and step["atomic_preinstruction_boundary"]["target_memory_read_or_written"] is False,
                     "f12 shared event not transferred by prefix")
                continue

            dest = memory_destinations(row)
            if at == 23659:
                encoded = bytes.fromhex(row["raw_hex"])
                need(phase == "pre" and row["mnemonic"] == "call" and len(encoded) == 5
                     and encoded[0] == 0xe8 and at + 5 + int.from_bytes(encoded[1:], "little", signed=True) == 70373,
                     "exact nested relative CALL")
                contract = step["callee_contract"]
                need(contract["complete_transitive_footprint"] == nested
                     and contract["normal_return_RBP"] == ptr("frame")
                     and contract["normal_return_RSP"] == ptr("frame", -2224)
                     and contract["result_interval_assumed"] == ["0", "18446744073709551615"],
                     "nested helper normal footprint and stack")
                writes = step["memory_writes"]
                need(len(writes) == 2 and writes[0] == {
                    "address": ptr("frame", -1712), "width": 64, "value": contract["result_value"],
                    "through_callee_contract": True}
                    and writes[1] == {"address": ptr("frame", -2232), "width": 64,
                                      "value": ptr("code", 23664), "through_CALL_instruction": True},
                     "nested helper result and CALL return writes")
                need(contract["result_value"] == expr("call_f38", *contract["argument_values"]),
                     "nested full-u64 helper result")
                calls.append({"path": number, "block": block, "site": at,
                              "complete_footprint": nested, "whole_saved_step": data_identity(step)})
                continue
            need(row["mnemonic"] not in ("call", "cmpxchg"), "no other hidden call or atomic write")
            count = 1 if row["mnemonic"] == "push" else len(dest)
            need(len(step["memory_writes"]) == count, "every raw f12 ordinary destination represented")
            if row["mnemonic"] == "push":
                need(at == 22013 and row["raw_hex"] == "55" and dest == [], "only entry implicit push")
            else:
                need(len(dest) <= 1 and all(d["width"] == 64 and d["access"] == "write" for d in dest),
                     "only full ordinary qword destinations")
                if dest:
                    need(row["mnemonic"] == "mov", "ordinary write opcode")
            for write in step["memory_writes"]:
                if phase == "pre":
                    need(write["width"] == 64 and write["address"]["k"] == "ptr", "whole prewrite qword")
                    region, low = write["address"]["region"], write["address"]["offset"]
                else:
                    need(write["bytes"] == 8, "whole tail write")
                    region = {"private_activation": "frame", "external_result": "output"}.get(write["region"])
                    low = write["offset"] if region == "frame" else 0
                need(type(low) is int and low % 8 == 0, "full nonpartial qword")
                if region == "frame":
                    need(-2224 <= low and low + 8 <= 8, "f12 own ordinary frame")
                    if at == 22013:
                        need(low == 0 and write["value"] == ptr("caller_bp"), "f12 saves caller BP")
                    else:
                        need(low < 0 and len(dest) == 1 and dest[0]["base"] == "rbp"
                             and dest[0]["index"] is None and dest[0]["displacement"] == low,
                             "exact f12 ordinary frame address")
                else:
                    need(region == "output" and low == 0 and len(dest) == 1
                         and dest[0]["base"] == "rdx" and dest[0]["index"] is None
                         and dest[0]["displacement"] == 0 and at in (24984, 25024, 25064),
                         "only designated f12 output")
                    if phase == "tail":
                        need(write["pointer"] == ["symbolic_pointer", "saved_output"]
                             and write["physical_nonaliasing_is_explicit_premise"] is True,
                             "f12 output pointer preservation remains conditional")
                sites.add(at)
                records.append({"phase": phase, "block": block, "path": number,
                                "instruction": at, "region": region, "span": [low, low + 8]})

    expected = {at for at, row in raw_index.items() if at not in (23659, 24882)
                and (row["mnemonic"] == "push" or memory_destinations(row))}
    need(covered == set(raw_index) and sites == expected and len(calls) == 2,
         "all505 raw rows, all ordinary writes and both saved helper paths")
    need({at for at, row in raw_index.items() if row["mnemonic"] == "call"} == {23659}
         and {at for at, row in raw_index.items() if row["mnemonic"] == "cmpxchg"} == {24882},
         "complete nested-call and shared-event inventory")
    return {"ordinary_private_overapproximation": [-4432, 8], "complete_activation": [-4432, 16],
            "own_frame_writes": [-2224, 8], "nested_helper_activation": [-4432, -2224],
            "declared_output": [0, 8], "raw_write_sites": sorted(sites),
            "saved_ordinary_write_records": records, "nested_call_paths": calls,
            "ordinary_incoming_RET_writes": 0, "shared_event_instruction": 24882}

def parent_frame_derivation(name, footprint):
    whole = CHILD_SPANS[name]
    need(footprint["complete_activation"] == whole and footprint["ordinary_incoming_RET_writes"] == 0,
         "complete callee control scope and writes")
    child = translated(whole, CHILD_BP)
    private = translated(footprint["ordinary_private_overapproximation"], CHILD_BP)
    need(disjoint(child, PARENT) and disjoint(private, PARENT)
         and translated([8, 16], CHILD_BP) == [-1816, -1808]
         and translated([0, 8], CHILD_BP) == [-1824, -1816],
         "entire child including read-only incoming return below live parent")
    need(RESULT[0] >= PARENT[0] and RESULT[1] <= 0
         and disjoint(RESULT, [-8, 0]) and disjoint(RESULT, [0, 8]) and disjoint(RESULT, [8, 16]),
         "result exception does not touch parent output pointer or controls")
    return {"callee": name, "callee_RBP_relative_to_f10": CHILD_BP,
            "translated_complete_child": child, "translated_private_may_writes": private,
            "complete_live_parent": PARENT, "only_ordinary_parent_write": RESULT,
            "parent_saved_output_pointer": [-8, 0], "parent_saved_BP": [0, 8],
            "parent_incoming_return": [8, 16],
            "environmental_requirements": [
                "Physical child/private isolation matches the declared regions; distinct virtual ranges alone are insufficient.",
                "The shared target is disjoint from the entire parent, every child control/private cell, enclosing payloads/output and code.",
                "All admitted accesses, primitive, optional fence and normal epilogues complete with required mapping, permissions and lifetime.",
                "No asynchronous, concurrent or reentrant mutation of private ownership and code interferes."
            ],
            "behavioral_derivation": [
                "All ordinary destinations are covered by fixed raw rows and saved relations, including any nested helper footprint.",
                "Each allowed private write translates below the complete parent; the declared result is the sole ordinary exception.",
                "The separately paired shared write cannot touch protected regions under the explicit physical premise.",
                "The bound callee normal-return relation restores caller RBP/RSP and consumes the exact continuation."
            ],
            "physical_requirements_proved_by_numeric_intervals": False,
            "old_caller_black_box_preservation_assumed_as_its_own_proof": False}

def compose_saved_relations(saved, object_bytes, source_bytes):
    """Join complete already-reviewed saved relations, never execute their methods."""
    need(set(saved) == {"f10", "f11", "f11_pre", "f11_raw", "f12", "f12_pre",
                        "f12_prefix", "f12_suffix", "f12_tail", "helper"},
         "exact complete saved-data role set")
    need(bytes_identity(object_bytes) == {"bytes": 73120,
         "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
         "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"}, "whole fixed object")
    need(bytes_identity(source_bytes) == {"bytes": 85613,
         "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
         "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"}, "whole fixed HIA source")
    parameters = {"f10": ENTRY_NAMES,
                  "f11": ("slot", "before", "count", "depart", "chosen"),
                  "f12": ("slot", "before", "count", "current", "selected")}
    for name, start, size, report in (("f10", 30968, 2168, saved["f10"]),
            ("f11", 22640, 2657, saved["f11_pre"]), ("f12", 27355, 3613, saved["f12_pre"])):
        names = parameters[name]
        header = "fn " + name + "(" + ",".join(x + ":u64" for x in names) + ") -> (u64)"
        need(source_bytes[start:start+size].decode("ascii").startswith(header),
             "complete pinned source declaration " + name)
        need(report["source_function"]["parameters"] == [{"name": x, "type": "u64"} for x in names],
             "exact source parameter order " + name)
    paths = check_caller(saved["f10"])
    cases = {"f11": check_f11_cases(saved["f11"], saved["f11_pre"]),
             "f12": check_f12_cases(saved["f12"], saved["f12_pre"])}
    raw11 = full_raw_index(saved["f11_raw"]["instructions"], 18083, 20002, 334, object_bytes)
    rows12 = [r for r in saved["f12_prefix"]["instructions"] if 22013 <= r["text_offset"] < 23664]
    rows12 += [r for r in saved["f12_suffix"]["instructions"] if 23664 <= r["text_offset"] < 25073]
    raw12 = full_raw_index(rows12, 22013, 25073, 505, object_bytes)
    footprints = {"f11": check_f11_footprint(saved["f11"], raw11),
                  "f12": check_f12_footprint(saved["f12_pre"], saved["f12_tail"], raw12, saved["helper"])}
    frames = {name: parent_frame_derivation(name, footprint) for name, footprint in footprints.items()}
    need(saved["helper"]["status"] == "CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"
         and len(saved["helper"]["preconditions"]) == 9, "complete conditional helper theorem")
    expanded = []

    for number, path in enumerate(paths):
        helper_bindings = []
        for call in path["calls"]:
            if call["callee"] == "f38":
                value = expr("call_f38", *call["args"])
                validate_expression(value, ENTRY_DOMAIN)
                helper_bindings.append({"event_witness": call["result"], "full_source_value": value,
                    "relation": "equal complete u64 values under all nine original helper premises",
                    "result_narrowed_to_low32": False})
        effectful = [c for c in path["calls"] if c["callee"] in cases]
        need(len(effectful) <= 1, "at most one effectful call on each whole caller route")
        common = {"caller_route_number": number, "caller_route": path["route"],
                  "caller_conditions": path["condition"], "helper_bindings": helper_bindings,
                  "original_caller_path": data_identity(path),
                  "caller_normal_output_bytes": 8,
                  "caller_original_BP_RSP_and_return_restored": True}
        if not effectful:
            need(path["source_value"] == const(65), "all non-effectful caller routes return65")
            expanded.append({**common, "callee": None, "callee_conditions": [],
                "normal_result_qword": 65, "atomic_event": None, "normal_fences": [],
                "full_result_relation": {"left": path["source_value"], "right": const(65)},
                "callee_parent_preservation_used": False})
            continue
        call = effectful[0]
        name = call["callee"]
        bindings = dict(zip((name + ".entry." + x for x in parameters[name]), call["args"]))
        need(len(bindings) == 5, "complete callee entry binding")
        for case in cases[name]:
            conditions = substituted_conditions(case["conditions"], bindings, ENTRY_DOMAIN)
            event = None
            if case["atomic_event"] is not None:
                a, e, d = [substitute_expression(x, bindings, ENTRY_DOMAIN)
                           for x in case["atomic_event"]["operands"]]
                qname = "f10.event." + str(call["site"]) + ".q"
                q = var(qname)
                equality = expr("eq", q, e, bits=1)
                partition = case["atomic_event"]["partition"]
                event_condition = equality if partition == "q == e" else expr("not", equality, bits=1)
                validate_expression(event_condition, ENTRY_DOMAIN | {qname})
                event = {"callee_instruction": case["atomic_event"]["instruction"],
                    "caller_site": call["site"], "activation_scope": call["result"]["activation"],
                    "matched_event_scope": call["result"]["event"], "event_q": q,
                    "event_q_domain": ["0", "18446744073709551615"],
                    "full_substituted_operands_A_E_D": [a, e, d], "condition": event_condition,
                    "partition": partition, "normal_shared_write": d if partition == "q == e" else q,
                    "normal_RAX": q, "failed_comparison_still_requires_write_permission": True,
                    "q_equated_to_before_or_entry_shared_value": False,
                    "shared_value_at_function_return_claimed": False}

            expanded.append({**common, "callee": name, "callee_site": call["site"],
                "ordered_entry_bindings": bindings, "callee_conditions": conditions,
                "callee_source_route": case["source_route"], "normal_result_qword": case["result"],
                "atomic_event": event, "normal_fences": case["normal_fences"],
                "full_result_relation": {"left": call["result"], "right": const(case["result"])},
                "whole_callee_case": case["original_case"], "parent_derivation": frames[name],
                "callee_parent_preservation_used": "derived conditionally from complete ordinary writes and normal return"})
    need(len(expanded) == 26 and [sum(x["caller_route_number"] == i for x in expanded) for i in range(7)]
         == [1, 1, 9, 1, 4, 1, 9], "all26 unreduced conjunctions from all seven caller paths")
    need({x["normal_result_qword"] for x in expanded} == {0, 65, 66},
         "normal-return set follows complete callee relations")
    caller_premises = saved["f10"]["preconditions"]
    need("explicit unproved compositional premise" in caller_premises[8]
         and "preserves every byte of the live parent" in caller_premises[8],
         "identify the original behavioral call premise to discharge")
    return {"schema": "heptakernel.f10-full-callee-saved-composition.v1",
        "status": "SAVED_CONDITIONAL_F10_CALLEE_COMPOSITION_JOIN_PASS",
        "new_pure_saved_data_join": True,
        "input_relation_identities": {name: data_identity(value) for name, value in saved.items()},
        "whole_object": bytes_identity(object_bytes), "whole_HIA_source": bytes_identity(source_bytes),
        "caller_paths": 7, "unreduced_conjunctions": 26, "cases": expanded,
        "all_conjunctions_asserted_feasible": False,
        "no_SMT_or_bounded_sampling_or_instruction_execution": True,
        "normal_result_set_under_all_stated_premises": [0, 65, 66],
        "ordinary_write_footprints": footprints, "enclosing_parent_derivations": frames,
        "retained_original_caller_premises_as_historical_evidence": caller_premises,
        "active_caller_environmental_premises": [
            {"original_index": i, "text": value} for i, value in enumerate(caller_premises) if i not in (8, 11, 12)],
        "discharged_behavioral_premise_index": 8,
        "discharged_behavioral_premise_used_as_antecedent": False,
        "indirect_original_scope_premise_used_as_antecedent": False,
        "original_caller_return_conclusion_used_as_antecedent": False,
        "historical_scope_sentence": {"original_index": 11, "text": caller_premises[11]},
        "historical_return_conclusion": {"original_index": 12, "text": caller_premises[12]},
        "explicit_normal_completion_scope": [
            "Every reached instruction, admitted memory access, primitive, optional fence and callee epilogue completes normally.",
            "Physical region isolation and private-state noninterference hold as separately enumerated premises.",
            "Callee behavioral frame preservation follows the complete saved ordinary-write inventory, normal return relation and those environmental premises; it is not a further normal-event assumption.",
            "Fault, trap, nonreturn and asynchronous interference cases remain outside this conditional composition."
        ],
        "derived_complete_caller_return": {
            "normal_output_bytes": 8, "original_BP_and_incoming_return_restored": True,
            "post_return_SP_advance_from_incoming_SP": 8,
            "basis": "Original complete caller relation with its behavioral call premise discharged by the complete callee write and normal-return relations.",
            "old_return_sentence_assumed_as_its_own_derivation": False
        },
        "callee_preconditions": {"f11": saved["f11_pre"]["preconditions"],
                                "f12": saved["f12_pre"]["preconditions"],
                                "f38_f39": saved["helper"]["preconditions"]},
        "separate_normal_event_and_physical_requirements": [
            "The fixed written normal CMPXCHG relation applies to each paired full-u64 event.",
            "Every required success fence and every result store/normal epilogue completes normally.",
            "The shared target and child private state are physically isolated from the full parent and enclosing protected regions.",
            "Private code, ownership, arguments and controls satisfy all inherited noninterference premises."
        ],
        "conditionality": {"callee_totality_or_fault_freedom": False, "physical_mapping_or_alias_isolation": False,
            "hardware_atomic_or_fence_effect": False, "interrupt_or_SMP_authority": False,
            "unconditional_f10_or_kernel_correctness": False},
        "whole_system_gates_closed": 0}
