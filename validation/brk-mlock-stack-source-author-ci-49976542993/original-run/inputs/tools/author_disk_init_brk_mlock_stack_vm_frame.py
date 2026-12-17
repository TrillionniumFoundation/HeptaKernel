#!/usr/bin/env python3
"""Author one inactive, source-level stack decomposition; never run HIA."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import re
from pathlib import Path

TARGET = "native_disk_init_brk_mlock_syscall"
SOURCE = "src/disk_init_brk_mlock_stack_vm_frame.hepta"
ABI = "compatibility/disk-init-brk-mlock-stack-vm-frame-abi.json"
PROOF = "compatibility/disk-init-brk-mlock-stack-vm-frame-source-proof.json"
DOC = "docs/disk-init-brk-mlock-stack-vm-frame.md"
CATALOG = "compatibility/disk-init-brk-mlock-stack-inputs.json"
EXPECTED_SOURCE_SHA = "38a985e2841d73af703f12cdc847f481e25042b7494a3707688152cb7e98ab5d"
INPUTS = json.loads(r'''{"schema":"heptakernel.brk-mlock-stack-source-inputs.v1","base_commit":"0a843ae0bf08aa47562b4ece76d3741806ca1514","entries":[{"path":"src/disk_init_brk_mlock_vm_frame.hepta","bytes":312118,"sha256":"d0da3055c4dd5fe99047a441e5454d1205114ecdb919ee10a4897b00cd3639ba","git_blob":"7d84d40df49ba7067f5f4db8f2bf6dc773c30376"},{"path":"tools/author_disk_init_brk_mlock_vm_frame.py","bytes":42265,"sha256":"f39c6f2977a997265812c67dccdd7ffb9ac31ae93992377a03023dd8bda96170","git_blob":"b3c89b8da4515840d2603845d08db97ca0072823"},{"path":"compatibility/disk-init-brk-mlock-vm-frame-abi.json","bytes":45861,"sha256":"28b8acf5be1b3c1be599657b64b57762667494b25cdda0499049bd3d946786ac","git_blob":"95e3df228c173790c1e42152a70cbd73fe48efd3"},{"path":"compatibility/disk-init-brk-mlock-vm-frame-source-proof.json","bytes":84134,"sha256":"23b664248438345e254f0a72dd68c255441492e9f1244648ea342411ce4a93c4","git_blob":"e3cf5da02e844a620de612907e2fb99759e229c3"},{"path":"validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py","bytes":86483,"sha256":"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0","git_blob":"5a509c2592420c6fcb869be2dc41da2e1630a419","original_source":{"repository":"TrillionniumFoundation/Hepta","commit":"f33d8da316de8fdf27b504371f1a5310997ff548","path":"tools/generate_hia_selfhost.py"}},{"path":"tools/hia_link_disjoint_overlay.py","bytes":9775,"sha256":"9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4","git_blob":"53524b17d126dce551c69d81f4610210a2629d6a"},{"path":"tools/hia_vm_views_overlay.py","bytes":9417,"sha256":"8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f","git_blob":"2e070db2beb39ae3cb7757adc8e79e5ca92041ad"},{"path":"tools/vm_views_contract.py","bytes":7283,"sha256":"08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509","git_blob":"30323355710870075cb8793e573262cd9f5afaf1"},{"path":"compatibility/hia-vm-views-toolchain-lock.json","bytes":63954,"sha256":"485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8","git_blob":"765e65820585c25c1eb308ffc884d109d7d09671"},{"path":"validation/brk-mlock-component-stack-8180/original-stack-report.json","bytes":1827027,"sha256":"09cc73ecf490100e9c17a053f54128b03c2bd8dd09a8c411fbd668aa940ce546","git_blob":"3910fb0d304314ce1be14ae6a7492ad0ea32de63"},{"path":"tools/check_disk_init_brk_mlock_component_stack.py","bytes":37085,"sha256":"1704443ffbdef1ad73e99eedeb6f7fb74810951c11f4889c86643478ffb6ccb3","git_blob":"77f8f4b7359234c94e7aad50018cbb72c123d889"}]}''')
EXTRACT = (
    "mw_cfg_start", "mw_cfg_transport", "bm_cfg_start",
    "bm_cfg_configuration", "bm_cfg_state", "bm_cfg_table",
    "bm_cfg_phase", "bm_cfg_number", "bm_cfg_plan", "bm_cfg_byte_done",
    "bm_cfg_epoch", "bm_cfg_prepare", "bm_cfg_proposal", "bm_cfg_count",
    "bm_cfg_packet", "bm_cfg_publish", "bm_cfg_commit",
    "bm_cfg_internal", "bm_cfg_nomem", "bm_cfg_overflow",
    "bm_growth_select", "bm_mlock_refused",
)

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

def pairs(text):
    answer = []
    for value in text.split(",") if text else []:
        fields = value.split(":")
        need(len(fields) == 2 and all(re.fullmatch(r"[A-Za-z_]\w*", x) for x in fields), "typed pair")
        answer.append({"name": fields[0], "type": fields[1]})
    return answer

def functions(source):
    matches = list(re.finditer(r"^fn (\w+)\([^\n]*\n.*?^end\n", source, re.M | re.S))
    need(matches and matches[-1].end() == len(source), "complete function suffix")
    need(all(a.end() == b.start() for a, b in zip(matches, matches[1:])), "adjacent functions")
    answer = {m.group(1): m.group(0) for m in matches}
    need(len(answer) == len(matches), "unique function names")
    return answer

def parse_term(line):
    match = re.fullmatch(r"  ret\((\w+)\)", line)
    if match:
        return {"kind": "ret", "value": match.group(1), "edges": []}
    match = re.fullmatch(r"  jump (\w+)\(([^)]*)\)", line)
    if match:
        return {"kind": "jump", "edges": [{"name": match.group(1),
                "args": match.group(2).split(",") if match.group(2) else []}]}
    match = re.fullmatch(r"  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)", line)
    need(match is not None, "terminator")
    return {"kind": "branch", "condition": match.group(1), "edges": [
        {"name": match.group(2), "args": match.group(3).split(",") if match.group(3) else []},
        {"name": match.group(4), "args": match.group(5).split(",") if match.group(5) else []}]}

def term_text(term):
    if term["kind"] == "ret":
        return "  ret(" + term["value"] + ")"
    edges = [x["name"] + "(" + ",".join(x["args"]) + ")" for x in term["edges"]]
    return "  jump " + edges[0] if term["kind"] == "jump" else "  branch " + term["condition"] + " " + " ".join(edges)

def blocks(function):
    header, rest = function.split("\n", 1)
    need(rest.endswith("end\n"), "function ending")
    rest = rest[:-4]
    positions = [m.start() for m in re.finditer(r"^block ", rest, re.M)]
    need(positions and positions[0] == 0, "block prefix")
    rows = []
    for index, at in enumerate(positions):
        text = rest[at:positions[index + 1] if index + 1 < len(positions) else len(rest)]
        lines = text.rstrip("\n").split("\n")
        match = re.fullmatch(r"block (\w+)\(([^)]*)\)", lines[0])
        need(match is not None, "block header")
        rows.append({"name": match.group(1), "params": pairs(match.group(2)),
                     "body": lines[1:-1], "term": parse_term(lines[-1])})
    need(len({x["name"] for x in rows}) == len(rows), "unique blocks")
    return header, rows

def body_defs(body):
    answer = []
    for line in body:
        match = re.match(r"  (\w+):(\w+) = ", line)
        if match:
            answer.append({"name": match.group(1), "type": match.group(2)})
    return answer

def signatures(source):
    answer = {}
    for line in source.splitlines():
        match = re.match(r"^(fn|import) (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)", line)
        if match:
            params = [x["type"] for x in pairs(match.group(3))] if match.group(1) == "fn" else (match.group(3).split(",") if match.group(3) else [])
            answer[match.group(2)] = {"params": params, "result": match.group(4),
                                    "effects": match.group(5).split(",") if match.group(5) else []}
    return answer

def identifiers(text, names):
    return [x for x in re.findall(r"\b[A-Za-z_]\w*\b", text) if x in names]

def render_function(header, rows):
    answer = header + "\n"
    for row in rows:
        answer += "block " + row["name"] + "(" + ",".join(x["name"] + ":" + x["type"] for x in row["params"]) + ")\n"
        answer += "\n".join(row["body"]) + ("\n" if row["body"] else "")
        answer += term_text(row["term"]) + "\n"
    return answer + "end\n"

def infer_effects(body, sigs):
    effects = set()
    for line in body:
        match = re.search(r" = ([a-z][a-z0-9_.]*)\(([^)]*)\)(?: (\{.*\}))?$", line)
        need(match is not None, "instruction grammar")
        op = match.group(1)
        if op == "call":
            attrs = json.loads(match.group(3))
            need(set(attrs) == {"function"} and attrs["function"] in sigs, "known call")
            effects.update(sigs[attrs["function"]]["effects"])
        elif op.startswith("borrow."):
            effects.update(("read", "trap"))
        elif op == "buffer.len":
            effects.add("read")
        elif op.endswith(".checked"):
            effects.add("trap")
        else:
            need(op in {"const", "loan.end", "select", "bool.and", "bool.or"} or op.startswith("compare.") or op.endswith(".wrap"), "known effect")
    return [x for x in ("privilege", "read", "write", "trap") if x in effects]

def machine_words(params):
    return sum(2 if x["type"].endswith("buf") else 1 for x in params)

def compose(base):
    need(base.endswith("\n") and all(x.strip() for x in base.splitlines()), "canonical HIA")
    old_functions = functions(base)
    need(len(old_functions) == 92, "92 predecessor functions")
    original = old_functions[TARGET]
    header, rows = blocks(original)
    need(len(rows) == 45, "45 predecessor blocks")
    by_name = {x["name"]: x for x in rows}
    definitions = [p for x in rows for p in x["params"] + body_defs(x["body"])]
    names = {x["name"] for x in definitions}
    need(len(names) == len(definitions) == 486, "486 unique predecessor SSA names")
    keep = {}
    for row in rows:
        used = {v for line in row["body"] for v in identifiers(line, names)}
        used.update(x for x in (row["term"].get("condition"), row["term"].get("value")) if x)
        keep[row["name"]] = {p["name"] for p in row["params"] if p["name"] in used}
    changed = True
    while changed:
        changed = False
        for row in rows:
            for edge in row["term"]["edges"]:
                target = by_name[edge["name"]]
                need(len(edge["args"]) == len(target["params"]), "edge arity")
                for arg, target_param in zip(edge["args"], target["params"]):
                    if target_param["name"] in keep[target["name"]] and any(p["name"] == arg for p in row["params"]) and arg not in keep[row["name"]]:
                        keep[row["name"]].add(arg)
                        changed = True
    dead = []
    for row in rows:
        for parameter in row["params"]:
            if parameter["name"] in keep[row["name"]]:
                continue
            uses = []
            for edge in row["term"]["edges"]:
                for arg, target in zip(edge["args"], by_name[edge["name"]]["params"]):
                    if arg == parameter["name"]:
                        uses.append({"target_block": edge["name"], "target_parameter": target["name"],
                                     "target_parameter_dead": target["name"] not in keep[edge["name"]]})
            need(all(x["target_parameter_dead"] for x in uses), "forwarding only to dead parameters")
            dead.append({"block": row["name"], **parameter, "direct_body_use": False,
                         "condition_or_return_use": False, "forwarding_uses": uses})
    need(len(dead) == 51, "51 dead parameters")
    changed_rows = []
    for row in rows:
        term = {**row["term"], "edges": [
            {"name": edge["name"], "args": [arg for arg, parameter in zip(edge["args"], by_name[edge["name"]]["params"])
             if parameter["name"] in keep[edge["name"]]]} for edge in row["term"]["edges"]]}
        changed_rows.append({"name": row["name"], "params": [p for p in row["params"] if p["name"] in keep[row["name"]]],
                             "body": row["body"][:], "term": term})
    sigs, helpers, extractions = signatures(base), [], []
    for name in EXTRACT:
        old = by_name[name]
        row = next(x for x in changed_rows if x["name"] == name)
        used = {v for line in old["body"] for v in identifiers(line, names)}
        liveout = {x for x in (old["term"].get("condition"), old["term"].get("value")) if x}
        liveout.update(v for edge in old["term"]["edges"] for v in edge["args"])
        results = [x for x in body_defs(old["body"]) if x["name"] in liveout]
        need(len(results) == 1, "one scalar result")
        result = results[0]
        params = [p for p in old["params"] if p["name"] in used]
        need(machine_words(params) <= 6, "unchanged six-word helper limit")
        helper = "bms_" + name
        effects = infer_effects(old["body"], sigs)
        ps = ",".join(p["name"] + ":" + p["type"] for p in params)
        text = "fn " + helper + "(" + ps + ") -> (" + result["type"] + ") effects(" + ",".join(effects) + ") entry(start)\n"
        text += "block start(" + ps + ")\n" + "\n".join(old["body"]) + "\n  ret(" + result["name"] + ")\nend\n"
        helpers.append({"name": helper, "source": text, "params": params, "result": result,
                        "effects": effects, "original_block": name})
        row["body"] = ["  " + result["name"] + ":" + result["type"] + " = call(" + ",".join(p["name"] for p in params) + ') {"function":"' + helper + '"}']
        extractions.append({"kind": "whole_block", "block": name, "helper": helper,
                            "result": result, "parameters": params,
                            "machine_argument_words": machine_words(params), "body_exact": True})
    span = by_name["bm_cfg_span"]
    spanrow = next(x for x in changed_rows if x["name"] == "bm_cfg_span")
    first = next(i for i, x in enumerate(span["body"]) if x.startswith("  bm_value_route_v679:"))
    last = next(i for i, x in enumerate(span["body"]) if x.startswith("  bm_value_route_v690:"))
    need(last == first + 11, "exact twelve-statement scalar slice")
    segment = span["body"][first:last + 1]
    local = {x["name"] for x in body_defs(segment)}
    external = []
    for line in segment:
        for value in identifiers(line, names):
            if value not in local and value not in external:
                external.append(value)
    types = {x["name"]: x["type"] for x in definitions}
    params = [{"name": name, "type": types[name]} for name in external]
    need(len(params) == 3 and all(x["type"] == "u64" for x in params), "three-u64 predicate")
    helper, result = "bms_span_valid", {"name": "bm_value_route_v690", "type": "bool"}
    ps = ",".join(x["name"] + ":" + x["type"] for x in params)
    text = "fn " + helper + "(" + ps + ") -> (bool) effects() entry(start)\nblock start(" + ps + ")\n"
    text += "\n".join(segment) + "\n  ret(" + result["name"] + ")\nend\n"
    helpers.append({"name": helper, "source": text, "params": params, "result": result,
                    "effects": [], "original_block": "bm_cfg_span"})
    spanrow["body"][first:last + 1] = ["  " + result["name"] + ":bool = call(" + ",".join(p["name"] for p in params) + ') {"function":"' + helper + '"}']
    extractions.append({"kind": "scalar_slice", "block": "bm_cfg_span", "helper": helper,
                        "result": result, "parameters": params, "machine_argument_words": 3,
                        "first_statement": "bm_value_route_v679", "last_statement": "bm_value_route_v690", "body_exact": True})
    new_function = render_function(header, changed_rows)
    source = base.replace(original, new_function) + "".join(x["source"] for x in helpers)
    current = functions(source)
    need(len(current) == 115 and len(helpers) == 23, "115 functions / 23 helpers")
    need(all(current[name] == text for name, text in old_functions.items() if name != TARGET), "91 byte-identical old bodies")
    _, inverse_rows = blocks(current[TARGET])
    for old, row, changed_row in zip(rows, inverse_rows, changed_rows):
        need(row["name"] == old["name"] and row["params"] == changed_row["params"] and row["term"] == changed_row["term"], "exact parameter projection")
        row["params"], row["term"] = old["params"], old["term"]
        for item in (x for x in extractions if x["block"] == row["name"]):
            _, helper_rows = blocks(current[item["helper"]])
            need(len(helper_rows) == 1, "one helper block")
            hr = helper_rows[0]
            need(hr["name"] == "start" and hr["params"] == item["parameters"]
                 and hr["term"] == {"kind": "ret", "value": item["result"]["name"], "edges": []}, "exact helper result")
            call = "  " + item["result"]["name"] + ":" + item["result"]["type"] + " = call(" + ",".join(p["name"] for p in item["parameters"]) + ') {"function":"' + item["helper"] + '"}'
            need(row["body"].count(call) == 1, "unique helper expansion")
            index = row["body"].index(call)
            row["body"][index:index + 1] = hr["body"]
    recovered = render_function(header, inverse_rows)
    need(recovered == original, "complete old entry recovered from actual helper bodies")
    need(source[:source.index("fn ")] == base[:base.index("fn ")], "public header and imports unchanged")
    need(identity(source.encode())["sha256"] == EXPECTED_SOURCE_SHA, "exact authored candidate")
    count = sum(len(x["params"]) + len(body_defs(x["body"])) for x in changed_rows)
    need(count == 238, "238 candidate entry values")
    return {"source": source, "original_fn": original, "new_fn": new_function,
            "helpers": helpers, "dead": dead, "extractions": extractions, "root_ssa": count,
            "original_entry_recovered": recovered}

def source_structure(source):
    fs = functions(source)
    imports = re.findall(r"^import (\w+)\(", source, re.M)
    exports = source.splitlines()[1][8:-1].split(",")
    calls = re.findall(r'"function":"([^"]+)"', source)
    return {"functions": len(fs), "imports": len(imports), "exports": len(exports),
            "defined_plus_import_names": len(fs) + len(imports),
            "blocks": len(re.findall(r"^block ", source, re.M)),
            "value_instructions": len(re.findall(r"^  \w+:\w+ = ", source, re.M)),
            "all_instruction_lines": len(re.findall(r"^  (?:\w+:\w+|_) = ", source, re.M)),
            "call_sites": len(calls), "external_call_sites": sum(x in imports for x in calls)}

def local_interfaces(source, names):
    fs, sigs, results = functions(source), signatures(source), []
    for name in names:
        header, rows = blocks(fs[name])
        all_values = set()
        by_name = {x["name"]: x for x in rows}
        signature = sigs[name]
        count = sum(2 if ty.endswith("buf") else 1 for ty in signature["params"])
        need(count <= 6, "new private/public function machine-word limit")
        entry = re.search(r"entry\((\w+)\)$", header).group(1)
        need([x["type"] for x in by_name[entry]["params"]] == signature["params"], "entry parameter types")
        loans, ended, calls = 0, 0, []
        for row in rows:
            types = {}
            active = set()
            for p in row["params"]:
                need(p["name"] not in all_values, "unique block SSA")
                all_values.add(p["name"])
                types[p["name"]] = p["type"]
            for line in row["body"]:
                match = re.fullmatch(r"  (?:(\w+):(\w+)|(_)) = ([a-z][a-z0-9_.]*)\(([^)]*)\)(?: (\{.*\}))?", line)
                need(match is not None, "instruction syntax")
                out, ty, op = match.group(1), match.group(2), match.group(4)
                args = match.group(5).split(",") if match.group(5) else []
                need(all(x in types for x in args), "defined local operands")
                if op == "call":
                    attrs = json.loads(match.group(6))
                    need(set(attrs) == {"function"} and attrs["function"] in sigs, "local call target")
                    called = sigs[attrs["function"]]
                    need([types[x] for x in args] == called["params"] and ty == called["result"], "exact single-result call type")
                    need(set(called["effects"]) <= set(signature["effects"]), "effect containment")
                    calls.append(attrs["function"])
                if op.startswith("borrow."):
                    need(out and out not in active, "new derived loan")
                    active.add(out)
                    loans += 1
                elif op == "loan.end":
                    need(not out and len(args) == 1 and args[0] in active, "end one local loan")
                    active.remove(args[0])
                    ended += 1
                if out:
                    need(out not in all_values, "unique typed SSA")
                    all_values.add(out)
                    types[out] = ty
            need(not active, "no derived loan crosses a terminator or helper return")
            if row["term"]["kind"] == "ret":
                need(types[row["term"]["value"]] == signature["result"], "return type")
            else:
                if row["term"].get("condition"):
                    need(types[row["term"]["condition"]] == "bool", "Boolean branch")
                for edge in row["term"]["edges"]:
                    need(edge["name"] in by_name, "defined target")
                    need([types[x] for x in edge["args"]] == [x["type"] for x in by_name[edge["name"]]["params"]], "edge parameter types")
        need(len(all_values) < 2048 and loans == ended, "original SSA / local-loan limits")
        results.append({"function": name, "parameters": signature["params"], "result": signature["result"],
                        "effects": signature["effects"], "machine_argument_words": count,
                        "blocks": len(rows), "ssa_names": len(all_values), "derived_loans": loans,
                        "loan_ends": ended, "call_sites": len(calls)})
    need(sum(x["derived_loans"] for x in results) == 43, "all original43 derived loans retained")
    return results

def allocation_prediction(change, raw_report):
    old = json.loads(raw_report)
    need(old["status"] == "PASS" and old["schema"] == "heptakernel.brk-mlock-component-stack.v1", "exact original static report")
    functions_by_start = {x["start"]: x for x in old["stack"]["functions"]}
    original = next(x for x in old["stack"]["functions"] if x["object"] == "brk-mlock-vm-frame" and x["object_offset"] == 169234)
    native_calls = sorted(original["calls"], key=lambda x: x["address"])
    source_calls = re.findall(r'"function":"([^"]+)"', change["original_fn"])
    need(len(source_calls) == len(native_calls) == 56 and {x["caller_debt"] for x in native_calls} == {8376}, "original call / frame witness")
    bindings = {}
    for name, call in zip(source_calls, native_calls):
        item = {"address": call["target"], "bytes": functions_by_start[call["target"]]["bytes"]}
        need(name not in bindings or bindings[name] == item, "stable source-order call target")
        bindings[name] = item
    need(bindings["ac_owner_live"]["bytes"] == bindings["ac_owner_stage"]["bytes"] == 15608, "original ownership child bounds")
    helpers = {}
    for helper in change["helpers"]:
        _, rows = blocks(helper["source"])
        n = sum(len(x["params"]) + len(body_defs(x["body"])) for x in rows)
        own = (n + 1) * 16 + 584
        calls = re.findall(r'"function":"([^"]+)"', helper["source"])
        edges = [{"target": name, "original_child_bound_bytes": bindings[name]["bytes"],
                  "caller_debt_prediction": own, "call_return_bytes": 8,
                  "composed_bound_prediction": own + 8 + bindings[name]["bytes"]} for name in calls]
        helpers[helper["name"]] = {"ssa_values": n, "own_debt_prediction_bytes": own,
                                  "transitive_bound_prediction_bytes": max([own] + [x["composed_bound_prediction"] for x in edges]),
                                  "call_edges": edges}
    own = (change["root_ssa"] + 1) * 16 + 584
    edges = []
    for name in re.findall(r'"function":"([^"]+)"', change["new_fn"]):
        child = helpers[name]["transitive_bound_prediction_bytes"] if name in helpers else bindings[name]["bytes"]
        edges.append({"target": name, "child_bound_source": "new_helper_prediction" if name in helpers else "unchanged_original_report",
                      "child_bound_bytes": child, "caller_debt_prediction": own, "call_return_bytes": 8,
                      "composed_bound_prediction": own + 8 + child})
    bound = max([own] + [x["composed_bound_prediction"] for x in edges])
    wrapper = next(x for x in old["stack"]["functions"] if x["object"] == "brk-mlock-vm-frame" and x["object_offset"] == 192446)
    need(len(wrapper["calls"]) == 1 and wrapper["calls"][0]["caller_debt"] == 120, "unchanged-signature wrapper hypothesis")
    return {"scope": "UNCOMPILED_SOURCE_ALLOCATION_PREDICTION",
            "formula": "own=(distinct_function_SSA_names+1)*16+576+8; each CALL adds 8; original export wrapper debt 120",
            "helper_count": len(helpers), "helpers": helpers,
            "root": {"ssa_values": change["root_ssa"], "own_debt_prediction_bytes": own, "call_edges": edges,
                     "private_bound_prediction_bytes": bound, "original_export_wrapper_debt_bytes": 120,
                     "wrapper_call_return_bytes": 8, "incoming_external_call_return_bytes": 8,
                     "incoming_inclusive_prediction_bytes": bound + 136,
                     "standalone_policy_prediction_bytes": 3 * (bound + 136) + 4096,
                     "owner_witness_incoming_prediction_bytes": own + 8 + 15608 + 136,
                     "owner_witness_policy_prediction_bytes": 3 * (own + 8 + 15608 + 136) + 4096},
            "anonymous_map_or_compiler_changed": False, "subject_entries": 0,
            "native_compiler_invocations": 0, "actual_stack_analysis_of_candidate": False}

DOCUMENTATION = json.loads(r'''"# Conditional source decomposition of the brk MLOCK entry\n\nThis inactive HIA candidate changes the private implementation of `native_disk_init_brk_mlock_syscall` while retaining its public ABI and all seven original exports. It adds 23 private functions. Candidate native compilation, execution and measured stack results remain pending.\n\n## Exact predecessor and scope\n\nThe source predecessor is `src/disk_init_brk_mlock_vm_frame.hepta`, Git `7d84d40df49ba7067f5f4db8f2bf6dc773c30376`. Its author is `b3c89b8da4515840d2603845d08db97ca0072823`. Native object `8266b3a44dd08f951439cd946f173add61cf01cd` and static report `3910fb0d304314ce1be14ae6a7492ad0ea32de63` supply the historical allocation observations.\n\nOnly the last, 45-block HIA entry is decomposed. The other 91 complete function bodies, profile line, public export order, 11 imports, 18 HIAVMW01 metadata records and 19 external call sites retain their original source identities or signatures. A future candidate object would explicitly replace the old VM object. Co-linking both objects under the same public symbols is forbidden. Active boot, callback, assembly and runtime selection remain unchanged.\n\n## Transformation and retained order\n\nA least fixed-point use analysis removes 51 internal block parameters. Each has zero direct instruction, condition or return uses; every outgoing use supplies another dead block parameter. The proof enumerates all names and forwarding edges. Removing these dead descriptor/scalar copies does not reduce the public five-machine-word entry or its caller contract: the complete 192-byte policy and 65,600-byte mutable system roots, disjointness from each other and the live stack, stable exclusive MM lifetime, and genuine same-task policy/credential provenance are still required.\n\nTwenty-two complete block bodies each produce a single scalar live-out. Each is moved verbatim into a one-block helper. A further helper contains exactly the 12 pure scalar span-predicate statements. A replacement returns the same typed value to the same original branch or return. No context read, context write, status encoding, return truncation, provider substitute or external terminal is added. All original 43 derived borrows and 43 loan ends remain local to the corresponding block. The scalar span helper receives three u64 values while the original local context loan remains live; it neither receives nor accesses that view.\n\nExpanding the actual helper bodies and restoring the proven parameter projections recovers the complete 44,718-byte old entry. This retains raw DATA/minimum admission, configuration/ownership guards, receipt/plan writes, full-u64 plan success, growth-only MLOCK admission, allocation/release, staged reconciliation, original zero/publication calls and final commit in their original order. `ac_owner_live` and `ac_owner_stage` stay direct calls from the decomposed entry. Full-u64 return expressions and private failure statuses retain their original bytes.\n\n## Original profile limits\n\nEvery new helper uses at most five machine words and returns one precisely typed bool or u64. Declared effects contain all original callee effects. The module has 115 definitions and 11 imports; counting both gives 126 names within the original 128 capacity. The entry contains 238 distinct SSA names within the original 2,048 limit. The original compiler, VM terminal allowlist, range/loan rules, toolchain locks and validators are unchanged.\n\n## Conditional allocation calculation\n\nThe generator is fixed to `TrillionniumFoundation/Hepta@f33d8da316de8fdf27b504371f1a5310997ff548`, path `tools/generate_hia_selfhost.py`, and is read from the byte-identical archive copy `validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py`. Its formula is `(maximum_value_id + 2) * 16 + 576`. With N distinct consecutive SSA names and saved RBP, the predicted own debt is `(N + 1) * 16 + 584`. The old 486-name entry reproduces its observed 8,376 bytes; the new 238-name entry predicts 4,408. The computations below are source-allocation estimates, with zero compiler or Analyzer executions.\n\n| Path | Incoming CALL included | 3x + 4096 policy |\n|---|---:|---:|\n| Original ownership witness | 24,128 | 76,480 |\n| Candidate ownership witness, conditional | 20,160 | 64,576 |\n| Candidate full root with all old child objects, conditional | 23,376 | 74,224 |\n\nThe complete baseline prediction still exceeds the existing 65,536-byte boot policy. Its maximum passes through the proposal helper and unchanged `bc_transition`/anonymous-map chain. The proof accounts for every helper, each CALL return address and all old child bounds. For a separately qualified anonymous-map replacement, the proposal chain would stop exceeding the ownership witness only if the actual `bc_transition` bound were at most 14,376. This candidate supplies no changed anonymous-map object.\n\n| Private helper | Argument words | Own bytes, predicted | Transitive bytes, old children |\n|---|---:|---:|---:|\n| `bms_mw_cfg_start` | 2 | 664 | 664 |\n| `bms_mw_cfg_transport` | 1 | 744 | 744 |\n| `bms_bm_cfg_start` | 2 | 936 | 936 |\n| `bms_bm_cfg_configuration` | 2 | 696 | 7480 |\n| `bms_bm_cfg_state` | 2 | 792 | 9304 |\n| `bms_bm_cfg_table` | 2 | 680 | 4120 |\n| `bms_bm_cfg_phase` | 2 | 728 | 2456 |\n| `bms_bm_cfg_number` | 2 | 728 | 2456 |\n| `bms_bm_cfg_plan` | 2 | 728 | 9496 |\n| `bms_bm_cfg_byte_done` | 4 | 792 | 3544 |\n| `bms_bm_cfg_epoch` | 2 | 760 | 3176 |\n| `bms_bm_cfg_prepare` | 2 | 680 | 9800 |\n| `bms_bm_cfg_proposal` | 5 | 1224 | 18824 |\n| `bms_bm_cfg_count` | 3 | 712 | 14168 |\n| `bms_bm_cfg_packet` | 4 | 1144 | 12216 |\n| `bms_bm_cfg_publish` | 2 | 712 | 14488 |\n| `bms_bm_cfg_commit` | 3 | 792 | 4664 |\n| `bms_bm_cfg_internal` | 2 | 696 | 4152 |\n| `bms_bm_cfg_nomem` | 2 | 696 | 4152 |\n| `bms_bm_cfg_overflow` | 2 | 696 | 4152 |\n| `bms_bm_growth_select` | 2 | 728 | 1736 |\n| `bms_bm_mlock_refused` | 2 | 696 | 4152 |\n| `bms_span_valid` | 3 | 840 | 840 |\n\nThe 120-byte wrapper debt, additional CALL bytes and child bounds are explicit hypotheses from the exact old report. Fresh original-compiler objects, complete text/metadata/relocation binding and the unchanged Analyzer must confirm the new graph. Budgets remain 65,536 for boot and 262,144 for syscall. Actual assembly caller debt, interrupts/exceptions, architectural return, whole-runtime safety and Linux acceptance remain separate obligations.\n\n## Source author and delivery state\n\nThe author reads the exact 11 inputs in `compatibility/disk-init-brk-mlock-stack-inputs.json`, performs only source/data transformations, and emits HIA, ABI, proof, this document and that catalogue. `--check` requires exact existing output bytes. The author verifies final input and output rereads; write failure cleanup removes only an unverified file newly created by the same invocation.\n\n```sh\npython3 -I tools/author_disk_init_brk_mlock_stack_vm_frame.py --input-root INPUTS --output-root FRESH_OUTPUT --receipt FRESH_RECEIPT.json\n```\n\nThis source delivery was constructed and inspected as text/data while the executor was unavailable. The accompanying source-construction receipt records the actual generic JavaScript transformation, inverse and typed fixed-range checks. Python AST parsing and author write/check are still pending. HIA interpretation, native compilation, linking, library loading, provider/subject execution, guest execution and candidate native stack analysis were not performed. Existing frozen source, original objects and earlier reports retain their historical identities.\n"''')

def documentation(change, prediction):
    need(prediction["root"]["owner_witness_policy_prediction_bytes"] == 64576
         and prediction["root"]["standalone_policy_prediction_bytes"] == 74224, "documented conditional predictions")
    return DOCUMENTATION.encode("ascii")

def artifacts(inputs):
    base = inputs["src/disk_init_brk_mlock_vm_frame.hepta"].decode("ascii")
    original_abi = json.loads(inputs["compatibility/disk-init-brk-mlock-vm-frame-abi.json"])
    generator = inputs["validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py"]
    need(b"return (get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16 + 576" in generator,
         "original frame formula")
    need(b"f >= 128" in generator and b"v >= 2048" in generator, "original capacities")
    need(b"This profile intentionally keeps derived loans inside one block." in inputs["tools/hia_link_disjoint_overlay.py"],
         "unchanged local-loan rule")
    change = compose(base)
    source = change["source"].encode("ascii")
    structure = source_structure(change["source"])
    need(structure == {"functions": 115, "imports": 11, "exports": 7,
                       "defined_plus_import_names": 126, "blocks": 473,
                       "value_instructions": 3585, "all_instruction_lines": 3752,
                       "call_sites": 782, "external_call_sites": 19}, "exact module inventory")
    local = local_interfaces(change["source"], [TARGET] + [x["name"] for x in change["helpers"]])
    prediction = allocation_prediction(change, inputs["validation/brk-mlock-component-stack-8180/original-stack-report.json"])
    source_id = identity(source)
    abi = {
        "schema": "heptakernel.disk-init-brk-mlock-stack-vm-frame-abi.v1",
        "source": SOURCE, "source_sha256": source_id["sha256"],
        "profile": "hepta.hia.program.vmviews.v1",
        "parameters": [{"name": "policy", "type": "readbuf", "bytes": 192},
                       {"name": "system", "type": "mutbuf", "bytes": 65600},
                       {"name": "cap_ipc_lock", "type": "u64"}],
        "result": "u64", "machine_argument_words": 5,
        "effects": ["privilege", "read", "write", "trap"],
        "exports": original_abi["exports"], "metadata": original_abi["metadata"],
        "predecessor_source": identity(inputs["src/disk_init_brk_mlock_vm_frame.hepta"]),
        "predecessor_native_object": {"git_blob": "8266b3a44dd08f951439cd946f173add61cf01cd",
                                     "bytes": 200440, "sha256": "8bbc2f917f312fef2f0b6dc530cefff9718c7af98e3a372618bb1ba5ad1ba03d"},
        "source_counts": structure, "private_interfaces": local,
        "borrowed_root_ranges": original_abi["borrowed_root_ranges"],
        "caller_preconditions": original_abi["caller_preconditions"],
        "denial_preservation": original_abi["denial_preservation"],
        "public_entry_and_alias_contract_unchanged": True,
        "all_other_91_function_bodies_unchanged": True,
        "whole_predecessor_entry_inverse_exact": True,
        "no_context_access_added_or_removed_by_expansion": True,
        "all43_derived_loans_and_ends_retained": True,
        "only_same_object_private_calls_added": True,
        "source_candidate_replaces_one_VM_object": True,
        "co_linking_old_and_new_same_public_symbols_forbidden": True,
        "compiler_profile_allowlist_lock_or_validator_changed": False,
        "compiler_calls": 0, "linker_calls": 0, "subject_entries": 0,
        "provider_entries": 0, "guest_runs": 0, "runtime_activation": False,
        "actual_candidate_stack_bound_available": False, "full_linux_acceptance": False,
    }
    abi_raw = encoded(abi)
    proof = {
        "schema": "heptakernel.disk-init-brk-mlock-stack-vm-frame-source-proof.v1",
        "source_sha256": source_id["sha256"], "abi_sha256": identity(abi_raw)["sha256"],
        "scope": "CONDITIONAL_SOURCE_RELATION_AND_ALLOCATION_ONLY",
        "input_identities": INPUTS["entries"],
        "original_entry": identity(change["original_fn"].encode()),
        "candidate_entry": identity(change["new_fn"].encode()),
        "expanded_candidate_entry": identity(change["original_entry_recovered"].encode()),
        "all_other_91_function_bodies_identical": True, "public_header_identical": True,
        "original_block_order_and_terminators_recovered": True,
        "dead_parameter_count": 51, "dead_parameters": change["dead"],
        "dead_view_removal_changes_public_alias_contract": False,
        "entry_contract_still_requires_disjoint_live_stack_and_mutable_roots": True,
        "private_extractions": change["extractions"],
        "local_interface_and_loan_counts": local,
        "source_counts": structure, "source_allocation_prediction": prediction,
        "original_validation_must_run_on_future_compilation": True,
        "compiler_calls": 0, "linker_calls": 0, "HIA_interpreter_entries": 0,
        "native_entries": 0, "provider_entries": 0, "guest_runs": 0,
        "candidate_stack_analyzer_calls": 0, "runtime_activation": False,
    }
    return {SOURCE: source, ABI: abi_raw, PROOF: encoded(proof),
            DOC: documentation(change, prediction), CATALOG: encoded(INPUTS)}

def read_regular(path):
    need(path.is_file() and not path.is_symlink(), "regular non-symlink input: " + str(path))
    return path.read_bytes()

def write_verified(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o777 == 0o600
             and path.read_bytes() == raw, "written-byte readback: " + str(path))
    except BaseException:
        if created:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    need(not args.receipt.exists() and not args.receipt.is_symlink(), "fresh receipt")
    original, outputs = {}, {}
    try:
        for row in INPUTS["entries"]:
            raw = read_regular(args.input_root / row["path"])
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "input identity: " + row["path"])
            original[row["path"]] = raw
        own = read_regular(Path(__file__))
        ast.parse(own.decode("ascii"), filename=__file__)
        outputs = artifacts(original)
        for name, raw in outputs.items():
            target = args.output_root / name
            if args.check:
                need(read_regular(target) == raw, "exact check output: " + name)
            else:
                write_verified(target, raw)
        for name, raw in original.items():
            need(read_regular(args.input_root / name) == raw, "final input reread: " + name)
        for name, raw in outputs.items():
            need(read_regular(args.output_root / name) == raw, "final output reread: " + name)
        need(read_regular(Path(__file__)) == own, "author final reread")
        receipt = {"schema": "heptakernel.brk-mlock-stack-author.v1", "status": "PASS",
                   "action": "check" if args.check else "write", "author": identity(own),
                   "input_root": str(args.input_root.resolve()), "output_root": str(args.output_root.resolve()),
                   "inputs": INPUTS["entries"], "outputs": [{"path": k, **identity(v)} for k, v in outputs.items()],
                   "all_input_and_output_bytes_reread": True, "python_ast_parsed": True,
                   "HIA_interpreter_entries": 0, "compiler_calls": 0, "linker_calls": 0,
                   "subject_entries": 0, "provider_entries": 0, "guest_runs": 0,
                   "candidate_native_stack_bound_measured": False, "runtime_activation": False}
        write_verified(args.receipt, encoded(receipt))
        print(encoded(receipt).decode("ascii"), end="")
    except BaseException as error:
        failed = {"schema": "heptakernel.brk-mlock-stack-author.v1", "status": "FAIL",
                  "error": str(error), "HIA_interpreter_entries": 0, "compiler_calls": 0,
                  "linker_calls": 0, "subject_entries": 0, "provider_entries": 0, "guest_runs": 0}
        if not args.receipt.exists():
            write_verified(args.receipt, encoded(failed))
        raise

if __name__ == "__main__":
    main()
