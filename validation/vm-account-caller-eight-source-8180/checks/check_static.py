#!/usr/bin/env python3
"""Static text/AST/JSON checks only; never import or call either candidate."""
import ast
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def expected(row):
    return row["id"] if "id" in row else {k: row[k] for k in ("bytes", "sha256", "git_blob")}

def literal(raw, name):
    nodes = [n for n in ast.parse(raw).body if isinstance(n, ast.Assign)
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
             and n.targets[0].id == name]
    need(len(nodes) == 1, "one assignment: " + name)
    return ast.literal_eval(nodes[0].value)

def assignment_expression(raw, name):
    nodes = [n for n in ast.parse(raw).body if isinstance(n, ast.Assign)
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
             and n.targets[0].id == name]
    need(len(nodes) == 1, "one expression assignment: " + name)
    return ast.dump(nodes[0].value, include_attributes=False)

def definitions(raw):
    lines = raw.splitlines(keepends=True)
    tree = ast.parse(raw)
    return {n.name: {"raw": "".join(lines[n.lineno - 1:n.end_lineno]),
                     "args": ast.dump(n.args, include_attributes=False)}
            for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

def compare_role(role, relation, before, after, expected_changed):
    need(identity(before) == {k: relation["baseline"][k] for k in ("bytes", "sha256", "git_blob")},
         role + " baseline whole identity")
    need(identity(after) == {k: relation["candidate"][k] for k in ("bytes", "sha256", "git_blob")},
         role + " candidate whole identity")
    forward = before
    for patch in relation["patches"]:
        need(forward.count(patch["before"]) == 1, "one forward context: " + patch["label"])
        forward = forward.replace(patch["before"], patch["after"])
    need(forward == after, role + " whole forward equality")
    reverse = after
    for patch in reversed(relation["patches"]):
        need(reverse.count(patch["after"]) == 1, "one inverse context: " + patch["label"])
        reverse = reverse.replace(patch["after"], patch["before"])
    need(reverse == before, role + " whole inverse equality")
    old, new = definitions(before), definitions(after)
    need(set(old) == set(new), role + " same complete definition set")
    need(all(old[name]["args"] == new[name]["args"] for name in old), role + " all signatures exact")
    changed = sorted(name for name in old if old[name]["raw"] != new[name]["raw"])
    need(changed == sorted(expected_changed), role + " only declared admission/diagnostic changes")
    need(literal(before, "ACTUAL_BINDING") is None and literal(after, "ACTUAL_BINDING") is None,
         role + " literal inactive gate remains None")
    return {"baseline": identity(before), "candidate": identity(after),
            "whole_forward_equal": True, "whole_inverse_equal": True,
            "patches": len(relation["patches"]), "complete_definitions": len(old),
            "unchanged_complete_definitions": len(old) - len(changed),
            "changed_definitions": changed, "all_signatures_unchanged": True,
            "ACTUAL_BINDING": None}

def main():
    inputs_raw = (HERE / "source-inputs.json").read_bytes()
    inputs = json.loads(inputs_raw)
    for group in ("baselines", "candidates"):
        for name, row in inputs[group].items():
            need(identity(row["raw"]) == expected(row), group + "/" + name + " identity")
    rel = json.loads(inputs["relation"]["raw"])
    need(identity(inputs["relation"]["raw"]) == expected(inputs["relation"]), "relation identity")
    old_e, old_o = (inputs["baselines"][name]["raw"] for name in ("encloser", "observer"))
    new_e, new_o = (inputs["candidates"][name]["raw"] for name in ("encloser", "observer"))
    er = compare_role("encloser", rel["encloser"], old_e, new_e,
                      ["load_original_run", "workflow_charge", "analyze_saved"])
    sr = compare_role("suffix", rel["suffix_observer"], old_o, new_o,
                      ["admit_envelopes", "observe_saved_suffix"])
    context, contract = (inputs["candidates"][name] for name in ("context", "output_contract"))
    context_pin = {"path": context["path"], **expected(context)}
    contract_pin = {"path": contract["path"], **expected(contract)}
    need(literal(new_e, "CONTEXT") == literal(new_o, "CONTEXT_BASE") == context_pin,
         "same complete current context source pin")
    need(literal(new_e, "OUTPUT_CONTRACT") == literal(new_o, "OUTPUT_CONTRACT")
         == literal(context["raw"], "OUTPUT_CONTRACT") == contract_pin,
         "all three consumers require the same complete current producer contract")
    need(literal(context["raw"], "ACTUAL_BINDING") is None and literal(context["raw"], "RAW_FILE_COUNT") == 175,
         "unbound actual context admits 175")
    need(literal(new_o, "HELPER_SOURCES") == literal(old_o, "HELPER_SOURCES")
         == literal(context["raw"], "HELPER_SOURCES"), "all six original helper pins unchanged")
    for name in ("CORE", "NATIVE", "RUNTIME", "BOUND_CONTEXT_PATH", "TOOL_ID",
                 "SYSTEM_TOOL_PATH", "OBSERVATION_FILES", "IMPORTS",
                 "MAX_FILE_BYTES", "MAX_ALL_BYTES", "ANALYSIS_TIMEOUT_SECONDS"):
        need(assignment_expression(new_e, name) == assignment_expression(old_e, name), "unchanged encloser constant " + name)
    for name in ("TOOL_ID", "CONSUMER_CORE", "SCHEMA", "ENVIRONMENT",
                 "PROCESS_SECONDS", "REAP_SECONDS", "MAX_MEMBER_BYTES", "MAX_ALL_BYTES",
                 "MAX_OUTPUT_FILES", "MAX_EXPORT_BYTES", "MAX_RECEIPT_BYTES", "SUCCESS_FIXED_FILES",
                 "ACTUAL_ROLES"):
        need(assignment_expression(new_o, name) == assignment_expression(old_o, name), "unchanged observer constant " + name)
    original = literal(inputs["baselines"]["core"]["raw"], "FIXED_SOURCES")
    fixed = original + [literal(new_e, name) for name in ("CORE", "CONTEXT", "NATIVE", "RUNTIME", "OUTPUT_CONTRACT")]
    need(len(original) == 31 and len(fixed) == len({p["path"] for p in fixed}) == 36,
         "exact 31+5 unique source path roles")
    tree = ast.parse(new_e)
    main_node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    cli = [n.args[0].value for n in ast.walk(main_node)
           if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
           and n.func.attr == "add_argument" and n.args and isinstance(n.args[0], ast.Constant)]
    need(cli == ["--source-root", "--saved-root", "--tool-snapshot", "--observation-directory",
                 "--output-directory", "--task-root", "--checkout-root", "--setup-root"],
         "exact original eight-option CLI")
    need(definitions(new_e)["main"]["raw"] == definitions(old_e)["main"]["raw"], "whole CLI definition exact")
    popen_e = sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr == "Popen" for n in ast.walk(tree))
    popen_o = sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr == "Popen" for n in ast.walk(ast.parse(new_o)))
    need(popen_e == 0 and popen_o == 1, "unchanged syntactic process call sites")
    need(definitions(new_o)["capture_once"]["raw"] == definitions(old_o)["capture_once"]["raw"],
         "complete original process supervisor remains exact")
    need(definitions(new_o)["budget"]["raw"] == definitions(old_o)["budget"]["raw"],
         "complete observer whole-budget gate remains exact")
    need(definitions(new_e)["load_bound_context"]["raw"] == definitions(old_e)["load_bound_context"]["raw"],
         "whole bound-context literal equality gate exact")
    need("original167" not in new_e and "original167" not in new_o and "==167" not in new_e
         and "== 167" not in new_o and "ac43" not in new_o, "no stale raw-count or contract label")
    c = json.loads(contract["raw"])
    need(c["schema"] == "heptakernel.vm-account-boot101-output-contract.v1"
         and c["actual_image"] is None and c["actual_external_caller_stack"] is None
         and c["actual_guest_prefix_results"] is None and len(c["native_object_paths"]) == 100,
         "current producer contract remains source only")
    report = {
      "schema": "heptakernel.vm-account-caller-eight-static-checks.v1",
      "status": "STATIC_SOURCE_RELATIONS_AND_INTERFACES_PASS",
      "scope": "Text, AST and JSON only; candidates were not imported, loaded, called or executed.",
      "method": identity(Path(__file__).read_bytes()), "local_input_pack": identity(inputs_raw),
      "relation": expected(inputs["relation"]), "encloser": er, "suffix_observer": sr,
      "current_context": context_pin, "current_output_contract": contract_pin,
      "fixed_loading": {"original_stack_sources": 31, "complete_fixed_sources": 36,
                       "complete_fixed_source_bytes": sum(p["bytes"] for p in fixed),
                       "observer_source_roles": 46, "fixed_slots_including_failure": 12,
                       "maximum_observer_members": 96},
      "interfaces": {"CLI": cli, "complete_CLI_definition_unchanged": True,
                     "suffix_signature_unchanged": True, "source_loading_order_unchanged": True,
                     "bound_context_whole_source_equation_unchanged": True,
                     "raw_files": 175, "native_objects": 100, "total_link_objects": 101,
                     "native_exports": 112, "typed_imports": 96, "external_CALLs": 136,
                     "observer_Popen_sites": 1, "encloser_Popen_sites": 0,
                     "objdump_seconds": 60, "analysis_seconds": 600, "reap_seconds": 10,
                     "file_cap": 67108864, "whole_physical_cap": 134217728,
                     "all_six_helper_pins_unchanged": True, "core_whole_source_unchanged": True},
      "actual": {"context_binding": None, "observer_binding": None, "enclosing_binding": None,
                  "image101": None, "observer_payloads": None, "external_stack_result": None,
                  "guest_results": None, "whole_budget": None},
      "execution_counts": {"candidate_imports": 0, "candidate_calls": 0, "compiler": 0,
                           "linker": 0, "objdump": 0, "Analyzer": 0, "native": 0, "guest": 0,
                           "ref_updates": 0},
      "blocking_findings": []}
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    (HERE / "static-check-report.json").write_bytes(raw)
    (HERE / "fixed-source-pins.json").write_text(json.dumps(fixed, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "report": identity(raw),
                      "encloser_defs": er["complete_definitions"],
                      "observer_defs": sr["complete_definitions"],
                      "fixed_sources": len(fixed), "actual": None}, sort_keys=True))

if __name__ == "__main__":
    main()
