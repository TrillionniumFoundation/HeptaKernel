#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the catalog and an existing object as data; never invoke a builder."""
import argparse
import ast
import builtins
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys

MAX_BYTES = 1024 * 1024
PINS = {
  "baseline": [
    21960,
    "91f28738a878dbf79a038d302a8a746699088a35fcfc39cb30dd50ef8203d132",
    "a3dd1c045105eeb33873f412500c51a62fbf8ee2"
  ],
  "catalog": [
    24875,
    "fc081669b0a7a9430bd03431fbb2ed2976e6f1f2662225c2854cffb999248535",
    "90ba4221bc205039e86154ac734cd475f74b7260"
  ],
  "builder": [
    33011,
    "415727a8905b051c20dfa0fc021afa8d0e39970a7625fda0a289c751e6999a3f",
    "9409ff448da41343935c761ab458cefb1dce706a"
  ],
  "source": [
    3657,
    "eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969",
    "e43b9d61a39a7d3c27772270493eeedefb920d49"
  ],
  "abi": [
    2787,
    "d76f11c60e05a5550245aa48c2c61ad839414c9c9e00d102649b3f3e63ad511d",
    "32dbd15032d1eeb791683b5046b740970395a238"
  ],
  "compile_report": [
    8628,
    "53b9e5437b96eca9da2e2eba1c5db2a4953b54aac55f09f1b41437ffc3ecb604",
    "98d7c36bbcd135f8a339372a6b811928a63204f2"
  ],
  "native_report": [
    4236,
    "19de17f16739c3e2a98b91581514ae825dca9ac24cdb5310cd47cfb75b499b91",
    "3e2cbac17238defde49c0ba6d88a838451579d7a"
  ],
  "object": [
    3968,
    "194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2",
    "e34be1f63e9d662bcd92c354c760db0689ce061f"
  ]
}
FUNCTIONS = (
    "need", "identity", "canonical_object", "reject_constant", "unique_object",
    "digest_shape", "source_parts", "abi_signature", "validate_abi_row",
    "dependency_graph", "validate_manifest", "requested_component_names",
    "resolve_components", "select_components", "require_identity",
)
CONSTANTS = (
    "SOURCE_PROFILE", "METADATA_PROFILE", "METADATA_PROFILE_V2", "MAX_COMPONENTS",
    "MAX_MANIFEST_COMPONENTS", "MAX_SOURCE", "MAX_FILE",
    "ELF_HEADER", "SECTION", "SYMBOL", "RELA",
)
EXCLUDED = (
    "limits", "read_bounded", "source_path", "load_manifest", "write_new",
    "write_report", "stop_signal", "run_compiler", "build", "main",
)
BUILTINS = (
    "all", "any", "bytearray", "bytes", "dict", "enumerate", "int",
    "len", "list", "range", "set", "str", "tuple", "type", "ValueError", "zip",
)


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def pin(role):
    size, sha, git = PINS[role]
    return {"bytes": size, "sha256": sha, "git_blob": git}


def state(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def read_data(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and
         0 <= before.st_size <= MAX_BYTES, "bounded regular input")
    with path.open("rb") as stream:
        need(state(os.fstat(stream.fileno())) == state(before), "open identity changed")
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
    need(len(raw) <= MAX_BYTES and state(before) == state(after) == state(path.lstat()),
         "input changed during read")
    return raw, state(before)


def pure_builder(raw):
    text = raw.decode("utf-8")
    tree = ast.parse(text, filename="fixed-builder", mode="exec")
    nodes, functions, constants, receipts = [], set(), set(), []
    forbidden = {"subprocess", "resource", "os", "signal", "time", "sys", "Path",
                 "REPO", "open", "eval", "exec", "compile", "__import__"}
    for node in tree.body:
        name = None
        if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS:
            name = node.name
            need(name not in functions and not node.decorator_list and node.returns is None,
                 "exact declarative function")
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                need(arg.annotation is None, "no evaluated annotation")
            for value in [*node.args.defaults, *node.args.kw_defaults]:
                if value is not None:
                    ast.literal_eval(value)
            functions.add(name)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1 and
              isinstance(node.targets[0], ast.Name) and node.targets[0].id in CONSTANTS):
            name = node.targets[0].id
            need(name not in constants, "unique fixed constant")
            constants.add(name)
        if name is not None:
            need(not any(isinstance(x, (ast.Import, ast.ImportFrom)) for x in ast.walk(node)),
                 "no selected imports")
            need(not any(isinstance(x, ast.Name) and x.id in forbidden for x in ast.walk(node)),
                 "no selected execution capability")
            segment = ast.get_source_segment(text, node)
            need(segment is not None, "complete source span")
            receipts.append({"name": name, "kind": type(node).__name__,
                             "source_segment": identity(segment.encode())})
            nodes.append(node)
    need(functions == set(FUNCTIONS) and constants == set(CONSTANTS), "exact selection")
    ns = {"__builtins__": {k: getattr(builtins, k) for k in BUILTINS},
          "hashlib": hashlib, "re": re, "struct": struct, "PurePosixPath": PurePosixPath}
    # Python declaration installation only. The original module and its entry
    # points are not imported, defined or called.
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<pure builder declarations>",
                 "exec", dont_inherit=True, optimize=0), ns)
    need(all(name not in ns for name in EXCLUDED), "builder execution functions absent")
    return ns, receipts


def json_data(raw, ns):
    return json.loads(raw.decode(), object_pairs_hook=ns["unique_object"],
                      parse_constant=ns["reject_constant"])


def check(raw, ns):
    old = json_data(raw["baseline"], ns)
    new = json_data(raw["catalog"], ns)
    abi = json_data(raw["abi"], ns)
    compiled = json_data(raw["compile_report"], ns)
    native = json_data(raw["native_report"], ns)
    ns["validate_manifest"](old)
    ns["validate_manifest"](new)
    need(len(old["components"]) == 8 and len(new["components"]) == 9, "inventory 8 to 9")
    need(new["components"][:8] == old["components"], "eight existing records retained")
    need(all(new[k] == old[k] for k in ("schema", "source_profile", "compiler", "metadata_profile")),
         "schema, compiler and profiles retained")
    row = new["components"][8]
    need(row["id"] == "ns-time-pair" and "imports" not in row and
         "expected_relocations" not in row, "independent ninth component")
    before = "\n  ],\n  \"scope\": " + json.dumps(old["scope"])
    inserted = "\n".join("    " + s for s in json.dumps(row, indent=2).split("\n"))
    after = ",\n" + inserted + "\n  ],\n  \"scope\": " + json.dumps(new["scope"])
    old_text, new_text = raw["baseline"].decode(), raw["catalog"].decode()
    need(old_text.count(before) == 1 and new_text.count(after) == 1 and
         old_text.replace(before, after) == new_text and
         new_text.replace(after, before) == old_text, "exact forward and reverse edit")
    prefix = old_text[:old_text.index(before)].encode()
    expected_source = {"path": "src/linux_ns_time_pair.hepta.in",
                       **{k: pin("source")[k] for k in ("bytes", "sha256")}}
    need(row["source"] == expected_source, "source identity")
    exports = [{**{k: x[k] for k in ("name", "parameters", "result", "effects")},
                "call_sites": x["calls"]} for x in abi["exports"]]
    need(row["exports"] == exports and len(exports) == 2 and
         all(x["parameters"] == [7, 1] and x["result"] == 3 and x["effects"] == 12
             and x["call_sites"] == 0 for x in exports), "two typed exports")
    need(abi["source_graph"]["imports"] == 0 and abi["source_graph"]["private_calls"] == 2 and
         abi["borrowed_contract"] == 1 and abi["native_execution_qualified"] is False,
         "historical source-only ABI")
    lines = raw["source"].splitlines()
    need(lines[0] == new["source_profile"].encode() and
         lines[1] == ("exports(" + ",".join(x["name"] for x in exports) + ")").encode(),
         "source header and exact export order")
    evidence = row["evidence"]
    for key, role in (("source_git_blob", "source"), ("abi_git_blob", "abi"),
                      ("compile_report_git_blob", "compile_report"),
                      ("native_report_git_blob", "native_report"),
                      ("expected_object_git_blob", "object")):
        need(evidence[key] == pin(role)["git_blob"], "evidence binding " + key)
    need(evidence["abi_document"] == "validation/linux-ns-time-pair-source-8180/abi.json" and
         evidence["compile_report_document"] ==
         "validation/linux-ns-time-pair-source-8180/reference/root-scalar-compile-report.json" and
         evidence["native_report_document"] ==
         "validation/linux-ns-time-pair-native-8180/actual-01/actual-result.json",
         "published evidence paths")
    need(evidence["canonical_record_git_blob"] == pin("compile_report")["git_blob"] and
         evidence["observed_native_entries"] == 312840 and
         evidence["frozen_ABI_source_only_fields_retained"] is True, "evidence scope")

    resolve = ns["resolve_components"]
    single = resolve(new, "ns-time-pair")
    need(single == {"requested": ["ns-time-pair"], "resolved": ["ns-time-pair"],
                    "dependencies": {"ns-time-pair": []}}, "no new dependency")
    old_ids = [x["id"] for x in old["components"]]
    for name in old_ids:
        need(resolve(new, name) == resolve(old, name), "old single selection retained")
    old_all = resolve(old, "all")
    need(resolve(new, ",".join(old_ids)) == old_all, "old complete selection retained")
    all_rows = resolve(new, "all")
    need(all_rows["resolved"] == old_all["resolved"] + ["ns-time-pair"], "nine resolved entries")
    combined = resolve(new, "bitmap-empty-full,ns-time-pair")
    need(combined["resolved"] == ["find-bit", "bitmap-empty-full", "ns-time-pair"],
         "existing provider order")
    for requested in ("ns-time-pair", "all", "bitmap-empty-full,ns-time-pair"):
        need([x["id"] for x in ns["select_components"](new, requested)] ==
             resolve(new, requested)["resolved"], "selected rows match closure")
    need(ns["MAX_COMPONENTS"] == 10 and len(all_rows["resolved"]) == 9, "unchanged cap")

    metadata = {
        "source_export_order": [x["name"] for x in exports], "source_import_order": [],
        "imports": {}, "exports": {x["name"]: {k: x[k] for k in
                    ("parameters", "result", "effects", "call_sites")} for x in exports},
    }
    profile = {**ns["METADATA_PROFILE"], "records": 2, "external_calls": 0}
    ns["require_identity"](raw["object"], row["expected_object"], "existing object")
    canonical = ns["canonical_object"](raw["object"], metadata, profile, [])
    for name in ("text", "metadata"):
        need({k: canonical[name][k] for k in ("bytes", "sha256")} == row["expected_" + name],
             "complete expected " + name)
        need(canonical[name]["git_blob"] == evidence["expected_" + name + "_git_blob"],
             "whole section Git identity")
    need(canonical["metadata"] == abi["expected_metadata"] and canonical["relocations"] == [] and
         canonical["import_call_counts"] == {}, "ABI metadata and no external calls")
    need(compiled["status"] == "PASS_COMPILATION_ONLY" and compiled["actual_compiler_calls"] == 4,
         "separate prior compiler report")
    component = [x for x in compiled["components"] if x["id"] == "ns-time-pair"]
    need(len(component) == 1 and component[0]["canonical"] == canonical and
         component[0]["object"] == identity(raw["object"]) and
         component[0]["identical_rebuild"] is True, "original canonical component record")
    commands = [x for x in compiled["commands"] if x["component"] == "ns-time-pair"]
    need(len(commands) == 2 and [x["ordinal"] for x in commands] == [1, 2] and
         all(x["returncode"] == 0 and x["stderr"]["bytes"] == 0 and
             x["stdin"] == identity(raw["source"]) and x["stdout"] == identity(raw["object"])
             for x in commands), "original two-compile relation")
    need({k: compiled["compiler"][k] for k in ("bytes", "sha256")} == new["compiler"],
         "ordinary compiler pin")
    need(native["status"] == "PASS_FINITE_ORDINARY_C_ARITHMETIC_UNIT_AND_LINKED_BYTES" and
         native["object"] == identity(raw["object"]) and
         {k: native["source"][k] for k in ("bytes", "sha256", "git_blob")} ==
         identity(raw["source"]), "original native object/source relation")
    execution = native["actual_execution"]
    need(execution["new_HIA_compiler_invocations"] == 0 and
         execution["C_compile_and_link_driver_invocations"] == 1 and
         execution["unit_process_invocations"] == 1 and execution["compile_returncode"] == 0 and
         execution["unit_returncode"] == 0, "original finite unit boundary")
    summary = native["unit_summary"]
    need(summary["calls"] == 312840 and summary["vectors"] == 2607 and
         summary["short_calls"] == 250272 and summary["success_calls"] == 62568 and
         native["whole_allocation_bytes_compared"] == 312840 * 135, "native finite counts")
    need(native["whole_HIA_text_checked_in_linked_image"] == canonical["text"] and
         native["whole_HIA_metadata_checked_in_linked_image"] == canonical["metadata"],
         "original linked-byte record")
    need(native["qualification"]["actual_kernel_caller_adoption"] is False and
         native["qualification"]["full_linux"] is False, "qualification retained")
    return {
        "schema": new["schema"], "components_before": 8, "components_after": 9,
        "old_eight_records_structurally_unchanged": True,
        "exact_single_insertion_and_scope_edit_forward_reverse": True,
        "unchanged_prefix_containing_all_original_components": identity(prefix),
        "old_eight_single_selections_and_complete_selection_unchanged": True,
        "selections": [single, all_rows, combined],
        "future_compiler_calls_if_selected": {"ns-time-pair": 2, "all": 18},
        "unchanged_maximum_components": 10, "unchanged_maximum_compiler_calls": 20,
        "new_source_export_order_ABI_and_evidence_identities_checked": True,
        "canonical": canonical,
        "canonical_equals_original_compilation_record": True,
        "canonical_text_and_metadata_equal_original_native_record": True,
        "historical_source_only_ABI_fields_retained": True,
        "original_native_calls_referenced": 312840,
    }


def main():
    need(sys.implementation.name == "cpython" and sys.flags.isolated and
         sys.flags.no_site and sys.flags.dont_write_bytecode and
         sys.flags.optimize == 0 and __debug__, "use CPython -I -S -B, no optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument("--" + role.replace("_", "-"), type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths = {role: getattr(args, role).absolute() for role in PINS}
    output = args.output.absolute()
    need(len(set(paths.values())) == len(paths) and output not in paths.values(),
         "distinct input and output paths")
    need(not output.exists() and not output.is_symlink(), "fresh output file")
    raw, states = {}, {}
    for role, path in paths.items():
        raw[role], states[role] = read_data(path)
        need(identity(raw[role]) == pin(role), "whole fixed input " + role)
    own_path = Path(__file__).absolute()
    own, own_state = read_data(own_path)
    ns, declarations = pure_builder(raw["builder"])
    result = check(raw, ns)
    for role, path in paths.items():
        again, now = read_data(path)
        need(again == raw[role] and now == states[role], "input reread changed")
    own_after, own_state_after = read_data(own_path)
    need(own_after == own and own_state_after == own_state, "checker reread changed")
    report = {
        "schema": "heptakernel.ns-time-pair-library-adoption-data.v1",
        "status": "PASS_CATALOG_DATA_ADOPTION_NO_LIBRARY_BUILD",
        "checker": identity(own), "python": sys.version,
        "inputs": {role: {"path": str(paths[role]), **identity(raw[role])} for role in PINS},
        "exact_original_declarations_selected": declarations,
        "selected_functions": list(FUNCTIONS), "selected_constants": list(CONSTANTS),
        "excluded_functions_not_defined": list(EXCLUDED),
        "all_inputs_and_checker_reread_equal": True,
        "result": result,
        "execution_scope": {
            "Python_AST_data_checker": True,
            "original_builder_module_imported": False,
            "original_builder_main_or_list_called": False,
            "original_build_function_calls": 0,
            "HIA_compiler_invocations": 0, "C_compiler_invocations": 0,
            "linker_invocations": 0, "native_target_invocations": 0, "guest_invocations": 0,
            "nine_component_library_build_run": False, "prior_results_replayed": False,
            "native_linked_executable_reparsed_here": False,
            "previous_eight_source_or_object_bodies_reverified_here": False,
            "default_image_changed": False, "actual_kernel_caller_adoption": False,
        },
    }
    encoded = (json.dumps(report, indent=2) + "\n").encode()
    need(len(encoded) <= MAX_BYTES, "bounded result")
    with output.open("xb") as stream:
        stream.write(encoded)
    output.chmod(0o600)
    again, _ = read_data(output)
    need(again == encoded, "saved result readback")
    print(json.dumps({"status": report["status"], "result": identity(encoded),
                      "components": 9, "build_calls": 0, "native_calls": 0}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
