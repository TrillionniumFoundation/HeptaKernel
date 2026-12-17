#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile two fixed vm_stat_account sources twice with the original producer.

The four original compiler processes are the only executable-tool path.
There is no linker, native prelink, model, provider, subject, library or guest
invocation. Exact original Python observation definitions are reused without
changing the original sources, effects, compiler, locks or allowlists.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import stat
import struct
import subprocess
import sys
import time


CATALOG_PATH = "compatibility/linux-vm-stat-account-compile-inputs.json"
CATALOG_BYTES = 14477
CATALOG_SHA = "5e9199799efa7e89954a5caee9760d2815cf5225d74ba940f00c39ab9ddcf57c"
CATALOG_BLOB = "5b85d7dda23e89525898e488c8d2b5d9963b353f"
OWN_PATH = "tools/check_linux_vm_stat_account_objects.py"
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
COMPILER_BYTES = 810457
PROFILES = (
    ("disabled", "shadow-disabled", False,
     "native_linux_vm_stat_account_shadow_disabled",
     "src/linux_vm_stat_account_shadow_disabled.hepta",
     "compatibility/linux-vm-stat-account-shadow-disabled-abi.json",
     "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
     "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27"),
    ("enabled", "shadow-enabled", True,
     "native_linux_vm_stat_account_shadow_enabled",
     "src/linux_vm_stat_account_shadow_enabled.hepta",
     "compatibility/linux-vm-stat-account-shadow-enabled-abi.json",
     "f22a6887e224d9533dc6829eac1f2ec20e4dfbae",
     "04b701c1706e4d9c6d1f4dd13aa827ae747a81446b18d6af0465bcdc94cb826f"),
)
FRAME_FUNCTIONS = frozenset({"need", "identity", "source_signatures", "canonical_object", "compiler_call"})
FRAME_CONSTANTS = frozenset({"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"})
INVENTORY_FUNCTIONS = frozenset({"read", "views_inventory"})
INVENTORY_CONSTANTS = frozenset({"VIEWS_SHA", "VIEWS_BYTES"})


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def receipt_identity(raw):
    row = identity(raw)
    return {"bytes": row["bytes"], "sha256": row["sha256"], "git_blob_sha": row["git_blob"]}


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON")))


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def regular(path):
    need(stat.S_ISREG(path.lstat().st_mode) and not path.is_symlink(), "regular input required: " + str(path))
    return path.read_bytes()


def relative(root, name):
    part = Path(name)
    need(not part.is_absolute() and part.parts and ".." not in part.parts, "unsafe fixed relative path")
    result = root
    for piece in part.parts:
        result = result / piece
        need(not result.is_symlink(), "symlink in fixed source path")
    return result


def fixed(raw, row):
    need(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")}, "full fixed byte identity")


def write_new(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(raw)
        path.chmod(mode)
        need(regular(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode, "saved complete bytes or mode differ")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        need(not path.is_symlink() and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)), "nonregular inventory entry")
        if stat.S_ISREG(mode) and path != root / "report.json":
            result[path.relative_to(root).as_posix()] = {**identity(regular(path)), "mode": stat.S_IMODE(mode)}
    return result


def directory_state(root):
    result = {}
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        need(not path.is_symlink() and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)), "nonregular compiler directory member")
        result[path.relative_to(root).as_posix()] = {
            "kind": "directory" if stat.S_ISDIR(mode) else "file", "mode": stat.S_IMODE(mode)}
    return result


def original_functions(frame_raw, inventory_raw):
    """Load only complete, fixed original definitions; neither old main runs."""
    namespace = dict(Path=Path, ast=ast, hashlib=hashlib, json=json, re=re,
                     struct=struct, subprocess=subprocess, time=time)
    observed = {}
    for label, raw, functions, constants in (
        ("shared-frame", frame_raw, FRAME_FUNCTIONS, FRAME_CONSTANTS),
        ("brk-data", inventory_raw, INVENTORY_FUNCTIONS, INVENTORY_CONSTANTS),
    ):
        text, nodes, seen_functions, seen_constants = raw.decode("utf-8"), [], set(), set()
        definitions = {}
        for node in ast.parse(text).body:
            name = None
            if isinstance(node, ast.FunctionDef) and node.name in functions:
                name = node.name
                need(name not in seen_functions, "duplicate original function")
                seen_functions.add(name)
            elif (isinstance(node, ast.Assign) and len(node.targets) == 1
                  and isinstance(node.targets[0], ast.Name) and node.targets[0].id in constants):
                name = node.targets[0].id
                need(name not in seen_constants, "duplicate original constant")
                seen_constants.add(name)
            if name is not None:
                nodes.append(node)
                definitions[name] = identity(ast.get_source_segment(text, node).encode("utf-8"))
        need(seen_functions == functions and seen_constants == constants, "complete fixed original definition set")
        # The already verified original Python definition nodes are compiled;
        # no HIA source, model module, original main, or generated object is loaded.
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "<original-" + label + "-observation-definitions>",
                     "exec", dont_inherit=True, optimize=0), namespace)
        observed[label] = {"source": identity(raw), "functions": sorted(functions),
                           "constants": sorted(constants), "complete_definition_identities": definitions}
    need(namespace["VIEWS_SHA"] == COMPILER_SHA and namespace["VIEWS_BYTES"] == COMPILER_BYTES,
         "original compiler constant binding")
    return namespace, observed


def observation_abi(abi, source, profile):
    key, model_key, shadow, export, source_path, abi_path, source_blob, source_sha = profile
    need(identity(source)["sha256"] == source_sha and identity(source)["git_blob"] == source_blob,
         "fixed original HIA source")
    need(abi["schema"] == "heptakernel.linux-vm-stat-account-shadow-" + key + "-abi.v1"
         and abi["profile"] == "hepta.hia.program.link-views.v1"
         and abi["source"] == source_path and abi["source_sha256"] == source_sha
         and abi["exports"] == [export] and abi["imports"] == []
         and abi["parameters"] == ["readbuf", "mutbuf"] and abi["root_bytes"] == [48, 32]
         and abi["result"] == "u32" and abi["effects"] == ["read", "write", "trap"]
         and abi["machine_argument_words"] == 4, "complete fixed borrowed-buffer ABI")
    architecture = abi["architecture"]
    need(architecture["CONFIG_X86_USER_SHADOW_STACK"] is shadow
         and architecture["CONFIG_STACK_GROWSUP"] is False
         and architecture["CONFIG_ARM64_GCS"] is False and architecture["CONFIG_RISCV_USER_CFI"] is False
         and architecture["data_model"] == "LP64" and architecture["long_bits"] == 64
         and architecture["unsigned_long_bits"] == 64, "explicit fixed configuration profile")
    source_counts = abi["source_inventory"]
    need(source_counts["functions"] == 5 and source_counts["blocks"] == 23
         and source_counts["local_call_sites"] == 12 and source_counts["imported_call_sites"] == 0
         and source_counts["total_instructions"] == 109 and source_counts["range_borrows"] == 0
         and source_counts["maximum_function_machine_argument_words"] == 4, "fixed complete source inventory")
    authored = {
        "magic": "HIALVW01", "version": 1, "section": ".hia.abi", "record_count": 1,
        "record_stride": 320, "expected_section_bytes": 352, "expected_export_kind": 2,
        "parameter_type_codes": [6, 7], "result_type_code": 3, "effects_mask": 14,
        "contract": 1, "expected_imported_call_sites": 0, "observed_object_exists": False,
        "exports": [{"name": export, "kind": 2, "parameters": ["readbuf", "mutbuf"],
                     "result": "u32", "effects": 14, "contract": 1, "call_sites": 0}], "imports": [],
    }
    need(abi["metadata"] == authored, "all authored metadata fields; effects must be 14")
    metadata = {
        "contract": 1, "magic": "HIALVW01", "section": ".hia.abi", "records": 1,
        "external_calls": 0, "expected_metadata_bytes": 352,
        "source_export_order": [export], "source_import_order": [],
        "exports": {export: {"parameters": [6, 7], "result": 3, "effects": 14, "call_sites": 0}},
        "imports": {},
    }
    # A pure reader dictionary for the original generic observation function.
    # The authored ABI and compiler source bytes are preserved unchanged.
    return {"source_sha256": source_sha, "source_counts": {"functions": 5, "calls": 12}, "metadata": metadata}


def prerequisites(sources, roles):
    def raw(role):
        return sources[roles[role]]
    source_review, driver_review = exact_json(raw("source_review")), exact_json(raw("model_driver_review"))
    need(source_review["schema"] == "heptakernel.linux-vm-stat-account-independent-source-review.v1"
         and source_review["status"] == "STATIC_SOURCE_REVIEW_PASS" and source_review["blocking_findings"] == [],
         "closed source review")
    need(driver_review["schema"] == "heptakernel.linux-vm-stat-account-model-driver-independent-static-review.v1"
         and driver_review["status"] == "STATIC_DRIVER_REVIEW_PASS" and driver_review["blocking_findings"] == [],
         "closed original-model driver review")
    need(driver_review["inputs"]["driver"]["sha256"] == identity(raw("original_model_driver_as_data"))["sha256"]
         and driver_review["inputs"]["original_model_core"]["sha256"] == identity(raw("original_source_model_as_data"))["sha256"],
         "reviewed model driver and original core binding")
    delivery = exact_json(raw("source_manifest"))
    need(delivery["schema"] == "heptakernel.linux-vm-stat-account-source-delivery.v1"
         and len(delivery["files"]) == 33 and delivery["counts"]["pinned_input_files"] == 22
         and delivery["counts"]["pinned_input_bytes"] == 589044, "original source-delivery closure")
    original = {row["path"]: receipt_identity(sources[row["path"]]) for row in delivery["files"]}
    need(len(original) == 33 and sum(row["bytes"] for row in original.values()) == 846105,
         "complete original source input inventory")
    for row in delivery["files"]:
        need(original[row["path"]] == {k: row[k] for k in ("bytes", "sha256", "git_blob_sha")},
             "unchanged authored source-delivery member")
    author = exact_json(raw("actual_author_report"))
    need(author["schema"] == "heptakernel.linux-vm-stat-account-author-check.v1" and author["status"] == "PASS"
         and author["author_processes_started"] == 2 and author["Python_AST_parses"] == 1
         and author["input_count"] == 33 and author["input_bytes"] == 846105
         and author["generated_product_files"] == 8
         and author["all_generated_files_equal_original_frozen_bytes"] is True
         and author["all_inputs_and_retained_outputs_final_byte_readback"] is True, "actual deterministic-author receipt")
    need({r["path"]: {k: r[k] for k in ("bytes", "sha256", "git_blob_sha")}
          for r in author["input_files"]} == original, "author complete source identities")
    need(author["author"] == receipt_identity(sources["tools/author_linux_vm_stat_account.py"])
         and [c["mode"] for c in author["commands"]] == ["write", "check"]
         and all(c["started"] is True and c["exit_code"] == 0 for c in author["commands"]),
         "actual original-author generation and check")
    for key in ("HIA_source_interpreter_calls", "native_compiler_invocations", "linker_invocations",
                "native_subject_entries", "provider_entries", "native_library_loads", "guest_executions"):
        need(author[key] == 0, "author receipt scope")
    model = exact_json(raw("actual_source_model_report"))
    need(model["schema"] == "heptakernel.linux-vm-stat-account-source-model.v1"
         and model["status"] == "SOURCE_MODEL_CHECKS_PASS"
         and model["source_model_export_calls_started"] == model["source_model_export_returns"]
         == model["completed_compared_cases"] == 2866
         and model["model_contract_attempts"] == model["model_contract_refusals"] == 8
         and model["contract_stream"]["source_entries"] == 0, "actual original source-model count attribution")
    need(model["driver"] == receipt_identity(raw("original_model_driver_as_data"))
         and model["model_core"] == receipt_identity(raw("original_source_model_as_data"))
         and model["source_review"] == receipt_identity(raw("source_review"))
         and model["source_manifest"] == receipt_identity(raw("source_manifest"))
         and model["model_core_source_modified"] is False
         and model["all_input_and_artifact_bytes_reread"] is True
         and len(model["inputs"]) == 37 and len(model["artifacts"]) == 40,
         "actual model identity and original evidence closure")
    expected_inputs = {"repository/" + path: ident for path, ident in original.items()}
    expected_inputs.update({
        "repository/" + roles["source_manifest"]: receipt_identity(raw("source_manifest")),
        "driver.py": receipt_identity(raw("original_model_driver_as_data")),
        "source-model.py": receipt_identity(raw("original_source_model_as_data")),
        "independent-source-review.json": receipt_identity(raw("source_review")),
    })
    need({path: {k: row[k] for k in ("bytes", "sha256", "git_blob_sha")}
          for path, row in model["inputs"].items()} == expected_inputs, "all actual model input identities")
    need(model["statuses"] == {"shadow-disabled:0": 1280, "shadow-disabled:1": 153,
                               "shadow-enabled:0": 1280, "shadow-enabled:1": 153}
         and model["model_byte_reads"] == 122880 and model["model_byte_stores"] == 81920
         and model["total_source_model_steps"] == 3650281 and model["maximum_case_steps"] == 1435
         and model["maximum_call_depth"] == 2, "actual bounded model observations")
    for key in ("native_compiler_invocations", "linker_invocations", "native_subject_entries",
                "provider_entries", "native_library_loads", "guest_runs", "source_author_invocations"):
        need(model[key] == 0, "model receipt scope")
    need(model["runtime_activation"] is False and model["live_atomic_or_volatile_publication"] is False
         and model["live_mm_or_counter_authority_authenticated"] is False, "no broader model qualification")
    for key, model_key, shadow, export, source_path, abi_path, blob, digest in PROFILES:
        observed = model["profiles"][model_key]
        need(observed["source"] == receipt_identity(sources[source_path])
             and observed["abi"] == receipt_identity(sources[abi_path]), "same modeled and compiled source/ABI")
    saved_review = exact_json(raw("actual_saved_model_review"))
    need(saved_review["schema"] == "heptakernel.linux-vm-stat-account-independent-saved-review.v1"
         and saved_review["status"] == "PASS" and saved_review["blocking_findings"] == []
         and saved_review["original_report"] == receipt_identity(raw("actual_source_model_report"))
         and saved_review["complete_cases_reviewed"] == 2866
         and saved_review["pre_entry_contract_refusals_reviewed"] == 8
         and saved_review["case_stream"] == model["case_stream"]
         and saved_review["contract_stream"] == model["contract_stream"], "independent saved-data review of the same complete model streams")
    need(saved_review["all_inputs_final_byte_reread"] is True
         and saved_review["all_before_and_after_allocation_hashes_recomputed"] is True
         and saved_review["all_ordered_access_event_digests_recomputed"] is True
         and saved_review["independent_signed_delta_and_branch_priority"] is True
         and saved_review["model_steps_independently_reexecuted"] is False
         and all(value == 0 for value in saved_review["execution"].values()), "saved-data review scope")
    return {"source_review": identity(raw("source_review")), "model_driver_review": identity(raw("model_driver_review")),
            "actual_author_report": identity(raw("actual_author_report")),
            "actual_source_model_report": identity(raw("actual_source_model_report")),
            "independent_saved_data_review": identity(raw("actual_saved_model_review")),
            "source_model_report_bound_without_replay": True, "source_model_entries_in_this_run": 0,
            "raw_model_trace_replayed_in_this_run": False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--views-compiler-dir", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python with -I -S -B")
    source_root = args.source_root.resolve(strict=True)
    compiler_root = args.views_compiler_dir.resolve(strict=True)
    output = args.output.resolve()
    need(source_root.is_dir() and compiler_root.is_dir(), "input directories required")
    need(output.is_relative_to(Path("/tmp").resolve()) and output != Path("/tmp").resolve(),
         "fresh output must be below /tmp")
    need(not output.is_relative_to(source_root) and not output.is_relative_to(compiler_root),
         "output must be separate from original inputs")
    need(not args.output.exists() and not args.output.is_symlink() and not output.exists(), "fresh output directory")
    need(Path(__file__).resolve(strict=True) == relative(source_root, OWN_PATH),
         "run the observer from its complete frozen source root")
    output.mkdir(parents=True)
    report = {
        "schema": "heptakernel.linux-vm-stat-account-original-objects.v1", "status": "STARTED",
        "source_root": str(source_root), "original_toolchain_root": str(compiler_root), "output": str(output),
        "commands": [], "profiles": {}, "inputs": {},
        "scope": {"linker_calls": 0, "native_prelink_entries": 0, "source_model_entries": 0,
                  "source_author_invocations": 0, "subject_entries": 0, "provider_entries": 0,
                  "library_loads": 0, "guest_executions": 0, "bootstrap_invocations": 0,
                  "objdump_invocations": 0, "runtime_activation": False, "compiler_or_lock_modified": False,
                  "source_or_ABI_modified": False, "machine_relation_qualified": False,
                  "component_stack_qualified": False, "caller_disjointness_qualified": False,
                  "live_MM_or_counter_authority_qualified": False, "full_linux_acceptance": "HOLD"},
    }
    original_bytes, retained_bytes = {}, {}
    source_identities, source_bytes, roles = {}, {}, {}
    try:
        def take(name, path, expected=None):
            need(name not in original_bytes, "duplicate input label")
            raw = regular(path)
            if expected is not None:
                fixed(raw, expected)
            original_bytes[name] = (path, raw, stat.S_IMODE(path.stat().st_mode))
            source_identities[name] = {"path": str(path), **identity(raw)}
            return raw

        def keep(name, raw, mode=0o600):
            path = relative(output, name)
            need(name not in retained_bytes, "duplicate retained output")
            write_new(path, raw, mode)
            retained_bytes[name] = (raw, mode)
            return path

        own_raw = take(OWN_PATH, relative(source_root, OWN_PATH))
        catalog_raw = take(CATALOG_PATH, relative(source_root, CATALOG_PATH),
                           {"bytes": CATALOG_BYTES, "sha256": CATALOG_SHA, "git_blob": CATALOG_BLOB})
        catalog = exact_json(catalog_raw)
        need(catalog["schema"] == "heptakernel.linux-vm-stat-account-fixed-compile-inputs.v1"
             and catalog["input_count"] == 45 and len(catalog["files"]) == 45
             and catalog["source_delivery_files"] == 33 and catalog["source_delivery_bytes"] == 846105
             and catalog["compiler_input_count"] == 43 and catalog["profiles"] == ["disabled", "enabled"]
             and catalog["compiler_sha256"] == COMPILER_SHA and catalog["compiler_bytes"] == COMPILER_BYTES,
             "complete fixed compilation catalog")
        original_source_members = set()
        for row in catalog["files"]:
            name, role = row["path"], row["role"]
            need(name not in source_bytes and name not in (OWN_PATH, CATALOG_PATH), "unique catalog member")
            source_bytes[name] = take(name, relative(source_root, name), row)
            if role == "frozen_source_delivery":
                original_source_members.add(name)
            else:
                need(role not in roles, "unique fixed dependency role")
                roles[role] = name
        need(len(source_identities) == 47 and len(original_source_members) == 33
             and sum(map(len, source_bytes.values())) == 1260720,
             "all exact source files and dependency bytes")
        need(set(roles) == {"source_manifest", "original_inventory_observer", "original_object_observer",
                           "original_views_toolchain_receipt", "source_review", "model_driver_review",
                           "actual_author_report", "actual_source_model_report", "original_model_driver_as_data",
                           "original_source_model_as_data", "actual_saved_model_review", "observer_document"}, "closed dependency roles")
        report["prerequisites"] = prerequisites(source_bytes, roles)
        need({row["path"] for row in exact_json(source_bytes[roles["source_manifest"]])["files"]}
             == original_source_members, "exact source-delivery membership")
        for name, (path, raw, mode) in original_bytes.items():
            keep("inputs/source/" + name, raw)
        helpers, definitions = original_functions(source_bytes[roles["original_object_observer"]],
                                                   source_bytes[roles["original_inventory_observer"]])
        report["readonly_original_observation_definitions"] = definitions
        report["original_Python_observation_definitions_loaded_from_verified_bytes"] = True
        prior = exact_json(source_bytes[roles["original_views_toolchain_receipt"]])
        need(prior["schema"] == "heptakernel.disk-init-task-owner-compile.v1"
             and prior["status"] == "PASS" and prior["native_compilations"] == 2,
             "historical original views receipt")
        before_directory = directory_state(compiler_root)
        before = helpers["views_inventory"](compiler_root, prior)
        need(len(before) == 43 and {name for name, state in before_directory.items() if state["kind"] == "file"}
             == set(before), "exact original 43-file compiler directory")
        for name, expected in before.items():
            raw = regular(relative(compiler_root, name))
            fixed(raw, expected)
            original_bytes["compiler/" + name] = (relative(compiler_root, name), raw,
                                                   stat.S_IMODE((compiler_root / name).stat().st_mode))
            keep("inputs/toolchain/" + name, raw)
        lock_name = "inputs/compatibility/hia-link-views-toolchain-lock.json"
        source_lock = "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json"
        need(original_bytes["compiler/" + lock_name][1] == source_bytes[source_lock], "same original source ABI/compiler lock")
        compiler_raw = original_bytes["compiler/compiler-rebuilt-2"][1]
        need(len(compiler_raw) == COMPILER_BYTES and identity(compiler_raw)["sha256"] == COMPILER_SHA,
             "exact original executable image")
        binary = keep("inputs/original-compiler", compiler_raw, 0o500)
        report["original_compiler"] = identity(compiler_raw)
        report["original_toolchain_files"] = before
        report["original_toolchain_directory_state"] = before_directory
        config = {"source_profile": "hepta.hia.program.link-views.v1", "contract": 1,
                  "section": ".hia.abi", "magic": "HIALVW01", "records": 1,
                  "external_calls": 0, "exports": 1, "producer": COMPILER_SHA}
        for profile in PROFILES:
            key, model_key, shadow, export, source_path, abi_path, source_blob, source_sha = profile
            source, abi_raw = source_bytes[source_path], source_bytes[abi_path]
            observed_abi = observation_abi(exact_json(abi_raw), source, profile)
            signatures = helpers["source_signatures"](source, observed_abi, config)
            folder = output / key
            folder.mkdir()
            state = {
                "export": export, "explicit_shadow_stack_configuration": shadow,
                "source": identity(source), "source_abi": identity(abi_raw),
                "expected_signatures": signatures, "observation_metadata": observed_abi["metadata"],
                "source_argument_words": 4, "source_local_call_sites": 12,
                "source_abi_bytes_unchanged": True, "original_compiler": identity(compiler_raw),
                "complete_outputs_identical": False,
            }
            report["profiles"][key] = state
            need(regular(binary) == compiler_raw and stat.S_IMODE(binary.stat().st_mode) == 0o500,
                 "original compiler copy before first invocation")
            first = helpers["compiler_call"](binary, source, folder, "compile-1", report)
            need(regular(binary) == compiler_raw, "original compiler copy before second invocation")
            second = helpers["compiler_call"](binary, source, folder, "compile-2", report)
            need(first == second, "two complete original compiler outputs differ: " + key)
            keep(key + "/original.o", first)
            state["object"] = identity(first)
            state["canonical_layout"] = helpers["canonical_object"](first, observed_abi["metadata"], config)
            state["complete_outputs_identical"] = True
            state["complete_canonical_object_and_metadata_checked"] = True
            state["native_object_entries"] = 0
        need(len(report["commands"]) == 4, "exactly four original compiler attempts")
        for index, command in enumerate(report["commands"]):
            key = PROFILES[index // 2][0]
            label = "compile-" + str(index % 2 + 1)
            need(command["started"] is True and command["exit_code"] == 0
                 and command["argv"] == [str(binary)] and command["cwd"] == str(output / key)
                 and command["label"] == label and command["environment"] == {"PATH": "", "LC_ALL": "C"}
                 and command["stdin"] == report["profiles"][key]["source"]
                 and command["timeout_seconds"] == 120, "fixed original compiler command identity")
            for stream in ("stdout", "stderr"):
                path = output / key / (label + "." + stream)
                need(identity(regular(path)) == command[stream], "original command stream identity changed")
            need(command["stderr"]["bytes"] == 0
                 and regular(output / key / (label + ".stdout")) == retained_bytes[key + "/original.o"][0],
                 "complete retained object differs from original stdout")
        need(helpers["views_inventory"](compiler_root, prior) == before
             and directory_state(compiler_root) == before_directory, "complete original toolchain or permissions changed")
        for name, (path, raw, mode) in original_bytes.items():
            need(regular(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode, "original input changed: " + name)
        for name, (raw, mode) in retained_bytes.items():
            path = relative(output, name)
            need(regular(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode, "retained input/output changed: " + name)
        report["inputs"] = source_identities
        report["source_input_count"] = 47
        report["source_dependency_count"] = 45
        report["original_toolchain_files_reread"] = 43
        report["actual_original_compiler_calls"] = 4
        report["successful_original_compiler_calls"] = 4
        report["source_and_original_toolchain_permissions_unchanged"] = True
        report["all_inputs_reread"] = True
        report["original_command_streams_reread_unchanged"] = True
        report["artifacts"] = inventory(output)
        need(len(report["artifacts"]) == 101 and report["artifacts"] == inventory(output),
             "complete exact 101-artifact final inventory")
        report["status"] = "PASS"
        write_new(output / "report.json", json_bytes(report))
        print(json.dumps({"status": "PASS", "actual_original_compiler_calls": 4,
                          "profiles": {key: report["profiles"][key]["object"] for key in ("disabled", "enabled")},
                          "linker_calls": 0, "source_model_entries": 0, "subject_entries": 0}), flush=True)
        return 0
    except BaseException as exc:
        # This directory was freshly created by this invocation. Remove any
        # unverified own PASS before secondary inventory or failure output.
        cleanup = []
        try:
            (output / "report.json").unlink(missing_ok=True)
        except BaseException as secondary:
            cleanup.append({"stage": "remove_unverified_report", "type": type(secondary).__name__, "error": str(secondary)})
        report.update(status="FAILED", error_type=type(exc).__name__, error=str(exc), inputs=source_identities,
                      compiler_invocation_attempts=len(report["commands"]),
                      actual_original_compiler_calls=sum(c.get("started") is True for c in report["commands"]))
        try:
            report["artifacts"] = inventory(output)
        except BaseException as secondary:
            cleanup.append({"stage": "failure_inventory", "type": type(secondary).__name__, "error": str(secondary)})
        report["secondary_failures"] = cleanup
        try:
            write_new(output / "report.json", json_bytes(report))
        except BaseException as secondary:
            cleanup.append({"stage": "write_or_verify_FAILED", "type": type(secondary).__name__, "error": str(secondary)})
            try:
                (output / "report.json").unlink(missing_ok=True)
            except BaseException as cleanup_error:
                cleanup.append({"stage": "remove_partial_FAILED", "type": type(cleanup_error).__name__, "error": str(cleanup_error)})
        print(json.dumps({"status": "FAILED", "error_type": type(exc).__name__, "error": str(exc),
                          "actual_original_compiler_calls": report["actual_original_compiler_calls"],
                          "secondary_failures": cleanup, "subject_entries": 0}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
