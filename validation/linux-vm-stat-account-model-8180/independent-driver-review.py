#!/usr/bin/env python3
"""Read-only AST, byte-identity and arithmetic review; never load reviewed code."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re


DRIVER = (45448, "30856b87dc53ce0c25d06e760429f75dc5b4b984970dfd6e29b3fbdc8315bff0",
          "e31426a5df092af9f55e70ed14cc5d2022f304a7")
CORE = (44786, "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
        "17640f77dd5ccaeb1a67042ca2006145cf1b286d")
SOURCE_REVIEW = (42459, "b147965578b6223c567303623a457d81b62e8fbfa77d13c38fce0bbd6ab50b24",
                 "caab6f3c41d18713d9d39478f010403aa7262ec3")
MANIFEST = (20519, "3b29501d961d3c0c4b249903aacee8eaef6d713a23b635f92737f43d9dbefaa2",
            "dd11be8604b8bb5dec381f89e7560583c050723d")
MANIFEST_PATH = "validation/linux-vm-stat-account-source-8180/delivery-manifest.json"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def check(raw, expected):
    got = identity(raw)
    require((got["bytes"], got["sha256"], got["git_blob_sha"]) == expected, "fixed complete-byte identity")
    return got


def section(text, tree, name):
    rows = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == name]
    require(len(rows) == 1, "unique declaration " + name)
    return rows[0], ast.get_source_segment(text, rows[0])


def literal_assignments(tree):
    result = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            if isinstance(n.value, (ast.Constant, ast.Tuple, ast.List, ast.Dict)):
                try:
                    result[n.targets[0].id] = ast.literal_eval(n.value)
                except (ValueError, TypeError):
                    pass
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--driver", type=Path, required=True)
    ap.add_argument("--core", type=Path, required=True)
    ap.add_argument("--source-review", type=Path, required=True)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    require(not args.output.exists(), "fresh review output")
    args.output.mkdir(parents=True)
    retained = {}

    def take(label, path, expected):
        require(path.is_file() and not path.is_symlink(), "regular input " + label)
        raw = path.read_bytes()
        ident = check(raw, expected)
        retained[label] = (path, raw, ident)
        return raw

    driver = take("driver", args.driver, DRIVER)
    core = take("original_model_core", args.core, CORE)
    source_review = take("independent_source_review", args.source_review, SOURCE_REVIEW)
    manifest_bytes = take("source_delivery_manifest", args.source_root / MANIFEST_PATH, MANIFEST)
    delivery = json.loads(manifest_bytes)
    require(delivery["schema"] == "heptakernel.linux-vm-stat-account-source-delivery.v1", "source manifest schema")
    require(len(delivery["files"]) == 33 and delivery["counts"]["pinned_input_files"] == 22, "source closure counts")
    source_files = {}
    for row in delivery["files"]:
        name = row["path"]
        require(not Path(name).is_absolute() and ".." not in Path(name).parts and name not in source_files, "source path")
        source_files[name] = take(name, args.source_root / name,
                                  (row["bytes"], row["sha256"], row["git_blob_sha"]))
    require(sum(map(len, source_files.values())) == 846105, "whole source bytes")
    source_result = json.loads(source_review)
    require(source_result["schema"] == "heptakernel.linux-vm-stat-account-independent-source-review.v1"
            and source_result["status"] == "STATIC_SOURCE_REVIEW_PASS"
            and source_result["blocking_findings"] == [], "frozen closed source review")

    text, core_text = driver.decode("ascii"), core.decode("ascii")
    tree, core_tree = ast.parse(text), ast.parse(core_text)
    constants = literal_assignments(tree)
    for key, value in {
        "CORE_SHA": CORE[1], "CORE_BLOB": CORE[2],
        "MANIFEST_SHA": MANIFEST[1], "MANIFEST_BLOB": MANIFEST[2],
        "SOURCE_REVIEW_SHA": SOURCE_REVIEW[1], "SOURCE_REVIEW_BLOB": SOURCE_REVIEW[2],
        "EXPECTED_CASES_PER_PROFILE": 1433, "EXPECTED_SUCCESS_PER_PROFILE": 1280,
        "EXPECTED_SHAPE_REFUSALS_PER_PROFILE": 153, "STEP_LIMIT": 10000, "DEPTH_LIMIT": 4,
    }.items():
        require(constants[key] == value, "driver constant " + key)
    imports = sorted(n.names[0].name if isinstance(n, ast.Import) else n.module
                     for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom)))
    require(imports == sorted(["__future__", "argparse", "collections", "gzip", "hashlib", "json",
                               "pathlib", "stat", "struct", "sys", "types"]), "closed stdlib imports")
    forbidden_names = {"eval", "__import__", "ctypes", "subprocess", "mmap", "os", "runpy", "importlib"}
    require(not any(isinstance(n, ast.Name) and n.id in forbidden_names for n in ast.walk(tree)), "no alternate executable path")
    dynamic = [(n.func.id, n.lineno, ast.unparse(n)) for n in ast.walk(tree)
               if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"exec", "compile"}]
    require(len(dynamic) == 2 and {x[0] for x in dynamic} == {"exec", "compile"}, "one verified core load")
    require("exec(compile(core, module.__file__, 'exec'), module.__dict__)" in [x[2] for x in dynamic], "only original Python core compiled")
    main_node, main_text = section(text, tree, "main")
    require(main_text.index("identity(core)") < main_text.index("exec(compile(core")
            and main_text.index("identity(review)") < main_text.index("exec(compile(core")
            and main_text.index("for item in manifest[\"files\"]") < main_text.index("exec(compile(core"), "all fixed inputs before model load")
    require('review_record["status"] == "STATIC_SOURCE_REVIEW_PASS"' in main_text
            and 'review_record["blocking_findings"] == []' in main_text, "resolved initial status mismatch")
    require('model_registered = False' in main_text and 'if model_registered:' in main_text,
            "only unregister module created by this driver")
    public_calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr == "call_export"]
    require(len(public_calls) == 2, "closed positive and negative call sites")
    _, run_text = section(text, tree, "run_case")
    _, alias_text = section(text, tree, "run_contract_check")
    require('tracker["source_model_export_calls_started"] += 1' in run_text
            and 'tracker["source_model_export_returns"] += 1' in run_text,
            "source returns independently counted")
    require('tracker["model_contract_attempts"] += 1' in alias_text
            and 'except module.ContractRefusal' in alias_text
            and 'receipt["steps"] == 0' in alias_text, "pre-entry alias refusal separate")

    # An independently written numeric relation, not execution of any driver
    # function, fixture generator, HIA parser, or source model.
    modulus = 1 << 64
    flag_bits = (1, 2, 3, 8, 37)
    categories = {}
    relation_witnesses = 0
    for shadow in (False, True):
        totals = {"none": 0, "exec": 0, "stack": 0, "data": 0}
        for projection in range(32):
            flags = sum(1 << bit for i, bit in enumerate(flag_bits) if projection & (1 << i))
            literal_c = ("exec" if flags & 262 == 4 else
                         "stack" if flags & 256 == 256 or (shadow and flags & (1 << 37)) else
                         "data" if flags & 266 == 2 else "none")
            booleans = ("exec" if bool(flags & 4) and not bool(flags & 2) and not bool(flags & 256) else
                        "stack" if bool(flags & 256) or (shadow and bool(flags & (1 << 37))) else
                        "data" if bool(flags & 2) and not bool(flags & 8) and not bool(flags & 256) else "none")
            require(literal_c == booleans, "independent C mask and Boolean projection")
            totals[literal_c] += 1
            for old in (0, 1, 17, (1 << 63), modulus - 1):
                for bits in (0, 1, modulus - 1, modulus - 2, 1 << 63, (1 << 63) - 1):
                    signed = bits if bits < (1 << 63) else bits - modulus
                    require((old + signed) % modulus == (old + bits) & (modulus - 1), "signed to unsigned LP64 modulo")
                    relation_witnesses += 1
        categories["shadow-enabled" if shadow else "shadow-disabled"] = totals
    require(relation_witnesses == 1920, "ordinary integer relation count")
    require(categories == {"shadow-disabled": {"none": 8, "exec": 4, "stack": 16, "data": 4},
                           "shadow-enabled": {"none": 4, "exec": 4, "stack": 22, "data": 2}}, "mask priority coverage")
    planned = {"flag_delta_projection": 32 * 3 * 6, "all_word_bits": 6 * 64,
               "all_flag_bits": 4 * 64, "shape": 14 * 11 - 1,
               "zero_delta_full_write": 8 * 3, "same_backing_disjoint": 4 * 4,
               "persistent_snapshot_sequence": 3 * 8}
    require(sum(planned.values()) == 1433 and sum(v for k, v in planned.items() if k != "shape") == 1280,
            "independent fixture arithmetic")
    for profile in constants["PROFILES"]:
        raw = source_files[profile["source"]]
        require(identity(raw)["sha256"] == profile["source_sha"]
                and identity(raw)["git_blob_sha"] == profile["source_blob"], "exact modeled HIA source")
        abi = json.loads(source_files[profile["abi"]])
        require(abi["parameters"] == ["readbuf", "mutbuf"] and abi["root_bytes"] == [48, 32]
                and abi["result"] == "u32" and abi["machine_argument_words"] == 4
                and abi["effects"] == ["read", "write", "trap"] and abi["imports"] == []
                and abi["architecture"]["CONFIG_X86_USER_SHADOW_STACK"] is profile["shadow"], "source ABI/profile")
        require(len(re.findall(rb"(?m)^fn ", raw)) == 5
                and len(re.findall(rb"(?m)^block ", raw)) == 23, "whole frozen source structure")
    _, oracle_text = section(text, tree, "oracle")
    require('signed=True' in oracle_text and 'if len(observation) != 48 or len(before) != 32:' in oracle_text
            and 'return 1, before, "shape"' in oracle_text, "independent signed oracle and shape no-effect path")
    _, allocations_text = section(text, tree, "allocations")
    require('not module.overlap(views[0], views[1])' in allocations_text
            and '"mutable": False' in allocations_text and '"mutable": True' in allocations_text,
            "strict positive borrowed-root contract")
    _, receipt_text = section(text, tree, "validate_receipt")
    for phrase in ('receipt["buffer_byte_reads"] == {}', 'receipt["buffer_byte_writes"] == {}',
                   'receipt["buffer_byte_reads"] == {"observation": 48}',
                   'receipt["buffer_byte_writes"] == {"output": 32}',
                   'receipt["access_event_sha256"] == expected_event_sha('):
        require(phrase in receipt_text, "exact receipt observation " + phrase)
    _, event_text = section(text, tree, "expected_event_sha")
    require(event_text.index('enumerate(observation)') < event_text.index('enumerate(expected)'),
            "48 ordered reads before 32 ordered writes")
    machine, _ = section(core_text, core_tree, "Machine")
    core_methods = {n.name: n for n in machine.body if isinstance(n, ast.FunctionDef)}
    access_source = ast.get_source_segment(core_text, core_methods["access_event"])
    call_source = ast.get_source_segment(core_text, core_methods["call_export"])
    require('f"{kind}:{view.label}:{absolute}:{value}\\n"' in access_source
            and 'check_values(self.program.functions[name].params, values)' in call_source
            and call_source.index('check_values(') < call_source.index('return self.call_internal('),
            "unchanged core event format and pre-entry contract")
    require('after == [bytes(raw) for raw in target]' in run_text, "complete allocations including guards")
    require('replay_fixtures[profile["key"]].hexdigest()' in main_text
            and 'replay_hash.digest() == decoded_hash.digest()' in main_text
            and 'contract_replay_hash.digest() == contract_hash.digest()' in main_text,
            "saved actual roots and raw decompressed streams reread")
    require('read_regular(Path(item["path"])) == item["raw"]' in main_text
            and 'read_regular(Path(item["retained"])) == item["raw"]' in main_text
            and 'fixed(read_regular(output / name), expected)' in main_text,
            "all original/retained inputs and output inventory reread")
    _, save_text = section(text, tree, "save")
    require('path.open("xb")' in save_text and 'path.read_bytes() == raw' in save_text
            and 'except BaseException:' in save_text and 'path.unlink(missing_ok=True)' in save_text,
            "fresh raw report byte write and unverified-file cleanup")
    require('except BaseException as exc:' in main_text
            and main_text.index('(output / "report.json").unlink(missing_ok=True)', main_text.index('except BaseException as exc:'))
            < main_text.index('report.update(status="FAILED"'), "failure cleanup precedes failure receipt")
    for path, raw, ident in retained.values():
        require(path.read_bytes() == raw and identity(raw) == ident, "complete final review input reread")
    result = {
        "schema": "heptakernel.linux-vm-stat-account-model-driver-independent-static-review.v1",
        "status": "STATIC_DRIVER_REVIEW_PASS", "blocking_findings": [], "nonblocking_findings": [],
        "review_kind": "Full-source manual review supported by exact bytes, AST and independently written integer arithmetic; not a formal Python proof.",
        "reviewer": identity(Path(__file__).read_bytes()),
        "actual_review_actions": {"driver_AST_parses": 1, "original_core_AST_parses": 1,
                                  "complete_input_paths_read_twice": len(retained),
                                  "ordinary_integer_relation_witnesses": relation_witnesses,
                                  "reviewed_driver_imports_or_runs": 0, "source_model_loads_or_runs": 0,
                                  "HIA_entries": 0, "author_runs": 0, "compiler_invocations": 0,
                                  "linker_invocations": 0, "native_subject_or_provider_entries": 0,
                                  "native_library_loads": 0, "guest_runs": 0, "reference_updates": 0},
        "planned_not_observed_campaign": {"source_entries_and_returns": 2866, "success_returns": 2560,
                                          "shape_refusal_returns": 306, "pre_entry_alias_contract_attempts": 8,
                                          "source_entries_for_alias_contract_checks": 0,
                                          "total_attempts": 2874, "ordinary_cases_per_profile": planned,
                                          "success_byte_reads": 122880, "success_byte_stores": 81920,
                                          "step_limit_per_entry": 10000, "depth_limit_per_entry": 4},
        "manual_conclusions": [
            "Both exact 48-byte input/32-byte output profiles and all 33 source-package files are bound before loading the original 17640 Python model bytes.",
            "Only the original model Python module is executed by the candidate. HIA source bytes go solely to its explicit parser; there is no compiler, linker, native library, provider or guest path.",
            "The independent oracle decodes npages as signed i64 and uses Python modulo64; the frozen HIA instead adds the unsigned bit pattern. Total update and exec, stack, data priority agree with the pinned C projection.",
            "Complete allocations, readonly roots, mutable output and all surrounding guards are compared. Same-backing positive views remain disjoint; illegal overlap is a separate original-model caller-contract refusal before source entry.",
            "Shape failures require no loads/stores and only shape/refused blocks. Success requires all 48 ordered input reads before all 32 ordered output writes, using the pinned core event digest and exact per-function/per-block observations.",
            "Six eight-step sequences chain actual prior output counter snapshots into the next input; allocations are freshly created each call. This does not claim persistent object identity or live-MM lifetime.",
            "The raw JSONL gzip records contain full before/after allocated bytes and identities. Replay recomputes numeric results and compares canonical fixture digests, complete decompressed stream hashes and counts without new source calls.",
            "The report uses exclusive creation and complete-byte readback. Catchable failures remove an unverified own report before attempting FAILED output; a failed save removes its partial output.",
        ],
        "resolved_pre_freeze_findings": [{"issue": "Draft expected source review status PASS rather than STATIC_SOURCE_REVIEW_PASS.",
                                         "resolution": "Final e314 pins caab and requires the exact schema, final status and empty blocking findings."}],
        "limits": [
            "No proposed campaign has been run by this reviewer; planned counts are not observed returns.",
            "The original source-model and Python/filesystem behavior remain trust premises; event digests are observations from that unchanged model, not an independent native machine trace.",
            "No runtime configuration, VMA validity, authentic MM counters, ownership, lifetime or synchronization is established.",
            "No atomic/volatile publication, compiler qualification, machine-code relation, stack bound, live mapping transition or full Linux acceptance is claimed.",
        ],
        "inputs": {label: {"path": str(p), **ident} for label, (p, raw, ident) in retained.items()},
    }
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    output = args.output / "review.json"
    try:
        with output.open("xb") as f:
            f.write(raw)
        require(output.read_bytes() == raw, "raw final review write/readback")
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    print(json.dumps({"status": result["status"], "report": identity(raw),
                      "reviewed_inputs": len(retained), "driver_or_model_calls": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
