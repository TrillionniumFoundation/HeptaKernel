#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only binding for the fixed RLIMIT_DATA snapshot view component."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-data-rlimit-snapshot-compile.v1"
CHECKER = "tools/check_disk_init_data_rlimit_snapshot_compile.py"
WORKFLOW = ".github/workflows/native-hia-data-rlimit-snapshot.yml"
SOURCE = "src/disk_init_data_rlimit_snapshot.hepta"
ABI = "compatibility/disk-init-data-rlimit-snapshot-abi.json"
PROOF = "compatibility/disk-init-data-rlimit-snapshot-static-proof.json"
EXPORT = "native_disk_init_data_rlimit_snapshot"
SOURCE_BYTES = 11830
SOURCE_SHA = "58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7"
PROFILE = "hepta.hia.program.link-views.v1"
if Path(__file__).is_symlink():
    raise SystemExit("checker entry must be a regular source file")
CHECKER_LOADED_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
CORE_PATH = ROOT / "tools/hia_linux_views_compile.py"
CORE_SHA = "bd4329d077b697c24a4575c74563e0458dbc79b73fedbfdad20b581101f367ad"
if CORE_PATH.is_symlink():
    raise SystemExit("frozen shared views compile-only core is symbolic")
_CORE_SOURCE_BYTES = CORE_PATH.read_bytes()
if hashlib.sha256(_CORE_SOURCE_BYTES).hexdigest() != CORE_SHA:
    raise SystemExit("frozen shared views compile-only core changed")
_spec = importlib.util.spec_from_file_location("_data_rlimit_snapshot_views_compile", CORE_PATH)
if _spec is None or _spec.loader is None:
    raise SystemExit("shared views core loader unavailable")
_views = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _views
# Load the exact reviewed Python bytes instead of consulting any existing .pyc.
exec(compile(_CORE_SOURCE_BYTES, str(CORE_PATH), "exec",
             dont_inherit=True, optimize=0), _views.__dict__)
if _views.ROOT != ROOT:
    raise SystemExit("shared views core root mismatch")
need = _views.need
file_bytes = _views.file_bytes
identity = _views.identity
inventory_tree = _views.inventory_tree
json_write = _views.json_write
NO_EXECUTION = _views.NO_EXECUTION
FROZEN = json.loads(r'''{
  "src/disk_init_brk_plan.hepta": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
  "compatibility/disk-init-brk-plan-abi.json": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
  "compatibility/disk-init-exit-publish-abi.json": "53846bd15d75648c3eaea9d0e3de4e8abd656353",
  "compatibility/disk-init-user-context-abi.json": "2c000c03318e167ca5d43b0ce44298250f16b912",
  "compatibility/linux-data-rlimit-abi.json": "fc6c86ad6656d093cadca9bbce75b5b03971b1d4",
  "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
  "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
  "src/disk_init_data_rlimit_snapshot.hepta": "5f0de1dd78f4189aa21054321212dd1a2181a488",
  "compatibility/disk-init-data-rlimit-snapshot-abi.json": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898",
  "compatibility/disk-init-data-rlimit-snapshot-static-proof.json": "3db0727995039d775801a889ad3a5e00cb4f9071",
  "tools/author_disk_init_data_rlimit_snapshot.py": "6156c63de69a1354cdff0b763d19fd4ac703b39d",
  "docs/disk-init-data-rlimit-snapshot.md": "29bccefbaeafe49590987e8595348834b27dfd1b",
  "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
  "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
  "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
  "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
  "tools/hia_linux_views_compile.py": "42d654f749dea80cf8b0516838dc45495df65a36"
}''')
COMPONENT = _views.FrozenViewsComponent(
    schema=SCHEMA, checker=CHECKER, workflow=WORKFLOW, source=SOURCE, abi=ABI, proof=PROOF,
    export=EXPORT, source_bytes=SOURCE_BYTES, source_sha256=SOURCE_SHA,
    parameters=(6, 6, 7), local_source_call_sites=32,
    frozen_inputs=tuple(sorted(FROZEN.items())), checker_loaded_sha256=CHECKER_LOADED_SHA256,
)


def source_paths():
    return _views.source_paths(COMPONENT)


def source_binding():
    rows, source = _views.frozen_source_binding(COMPONENT)
    need(rows[CHECKER]["path"] == str(Path(__file__).resolve()), "fixed entry source path")
    need(rows["tools/hia_linux_views_compile.py"]["sha256"] == CORE_SHA, "loaded views core identity")
    need(len(rows) == 19, "complete fixed source inventory")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    need(abi["schema"] == "heptakernel.disk-init-data-rlimit-snapshot-abi.v1"
         and abi["status"] == "AUTHORED_SOURCE_AND_STATIC_DERIVATION_ONLY", "ABI/source scope")
    need(abi["source"] == SOURCE and abi["source_sha256"] == SOURCE_SHA
         and abi["profile"] == PROFILE and abi["export"] == EXPORT, "whole source/ABI binding")
    need(abi["parameters"] == ["readbuf", "readbuf", "mutbuf"]
         and abi["result"] == "u32" and abi["effects"] == ["read", "write", "trap"]
         and abi["machine_argument_words"] == 6 and abi["imports"] == [],
         "one closed three-view/u32 export")
    need(abi["exact_root_bytes"] == [64, 16, 104]
         and abi["snapshot"]["bytes"] == 104, "original root extents")
    need(abi["snapshot"]["complete_brk_subrecord"] ==
         dict(offset=40, bytes=64, all_bytes_preserved=True), "complete original brk subrecord")
    need(abi["snapshot"]["publication_word_order"] ==
         [24,32,40,48,56,64,72,80,88,96,8,16,0]
         and abi["snapshot"]["success_writes_all_bytes"] is True
         and abi["snapshot"]["failure_preserves_all_bytes"] is True,
         "complete publication and refusal scope")
    fields = abi["snapshot"]["fields"]
    names = ["magic", "version", "resource", "soft_limit_bytes", "hard_limit_bytes",
             "brk.magic", "brk.version", "brk.epoch", "brk.minimum_break",
             "brk.current_break", "brk.absolute_address_ceiling", "brk.arena_start", "brk.arena_end"]
    need([(row["offset"],row["bytes"],row["name"]) for row in fields] ==
         [(8*i,8,name) for i,name in enumerate(names)], "complete record word semantics")
    need(fields[0]["value"] == int.from_bytes(b"HIRLDAT1", "little")
         and fields[1]["value"] == 1 and fields[2]["value"] == 2
         and fields[10]["source"] == "state[40:48]"
         and fields[10]["units"] == "virtual_address", "record tag and address ceiling")
    semantics = abi["semantics"]
    need(semantics["soft_and_hard_compared_unsigned"] is True
         and semantics["soft_must_not_exceed_hard"] is True
         and semantics["finite_soft_below_current_usage_representable"] is True
         and semantics["zero_soft_and_hard_representable"] is True
         and semantics["infinity_u64_decimal"] == "18446744073709551615"
         and semantics["infinity_is_preserved_without_normalization"] is True,
         "Linux limit pair and infinity representation")
    for key in ("soft_must_cover_current_usage", "soft_must_cover_current_break_address",
                "soft_must_cover_absolute_ceiling", "current_data_usage_computed",
                "limit_check_primitive_invoked", "page_alignment_or_address_ceiling_conversion"):
        need(semantics[key] is False, "unclaimed limit admission/ceiling conversion: " + key)
    need(abi["status_codes"] == dict(success=0,shape_refused=1,invalid_brk_state=2,
                                    invalid_limit_pair=3,values_are_linux_errno=False),
         "private status result contract")
    need(abi["metadata_expected_not_observed"] == dict(section=".hia.abi",magic="HIALVW01",
         version=1,record_count=1,kind=2,parameters=[6,6,7],result=3,effects=14,
         contract=1,external_call_sites=0), "full expected borrowed-view metadata")
    need(abi["compiler"]["compiler_sha256"] == _views.COMPILER_SHA
         and abi["compiler"]["capacity_unchanged"] is True
         and abi["linux_basis"]["commit"] == _views.LINUX_COMMIT, "compiler/Linux basis")
    need(proof["schema"] == "heptakernel.disk-init-data-rlimit-snapshot-static-derivation.v1"
         and proof["status"] == "SOURCE_DERIVATION_ONLY"
         and proof["source"] == dict(path=SOURCE,bytes=SOURCE_BYTES,sha256=SOURCE_SHA,
                                     git_blob=FROZEN[SOURCE]), "source derivation identity")
    counts = dict(functions=4,blocks=16,indented_statement_lines=160,local_call_sites=32)
    graph = proof["source_graph"]
    need(abi["compiler"]["source_counts"] == counts
         and {key:graph[key] for key in counts} == counts
         and abi["local_source_call_sites"] == 32, "complete source graph inventory")
    need(graph["external_imports"] == 0 and graph["all_calls_and_edges_type_checked"] is True
         and graph["all_blocks_reachable"] is True and graph["recursive_source_calls"] is False
         and graph["control_flow_edges"] == 14 and graph["typed_instructions"] == 144,
         "closed typed source derivation")
    path = proof["source_success_path"]
    need(path["all_payload_reads_before_first_write"] is True
         and path["all_validation_before_first_write"] is True
         and path["payload_byte_loads"] == 144 and path["payload_byte_stores"] == 104
         and path["counts_are_static_derivations_not_executed_calls"] is True
         and proof["no_actual_execution"] is True, "source bounds are not native execution evidence")
    need(abi["retained"]["functions"] == proof["retained_functions"]
         and abi["source_inputs"] == proof["source_inputs"], "retained source closure")
    retained = abi["source_inputs"]
    expected_paths = {
        "src/disk_init_brk_plan.hepta",
        "compatibility/disk-init-brk-plan-abi.json",
        "compatibility/disk-init-exit-publish-abi.json",
        "compatibility/disk-init-user-context-abi.json",
        "compatibility/linux-data-rlimit-abi.json",
        "compatibility/linux-source-lock.json",
        "compatibility/hia-link-views-toolchain-lock.json",
    }
    need(len(retained) == 7 and {row["path"] for row in retained} == expected_paths,
         "all seven frozen component dependencies")
    for expected in retained:
        relative = expected["path"]
        row = rows[relative]
        actual = dict(path=relative,bytes=row["bytes"],sha256=row["sha256"],git_blob=row["git_blob"])
        need(actual == expected, "complete retained dependency identity: " + relative)
    need(abi["scope"] == proof["scope"], "source claim scope")
    for key in ("resource_limit_owner_implemented", "process_identity_authenticated",
                "concurrent_snapshot_qualified", "atomic_record_publication_qualified",
                "live_limit_generation_available", "rlimit_data_enforced",
                "shared_vm_integrated", "physical_effects_qualified"):
        need(abi["scope"][key] is False, "unqualified runtime/owner claim: " + key)
    return rows, source


def inspect_object(raw):
    return _views.inspect_object(COMPONENT, raw)


def inspect_link(original, raw):
    return _views.inspect_link(COMPONENT, original, raw)


def build(output, views_directory, report):
    before = source_binding()
    result = _views.build(COMPONENT, output, views_directory, report)
    need(source_binding() == before, "fixed component source binding changed")
    need(report["source_inputs"] == before[0], "component/source snapshot attribution changed")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--views-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = dict(schema=SCHEMA, status="STARTED",
        scope="compile-only-original-borrowed-view-component-and-static-complete-byte-binding",
        native_compilations=0, **NO_EXECUTION)
    try:
        build(args.output, args.views_compiler_dir, report)
        receipt = Path(report["output"]) / "report.json"
        json_write(receipt, report)
        need(json.loads(file_bytes(receipt)) == report, "receipt readback")
    except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error) as exc:
        report["status"] = "FAILED"
        report["error_type"] = type(exc).__name__
        report["error"] = str(exc)
        if "output" in report:
            receipt = Path(report["output"]) / "report.json"
            try:
                # Remove any unverified PASS before preserving the failure.
                receipt.unlink(missing_ok=True)
                report["artifact_inventory"] = inventory_tree(
                    Path(report["output"]), exclude=("report.json",))
                json_write(receipt, report)
                need(json.loads(file_bytes(receipt)) == report, "failed receipt readback")
            except (OSError, ValueError, AssertionError, KeyError, TypeError) as receipt_error:
                report["failure_receipt_error"] = str(receipt_error)
                try:
                    receipt.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    report["failure_receipt_cleanup_error"] = str(cleanup_error)
        result = 1
    else:
        result = 0
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
