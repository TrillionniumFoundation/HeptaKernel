#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile-only binding for the fixed complete-ELF MM-policy payload view component."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize or not __debug__:
    raise SystemExit("compile qualification requires enabled assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-mm-policy-payload-compile.v1"
CHECKER = "tools/check_disk_init_mm_policy_payload_compile.py"
WORKFLOW = ".github/workflows/native-hia-mm-policy-payload.yml"
SOURCE = "src/disk_init_mm_policy_payload.hepta"
ABI = "compatibility/disk-init-mm-policy-payload-abi.json"
PROOF = "compatibility/disk-init-mm-policy-payload-static-proof.json"
EXPORT = "native_disk_init_mm_policy_payload"
SOURCE_BYTES = 48007
SOURCE_SHA = "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb"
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
_spec = importlib.util.spec_from_file_location("_mm_policy_payload_views_compile", CORE_PATH)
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
  "compatibility/disk-init-brk-plan-abi.json": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
  "compatibility/disk-init-data-rlimit-snapshot-abi.json": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898",
  "compatibility/disk-init-elf-accounting-abi.json": "a99484286d24d7c8a8a65c470ea187e4677856f3",
  "compatibility/disk-init-mm-policy-payload-abi.json": "c00260d0697caa0fe2ad576f0b0d31c4e53c1169",
  "compatibility/disk-init-mm-policy-payload-static-proof.json": "429b1821fcb3c1aaa72be6b500739fad2b0e033e",
  "compatibility/disk-init-shared-vm-coordinator-contract.json": "80652761c06583c9b2c590777d1b789b06f7a1c4",
  "compatibility/hia-link-views-toolchain-lock.json": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
  "compatibility/linux-mlock-future-abi.json": "7f3818b1039315042cb05cd51270f3a2cfcb6116",
  "compatibility/linux-source-lock.json": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
  "compatibility/task-terminal-wait-abi.json": "8f58387d296d8013efe3cdc8336e96a2c5e209c8",
  "docs/disk-init-mm-policy-payload.md": "77b838136642a11f7231c5c52be6103187655a29",
  "src/disk_init_brk_plan.hepta": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
  "src/disk_init_elf_accounting.hepta": "23fe59204a9e81c0a0f4ba15a53c42299bfa0752",
  "src/disk_init_mm_policy_payload.hepta": "1bac77bc92323f375e7e7fe0fe8924078b16ceb1",
  "src/disk_init_shared_vm_coordinator.hepta": "6b55d9d7baa7cb4a9b60c09351446335a36e4700",
  "tools/author_disk_init_data_rlimit_snapshot.py": "6156c63de69a1354cdff0b763d19fd4ac703b39d",
  "tools/author_disk_init_mm_policy_payload.py": "f7bd535a8cab1b5349c8d74eb8a1705c563378c3",
  "tools/bootstrap_hia_link_views.py": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
  "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
  "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
  "tools/hia_linux_scalar_compile.py": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
  "tools/hia_linux_views_compile.py": "42d654f749dea80cf8b0516838dc45495df65a36"
}''')
COMPONENT = _views.FrozenViewsComponent(
    schema=SCHEMA, checker=CHECKER, workflow=WORKFLOW, source=SOURCE, abi=ABI, proof=PROOF,
    export=EXPORT, source_bytes=SOURCE_BYTES, source_sha256=SOURCE_SHA,
    parameters=(6, 6, 7), local_source_call_sites=89,
    frozen_inputs=tuple(sorted(FROZEN.items())), checker_loaded_sha256=CHECKER_LOADED_SHA256,
)


def source_paths():
    return _views.source_paths(COMPONENT)



def source_binding():
    rows, source = _views.frozen_source_binding(COMPONENT)
    need(rows[CHECKER]["path"] == str(Path(__file__).resolve()), "fixed entry source path")
    need(rows["tools/hia_linux_views_compile.py"]["sha256"] == CORE_SHA,
         "loaded views core identity")
    need(len(rows) == 24, "complete fixed source inventory")
    abi = json.loads(file_bytes(ROOT / ABI))
    proof = json.loads(file_bytes(ROOT / PROOF))
    need(abi["schema"] == "heptakernel.disk-init-mm-policy-payload-abi.v1"
         and abi["status"] == "AUTHORED_SOURCE_AND_STATIC_DERIVATION_ONLY",
         "ABI/source scope")
    need(abi["source"] == SOURCE and abi["source_sha256"] == SOURCE_SHA
         and abi["profile"] == PROFILE and abi["export"] == EXPORT,
         "whole source/ABI binding")
    need(abi["parameters"] == ["readbuf","readbuf","mutbuf"]
         and abi["result"] == "u32" and abi["effects"] == ["read","write","trap"]
         and abi["machine_argument_words"] == 6 and abi["imports"] == [],
         "one closed three-view/u32 export")
    need(abi["roots"] == dict(
        image=dict(bytes_min=176,bytes_max=65536,complete_image=True,readonly=True),
        observations=dict(bytes=144,readonly=True),payload=dict(bytes=192,readonly=False)),
        "original complete ELF and observation/output root extents")
    payload = abi["payload"]
    need(payload["bytes"] == 192 and payload["encoding"] == "little-endian-u64"
         and payload["elf_record"] == [0,48]
         and payload["complete_observation_copy"] == [48,144]
         and payload["public_success_writes_all_bytes"] is True
         and payload["ordinary_refusal_preserves_all_roots"] is True
         and payload["original_output_need_not_be_zero"] is True
         and payload["atomic_publication"] is False,
         "complete payload publication/refusal boundary")
    observation_names = [
        "brk.magic","brk.version","brk.epoch","brk.minimum_break","brk.current_break",
        "brk.absolute_address_ceiling","brk.heap_arena_start","brk.heap_arena_end",
        "data_soft","data_hard","memlock_soft","memlock_hard","mapping_epoch",
        "anonymous_generation","heap_generation","anonymous_active",
        "locked_vm_pages","default_locked"]
    elf_names = ["elf.magic","elf.version","elf.start_data","elf.end_data",
                 "elf.start_brk","elf.elf_memory_end"]
    fields = payload["fields"]
    need([(row["offset"],row["bytes"],row["name"]) for row in fields] ==
         [(8*i,8,name) for i,name in enumerate(elf_names+observation_names)],
         "complete 24-word payload layout")
    need([(row["offset"],row["bytes"],row["name"])
          for row in abi["observations"]["fields"]] ==
         [(8*i,8,name) for i,name in enumerate(observation_names)]
         and abi["observations"]["bytes"] == 144
         and abi["observations"]["facts_authenticated"] is False,
         "complete observation packet with no ownership claim")
    need(fields[11]["name"] == "brk.absolute_address_ceiling"
         and fields[11]["units"] == "virtual address"
         and [fields[i]["units"] for i in (14,15,16,17)] == ["bytes"]*4
         and fields[22]["units"] == "pages",
         "absolute addresses, byte limits and page accounting remain distinct")
    need(abi["fixed_geometry"] == dict(
        start_data=1073758208,start_brk=1073774592,memory_end=1073774592,
        minimum_break=1073774592,arena_start=1073774592,arena_end=1074036736,
        p_filesz_and_p_memsz_distinct=True), "unchanged admitted image/heap profile")
    rules = abi["rules"]
    for key in ("original_brk_predicates_retained","zero_limits_representable",
                "lowered_limits_below_usage_representable",
                "absolute_ceiling_is_not_a_soft_limit",
                "heap_generation_not_ahead_of_brk_epoch",
                "initial_heap_generation_implies_initial_current_break",
                "maximum_epochs_readable"):
        need(rules[key] is True, "required bounded data rule: "+key)
    need(rules["infinity_u64_decimal"] == "18446744073709551615"
         and rules["mapping_epoch"] ==
         "anonymous_generation + (heap_generation - 1), without overflow"
         and rules["anonymous_active"] == "(anonymous_generation - 1) & 1"
         and rules["epochs_incremented"] is False and rules["capability_parameters"] == 0,
         "fixed generation projection and absence of capability admission")
    need(abi["status_codes"] == dict(
        success=0,retained_ELF_admission="original u32 values 1 through 13",
        fixed_headers=64,fixed_layout=65,shape=128,brk=129,limit_pairs=130,
        VM_projection=131,locking_encoding=132,linux_errno=False),
        "private u32 statuses are not Linux results")
    need(abi["expected_metadata_not_observed"] == dict(
        magic="HIALVW01",version=1,contract=1,records=1,kind=2,
        parameters=[6,6,7],result=3,effects=14,external_call_sites=0),
        "full expected borrowed-view metadata")
    need(abi["compiler"]["compiler_sha256"] == _views.COMPILER_SHA
         and abi["compiler"]["capacity_unchanged"] is True
         and abi["compiler"]["subview_operators_used"] is False
         and abi["baseline"]["linux_commit"] == _views.LINUX_COMMIT,
         "unchanged compiler and Linux basis")
    need(proof["schema"] == "heptakernel.disk-init-mm-policy-payload-static-proof.v1"
         and proof["status"] == "SOURCE_STATIC_DERIVATION_ONLY"
         and proof["source"] == SOURCE and proof["source_sha256"] == SOURCE_SHA
         and proof["abi_sha256"] == rows[ABI]["sha256"],
         "source derivation identity")
    counts = dict(functions=16,blocks=98,indented_statement_lines=797,
                  typed_instructions=699,local_call_sites=89,control_flow_edges=100)
    graph = proof["source_graph"]
    need(abi["compiler"]["source_counts"] == counts
         and {key:graph[key] for key in counts} == counts,
         "complete source graph inventory")
    need(graph["external_imports"] == 0
         and graph["all_calls_and_edges_type_checked"] is True
         and graph["all_blocks_reachable"] is True
         and graph["recursive_source_calls"] is False
         and graph["reuse_only_function_names"] == ["mm_policy_payload_format_validate"]
         and len(graph["public_reachable_function_names"]) == 15,
         "closed typed source and one reuse-only validator")
    private = abi["private_format_validator"]
    need(private["name"] == "mm_policy_payload_format_validate"
         and private["parameters"] == ["readbuf","usize"] and private["result"] == "u32"
         and private["extent"] == 192 and private["observed_subinterval"] == [48,144]
         and private["ELF_fields_status"] == 133
         and private["image_provenance_authenticated"] is False
         and private["public_builder_calls_this_helper"] is False
         and private["reuse_payload_bases"] == dict(proposed320=128,record352=160),
         "bounded format reuse cannot replace complete ELF admission")
    helpers = private["all_helpers"]
    names = ["mm_policy_payload_format_validate","mm_policy_observations_validate",
             "mm_policy_brk_valid_state","mm_policy_read_word","brk_read_word"]
    need(set(helpers) == set(names) and proof["private_helper_identities"] == helpers,
         "complete five-helper reuse identity")
    functions = {match.group(1):match.group(0).encode("ascii") for match in
        re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", source.decode("ascii"))}
    need(len(functions) == 16 and set(functions) == set(graph["function_names"]),
         "full source function inventory")
    for name in names:
        raw = functions[name]
        need(dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) == helpers[name],
             "private helper complete bytes: "+name)
    need(abi["retained"] == proof["retained"]
         and abi["retained"]["brk_adaptation_reversed_exactly"] is True
         and abi["retained"]["original_reader_unchanged"] is True
         and len(abi["retained"]["unchanged_elf_helpers"]) == 9,
         "retained original ELF and brk predicate lineage")
    publication = proof["publication_derivation"]
    need(publication["ordinary_refusal_precedes_all_output_stores"] is True
         and publication["output_bytes_written"] == 192
         and publication["successful_output_intervals"] == [[0,48],[48,144]]
         and publication["full_observation_packet_not_captured_before_first_store"] is True
         and publication["observations_are_copied_under_continuing_stability"] is True
         and publication["magic_is_not_atomic_publication"] is True
         and publication["hardware_fault_rollback_not_established"] is True,
         "precise stable-root/non-atomic publication source claim")
    need(publication["public_call_sequence"] == [
        "mm_policy_observations_validate","elf_accounting_admit",
        "elf_accounting_header_profile","layout_policy",
        "elf_accounting_publish","mm_policy_copy_observations"],
        "complete image admission before publication")
    retained = abi["source_inputs"]
    expected = {
        "src/disk_init_elf_accounting.hepta",
        "compatibility/disk-init-elf-accounting-abi.json",
        "src/disk_init_brk_plan.hepta","compatibility/disk-init-brk-plan-abi.json",
        "src/disk_init_shared_vm_coordinator.hepta",
        "compatibility/disk-init-shared-vm-coordinator-contract.json",
        "compatibility/disk-init-data-rlimit-snapshot-abi.json",
        "compatibility/linux-mlock-future-abi.json",
        "compatibility/hia-link-views-toolchain-lock.json",
        "compatibility/linux-source-lock.json",
        "tools/author_disk_init_data_rlimit_snapshot.py",
        "compatibility/task-terminal-wait-abi.json"}
    need(set(retained) == expected, "all twelve exact source dependencies")
    for relative, row in retained.items():
        actual = rows[relative]
        need(row == {key:actual[key] for key in ("bytes","sha256","git_blob")},
             "complete source dependency identity: "+relative)
    need(abi["scope"] == proof["scope"], "source claim scope")
    for key in (
        "native_compilation","runtime_activation","shared_vm_integrated",
        "process_identity_authenticated","actual_MM_identity_implemented",
        "real_current_task_resolver_implemented","lifetime_reference_owner_implemented",
        "same_task_MM_live_association_authenticated","live_limit_generation_available",
        "actual_locked_vm_producer_implemented","actual_default_locked_producer_implemented",
        "capability_authentication_performed","concurrent_snapshot_qualified",
        "atomic_publication_qualified","physical_ownership_qualified",
        "physical_effects_qualified","resource_limit_enforcement",
        "full_runtime_stack_qualified","syscall_12_qualified",
        "architectural_return_qualified"):
        need(abi["scope"][key] is False, "unqualified source/runtime claim: "+key)
    need(abi["scope"]["full_linux_acceptance"] == "HOLD",
         "source/compile receipt does not change whole-system acceptance")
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
        need(file_bytes(receipt) == (json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"),
             "complete receipt byte readback")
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
                need(file_bytes(receipt) == (json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"),
                     "complete failed receipt byte readback")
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
