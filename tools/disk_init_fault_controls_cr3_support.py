#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline CR3 argument variants of the exact verified fault-controls image."""
from __future__ import annotations
import ast
from pathlib import Path
import re
import struct
import time
import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-cr3-variant.v1"
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
TARGET, OBSERVER = "test-disk-init-cr3-refusal", "test_disk_init_cr3_refusal"
CATALOG = {
    "stale-expected-root": dict(expected_delta=4096, physical_bits=32, status=9),
    "invalid-physical-width": dict(expected_delta=0, physical_bits=31, status=6),
}
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "CR3 workflow inventory missing or ambiguous")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(t) is str for t in targets) and
            len(targets) == len(set(targets)) and TARGET in targets, "CR3 target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    blocks = re.findall(r"^" + TARGET + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
    require(len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" +
            OBSERVER + r"\.py(?:\s|$)", blocks[0]), "CR3 consumer recipe differs")
    return dict(workflow=identity(workflow), makefile=identity(makefile), target_count=len(targets),
                targets=targets, selected_targets=[TARGET])


def cases():
    return [dict(name="cr3-" + name + "-" + board, group="cr3-refusal", refusal=name,
        board=board, variant="a", kind="positive", block_size=1024, ram_mib=64,
        module_bytes=0, readonly=True) for name in CATALOG for board in ("pc", "q35")]


def select(report_path):
    candidate, matrix, built, baseline = roles.select(report_path)
    path = candidate.BASELINE_ROOT / "tests" / (OBSERVER + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained CR3 observer changed")
    observer = roles.load_module(OBSERVER, path)
    require(observer.support is matrix.support and observer.CASES == CATALOG,
            "Original CR3 observer support or cases differ")
    require(candidate.BOOT.read_bytes().count(observer.ARGUMENTS) == 1 and
            built["physical_transport"]["direct_assembly_call_sites"] == 26 and
            all(row["status"] == "PASS" for row in built["stack_proofs"].values()),
            "Candidate CR3 caller or stack proof differs")
    selection = dict(schema="heptakernel.disk-init-fault-controls-cr3-selection.v1",
        runtime_report=baseline["runtime_report"], baseline_selection=baseline,
        observer=identity(path), argument_source=identity(candidate.BOOT), adapter=identity(__file__),
        workflow=workflow_inventory(), original_cases=CATALOG, candidate_native_objects=102,
        original_observer_body_reused=True, original_consumer_main_executed=False,
        original_variant_builder_executed=False, validator_functions_replaced=False,
        static_operand_derivation=True)
    return candidate, matrix, built, observer, selection


def source_inputs(candidate, matrix, built, observer, runner):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), Path(observer.__file__), WORKFLOW, MAKEFILE):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def derive_bytes(raw, bits, symbols, name, elf, argument_bytes, native_ranges):
    """Change one supplied argument and compare every other file byte."""
    require(name in CATALOG and type(bits) is int and bits in (32, 64), "Unknown CR3 variant or ELF format")
    case, parsed = CATALOG[name], elf(raw)
    require(parsed["bits"] == bits and parsed["kind"] == 2 and
            set(parsed["symbols"]) == set(symbols) and
            all(type(value) is int and 0 <= value < (1 << 64) for value in symbols.values()),
            "CR3 parent ELF symbols differ")
    # objcopy stores SHN_ABS values at the destination ELF width.  HIGH_ALIAS
    # is 0xffff800000000000 in the verified ELF64 and zero in its ELF32 copy.
    # Section-relative addresses must remain exact; do not mask those values.
    expected_symbols = {name: (value & 0xffffffff if bits == 32 and
        parsed["symbols"][name]["section"] == 0xfff1 else value) for name, value in symbols.items()}
    require({n: s["value"] for n, s in parsed["symbols"].items()} == expected_symbols,
            "CR3 parent ELF symbols differ")
    narrowed = {name: dict(elf64=value, elf32=expected_symbols[name])
                for name, value in symbols.items() if value != expected_symbols[name]}
    section = parsed["sections"][".text"]
    site, returned = symbols["paging_activate_arguments_site"], symbols["paging_activate_call_return"]
    require(symbols["paging_activate_call_site"] == site + 32 and returned == site + 37 and
            section["type"] == 1 and section["flags"] == 6 and
            section["address"] <= site and returned <= section["address"] + section["size"],
            "CR3 argument/call geometry differs")
    require(bool(native_ranges) and all(site + 37 <= lo or hi <= site for lo, hi in native_ranges),
            "CR3 variant overlaps a native object")
    before = argument_bytes(symbols, 0, 32)
    after = argument_bytes(symbols, case["expected_delta"], case["physical_bits"])
    offset = section["offset"] + site - section["address"]
    require(len(before) == len(after) == 32 and before != after and raw[offset:offset + 32] == before,
            "Original CR3 argument bytes differ")
    call = b"\xe8" + struct.pack("<i", symbols["native_disk_init_paging_activate"] - returned)
    require(raw[offset + 32:offset + 37] == call, "Original CR3 call target differs")
    changed = raw[:offset] + after + raw[offset + 32:]
    differences = [dict(file_offset=offset + i, address=site + i, old=a, new=b)
                   for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
    allowed = range(15, 19) if case["expected_delta"] else range(28, 32)
    require(bool(differences) and all(row["address"] - site in allowed for row in differences),
            "CR3 derivation changed more than its declared operand")
    return changed, dict(bits=bits, complete_file_bytes_compared=len(raw), argument_address=site,
        argument_file_offset=offset, before_hex=before.hex(), after_hex=after.hex(), changed_bytes=differences,
        absolute_symbol_width_conversions=narrowed, section_relative_symbol_values_exact=True,
        all_other_file_bytes_identical=True, native_object_bytes_unchanged=True,
        all_symbols_and_section_layout_unchanged=True, expected_root=symbols["pml4"] + case["expected_delta"],
        candidate_root=symbols["pml4"], physical_bits=case["physical_bits"], expected_refusal_status=case["status"])


def ranges(built):
    native = built["executable"]["executable_binding"]["images"][0]["native"]
    require(len(native) == 102, "CR3 parent native inventory differs")
    return [(row["text_base"], row["text_base"] + row["text_bytes"]) for row in native]


def native_binding(executable, built, candidate):
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    paths, hashes = candidate.selected_objects(base, built["component"])
    return candidate.native_image_binding(paths, hashes, executable["linked"]["path"], executable["image"]["path"])


def verify_variant(variant, built, observer, candidate):
    require(variant["schema"] == SCHEMA and variant["status"] == "DERIVED" and
            variant["variant"] in CATALOG and variant["parent_image"] == built["executable"]["image"] and
            variant["test_only_caller_variant"] is True and variant["standard_caller_binding_claimed"] is False and
            all(type(variant[k]) is int and variant[k] == 0 for k in
                ("new_native_compiler_executions", "new_boot_assembler_executions", "live_guest_modifications")),
            "CR3 derived-image scope differs")
    proof = {}
    for key, bits in (("linked", 64), ("image", 32)):
        expected, proof[key] = derive_bytes(read_receipt(built["executable"][key]), bits,
            built["physical_binding"]["symbols"], variant["variant"], observer.support.elf,
            observer.argument_bytes, ranges(built))
        require(read_receipt(variant["executable"][key]) == expected, "CR3 variant differs outside declared operand")
    require(proof == variant["derivation"] and
            [{k: v for k, v in row.items() if k != "file_offset"} for row in proof["linked"]["changed_bytes"]] ==
            [{k: v for k, v in row.items() if k != "file_offset"} for row in proof["image"]["changed_bytes"]],
            "CR3 ELF32/ELF64 argument derivations differ")
    physical = candidate.runtime.physical_binding(variant["executable"]["linked"]["path"])
    require(physical == variant["physical_binding"] == built["physical_binding"], "CR3 variant physical graph changed")
    require(native_binding(variant["executable"], built, candidate) == variant["executable"]["executable_binding"] and
            type(variant["image_frozen_monotonic_ns"]) is int and
            variant["image_frozen_monotonic_ns"] > built["image_frozen_monotonic_ns"],
            "CR3 whole native binding or freeze changed")
    return variant


def build_variant(output, name, built, observer, candidate):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    require(name in CATALOG, "Unknown CR3 refusal")
    executable, proof = {}, {}
    for key, bits, filename in (("linked", 64, "guest.elf"), ("image", 32, "guest32.elf")):
        raw, proof[key] = derive_bytes(read_receipt(built["executable"][key]), bits,
            built["physical_binding"]["symbols"], name, observer.support.elf, observer.argument_bytes, ranges(built))
        path = output / filename
        path.write_bytes(raw)
        executable[key] = identity(path)
    executable["executable_binding"] = native_binding(executable, built, candidate)
    result = dict(schema=SCHEMA, status="DERIVED", variant=name, parent_image=built["executable"]["image"],
        executable=executable, physical_binding=candidate.runtime.physical_binding(executable["linked"]["path"]),
        derivation=proof, image_frozen_monotonic_ns=time.monotonic_ns(),
        test_only_caller_variant=True, standard_caller_binding_claimed=False,
        new_native_compiler_executions=0, new_boot_assembler_executions=0, live_guest_modifications=0)
    verify_variant(result, built, observer, candidate)
    candidate.write_json(output / "variant.json", result)
    return result


def scope(report, built):
    roles.built_scope(built)
    require(report["original_image"] == built["executable"]["image"] and report["full_linux_acceptance"] == "HOLD" and
            report["test_only_caller_variants"] is True and report["original_observer_body_reused"] is True and
            all(report[k] is False for k in ("standard_caller_binding_claimed", "default_profile_changed",
                "runtime_qualified", "full_runtime_consumer_matrix_qualified", "native_implementation_changed",
                "live_guest_memory_modified", "live_cpu_control_state_modified", "general_recovery_or_smp_claimed")),
            "CR3 campaign scope differs")
    require([r["case"] for r in report["results"]] == cases() and set(report["variants"]) == set(CATALOG),
            "CR3 campaign inventory differs")
    for row in report["results"]:
        observed = row["result"]["observations"]
        require(observed["status"] == row["result"]["status"] == "PASS" and
                observed["native_refusal_status"] == CATALOG[row["case"]["refusal"]]["status"] and
                type(observed["native_cr3_calls"]) is int and observed["native_cr3_calls"] == 1 and
                observed["no_cr3_change_observed"] is True and observed["stale_root_was_not_activated"] is True and
                observed["backing_disk_unchanged"] is True and observed["standard_caller_binding_claimed"] is False and
                all(type(observed[k]) is int and observed[k] == 0 for k in
                    ("actual_syscalls", "completed_returns", "device_initialization_calls", "snapshot_calls")),
                "CR3 refusal observation differs")
    totals = dict(boots=4, native_cr3_refusals=4, actual_syscalls=0, completed_returns=0, candidate_native_objects=102,
        privileged_host_calls=0, new_native_compiler_executions=0, new_boot_assembler_executions=0,
        user_program_assembler_executions=4)
    require(report["full_cr3_4_matrix_qualified"] is True and
            all(type(report[k]) is int and report[k] == n for k, n in totals.items()), "CR3 aggregate totals differ")
