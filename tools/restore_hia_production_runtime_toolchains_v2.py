#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the frozen 13-profile runtime closure and original Core bootstrap receipt."""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_production_runtime_toolchains_v1 as base

CATALOG = ROOT / "validation/production-runtime-toolchains-v2-20261228/capsules.json"
CATALOG_BYTES = 3544
CATALOG_SHA256 = "9a4759f01612f1b024b9e523e4a6ae3d2be5c58b0b075b4c924afdb02fd754ee"
SCHEMA = "heptakernel.production-runtime-toolchain-restoration.v2"
BASE_DIRECTORY = "runtime-v1"
CORE_DIRECTORY = "core"
CORE_FILES = ("native-compiler-rebuilt-2", "bootstrap-report.json")
require = base.require


def load_catalog():
    raw = base.read_regular(CATALOG, dict(bytes=CATALOG_BYTES, sha256=CATALOG_SHA256))
    catalog = base.checked_json(raw)
    require(catalog["schema"] == "heptakernel.production-runtime-toolchain-capsules.v2" and
            catalog["status"] == "INTEGRITY_VERIFIED", "v2 catalog schema/status")
    require(catalog["base_output_directory"] == BASE_DIRECTORY and
            catalog["base_restorer"]["path"] == "tools/restore_hia_production_runtime_toolchains_v1.py" and
            catalog["base_catalog"]["path"] == base.CATALOG.relative_to(ROOT).as_posix(),
            "unchanged v1 implementation and catalog")
    component = catalog["core_component"]
    require(component["capsule"] == "ordinary" and component["source_prefix"] == "qualified-tools/core/" and
            component["output_directory"] == CORE_DIRECTORY and component["files"] == 2 and
            set(component["members"]) == set(CORE_FILES), "exact original Core component")
    require(catalog["consumer_module"] == "linux_dirent64_batch_support" and
            catalog["consumer_function"] == "qualify" and len(catalog["consumer_inputs"]) == 11,
            "original Core+Views consumer admission")
    require(catalog["profile_order"] == list(base.PROFILE_ORDER) and
            catalog["restored_payload_files"] == 3424 and catalog["nested_restoration_reports"] == 1,
            "fixed v2 inventory")
    require(catalog["original_reports_unchanged"] is True and catalog["original_locks_unchanged"] is True and
            catalog["all_profile_historical_trees_available"] is False and
            catalog["new_compiler_invocations"] == catalog["new_subject_calls"] ==
            catalog["new_guest_executions"] == 0, "data-only preservation scope")
    return catalog, raw


def check_sources(catalog):
    for key in ("base_restorer", "base_catalog"):
        row = catalog[key]
        base.safe_name(row["path"])
        base.read_regular(ROOT / row["path"], row)
    for name, row in catalog["consumer_inputs"].items():
        base.safe_name(name)
        base.read_regular(ROOT / name, row)
    previous, _ = base.load_catalog()
    base.check_validator_inputs(previous)
    return previous


def preflight():
    catalog, raw = load_catalog()
    previous = check_sources(catalog)
    capsules, original = base.capsule_data(previous)
    component = catalog["core_component"]
    ordinary = capsules[component["capsule"]]
    selected, payload = {}, 0
    for name in CORE_FILES:
        member = component["source_prefix"] + name
        row = component["members"][name]
        require(ordinary["members"].get(member) == row, ("original Core capsule member", name))
        selected[CORE_DIRECTORY + "/" + name] = dict(row, capsule="ordinary", member=member)
        payload += row["bytes"]
    require(payload == component["payload_bytes"], "Core component payload")
    inventory = {BASE_DIRECTORY + "/" + name: row for name, row in original.items()}
    inventory.update(selected)
    require(len(inventory) == catalog["restored_payload_files"], "complete v2 payload inventory")
    return catalog, raw, previous, capsules, inventory, selected


def recheck_sources(catalog, raw, previous, restorer):
    require(base.read_regular(CATALOG) == raw and
            base.identity(Path(__file__).resolve()) == restorer, "v2 restoration sources changed")
    require(check_sources(catalog) == previous, "v1 catalog changed")
    for row in previous["capsules"].values():
        for kind in ("archive", "manifest"):
            base.read_regular(ROOT / row[kind]["path"], row[kind])


def qualify_component(output, catalog):
    """Invoke the existing consumer; do not substitute a new receipt validator."""
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    with base.qualification_guard(output) as (events, outside_reads):
        consumer = importlib.import_module(catalog["consumer_module"])
        require(Path(consumer.__file__).resolve() == ROOT / "tests/linux_dirent64_batch_support.py",
                "original Core+Views consumer module path")
        result = consumer.qualify(output / CORE_DIRECTORY / CORE_FILES[0],
                                  output / BASE_DIRECTORY / "profiles/views")
    require(not events and not outside_reads, "data-only original consumer qualification")
    return dict(status="PASS", module=catalog["consumer_module"], function=catalog["consumer_function"],
                result=result, prohibited_execution_events=events, unexpected_file_reads=outside_reads)


def builder_mapping(output, previous):
    compilers = {name: dict(row) for name, row in previous["compilers"].items()}
    compiler = output / CORE_DIRECTORY / CORE_FILES[0]
    observed = base.identity(compiler)
    compilers["core"].update(observed, directory=str(compiler.parent))
    argv = list(previous["runtime_builder_argv"])
    require(len(argv) == 26 and tuple(argv[::2]) == base.RUNTIME_FLAGS, "original 13-flag builder ABI")
    argv[1] = str(compiler)
    return compilers, argv


def complete_inventory(output, inventory):
    result = dict(inventory)
    result[BASE_DIRECTORY + "/report.json"] = base.identity(output / BASE_DIRECTORY / "report.json")
    return result


def restore(output):
    output = base.fresh_output(output)
    catalog, raw, previous, capsules, inventory, selected = preflight()
    restorer = base.identity(Path(__file__).resolve())
    # The entire original archive inventory is admitted before creating output.
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), catalog=base.identity(CATALOG),
                  restorer=restorer, profile_order=list(base.PROFILE_ORDER), restored_payload_files=len(inventory),
                  nested_restoration_reports=1, original_reports_unchanged=True, original_locks_unchanged=True,
                  all_profile_historical_trees_available=False, compiler_invocations=0, subject_calls=0,
                  guest_executions=0, additional_consumer_qualifications=1)
    try:
        nested = base.restore(output / BASE_DIRECTORY)
        targets = {row["member"]: name for name, row in selected.items()}
        ordinary = capsules["ordinary"]
        for member, content, row in base.checked_members(ordinary["raw"], ordinary["members"],
                                                         ordinary["payload_bytes"]):
            if member in targets:
                base.write_member(root_fd, targets[member], content, row["mode"])
        inventory = complete_inventory(output, inventory)
        base.verify_tree(output, inventory)
        qualified = qualify_component(output, catalog)
        compilers, argv = builder_mapping(output, nested)
        base.verify_tree(output, inventory)
        recheck_sources(catalog, raw, previous, restorer)
        report.update(status="PASS", base_restoration=base.identity(output / BASE_DIRECTORY / "report.json"),
                      core_component={name: base.identity(output / CORE_DIRECTORY / name) for name in CORE_FILES},
                      core_consumer_qualification=qualified, compilers=compilers, runtime_builder_argv=argv,
                      complete_restored_readback=True, restored_files=len(inventory))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        body = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        base.write_member(root_fd, "report.json", body, 0o644)
        os.close(root_fd)
    return report


def verify(output):
    output = Path(output)
    require(output.is_absolute() and output == output.resolve(strict=True) and output.is_dir(),
            "canonical restored directory required")
    require(output != ROOT and ROOT not in output.parents, "restored directory outside checkout")
    catalog, raw, previous, _capsules, inventory, _selected = preflight()
    restorer = base.identity(Path(__file__).resolve())
    original_raw = base.read_regular(output / "report.json")
    original = base.checked_json(original_raw)
    require(original["schema"] == SCHEMA and original["status"] == "PASS" and
            original["output"] == str(output) and original["profile_order"] == list(base.PROFILE_ORDER),
            "successful original v2 restoration report")
    require(original["restored_payload_files"] == len(inventory) and original["nested_restoration_reports"] == 1 and
            original["restored_files"] == len(inventory) + 1 and original["additional_consumer_qualifications"] == 1 and
            original["compiler_invocations"] == original["subject_calls"] == original["guest_executions"] == 0,
            "original v2 restoration scope")
    require(original["original_reports_unchanged"] is True and original["original_locks_unchanged"] is True and
            original["all_profile_historical_trees_available"] is False and
            original["complete_restored_readback"] is True, "original v2 preservation scope")
    for field, current in (("restorer", restorer), ("catalog", base.identity(CATALOG))):
        require(all(original[field][key] == current[key] for key in ("bytes", "sha256")),
                ("saved v2 source identity", field))
    inventory = complete_inventory(output, inventory)
    base.verify_tree(output, inventory, report_allowed=True)
    nested = base.verify(output / BASE_DIRECTORY)
    require(original["base_restoration"] == base.identity(output / BASE_DIRECTORY / "report.json"),
            "unchanged nested v1 restoration report")
    require(original["core_component"] ==
            {name: base.identity(output / CORE_DIRECTORY / name) for name in CORE_FILES},
            "unchanged Core compiler and original receipt")
    qualified = qualify_component(output, catalog)
    compilers, argv = builder_mapping(output, nested)
    require(original["core_consumer_qualification"] == qualified and original["compilers"] == compilers and
            original["runtime_builder_argv"] == argv, "complete saved consumer admission and path mapping")
    base.verify_tree(output, inventory, report_allowed=True)
    recheck_sources(catalog, raw, previous, restorer)
    require(base.read_regular(output / "report.json") == original_raw, "saved v2 report changed")
    return dict(schema=SCHEMA, status="RESTORED_READBACK_PASS", output=str(output), profiles=len(base.PROFILE_ORDER),
                restored_payload_files=catalog["restored_payload_files"], restored_files=len(inventory),
                compilers=compilers, runtime_builder_argv=argv, core_consumer_qualification=qualified,
                compiler_invocations=0, subject_calls=0, guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="Fresh absolute directory outside the checkout")
    mode.add_argument("--verify-only", type=Path, help="Read-only admission of a restored v2 directory")
    mode.add_argument("--check-capsules", action="store_true", help="Verify pinned inputs without restoring")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "run with python3 -I -S -B")
    if args.output is not None:
        result = restore(args.output)
        result = {key: result[key] for key in ("schema", "status", "output", "restored_payload_files",
                  "restored_files", "compiler_invocations", "subject_calls", "guest_executions", "runtime_builder_argv")}
    elif args.verify_only is not None:
        result = verify(args.verify_only)
    else:
        _catalog, _raw, _previous, capsules, inventory, _selected = preflight()
        result = dict(schema=SCHEMA, status="CAPSULE_INTEGRITY_PASS", profiles=len(base.PROFILE_ORDER),
                      checked_members=sum(len(row["members"]) for row in capsules.values()),
                      restored_payload_files=len(inventory), compiler_invocations=0, subject_calls=0, guest_executions=0)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
