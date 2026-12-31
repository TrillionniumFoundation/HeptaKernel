#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit selected released compiler closures with the original complete validators."""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "tools/restore_hia_production_runtime_toolchains_v1.py"
BASE_SHA256 = "1ad6045f1133c8b0d8a9cef23661061394817d886192f5414cf26d1017238361"
CORE_CATALOG = ROOT / "validation/production-runtime-toolchains-v2-20261228/capsules.json"
CORE_CATALOG_ID = dict(bytes=3544, sha256="9a4759f01612f1b024b9e523e4a6ae3d2be5c58b0b075b4c924afdb02fd754ee")
SCHEMA = "heptakernel.selected-runtime-toolchain-restoration.v1"
if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification requires assertions")
if hashlib.sha256(BASE.read_bytes()).hexdigest() != BASE_SHA256:
    raise SystemExit("Original restoration implementation changed")
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_production_runtime_toolchains_v1 as base
if Path(base.__file__).resolve() != BASE:
    raise SystemExit("Original restoration module path changed")
require = base.require


def profiles(requested):
    require(type(requested) in (tuple, list) and requested, "At least one profile is required")
    require(all(type(name) is str and name in base.PROFILE_ORDER for name in requested),
            "Unknown selected profile")
    require(len(set(requested)) == len(requested), "Duplicate selected profile")
    effective = set(requested)
    if "core" in effective:
        effective.add("views")
    return [name for name in base.PROFILE_ORDER if name in effective]


def admit_capsules(catalog, labels, *, checkout=ROOT):
    capsules = {}
    for label in sorted(labels):
        item = catalog["capsules"][label]
        for field in ("archive", "manifest"):
            base.safe_name(item[field]["path"])
        archive = checkout / item["archive"]["path"]
        manifest_path = checkout / item["manifest"]["path"]
        raw = base.read_regular(archive, item["archive"])
        manifest_raw = base.read_regular(manifest_path, item["manifest"])
        manifest = base.checked_json(manifest_raw)
        require(manifest["schema"] == item["manifest_schema"], ("Capsule schema", label))
        require(item["members_field"] in ("files", "members"), "Member inventory field")
        members = dict(manifest[item["members_field"]])
        embedded = item["embedded_manifest"]
        if embedded is not None:
            base.safe_name(embedded)
            require(embedded not in members, "Embedded manifest cannot replace a member")
            members[embedded] = dict(bytes=len(manifest_raw), sha256=base.sha(manifest_raw), mode=0o644)
        require(len(members) == item["member_count"] and
                sum(row["bytes"] for row in members.values()) == item["payload_bytes"],
                ("Complete capsule inventory", label))
        for _ in base.checked_members(raw, members, item["payload_bytes"]):
            pass
        capsules[label] = dict(raw=raw, members=members, payload_bytes=item["payload_bytes"],
                               archive=base.identity(archive), manifest=base.identity(manifest_path))
    return capsules


def select_inventory(catalog, selected, capsules, core_catalog):
    inventory = {}
    for name in selected:
        row = catalog["profiles"][name]
        label, prefix = row["capsule"], row["source_prefix"]
        require(prefix.endswith("/"), "Profile prefix")
        base.safe_name(prefix[:-1])
        all_members = capsules[label]["members"]
        required = row["required_files"]
        if required is None:
            names = sorted(member for member in all_members if member.startswith(prefix))
        else:
            require(type(required) is list and len(required) == len(set(required)), "Unique required files")
            for suffix in required:
                base.safe_name(suffix)
            names = [prefix + suffix for suffix in required]
        require(len(names) == row["files"] and names, ("Profile file count", name))
        total = 0
        for member in names:
            require(member.startswith(prefix) and member in all_members, ("Selected member", member))
            suffix = member[len(prefix):]
            base.safe_name(suffix)
            target = row["output_directory"] + "/" + suffix
            base.safe_name(target)
            require(target not in inventory, ("Duplicate destination", target))
            expected = all_members[member]
            inventory[target] = dict(expected, capsule=label, member=member, profile=name)
            total += expected["bytes"]
        require(total == row["payload_bytes"], ("Profile payload", name))
        require(inventory[row["output_directory"] + "/" + row["compiler"]]["sha256"] ==
                row["compiler_sha256"], ("Compiler pin", name))
    if "core" in selected:
        component = core_catalog["core_component"]
        require(component["capsule"] == "ordinary" and component["source_prefix"] == "qualified-tools/core/" and
                set(component["members"]) == {"native-compiler-rebuilt-2", "bootstrap-report.json"},
                "Original Core component inventory")
        for name, expected in component["members"].items():
            member = component["source_prefix"] + name
            require(capsules["ordinary"]["members"][member] == expected, ("Original Core member", name))
        member = component["source_prefix"] + "bootstrap-report.json"
        inventory["profiles/core/bootstrap-report.json"] = dict(component["members"]["bootstrap-report.json"],
            capsule="ordinary", member=member, profile="core")
    return inventory


def check_sources(catalog, core_catalog):
    base.check_validator_inputs(catalog)
    require(base.identity(BASE)["sha256"] == BASE_SHA256, "Original restorer changed")
    if core_catalog is not None:
        for field in ("base_restorer", "base_catalog"):
            row = core_catalog[field]
            base.safe_name(row["path"])
            base.read_regular(ROOT / row["path"], row)
        for name, row in core_catalog["consumer_inputs"].items():
            base.safe_name(name)
            base.read_regular(ROOT / name, row)


def qualify(output, catalog, core_catalog, selected):
    sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
    qualifications, compilers, calls = {}, {}, []
    with base.qualification_guard(output) as (events, outside_reads):
        for name in selected:
            row = catalog["profiles"][name]
            directory = output / row["output_directory"]
            compiler = directory / row["compiler"]
            observed = base.identity(compiler)
            require(observed["sha256"] == row["compiler_sha256"], ("Restored compiler", name))
            if name == "core":
                lock_path = ROOT / "compatibility/hia-toolchain-lock.json"
                lock_raw = base.read_regular(lock_path)
                lock = base.checked_json(lock_raw)
                require(lock["schema"] == "heptakernel.hia-toolchain-lock.v1" and
                        observed["sha256"] == lock["compiler_sha256"], "Original Core identity gate")
                result = dict(kind="original pinned Core identity gate", lock_sha256=base.sha(lock_raw),
                              compiler_sha256=observed["sha256"], profile=lock["profile"])
            else:
                module = importlib.import_module(base.MODULES[name])
                require(Path(module.__file__).resolve() == ROOT / "tools" / (base.MODULES[name] + ".py"),
                        ("Original validator path", name))
                result = module.validate_compiler(directory)
                calls.append(base.MODULES[name] + ".validate_compiler")
            qualifications[name] = dict(status="PASS", result=result)
            compilers[name] = dict(observed, directory=str(directory), classification=row["classification"])
        core_consumer = None
        if core_catalog is not None:
            require(core_catalog["consumer_module"] == "linux_dirent64_batch_support" and
                    core_catalog["consumer_function"] == "qualify" and
                    len(core_catalog["consumer_inputs"]) == 11, "Original Core consumer")
            module = importlib.import_module(core_catalog["consumer_module"])
            require(Path(module.__file__).resolve() == ROOT / "tests/linux_dirent64_batch_support.py",
                    "Original Core consumer path")
            result = module.qualify(Path(compilers["core"]["path"]), Path(compilers["views"]["directory"]))
            core_consumer = dict(status="PASS", result=result)
            calls.extend(("linux_dirent64_batch_support.qualify", "bootstrap_hia_link_views.validate_compiler"))
    require(not events and not outside_reads, "Qualification must be data-only")
    return dict(qualifications=qualifications, compilers=compilers, original_validator_calls=calls,
                core_consumer=core_consumer, prohibited_execution_events=events, unexpected_file_reads=outside_reads)


def restore(output, requested):
    output = base.fresh_output(output)
    selected = profiles(requested)
    catalog, catalog_raw = base.load_catalog()
    core_catalog = core_raw = None
    if "core" in selected:
        core_raw = base.read_regular(CORE_CATALOG, CORE_CATALOG_ID)
        core_catalog = base.checked_json(core_raw)
        require(core_catalog["schema"] == "heptakernel.production-runtime-toolchain-capsules.v2" and
                core_catalog["status"] == "INTEGRITY_VERIFIED", "Original Core catalog")
    check_sources(catalog, core_catalog)
    restorer = base.identity(Path(__file__).resolve())
    labels = {catalog["profiles"][name]["capsule"] for name in selected}
    capsules = admit_capsules(catalog, labels)
    inventory = select_inventory(catalog, selected, capsules, core_catalog)
    require(base.read_regular(base.CATALOG) == catalog_raw, "Catalog changed before restoration")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), requested_profiles=list(requested),
        selected_profiles=selected, restored_payload_files=len(inventory),
        restored_payload_bytes=sum(row["bytes"] for row in inventory.values()),
        catalog=base.identity(base.CATALOG), original_restorer=base.identity(BASE), restorer=restorer,
        core_catalog=base.identity(CORE_CATALOG) if core_catalog is not None else None,
        capsules={name:dict(archive=row["archive"], manifest=row["manifest"],
            checked_members=len(row["members"]), payload_bytes=row["payload_bytes"])
            for name,row in capsules.items()}, source_pins=catalog["validator_inputs"],
        selected_inventory=inventory, original_reports_unchanged=True, original_locks_unchanged=True,
        compiler_invocations=0, subject_calls=0, guest_executions=0,
        all_thirteen_profiles_restored=len(selected)==len(base.PROFILE_ORDER),
        full_toolchain_qualification_claimed=False,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        targets = {(row["capsule"],row["member"]):name for name,row in inventory.items()}
        require(len(targets) == len(inventory), "Unique selected member mapping")
        for label,row in capsules.items():
            for member,raw,expected in base.checked_members(row["raw"],row["members"],row["payload_bytes"]):
                target = targets.get((label,member))
                if target is not None:
                    base.write_member(fd,target,raw,expected["mode"])
        base.verify_tree(output,inventory)
        result = qualify(output,catalog,core_catalog,selected)
        base.verify_tree(output,inventory)
        check_sources(catalog,core_catalog)
        for label in labels:
            for field in ("archive","manifest"):
                row=catalog["capsules"][label][field]
                base.read_regular(ROOT/row["path"],row)
        require(base.read_regular(base.CATALOG)==catalog_raw and
                base.identity(Path(__file__).resolve())==restorer, "Restoration sources changed")
        if core_raw is not None:
            require(base.read_regular(CORE_CATALOG)==core_raw,"Core catalog changed")
        report.update(result,status="SELECTED_COMPILERS_ADMITTED",complete_selected_readback=True)
    except BaseException as error:
        report["error"]=repr(error)
        raise
    finally:
        try:
            raw=(json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
            base.write_member(fd,"report.json",raw,0o644)
        finally:
            os.close(fd)
    base.verify_tree(output,inventory,report_allowed=True)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile",action="append",choices=base.PROFILE_ORDER,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Run with python3 -I -S -B")
    report=restore(args.output,args.profile)
    print(json.dumps({name:report[name] for name in ("schema","status","selected_profiles",
        "restored_payload_files","restored_payload_bytes","compilers","compiler_invocations",
        "subject_calls","guest_executions","runtime_qualified","full_linux_acceptance")},sort_keys=True))


if __name__=="__main__":
    main()

