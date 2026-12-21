#!/usr/bin/env python3
"""Read retained readonly12 evidence bytes; run no compiler, native oracle or guest."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tarfile
spec = importlib.util.spec_from_file_location("fresh_evidence_bytes", Path(__file__).with_name("fresh_archive_byte_verifier.py"))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
require, same, parse = v.require, v.same_identity, v.parse
SCHEMA = "heptakernel.current102-readonly12-evidence.v1"

def member(path):
    require(Path(path).is_absolute(), "Expected an original absolute path")
    return "payload/" + path.lstrip("/")

def read_member(archive, name):
    with tarfile.open(archive, mode="r|xz") as tar:
        for item in tar:
            if item.name == name:
                require(item.isfile(), "Expected regular metadata member")
                return tar.extractfile(item).read()
    raise ValueError("Missing metadata member: " + name)

def readonly_blockdev(argv, disk):
    definitions = [parse(argv[i + 1].encode()) for i, value in enumerate(argv) if value == "-blockdev"]
    expected = [dict(driver="file", filename=disk, **{"node-name": "ext2-file", "read-only": True, "auto-read-only": False}),
                dict(driver="raw", file="ext2-file", **{"node-name": "ext2", "read-only": True, "auto-read-only": False})]
    require(definitions == expected, "Actual QEMU blockdev readonly identity differs")
    return definitions

def verify(archive, archive_sha, manifest_sha, fresh_archive=None, compilers13=None, qualified_tools=None):
    before = v.digest(archive)
    require(before["sha256"] == archive_sha, "Archive identity differs")
    raw = read_member(archive, "manifest.json")
    require(hashlib.sha256(raw).hexdigest() == manifest_sha, "Manifest identity differs")
    m = parse(raw)
    require(m["schema"] == SCHEMA and m["status"] == "CAPTURED", "Unsupported manifest")
    require(m["fresh_guest_executions"] == m["fresh_compiler_invocations"] == 0 and
        m["runtime_qualified"] is False and m["default_runtime_integrated"] is False and
        m["owned_getcwd_semantics_qualified"] is False and m["full_linux_acceptance"] == "HOLD" and m["readonly_media"] is True, "Scope differs")
    rows = {member(p): row for p, row in m["payload"].items()}
    rows["manifest.json"] = dict(bytes=len(raw), sha256=manifest_sha, mode=0o644)
    result = v.read_archive(archive, rows, before)
    fresh_raw = read_member(archive, member(m["external_fresh_manifest"]["path"]))
    same(dict(bytes=len(fresh_raw), sha256=hashlib.sha256(fresh_raw).hexdigest()),
         m["external_fresh_manifest"], "External fresh manifest")
    fresh = parse(fresh_raw)
    require(fresh["schema"] == "heptakernel.owned-getcwd-current-source-transport-archive.v1" and
            fresh["status"] == "CAPTURED", "External fresh manifest schema differs")
    sections = {(x["path"], x["bytes"], x["sha256"]) for x in fresh["metadata_section_receipts"]}
    indexes = dict(payload=m["payload"], external_fresh=fresh["groups"]["evidence"],
        external_tools=fresh["groups"]["external_tools"], host_requirement=m["host_requirements"])
    for item in m["typed_receipt_bindings"]:
        row, kind = item["receipt"], item["kind"]
        if kind == "elf_metadata_section":
            require((row["path"], row["bytes"], row["sha256"]) in sections and
                row["path"] in fresh["groups"]["evidence"], "Unbound ELF metadata section")
        else:
            require(kind in indexes and row["path"] in indexes[kind], "Unbound typed receipt")
            same(indexes[kind][row["path"]], row, "Typed receipt binding")
    for name, row in m["source_inputs"].items():
        require(row["path"] == m["source_root"] + "/" + name, "Source path differs")
        same(m["payload"][row["path"]], row, "Original source")
        same(m["payload"][m["ordinary_output"] + "/inputs/source/" + name], row, "Source snapshot")
    require(len(m["source_inputs"]) == 599, "Source closure count differs")
    require(len(m["case_inventory"]) == 12 and
        sum(x["actual_syscalls"] for x in m["case_inventory"]) == 308 and
        sum(x["completed_returns"] for x in m["case_inventory"]) == 308, "Case cohort differs")
    for case in m["case_inventory"]:
        require(case["status"] == "PASS" and case["qemu_returncode"] == 0, "Case failed")
        same(m["payload"][case["report"]["path"]], case["report"], "Case report")
        require(case["readonly_media"] is True, "Case readonly scope differs")
        require(readonly_blockdev(case["actual_argv"], case["disk"]["path"]) == case["readonly_blockdev"], "Retained readonly blockdev differs")
    require(set(fresh["external_tool_archives"]) == {"compilers13", "qualified_tools"}, "Tool archives differ")
    covered = set()
    for name, entry in fresh["external_tool_archives"].items():
        same(entry["archive"], m["external_archives"][name]["archive"], "External archive binding")
        require(len(entry["members"]) == m["external_archives"][name]["complete_member_count"], "Tool member count differs")
        for archive_member, required in entry["required_members"].items():
            require(archive_member in entry["members"], "Missing required tool member")
            destination = required["destination"]
            require(destination in fresh["groups"]["external_tools"], "Missing tool destination")
            for key in ("bytes", "sha256", "mode"):
                require(required[key] == entry["members"][archive_member][key] ==
                        fresh["groups"]["external_tools"][destination][key], "Tool identity differs")
            covered.add(destination)
    require(covered == set(fresh["groups"]["external_tools"]), "External tool mapping incomplete")
    for row in m["qemu_required_files"].values():
        same(fresh["groups"]["external_tools"][row["path"]], row, "Fixed QEMU dependency")
    external_results = {}
    if fresh_archive is not None:
        entry = m["external_archives"]["fresh_current102"]
        external_rows = {member(p): row for p, row in fresh["groups"]["evidence"].items()}
        external_rows["manifest.json"] = dict(bytes=len(fresh_raw), sha256=hashlib.sha256(fresh_raw).hexdigest(), mode=0o644)
        checked = v.read_archive(fresh_archive, external_rows, entry["archive"])
        require(checked["tar_bytes"] == entry["tar_bytes"] and checked["tar_sha256"] == entry["tar_sha256"],
                "Fresh tar stream differs")
        external_results["fresh_current102"] = checked
    tools = dict(compilers13=compilers13, qualified_tools=qualified_tools)
    require(all(x is None for x in tools.values()) or all(x is not None for x in tools.values()),
            "Supply both external tool archives together")
    for name, path in tools.items():
        if path is not None:
            entry = fresh["external_tool_archives"][name]
            checked = v.read_archive(path, entry["members"], entry["archive"])
            require(checked["tar_bytes"] == entry["tar_bytes"] and checked["tar_sha256"] == entry["tar_sha256"],
                    "Tool tar stream differs")
            external_results[name] = checked
    same(v.digest(archive), before, "Archive changed")
    result.update(schema=SCHEMA + ".readback", artifact_identity_only=True, readonly_media=True, readonly_qemu_blockdev_checked=True,
        typed_receipts=len(m["typed_receipt_bindings"]), source_count=len(m["source_inputs"]),
        external_manifest_bindings_checked=True, external_archives=external_results,
        fresh_compiler_invocations=0, fresh_guest_executions=0, native_oracle_reexecuted=False,
        ordinary_oracle_reexecuted=False, self_contained_execution_environment=False, full_linux_acceptance="HOLD")
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--expected-archive-sha256", required=True)
    p.add_argument("--expected-manifest-sha256", required=True)
    p.add_argument("--fresh-archive", type=Path)
    p.add_argument("--compilers13", type=Path)
    p.add_argument("--qualified-tools", type=Path)
    a = p.parse_args()
    print(json.dumps(verify(a.archive, a.expected_archive_sha256, a.expected_manifest_sha256,
        a.fresh_archive, a.compilers13, a.qualified_tools), sort_keys=True))

if __name__ == "__main__":
    main()
