#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit a restored immutable runtime105 into an explicit local clock domain.

No original report or image is changed. Admission calls the real complete
provider before observing both ELF identities again and recording a local
freeze. Replay retains that observation; it never creates a new timestamp.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit("Restored clock admission requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime105_checkpoint_v1 as strict
import restore_hia_runtime105_failed_guest_diagnostic_v1 as restoration
SCHEMA = "heptakernel.runtime105-restored-clock-admission.v1"
PROVIDER_SHA256 = "013ae621e9e20b685fff220f4e5f16a1e1ad7548a27cb55a9f0e0192bb6408cc"
DOMAIN_KEYS = {"boot_id", "time_namespace_device", "time_namespace_inode", "time_namespace_offsets",
               "time_for_children_namespace_device", "time_for_children_namespace_inode",
               "clock_id", "clock_implementation", "clock_monotonic", "clock_adjustable"}
def identity(path):
    return restoration.identity_fields(strict.regular(Path(path).resolve(strict=True)))
def clock_domain():
    """Identify Linux boot and time-namespace origin, not just a numeric clock."""
    assert sys.platform == "linux"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot)
    namespace = os.stat("/proc/self/ns/time")
    children = os.stat("/proc/self/ns/time_for_children")
    origin = (namespace.st_dev, namespace.st_ino)
    assert (children.st_dev, children.st_ino) == origin, "current and child time namespaces differ"
    # Linux exposes timens_offsets for time_for_children. Only identify the
    # current clock with those offsets when both namespace handles agree.
    offsets = Path("/proc/self/timens_offsets").read_text()
    namespace_after = os.stat("/proc/self/ns/time")
    children_after = os.stat("/proc/self/ns/time_for_children")
    assert (namespace_after.st_dev, namespace_after.st_ino) == origin, "current time namespace changed"
    assert (children_after.st_dev, children_after.st_ino) == origin, "child time namespace changed"
    rows = [line.split() for line in offsets.splitlines()]
    assert len(rows) == 2 and {row[0] for row in rows} == {"monotonic", "boottime"}
    for row in rows:
        assert len(row) == 3
        int(row[1]); assert 0 <= int(row[2]) < 1000000000
    info = time.get_clock_info("monotonic")
    assert info.monotonic is True and info.adjustable is False
    assert info.implementation == "clock_gettime(CLOCK_MONOTONIC)"
    return dict(boot_id=boot, time_namespace_device=namespace.st_dev, time_namespace_inode=namespace.st_ino,
        time_for_children_namespace_device=children.st_dev, time_for_children_namespace_inode=children.st_ino,
        time_namespace_offsets=offsets, clock_id="CLOCK_MONOTONIC", clock_implementation=info.implementation,
        clock_monotonic=info.monotonic, clock_adjustable=info.adjustable)
def validate_domain(domain):
    assert type(domain) is dict and set(domain) == DOMAIN_KEYS
    assert re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", domain["boot_id"])
    for key in ("time_namespace_device", "time_namespace_inode",
                "time_for_children_namespace_device", "time_for_children_namespace_inode"):
        assert type(domain[key]) is int and domain[key] > 0
    assert (domain["time_namespace_device"], domain["time_namespace_inode"]) == (
        domain["time_for_children_namespace_device"], domain["time_for_children_namespace_inode"])
    assert domain["clock_id"] == "CLOCK_MONOTONIC"
    assert domain["clock_implementation"] == "clock_gettime(CLOCK_MONOTONIC)"
    assert domain["clock_monotonic"] is True and domain["clock_adjustable"] is False
    rows = [line.split() for line in domain["time_namespace_offsets"].splitlines()]
    assert len(rows) == 2 and {row[0] for row in rows} == {"monotonic", "boottime"}
    for row in rows:
        assert len(row) == 3
        int(row[1]); assert 0 <= int(row[2]) < 1000000000
def require_current_domain(admission):
    validate_domain(admission["execution_clock_domain"])
    assert clock_domain() == admission["execution_clock_domain"], "execution clock domain changed"
    assert time.monotonic_ns() > admission["local_image_frozen_monotonic_ns"]
def read_restoration(path):
    """Recheck the pinned transport and restored tree; a flag is not admission."""
    path = Path(path).resolve(strict=True)
    report, before = strict.read_json(path)
    assert report["schema"] == restoration.SCHEMA and report["status"] == "DIAGNOSTIC_INPUTS_RESTORED"
    assert report["source_run_id"] == restoration.RUN_ID and report["source_artifact_id"] == restoration.ARTIFACT_ID
    assert report["source_commit"] == restoration.SOURCE_COMMIT and report["source_run_conclusion"] == "failure"
    assert report["original_build_status"] == "BUILT"
    assert report["original_root"] == str(restoration.DESTINATION)
    assert report["original_source_root"] == str(restoration.SOURCE_ROOT)
    assert report["original_reports_rewritten"] is False and report["successful_checkpoint_selected"] is False
    assert report["new_guest_executions"] == report["new_hia_compiler_invocations"] == report["new_native_subject_calls"] == 0
    assert report["runtime_qualified"] is False and report["default_runtime_installed"] is False
    assert report["full_linux_acceptance"] == "HOLD"
    for key in ("all_archive_members_reverified", "complete_xz_stream_and_tar_end_reverified",
                "all_restored_bytes_sizes_modes_reverified", "original_paths_preserved"):
        assert report[key] is True
    # The outer ZIP was admitted during restoration. Subsequent clock readback
    # independently pins the retained tar/index and complete original tree.
    assert (report["packed_zip"]["bytes"], report["packed_zip"]["sha256"]) == (restoration.ZIP_BYTES, restoration.ZIP_SHA256)
    names = {restoration.NAME + ".tar.xz", restoration.NAME + ".tar.xz.index.json"}
    assert set(report["zip_members"]) == names
    for name, row in report["zip_members"].items():
        assert row["path"] == str(path.parent / "archive-members" / name)
        assert strict.regular(Path(row["path"])) == row
    archive = path.parent / "archive-members" / (restoration.NAME + ".tar.xz")
    actual_archive = strict.regular(archive)
    assert (actual_archive["bytes"], actual_archive["sha256"]) == (restoration.ARCHIVE_BYTES, restoration.ARCHIVE_SHA256)
    index, index_identity = strict.read_json(archive.with_name(archive.name + ".index.json"))
    assert (index_identity["bytes"], index_identity["sha256"]) == (restoration.INDEX_BYTES, restoration.INDEX_SHA256)
    rows, payload = restoration.validate_index(index, archive)
    assert report["payload"] == dict(members=restoration.MEMBERS, bytes=payload)
    strict.tree_snapshot(restoration.DESTINATION, rows)
    assert strict.regular(Path(report["original_build_report"]["path"])) == report["original_build_report"]
    assert (report["original_build_report"]["bytes"], report["original_build_report"]["sha256"]) == (restoration.REPORT_BYTES, restoration.REPORT_SHA256)
    assert report["original_build_report"]["path"] == str(restoration.DESTINATION / "entry/runtime105/report.json")
    for row in report["metadata"].values():
        assert strict.regular(Path(row["path"])) == row
    restoration.metadata(Path(report["metadata"]["run"]["path"]), Path(report["metadata"]["artifact"]["path"]))
    assert strict.regular(path) == before
    return report, restoration.identity_fields(before)
def image_identities(view):
    rows = {key: view["executable"][key] for key in ("linked", "image")}
    assert len({row["path"] for row in rows.values()}) == 2
    for row in rows.values():
        assert identity(row["path"]) == row
    return rows
def projection_contract(original, admission):
    """Validate a saved metadata projection; this alone never proves images."""
    assert admission["schema"] == SCHEMA and admission["status"] == "LOCAL_CLOCK_ADMITTED"
    assert admission["original_build_report"] == original["source_report"]
    assert admission["images"] == {key: original["executable"][key] for key in ("linked", "image")}
    assert original["image_frozen_monotonic_ns"] == original["executable"]["image_frozen_monotonic_ns"]
    assert admission["original_image_frozen_monotonic_ns"] == original["image_frozen_monotonic_ns"]
    assert admission["original_clock_domain"] == "unrecorded producer domain; never compared to the consumer clock"
    assert admission["original_provider_view_sha256"] == hashlib.sha256(
        json.dumps(original, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    assert admission["full_original_provider_verification_completed"] is True
    assert admission["both_original_elf_identities_reverified"] is True
    assert admission["original_reports_rewritten"] is False and admission["original_images_rewritten"] is False
    assert admission["new_guest_executions"] == admission["new_hia_compiler_invocations"] == 0
    assert admission["runtime_qualified"] is False and admission["full_linux_acceptance"] == "HOLD"
    validate_domain(admission["execution_clock_domain"])
    keys = ("verification_started_monotonic_ns", "verification_completed_monotonic_ns",
            "image_readback_started_monotonic_ns", "local_image_frozen_monotonic_ns",
            "image_readback_completed_monotonic_ns")
    values = [admission[key] for key in keys]
    assert all(type(value) is int and value > 0 for value in values)
    assert all(left < right for left, right in zip(values, values[1:]))
def execution_view(original, admission, admission_identity):
    projection_contract(original, admission)
    assert set(admission_identity) == {"path", "bytes", "sha256"}
    assert type(admission_identity["bytes"]) is int and admission_identity["bytes"] > 0
    assert re.fullmatch("[0-9a-f]{64}", admission_identity["sha256"])
    projected = dict(original)
    projected["image_frozen_monotonic_ns"] = admission["local_image_frozen_monotonic_ns"]
    projected["restored_clock_binding"] = dict(schema=SCHEMA, execution_clock_domain=admission["execution_clock_domain"],
        original_image_frozen_monotonic_ns=admission["original_image_frozen_monotonic_ns"],
        original_provider_view_sha256=admission["original_provider_view_sha256"],
        restoration_receipt=admission["restoration_receipt"], admission_receipt=admission_identity)
    assert {key: value for key, value in projected.items() if key not in ("image_frozen_monotonic_ns", "restored_clock_binding")} == {
        key: value for key, value in original.items() if key != "image_frozen_monotonic_ns"}
    assert projected["executable"] == original["executable"]
    return projected
def receipt_fields(path, admission):
    return dict(restored_clock_admission=identity(path), restoration_receipt=admission["restoration_receipt"],
        execution_clock_domain=admission["execution_clock_domain"],
        original_image_frozen_monotonic_ns=admission["original_image_frozen_monotonic_ns"])
def admit(build_report, restoration_receipt, output):
    output = Path(output).resolve()
    assert not os.path.lexists(output) and output.parent == output.parent.resolve(strict=True)
    restored, receipt_identity = read_restoration(restoration_receipt)
    build_report = Path(build_report).resolve(strict=True)
    assert identity(build_report) == restoration.identity_fields(restored["original_build_report"])
    from disk_init_user_entry_runtime_provider_v1 import verify
    import disk_init_user_entry_runtime_provider_v1 as provider
    provider_source = identity(provider.__file__)
    assert provider_source["sha256"] == PROVIDER_SHA256
    assert verify is provider.verify
    domain = clock_domain()
    started = time.monotonic_ns()
    original = verify(build_report)
    completed = time.monotonic_ns()
    assert original["source_report"] == identity(build_report)
    assert original["native_linked_object_count"] == 105 and original["runtime_qualified"] is False
    assert original["default_runtime_installed"] is False and original["guest_executions"] == 0
    assert identity(provider.__file__) == provider_source
    assert identity(restoration_receipt) == receipt_identity
    assert clock_domain() == domain
    read_started = time.monotonic_ns()
    images = image_identities(original)
    frozen = time.monotonic_ns()
    assert image_identities(original) == images
    read_completed = time.monotonic_ns()
    assert clock_domain() == domain
    base_path = output.with_name("original-provider-view.json")
    strict.save(base_path, original)
    result = dict(schema=SCHEMA, status="LOCAL_CLOCK_ADMITTED", original_build_report=original["source_report"],
        restoration_receipt=receipt_identity, images=images, original_provider_view=identity(base_path),
        original_provider_view_sha256=hashlib.sha256(json.dumps(original, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest(),
        provider_source=provider_source, clock_source=identity(__file__), execution_clock_domain=domain,
        original_image_frozen_monotonic_ns=original["image_frozen_monotonic_ns"],
        original_clock_domain="unrecorded producer domain; never compared to the consumer clock",
        verification_started_monotonic_ns=started, verification_completed_monotonic_ns=completed,
        image_readback_started_monotonic_ns=read_started, local_image_frozen_monotonic_ns=frozen,
        image_readback_completed_monotonic_ns=read_completed,
        full_original_provider_verification_completed=True, both_original_elf_identities_reverified=True,
        original_reports_rewritten=False, original_images_rewritten=False,
        new_guest_executions=0, new_hia_compiler_invocations=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    projection_contract(original, result)
    strict.save(output, result)
    require_current_domain(result)
    assert identity(build_report) == result["original_build_report"]
    return original, result
def verify_admission(path, original, restoration_receipt, *, current_domain):
    path = Path(path).resolve(strict=True)
    admission, before = strict.read_json(path)
    restored, receipt_identity = read_restoration(restoration_receipt)
    assert admission["restoration_receipt"] == receipt_identity
    assert admission["original_build_report"] == restoration.identity_fields(restored["original_build_report"])
    assert admission["provider_source"] == identity(ROOT / "tools/disk_init_user_entry_runtime_provider_v1.py")
    assert admission["provider_source"]["sha256"] == PROVIDER_SHA256
    assert admission["clock_source"] == identity(__file__)
    assert admission["original_provider_view"]["path"] == str(path.with_name("original-provider-view.json"))
    assert identity(admission["original_provider_view"]["path"]) == admission["original_provider_view"]
    assert strict.read_json(Path(admission["original_provider_view"]["path"]))[0] == original
    projection_contract(original, admission)
    assert image_identities(original) == admission["images"]
    if current_domain:
        require_current_domain(admission)
    assert strict.regular(path) == before
    return admission
