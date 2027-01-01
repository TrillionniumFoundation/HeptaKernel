#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Install the runtime108 overlay while preserving every original runtime105 source."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Source staging requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime105_failed_guest_diagnostic_v1 as baseline
strict = baseline.strict
TARGET = baseline.SOURCE_ROOT
SCHEMA = "heptakernel.getrusage-runtime108-source-staging.v1"
MANIFEST = "compatibility/disk-init-getrusage-nochild-v1-overlay.json"
MAKE = "tools/disk_init_getrusage_nochild_v1.mk"


def bound_original(report_path):
    report_path = Path(report_path).resolve(strict=True)
    assert report_path == baseline.DESTINATION / "entry/runtime105/report.json"
    report, identity = strict.read_json(report_path)
    assert (identity["bytes"], identity["sha256"]) == (baseline.REPORT_BYTES, baseline.REPORT_SHA256)
    assert report["status"] == "BUILT" and report["native_linked_object_count"] == 105
    assert len(report["source_inputs"]) == 617
    result = {}
    for name, row in report["source_inputs"].items():
        strict.safe(name)
        actual = strict.regular(TARGET / name)
        assert baseline.identity_fields(actual) == row
        saved = strict.regular(report_path.parent / "inputs" / name)
        assert {k: actual[k] for k in ("bytes", "sha256", "mode")} == {
            k: saved[k] for k in ("bytes", "sha256", "mode")}
        result[name] = actual
    return report, identity, result


def check_manifest(manifest, original_report):
    assert manifest["schema"] == "heptakernel.getrusage-runtime108-source-overlay.v1"
    assert manifest["status"] == "SOURCE_OVERLAY_MANIFEST_BOUND"
    assert manifest["overlay_count"] == 82 and manifest["unchanged_original_source_count"] == 617
    composition, consumers, rows = (
        manifest["new_composition_sources"], manifest["additional_consumer_sources"], manifest["overlay"])
    assert len(composition) == 70 and len(consumers) == 12 and len(rows) == 82
    assert not set(composition).intersection(consumers)
    assert rows == {**composition, **consumers}
    assert manifest["baseline_report"] == baseline.identity_fields(original_report)
    for name, row in rows.items():
        strict.safe(name)
        assert set(row) == {"path", "bytes", "sha256", "mode"}
        assert row["path"] == str(TARGET / name)
        assert type(row["bytes"]) is int and row["bytes"] >= 0
        assert type(row["mode"]) is int and row["mode"] in (0o600, 0o644, 0o700, 0o755)
        assert len(row["sha256"]) == 64 and all(c in "0123456789abcdef" for c in row["sha256"])
    return rows


def save_copy(path, raw, mode):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    assert path.parent == path.parent.resolve(strict=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
    return strict.regular(path)


def stage(candidate, report_path, output):
    candidate, output = Path(candidate).absolute(), Path(output).absolute()
    assert candidate == candidate.resolve(strict=True)
    assert output == output.resolve() and output.parent == output.parent.resolve(strict=True)
    assert not os.path.lexists(output)
    assert not output.is_relative_to(TARGET) and not output.is_relative_to(candidate)
    assert not candidate.is_relative_to(TARGET) and not TARGET.is_relative_to(candidate)
    report, report_identity, original = bound_original(report_path)
    manifest_path = candidate / MANIFEST
    manifest, manifest_identity = strict.read_json(manifest_path)
    rows = check_manifest(manifest, report_identity)
    assert not set(rows).intersection(original)
    assert MAKE not in rows and MAKE not in original
    plan = {}
    for name in (*rows, MAKE):
        source = candidate / name
        identity = strict.regular(source)
        if name in rows:
            expected = rows[name]
            assert identity["bytes"] == expected["bytes"] and identity["sha256"] == expected["sha256"]
            assert bool(identity["mode"] & 0o111) == bool(expected["mode"] & 0o111)
            mode = expected["mode"]
        else:
            assert identity["mode"] in (0o600, 0o644)
            mode = 0o644
        target = TARGET / name
        before = strict.regular(target) if os.path.lexists(target) else None
        plan[name] = dict(source=identity, target=str(target), mode=mode, before=before)
    output.mkdir(mode=0o700)
    manifest_snapshot = save_copy(output / "manifest.json", manifest_path.read_bytes(), manifest_identity["mode"])
    installed = {}
    for name, item in plan.items():
        source, target = Path(item["source"]["path"]), Path(item["target"])
        assert strict.regular(source) == item["source"]
        raw = source.read_bytes()
        captured = save_copy(output / "inputs" / name, raw, item["mode"])
        before_copy = None
        if item["before"] is not None:
            assert strict.regular(target) == item["before"]
            before_copy = save_copy(output / "before" / name, target.read_bytes(), item["before"]["mode"])
        else:
            assert not os.path.lexists(target)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        assert target.parent == target.parent.resolve(strict=True)
        temporary = target.with_name(target.name + ".runtime108-stage")
        save_copy(temporary, raw, item["mode"])
        if item["before"] is None:
            os.link(temporary, target)
            temporary.unlink()
        else:
            assert strict.regular(target) == item["before"]
            os.replace(temporary, target)
        installed[name] = dict(**item, snapshot=captured, preimage=before_copy,
                               installed=strict.regular(target))
    assert strict.regular(manifest_path) == manifest_identity
    assert bound_original(report_path)[2] == original
    result = dict(schema=SCHEMA, status="SOURCE_OVERLAY_INSTALLED", output=str(output),
                  original_report=report_identity, original_sources=original,
                  manifest=manifest_identity, manifest_snapshot=manifest_snapshot,
                  overlay_sources=82, composition_additions=70, consumer_additions=12,
                  make_entry_additions=1, installed=installed, original_source_count=617,
                  all_original_source_bytes_sizes_modes_unchanged=True,
                  source_permissions_restored_from_frozen_overlay=True,
                  new_hia_compiler_invocations=0, new_native_subject_calls=0,
                  new_guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    strict.save(output / "report.json", result)
    return verify(output / "report.json")


def verify(path):
    result, report_identity = strict.read_json(Path(path).resolve(strict=True))
    assert result["schema"] == SCHEMA and result["status"] == "SOURCE_OVERLAY_INSTALLED"
    output = Path(result["output"])
    assert report_identity["path"] == str(output / "report.json")
    original, original_identity, sources = bound_original(result["original_report"]["path"])
    assert original_identity == result["original_report"] and sources == result["original_sources"]
    manifest_path = output / "manifest.json"
    assert strict.regular(manifest_path) == result["manifest_snapshot"]
    manifest, _ = strict.read_json(manifest_path)
    rows = check_manifest(manifest, original_identity)
    assert set(result["installed"]) == set(rows) | {MAKE}
    assert result["overlay_sources"] == 82 and result["original_source_count"] == 617
    assert result["composition_additions"] == 70 and result["consumer_additions"] == 12
    assert result["make_entry_additions"] == 1
    for name, row in result["installed"].items():
        actual = strict.regular(TARGET / name)
        assert actual == row["installed"]
        snapshot = strict.regular(output / "inputs" / name)
        assert snapshot == row["snapshot"]
        expected = rows[name] if name in rows else dict(
            bytes=snapshot["bytes"], sha256=snapshot["sha256"], mode=0o644)
        for key in ("bytes", "sha256", "mode"):
            assert actual[key] == snapshot[key] == expected[key]
        assert row["mode"] == expected["mode"] and row["target"] == str(TARGET / name)
        assert row["source"]["bytes"] == expected["bytes"] and row["source"]["sha256"] == expected["sha256"]
        if row["before"] is not None:
            preimage = strict.regular(output / "before" / name)
            assert preimage == row["preimage"]
            assert {k: preimage[k] for k in ("bytes", "sha256", "mode")} == {
                k: row["before"][k] for k in ("bytes", "sha256", "mode")}
        else:
            assert row["preimage"] is None and not os.path.lexists(output / "before" / name)
    assert result["all_original_source_bytes_sizes_modes_unchanged"] is True
    assert result["source_permissions_restored_from_frozen_overlay"] is True
    assert result["new_hia_compiler_invocations"] == result["new_native_subject_calls"] == result["new_guest_executions"] == 0
    assert result["runtime_qualified"] is False and result["full_linux_acceptance"] == "HOLD"
    return result


def forbid_execution(event, args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.fork", "os.forkpty", "ctypes.dlopen"):
        raise RuntimeError("Source staging cannot execute external code: " + event)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--baseline-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    sys.addaudithook(forbid_execution)
    if args.verify_only:
        assert not any((args.candidate, args.baseline_report, args.output))
        result = verify(args.verify_only)
    else:
        assert all((args.candidate, args.baseline_report, args.output))
        result = stage(args.candidate, args.baseline_report, args.output)
    print(json.dumps({key: result[key] for key in (
        "schema", "status", "original_source_count", "overlay_sources", "make_entry_additions",
        "all_original_source_bytes_sizes_modes_unchanged", "new_hia_compiler_invocations",
        "new_native_subject_calls", "new_guest_executions", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
