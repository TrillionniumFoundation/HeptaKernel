#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Install the complete qualified runtime108 consumer source closure."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import sys
import json

if sys.flags.optimize or not __debug__:
    raise SystemExit("Consumer staging requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stage_disk_init_getrusage_nochild_sources_v1 as original

strict = original.strict
SCHEMA = "heptakernel.getrusage-runtime108-consumer-staging.v1"
MANIFEST = "compatibility/disk-init-getrusage-nochild-v1-consumers.json"
PROVIDER = "tools/disk_init_user_entry_runtime_provider_v1.py"


def fields(identity):
    return {key: identity[key] for key in ("bytes", "mode", "sha256")}


def retained(path):
    identity = strict.regular(path)
    record = original.verify(path)
    assert record["original_source_count"] == 617 and record["overlay_sources"] == 82
    return record, identity


def check_manifest(manifest, overlay):
    assert manifest["schema"] == "heptakernel.getrusage-runtime108-consumer-overlay.v1"
    assert manifest["status"] == "QUALIFIED_CONSUMER_INPUTS_BOUND"
    assert manifest["original_source_commit"] == "3f3b5eccbcb210ed7e6414c212cddbf54201c3e3"
    assert manifest["base_overlay_sha256"] == overlay["manifest"]["sha256"]
    rows = manifest["consumers"]
    assert type(rows) is dict and len(rows) == manifest["consumer_count"] == 17
    assert not set(rows).intersection(overlay["original_sources"])
    assert not set(rows).intersection(overlay["installed"])
    assert rows[PROVIDER]["qualified"]["sha256"] == "013ae621e9e20b685fff220f4e5f16a1e1ad7548a27cb55a9f0e0192bb6408cc"
    for name, pair in rows.items():
        strict.safe(name)
        assert name.startswith(("tools/", "tests/")) and name.endswith((".py", ".S"))
        assert set(pair) == {"original_checkout", "qualified"}
        for row in pair.values():
            assert set(row) == {"bytes", "mode", "sha256"}
            assert type(row["bytes"]) is int and row["bytes"] > 0
            assert row["mode"] == 0o644
            assert type(row["sha256"]) is str and len(row["sha256"]) == 64
            assert all(c in "0123456789abcdef" for c in row["sha256"])
    return rows


def stage(candidate, overlay_path, output):
    candidate, output = Path(candidate).absolute(), Path(output).absolute()
    assert candidate == candidate.resolve(strict=True)
    assert output == output.resolve() and output.parent == output.parent.resolve(strict=True)
    assert not os.path.lexists(output)
    assert not output.is_relative_to(original.TARGET) and not output.is_relative_to(candidate)
    assert not candidate.is_relative_to(original.TARGET) and not original.TARGET.is_relative_to(candidate)
    overlay_path = Path(overlay_path).resolve(strict=True)
    overlay, overlay_identity = retained(overlay_path)
    manifest_path = candidate / MANIFEST
    manifest, manifest_identity = strict.read_json(manifest_path)
    rows = check_manifest(manifest, overlay)
    planned = {}
    for name, pair in rows.items():
        source, target = candidate / name, original.TARGET / name
        source_identity, before = strict.regular(source), strict.regular(target)
        assert fields(source_identity) == pair["qualified"]
        assert fields(before) in (pair["original_checkout"], pair["qualified"])
        planned[name] = dict(source=source_identity, before=before,
                             already_qualified=fields(before) == pair["qualified"])
    output.mkdir(mode=0o700)
    manifest_copy = original.save_copy(output / "manifest.json", manifest_path.read_bytes(),
                                      manifest_identity["mode"])
    result = dict(schema=SCHEMA, status="STAGING", output=str(output),
                  producer=strict.regular(Path(__file__).resolve()),
                  base_overlay_report=overlay_identity, manifest=manifest_identity,
                  manifest_snapshot=manifest_copy, planned=planned, installed={},
                  consumer_count=17, original_sources_unchanged=False, base_overlay_unchanged=False,
                  source_report_rewritten=False, new_hia_compiler_invocations=0,
                  new_native_subject_calls=0, new_guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance="HOLD")
    strict.save(output / "staging.json", result)
    try:
        for name, plan in planned.items():
            source, target = Path(plan["source"]["path"]), original.TARGET / name
            assert strict.regular(source) == plan["source"]
            assert strict.regular(target) == plan["before"]
            before_copy = original.save_copy(output / "before" / name, target.read_bytes(),
                                             plan["before"]["mode"])
            captured = original.save_copy(output / "inputs" / name, source.read_bytes(), 0o644)
            if not plan["already_qualified"]:
                temporary = target.with_name(target.name + ".runtime108-consumer-stage")
                original.save_copy(temporary, source.read_bytes(), 0o644)
                assert strict.regular(target) == plan["before"]
                os.replace(temporary, target)
            actual = strict.regular(target)
            assert fields(actual) == rows[name]["qualified"]
            result["installed"][name] = dict(before=before_copy, snapshot=captured, installed=actual)
            strict.save(output / ("staging-%02d.json" % len(result["installed"])), result)
        assert strict.regular(manifest_path) == manifest_identity
        assert retained(overlay_path) == (overlay, overlay_identity)
        result.update(status="QUALIFIED_CONSUMERS_INSTALLED",
                      original_sources_unchanged=True, base_overlay_unchanged=True,
                      changed_consumers=sum(not p["already_qualified"] for p in planned.values()))
        strict.save(output / "report.json", result)
        return verify(output / "report.json")
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        strict.save(output / "failure.json", result)
        raise


def verify(path):
    result, identity = strict.read_json(Path(path).resolve(strict=True))
    assert result["schema"] == SCHEMA and result["status"] == "QUALIFIED_CONSUMERS_INSTALLED"
    output = Path(result["output"])
    assert output == output.resolve(strict=True)
    assert not (output / "failure.json").exists()
    assert identity["path"] == str(output / "report.json")
    assert result["producer"] == strict.regular(Path(__file__).resolve())
    overlay, overlay_identity = retained(Path(result["base_overlay_report"]["path"]))
    assert overlay_identity == result["base_overlay_report"]
    manifest_path = output / "manifest.json"
    assert strict.regular(manifest_path) == result["manifest_snapshot"]
    manifest, _ = strict.read_json(manifest_path)
    rows = check_manifest(manifest, overlay)
    assert set(result["planned"]) == set(result["installed"]) == set(rows)
    assert result["consumer_count"] == 17
    for name, pair in rows.items():
        plan, installed = result["planned"][name], result["installed"][name]
        assert plan["before"]["path"] == installed["installed"]["path"] == str(original.TARGET / name)
        assert fields(plan["source"]) == pair["qualified"]
        assert fields(plan["before"]) in (pair["original_checkout"], pair["qualified"])
        assert plan["already_qualified"] is (fields(plan["before"]) == pair["qualified"])
        before, saved = output / "before" / name, output / "inputs" / name
        assert strict.regular(before) == installed["before"]
        assert fields(installed["before"]) == fields(plan["before"])
        assert strict.regular(saved) == installed["snapshot"]
        assert strict.regular(original.TARGET / name) == installed["installed"]
        assert fields(installed["snapshot"]) == fields(installed["installed"]) == pair["qualified"]
        assert saved.read_bytes() == (original.TARGET / name).read_bytes()
    assert result["changed_consumers"] == sum(not p["already_qualified"] for p in result["planned"].values())
    assert result["original_sources_unchanged"] is True and result["base_overlay_unchanged"] is True
    assert result["source_report_rewritten"] is False
    assert result["new_hia_compiler_invocations"] == result["new_native_subject_calls"] == result["new_guest_executions"] == 0
    assert result["runtime_qualified"] is False and result["full_linux_acceptance"] == "HOLD"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--overlay-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    sys.addaudithook(original.forbid_execution)
    if args.verify_only:
        assert not any((args.candidate, args.overlay_report, args.output))
        result = verify(args.verify_only)
    else:
        assert all((args.candidate, args.overlay_report, args.output))
        result = stage(args.candidate, args.overlay_report, args.output)
    print(json.dumps({key: result[key] for key in (
        "schema", "status", "consumer_count", "changed_consumers", "original_sources_unchanged",
        "base_overlay_unchanged", "source_report_rewritten", "new_hia_compiler_invocations",
        "new_native_subject_calls", "new_guest_executions", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
