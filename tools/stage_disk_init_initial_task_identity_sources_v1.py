#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Install the exact identity109 addition after all 716 runtime108 source inputs."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Identity source staging requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stage_disk_init_getrusage_nochild_consumers_v1 as predecessor

original = predecessor.original
strict = original.strict
TARGET = original.TARGET
SCHEMA = "heptakernel.initial-task-identity-runtime109-source-staging.v1"
MANIFEST = "compatibility/disk-init-initial-task-identity-v1-overlay.json"
PROOF = "validation/runtime109-initial-task-identity-static-20270101/ci-source-closure.json"
PROOF_SHA256 = "041b90ff7c81dbd9c084ed25a1b78512751c43764fcded25fc9f7c1f57f02bb0"
ENTRIES = {
    "tools/disk_init_initial_task_identity_v1.mk",
    "tools/freeze_disk_init_initial_task_identity_execution_v1.py",
    "tools/verify_disk_init_initial_task_identity_retained_v1.py",
}


def fields(row):
    return {key: row[key] for key in ("bytes", "sha256", "mode")}


def retained(path):
    identity = strict.regular(path)
    consumers = predecessor.verify(path)
    assert consumers["consumer_count"] == 17
    overlay, overlay_identity = predecessor.retained(Path(consumers["base_overlay_report"]["path"]))
    assert overlay_identity == consumers["base_overlay_report"]
    protected = dict(overlay["original_sources"])
    assert len(protected) == 617
    for name, record in overlay["installed"].items():
        assert name not in protected
        protected[name] = record["installed"]
    assert len(protected) == 700 and original.MAKE in protected
    for name, record in consumers["installed"].items():
        assert name not in protected
        protected[name] = record["installed"]
    assert len(protected) == 717
    return consumers, identity, protected


def check_manifest(manifest, proof, proof_identity, consumers, protected):
    assert manifest["schema"] == "heptakernel.initial-task-identity-runtime109-source-overlay.v1"
    assert manifest["status"] == "QUALIFIED_SOURCE_INPUTS_BOUND"
    assert manifest["original_source_commit"] == "3f3b5eccbcb210ed7e6414c212cddbf54201c3e3"
    assert proof_identity["sha256"] == manifest["source_closure_proof_sha256"] == PROOF_SHA256
    assert manifest["base_consumer_manifest_sha256"] == consumers["manifest"]["sha256"]
    baseline = dict(proof["retained105_source_inputs"])
    assert len(baseline) == 617
    for records, count in ((proof["retained108_overlay82"], 82),
                           (proof["retained108guest24_missing_from_617_plus82"], 17)):
        assert len(records) == count
        for name, record in records.items():
            assert name not in baseline
            baseline[name] = record
    assert len(baseline) == 716
    assert set(protected) == set(baseline) | {original.MAKE}
    for name, record in baseline.items():
        assert all(protected[name][key] == record[key] for key in ("bytes", "sha256"))
    complete = proof["complete_stage_source_inventory"]
    assert len(complete) == 750 and set(baseline) <= set(complete)
    expected = {name: fields(record) for name, record in complete.items() if name not in baseline}
    assert len(expected) == 34
    assert manifest["source_inputs"] == expected and manifest["source_input_count"] == 34
    assert manifest["formal_source_count"] == len(proof["formal_source_inputs"]) == 710
    assert manifest["new_guest_consumer_count"] == len(proof["actual_new4_source_snapshot"]) == 644
    assert manifest["retained_guest_consumer_count"] == len(proof["actual_retained24_source_snapshot"]) == 665
    assert manifest["combined_guest_consumer_count"] == len(proof["combined_actual109_consumers"]) == 667
    assert len(proof["combined109_consumers_missing_from_617_plus82_plus17"]) == 27
    assert len(proof["formal109_missing_from_617_plus82_plus17"]) == 22
    assert not proof["new109guest4_different_from_617_plus82_plus17"]
    assert not proof["retained109guest24_different_from_617_plus82_plus17"]
    entries = manifest["entrypoints"]
    assert set(entries) == ENTRIES and manifest["entrypoint_count"] == 3
    assert not set(entries) & set(complete)
    rows = dict(expected)
    rows.update(entries)
    assert len(rows) == 37 and not set(rows) & set(protected)
    for name, record in rows.items():
        strict.safe(name)
        assert name.startswith(("arch/", "compatibility/", "docs/", "src/", "tests/", "tools/"))
        assert set(record) == {"bytes", "sha256", "mode"}
        assert type(record["bytes"]) is int and record["bytes"] > 0
        assert record["mode"] in (0o600, 0o644)
        assert type(record["sha256"]) is str and len(record["sha256"]) == 64
        assert all(c in "0123456789abcdef" for c in record["sha256"])
    return rows


def stage(candidate, consumer_path, output):
    candidate, output = Path(candidate).absolute(), Path(output).absolute()
    assert candidate == candidate.resolve(strict=True)
    assert output == output.resolve() and output.parent == output.parent.resolve(strict=True)
    assert not os.path.lexists(output)
    assert not output.is_relative_to(TARGET) and not output.is_relative_to(candidate)
    assert not candidate.is_relative_to(TARGET) and not TARGET.is_relative_to(candidate)
    consumer_path = Path(consumer_path).resolve(strict=True)
    consumers, consumer_identity, protected = retained(consumer_path)
    manifest_path, proof_path = candidate / MANIFEST, candidate / PROOF
    manifest, manifest_identity = strict.read_json(manifest_path)
    proof, proof_identity = strict.read_json(proof_path)
    rows = check_manifest(manifest, proof, proof_identity, consumers, protected)
    planned = {}
    for name, expected in rows.items():
        source, target = candidate / name, TARGET / name
        actual = strict.regular(source)
        assert all(actual[key] == expected[key] for key in ("bytes", "sha256"))
        assert actual["mode"] in (0o600, 0o644)
        before = strict.regular(target) if os.path.lexists(target) else None
        planned[name] = dict(source=actual, before=before, target=str(target), mode=expected["mode"])
    output.mkdir(mode=0o700)
    result = dict(
        schema=SCHEMA, status="STAGING", output=str(output),
        producer=strict.regular(Path(__file__).resolve()),
        retained_consumer_report=consumer_identity, protected_sources=protected,
        original_source_count=617, retained_composition_sources=82, retained_consumer_sources=17,
        retained_make_entrypoints=1, new_source_inputs=34, new_entrypoints=3,
        manifest=manifest_identity, source_closure_proof=proof_identity,
        manifest_snapshot=original.save_copy(output / "manifest.json", manifest_path.read_bytes(), manifest_identity["mode"]),
        source_closure_snapshot=original.save_copy(output / "source-closure.json", proof_path.read_bytes(), proof_identity["mode"]),
        planned=planned, installed={}, all_protected_sources_unchanged=False,
        original_reports_rewritten=False, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_guest_executions=0,
        runtime_qualified=False, full_linux_acceptance="HOLD",
    )
    strict.save(output / "staging.json", result)
    try:
        for name, item in planned.items():
            source, target = Path(item["source"]["path"]), Path(item["target"])
            assert strict.regular(source) == item["source"]
            before_copy = None
            if item["before"] is None:
                assert not os.path.lexists(target)
            else:
                assert strict.regular(target) == item["before"]
                before_copy = original.save_copy(output / "before" / name, target.read_bytes(), item["before"]["mode"])
            captured = original.save_copy(output / "inputs" / name, source.read_bytes(), item["mode"])
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            assert target.parent == target.parent.resolve(strict=True)
            temporary = target.with_name(target.name + ".initial-task-identity-stage")
            original.save_copy(temporary, source.read_bytes(), item["mode"])
            if item["before"] is None:
                os.link(temporary, target)
                temporary.unlink()
            else:
                assert strict.regular(target) == item["before"]
                os.replace(temporary, target)
            actual = strict.regular(target)
            assert fields(actual) == rows[name]
            result["installed"][name] = dict(installed=actual, snapshot=captured, preimage=before_copy)
            strict.save(output / ("staging-%02d.json" % len(result["installed"])), result)
        assert strict.regular(manifest_path) == manifest_identity
        assert strict.regular(proof_path) == proof_identity
        assert retained(consumer_path) == (consumers, consumer_identity, protected)
        result.update(status="QUALIFIED_IDENTITY_SOURCES_INSTALLED", all_protected_sources_unchanged=True)
        strict.save(output / "report.json", result)
        return verify(output / "report.json")
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        strict.save(output / "failure.json", result)
        raise


def verify(path):
    result, identity = strict.read_json(Path(path).resolve(strict=True))
    assert result["schema"] == SCHEMA and result["status"] == "QUALIFIED_IDENTITY_SOURCES_INSTALLED"
    output = Path(result["output"])
    assert output == output.resolve(strict=True) and identity["path"] == str(output / "report.json")
    assert not (output / "failure.json").exists()
    assert result["producer"] == strict.regular(Path(__file__).resolve())
    consumers, consumer_identity, protected = retained(Path(result["retained_consumer_report"]["path"]))
    assert consumer_identity == result["retained_consumer_report"] and protected == result["protected_sources"]
    manifest, manifest_identity = strict.read_json(output / "manifest.json")
    proof, proof_identity = strict.read_json(output / "source-closure.json")
    assert manifest_identity == result["manifest_snapshot"] and proof_identity == result["source_closure_snapshot"]
    assert fields(manifest_identity) == fields(result["manifest"])
    assert fields(proof_identity) == fields(result["source_closure_proof"])
    rows = check_manifest(manifest, proof, proof_identity, consumers, protected)
    assert set(result["planned"]) == set(result["installed"]) == set(rows)
    assert result["new_source_inputs"] == 34 and result["new_entrypoints"] == 3
    assert (result["original_source_count"], result["retained_composition_sources"],
            result["retained_consumer_sources"], result["retained_make_entrypoints"]) == (617, 82, 17, 1)
    for name, expected in rows.items():
        plan, installed = result["planned"][name], result["installed"][name]
        assert plan["target"] == installed["installed"]["path"] == str(TARGET / name)
        assert all(plan["source"][key] == expected[key] for key in ("bytes", "sha256"))
        assert plan["source"]["mode"] in (0o600, 0o644) and plan["mode"] == expected["mode"]
        actual, saved = strict.regular(TARGET / name), strict.regular(output / "inputs" / name)
        assert actual == installed["installed"] and saved == installed["snapshot"]
        assert fields(actual) == fields(saved) == expected
        assert (TARGET / name).read_bytes() == (output / "inputs" / name).read_bytes()
        if plan["before"] is None:
            assert installed["preimage"] is None and not os.path.lexists(output / "before" / name)
        else:
            preimage = strict.regular(output / "before" / name)
            assert preimage == installed["preimage"] and fields(preimage) == fields(plan["before"])
    assert result["all_protected_sources_unchanged"]
    assert result["original_reports_rewritten"] is False
    assert result["new_hia_compiler_invocations"] == result["new_native_subject_calls"] == result["new_guest_executions"] == 0
    assert result["runtime_qualified"] is False and result["full_linux_acceptance"] == "HOLD"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--consumer-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    sys.addaudithook(original.forbid_execution)
    if args.verify_only:
        assert not any((args.candidate, args.consumer_report, args.output))
        result = verify(args.verify_only)
    else:
        assert all((args.candidate, args.consumer_report, args.output))
        result = stage(args.candidate, args.consumer_report, args.output)
    print(json.dumps({key: result[key] for key in (
        "schema", "status", "original_source_count", "retained_composition_sources",
        "retained_consumer_sources", "retained_make_entrypoints", "new_source_inputs",
        "new_entrypoints", "all_protected_sources_unchanged", "new_hia_compiler_invocations",
        "new_native_subject_calls", "new_guest_executions", "runtime_qualified",
        "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
