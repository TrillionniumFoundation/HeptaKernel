#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Data-only source, argument and saved-capture refusal controls."""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_bitmap_weight_andnot_native_cases as adapter
import linux_bitmap_weight_andnot_native_sources as sources
import linux_bitmap_weight_andnot_native_v1 as native
import linux_bitmap_weight_andnot_v1_cases as original_cases
import linux_bitmap_weight_andnot_v1_reference as reference

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def save_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path.write_bytes(raw)
    os.chmod(path, 0o600)
    return native.identity(path)

def refusal(label, function):
    try:
        function()
    except (AssertionError, ValueError, TypeError, KeyError) as error:
        return {"label": label, "status": "REFUSED", "exception": type(error).__name__,
                "detail": str(error)}
    raise AssertionError(("control was accepted", label))

def source_controls():
    with native.no_execution():
        source_proof = sources.check_sources(ROOT)
        subject = native.component("bitmap_weight_andnot")
        rows = native.validate_cases(subject)
        originals = list(original_cases.selected_cases())
        assert len(rows) == len(originals) == 2042
        assert adapter.PLANNED_ALIGNMENTS == tuple(range(8))
        assert native.campaign_alignments(subject) == tuple(range(8))
        counts, successes, errors, greater_than_one = Counter(), Counter(), Counter(), Counter()
        for case, old in zip(rows, originals):
            assert set(case) == {"label", "entry", "arguments", "id", "output_index", "origin", "args"}
            assert case["label"] == old["label"] == case["id"]
            assert case["entry"] == old["entry"]
            assert case["output_index"] is None
            assert case["origin"] == "original-bitmap-weight-andnot-source-corpus"
            assert type(case["args"][0]) is bytes and case["args"] == tuple(
                bytes(value) if isinstance(value, bytearray) else value for value in old["arguments"])
            assert case["arguments"] == old["arguments"]
            answer = reference.expected(old["entry"], *old["arguments"])
            result, retained = adapter.expected(case)
            assert result == answer["return"] and retained == case["args"]
            assert answer["input"] == case["args"][0]
            counts[case["entry"]] += 1
            (errors if result == reference.EINVAL else successes)[case["entry"]] += 1
            if result != reference.EINVAL and result > 1:
                greater_than_one[case["entry"]] += 1
        assert set(counts) == set(adapter.EXPORTS)
        assert all(value == 1021 for value in counts.values())
        assert all(successes[name] and errors[name] and greater_than_one[name] for name in counts)
        literals = []
        for entry, width in reference.ENTRIES.items():
            unit = width // 8
            fixtures = [
                ("full-width-population", bytes([255]) * unit + bytes(unit), width, unit, width),
                ("partial-tail-mask", bytes([255]) * unit + bytes(unit), width - 1, unit, width - 1),
                ("same-source-alias", bytes([255]) * unit, width, 0, 0),
                ("low32-count", bytes([255]) * unit + bytes(unit), (1 << 63) | width, unit, width),
                ("full-u64-right-refusal", bytes([255]) * (2 * unit), width, 1 << 32, reference.EINVAL),
                ("zero-ignores-right", b"", 1 << 63, (1 << 64) - 1, 0),
                ("capture-cap-before-zero", bytes(8193), 0, 0, reference.EINVAL),
            ]
            for label, data, count, right, expected in fixtures:
                case = {"entry": entry, "output_index": None, "args": (data, count, right)}
                observed, kept = adapter.expected(case)
                assert observed == expected and kept == case["args"]
                literals.append({"entry": entry, "label": label, "result": observed})
        original = bytearray(b"abcd")
        owned = adapter.clone_args((original, 1, 0))
        original[0] ^= 1
        assert owned[0] == b"abcd"
        boundaries = []
        valid = (bytes(8), 1, 4)
        for index in (1, 2):
            for value in (-1, 1 << 64, True, 1.5):
                changed = list(valid); changed[index] = value
                boundaries.append(refusal("raw-word-%d-%r" % (index, value),
                                          lambda changed=changed: adapter.clone_args(changed)))
        for label, value in (
                ("missing-word", valid[:2]), ("extra-word", valid + (0,)),
                ("non-byte-root", ([0] * 8, 1, 4)),
                ("strided-root", (memoryview(bytearray(16))[::2], 1, 4)),
                ("non-byte-format", (memoryview(bytearray(8)).cast("H"), 1, 4))):
            boundaries.append(refusal(label, lambda value=value: adapter.clone_args(value)))
        first = copy.deepcopy(rows[0])
        for label, change in (
                ("unknown-export", {"entry": "native_linux_bitmap_weight_andnot128_v1"}),
                ("mutable-output", {"output_index": 0}),
                ("missing-arguments", {"args": None})):
            changed = dict(first, **change)
            boundaries.append(refusal(label, lambda changed=changed: adapter.expected(changed)))
        derived, _, _ = sources.derived_texts(ROOT)
        source_refusals = []
        for path in derived:
            mutated = dict(derived); mutated[path] += b"\n# unqualified drift\n"
            source_refusals.append(refusal("whole-source-drift:" + path,
                lambda mutated=mutated: sources.require_outputs(derived, mutated)))
        source_refusals.append(refusal("missing-private-source",
            lambda: sources.require_outputs(derived, {sources.ADAPTER: derived[sources.ADAPTER]})))
        source_refusals.append(refusal("other-private-component",
            lambda: native.component("bitmap_bitremap")))
        execution_refusals = [
            refusal("forbid-subprocess", lambda: subprocess.run(["/usr/bin/true"], check=True)),
            refusal("forbid-library-load", lambda: ctypes.CDLL(None)),
        ]
        assert len(boundaries) == 16 and len(source_refusals) == 4
        assert sources.check_sources(ROOT) == source_proof
        return {
            "source_binding": source_proof, "cases": len(rows),
            "cases_by_export": dict(counts), "success_cases": dict(successes),
            "refusal_cases": dict(errors), "non_boolean_population_cases": dict(greater_than_one),
            "planned_alignments": list(range(8)), "planned_subject_calls": len(rows) * 8,
            "literal_results": literals, "argument_refusals": boundaries,
            "source_refusals": source_refusals, "execution_refusals": execution_refusals,
            "original_case_fields_order_and_bytes_preserved": True,
            "source_file_mutations": 0,
        }

def saved_controls(host_path, output):
    host_path = Path(host_path).resolve()
    original_report_raw = host_path.read_bytes()
    original_report = json.loads(original_report_raw)
    host_root = Path(original_report["output"])
    assert original_report["component"] == "bitmap_weight_andnot"
    original_observations = (host_root / "observations.jsonl").read_bytes()
    original_journal = (host_root / "journal.jsonl").read_bytes()
    protected_paths = [host_path, host_root / "observations.jsonl", host_root / "journal.jsonl",
                       Path(original_report["build_report"]["path"])]
    protected = [native.identity(path) for path in protected_paths]
    baseline = native.verify_host(host_path)
    assert baseline["rechecked_calls"] == 16336
    workspace = output / "captured-copy"
    workspace.mkdir()
    (workspace / "observations.jsonl").write_bytes(original_observations)
    (workspace / "journal.jsonl").write_bytes(original_journal)
    for path in workspace.iterdir():
        os.chmod(path, 0o600)
    copied = copy.deepcopy(original_report)
    copied["output"] = str(workspace)
    copied["artifact_files"] = native.artifacts(workspace)
    save_json(workspace / "report.json", copied)
    rebased_baseline = native.verify_host(workspace / "report.json")
    assert rebased_baseline["rechecked_calls"] == 16336
    lines = original_observations.splitlines(keepends=True)
    decoded = [json.loads(line) for line in lines]
    high_count = next(i for i, row in enumerate(decoded) if row["arguments"][1]["word"] > 0xFFFFFFFF)
    high_right = next(i for i, row in enumerate(decoded)
                      if row["arguments"][2]["word"] > 0xFFFFFFFF
                      and row["arguments"][1]["word"] & 0xFFFFFFFF)
    payload = next(i for i, row in enumerate(decoded) if row["arguments"][0]["hex"])
    mutations = output / "mutants"
    mutations.mkdir()
    controls = []
    definitions = [
        ("result-value", 0), ("result-type", 0), ("count-high-word", high_count),
        ("right-high-word", high_right), ("readonly-payload", payload),
        ("prefix-guard", 0), ("suffix-guard", 0), ("pointer-offset", 0),
        ("argument-bytes", payload), ("unknown-observation-field", 0),
        ("missing-call", None), ("duplicate-call", None), ("journal-order", None),
        ("loaded-text-identity", None),
    ]
    for label, index in definitions:
        observation_raw, journal_raw = original_observations, original_journal
        report = copy.deepcopy(copied)
        if index is not None:
            changed = copy.deepcopy(decoded[index])
            if label == "result-value":
                changed["result"] ^= 1
            elif label == "result-type":
                changed["result"] = bool(changed["result"])
            elif label == "count-high-word":
                changed["arguments"][1]["word"] &= 0xFFFFFFFF
            elif label == "right-high-word":
                changed["arguments"][2]["word"] &= 0xFFFFFFFF
            elif label in ("readonly-payload", "prefix-guard", "suffix-guard"):
                root = changed["roots"][0]
                raw = bytearray.fromhex(root["after_hex"])
                position = (32 + changed["alignment"] if label == "readonly-payload"
                            else 0 if label == "prefix-guard" else len(raw) - 1)
                raw[position] ^= 1
                root["after_hex"] = raw.hex()
            elif label == "pointer-offset":
                changed["roots"][0]["address"] += 8
            elif label == "argument-bytes":
                raw = bytearray.fromhex(changed["arguments"][0]["hex"]); raw[0] ^= 1
                changed["arguments"][0]["hex"] = raw.hex()
            elif label == "unknown-observation-field":
                changed["unqualified"] = 1
            replacement = (json.dumps(changed, sort_keys=True, allow_nan=False) + "\n").encode()
            observation_raw = b"".join(lines[:index] + [replacement] + lines[index + 1:])
        elif label == "missing-call":
            observation_raw = b"".join(lines[:-1])
        elif label == "duplicate-call":
            observation_raw += lines[0]
        elif label == "journal-order":
            journal_lines = original_journal.splitlines(keepends=True)
            journal_lines[0], journal_lines[1] = journal_lines[1], journal_lines[0]
            journal_raw = b"".join(journal_lines)
        elif label == "loaded-text-identity":
            report["loaded"]["text_sha256"] = "0" * 64
        (workspace / "observations.jsonl").write_bytes(observation_raw)
        (workspace / "journal.jsonl").write_bytes(journal_raw)
        report["artifact_files"] = native.artifacts(workspace)
        save_json(workspace / "report.json", report)
        control = refusal(label, lambda: native.verify_host(workspace / "report.json"))
        archives = {}
        for filename, raw in (("observations.jsonl", observation_raw), ("journal.jsonl", journal_raw)):
            target = mutations / (label + "." + filename + ".gz")
            target.write_bytes(gzip.compress(raw, compresslevel=6, mtime=0))
            os.chmod(target, 0o600)
            archives[filename] = {"raw_bytes": len(raw), "raw_sha256": sha(raw),
                                 "gzip": native.identity(target)}
        retained_report = mutations / (label + ".report.json")
        retained_report.write_bytes((workspace / "report.json").read_bytes())
        os.chmod(retained_report, 0o600)
        control.update(index=index, hashes_rebound_before_refusal=True,
                       report=native.identity(retained_report), captured_bytes=archives)
        controls.append(control)
        assert [native.identity(path) for path in protected_paths] == protected
    (workspace / "observations.jsonl").write_bytes(original_observations)
    (workspace / "journal.jsonl").write_bytes(original_journal)
    copied["artifact_files"] = native.artifacts(workspace)
    save_json(workspace / "report.json", copied)
    assert [native.identity(path) for path in protected_paths] == protected
    assert len(controls) == 14
    return {"original_host_report": native.identity(host_path), "original_saved": baseline,
            "exact_copy_saved": rebased_baseline, "controls": controls,
            "all_original_capture_bytes_unchanged": True,
            "new_subject_calls": 0, "new_compilers": 0, "new_guest_executions": 0}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--host-report", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists()
    output.mkdir(parents=True, mode=0o700)
    report = {"schema": "heptakernel.bitmap-weight-andnot-native-controls.v1", "status": "FAIL",
              "output": str(output), "new_subject_calls": 0, "new_compilers": 0,
              "new_guest_executions": 0, "full_linux_acceptance": "HOLD"}
    try:
        report["source_and_data"] = source_controls()
        if args.host_report:
            report["saved_capture"] = saved_controls(args.host_report, output)
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save_json(output / "report.json", report)
    print(json.dumps({"status": report["status"], "cases": report["source_and_data"]["cases"],
                      "planned_subject_calls": report["source_and_data"]["planned_subject_calls"],
                      "saved_refusals": len(report.get("saved_capture", {}).get("controls", [])),
                      "new_subject_calls": 0, "new_guest_executions": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
