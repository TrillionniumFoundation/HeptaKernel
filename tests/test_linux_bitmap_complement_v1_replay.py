#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise complete catalog, manifest and worker-receipt refusal paths."""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_bitmap_complement_native_cases as catalog
import test_linux_bitmap_complement_v1_native as campaign


def refuses(label, operation):
    try:
        operation()
    except (AssertionError, ValueError, KeyError, TypeError):
        return label
    raise AssertionError("Changed evidence accepted: " + label)


def catalog_checks(path):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        rows = stream.readlines()
    assert catalog.replay_stream(iter(rows))["records"] == catalog.ORDINARY_CALLS
    cases = {}
    cases["missing-last-record"] = rows[:-1]
    cases["extra-record"] = rows + [rows[-1]]
    duplicate = rows.copy(); duplicate[1] = duplicate[0]
    cases["duplicate-valid-observation"] = duplicate
    reordered = rows.copy(); reordered[0], reordered[1] = reordered[1], reordered[0]
    cases["reordered-valid-observations"] = reordered
    for label, mutate in (
        ("boolean-return", lambda row: row.update(result=False)),
        ("changed-source-postimage", lambda row: row["after"].__setitem__(0, "00" + row["after"][0][2:])),
        ("changed-destination-guard", lambda row: row["after"].__setitem__(1, row["after"][1][:-2] + "00")),
        ("changed-original-input", lambda row: row["before"].__setitem__(0, "00" + row["before"][0][2:])),
        ("changed-raw-count", lambda row: row.update(raw_nbits=1 << 32)),
    ):
        altered = rows.copy()
        first = catalog.read_json(rows[0]); mutate(first)
        altered[0] = catalog.canonical(first) + "\n"
        cases[label] = altered
    repeated_key = rows.copy()
    repeated_key[0] = '{"result":0,' + rows[0][1:]
    cases["duplicate-json-record-key"] = repeated_key
    return [refuses(label, lambda altered=altered: catalog.replay_stream(iter(altered)))
            for label, altered in cases.items()]


def manifest_checks(report):
    detected = []
    for field in ("source_inputs", "artifacts"):
        names = sorted(report[field])
        first, second = names[:2]
        def replace_identity(mapping):
            mapping[first] = copy.deepcopy(mapping[second])
        def noncanonical_path(mapping):
            old = mapping[first]["path"]
            mapping[first]["path"] = str(Path(old).parent) + "/./" + Path(old).name
        changes = (
            ("empty", lambda mapping: mapping.clear()),
            ("missing-required-member", lambda mapping: mapping.pop(first)),
            ("foreign-member", lambda mapping: mapping.update({"foreign/member": copy.deepcopy(mapping[first])})),
            ("key-path-mismatch", replace_identity),
            ("noncanonical-path", noncanonical_path),
            ("wrong-byte-count", lambda mapping: mapping[first].update(bytes=mapping[first]["bytes"] + 1)),
            ("wrong-digest", lambda mapping: mapping[first].update(sha256="0" * 64)),
            ("missing-identity-field", lambda mapping: mapping[first].pop("sha256")),
            ("foreign-identity-field", lambda mapping: mapping[first].update(foreign=True)),
        )
        for name, change in changes:
            changed = copy.deepcopy(report)
            change(changed[field])
            detected.append(refuses(field + "/" + name,
                                     lambda changed=changed: campaign.replay(changed)))
    changed = copy.deepcopy(report)
    changed["source_inputs"] = {}; changed["artifacts"] = {}
    detected.append(refuses("both-manifests-empty", lambda: campaign.replay(changed)))
    build = report["build"]["artifacts"]
    first, second = sorted(build)[:2]
    for name, change in (
        ("empty", lambda mapping: mapping.clear()),
        ("missing-required-member", lambda mapping: mapping.pop(first)),
        ("foreign-member", lambda mapping: mapping.update({"foreign/member": copy.deepcopy(mapping[first])})),
        ("key-path-mismatch", lambda mapping: mapping.update({first: copy.deepcopy(mapping[second])})),
    ):
        changed = copy.deepcopy(report)
        change(changed["build"]["artifacts"])
        detected.append(refuses("native-build-artifacts/" + name,
                                 lambda changed=changed: campaign.replay(changed)))
    return detected


def overlay_check(report, key, payload, label):
    """Change only an in-memory read and its declared hash; retain original files."""
    output = Path(report["output"])
    target = output / key
    changed = copy.deepcopy(report)
    changed["artifacts"][key] = dict(path=str(target), bytes=len(payload),
                                    sha256=hashlib.sha256(payload).hexdigest())
    original_read = Path.read_bytes
    def overlaid_read(path):
        return payload if path == target else original_read(path)
    with patch.object(Path, "read_bytes", overlaid_read):
        return refuses(label, lambda: campaign.replay(changed))


def process_checks(report):
    output = Path(report["output"])
    keys = ["ordinary.process.json", "protected.process.json"]
    keys.extend("controls/" + name + "/control.process.json" for name in campaign.CONTROL_NAMES)
    detected = []
    for key in keys:
        original = catalog.read_json((output / key).read_bytes())
        changes = (
            ("nonzero-exit", lambda row: row.update(returncode=1)),
            ("boolean-exit", lambda row: row.update(returncode=False)),
            ("isolation-flags", lambda row: row["argv"].__setitem__(1, "-O")),
            ("wrong-worker-arguments", lambda row: row["argv"].__setitem__(-1, "/foreign/worker-output")),
            ("interpreter-identity", lambda row: row["interpreter"].update(sha256="0" * 64)),
        )
        for label, mutate in changes:
            row = copy.deepcopy(original); mutate(row)
            payload = (catalog.canonical(row) + "\n").encode()
            detected.append(overlay_check(report, key, payload, key + "/" + label))
    return detected


def duplicate_json_checks(report):
    raw = catalog.canonical(report)
    detected = [refuses("report/duplicate-status-key",
                        lambda: catalog.read_json('{"status":"PASS",' + raw[1:]))]
    # JSON decodes escaped object keys before applying object_pairs_hook.
    detected.append(refuses("nested/escaped-duplicate-key",
                            lambda: catalog.read_json('{"nested":{"key":1,"k\\u0065y":1}}')))
    for key in ("ordinary.process.json", "protected.stdout",
                "controls/copy-without-complement/control.process.json"):
        raw = (Path(report["output"]) / key).read_text()
        value = catalog.read_json(raw)
        name = next(iter(value))
        prefix = "{" + json.dumps(name) + ":" + catalog.canonical(value[name]) + ","
        payload = (prefix + raw[1:]).encode()
        detected.append(overlay_check(report, key, payload, key + "/duplicate-json-key"))
    return detected


def check(output):
    output = output.resolve()
    report_path = output / "report.json"
    original_report = report_path.read_bytes()
    report = catalog.read_json(original_report)
    baseline = campaign.replay(report)
    catalog_refusals = catalog_checks(output / "ordinary/observations.jsonl.gz")
    manifest_refusals = manifest_checks(report)
    process_refusals = process_checks(report)
    json_refusals = duplicate_json_checks(report)
    # The negative controls use read overlays and never replace an execution file.
    assert report_path.read_bytes() == original_report
    campaign.verify_identity_map(report["artifacts"], output, campaign.artifact_names(), "Unchanged campaign artifacts")
    return dict(status="PASS", original_records=baseline["ordinary"]["records"],
                refused_catalog_changes=catalog_refusals, refused_manifest_changes=manifest_refusals,
                refused_process_changes=process_refusals, refused_duplicate_json_changes=json_refusals,
                refusals=len(catalog_refusals) + len(manifest_refusals) + len(process_refusals) + len(json_refusals),
                original_execution_files_unchanged=True,
                new_subject_calls=0, new_subject_compiles=0, new_subject_library_loads=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.output), sort_keys=True))
