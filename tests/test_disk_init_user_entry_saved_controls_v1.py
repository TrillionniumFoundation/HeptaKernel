#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject omitted, duplicated and semantically altered saved user-entry records."""
from __future__ import annotations
import argparse
import copy
import gzip
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_user_entry_v1 as reader


def run(report_path, output):
    report_path = Path(report_path).resolve()
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    source_identity = reader.identity(report_path)
    original = json.loads(report_path.read_bytes())
    positive = reader.verify_saved(report_path)
    with gzip.open(original["trace"]["path"], "rt") as stream:
        rows = [json.loads(line) for line in stream]
    controls = []
    def check(name, edit_report=None, edit_rows=None):
        case = copy.deepcopy(original)
        if edit_rows:
            changed = copy.deepcopy(rows); edit_rows(changed)
            trace = output / (name + ".jsonl.gz")
            with gzip.open(trace, "wt") as stream:
                for row in changed: stream.write(json.dumps(row, sort_keys=True) + "\n")
            case["trace"] = reader.identity(trace)
            case["ordinary_native_calls"] = sum(not row["label"].startswith("retained-") for row in changed)
            case["retained_native_calls"] = sum(row["label"].startswith("retained-") for row in changed)
            case["complete_allocation_bytes_checked"] = sum(len(bytes.fromhex(row["before"])) for row in changed)
        if edit_report: edit_report(case)
        target = output / (name + ".report.json")
        target.write_text(json.dumps(case, sort_keys=True, indent=2) + "\n")
        try:
            reader.verify_saved(target)
        except AssertionError:
            controls.append(dict(name=name, rejected=True, report=reader.identity(target)))
        else:
            raise AssertionError((name, "saved reader accepted an incomplete or altered campaign"))

    check("retained-final-step-removed", edit_rows=lambda data: data.pop())
    def renamed(data):
        for row in data:
            if row["label"].startswith("retained-align-1-"):
                row["label"] = row["label"].replace("align-1", "align-2")
    check("retained-group-renamed", edit_rows=renamed)
    def removed_protected(report):
        report["protected"].pop(0); report["protected_native_calls"] -= 1
    check("protected-refusal-removed", edit_report=removed_protected)
    def duplicated_protected(report): report["protected"][1] = copy.deepcopy(report["protected"][0])
    check("protected-refusal-duplicated", edit_report=duplicated_protected)
    check("fault-witness-removed", edit_report=lambda report: report["protected"].pop())
    def duplicated_control(report): report["controls"][1] = copy.deepcopy(report["controls"][0])
    check("compiled-control-duplicated", edit_report=duplicated_control)
    check("ordinary-case-removed", edit_rows=lambda data: data.pop(0))
    check("ordinary-case-duplicated", edit_rows=lambda data: data.insert(1, copy.deepcopy(data[0])))
    def changed_byte(data):
        value = bytearray.fromhex(data[0]["after"])
        value[data[0]["prefix_bytes"] + 511] ^= 1
        data[0]["after"] = value.hex()
    check("unlisted-runtime-byte-changed", edit_rows=changed_byte)
    assert reader.identity(report_path) == source_identity
    result = dict(status="PASS", original=source_identity, positive_replay=positive,
                  controls=controls, control_count=len(controls), new_hia_compilers=0,
                  new_native_subject_calls=0, new_guest_executions=0)
    (output / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.report, args.output)
    print(json.dumps({key: result[key] for key in ("status", "control_count", "new_hia_compilers",
                                                 "new_native_subject_calls", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__": main()
