#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refusal controls for missing obligations and forged adapter postimages."""
from __future__ import annotations
import argparse
import copy
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import pmm_multi_arena_linux_bitmap_adapter_v1_cases as cases
import pmm_multi_arena_linux_bitmap_adapter_v1_native_support as native
import test_pmm_multi_arena_linux_bitmap_adapter_v1_native as subject

CONTROL_NAMES = (
    "missing-final-call", "duplicate-first-call", "wrong-status", "request-written",
    "reserved-io-written", "state-postimage-written", "prefix-canary-written", "lifecycle-link-changed",
    "artifact-manifest-cleared", "source-obligations-cleared", "build-call-count-forged",
    "tool-identity-forged", "missing-file-and-manifest-entry", "command-argument-forged",
    "prelink-answer-forged", "linked-leaf-byte-forged")


def replaced_paths(value, old, new):
    if type(value) is str:
        return str(new) + value[len(str(old)):] if value == str(old) or value.startswith(str(old) + "/") else value
    if type(value) is dict:
        return {key: replaced_paths(item, old, new) for key, item in value.items()}
    if type(value) is list:
        return [replaced_paths(item, old, new) for item in value]
    return value


def copied_build(report_path, output):
    original = native.read_json(Path(report_path).read_bytes())
    old = Path(original["output"])
    shutil.copytree(old, output)
    for name in ("commands.json", "link.json"):
        native.save(output / name, replaced_paths(native.read_json((output / name).read_bytes()), old, output))
    report = replaced_paths(original, old, output)
    report["artifacts"] = native.artifact_manifest(output)
    native.save(output / "report.json", report)
    native.verify_build(report)
    return report


def controls(report_path, output):
    report_path, output = Path(report_path).resolve(), Path(output).resolve()
    positive = subject.replay(report_path)
    output.mkdir(parents=True, exist_ok=False)
    source_run = report_path.parent
    rows = cases.catalog()
    trace = source_run / "observations/trace.jsonl.gz"
    journal = source_run / "observations/journal.jsonl"
    results = []
    def refuse(name, action):
        try:
            action()
        except (ValueError, AssertionError, FileNotFoundError, KeyError, TypeError) as error:
            results.append(dict(name=name, rejected=True, error=type(error).__name__ + ": " + str(error)[:400]))
            return
        raise ValueError("Refusal control unexpectedly accepted: " + name)
    def modified_records(name):
        for index, value in enumerate(subject.json_lines(trace, True)):
            if name == "missing-final-call" and index == len(rows) - 1:
                return
            if name == "duplicate-first-call" and index == 1:
                value = subject.expected_record(rows[0])
            if index == 0:
                if name == "wrong-status":
                    value["status"] = 1
                locations = {"request-written": (0, 0), "reserved-io-written": (1, 24),
                             "state-postimage-written": (2, 0), "prefix-canary-written": (2, None)}
                if name in locations:
                    root, at = locations[name]
                    record = value["roots"][root]
                    data = bytearray.fromhex(record["after_hex"])
                    data[0 if at is None else record["offset"] + at] ^= 1
                    record["after_hex"] = data.hex()
            if name == "lifecycle-link-changed" and value["previous_call"] is not None:
                value["previous_call"] = None
                yield value
                return
            yield value
    for name in CONTROL_NAMES[:8]:
        refuse(name, lambda name=name: subject.replay_records(modified_records(name), subject.json_lines(journal), rows))
    build = copied_build(source_run / "build/report.json", output / "build-fixture")
    for name, key, value in (("artifact-manifest-cleared", "artifacts", {}),
                             ("source-obligations-cleared", "source_inputs", {}),
                             ("build-call-count-forged", "subject_calls", 1)):
        changed = copy.deepcopy(build); changed[key] = value
        refuse(name, lambda changed=changed: native.verify_build(changed))
    changed = copy.deepcopy(build)
    changed["tools"]["compiler"]["bytes"] += 1
    refuse("tool-identity-forged", lambda: native.verify_build(changed))
    directory = Path(build["output"])
    name = "objects/leaf.compile-1.stderr"
    path, preserved = directory / name, (directory / name).read_bytes()
    changed = copy.deepcopy(build)
    path.unlink(); del changed["artifacts"][name]
    try:
        refuse("missing-file-and-manifest-entry", lambda: native.verify_build(changed))
    finally:
        path.write_bytes(preserved)
    def changed_artifact(control, name, mutate):
        path = directory / name
        before = path.read_bytes()
        try:
            path.write_bytes(mutate(before))
            changed = copy.deepcopy(build)
            changed["artifacts"] = native.artifact_manifest(directory)
            if name == "adapter.so":
                changed["library"] = native.identity(path)
            refuse(control, lambda: native.verify_build(changed))
        finally:
            path.write_bytes(before)
    def changed_command(raw):
        values = native.read_json(raw)
        values[0]["argv"].append("--unrecorded-option")
        return native.canonical(values)
    changed_artifact("command-argument-forged", "commands.json", changed_command)
    changed_artifact("prelink-answer-forged", "admission/gate-output.bin", lambda raw: raw[:8] + bytes([3]) + raw[9:])
    def changed_leaf(raw):
        parsed = native.common.elf(raw)
        text = parsed["sections"][".text"]
        at = text["offset"] + build["bindings"][1]["base"] - text["address"]
        mutated = bytearray(raw); mutated[at] ^= 1
        return bytes(mutated)
    changed_artifact("linked-leaf-byte-forged", "adapter.so", changed_leaf)
    native.same([row["name"] for row in results], list(CONTROL_NAMES), "Refusal obligation set differs")
    native.verify_build(build)
    result = dict(schema="heptakernel.pmm-multi-arena-linux-bitmap-adapter-replay-controls.v1",
        status="PASS", accepted_report=native.identity(report_path), accepted_replay=positive,
        controls=results, refused_controls=len(results), new_subject_calls=0,
        new_subject_compiler_invocations=0, new_gate_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    native.save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = controls(args.report, args.output)
    print(native.canonical(dict(status=result["status"], refused_controls=result["refused_controls"],
                               report=str(args.output.resolve() / "report.json"))).decode(), end="")


if __name__ == "__main__":
    main()
