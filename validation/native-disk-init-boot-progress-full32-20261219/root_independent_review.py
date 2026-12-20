#!/usr/bin/env python3
"""Review retained runtime99 artifacts without compiling or executing the kernel."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

import yaml


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": sha(data)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.evidence.resolve()
    original = root / "priority-originals"
    plan = json.loads((original / "run/plan.json").read_bytes())
    status = json.loads((original / "run/status.json").read_bytes())
    qualification_file = original / "qualification/full32-report.json"
    qualification = json.loads(qualification_file.read_bytes())
    source = plan["source_commit"]
    assert source == "1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51"
    tree = subprocess.check_output(["git", "rev-parse", source + "^{tree}"], cwd=args.repo, text=True).strip()
    assert tree == plan["tree"] == "e9d9c5a8b0bdd327bcb27ae4f367e4bcf1fb5691"
    workflow_bytes = subprocess.check_output(["git", "show", source + ":" + plan["workflow_path"]], cwd=args.repo)
    assert sha(workflow_bytes) == plan["workflow_sha256"]
    workflow = yaml.safe_load(workflow_bytes)
    runs = [step for job in workflow["jobs"].values() for step in job["steps"] if "run" in step]
    assert len(plan["stages"]) == len(status["stages"]) == 4
    steps = []
    for i, (planned, actual) in enumerate(zip(plan["stages"], status["stages"]), 1):
        matching = [step for step in runs if step.get("name") == planned["name"]]
        assert len(matching) == 1
        original_shell = matching[0]["run"]
        assert original_shell == planned["original_shell"]
        assert sha(original_shell.encode()) == planned["original_sha256"]
        substituted = original_shell
        changed = []
        for name, value in plan["compiler_and_emulator_argument_overrides"].items():
            substituted, count = re.subn(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"=[^\s\\]+", name + "=" + value, substituted)
            if count:
                changed.append({"variable": name, "count": count, "path": value})
        assert substituted == planned["actual_shell"]
        assert sha(substituted.encode()) == planned["actual_sha256"]
        script_path = original / f"run/stage-{i:02d}.sh"
        assert script_path.read_bytes() == b"set -euo pipefail\n" + substituted.encode()
        for label, filename in (("script", script_path), ("stdout_identity", original / f"run/stage-{i:02d}.stdout"), ("stderr_identity", original / f"run/stage-{i:02d}.stderr")):
            seen = identity(filename)
            expected = actual[label]
            assert (seen["bytes"], seen["sha256"]) == (expected["bytes"], expected["sha256"])
        assert actual["exit_code"] == 0 and actual["status"] == "PASS"
        assert actual["stderr_identity"]["bytes"] == 0
        steps.append({"number": i, "name": planned["name"], "only_argument_path_substitutions": changed,
                      "original_sha256": planned["original_sha256"], "actual_sha256": planned["actual_sha256"],
                      "exit_code": 0, "stderr_bytes": 0, "elapsed_seconds": actual["finished_unix"] - actual["started_unix"]})
    launch = json.loads((root / "original-launch.json").read_bytes())
    driver = original / "orchestration/original-driver.py"
    assert identity(driver)["sha256"] == launch["driver_sha256"]
    terminal_wrapper = json.loads((root / "terminal-status.json").read_bytes())
    terminal = json.loads(terminal_wrapper["content"][0]["text"])
    assert terminal["job_id"] == launch["job_id"] == "1a290eac417-774e-a5a1"
    assert terminal["state"] == "succeeded" and terminal["exit_code"] == 0
    assert all(terminal[k] is True for k in ("output_complete", "output_durable", "terminal_publication_confirmed"))
    assert all(terminal[k] is False for k in ("timed_out", "cancelled"))
    assert status["status"] == qualification["status"] == "PASS"
    assert status["source_commit"] == qualification["source_commit"] == source
    assert identity(qualification_file)["sha256"] == status["qualification"]["sha256"] == "68d7f13290502ebd43e30fa04cdeaaeedaffb37a6cf6fda46142297a0a9f5b0b"
    assert qualification["campaign_count"] == len(qualification["reports"]) == 32
    assert qualification["native_objects"] == 99 and qualification["assembly_call_sites"] == 29
    assert qualification["actual_guest_boots"] == 42
    assert qualification["full_hia_rewrite_complete"] is False
    assert qualification["complete_runtime_matrix_qualified"] is False
    assert qualification["full_linux_acceptance"] == "HOLD"
    campaign_statuses = {name: row["report"]["status"] for name, row in qualification["reports"].items()}
    assert set(campaign_statuses.values()) == {"PASS"}
    guest_fields = {"normal": "boots", "process": "boots", "readonly": "boots", "timer": "boots",
                    "cr3-refusal": "actual_guest_executions", "stop-paths": "actual_guest_executions"}
    guests = {name: qualification["reports"][name]["report"][key] for name, key in guest_fields.items()}
    assert guests == {"normal": 12, "process": 6, "readonly": 12, "timer": 4, "cr3-refusal": 4, "stop-paths": 4}
    assert sum(guests.values()) == 42
    stacks = {}
    expected_stacks = {"boot": (20320, 65056, 65536), "fault": (3984, 16048, 16384),
                       "syscall_exit": (55984, 172048, 262144), "callback_finish": (55984, 172048, 262144)}
    for name, expected in expected_stacks.items():
        stack = qualification["stacks"][name]
        assert stack["status"] == "PASS"
        actual = (stack["maximum_stack_bytes"], stack["required_stack_bytes"], stack["configured_stack_bytes"])
        assert actual == expected and actual[1] <= actual[2]
        assert stack["minimum_capacity_multiple"] == 3 and stack["additional_reserve_bytes"] == 4096
        assert actual[1] == 3 * actual[0] + 4096
        stacks[name] = dict(maximum_stack_bytes=actual[0], required_stack_bytes=actual[1], configured_stack_bytes=actual[2], minimum_capacity_multiple=3, additional_reserve_bytes=4096)
    before = json.loads((original / "run/producer-snapshot-before.json").read_bytes())
    after = json.loads((original / "run/producer-snapshot-after.json").read_bytes())
    assert before == after and len(before) == 103
    inventory = json.loads((original / "run/source-inventory.json").read_bytes())
    assert len(inventory) == 522 and set(inventory) == set(plan["qualification_source_paths"])
    requests = "".join(source + ":" + path + "\n" for path in inventory).encode()
    raw = subprocess.check_output(["git", "cat-file", "--batch"], input=requests, cwd=args.repo)
    cursor = 0
    source_checks = []
    for path, expected in inventory.items():
        end = raw.index(b"\n", cursor)
        header = raw[cursor:end].decode().split()
        assert len(header) == 3 and header[1] == "blob", (path, header)
        size = int(header[2]); cursor = end + 1
        data = raw[cursor:cursor + size]; cursor += size
        assert raw[cursor:cursor + 1] == b"\n"; cursor += 1
        assert len(data) == expected["bytes"] and sha(data) == expected["sha256"], path
        source_checks.append(dict(path=path, bytes=size, sha256=sha(data), git_blob_sha1=header[0]))
    assert cursor == len(raw)
    out = dict(schema="heptakernel.runtime99-full32-root-independent-artifact-review.v1", status="PASS",
               source_commit=source, source_tree=tree, qualification=identity(qualification_file),
               original_driver=identity(driver), terminal=terminal, original_stages=steps,
               source_checks=source_checks, unchanged_producer_snapshot_artifacts=103,
               producer_binaries_reexecuted_or_reread_by_this_review=False,
               campaigns=campaign_statuses, actual_guest_boots_in_original_run=42,
               original_guest_boots_by_campaign=guests, original_stack_proofs=stacks,
               stack_analysis_reexecuted_by_this_review=False,
               original_native_objects=99, original_assembly_call_sites=29,
               new_native_compiles=0, new_native_entries=0, new_guest_boots=0,
               complete_runtime_matrix_qualified=False, full_hia_rewrite_complete=False, full_linux_acceptance="HOLD")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(out, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "PASS", "source_checks": len(source_checks), "campaigns": len(campaign_statuses),
                      "original_guest_boots": sum(guests.values()), "original_stages": len(steps), "original_stacks": stacks,
                      "output": identity(args.output), "new_compiles": 0, "new_subjects": 0, "new_guests": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
