#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit historical providers for the four-export wait4/rusage graph."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Historical provider checks require assertions")

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility/task-wait4-rusage-v1-providers.json"
FIXTURE = "tests/fixtures/task_wait4_rusage_v1"
FIXTURE_HASHES = {
    "src/task_terminal_wait.hepta": "04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669",
    "src/task_wait4_plan.hepta": "33b4038fd566b8e9ea2111796ee91c4f508b553cdfc3ba7f62248ad6c9150efa",
    "compatibility/task-terminal-wait-abi.json": "5adde66fd226165e619d8390e669c90e7f9b3f2a5e4dd84107c8d9418509b0fd",
    "compatibility/task-wait4-plan-abi.json": "8c80f76b51c09f7f7e2947b77a7cd5b2ab5aa8daf62fbef3ca6511177f07989d",
}
SUPPORT_HASHES = {
    "tests/task_terminal_wait_v1_build_support.py": "25d736942462e139aae65c87a877b57687adff98a48a140b2a06885c7c567f61",
    "tests/task_wait4_plan_v1_build_support.py": "af3cc393d2abdb411d770e7980d5f5a68f191541692ba287905fcfbe85dfe757",
}
STEP_CONTRACT = "compatibility/task-wait4-rusage-step-abi.json"
STEP_SHA256 = "e1e74244525bda407335d93a8f0ee3923d6b83a45dc7d1aa759cec692fefb7ba"
REPLACEMENTS = {
    "tests/task_terminal_wait_v1_build_support.py": (
        ("SOURCE=ROOT/'src/task_terminal_wait.hepta'", f"SOURCE=ROOT/'{FIXTURE}/task_terminal_wait.hepta'"),
        ("ABI=ROOT/'compatibility/task-terminal-wait-abi.json'", f"ABI=ROOT/'{FIXTURE}/task-terminal-wait-abi.json'"),
        ("DOC=ROOT/'docs/native-task-terminal-wait.md'", "DOC=ROOT/'docs/native-task-wait4-rusage-v1-providers.md'"),
        ("c['source']==str(SOURCE.relative_to(ROOT))", "c['source']=='src/task_terminal_wait.hepta'")),
    "tests/task_wait4_plan_v1_build_support.py": (
        ("import task_terminal_wait_build_support as owner", "import task_terminal_wait_v1_build_support as owner"),
        ("SOURCE=ROOT/'src/task_wait4_plan.hepta'", f"SOURCE=ROOT/'{FIXTURE}/task_wait4_plan.hepta'"),
        ("ABI=ROOT/'compatibility/task-wait4-plan-abi.json'", f"ABI=ROOT/'{FIXTURE}/task-wait4-plan-abi.json'"),
        ("DOC=ROOT/'docs/native-task-wait4-plan.md'", "DOC=ROOT/'docs/native-task-wait4-rusage-v1-providers.md'"),
        ("contract['source']==str(SOURCE.relative_to(ROOT))", "contract['source']=='src/task_wait4_plan.hepta'")),
}


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def check_identity(raw, expected):
    actual = identity(raw)
    assert all(actual[key] == expected[key] for key in actual), (actual, expected)
    return actual


def resolve(name):
    """Resolve only the four explicitly named historical provider inputs."""
    assert not Path(name).is_absolute()
    path = ROOT / (f"{FIXTURE}/{Path(name).name}" if name in FIXTURE_HASHES else name)
    assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT), name
    return path


def restore_support(name, current, contract):
    assert name in SUPPORT_HASHES
    assert contract["forward_replacements"] == [dict(before=a, after=b) for a, b in REPLACEMENTS[name]]
    check_identity(current, contract["current"])
    original = current.decode("utf-8")
    for before, after in reversed(REPLACEMENTS[name]):
        assert original.count(after) == 1
        original = original.replace(after, before, 1)
    original = original.encode("utf-8")
    assert identity(original)["sha256"] == SUPPORT_HASHES[name]
    check_identity(original, contract["historical"])
    replay = original.decode("utf-8")
    for before, after in REPLACEMENTS[name]:
        assert replay.count(before) == 1
        replay = replay.replace(before, after, 1)
    assert replay.encode("utf-8") == current
    return original


def source_paths():
    return {MANIFEST, Path(__file__).resolve(), ROOT / STEP_CONTRACT,
            ROOT / "docs/native-task-wait4-rusage-v1-providers.md",
            ROOT / "tests/test_task_wait4_rusage_v1_providers.py",
            *(resolve(name) for name in FIXTURE_HASHES), *(ROOT / name for name in SUPPORT_HASHES)}


def check():
    contract = json.loads(MANIFEST.read_bytes())
    assert contract["schema"] == "heptakernel.task-wait4-rusage-v1-providers.v1"
    assert contract["historical_commit"] == "b6e37630e75151909c513c6301947c481b4292fe"
    assert contract["graph"] == dict(objects=4, abi_records=14, exports=9,
                                     external_relocations=5, metadata_bytes=4608)
    assert contract["historical_subject_entries"] == 1958
    assert contract["qualification_transferred_to_new_owner"] is False
    assert contract["runtime_qualified"] is False and contract["full_linux_acceptance"] == "HOLD"
    assert set(contract["fixtures"]) == set(FIXTURE_HASHES)
    fixtures = {}
    for name, expected in contract["fixtures"].items():
        path = resolve(name)
        assert expected["path"] == str(path.relative_to(ROOT))
        raw = path.read_bytes()
        assert identity(raw)["sha256"] == FIXTURE_HASHES[name]
        fixtures[name] = dict(path=expected["path"], **check_identity(raw, expected))
    assert contract["historical_step_contract"]["path"] == STEP_CONTRACT
    raw = resolve(STEP_CONTRACT).read_bytes()
    assert identity(raw)["sha256"] == STEP_SHA256
    check_identity(raw, contract["historical_step_contract"])
    assert set(contract["supports"]) == set(SUPPORT_HASHES)
    supports = {}
    for name, expected in contract["supports"].items():
        raw = resolve(name).read_bytes()
        historical = restore_support(name, raw, expected)
        supports[name] = dict(current=identity(raw), historical=identity(historical),
                              complete_original_checks_preserved=True)
    return dict(schema="heptakernel.task-wait4-rusage-v1-provider-check.v1", status="PASS",
                fixtures=fixtures, supports=supports, graph=contract["graph"],
                original_step_contract_unchanged=True, source_fixture_bytes_changed=0,
                abi_fixture_bytes_changed=0, historical_subject_entries=1958,
                additional_subject_entries=0, qualification_transferred_to_new_owner=False,
                runtime_qualified=False, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    print(json.dumps(check(), indent=2, sort_keys=True))
