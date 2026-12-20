#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require the main workflow to retain the complete qualified original jobs."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Task-memory workflow checks require assertions")

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ".github/workflows/native-task-memory-main.yml"
CHECKER = "tools/check_task_memory_main_workflow.py"
DOC = "docs/native-task-memory-main-ci.md"
SOURCE_BASE = "f4a148dbe81ad52d6852d2766bd3e5d9a0076b91"
WORKSPACE_BEHAVIOR_SOURCE = "ba5d4d923c4339cb1e8431787906fedf58a743b5"
WORKSPACE_MAPPING_BEHAVIOR_SOURCE = "a8a5c1a0f796799ab2f12b5bb58fc8ae662a581a"
# Conservative decimal interpretation of the documented 500 KB file ceiling.
# https://docs.github.com/en/actions/reference/limits#workflow-file-size
WORKFLOW_BYTE_CAP = 500000
JOBS = (
    ("vm_state_compile", "native-default-task-domain-vm-state-compile.yml", 0),
    ("vm_request_compile", "native-default-task-domain-vm-request-compile.yml", 0),
    ("vm_transition_compile", "native-default-task-domain-vm-transition-compile.yml", 0),
    ("workspace_memory_compile", "native-default-task-workspace-memory-compile.yml", 0),
    ("vm_state_behavior", "native-default-task-domain-vm-state-behavior.yml", 4461),
    ("vm_request_behavior", "native-default-task-domain-vm-request-behavior.yml", 4600),
    ("workspace_memory_behavior", "native-default-task-workspace-memory-behavior.yml", 5209),
    ("workspace_mapping_behavior", "native-default-task-workspace-mapping-behavior.yml", 7940),
)
SOURCE_PINS = {
    ".github/workflows/native-default-task-domain-vm-request-behavior.yml": "dd5cf5a4fa6e239a0682f02fb63faaf3af2e76d24de64333b3f98fa78efed6b8",
    ".github/workflows/native-default-task-domain-vm-request-compile.yml": "55ac751f8542bb63c9511115525fb7710eb84a9380bd2c90195737249c091729",
    ".github/workflows/native-default-task-domain-vm-state-behavior.yml": "d066176bd4b9a0974d75913dbea1dd9346f0fd13d6fe17c8beafd53bd9566774",
    ".github/workflows/native-default-task-domain-vm-state-compile.yml": "73c1eb9c2c5fdcd61a0d22baa38fbe6113f4420e140d064536e89704b4c5c34d",
    ".github/workflows/native-default-task-domain-vm-transition-compile.yml": "bfd930001cb10f8f466cbbed5382bc53089abb899a5fca447c55633accb2cf95",
    ".github/workflows/native-default-task-workspace-memory-compile.yml": "80ecdcd06a20275cd909d286605101ed9a4c3aec389294dbaf1ee6f4212c6541",
    ".github/workflows/native-default-task-workspace-memory-behavior.yml": "8551050b1ab676e8defa5b0cc4890a21ae3cecb2b174382828da5e8b3e408b02",
    ".github/workflows/native-default-task-workspace-mapping-behavior.yml": "1a89966222329de306c6b29f3c056e84afc1cd5c0a341a8166e2c47ef3f730ee"
}


def gh(value):
    return "$" + "{{ " + value + " }}"


HEADER = f"""name: Native task memory on main
on:
  workflow_dispatch:
  push:
    branches: [main]
    paths:
      - .github/workflows/native-task-memory-main.yml
      - .github/workflows/native-default-task-domain-vm-*.yml
      - .github/workflows/native-default-task-workspace-memory-*.yml
      - .github/workflows/native-default-task-workspace-mapping-*.yml
      - src/**
      - compatibility/**
      - tools/**
      - tests/**
      - docs/**
permissions:
  contents: read
concurrency:
  group: native-task-memory-main-{gh('github.ref')}
  cancel-in-progress: false
jobs:
  workflow_integrity:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
      - name: Verify complete original jobs and explicit main admission
        run: python3 -I -S -B tools/check_task_memory_main_workflow.py --output build/task-memory-main-ci/report.json
      - name: Retain workflow definition check
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: native-task-memory-main-definition-{gh('github.sha')}
          path: build/task-memory-main-ci/report.json
          if-no-files-found: error
          retention-days: 14
"""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def derive_job(job, filename, local_calls):
    relative = ".github/workflows/" + filename
    raw = (ROOT / relative).read_bytes()
    assert sha(raw) == SOURCE_PINS[relative], "original workflow changed: " + relative
    text = raw.decode("utf-8")
    assert text.count("\njobs:\n") == 1
    body = text.split("\njobs:\n", 1)[1]
    names = re.findall(r"(?m)^  ([a-z][a-z0-9_-]*):$", body)
    assert len(names) == 1 and body.startswith("  " + names[0] + ":\n")
    original_body = body
    body = "  " + job + ":\n" + body.split("\n", 1)[1]
    guards = re.findall(
        r"(?m)^    if: startsWith\(github\.ref, 'refs/heads/codex/[^']+'\)\n",
        body,
    )
    assert len(guards) == 1
    body = body.replace(guards[0],
        "    if: github.ref == 'refs/heads/main'\n"
        "    needs: workflow_integrity\n", 1)
    marker = "          ci_paths=["
    assert body.count(marker) == 1
    extra = (
        marker + "Path('" + WORKFLOW + "'),\n"
        "              Path('" + CHECKER + "'),Path('" + DOC + "'),\n"
        "              "
    )
    body = body.replace(marker, extra, 1)
    assert "refs/heads/codex/" not in body
    assert body.count("    needs: workflow_integrity\n") == 1
    assert "git diff --exit-code" in body and "GITHUB_SHA" in body
    assert "minimum_capacity_multiple" in body and "65536" in body
    # This replacement is reversible: no original run/uses/with contents other
    # than the three additional CI-file identities are edited.
    restored = body.replace(extra, marker, 1).replace(
        "    if: github.ref == 'refs/heads/main'\n"
        "    needs: workflow_integrity\n", guards[0], 1)
    restored = "  " + names[0] + ":\n" + restored.split("\n", 1)[1]
    assert restored == original_body
    artifacts = re.findall(r"(?m)^          name: (.+)$", body)
    assert len(artifacts) == 1
    return body, dict(job=job, original=relative, original_sha256=sha(raw),
        original_source_commit=(WORKSPACE_MAPPING_BEHAVIOR_SOURCE
            if job == "workspace_mapping_behavior" else WORKSPACE_BEHAVIOR_SOURCE
            if job == "workspace_memory_behavior" else SOURCE_BASE),
        original_job_sha256=sha(original_body.encode()),
        derived_job_sha256=sha(body.encode()), artifact_name=artifacts[0],
        complete_original_job_reconstructed=True,
        local_completed_host_calls_admitting_job=local_calls,
        native_predicates_changed=False, original_source_workflow_edited=False)


def render():
    assert set(SOURCE_PINS) == {".github/workflows/" + name for _, name, _ in JOBS}
    bodies, rows = [], []
    for job, name, calls in JOBS:
        body, row = derive_job(job, name, calls)
        bodies.append(body)
        rows.append(row)
    assert len({row["artifact_name"] for row in rows}) == len(rows)
    return HEADER + "\n".join(bodies), rows


def verify():
    expected, rows = render()
    path = ROOT / WORKFLOW
    raw = path.read_bytes()
    assert raw == expected.encode(), "main workflow differs from its exact original-job derivation"
    assert len(raw) <= WORKFLOW_BYTE_CAP, "main workflow exceeds the admission size bound"
    before = {name: identity(ROOT / name)
              for name in (*SOURCE_PINS, WORKFLOW, CHECKER, DOC)}
    blocks = re.findall(
        r"(?ms)^          python3 -I -S -B - <<'PYCODE'\n(.*?)^          PYCODE$",
        expected,
    )
    assert blocks
    for ordinal, block in enumerate(blocks):
        code = "\n".join(line[10:] if line.startswith("          ") else line
                         for line in block.splitlines())
        ast.parse(code, filename=WORKFLOW + ":python-block-" + str(ordinal))
    assert path.read_bytes() == raw
    assert all(identity(ROOT / name) == row for name, row in before.items())
    return dict(schema="heptakernel.task-memory-main-workflow.v1", status="PASS",
        original_workflow_source_base=SOURCE_BASE, main_only=True,
        explicit_manual_and_push_main_admission=True,
        definition_job_required_before_all_native_jobs=True,
        compile_jobs=4, qualified_behavior_jobs=4,
        behavior_jobs=["vm_state_behavior", "vm_request_behavior", "workspace_memory_behavior",
                       "workspace_mapping_behavior"],
        transition_behavior_enabled=False,
        qualified_native_jobs=len(rows), jobs=rows,
        workflow_bytes=len(raw), workflow_byte_cap=WORKFLOW_BYTE_CAP,
        inline_python_blocks_parsed=len(blocks),
        original_object_model_stack_and_same_HEAD_predicates_preserved=True,
        additional_CI_source_identities=[WORKFLOW, CHECKER, DOC],
        source_inputs=before, actual_native_compilations=0,
        actual_subject_calls=0, actual_remote_workflow_runs=0,
        guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="regenerate only the separate main entry workflow")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = dict(schema="heptakernel.task-memory-main-workflow.v1", status="FAIL",
                  actual_subject_calls=0, guest_executions=0, runtime_qualified=False)
    try:
        if args.write:
            (ROOT / WORKFLOW).write_text(render()[0], encoding="utf-8")
        report = verify()
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in (
        "status", "qualified_native_jobs", "compile_jobs", "qualified_behavior_jobs",
        "inline_python_blocks_parsed", "actual_subject_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
