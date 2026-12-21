#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the exact main/branch entry of the retained VM-transition campaign."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("VM-transition workflow checks require assertions")

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ".github/workflows/native-default-task-domain-vm-transition-behavior.yml"
CHECKER = "tools/check_default_task_domain_vm_transition_workflow.py"
COMPILE_WORKFLOW = ".github/workflows/native-default-task-domain-vm-transition-compile.yml"
ORIGINAL_SHA256 = "c8dc47f5b77dbb586335312d7c66fb671499c6352e40b1743a3a7ac938d1ccf5"
ORIGINAL_HEADER = """name: Native default-task domain-vm-transition ordinary behavior
on:
  workflow_dispatch:
  push:
    branches: ["codex/hia-task-domain-vm-transition-behavior-*"]
    paths:
      - .github/workflows/native-default-task-domain-vm-transition-behavior.yml
      - src/**
      - compatibility/**
      - tools/**
      - tests/**
      - docs/**
"""
OLD_GUARD = "    if: startsWith(github.ref, 'refs/heads/codex/hia-task-domain-vm-transition-behavior-')\n"
NEW_GUARD = "    if: github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/codex/hia-task-domain-vm-transition-behavior-')\n"
PREPARE_STEP = "      - name: Prepare all normal data cases before any subject build or call\n"
PRESERVE_STEP = "      - name: Preserve complete or partial command and output identities\n"
GATE = """      - name: Verify retained workflow and complete dependency triggers
        run: python3 -I -S -B tools/check_default_task_domain_vm_transition_workflow.py --output build/default-task-domain-vm-transition-source-state/workflow-entry.json
"""
REREAD_GATE = """      - name: Reread the workflow entry and all complete dependency identities
        run: python3 -I -S -B tools/check_default_task_domain_vm_transition_workflow.py --verify-report build/default-task-domain-vm-transition-source-state/workflow-entry.json --output build/default-task-domain-vm-transition-source-state/workflow-entry-reread.json
"""
STATIC_NAMES = (
    "Install ordinary compiler and static ELF tools",
    "Require exact clean HEAD and materialize original producer inputs",
    "Freeze complete source and tool identities without subject execution",
    "Reproduce all five unchanged released producers and retain command logs",
    "Reproduce whole request, PMM and shadow references and statically bind eight complete objects",
    "Reread every producer and subject artifact and require same-HEAD COMPILED",
)
CI_INPUT_PATHS = (
    COMPILE_WORKFLOW,
    "docs/native-default-task-domain-vm-transition-compile.md",
    ".gitignore",
    "tools/bootstrap_hia.py",
    "tools/bootstrap_hia_kernel.py",
    "tools/bootstrap_hia_link_views.py",
    "tools/bootstrap_hia_link_subviews.py",
    "tools/bootstrap_hia_link_disjoint.py",
)
BYTE_CAP = 500000


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_paths():
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    import test_default_task_domain_vm_transition as host
    paths = {path.relative_to(ROOT).as_posix() for path in host.source_paths()}
    paths.update(CI_INPUT_PATHS)
    paths.add(CHECKER)
    require(WORKFLOW in paths and all(not p.startswith("/") and ".." not in Path(p).parts for p in paths),
            "workflow dependencies must be repository-relative files")
    require(all((ROOT / path).is_file() for path in paths), "a watched dependency is missing")
    return sorted(paths)


def header(paths):
    return ("name: Native default-task domain-vm-transition ordinary behavior\n"
            "on:\n  workflow_dispatch:\n  push:\n"
            "    branches: [main, \"codex/hia-task-domain-vm-transition-behavior-*\"]\n"
            "    paths:\n" + "".join("      - " + path + "\n" for path in paths))


def restore(raw):
    """Recover the complete original file without retaining a duplicate copy."""
    if sha(raw) == ORIGINAL_SHA256:
        return raw
    text = raw.decode("utf-8")
    require("\npermissions:\n" in text, "workflow permissions boundary is missing")
    text = ORIGINAL_HEADER + "permissions:\n" + text.split("\npermissions:\n", 1)[1]
    for new, old, label in ((NEW_GUARD, OLD_GUARD, "branch guard"),
                            (GATE, "", "definition check"),
                            (REREAD_GATE, "", "final source identity check")):
        require(text.count(new) == 1, "changed " + label + " is not unique")
        text = text.replace(new, old, 1)
    restored = text.encode("utf-8")
    require(sha(restored) == ORIGINAL_SHA256, "original behavior job or pipeline changed")
    return restored


def render(original, paths):
    require(sha(original) == ORIGINAL_SHA256, "unrecognized original workflow")
    text = original.decode("utf-8")
    require(text.startswith(ORIGINAL_HEADER), "unrecognized original trigger header")
    text = header(paths) + text[len(ORIGINAL_HEADER):]
    for old, new, label in ((OLD_GUARD, NEW_GUARD, "branch guard"),
                            (PREPARE_STEP, GATE + PREPARE_STEP, "behavior preparation boundary"),
                            (PRESERVE_STEP, REREAD_GATE + PRESERVE_STEP, "artifact preservation boundary")):
        require(text.count(old) == 1, "original " + label + " is not unique")
        text = text.replace(old, new, 1)
    return text.encode("utf-8")


def retained_static_blocks(raw):
    """Use the unchanged behavior job's six exact compile-step comparisons."""
    baseline = (ROOT / COMPILE_WORKFLOW).read_text(encoding="utf-8")
    behavior = raw.decode("utf-8")
    def step_bytes(text, name):
        needle = "      - name: " + name + "\n"
        require(text.count(needle) == 1, "static step is missing or duplicated: " + name)
        begin = text.index(needle)
        end = text.find("\n      - name:", begin + len(needle))
        return text[begin:len(text) if end < 0 else end + 1].encode("utf-8")
    result = []
    for name in STATIC_NAMES:
        original, retained = step_bytes(baseline, name), step_bytes(behavior, name)
        require(original == retained, "original compile step changed: " + name)
        result.append(dict(name=name, bytes=len(original), sha256=sha(original)))
    return result


def check_bytes(raw, paths):
    original = restore(raw)
    require(raw == render(original, paths), "workflow differs from its complete dependency entry")
    require(len(raw) <= BYTE_CAP, "workflow exceeds the fixed file-size bound")
    retained_static_blocks(raw)
    text = raw.decode("utf-8")
    require(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):$", text.split("\njobs:\n", 1)[1]) == ["ordinary-behavior"],
            "the original single job must remain")
    blocks = re.findall(r"(?ms)^          python3 -I -S -B - <<'PYCODE'\n(.*?)^          PYCODE$", text)
    require(bool(blocks), "the original Python receipt blocks are missing")
    for index, block in enumerate(blocks):
        code = "\n".join(line[10:] if line.startswith("          ") else line for line in block.splitlines())
        ast.parse(code, filename=WORKFLOW + ":python-block-" + str(index))
    return len(blocks)


def refusal_controls(raw, paths):
    controls = {
        "remove-main-admission": raw.replace(NEW_GUARD.encode(), OLD_GUARD.encode(), 1),
        "omit-dependency": raw.replace(("      - " + paths[0] + "\n").encode(), b"", 1),
        "omit-bootstrap-producer": raw.replace(b"      - tools/bootstrap_hia.py\n", b"", 1),
        "omit-ignore-state": raw.replace(b"      - .gitignore\n", b"", 1),
        "broaden-path-filter": raw.replace(("      - " + paths[0] + "\n").encode(), b"      - '**'\n", 1),
        "omit-definition-gate": raw.replace(GATE.encode(), b"", 1),
        "omit-final-source-reread": raw.replace(REREAD_GATE.encode(), b"", 1),
        "change-original-count": raw.replace(b"planned_subject_entries']==6136", b"planned_subject_entries']==6135", 1),
    }
    for name, changed in controls.items():
        require(changed != raw, "control did not change workflow: " + name)
        try:
            check_bytes(changed, paths)
        except (ValueError, SyntaxError):
            pass
        else:
            raise ValueError("workflow control was not rejected: " + name)
    return sorted(controls)


def verify():
    paths = source_paths()
    raw = (ROOT / WORKFLOW).read_bytes()
    before = {path: dict(bytes=(ROOT / path).stat().st_size, sha256=sha((ROOT / path).read_bytes())) for path in paths}
    blocks = check_bytes(raw, paths)
    controls = refusal_controls(raw, paths)
    require(raw == (ROOT / WORKFLOW).read_bytes(), "workflow changed during validation")
    require(all((ROOT / path).stat().st_size == row["bytes"] and sha((ROOT / path).read_bytes()) == row["sha256"]
                for path, row in before.items()), "source changed during validation")
    return dict(schema="heptakernel.vm-transition-workflow-entry.v1", status="PASS",
                main_and_original_branch_admitted=True, manual_main_admitted=True,
                exact_dependency_paths=paths, watched_files=len(paths), source_inputs=before,
                original_workflow_sha256=ORIGINAL_SHA256, complete_original_reconstructed=True,
                original_job_and_native_predicates_retained=True, separate_duplicate_job_created=False,
                original_static_steps_byte_identical=True, retained_static_steps=retained_static_blocks(raw),
                workflow_bytes=len(raw), workflow_byte_cap=BYTE_CAP, inline_python_blocks_parsed=blocks,
                rejected_workflow_controls=controls, actual_native_compilations=0,
                actual_subject_calls=0, guest_executions=0,
                runtime_qualified=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-report", type=Path)
    args = parser.parse_args()
    if args.write and args.verify_report:
        parser.error("--write and --verify-report are mutually exclusive")
    report = dict(schema="heptakernel.vm-transition-workflow-entry.v1", status="FAIL",
                  actual_native_compilations=0, actual_subject_calls=0, guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance="HOLD")
    try:
        if args.write:
            path = ROOT / WORKFLOW
            path.write_bytes(render(restore(path.read_bytes()), source_paths()))
        report = verify()
        if args.verify_report:
            previous = args.verify_report.read_bytes()
            require(json.loads(previous) == report, "workflow dependency identities changed since the first check")
            report["verified_previous_report"] = dict(bytes=len(previous), sha256=sha(previous))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "watched_files", "workflow_bytes",
                                                 "inline_python_blocks_parsed", "actual_subject_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
