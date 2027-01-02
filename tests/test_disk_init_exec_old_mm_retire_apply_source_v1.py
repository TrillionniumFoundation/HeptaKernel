#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify private retirement application with full original ordinary HIA.

This data-only campaign creates no lease, releases no physical frame, executes
no generated subject or guest, and makes no runtime qualification claim.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Source qualification requires assertions")

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exec_old_mm_retire_apply_v1_support as s

INPUTS = (*s.SOURCE_FILES, "src/pmm_multi_arena.hepta",
    "src/disk_init_exec_joint_frames_v1.hepta",
    "tools/author_disk_init_exec_old_mm_retire_apply_v1.py",
    "tools/author_disk_init_exec_old_mm_retire_plan_v1.py",
    "tools/author_disk_init_current_mm_ownership_v1.py",
    "tools/author_disk_init_current_mm_usercopy_plan_v1.py",
    "tools/author_disk_init_exec_joint_frames_v1.py",
    "tools/author_disk_init_usercopy_plan.py", "tools/disk_init_resource_layout.py",
    "tests/test_disk_init_exec_joint_frames_source_v1.py",
    "tests/test_disk_init_current_mm_source_v1.py",
    "tests/test_disk_init_exec_old_mm_retire_plan_source_v1.py",
    "tests/exec_old_mm_retire_apply_v1_support.py",
    "tests/test_disk_init_exec_old_mm_retire_apply_source_v1.py")

def skip_call(function):
    text = s.SOURCE.decode()
    lines = [line for line in text.splitlines() if '{"function":"'+function+'"}' in line]
    assert len(lines) == 1, (function, len(lines))
    line = lines[0]
    return text.replace(line, line[:line.index(" = ")] + ' = const() {"value":0}', 1).encode()

def omit_fill(block):
    text = s.SOURCE.decode()
    match = re.search(r"(^block "+re.escape(block)+r"\([^)]*\)\n)([\s\S]*?)(?=^block |^end\n)", text, re.M)
    assert match
    body = match[2]
    lines = [line for line in body.splitlines() if " = buffer.fill_range(" in line]
    assert len(lines) == 1
    return (text[:match.start(2)] + body.replace(lines[0]+"\n", "", 1) + text[match.end(2):]).encode()

def campaign(out, smoke):
    rows = []
    run = lambda label, owners, **kw: rows.append(s.run_case(out, label, owners, **kw))
    pending = s.standalone()
    plan = s.retire.expected_plan(pending)[0]
    run("six-old-no-anonymous", pending)
    if smoke:
        return rows
    run("sparse-old-anonymous-slots", s.standalone(slots=(0, 7, 63)))
    run("all-seventy-retirements", s.standalone(slots=tuple(range(64))))
    run("three-arenas-dynamic-prefix", s.standalone(
        rows=[(0xc01000, 6), (0xd00000, 8), (0xe00000, 82)], slots=(0, 31, 63)))
    run("even-old-generation-other-table", s.standalone(generation=2))
    for delta in (-1, 1):
        resize = lambda raw: raw[:-1] if delta == -1 else raw+b"\0"
        run("owners-extent-"+str(delta), resize(pending), plan=plan, expected=s.NEG(22))
        run("plan-extent-"+str(delta), pending, plan=resize(plan), expected=s.NEG(22))
        run("work-extent-"+str(delta), pending, plan=plan,
            work_bytes=s.author.WORK+delta, expected=s.NEG(22))
    for label, offset in (("header", 40), ("reserved", 200), ("unused-record", 256+6*32),
                          ("snapshot", 4096+97), ("final-byte", len(plan)-1)):
        altered = bytearray(plan)
        altered[offset] ^= 1
        run("plan-mismatch-"+label, pending, plan=bytes(altered), expected=s.NEG(5))
    mutations = (
        ("current-config-refused", 0, s.author.magic("HKXMC001"), s.NEG(22)),
        ("generation-mismatch", 10304, 3, s.NEG(22)),
        ("generation-wrap", 10304, s.U64, s.NEG(22)),
        ("phase-unknown", 10256, 3, s.NEG(22)),
        ("boot-claim-magic", 53312, 0, s.NEG(22)),
        ("current-record-magic", 10240, 0, s.NEG(22)),
    )
    for label, offset, value, expected in mutations:
        owners = s.retire.changed_word(pending, offset, value)
        run(label, owners, plan=plan, expected=expected)
    for role in ("validator", "final-owner", "planner"):
        for value, tag in ((1 << 32, "high32"), (s.NEG(0x100000005), "wide-negative")):
            run(role+"-"+tag, pending, boundary=(role, value), expected=value,
                expected_pmm=0 if role == "validator" else 7)
    for fault in ("status256", "status-high-bit", "reply-high-status", "reply-value",
                  "reply-arena", "metadata", "noop"):
        run("release-"+fault, pending, expected=s.NEG(5), pmm_fault=(1, fault), expected_pmm=1)
    for fault in ("status256", "status-high-bit", "reply-high-status", "reply-value",
                  "reply-arena", "metadata"):
        run("count-"+fault, pending, expected=s.NEG(5), pmm_fault=(7, fault), expected_pmm=7)
    for label, function, error in (
        ("validator", s.author.VALIDATE, "canonical validator missing"),
        ("final-owner", s.author.OWNER, "final owner missing"),
        ("current-planner", s.author.PLANNER, "return mismatch"),
        ("original-pmm", s.author.PMM, "return mismatch"),
        ("final-count", "ra_count", "PMM operation count mismatch"),
    ):
        run("control-omit-"+label, pending, source=skip_call(function), control_error=error)
    run("control-omit-initial-clear", pending, source=omit_fill("validate"),
        control_error="workspace not cleared before validation")
    run("control-omit-failure-clear", pending, expected=1 << 32,
        source=omit_fill("failed"), boundary=("validator", 1 << 32),
        control_error="failure output not zero", expected_pmm=0)
    assert len(rows) == 48, len(rows)
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--smoke", action="store_true",
        help="One six-record case only; never a complete qualification.")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    inputs = {name: (s.ROOT/name).read_bytes() for name in INPUTS}
    for name, raw in inputs.items():
        target = out/"inputs"/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    assert s.sha(s.SOURCE) == "8064e3efc1d668106598bea557636e28fc79c2b645195945a4a4805366041c6b"
    for name, expected in s.author.PINS.items():
        assert s.sha(inputs[name]) == expected, name
    frozen = [dict(path=name, bytes=len(raw), sha256=s.sha(raw)) for name, raw in inputs.items()]
    s.write_json(out/"inputs.json", frozen)
    rows, failure = [], None
    try:
        rows = campaign(out, args.smoke)
        assert len(rows) == (1 if args.smoke else 48)
        assert all((s.ROOT/name).read_bytes() == raw for name, raw in inputs.items()), "input changed during execution"
    except BaseException as error:
        failure = type(error).__name__ + ": " + str(error)
        raise
    finally:
        s.write_json(out/"report.json", dict(
            schema="heptakernel.exec-old-mm-retire-apply-source-data.v1",
            status="FAIL" if failure else ("SMOKE_PASS" if args.smoke else "PASS"),
            complete_campaign=not args.smoke and failure is None, failure=failure,
            source_sha256=s.sha(s.SOURCE), cases=len(rows),
            fixed_source_cases=sum(not r["source_control"] for r in rows),
            source_weakening_controls=sum(r["source_control"] for r in rows),
            cases_summary=rows, original_shared_instruction_limit=s.LIMIT,
            instruction_budget_reset=False,
            maximum_instructions=max((r["instructions"] for r in rows), default=0),
            maximum_pmm_calls=max((r["pmm_operations"] for r in rows), default=0),
            pmm_operations=sum(r["pmm_operations"] for r in rows),
            real_dynamic_used_prefix=True, metadata_comparison_bytes=4096,
            candidate_comparison_bytes=s.author.WORK, inputs=frozen,
            generated_subject_executions=0, guest_executions=0,
            physical_frame_releases=0, live_context_writes=0, hardware_publications=0,
            live_pending_composition_qualified=False, lease_authority_created=False,
            runtime_qualified=False, default_runtime_adopted=False,
            full_linux_acceptance="HOLD"))

if __name__ == "__main__":
    main()
