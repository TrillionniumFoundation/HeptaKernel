#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an additive, fixed-BSP post-IRET terminal handoff fixture."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARENT = "tests/fixtures/x86_owner_current_frame_caller_v1.S"
PARENT_SHA256 = "372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587"
FRAGMENT = "tests/fixtures/x86_owner_terminal_fragment_v1.S"
CANDIDATE = "tests/fixtures/x86_owner_terminal_v1.S"
TERMINAL_GENERATION = 8


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def edits():
    result = []
    for task in (0, 1):
        old = "    incq task%d_progress(%%rip)\n    jmp task%d_loop\n" % (task, task)
        new = ("    incq task%d_progress(%%rip)\n"
               "    cmpq $0,owner_terminal_requested(%%rip)\n"
               "    jne owner_terminal_task%d\n"
               "    jmp task%d_loop\n") % (task, task, task)
        result.append({"name": "task%d-terminal-branch" % task, "before": old, "after": new})
    old = ("    movq $3,owner_lease_phase(%rip)\n"
           "    movq %r12,%rdi\n"
           "    movq saved_apic_msr(%rip),%rsi\n"
           "    call f4\n")
    new = ("    movq $3,owner_lease_phase(%rip)\n"
           "    cmpq $8,actual_switches(%rip)\n"
           "    jb owner_terminal_continue_irq\n"
           "    jne owner_lease_quarantine\n"
           "    /* Stop new timer production before the final native EOI.\n"
           "     * Pending IRR is never cleared or accepted as quiescence. */\n"
           "    movl $0x10051,0x320(%r12)\n"
           "    movl $0,0x380(%r12)\n"
           "    cmpl $0x10051,0x320(%r12)\n"
           "    jne owner_lease_quarantine\n"
           "    cmpl $0,0x380(%r12)\n"
           "    jne owner_lease_quarantine\n"
           "    cmpl $0,0x390(%r12)\n"
           "    jne owner_lease_quarantine\n"
           "    movq $1,owner_terminal_requested(%rip)\n"
           "owner_terminal_continue_irq:\n"
           "    movq %r12,%rdi\n"
           "    movq saved_apic_msr(%rip),%rsi\n"
           "    call f4\n")
    result.append({"name": "final-irq-stop-before-eoi", "before": old, "after": new})
    return result


def derive(parent, fragment):
    require(hashlib.sha256(parent).hexdigest() == PARENT_SHA256, "Frozen parent caller differs")
    require(fragment.endswith(b"\n") and b".section .text" in fragment and b".section .bss" in fragment,
            "Terminal fragment sections or final LF differ")
    text = parent.decode("utf-8")
    applied = []
    for edit in edits():
        require(text.count(edit["before"]) == 1 and edit["after"] not in text,
                "Terminal edit does not select one parent span: " + edit["name"])
        offset = text.index(edit["before"])
        text = text[:offset] + edit["after"] + text[offset + len(edit["before"]):]
        applied.append(dict(edit, offset=offset))
    header = ("/* ADDITIVE TERMINAL FIXTURE, version 1.\n"
              " * The retained parent below remains independently qualified only\n"
              " * for its own scope. This candidate adds a nonreturning task-to-\n"
              " * control-stack terminal path after eight real IRQ handoffs.\n"
              " * All owner and return code is supplied by whole HIA objects.\n"
              " * Timer masking, stack transport and observation are explicit\n"
              " * assembly fixture code; no production default is changed. */\n")
    body = text.encode("utf-8")
    result = header.encode("utf-8") + body + b"\n" + fragment
    inverse = body.decode("utf-8")
    for edit in reversed(applied):
        at = edit["offset"]
        require(inverse[at:at + len(edit["after"])] == edit["after"], "Inverse span differs")
        inverse = inverse[:at] + edit["before"] + inverse[at + len(edit["after"]):]
    require(inverse.encode("utf-8") == parent, "Terminal inverse failed to recover the entire parent")
    return result, {"schema": "heptakernel.owner-terminal-source.v1", "parent": identity(parent),
        "fragment": identity(fragment), "candidate": identity(result), "edits": applied,
        "terminal_generation": TERMINAL_GENERATION, "complete_parent_inverse": True,
        "original_bss_prefix_preserved": True, "subject_executions": 0,
        "production_default_changed": False, "physical_reclamation_claimed": False}


def check(root=ROOT):
    root = Path(root)
    expected, report = derive((root / PARENT).read_bytes(), (root / FRAGMENT).read_bytes())
    require((root / CANDIDATE).read_bytes() == expected, "Candidate differs from the complete source derivation")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--write", action="store_true", help="Create the candidate; existing different bytes are refused")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    root = args.repository.resolve()
    result, report = derive((root / PARENT).read_bytes(), (root / FRAGMENT).read_bytes())
    target = root / CANDIDATE
    if args.write and not target.exists():
        with target.open("xb") as stream:
            stream.write(result)
    require(target.read_bytes() == result, "Candidate absent or different; refusing unmanaged overwrite")
    if args.report:
        with args.report.open("x") as stream:
            json.dump(report, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write("\n")
    print(json.dumps({"status": "PASS", "candidate": report["candidate"], "edits": len(report["edits"]),
                      "subject_executions": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
