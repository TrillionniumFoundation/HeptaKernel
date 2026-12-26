#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the integrated-HIA release caller from the qualified v1 terminal."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARENT = "tests/fixtures/x86_owner_terminal_v1.S"
PARENT_SHA256 = "586982e24dfbfd99714db644dcc8b9b409e9fee5791c17ddb3957a46131bdb9c"
CANDIDATE = "tests/fixtures/x86_owner_terminal_release_v2.S"
DIRTY = """    /* Valid held3, IF0 and zero timer counts, but LVT deliberately unmasked.
     * Bare f21 can accept this tuple; integrated HIA admission must refuse. */
    movabsq $0xfee00000,%r10
    movl $0x51,0x320(%r10)
    movl 0x320(%r10),%eax
    movq %rax,owner_terminal_dirty_lvt_before(%rip)
    cmpl $0x51,%eax
    jne owner_terminal_failure
    cmpl $0,0x380(%r10)
    jne owner_terminal_failure
    cmpl $0,0x390(%r10)
    jne owner_terminal_failure
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_dirty_epoch_before(%rip)
    cmpq $3,%rax
    jne owner_terminal_failure
    leaq owner_registration(%rip),%rdi
    movl $3,%esi
    xorl %edx,%edx
.global owner_terminal_dirty_call,owner_terminal_dirty_return
owner_terminal_dirty_call:
    call hia_owner_terminal_release
owner_terminal_dirty_return:
    movq %rax,owner_terminal_dirty_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_dirty_epoch_after(%rip)
    cmpq $3,%rax
    jne owner_terminal_failure
    movabsq $0xfee00000,%r10
    movl 0x320(%r10),%eax
    movq %rax,owner_terminal_dirty_lvt_after(%rip)
    cmpl $0x51,%eax
    jne owner_terminal_failure
    cmpl $0,0x380(%r10)
    jne owner_terminal_failure
    cmpl $0,0x390(%r10)
    jne owner_terminal_failure
    movl $0x10051,0x320(%r10)
    cmpl $0x10051,0x320(%r10)
    jne owner_terminal_failure
"""
STORAGE = """
/* Appended observation fields; every complete v1 allocation stays in place. */
.balign 8
owner_terminal_dirty_result: .skip 8
owner_terminal_dirty_epoch_before: .skip 8
owner_terminal_dirty_epoch_after: .skip 8
owner_terminal_dirty_lvt_before: .skip 8
owner_terminal_dirty_lvt_after: .skip 8
"""


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(parent):
    require(hashlib.sha256(parent).hexdigest() == PARENT_SHA256, "Qualified v1 terminal source differs")
    text = parent.decode()
    edits = []
    stage = "    movq $3,owner_terminal_stage(%rip)\n"
    replacements = [("native-dirty-admission-control", stage, stage + DIRTY)]
    for stem in ("release", "stale"):
        old = "owner_terminal_%s_call:\n    call hia_owner_lease_step\n" % stem
        new = "owner_terminal_%s_call:\n    call hia_owner_terminal_release\n" % stem
        replacements.append((stem + "-integrated-export", old, new))
    for name, before, after in replacements:
        require(text.count(before) == 1, "Expected one versioned caller edit: " + name)
        at = text.index(before)
        text = text[:at] + after + text[at + len(before):]
        edits.append(dict(name=name, before=before, after=after, offset=at))
    changed = text
    for edit in reversed(edits):
        at = edit["offset"]
        require(text[at:at + len(edit["after"])] == edit["after"], "Versioned inverse span differs")
        text = text[:at] + edit["before"] + text[at + len(edit["after"]):]
    require(text.encode() == parent, "Versioned inverse did not recover complete v1")
    candidate = ("/* Integrated HIA terminal release v2: whole native quiet -> f21. */\n" + changed + STORAGE).encode()
    return candidate, dict(schema="heptakernel.owner-terminal-release-source.v2", parent=identity(parent),
        candidate=identity(candidate), edits=edits, appended_storage=identity(STORAGE.encode()),
        complete_parent_inverse=True, subject_executions=0, production_default_changed=False,
        physical_reclamation_claimed=False)


def check(repository=ROOT):
    repository = Path(repository)
    raw, receipt = derive((repository / PARENT).read_bytes())
    require((repository / CANDIDATE).read_bytes() == raw, "Integrated terminal caller differs")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw, receipt = derive((args.repository / PARENT).read_bytes())
    path = args.repository / CANDIDATE
    if args.write and not path.exists():
        with path.open("xb") as stream:
            stream.write(raw)
    require(path.read_bytes() == raw, "Candidate absent or different")
    print(json.dumps(dict(status="PASS", candidate=receipt["candidate"], subject_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()
