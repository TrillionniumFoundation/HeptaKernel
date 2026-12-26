#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive native SIDT admission transport from the complete frozen v3 caller."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PARENT = "tests/fixtures/x86_owner_terminal_teardown_v3.S"
PARENT_SHA256 = "556558f001f58dcfd8f76413cce178590dc2891edcf7846c1c42ae90f3728dd7"
CANDIDATE = "tests/fixtures/x86_owner_terminal_teardown_v4.S"
SCRATCH_OFFSET = 211296


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def arguments(scratch):
    return ("    leaq owner_registration(%rip),%rdi\n"
            "    leaq hia_irq_entry(%rip),%rsi\n    leaq frame_ud_handler(%rip),%rdx\n"
            "    leaq irq_dispatch(%rip),%rcx\n    leaq owner_terminal_failure(%rip),%r8\n"
            "    leaq " + scratch + "(%rip),%r9\n")


def snapshot(stem):
    return ("    movq owner_terminal_v4_idtr_scratch(%%rip),%%rax\n"
            "    movq %%rax,owner_terminal_v4_snapshot_%s(%%rip)\n"
            "    movq owner_terminal_v4_idtr_scratch+8(%%rip),%%rax\n"
            "    movq %%rax,owner_terminal_v4_snapshot_%s+8(%%rip)\n"
            "    movq owner_epoch(%%rip),%%rax\n    movq %%rax,owner_terminal_v4_epoch_%s(%%rip)\n"
            "    movq irq_dispatch_slot(%%rip),%%rax\n    movq %%rax,owner_terminal_v4_dispatch_%s(%%rip)\n") % (stem, stem, stem, stem)


def table(stem):
    return ("    leaq idt(%%rip),%%rsi\n    leaq owner_terminal_v4_routes_%s(%%rip),%%rdi\n"
            "    movl $512,%%ecx\n    rep movsq\n") % stem


def controls():
    raw = ("    /* Native SIDT owns admission; these writes are explicit test stimuli. */\n"
           "    movabsq $0x123456780badcafe,%rax\n"
           "    movq %rax,owner_terminal_v4_scratch_guard_lo(%rip)\n"
           "    movq $0,owner_terminal_v4_scratch_padding(%rip)\n"
           "    movq $0,owner_terminal_v4_idtr_scratch(%rip)\n"
           "    movq $0,owner_terminal_v4_idtr_scratch+8(%rip)\n"
           "    movabsq $0x87654321c001d00d,%rax\n"
           "    movq %rax,owner_terminal_v4_scratch_guard_hi(%rip)\n") + table("before")
    for stem, scratch in (("alias", "idt"), ("idtr_bad", "owner_terminal_v4_idtr_scratch")):
        if stem == "idtr_bad":
            raw += "    lidt owner_terminal_v4_bad_idtr(%rip)\n"
        raw += arguments(scratch)
        raw += (".global owner_terminal_v4_%s_call,owner_terminal_v4_%s_return\n"
                "owner_terminal_v4_%s_call:\n    call hia_owner_terminal_detach_idtr_v4\n"
                "owner_terminal_v4_%s_return:\n"
                "    movq %%rax,owner_terminal_v4_%s_result(%%rip)\n"
                "    cmpq $1,%%rax\n    jne owner_terminal_failure\n") % (stem, stem, stem, stem, stem)
        raw += snapshot(stem)
    raw += "    lidt idt_ptr(%rip)\n" + table("after")
    raw += ("    leaq owner_terminal_v4_routes_before(%rip),%rsi\n"
            "    leaq owner_terminal_v4_routes_after(%rip),%rdi\n"
            "    movl $512,%ecx\n    repe cmpsq\n    jne owner_terminal_failure\n")
    return raw


def derive(parent):
    require(hashlib.sha256(parent).hexdigest() == PARENT_SHA256, "Qualified v3 caller differs")
    text, edits = parent.decode(), []
    changes = []
    anchor = "    leaq idt(%rip),%rsi\n    leaq owner_terminal_v3_idt_before(%rip),%rdi\n"
    changes.append(("native-idtr-controls", anchor, controls() + anchor))
    for stem in ("detach_refuse", "detach"):
        before = "owner_terminal_v3_%s_call:\n    call hia_owner_terminal_detach_v3\n" % stem
        after = ("    leaq owner_terminal_v4_idtr_scratch(%rip),%r9\n" +
                 "owner_terminal_v3_%s_call:\n    call hia_owner_terminal_detach_idtr_v4\n" % stem)
        changes.append(("guarded-" + stem, before, after))
    for suffix, stem in (("refused", "callback"), ("detached", "healthy")):
        before = ("    leaq idt(%rip),%rsi\n    leaq owner_terminal_v3_idt_" + suffix + "(%rip),%rdi\n")
        changes.append(("idtr-snapshot-" + stem, before, snapshot(stem) + before))
    for name, before, after in changes:
        require(text.count(before) == 1, "Expected one exact v4 source span: " + name)
        at = text.index(before)
        text = text[:at] + after + text[at + len(before):]
        edits.append(dict(name=name, before=before, after=after, offset=at))
    changed = text
    for row in reversed(edits):
        at = row["offset"]
        require(text[at:at + len(row["after"])] == row["after"], "V4 inverse span differs")
        text = text[:at] + row["before"] + text[at + len(row["after"]):]
    require(text.encode() == parent, "V4 inverse did not recover complete v3")
    header = ("/* Terminal v4: native SIDT admission guards original native detach.\n"
              " * Older annotations describe retained parent scopes. */\n")
    raw = (header + changed + storage()).encode()
    return raw, dict(schema="heptakernel.owner-terminal-teardown-source.v4", parent=identity(parent),
        candidate=identity(raw), edits=edits, appended_storage=identity(storage().encode()),
        complete_parent_inverse=True, native_sidt_scratch_relative_offset=SCRATCH_OFFSET,
        test_stimulus_idtr_limit=4094, expected_idtr_limit=4095,
        subject_executions=0, production_default_changed=False, physical_reclamation_claimed=False)


def check(repository=ROOT):
    repository = Path(repository)
    raw, receipt = derive((repository / PARENT).read_bytes())
    require((repository / CANDIDATE).read_bytes() == raw, "SIDT-admitted v4 caller differs")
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
    require(path.read_bytes() == raw, "V4 candidate absent or different")
    print(json.dumps(dict(status="PASS", candidate=receipt["candidate"], subject_executions=0), sort_keys=True))


def storage():
    raw = ("\n/* V4 scratch is wholly outside all retained v3 allocations. */\n"
           ".section .rodata\n.balign 16\nowner_terminal_v4_bad_idtr:\n"
           "    .word 4094\n    .quad idt\n    .zero 6\n"
           ".section .bss.owner_terminal,\"aw\",@nobits\n.balign 16\n"
           "owner_terminal_v4_scratch_guard_lo: .skip 8\n"
           "owner_terminal_v4_scratch_padding: .skip 8\n"
           "owner_terminal_v4_idtr_scratch: .skip 16\n"
           "owner_terminal_v4_scratch_guard_hi: .skip 8\n.balign 16\n")
    for stem in ("alias", "idtr_bad", "callback", "healthy"):
        raw += "owner_terminal_v4_snapshot_%s: .skip 16\n" % stem
        raw += "owner_terminal_v4_epoch_%s: .skip 8\n" % stem
        raw += "owner_terminal_v4_dispatch_%s: .skip 8\n" % stem
    for stem in ("alias", "idtr_bad"):
        raw += "owner_terminal_v4_%s_result: .skip 8\n" % stem
    for stem in ("before", "after"):
        raw += ".balign 16\nowner_terminal_v4_routes_%s: .skip 4096\n" % stem
    return raw


if __name__ == "__main__":
    main()
