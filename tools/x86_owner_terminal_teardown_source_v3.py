#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive guarded native source-quiesce and route-detach transport from v2."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PARENT = "tests/fixtures/x86_owner_terminal_release_v2.S"
PARENT_SHA256 = "b67bbd5b862dece9f0fc9513b981d6f5e6086aa43bc3709c0e1a0034ec81b2eb"
CANDIDATE = "tests/fixtures/x86_owner_terminal_teardown_v3.S"


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def call(stem, target, expected, failure):
    return (".global owner_terminal_v3_%s_call,owner_terminal_v3_%s_return\n"
            "owner_terminal_v3_%s_call:\n    call %s\n"
            "owner_terminal_v3_%s_return:\n    movq %%rax,owner_terminal_v3_%s_result(%%rip)\n"
            "    cmpq $%d,%%rax\n    jne %s\n") % (stem, stem, stem, target, stem, stem, expected, failure)


def irq_observe(stem):
    return ("    leaq owner_terminal_v3_context_%s(%%rip),%%rdi\n"
            "    call owner_terminal_observe_context\n"
            "    movl 0x3e0(%%r12),%%eax\n    movq %%rax,owner_terminal_v3_divisor_%s(%%rip)\n"
            "    movq owner_epoch(%%rip),%%rax\n    movq %%rax,owner_terminal_v3_irq_epoch_%s(%%rip)\n") % (stem, stem, stem)


def stop_after():
    raw = "    /* Guarded HIA source quiesce; this fixture observes hardware. */\n" + irq_observe("before")
    for stem, suffix, result in (("quiesce_refuse", "refused", 1), ("quiesce", "stopped", 0)):
        raw += "    movl expected_count(%rip),%edi\n"
        if result:
            raw += "    addq $1,%rdi\n"
        raw += "    movq %%rdi,owner_terminal_v3_%s_argument(%%rip)\n" % stem
        raw += call(stem, "hia_owner_terminal_quiesce_v3", result, "owner_lease_quarantine")
        raw += irq_observe(suffix)
    return raw


def table_observe(stem):
    return ("    leaq idt(%%rip),%%rsi\n    leaq owner_terminal_v3_idt_%s(%%rip),%%rdi\n"
            "    movl $512,%%ecx\n    rep movsq\n"
            "    movq irq_dispatch_slot(%%rip),%%rax\n    movq %%rax,owner_terminal_v3_dispatch_%s(%%rip)\n"
            "    movq owner_epoch(%%rip),%%rax\n    movq %%rax,owner_terminal_v3_route_epoch_%s(%%rip)\n") % (stem, stem, stem)


def detach_after():
    raw = table_observe("before")
    for stem, suffix, result in (("detach_refuse", "refused", 1), ("detach", "detached", 0)):
        raw += "    leaq owner_registration(%rip),%rdi\n    leaq hia_irq_entry(%rip),%rsi\n"
        raw += "    leaq frame_ud_handler(%rip),%rdx\n"
        raw += "    leaq irq_dispatch%s(%%rip),%%rcx\n" % ("+1" if result else "")
        raw += "    leaq owner_terminal_failure(%rip),%r8\n"
        raw += call(stem, "hia_owner_terminal_detach_v3", result, "owner_terminal_failure")
        raw += table_observe(suffix)
        if result:
            raw += ("    leaq owner_terminal_v3_idt_before(%rip),%rsi\n"
                    "    leaq owner_terminal_v3_idt_refused(%rip),%rdi\n"
                    "    movl $512,%ecx\n    repe cmpsq\n    jne owner_terminal_failure\n"
                    "    movq owner_terminal_v3_dispatch_before(%rip),%rax\n"
                    "    cmpq %rax,owner_terminal_v3_dispatch_refused(%rip)\n    jne owner_terminal_failure\n")
    return raw


def storage():
    raw = "\n/* Additive v3 observations; no prior allocation changes. */\n.balign 16\n"
    for suffix in ("before", "refused", "stopped"):
        raw += "owner_terminal_v3_context_%s: .skip 208\n" % suffix
        raw += "owner_terminal_v3_divisor_%s: .skip 8\nowner_terminal_v3_irq_epoch_%s: .skip 8\n" % (suffix, suffix)
    for stem in ("quiesce_refuse", "quiesce"):
        raw += "owner_terminal_v3_%s_argument: .skip 8\nowner_terminal_v3_%s_result: .skip 8\n" % (stem, stem)
    for stem in ("detach_refuse", "detach"):
        raw += "owner_terminal_v3_%s_result: .skip 8\n" % stem
    for suffix in ("before", "refused", "detached"):
        raw += ".balign 16\nowner_terminal_v3_idt_%s: .skip 4096\n" % suffix
        raw += "owner_terminal_v3_dispatch_%s: .skip 8\nowner_terminal_v3_route_epoch_%s: .skip 8\n" % (suffix, suffix)
    return raw


def derive(parent):
    require(hashlib.sha256(parent).hexdigest() == PARENT_SHA256, "Qualified v2 terminal source differs")
    text, edits = parent.decode(), []
    start = text.index("    /* Stop new timer production before the final native EOI.")
    stop = text[start:text.index("    movq $1,owner_terminal_requested(%rip)", start)]
    anchor = text.index("    /* Detach every continuation route")
    start = text.index("    leaq owner_terminal_failure(%rip),%rax", anchor)
    detach = text[start:text.index("    leaq owner_terminal_context_before(%rip),%rdi", start)]
    for name, before, after in (("native-source-quiesce", stop, stop_after()),
                                ("native-route-detach", detach, detach_after() + "\n")):
        require(text.count(before) == 1, "Expected one v3 source span")
        at = text.index(before)
        text = text[:at] + after + text[at + len(before):]
        edits.append(dict(name=name, before=before, after=after, offset=at))
    changed = text
    for edit in reversed(edits):
        at = edit["offset"]
        require(text[at:at + len(edit["after"])] == edit["after"], "V3 inverse span differs")
        text = text[:at] + edit["before"] + text[at + len(edit["after"]):]
    require(text.encode() == parent, "V3 inverse did not recover complete v2")
    header = ("/* Terminal v3: source quiesce and route detachment now execute HIA.\n"
              " * Retained parent annotations describe earlier scopes. Stack pivot\n"
              " * and observations remain fixture transport; no default changes. */\n")
    raw = (header + changed + storage()).encode()
    return raw, dict(schema="heptakernel.owner-terminal-teardown-source.v3", parent=identity(parent),
        candidate=identity(raw), edits=edits, appended_storage=identity(storage().encode()),
        complete_parent_inverse=True, subject_executions=0, production_default_changed=False,
        physical_reclamation_claimed=False)


def check(repository=ROOT):
    repository = Path(repository)
    raw, receipt = derive((repository / PARENT).read_bytes())
    require((repository / CANDIDATE).read_bytes() == raw, "Native policy v3 caller differs")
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
    require(path.read_bytes() == raw, "V3 candidate absent or different")
    print(json.dumps(dict(status="PASS", candidate=receipt["candidate"], subject_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()
