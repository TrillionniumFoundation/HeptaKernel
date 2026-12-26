#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a native restore-frame handoff from the complete frozen v4 caller."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PARENT = 'tests/fixtures/x86_owner_terminal_teardown_v4.S'
PARENT_SHA256 = '740b984f23c83013b0ee6ec690d186c726aa72ab2a8537c77582cfae0c7ba8f6'
CANDIDATE = 'tests/fixtures/x86_owner_terminal_restore_v5.S'
SCRATCH_OFFSET = 211296
CALL_RESERVATION = 512
REGISTERS = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
CANARIES = {name: 0x510000 + 0x111 * (index + 1) for index, name in enumerate(REGISTERS)}


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def storage():
    raw = ('\n/* V5 immutable input is independent of every retained task/IRQ frame. */\n'
           '.section .rodata\n.balign 16\nowner_terminal_v5_frame_guard_lo:\n'
           '    .quad 0x123456780badcafe,0\nowner_terminal_v5_restore_frame:\n')
    raw += ''.join('    .quad %d /* %s */\n' % (CANARIES[name], name) for name in REGISTERS)
    raw += ('    .quad owner_terminal_control_entry,24,2,owner_terminal_control_stack_top,16\n'
            'owner_terminal_v5_restore_frame_end:\nowner_terminal_v5_frame_guard_hi:\n'
            '    .quad 0x87654321c001d00d,0\n'
            '.section .bss.owner_terminal,"aw",@nobits\n.balign 16\n'
            'owner_terminal_v5_pre_call_stack: .skip 16392\n'
            'owner_terminal_v5_reserved_rsp: .skip 8\n')
    return raw


def derive(parent):
    require(hashlib.sha256(parent).hexdigest() == PARENT_SHA256, 'Qualified v4 caller differs')
    before = ('/* No CALL, PUSH or retained return address crosses this stack boundary. */\n'
              '.global owner_terminal_switch,owner_terminal_control_entry\n'
              'owner_terminal_switch:\n'
              '    leaq owner_terminal_control_stack_top(%rip),%rsp\n'
              '    jmp owner_terminal_control_entry\n')
    after = ('/* Native restore owns the cross-allocation RSP/IRET handoff. Both CALL\n'
             ' * return records remain forever in this permanent task stack. */\n'
             '.global owner_terminal_switch,owner_terminal_control_entry\n'
             '.global owner_terminal_v5_restore_call,owner_terminal_v5_unexpected_return\n'
             'owner_terminal_switch:\n'
             '    cld\n    leaq task0_stack(%rip),%rsi\n'
             '    leaq owner_terminal_v5_pre_call_stack(%rip),%rdi\n'
             '    movl $2049,%ecx\n    rep movsq\n'
             '    subq $512,%rsp\n'
             '    movq %rsp,owner_terminal_v5_reserved_rsp(%rip)\n'
             '    leaq owner_terminal_v5_restore_frame(%rip),%rdi\n'
             '    jmp owner_terminal_v5_restore_call\n'
             'owner_terminal_v5_restore_call:\n    call hia_restore_frame\n'
             'owner_terminal_v5_unexpected_return:\n    jmp owner_terminal_failure\n')
    changes = [('native-control-handoff', before, after),
        ('post-handoff-snapshot-scope',
         '    /* Capture both entire task allocations before the first terminal call. */\n',
         '    /* Capture both entire permanent task allocations after native handoff.\n'
         '     * The old CALL records are retained; remaining calls use control storage. */\n')]
    text, edits = parent.decode(), []
    for name, old, new in changes:
        require(text.count(old) == 1, 'Expected one exact v5 source span: ' + name)
        at = text.index(old)
        text = text[:at] + new + text[at + len(old):]
        edits.append(dict(name=name, before=old, after=new, offset=at))
    changed = text
    for row in reversed(edits):
        at = row['offset']
        require(text[at:at + len(row['after'])] == row['after'], 'V5 inverse span differs')
        text = text[:at] + row['before'] + text[at + len(row['after']):]
    require(text.encode() == parent, 'V5 inverse did not recover complete v4')
    raw = ('/* Terminal v5: native restore-frame control-flow handoff only.\n'
           ' * All old task storage and both CALL-return records remain allocated. */\n' +
           changed + storage()).encode()
    return raw, dict(schema='heptakernel.owner-terminal-restore-source.v5', parent=identity(parent),
        candidate=identity(raw), edits=edits, appended_storage=identity(storage().encode()),
        complete_parent_inverse=True, call_reservation_bytes=CALL_RESERVATION,
        native_sidt_scratch_relative_offset=SCRATCH_OFFSET, immutable_restore_frame_bytes=160,
        retained_call_return_records=2, subject_executions=0, production_default_changed=False,
        physical_reclamation_claimed=False)


def check(repository=ROOT):
    repository = Path(repository)
    raw, receipt = derive((repository / PARENT).read_bytes())
    require((repository / CANDIDATE).read_bytes() == raw, 'Native restore v5 caller differs')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, default=ROOT)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    raw, receipt = derive((args.repository / PARENT).read_bytes())
    path = args.repository / CANDIDATE
    if args.write and not path.exists():
        with path.open('xb') as stream:
            stream.write(raw)
    require(path.read_bytes() == raw, 'V5 candidate absent or different')
    print(json.dumps(dict(status='PASS', candidate=receipt['candidate'], subject_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
