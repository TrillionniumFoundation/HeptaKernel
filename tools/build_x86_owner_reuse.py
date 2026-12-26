#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reacquire and execute two fresh HIA accounting jobs after finite retirement."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_terminal_retire as terminal
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_reuse_v1.hepta'
RAW = '1c33fa007ca4277917a5a92f4657cdbd4d289a1e6f2e9f4cf58bbc6568352826'
JOBS = """    jmp owner_reuse_begin
owner_reuse_begin:
    /* The previous release has completed. A stale replay must refuse. */
    leaq owner_registration(%rip),%rdi
    movq $3,%rsi
    movq $1,%rdx
    call owner_terminal_release
owner_reuse_stale:
    testq %rax,%rax
    jnz owner_lease_quarantine
    movq $4,%r12
    jmp owner_reuse_acquire
owner_reuse_acquire:
    leaq owner_registration(%rip),%rdi
    movq %r12,%rsi
    xorq %rdx,%rdx
    call owner_terminal_release
owner_reuse_acquired:
    incq %r12
    cmpq %r12,%rax
    jne owner_lease_quarantine
    leaq task0_frame(%rip),%rdi
    movq %r12,%rsi
    leaq owner_reuse_job(%rip),%r8
    cmpq $5,%r12
    jne owner_reuse_second
    leaq task_done(%rip),%rdx
    leaq stack64_top(%rip),%rcx
    leaq task0_stack_top-160(%rip),%r9
    jmp owner_reuse_prepare
owner_reuse_second:
    leaq owner_reuse_job(%rip),%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq task1_stack_top-160(%rip),%r9
owner_reuse_prepare:
    call hia_owner_reuse_prepare
owner_reuse_prepared:
    leaq resume_frame(%rip),%rdi
    cmpq %rdi,%rax
    jne owner_lease_quarantine
    call owner_reuse_restore
    jmp owner_lease_quarantine
owner_reuse_restore:
    jmp hia_restore_frame

owner_reuse_job:
    /* IRET selected the new accounting context below the retained frame. */
    movq %rdi,%r13
    movq %rsi,%r12
    movq %rsp,%rdi
    cmpq $5,%r12
    jne owner_reuse_check_one
    leaq task0_stack_top(%rip),%rsi
    leaq task0_loop(%rip),%rdx
    leaq task0_end(%rip),%rcx
    xorq %r8,%r8
    jmp owner_reuse_check
owner_reuse_check_one:
    leaq task1_stack_top(%rip),%rsi
    leaq task1_loop(%rip),%rdx
    leaq task1_end(%rip),%rcx
    movq $1,%r8
owner_reuse_check:
    call owner_reuse_check_frame
owner_reuse_checked:
    movq %rax,%rcx
    movq %r13,%rdi
    movq %r12,%rsi
    movq %rsp,%rdx
    call hia_owner_reuse_account
owner_reuse_accounted:
    testq %rax,%rax
    jz owner_lease_quarantine
    leaq stack64_top(%rip),%rsp
    jmp owner_reuse_control
owner_reuse_control:
    movq saved_apic_msr(%rip),%rdi
    call hia_owner_terminal_quiet
owner_reuse_quiet:
    cmpq $1,%rax
    jne owner_lease_quarantine
    leaq owner_registration(%rip),%rdi
    movq %r12,%rsi
    movq $1,%rdx
    call owner_terminal_release
owner_reuse_released:
    incq %r12
    cmpq %r12,%rax
    jne owner_lease_quarantine
    movq $0,owner_lease_held(%rip)
    cmpq $6,%r12
    je owner_reuse_acquire
    cmpq $8,%r12
    jne owner_lease_quarantine
    jmp owner_terminal_halt
owner_reuse_check_frame:
    jmp hia_owner_current_frame
"""


def caller():
    initial = terminal.caller()
    marker = 'owner_terminal_halt:\n'
    require(initial.count(marker) == 1, 'terminal handoff location')
    return initial.replace(marker, JOBS + marker)


def layout(names):
    terminal.layout(names)
    offset = names['task0_frame']
    for key, value in {'resume_frame': -168, 'task0_progress': 32, 'task1_progress': 40,
                       'task0_last_progress': 48, 'task1_last_progress': 56,
                       'owner_registration': 224, 'owner_epoch': 320}.items():
        require(names[key] == offset + value, 'accounting layout changed: ' + key)
    require(names['task1_stack_top'] + 8 <= names['resume_frame'], 'launch record overlaps stack')


def build(compiler, output):
    compiler = compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'retired'
    terminal.build(compiler, base)
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'fresh-job compilation differs')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    run('objcopy', '--redefine-sym', 'f0=hia_owner_reuse_prepare',
        '--redefine-sym', 'f1=hia_owner_reuse_account', output / 'raw.o', output / 'reuse.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'reuse']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'fresh-work image text differs')
    report = {'source_sha256': hashlib.sha256(source).hexdigest(),
              'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(output.iterdir()) if p.is_file()},
              'stack_reclamation': False, 'fresh_guest_boots': 0}
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), indent=2))
