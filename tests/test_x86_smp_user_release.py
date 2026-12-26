#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Scrub retired AP user mappings and leaves after both kernel returns."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import x86_smp_user_release_campaign as campaign
import test_x86_smp_user_exit as retired
import test_x86_smp_user_roots as roots
import test_x86_smp_user_handoff as handoff
from test_x86_smp_stack_pool import alias, digest, require, run, text_bytes

SOURCE = HERE.parent/'src/x86_smp_user_release_v1.hepta'
PROGRAM = 'acb8fd2bc4258b18c99df9e52a2c8a77e87747342093e313bbf28f2a3b3e35c9'
OBJECT = '4b8091e54821e829b0473cdb7ac94562ec43cd1ae9f7c80c9a753e55ea16a415'
IMAGE = '552daade461b1b4e4026d7ee47a2a7f7589cdddaa002968e66eb9c5fd1b67a31'
START = retired.START+retired.EXTRA
PAGES = 24
EXTRA = 192+PAGES*4096+2*(4096+16+160+24)


def assembly(original):
    # The CPU returning to its controller stack must not release pages
    # before both terminal reports are visible and the BSP has read them.
    before = b'''    lea user_results+32(%rip),%rdi
    mov $1,%eax
    xchg %rax,(%rdi,%rbx,8)
    jmp user_park
'''
    after = rb'''.macro try_scrub extent,foreign,shift,epoch
    mov %r12,%rdi
    mov $\extent,%esi
    mov %ebx,%edx
.if \foreign
    xor $3,%edx
.endif
    lea -8+\shift(%rsp),%rcx
    mov $\epoch,%r8d
    call scrub_user_pages
.endm
    mov %ebx,%r13d
    shl $6,%r13d
    add $permits,%r13
    try_scrub 131072,0,0,34
    exit_rejected 0
    lea user_results+32(%rip),%rdi
    mov $1,%eax
    xchg %rax,(%rdi,%rbx,8)
    mov $100000000,%ecx
1:  pause
    cmpq $34,permits(%rip)
    je 2f
    loop 1b
    jmp failed
2:  try_scrub 131072,0,0,33
    exit_rejected 8
    try_scrub 131072,1,0,34
    exit_rejected 16
    try_scrub 131072,0,8,34
    exit_rejected 24
    try_scrub 131071,0,0,34
    exit_rejected 32
    try_scrub 131072,0,0,34
    cmp $49152,%rax
    jne failed
    mov %rax,40(%r13)
    try_scrub 131072,0,0,34
    exit_rejected 48
    mov $1,%eax
    xchg %rax,56(%r13)
    jmp user_park
'''
    out = handoff.once(original, before, after)
    after_report = b'    emit return_log,256\n'
    report = rb'''.macro grant epoch,shift
    mov $\epoch,%edi
    lea -8+\shift(%rsp),%rsi
    call permit_scrub
.endm
.macro kept ptr
    emit \ptr,4096
    emit \ptr+0x3ff8,8
    emit \ptr+0x14000,8
    emit \ptr+0x13f60,160
    emit \ptr+0x14104,8
    emit \ptr+0x14272,8
    emit \ptr+0x14282,8
.endm
    mov $permits,%r13d
    grant 33,0
    exit_rejected 24
    grant 34,8
    exit_rejected 32
    grant 34,0
    cmp $1,%rax
    jne failed
    mov %rax,40(%r13)
    grant 34,0
    exit_rejected 48
    mov $100000000,%ecx
1:  pause
    cmpq $1,120(%r13)
    jne 2f
    cmpq $1,184(%r13)
    je 3f
2:  loop 1b
    jmp failed
3:  mov $0xe9,%edx
    emit permits,192
    emit ap1+0x1000,8192
    emit ap1+0x15000,40960
    emit ap2+0x1000,8192
    emit ap2+0x15000,40960
    kept ap1
    kept ap2
'''
    out = handoff.once(out, after_report, after_report+report)
    start = b'return_log: .skip 256\n'
    return handoff.once(out, start, start+b'permits: .skip 192\n')


def release_stack(obj):
    """Check the native HIA call chain at release and acknowledgement."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f0|f1)>:', body, re.M)}
    stack, children = {}, {}
    for i, (offset, op) in enumerate(code):
        if op == 'push rbp':
            require(code[i+1][1] == 'mov rbp,rsp' and code[i+2][1].startswith('sub rsp,0x'),
                    'native frame shape')
            fn = offset
            stack[fn] = int(code[i+2][1].split(',')[1], 16)+16
            children[fn] = []
        if op.startswith('call '):
            children[fn].append(int(op.split()[1], 16))
    require(len(stack) == 7 and body.count('cr3') == 1 and body.count('rdmsr') == 1 and
            'wrmsr' not in body and 'iret' not in body, 'release function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    bound = max(depth(addresses['f0']), depth(addresses['f1']))
    require(bound < 65536, 'release stack bound')
    return dict(peak=bound, slack=65536-bound)


def build(work, compiler, sources):
    layout, symbols, sites, metadata = retired.build(work, compiler, sources[:-1])
    program = sources[-1]
    require(digest(program) == PROGRAM, 'scrub source')
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'scrub compiler drift')
    source = alias(work, 'wipe', raw, OBJECT, ('scrub_user_pages', 'permit_scrub'))
    bounds = release_stack(work/'wipe.raw.o')
    run('objcopy', '--rename-section', '.text=.wipe', source, work/'wipe_code.o')
    start = assembly((work/'exit.S').read_bytes())
    link = b'    .wipe 0x19f000 : { *(.wipe) } :text\n'
    marker = b'    . = 0x400000;'
    script = handoff.once((work/'exit.ld').read_bytes(), marker, link+marker)
    (work/'release.S').write_bytes(start)
    (work/'release.ld').write_bytes(script)
    exe = work/'release.elf'
    run('as', '--64', '--defsym', 'variant=0', 'release.S', '-o', 'release.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'release.ld', 'release.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'ap1body.o', 'ap2body.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved release')
    run('objcopy', '-O', 'elf32-i386', exe, work/'release')
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    section = handoff.section
    for name in ('.text', '.rodata', '.ap1body', '.ap2body', '.ap_irq', '.ap_entry', '.user', '.ap_link', '.roots', '.leave'):
        require(section(exe, name) == section(work/'exit', name) == section(work/'release', name),
                'unchanged section '+name)
    require(section(exe, '.wipe') == section(work/'release', '.wipe') == text_bytes(source),
            'native release code')
    require(section(exe, '.ap_start') == section(work/'release', '.ap_start'), 'fixture relocation')
    require(all(addresses[k] == v for k, v in metadata['binding'].items()), 'binding drift')
    require(addresses['permits'] == 0x5591c0 and addresses['evidence'] == 0x559040, 'observer layout')
    require(digest((work/'release').read_bytes()) == IMAGE, 'release image')
    return layout, symbols, sites, dict(release_stack=bounds, **metadata)


NAME = 'release'
SCOPE = 'Post-acknowledgement HIA user page-table and leaf scrubbing on two APs'
BASELINE = retired.IMAGE


def inputs(root, switch, clock, gate, entry):
    return handoff.inputs(root, switch, clock, gate, entry)+[
        roots.SOURCE, root/'src/x86_ready_set_v1.hepta', retired.terminal.SOURCE, SOURCE]


def release_capture(raw):
    refused = (1 << 64)-1
    bsp = [34, 34, 34, refused, refused, 1, refused, 0]
    worker = [refused]*5+[49152, refused, 1]
    result = bytearray(struct.pack('<24Q', *bsp, *worker, *worker))
    result.extend(bytes(PAGES*4096))
    for cpu in (1, 2):
        at = retired.offset(cpu)
        for start, count in ((0, 512), (524, 22), (567, 3)):
            result.extend(raw[at+start*8:at+(start+count)*8])
    require(len(result) == EXTRA, 'scrub evidence layout')
    return bytes(result)


def compare_scrub(raw, expected):
    require(raw == expected, 'unexpected release result, retained metadata or page contents')


def scrub_controls(raw, expected):
    changed = bytearray(raw)
    count = 0
    for i in range(0, len(raw), 8):
        changed[i] ^= 1
        try:
            compare_scrub(changed, expected)
        except ValueError:
            count += 1
        else:
            raise ValueError('modified scrub report accepted')
        changed[i] ^= 1
    return count


def check(raw, negative):
    expect = release_capture(raw[:START])
    compare_scrub(raw[START:], expect)
    count = scrub_controls(raw[START:], expect) if negative else 0
    return dict(scrub_mutations_refused=count, scrubbed_pages=PAGES, scrubbed_bytes=PAGES*4096,
                refused_scrubs=12, refused_permits=3, successful_scrubs=2)


if __name__ == '__main__':
    campaign.main(sys.modules[__name__])
