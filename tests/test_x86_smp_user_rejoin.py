#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resume kernel tasks in the released pool after both APs have finished CPL3 work."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import x86_smp_user_release_campaign as campaign
import test_x86_smp_user_release as release
import test_x86_smp_user_handoff as handoff
from test_x86_smp_stack_pool import digest, require, run, text_bytes

SOURCE = HERE.parent/'src/x86_smp_user_rejoin_v1.inc.hepta'
PROGRAM = '255616a4f560cac5ef7571edd2e68e105c286785ecedf14a080b3eda10caa002'
OBJECT = 'fab06fc78ac56238b4cb45dbccc00fff4b8f7912bb54c6d03c8bcf8ba79b6711'
IMAGE = '4cc61f7245f4df91d9751bd13ce1c4d924dd3d1aac9586d17f298b1783ae7eae'
START = release.START+release.EXTRA
EXTRA = 768+65536


def assembly(original):
    wait = b'''observer:
    call synchronize
    jmp user_park
'''
    out = handoff.once(original, wait, b'''observer:
    call synchronize
    mov $3,%ebx
    mov $2,%ebp
    jmp post_peer
''')
    trigger = b'    xchg %rax,56(%r13)\n    jmp user_park\n'
    observer = rb'''    xchg %rax,56(%r13)
.macro resume_task generation,shift,target
    mov %ebx,%edi
    lea -8+\shift(%rsp),%rsi
    mov $\generation,%edx
    lea post_task+\target(%rip),%rcx
    call reserve_after_user
.endm
.macro pool_op op,age
    mov $pool,%edi
    mov $135168,%esi
    mov %ebx,%edx
    mov (%r13),%rcx
    mov %rcx,%r8
    sub $\age,%r8
    lea -8(%rsp),%r9
    call \op
.endm
.macro post_wait ptr
    mov $1000000000,%ecx
1:  pause
    cmpq $1,\ptr
    je 2f
    loop 1b
    jmp failed
2:
.endm
    mov %ebx,%r13d
    shl $8,%r13d
    add $post,%r13
    post_wait post(%rip)
    resume_task 18,0,0
    exit_rejected 88
    resume_task 19,8,0
    exit_rejected 96
    resume_task 19,0,1
    exit_rejected 104
    resume_task 19,0,0
    test %rax,%rax
    jz failed
    mov %rax,(%r13)
    resume_task 19,0,0
    exit_rejected 112
    pool_op dispatch,0x1000000
    exit_rejected 120
    pool_op dispatch,0
    test %rax,%rax
    jz failed
    mov %rax,8(%r13)
    pool_op dispatch,0
    exit_rejected 128
    mov %rsp,136(%r13)
    lea 16(%r13),%rdi
    mov 8(%r13),%rsi
    call hia_context_switch
post_back:
    mov %rsp,144(%r13)
    mov 24(%r13),%rsi
    lea 152(%r13),%rdi
    mov $7,%ecx
    rep movsq
    pool_op retire,0x1000000
    exit_rejected 208
    pool_op retire,0
    cmp (%r13),%rax
    jne failed
    mov %rax,48(%r13)
    pool_op dispatch,0
    exit_rejected 216
    mov $1,%eax
    xchg %rax,56(%r13)
    jmp user_park
post_peer:
    mov %ebp,%r13d
    shl $8,%r13d
    add $post,%r13
    post_wait 56(%r13)
    pool_op release_slot,0
    exit_rejected 224
    pool_op peer_done,0
    cmp (%r13),%rax
    jne failed
    mov %rax,64(%r13)
    pool_op release_slot,0x1000000
    exit_rejected 232
    pool_op release_slot,0
    mov %rax,72(%r13)
    pool_op release_slot,0
    exit_rejected 240
    mov $1,%eax
    xchg %rax,80(%r13)
    test %ebx,%ebx
    jz post_report
    jmp user_park
.section .return_task,"ax"
post_task:
    mov %rsp,%r15
    sub $8,%rsp
    mov $1,%eax
    cpuid
    shr $24,%ebx
    mov %ebx,%r13d
    shl $8,%r13d
    add $post,%r13
    mov %r15,32(%r13)
    mov %ebx,%edi
    mov (%r13),%rsi
    sub $0x1000000,%rsi
    mov %r15,%rdx
    call sum_user_state
    exit_rejected 248
    mov %ebx,%edi
    mov (%r13),%rsi
    mov %r15,%rdx
    call sum_user_state
    mov %rax,40(%r13)
    lea 24(%r13),%rdi
    mov 16(%r13),%rsi
    call hia_context_switch
post_stop:
    jmp failed
.section .ap_start,"ax"
'''
    out = handoff.once(out, trigger, observer)
    after = b'    kept ap2\n'
    out = handoff.once(out, after, after+b'''    mov $1,%eax
    xchg %rax,post(%rip)
    xor %ebx,%ebx
    mov $1,%ebp
    jmp post_peer
post_report:
    post_wait post+592(%rip)
    mov $0xe9,%edx
    emit post,768
    emit pool+0x9000,65536
''')
    end = b'permits: .skip 192\n'
    return handoff.once(out, end, end+b'post: .skip 768\n')


def rejoin_stack(obj):
    """Check the native HIA call chain for reservation and post-user work."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f20|f21)>:', body, re.M)}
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
    require(len(stack) == 25 and body.count('cr3') == 1 and body.count('rdmsr') == 0 and
            'wrmsr' not in body and 'iret' not in body, 'rejoin function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    reserve = depth(addresses['f20'])
    job = max(depth(addresses['f21']), 56)+16
    require(reserve < 65536 and job < 16384-128, 'rejoin stack bound')
    return dict(reserve=reserve, controller_slack=65536-reserve, job=job, task_slack=16384-job)


def build(work, compiler, sources):
    layout, symbols, sites, metadata = release.build(work, compiler, sources[:-2])
    pool, work_item = sources[-2:]
    program = handoff.once(pool, b'exports(f0,f1,f2,f3,f4,f5)', b'exports(f20,f21)')+work_item
    require(digest(program) == PROGRAM, 'rejoin source')
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'rejoin compiler drift')
    require(digest(raw) == OBJECT, 'rejoin object')
    (work/'join.raw.o').write_bytes(raw)
    source = work/'join.o'
    run('objcopy', '--redefine-sym', 'f20=reserve_after_user',
        '--redefine-sym', 'f21=sum_user_state', work/'join.raw.o', source)
    require(text_bytes(source) == text_bytes(work/'join.raw.o'), 'rejoin symbol labeling')
    bounds = rejoin_stack(work/'join.raw.o')
    run('objcopy', '--rename-section', '.text=.join', source, work/'join_code.o')
    start = assembly((work/'release.S').read_bytes())
    link = (b'    .return_task 0x1a1000 : { *(.return_task) } :text\n'
            b'    .join 0x1a2000 : { *(.join) } :text\n')
    marker = b'    . = 0x400000;'
    script = handoff.once((work/'release.ld').read_bytes(), marker, link+marker)
    (work/'rejoin.S').write_bytes(start)
    (work/'rejoin.ld').write_bytes(script)
    exe = work/'rejoin.elf'
    run('as', '--64', '--defsym', 'variant=0', 'rejoin.S', '-o', 'rejoin.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'rejoin.ld', 'rejoin.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'ap1body.o', 'ap2body.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved rejoin')
    run('objcopy', '-O', 'elf32-i386', exe, work/'rejoin')
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    section = handoff.section
    for name in ('.text', '.rodata', '.ap1body', '.ap2body', '.ap_irq', '.ap_entry', '.user', '.ap_link', '.roots', '.leave', '.wipe'):
        require(section(exe, name) == section(work/'release', name) == section(work/'rejoin', name),
                'unchanged section '+name)
    require(section(exe, '.join') == section(work/'rejoin', '.join') == text_bytes(source),
            'native rejoin code')
    require(section(exe, '.ap_start') == section(work/'rejoin', '.ap_start'), 'fixture relocation')
    require(all(addresses[k] == v for k, v in metadata['binding'].items()), 'binding drift')
    require(section(exe, '.return_task') == section(work/'rejoin', '.return_task'), 'worker load')
    require(addresses['post_task'] == 0x1a1000 and addresses['post'] == 0x559280, 'resume binding')
    require(addresses['permits'] == 0x5591c0 and addresses['evidence'] == 0x559040, 'observer layout')
    require(addresses['post_stop'] == 0x1a106a and digest((work/'rejoin').read_bytes()) == IMAGE,
            'post-user task or image')
    return layout, symbols, sites, dict(rejoin_stack=bounds, **metadata)


NAME = 'rejoin'
SCOPE = 'HIA kernel pool reuse and peer reclamation after user retirement'
BASELINE = release.IMAGE


def inputs(root, switch, clock, gate, entry):
    return release.inputs(root, switch, clock, gate, entry)+[
        SOURCE.with_name('x86_stack_pool_v1.hepta'), SOURCE]


def rejoin_capture(raw):
    mask = (1 << 64)-1
    report = [1]+[0]*31
    pages = bytearray()
    for cpu in (1, 2):
        task = cpu+1
        lease = 0x14000000 | task << 16 | task << 8
        page = 0x488000+cpu*32768
        stack = page+24576
        controller = 0x456000+cpu*65536
        user = struct.unpack_from('<512Q', raw, release.retired.offset(cpu))
        total = (sum(user)+lease) & mask
        report.extend([lease, stack-64, controller-56, stack-72, stack-8, total,
                       lease, 1, lease, page+8192, 1]+[mask]*6+[controller, controller,
                       stack-8, 0, 0x559280+cpu*256, 0, cpu, 0, 0x1a106a]+[mask]*6)
        # Compare every byte of the post-user slots with the verified
        # pre-user snapshot after dispatch and both generation changes.
        at = 154432+(cpu-1)*32768
        slot = bytearray(raw[at:at+32768])
        for offset in (0, 56+task*8):
            require(struct.unpack_from('<Q', slot, offset)[0] == 0x13000080 | task << 8,
                    'slot predecessor')
            struct.pack_into('<Q', slot, offset, 0x14000080 | task << 8)
        # The roster can leave this CPU's peak at zero for this slot.
        # Dispatch samples the pristine frame exactly once, before the
        # yield saves the deeper frame. The peer retains the peak.
        peak = 576+2048+8*cpu
        previous, = struct.unpack_from('<Q', slot, peak)
        struct.pack_into('<Q', slot, peak, max(previous, 64))
        pages.extend(slot)
    return struct.pack('<96Q', *report)+bytes(pages)


def check(raw, negative):
    before = release.check(raw[:START], negative)
    actual = raw[START:]
    expected = rejoin_capture(raw[:START])
    require(actual == expected, 'post-user kernel work or recycled stack')
    count = release.scrub_controls(actual, expected) if negative else 0
    return dict(rejoin_mutations_refused=count, resumed_kernel_jobs=2,
                extra_kernel_switches=4, reused_slots=2, refused_rejoin_operations=24,
                **before)


if __name__ == '__main__':
    campaign.main(sys.modules[__name__])
