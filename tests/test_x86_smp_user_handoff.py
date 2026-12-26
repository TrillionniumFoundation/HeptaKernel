#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run kernel task rosters and two preemptive AP user schedulers in the same guest."""
import argparse
import json
import lzma
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import test_x86_smp_pool_reserve_roster as kernel
import test_x86_smp_user_lapic as user
import compose_x86_smp_user_handoff as bridge
from test_x86_smp_stack_pool import (
    QEMU, alias, digest, require, run, selector, text_bytes,
)

HANDOFF = '3cc47405143d570ecb171a3b6b4786a39a2a24c8fee1c2ebab08d92195a8e5ba'
OBJECT = 'b105212dc4ce0a0b39f8ff0a3bcc5754efeee929fb1746d00512521eca57566e'
CALLBACK = {1: 0x186a89, 2: 0x18ca89}
IMAGE = '55de3f11699b860c2b1a7930eafcb5b60717335abe6cc9da61afacf6d0664f0e'
PROGRAMS = {
    1: '205d0fe2113cfd324ed6640a57502e608a8951835bab0a75f724e0087776f972',
    2: 'cdd3ca3b6ca7314382ec3b7c262eba29b93eb81a7ab179b8566e0e3bda0817ef',
}
OBJECTS = {
    1: '5d0d86009a0e7b7283949da4fd51249313b1c0f054df2ec41d3697e79eedb3c0',
    2: 'fe39a2a9500a903abdbe406a2b8e1a5c4287b0a8755900e269528767bf6c35d0',
}
KERNEL_SIZE = kernel.SIZE
USER_SIZE = 46048


def inputs(root, switch, clock, gate, entry):
    kernel_files = kernel.guest.inputs(switch, clock, root/'src')+[
        kernel.sender.SOURCE, kernel.timed.SOURCE, kernel.timed.STIMULUS,
        kernel.choice.SOURCE, kernel.pickup.CHOICE, kernel.roster.SOURCE]
    return kernel_files+user.inputs(root, gate, entry)+[bridge.SOURCE]


def handoff_stack(obj):
    """Bound the two post-retirement entry points, including their direct callees."""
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
    require(len(stack) == 7 and body.count('cr3') == 1 and body.count('rdmsr') == 2 and
            body.count('wrmsr') == 1 and 'iret' not in body, 'handoff function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    bound = max(depth(addresses[label]) for label in ('f0', 'f1'))
    require(bound < 65536, 'handoff stack bound')
    return dict(peak=bound, slack=65536-bound)


def section(obj, name):
    target = obj.with_name(obj.name+name+'.bytes')
    run('objcopy', '-O', 'binary', '-j', name, obj, target)
    result = target.read_bytes()
    require(result, 'empty section '+name)
    return result


def once(base, before, after):
    require(base.count(before) == 1, 'unrecognized fixture site '+repr(before[:48]))
    return base.replace(before, after)


def layout(script):
    code = b'''    .ap_start 0x180000 : { *(.ap_start) } :text
    .ap1body 0x182000 : { *(.ap1body) } :text
    .ap2body 0x188000 : { *(.ap2body) } :text
    .ap_irq 0x18e000 : { *(.ap_irq) } :text
    .ap_entry 0x18f000 : { *(.ap_entry) } :text
    .user 0x190000 : { *(.user) } :text
    .ap_link 0x192000 : { *(.ap_link) } :text
'''
    data = b'''    ASSERT(. <= 0x500000, "kernel and user supervisor areas overlap")
    .regions 0x500000 (NOLOAD) : { *(.regions) } :data
    .handoff 0x550000 (NOLOAD) : { *(.handoff) } :data
'''
    marker = b'    . = 0x400000;'
    return once(once(script, marker, code+marker), b'    ASSERT(. <= 0x600000',
                data+b'    ASSERT(. <= 0x600000')


def assembly(kernel_start, bootstrap, loop, continuation):
    # Keep the kernel task code and observer locations unchanged. The
    # old completion branch and idle loop occupy eight bytes in total.
    first = once(kernel_start, b'''    test %ebp,%ebp
    jz collect
park:
    cli
    hlt
    jmp park
''', b'''    jmp boot_users
park:
    hlt
    jmp park
''')
    user.fixture(bootstrap, loop, continuation)
    constants = loop[loop.index(b'.set USER_BASE'):loop.index(b'.section .multiboot')]
    code = loop[loop.index(b'.section .user'):loop.index(b'.section .bss')]
    start = rb'''
.section .ap_start,"ax"
.code64
.macro transition generation,extent,shift
    mov $user_shared,%edi
    mov $\extent,%esi
    mov %ebp,%edx
    lea -8+\shift(%rsp),%rcx
    mov $\generation,%r8d
    call check_handoff
.endm
boot_users:
    transition 19,36863,0
    test %rax,%rax
    jnz failed
    transition 19,36864,8
    test %rax,%rax
    jnz failed
    transition 18,36864,0
    test %rax,%rax
    jnz failed
    transition 19,36864,0
'''
    rest = continuation[continuation.index(b'    lea results(%rip),%rdi'):continuation.index(b'.balign 8\ngdt:')]
    for old, new in ((b'arena', b'user_shared'), (b'results', b'user_results'),
                     (b'park', b'user_park'), (b'report', b'collect_users'),
                     (b'call rendezvous', b'call user_rendezvous')):
        rest = rest.replace(old, new)
    rest = once(rest, b'    emit user_shared,36864', b'    emit arena,capture_bytes\n    emit user_shared,36864')
    tables = continuation[continuation.index(b'.balign 8\nstartups:'):continuation.index(b'.section .fixed')]
    data = b'''.section .handoff,"aw",@nobits
user_shared: .skip 36864
user_results: .skip 64
'''
    regions = continuation[continuation.index(b'.section .regions'):]
    return constants+first+start+rest+tables+data+regions+code


def user_objects(work, compiler, sources):
    gate, entry, ready, base, _, shared, loop, bootstrap, sync, timer, tail, _ = sources[-13:-1]

    def rename(source, name):
        target = work/(name+'.o')
        run('objcopy', '--rename-section', '.text=.'+name, source, target)
        require(text_bytes(source) == section(target, '.'+name), 'AP code relabel')
        return target

    def compile_hia(source):
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift')
        return raw

    handoff = bridge.compose(sources[-1], sync, shared)
    require(digest(handoff) == HANDOFF, 'handoff program')
    obj = alias(work, 'transition', compile_hia(handoff), OBJECT, ('user_rendezvous', 'check_handoff'))
    link = rename(obj, 'ap_link')
    irq = rename(alias(work, 'user_irq', gate, user.GATE, ('native_irq_user',)), 'ap_irq')
    enter = rename(alias(work, 'user_entry', entry, user.ENTRY, ('native_enter_user',)), 'ap_entry')
    bodies = []
    provenance = []
    for cpu in (1, 2):
        source = user.lapic.compose(cpu, ready, base, timer, CALLBACK[cpu])
        raw = compile_hia(source)
        require(digest(source) == PROGRAMS[cpu] and digest(raw) == OBJECTS[cpu], 'AP composition')
        local = work/f'controller{cpu}.o'
        local.write_bytes(raw)
        bound = user.stack_bound(local)
        provenance.append(dict(cpu=cpu, program=digest(source), object_sha256=digest(raw), **bound))
        labeled = work/f'labeled{cpu}.o'
        run('objcopy', f'--prefix-symbols=ap{cpu}_', local, labeled)
        require(text_bytes(local) == text_bytes(labeled), 'AP labels')
        bodies.append(rename(labeled, f'ap{cpu}body'))
    start = assembly((work/'start.S').read_bytes(), bootstrap, loop, tail)
    script = layout((work/'start.ld').read_bytes())
    (work/'combined.S').write_bytes(start)
    (work/'combined.ld').write_bytes(script)
    return [*bodies, irq, enter, link], provenance


def build(work, compiler, sources):
    _, layout, _, symbols, sites = kernel.build(work, compiler, sources[:-13])
    objects, provenance = user_objects(work, compiler, sources)
    exe = work/'joined.elf'
    run('as', '--64', '--defsym', 'variant=0', 'combined.S', '-o', 'combined.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'combined.ld', 'combined.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', *objects, '-o', exe, cwd=work)
    run('objcopy', '-O', 'elf32-i386', exe, work/'joined')
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    require(not run('nm', '-u', exe), 'unresolved symbols')
    fixed = dict(user_page=0x190000, ram=0x444000, devices=0x445000, pool=0x487000,
                 user_shared=0x550000, boot_users=0x180000, capture_bytes=KERNEL_SIZE,
                 results=0x409000, pml4=0x442000, controllers_low=0x446000, arena=0x400000)
    for cpu in (1, 2):
        fixed[f'ap{cpu}_f10'] = CALLBACK[cpu]
        fixed[f'ap{cpu}'] = user.lapic.BASE+(cpu-1)*user.lapic.STRIDE
    require(all(addresses[k] == v for k, v in fixed.items()), 'CPU binding or memory layout')
    before = text_bytes(work/'peer.elf')
    after = text_bytes(exe)
    # One five-byte JMP, one idle backedge and two branches to the idle
    # path. Keep every worker instruction, handler and switch PC identical.
    diffs = [(i, x, y) for i, (x, y) in enumerate(zip(before, after, strict=True)) if x != y]
    require(diffs == [(232, 0x28, 0x29), (269, 0x85, 0xe9), (270, 0xed, 0xde), (271, 0x74, 0xfe),
                      (272, 4, 7), (273, 0xfa, 0), (276, 0xfc, 0xfd), (348, 0xb4, 0xb5)],
            'kernel code drift')
    for obj in objects:
        name = '.'+obj.stem
        require(section(obj, name) == section(exe, name), 'native bytes '+name)
    for name in ('.text', '.rodata', '.ap_start', '.ap1body', '.ap2body',
                 '.ap_irq', '.ap_entry', '.user', '.ap_link'):
        require(section(exe, name) == section(work/'joined', name), 'loader drift '+name)
    require(digest((work/'joined').read_bytes()) == IMAGE, 'guest identity')
    info = dict(ap_controllers=provenance, handoff_stack=handoff_stack(work/'transition.raw.o'),
                kernel_layout=layout, kernel_irq_layout=symbols, binding=fixed)
    return layout, symbols, sites, info



def separate(log):
    marker = re.search(rb'Servicing hardware INT=0x3[12]\n *(\d+): v=3[12] e=0000 i=0 cpl=3 ', log)
    require(marker, 'missing AP user delivery')
    prefix, userlog = log[:marker.start()], log[marker.start():]
    count = prefix.count(b'v=')
    require(count == 115 and int(marker[1]) == count, 'kernel/user trace boundary')
    current = count

    def rebase(event):
        nonlocal current
        require(int(event[1]) == current, 'global event numbering')
        current += 1
        return str(current-count-1).encode().rjust(6)+b': v='

    userlog = re.sub(rb'^ *(\d+): v=', rebase, userlog, flags=re.M)
    require(current == count+130, 'combined event count')
    return prefix, userlog


def expected_user(trace):
    expected, stats = user.model(trace, True)
    raw = bytearray(expected)
    for cpu in (1, 2):
        base = user.HEADER_WORDS+(cpu-1)*user.AP_WORDS
        struct.pack_into('<Q', raw, 8*(base+258), CALLBACK[cpu])
        for start in (547, 557):
            for offset, value in ((1, 0x444023), (4, 0x445023), (6, 0x190025)):
                struct.pack_into('<Q', raw, 8*(base+start+offset), value)
    return bytes(raw), stats


def validate(raw, log, layout, symbols, sites, negative):
    prefix, trace = separate(log)
    tasks, altered = kernel.validate(raw[:KERNEL_SIZE], prefix, layout, symbols, sites, negative)
    expected, stats = expected_user(trace)
    user.compare(raw[KERNEL_SIZE:], expected)
    words = traces = 0
    if negative:
        words, traces = user.controls(raw[KERNEL_SIZE:], trace, expected, True)
        # The AP checker rebases the counters. Prove that the original
        # combined sequence remains mandatory across that boundary.
        corrupt = [
            log.replace(b'115: v=', b'114: v=', 1),
            log.replace(b'116: v=', b'117: v=', 1),
            log.replace(b'244: v=', b'245: v=', 1),
            log.replace(b'114: v=', b'114: ?=', 1),
            log[:len(prefix)]+b'v='+log[len(prefix):],
        ]
        for changed in corrupt:
            require(changed != log, 'trace mutation absent')
            try:
                separate(changed)
            except ValueError:
                traces += 1
            else:
                raise ValueError('modified kernel/user boundary accepted')
    return tasks, stats, altered, words, traces


def campaign(compiler, qemu, switch, clock, gate, entry, root, output, repeats, replay, pack):
    require(1 <= repeats <= 32 and (replay or not pack), 'repeats or --pack without --replay')
    require(digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'compiler or QEMU wrapper')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = inputs(root, switch, clock, gate, entry)
    sources = [p.read_bytes() for p in paths]
    inventory = {'summary.json'}
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    cases = [(board, i) for board in ('pc', 'q35') for i in range(repeats)]
    size = KERNEL_SIZE+USER_SIZE
    if packed:
        require(not pack and not archive.is_symlink(), 'archive path')
        limit = len(cases)*(size+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=limit+1)
        require(len(data) <= limit and decoder.eof and not decoder.unused_data, 'archive bounds')
        inventory.add(archive.name)
    combined = bytearray()
    rows = []
    cursor = words = logs = changed_kernel = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        layout, symbols, sites, meta = build(work, compiler, sources)
        for board, i in cases:
            path = output/f'joined-{board}-{i:02}.bin'
            logfile = path.with_suffix('.bin.interrupts')
            if not replay:
                user.boot(qemu, work/'joined', board, path)
            if packed:
                require(cursor+4 <= len(data), 'record absent')
                length, = struct.unpack_from('<I', data, cursor)
                begin = cursor+4
                cursor = begin+size+length
                require(length <= 1 << 20 and cursor <= len(data), 'trace length')
                raw, log = data[begin:begin+size], data[begin+size:cursor]
            else:
                for item in (path, logfile):
                    require(item.is_file() and not item.is_symlink(), 'missing observation')
                    inventory.add(item.name)
                raw, log = path.read_bytes(), logfile.read_bytes()
                require(len(log) <= 1 << 20 and len(raw) == size, 'capture bounds')
            tasks, apps, altered, changed, traces = validate(raw, log, layout, symbols, sites, i == 0)
            if pack:
                combined.extend(struct.pack('<I', len(log))+raw+log)
            changed_kernel += altered
            words += changed
            logs += traces
            rows.append(dict(board=board, file=path.name, sha256=digest(raw),
                             log_sha256=digest(log), kernel=tasks, user=apps))
        require(not packed or cursor == len(data), 'trailing capture bytes')
        require(digest((work/'joined').read_bytes()) == IMAGE, 'image drift')
    require(sources == [p.read_bytes() for p in paths] and digest(qemu.read_bytes()) == QEMU and
            digest(compiler.read_bytes()) == selector.COMPILER, 'inputs changed')
    names = ('switches', 'reservations', 'retirements', 'releases', 'local_timers', 'ipis',
             'roster_choices', 'completion_wins', 'timeout_wins', 'equal_tick_grants')
    counts = {name: sum(item['kernel'][name] for item in rows) for name in names}
    boots = len(cases)
    totals = dict(boots=boots, user_interrupts=128*boots, user_cr3_switches=128*boots,
                  user_exits=2*boots, handoffs=4*boots, rejected_handoffs=12*boots,
                  kernel_corruptions_refused=changed_kernel, altered_user_words_refused=words,
                  altered_logs_refused=logs, **counts)
    identities = [dict(name=p.name, sha256=digest(s)) for p, s in zip(paths, sources, strict=True)]
    summary = dict(schema='heptakernel.x86-smp-user-handoff.v1', full_linux_acceptance='HOLD',
                   scope='One four-CPU image, sequential kernel and user phases on PC and Q35',
                   handoff_program=HANDOFF, handoff_object=OBJECT, image_sha256=IMAGE,
                   kernel_baseline=kernel.IMAGE, user_gate=user.GATE, user_entry=user.ENTRY,
                   compiler_sha256=selector.COMPILER, qemu_sha256=QEMU,
                   capture_bytes=size, sources=identities, observations=rows, **meta, **totals)
    encoded = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    report = output/'summary.json'
    if replay:
        require(not report.is_symlink() and report.read_bytes() == encoded, 'summary drift')
    else:
        report.write_bytes(encoded)
    require({p.name for p in output.iterdir()} == inventory, 'observation inventory')
    if pack:
        pack.mkdir(parents=True, exist_ok=False)
        (pack/archive.name).write_bytes(lzma.compress(combined))
        (pack/report.name).write_bytes(encoded)
    print(json.dumps(dict(fresh_boots=0 if replay else len(cases), full_linux_acceptance='HOLD',
                          **totals), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'qemu', 'switch-object', 'clock-gate', 'gate', 'entry', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True), args.switch_object,
             args.clock_gate, args.gate, args.entry,
             args.root, args.output.resolve(), args.repeats, args.replay, args.pack)
