#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Construct and activate four HIA user address spaces after the kernel workload."""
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
import test_x86_smp_user_handoff as handoff
from test_x86_smp_stack_pool import QEMU, alias, digest, require, run, selector, text_bytes

SOURCE = HERE.parent/'src/x86_smp_user_roots_v1.hepta'
PROGRAM = '1fc005930328ce1a0500aa7ec09b557f8a787b12e6c009a030fad3e6743e0b4d'
OBJECT = 'cd629ed8fd283f941ffbdab4e3e0691ba01dc04a033c24c185c2f4c16a9da3a0'
IMAGE = '8c1159f684c6bd4b92ba11392995a30b3498a4b50e9b05ce1121a38757900fb7'
START = handoff.KERNEL_SIZE+handoff.USER_SIZE
EXTRA = 128+20*4096


def assembly(original):
    # The injected code is an observer. HIA owns all mappings and CR3 writes.
    begin = original.index(b'/* Within each AP region')
    end = original.index(b'    lea gdt_template(%rip),%rsi', begin)
    block = rb'''.macro create_tables size,other,offset
    mov %r12,%rdi
    mov $\size,%esi
    mov %ebp,%edx
.if \other
    xor $0x20000,%edi
    xor $3,%edx
.endif
    lea 0x1000(%rdi),%rcx
    lea \offset(%rdi),%r8
    call activate_tables
.endm
.macro rejected position
    test %rax,%rax
    jnz failed
    not %rax
    mov %rax,\position(%r13)
.endm
private_tables:
    mov %ebp,%r13d
    shl $6,%r13d
    add $(evidence-64),%r13
    create_tables 131071,0,0x2000
    rejected 0
    create_tables 131072,1,0x2000
    rejected 8
    create_tables 131072,0,0x1000
    rejected 16
    movq $0x123,0x1ff8(%r12)
    create_tables 131072,0,0x2000
    rejected 24
    cmpq $0x123,0x1ff8(%r12)
    jne failed
    movq $0,0x1ff8(%r12)
    movq $0x321,0x1fff8(%r12)
    create_tables 131072,0,0x2000
    rejected 32
    cmpq $0x321,0x1fff8(%r12)
    jne failed
    movq $0,0x1fff8(%r12)
    create_tables 131072,0,0x2000
    mov %rax,40(%r13)
    lea 0x1000(%r12),%rcx
    cmp %rcx,%rax
    jne failed
    create_tables 131072,0,0x2000
    rejected 48
    mov %cr3,%rax
    mov %rax,56(%r13)
'''
    out = original[:begin]+block+original[end:]
    capture = b'''    capture ap2
    emit evidence,128
    emit pml4,16384
    emit ap1+0x1000,8192
    emit ap1+0x15000,24576
    emit ap2+0x1000,8192
    emit ap2+0x15000,24576
'''
    out = handoff.once(out, b'    capture ap2\n', capture)
    out = handoff.once(out, b'user_results: .skip 64\n', b'user_results: .skip 64\nevidence: .skip 128\n')
    require(b'.macro root ' not in out and b',%cr3' not in out[out.index(b'.section .ap_start'):],
            'assembly page table activation retained')
    return out


def root_stack(obj):
    """Check the native HIA call chain at initial root construction."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f0)>:', body, re.M)}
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
    require(len(stack) == 6 and body.count('cr3') == 3 and body.count('rdmsr') == 1 and
            'wrmsr' not in body and 'iret' not in body, 'root function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    bound = depth(addresses['f0'])
    require(bound < 65536, 'root stack bound')
    return dict(peak=bound, slack=65536-bound)


def build(work, compiler, sources):
    layout, symbols, sites, metadata = handoff.build(work, compiler, sources[:-1])
    program = sources[-1]
    require(digest(program) == PROGRAM, 'page table source')
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'root compiler drift')
    source = alias(work, 'create', raw, OBJECT, ('activate_tables',))
    bounds = root_stack(work/'create.raw.o')
    run('objcopy', '--rename-section', '.text=.roots', source, work/'roots.o')
    start = assembly((work/'combined.S').read_bytes())
    link = b'    .roots 0x196000 : { *(.roots) } :text\n'
    marker = b'    . = 0x400000;'
    script = handoff.once((work/'combined.ld').read_bytes(), marker, link+marker)
    (work/'trees.S').write_bytes(start)
    (work/'trees.ld').write_bytes(script)
    exe = work/'trees.elf'
    run('as', '--64', '--defsym', 'variant=0', 'trees.S', '-o', 'trees.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'trees.ld', 'trees.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'ap1body.o', 'ap2body.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved trees')
    run('objcopy', '-O', 'elf32-i386', exe, work/'trees')
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    section = handoff.section
    for name in ('.text', '.rodata', '.ap1body', '.ap2body', '.ap_irq', '.ap_entry', '.user', '.ap_link'):
        require(section(exe, name) == section(work/'joined', name) == section(work/'trees', name),
                'unchanged section '+name)
    require(section(exe, '.roots') == section(work/'trees', '.roots') == text_bytes(source),
            'native page table code')
    require(section(exe, '.ap_start') == section(work/'trees', '.ap_start'), 'fixture relocation')
    require(all(addresses[k] == v for k, v in metadata['binding'].items()), 'binding drift')
    require(addresses['pdpt'] == 0x443000 and addresses['evidence'] == 0x559040, 'observer layout')
    require(digest((work/'trees').read_bytes()) == IMAGE, 'trees image')
    return layout, symbols, sites, dict(root_stack=bounds, **metadata)


def expected_tables():
    # Four supervisor pages followed by two roots, two PDPTs, two
    # directories and two PTE pages per AP. One page holds 512 qwords.
    words = [0]*(20*512)
    words[0] = 0x443023
    words[512], words[515] = 0x444023, 0x445023
    words[1024:1027] = [0xa3, 0x200083, 0x4000e3]
    words[1536+503] = 0xfee000fb
    denied = (1 << 64)-1
    evidence = []
    for index, base in enumerate((0x500000, 0x520000)):
        root = base+0x1000
        evidence.extend([denied]*5+[root, denied, root])
        for task in (0, 1):
            start = (4+8*index+task)*512
            offset = base+4096*task
            words[start] = offset+0x15027
            words[start+1024:start+1028] = [0x444023, offset+0x17027, 0, 0x445023]
            words[start+2048] = offset+0x19027
            data = (1 << 63) | (offset+0x1b067)
            stack = (1 << 63) | (offset+0x1d067)
            words[start+3072:start+3075] = [0x190025, data, stack]
    require(len(words) == 10240 and len(evidence) == 16, 'table model')
    return struct.pack('<10256Q', *evidence, *words)


def compare_tables(raw, expected):
    require(raw == expected, 'handoff verdict, supervisor or user page table')


def controls(raw, expected):
    mutable = bytearray(raw)
    count = 0

    def refuse(index, mask):
        prior, = struct.unpack_from('<Q', raw, index*8)
        struct.pack_into('<Q', mutable, index*8, prior ^ mask)
        try:
            compare_tables(mutable, expected)
        except ValueError:
            struct.pack_into('<Q', mutable, index*8, prior)
        else:
            raise ValueError('modified table accepted')

    for index in range(len(raw)//8):
        refuse(index, 1)
        count += 1
    # User-accessible supervisor pointers, writable text, executable
    # data and stacks, task aliases and extra present leaves.
    for index in (0, 512, 515, 1024, 1025, 1026, 2039):
        refuse(16+index, 4)
        count += 1
    for index in (0, 1):
        for task in (0, 1):
            root = 16+(4+8*index+task)*512
            pt = root+3072
            for field, change in ((root+1024, 4), (root+1027, 4), (pt, 2), (pt+1, 1 << 63),
                                  (pt+2, 1 << 63), (pt+1, 0x7000), (pt+2, 0x3000),
                                  (pt+2, 0x20000), (pt+3, 0x190005)):
                refuse(field, change)
                count += 1
    return count


def campaign(compiler, qemu, switch, clock, gate, entry, root, output, repeats, replay, pack):
    require(1 <= repeats <= 32 and (replay or not pack), 'repeats or --pack without --replay')
    require(digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'compiler or QEMU wrapper')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = handoff.inputs(root, switch, clock, gate, entry)+[SOURCE]
    sources = [p.read_bytes() for p in paths]
    inventory = {'summary.json'}
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    cases = [(board, i) for board in ('pc', 'q35') for i in range(repeats)]
    size = START+EXTRA
    expected = expected_tables()
    if packed:
        require(not pack and not archive.is_symlink(), 'archive path')
        limit = len(cases)*(size+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=limit+1)
        require(len(data) <= limit and decoder.eof and not decoder.unused_data, 'archive bounds')
        inventory.add(archive.name)
    combined = bytearray()
    rows = []
    cursor = words = logs = changed_kernel = changed_tables = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        layout, symbols, sites, meta = build(work, compiler, sources)
        for board, i in cases:
            path = output/f'trees-{board}-{i:02}.bin'
            logfile = path.with_suffix('.bin.interrupts')
            if not replay:
                handoff.user.boot(qemu, work/'trees', board, path)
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
            tasks, apps, altered, changed, traces = handoff.validate(
                raw[:START], log, layout, symbols, sites, i == 0)
            compare_tables(raw[START:], expected)
            if i == 0:
                changed_tables += controls(raw[START:], expected)
            if pack:
                combined.extend(struct.pack('<I', len(log))+raw+log)
            changed_kernel += altered
            words += changed
            logs += traces
            rows.append(dict(board=board, file=path.name, sha256=digest(raw),
                             log_sha256=digest(log), kernel=tasks, user=apps))
        require(not packed or cursor == len(data), 'trailing capture bytes')
        require(digest((work/'trees').read_bytes()) == IMAGE, 'image drift')
    require(sources == [p.read_bytes() for p in paths] and digest(qemu.read_bytes()) == QEMU and
            digest(compiler.read_bytes()) == selector.COMPILER, 'inputs changed')
    names = ('switches', 'reservations', 'retirements', 'releases', 'local_timers', 'ipis',
             'roster_choices', 'completion_wins', 'timeout_wins', 'equal_tick_grants')
    counts = {name: sum(item['kernel'][name] for item in rows) for name in names}
    boots = len(cases)
    totals = dict(boots=boots, address_spaces=4*boots, first_cr3_loads=2*boots,
                  activation_refusals=12*boots, changed_tables_refused=changed_tables,
                  user_interrupts=128*boots, user_cr3_switches=128*boots,
                  user_exits=2*boots, handoffs=4*boots, rejected_handoffs=12*boots,
                  kernel_corruptions_refused=changed_kernel, altered_user_words_refused=words,
                  altered_logs_refused=logs, **counts)
    identities = [dict(name=p.name, sha256=digest(s)) for p, s in zip(paths, sources, strict=True)]
    summary = dict(schema='heptakernel.x86-smp-user-roots.v1', full_linux_acceptance='HOLD',
                   scope='HIA user page tables and first CR3 activation on AP1 and AP2',
                   root_program=PROGRAM, root_object=OBJECT, image_sha256=IMAGE,
                   handoff_image=handoff.IMAGE, user_gate=handoff.user.GATE, user_entry=handoff.user.ENTRY,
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
