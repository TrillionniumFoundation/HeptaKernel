#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retire paired user jobs and return each AP to its original kernel root and stack."""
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
import test_x86_smp_user_roots as roots
import test_x86_smp_user_handoff as handoff
import compose_x86_smp_user_exit as terminal
from test_x86_smp_stack_pool import QEMU, digest, require, run, selector, text_bytes

PROGRAM = 'bcdce66829ebbcdff5792e0a8a39fbeace4eef034ed43b049418f0a815e87cd8'
OBJECT = '8ed061dcca7dfb5f5a6af4deafd932d5f32560f4c0da637d8572d47164b26e2d'
IMAGE = 'af2ea926948c3e202958a900f2038ea44c32f3f37f3b1de052e5cfec86ab767d'
START = roots.START+roots.EXTRA
EXTRA = 256


def assembly(original):
    before = b'    call native_enter_user\n'
    record = b'''    mov %ebp,%r13d
    shl $7,%r13d
    add $(return_log-128),%r13
    mov %rsp,16(%r13)
'''
    out = handoff.once(original, before, record+before)
    marker = b'    lea user_results+32(%rip),%rdi\n    mov $1,%eax\n'
    body = rb'''.macro invoke_exit length,other,shift,age
    mov %r12,%rdi
    mov $\length,%esi
    mov %ebx,%edx
.if \other
    xor $3,%edx
.endif
    lea \shift(%rsp),%rcx
    mov (%r13),%r8
    sub $\age,%r8
    call retire_user_pair
.endm
.macro exit_rejected slot
    test %rax,%rax
    jnz failed
    not %rax
    mov %rax,\slot(%r13)
.endm
    mov %ebx,%r13d
    shl $7,%r13d
    add $(return_log-128),%r13
    mov (%r12),%rax
    mov %rax,(%r13)
    mov 8(%r12),%rax
    mov %rax,8(%r13)
    mov %rsp,24(%r13)
    invoke_exit 131071,0,0,0
    exit_rejected 32
    invoke_exit 131072,1,0,0
    exit_rejected 40
    invoke_exit 131072,0,-8,0
    exit_rejected 48
    invoke_exit 131072,0,0,0x1000000
    exit_rejected 56
    invoke_exit 131072,0,0,0
    cmp 16(%r13),%rax
    jne failed
    mov %rax,64(%r13)
    mov (%r12),%rax
    mov %rax,72(%r13)
    mov 8(%r12),%rax
    mov %rax,80(%r13)
    mov %cr3,%rax
    mov %rax,88(%r13)
    mov $0xc0000102,%ecx
    rdmsr
    shl $32,%rdx
    or %rdx,%rax
    mov %rax,96(%r13)
    mov $0xc0000101,%ecx
    rdmsr
    shl $32,%rdx
    or %rdx,%rax
    mov %rax,104(%r13)
    invoke_exit 131072,0,0,0
    exit_rejected 112
    mov 64(%r13),%rsp
    mov %rsp,120(%r13)
'''
    out = handoff.once(out, marker, body+marker)
    final = b'    emit ap2+0x15000,24576\n'
    out = handoff.once(out, final, final+b'    emit return_log,256\n')
    evidence = b'evidence: .skip 128\n'
    return handoff.once(out, evidence, evidence+b'return_log: .skip 256\n')


def terminal_stack(obj):
    """Check the native HIA call chain at the terminal user trap."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f5)>:', body, re.M)}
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
    require(len(stack) == 10 and body.count('cr3') == 3 and body.count('rdmsr') == 3 and
            body.count('wrmsr') == 1 and 'iret' not in body, 'terminal function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    bound = depth(addresses['f5'])+160
    require(bound < 65536, 'terminal stack bound')
    return dict(peak=bound, slack=65536-bound)


def build(work, compiler, sources):
    layout, symbols, sites, metadata = roots.build(work, compiler, sources[:-2])
    program = terminal.compose(*sources[-2:])
    require(digest(program) == PROGRAM, 'exit program')
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'exit compiler drift')
    require(digest(raw) == OBJECT, 'exit native object')
    source = work/'leave.o'
    (work/'leave.raw.o').write_bytes(raw)
    run('objcopy', '--redefine-sym', 'f5=retire_user_pair', work/'leave.raw.o', source)
    defined = run('nm', '-g', '--defined-only', source).decode().splitlines()
    require([line.split()[-1] for line in defined] == ['retire_user_pair'] and
            text_bytes(source) == text_bytes(work/'leave.raw.o'), 'exit symbols')
    bounds = terminal_stack(work/'leave.raw.o')
    run('objcopy', '--rename-section', '.text=.leave', source, work/'leave_code.o')
    start = assembly((work/'trees.S').read_bytes())
    link = b'    .leave 0x19a000 : { *(.leave) } :text\n'
    marker = b'    . = 0x400000;'
    script = handoff.once((work/'trees.ld').read_bytes(), marker, link+marker)
    (work/'exit.S').write_bytes(start)
    (work/'exit.ld').write_bytes(script)
    exe = work/'exit.elf'
    run('as', '--64', '--defsym', 'variant=0', 'exit.S', '-o', 'exit.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'exit.ld', 'exit.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'ap1body.o', 'ap2body.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved exit')
    run('objcopy', '-O', 'elf32-i386', exe, work/'exit')
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    section = handoff.section
    for name in ('.text', '.rodata', '.ap1body', '.ap2body', '.ap_irq', '.ap_entry', '.user', '.ap_link', '.roots'):
        require(section(exe, name) == section(work/'trees', name) == section(work/'exit', name),
                'unchanged section '+name)
    require(section(exe, '.leave') == section(work/'exit', '.leave') == text_bytes(source),
            'native exit code')
    require(section(exe, '.ap_start') == section(work/'exit', '.ap_start'), 'fixture relocation')
    require(all(addresses[k] == v for k, v in metadata['binding'].items()), 'binding drift')
    require(addresses['return_log'] == 0x5590c0 and addresses['evidence'] == 0x559040, 'observer layout')
    require(digest((work/'exit').read_bytes()) == IMAGE, 'terminal image')
    return layout, symbols, sites, dict(terminal_stack=bounds, **metadata)


def offset(cpu):
    page = handoff.user.HEADER_WORDS+(cpu-1)*handoff.user.AP_WORDS
    return handoff.KERNEL_SIZE+8*page


def before_exit(raw):
    # Check both the original and final tickets, then supply the pre-exit
    # observation to the original, unmodified scheduler/IRQ validator.
    require(len(raw) == START+EXTRA, 'terminal capture size')
    body = bytearray(raw[:roots.START])
    rejected = (1 << 64)-1
    dead = [0x22000180, 0x22000280]
    for cpu in (1, 2):
        active = 0x22000100 | ((cpu+1) << 16)
        peer = 0x21000200
        stack = 0x456000+(cpu << 16)
        frame = 0x513f60+((cpu-1) << 17)
        record = [active, peer, stack, frame]+[rejected]*4+[stack]+dead+[0x442000, 0, 0, rejected, stack]
        at = START+(cpu-1)*128
        require(raw[at:at+128] == struct.pack('<16Q', *record), 'retirement proof')
        require(raw[offset(cpu):offset(cpu)+16] == struct.pack('<2Q', *dead), 'user task still live')
        body[offset(cpu):offset(cpu)+16] = raw[at:at+16]
    return bytes(body)


def exit_controls(raw):
    slots = list(range(START, len(raw), 8))
    for cpu in (1, 2):
        slots += [offset(cpu), offset(cpu)+8]
    for at in slots:
        mutable = bytearray(raw)
        mutable[at] ^= 1
        try:
            before_exit(mutable)
        except ValueError:
            continue
        raise ValueError('changed return observation accepted')
    return len(slots)


def campaign(compiler, qemu, switch, clock, gate, entry, root, output, repeats, replay, pack):
    require(1 <= repeats <= 32 and (replay or not pack), 'repeats or --pack without --replay')
    require(digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'compiler or QEMU wrapper')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = handoff.inputs(root, switch, clock, gate, entry)+[
        roots.SOURCE, root/'src/x86_ready_set_v1.hepta', terminal.SOURCE]
    sources = [p.read_bytes() for p in paths]
    inventory = {'summary.json'}
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    cases = [(board, i) for board in ('pc', 'q35') for i in range(repeats)]
    size = START+EXTRA
    expected = roots.expected_tables()
    if packed:
        require(not pack and not archive.is_symlink(), 'archive path')
        limit = len(cases)*(size+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=limit+1)
        require(len(data) <= limit and decoder.eof and not decoder.unused_data, 'archive bounds')
        inventory.add(archive.name)
    combined = bytearray()
    rows = []
    cursor = words = logs = changed_kernel = changed_tables = changed_exit = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        layout, symbols, sites, meta = build(work, compiler, sources)
        for board, i in cases:
            path = output/f'exit-{board}-{i:02}.bin'
            logfile = path.with_suffix('.bin.interrupts')
            if not replay:
                handoff.user.boot(qemu, work/'exit', board, path)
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
                before_exit(raw), log, layout, symbols, sites, i == 0)
            roots.compare_tables(raw[roots.START:START], expected)
            if i == 0:
                changed_tables += roots.controls(raw[roots.START:START], expected)
                changed_exit += exit_controls(raw)
            if pack:
                combined.extend(struct.pack('<I', len(log))+raw+log)
            changed_kernel += altered
            words += changed
            logs += traces
            rows.append(dict(board=board, file=path.name, sha256=digest(raw),
                             log_sha256=digest(log), kernel=tasks, user=apps))
        require(not packed or cursor == len(data), 'trailing capture bytes')
        require(digest((work/'exit').read_bytes()) == IMAGE, 'image drift')
    require(sources == [p.read_bytes() for p in paths] and digest(qemu.read_bytes()) == QEMU and
            digest(compiler.read_bytes()) == selector.COMPILER, 'inputs changed')
    names = ('switches', 'reservations', 'retirements', 'releases', 'local_timers', 'ipis',
             'roster_choices', 'completion_wins', 'timeout_wins', 'equal_tick_grants')
    counts = {name: sum(item['kernel'][name] for item in rows) for name in names}
    boots = len(cases)
    totals = dict(boots=boots, address_spaces=4*boots, first_cr3_loads=2*boots,
                  activation_refusals=12*boots, changed_tables_refused=changed_tables,
                  user_interrupts=128*boots, user_cr3_switches=128*boots,
                  terminal_mutations_refused=changed_exit, user_retirements=4*boots,
                  kernel_root_returns=2*boots, rejected_exits=10*boots, user_exits=2*boots,
                  handoffs=4*boots, rejected_handoffs=12*boots,
                  kernel_corruptions_refused=changed_kernel, altered_user_words_refused=words,
                  altered_logs_refused=logs, **counts)
    identities = [dict(name=p.name, sha256=digest(s)) for p, s in zip(paths, sources, strict=True)]
    summary = dict(schema='heptakernel.x86-smp-user-exit.v1', full_linux_acceptance='HOLD',
                   scope='Paired HIA user retirement and kernel stack return on AP1 and AP2',
                   exit_program=PROGRAM, exit_object=OBJECT, root_image=roots.IMAGE, image_sha256=IMAGE,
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
