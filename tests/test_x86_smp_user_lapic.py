#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify simultaneous CPL3 preemption on two APs with four address spaces."""
import argparse
import json
import lzma
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_x86_smp_user_lapic as lapic
from test_x86_smp_stack_pool import (
    FIXTURE, QEMU, SYNC, alias, composition, digest, require, run, selector, text_bytes,
)

LOCAL = HERE/'fixtures/x86_smp_user_lapic'
GATE = '56b1b68745063c18a0c4821fb85ee148bfdd2d14bce9374c4812842db6b68edb'
ENTRY = '11aed7a569b7c554423b578c904e501f39e0f24382141154fe951a07b413a9f6'
BOOT = '0b80417194cd4b9bdfae63bbf185e3aaefee10696c953227f9819242168eebde'
USER = 'eca6255c029afe967621de87a2bc855aef2e5ac81827ee017d7499cabcdd4c61'
PROGRAMS = {
    1: 'bff816bcc22a851a5436eaeabf29df67426580f3890a8c75715a4977e2c09896',
    2: '3996c061971de9c66e24a8cce256e0003f0e501b246c53849dbe7d5681ba0b98',
}
OBJECTS = {
    1: 'caf652ef285d41d8631c718900fbf3e6456e2148b9fcaef871eaefbd5323904d',
    2: '0fc355dd3b2d2ac0f082875fcef54f82994cba7f801a4f5e364ef989a5d64075',
}
CALLBACK = {1: 0x105299, 2: 0x109d69}
IMAGES = {
    'user': '05869403febd2abdd2a12f5cc5b92c60ddf3db1697b0aff6e58c6911021fa46a',
    'short': '044640a671fe9b749f4978f2173fc6e05f48a69f4d265f415ff57dd3ccd10ae7',
    'alias': '0bc44e329ca5ca7aeda9b9a6ddb991cc88c34fc4a944e8223b9612e937f10986',
    'peer-stack': 'da2e8003eec47023889c57a071620519ba1ed57935c401133b591d6b867b4836',
    'peer-handler': '9186385e9e30ea5c56800d83481819861713a6e4542b80bb29d29f9de3da954c',
}
HEADER_WORDS = 4616
AP_WORDS = 570
GPRS = 'R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX'.split()


def fixture(bootstrap, user, entry):
    require(digest(bootstrap) == BOOT and digest(user) == USER, 'bootstrap or user loop drift')
    prefix = bootstrap[:bootstrap.index(b'    lea controllers(%rip)')]
    require(prefix.count(b'or $0x100,%eax') == 1, 'bootstrap EFER')
    prefix = prefix.replace(b'or $0x100,%eax', b'or $0x900,%eax')
    code = user[user.index(b'.section .user'):user.index(b'.section .bss')]
    constants = user[user.index(b'.set USER_BASE'):user.index(b'.section .multiboot')]
    return constants+prefix+entry+code


def stack_bound(obj):
    """Follow direct calls from the IRQ callback through all reachable HIA frames."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f9|f10)>:', body, re.M)}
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
    require(len(stack) == 18 and body.count('cr3') == 4 and 'iret' not in body, 'AP function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    entry = depth(addresses['f9'])
    callback = depth(addresses['f10'])
    bound = callback+160
    require(max(entry, bound) < 65536, 'AP stack bound')
    return dict(setup=entry, callback=callback, irq_bound=bound, irq_slack=65536-bound)


def inputs(root, gate, entry):
    src = root/'src'
    return [gate, entry, src/'x86_ready_set_v1.hepta', src/'x86_irq_preempt_user_v1.inc.hepta',
            src/'x86_smp_workers_v1.inc.hepta', src/'x86_smp_ready_v1.inc.hepta',
            root/'tests/fixtures/x86_irq_preempt_user.S', FIXTURE/'start.S',
            FIXTURE/'rendezvous.inc.hepta', lapic.SOURCE, LOCAL/'entry.inc.S', LOCAL/'start.ld']


def build(work, compiler, sources):
    gate, entry, ready, user, workers, shared, loop, bootstrap, sync, timer, tail, linker = sources
    interrupt = alias(work, 'irq', gate, GATE, ('native_irq_user',))
    enter = alias(work, 'enter', entry, ENTRY, ('native_enter_user',))

    def compile_hia(source):
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift')
        return raw

    admission = composition(sync, workers, shared)
    rendezvous = alias(work, 'sync', compile_hia(admission), SYNC, ('rendezvous', 'admit_cpu'))
    bounds = {}
    for cpu in (1, 2):
        source = lapic.compose(cpu, ready, user, timer, CALLBACK[cpu])
        raw = compile_hia(source)
        require(digest(source) == PROGRAMS[cpu] and digest(raw) == OBJECTS[cpu], 'AP compiler output')
        obj = work/f'ap{cpu}.o'
        obj.write_bytes(raw)
        bounds[cpu] = stack_bound(obj)
        local = work/f'cpu{cpu}.o'
        run('objcopy', f'--prefix-symbols=ap{cpu}_', obj, local)
        require(text_bytes(obj) == text_bytes(local), 'AP label rewrite')
    require(bounds[1] == bounds[2], 'CPU frame mismatch')
    assembly = fixture(bootstrap, loop, tail)
    (work/'image.S').write_bytes(assembly)
    (work/'start.ld').write_bytes(linker)
    for variant, (case, identity) in enumerate(IMAGES.items()):
        run('as', '--64', '--defsym', f'variant={variant}', 'image.S', '-o', f'init{variant}.o', cwd=work)
        exe = work/f'{case}.elf'
        run('ld', '-z', 'noexecstack', '-T', 'start.ld', f'init{variant}.o', 'cpu1.o', 'cpu2.o',
            rendezvous, interrupt, enter, '-o', exe, cwd=work)
        require(not run('nm', '-u', exe), 'unresolved symbol')
        symbols = {line[2]: int(line[0], 16) for line in
                   map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
        for cpu in (1, 2):
            require(symbols[f'ap{cpu}'] == lapic.BASE+(cpu-1)*lapic.STRIDE, 'private arena')
            require(symbols[f'ap{cpu}_f10'] == CALLBACK[cpu], 'compiled callback binding')
        require(symbols['user_page'] == 0x10c000 and symbols['ram'] == 0x40c000 and
                symbols['devices'] == 0x40d000, 'shared page layout')
        run('objcopy', '-O', 'elf32-i386', exe, work/case)
        require(text_bytes(exe) == text_bytes(work/case) and digest((work/case).read_bytes()) == identity,
                'loaded text or image drift '+case)
    return dict(stack=bounds[1], admission_sha256=digest(admission), bootstrap_sha256=digest(assembly))


def boot(qemu, image, board, path):
    args = [qemu, '-machine', board, '-accel', 'tcg,thread=multi', '-cpu', 'qemu64', '-smp', '4',
            '-m', '64M', '-nodefaults', '-no-reboot', '-display', 'none', '-serial', 'none',
            '-monitor', 'none', '-kernel', image, '-d', 'int', '-D', path.name+'.interrupts',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=4', '-debugcon', 'file:'+path.name]
    result = subprocess.run(args, cwd=path.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stderr and not result.stdout,
            f'guest status {result.returncode} '+repr(result.stderr[:140]))


STOP = b'check_exception old: 0xffffffff new 0x6\n'


def terminal_order(log):
    """Bind two AP trap markers to the two serialized #UD register dumps.

    MTTCG may print the other AP's check_exception marker while formatting
    a dump. Move only this complete marker, at a record or known print
    boundary, past at most one event from the other CPU. All other bytes
    retain their exact order and the original capture stays untouched.
    """
    require(log.count(STOP) == 2 and log.count(b'check_exception') == 2, 'terminal marker count')
    first = log.index(STOP)
    second = log.index(STOP, first+len(STOP))-len(STOP)
    raw = log.replace(STOP, b'')
    records = list(re.finditer(rb'^ *(\d+): v=(31|32|06) ', raw, re.M))
    exits = [i for i, item in enumerate(records) if item[2] == b'06']
    require(len(records) == 130 and len(exits) == 2, 'terminal dump count')

    def owner(index):
        end = records[index+1].start() if index+1 < len(records) else len(raw)
        tags = re.findall(rb'\bR15=0000000000000([12])0[12]\b', raw[records[index].start():end])
        require(len(tags) == 1, 'terminal CPU tag')
        return tags[0]

    destinations = []
    for source, index in zip((first, second), exits, strict=True):
        target = records[index].start()
        if source != target:
            require(index > 0 and records[index-1].start() <= source < target,
                    'terminal marker crossed multiple events or followed its header')
            require(owner(index-1) != owner(index), 'terminal crossed own AP')
            require(raw[source-1:source] == b'\n' or
                    raw[max(0, source-32):source].endswith(b' SP=003b:0000000040003000') or
                    (raw[max(0, source-40):source].endswith(b' env->regs[R_EAX]=0000000000000000')
                     and raw[source:source+1] == b'\n'),
                    'terminal marker inside a field')
        destinations.append(target)
    a, b = destinations
    return raw[:a]+STOP+raw[a:b]+STOP+raw[b:]


def parse(log, positive):
    require(b'Triple fault' not in log, 'triple fault')
    if not positive:
        require(b'v=' not in log and b'check_exception' not in log and
                not re.search(rb'Servicing hardware INT=0x3[12]', log), 'event on refusal')
        return {}, {}
    log = terminal_order(log)
    interrupt = rb'Servicing hardware INT=0x(31|32)\n'
    stop = rb'check_exception old: 0xffffffff new 0x6\n'
    markers = list(re.finditer(interrupt+rb'|'+stop, log))
    require(log.count(b'v=') == len(markers) == 130 and log.count(b'check_exception') == 2,
            'IRQ and terminal event counts')
    samples = {cpu: [] for cpu in (1, 2)}
    terminal = {}
    starts = {}
    finishes = {}
    sequence = []
    for number, marker in enumerate(markers):
        event = log[marker.end():markers[number+1].start() if number+1 < len(markers) else None]
        header = re.match(rb' *([0-9]+): v=(31|32|06) e=0000 i=0 cpl=3 IP=0043:([0-9a-f]{16}) '
                          rb'pc=([0-9a-f]{16}) SP=003b:0000000040003000 env->regs\[R_EAX\]=0{16}\n', event)
        vector = marker[1] or b'06'
        require(header and int(header[1]) == number and header[2] == vector and
                header[3] == header[4], 'CPL3 event header')
        state = {}
        for key in GPRS+['RSP', 'RIP', 'RFL', 'CR3', 'CR4', 'EFER']:
            values = re.findall(rb'\b'+key.encode()+rb'\s*=([0-9a-f]+)\b', event)
            require(len(values) == 1, 'CPU field '+key)
            state[key] = int(values[0], 16)
        cpu = state['R15'] >> 8
        require(cpu in (1, 2) and cpu not in terminal, 'AP ownership or return after exit')
        tick = len(samples[cpu])
        task = tick % 2
        tag = (cpu << 8) | (task+1)
        base = lapic.BASE+(cpu-1)*lapic.STRIDE
        root = base+(task+1)*4096
        expected = b'06' if tick == 64 else f'{48+cpu:02x}'.encode()
        require(vector == expected and state['R15'] == tag and not any(state[k] for k in GPRS[2:]),
                'vector or task registers')
        require(state['CR3'] == root and state['CR4'] == 0x20 and state['EFER'] == 0xd00 and
                event.endswith(b'EFER=0000000000000d00\n'), 'active page tables')
        for pattern in (b'GS =0000 0000000000000000 ', b'CS =0043 0000000000000000 ',
                        b'SS =003b 0000000000000000 ',
                        f'TR =0020 {base+0x14100:016x} 00000067 '.encode(),
                        f'GDT=     {base+0x14200:016x} 00000057\n'.encode(),
                        f'IDT=     {base+0x1f000:016x} 00000fff\n'.encode()):
            require(event.count(pattern) == 1, 'AP descriptor mismatch')
        offsets = (40,) if tick == 64 else (0, 8, 11, 19, 24, 29, 38)
        ip, flags = state['RIP'], state['RFL']
        require(ip == int(header[3], 16) and ip-0x40000000 in offsets and
                state['RSP'] == 0x40003000 and flags & 0x202 == 0x202 and not flags & ~0x10ad7,
                'saved user instruction or flags')
        frame = [state[name] for name in GPRS]+[ip, 67, flags | 0x10000, 0x40003000, 59]
        if tick < 64:
            if tick >= 2:
                previous = samples[cpu][-2]
                require(frame[1] > previous[1] or frame == previous, 'nonmonotonic resume')
            starts.setdefault(cpu, number)
            samples[cpu].append(frame)
            sequence.append(cpu)
        else:
            terminal[cpu] = frame
            finishes[cpu] = number
    require(set(terminal) == {1, 2} and max(starts.values()) < min(finishes.values()),
            'AP schedules did not overlap')
    counters, progress = [], []
    for cpu in (1, 2):
        for slot in range(2):
            values = [frame[1] for frame in samples[cpu][slot::2]]
            advances = sum(y > x for x, y in zip(values, values[1:]))
            require(len(values) == 32 and advances >= 16 and values[-1] > 0, 'insufficient CPL3 progress')
            counters.append(values[-1])
            progress.append(advances)
    return {cpu: samples[cpu][-2:]+[terminal[cpu]] for cpu in (1, 2)}, dict(
        last_counters=counters, observed_advances=progress,
        ap_transitions=sum(x != y for x, y in zip(sequence, sequence[1:])))


def ap_model(cpu, frames):
    base = lapic.BASE+(cpu-1)*lapic.STRIDE
    owner = (cpu+1) << 16
    first = (cpu << 8) | 1
    second = (cpu << 8) | 2
    a, b, final = frames
    require(final[1] == a[1]+(a[15]-0x40000000 in (0, 8, 38)), 'final A resume point')
    words = [0]*AP_WORDS
    words[0:2] = [0x22000100 | owner, 0x21000200]
    words[64:84], words[84:104] = a, b
    words[192] = 64
    words[258:260] = [CALLBACK[cpu], base]
    for i in range(64):
        slot, generation = (1, 3+i//2) if i % 2 else (2, 2+i//2)
        words[384+i] = (generation << 24) | owner | (slot << 8)
    at = b[15]-0x40000000
    words[512:520] = [first, final[1], 1, 0, second, b[1]-(at == 11), 0, 0]
    words[520:524] = [first, final[1], second, b[1]-(at in (11, 19, 24))]
    words[524:526] = [0xfeedcafe11223344]*2
    words[526:546] = final
    words[546] = base+4096
    # Every active user mapping is accessed. The private writable
    # leaves are dirty and NX. The kernel and LAPIC PDs stay supervisor.
    for slot in range(2):
        delta = base+slot*4096
        ptr = 547+slot*10
        words[ptr:ptr+10] = [
            delta+0x15027, 0x40c023, delta+0x17027, 0, 0x40d023,
            delta+0x19027, 0x10c025, (1 << 63) | (delta+0x1b067),
            (1 << 63) | (delta+0x1d067), 0]
    words[567:570] = [base+0x14000, base+0x14200, base+0x1f000]
    return words


def model(log, positive):
    frames, stats = parse(log, positive)
    words = [0]*HEADER_WORDS
    for cpu in range(4):
        words[136+cpu] = words[144+8*cpu] = 1
        words[4608+cpu] = cpu+1
    for cpu in (1, 2):
        words[4612+cpu] = 1 if positive else (1 << 64)-19
        words.extend(ap_model(cpu, frames[cpu]) if positive else [0]*512)
    return struct.pack(f'<{len(words)}Q', *words), stats


def compare(raw, expected):
    require(raw == expected, 'scheduler, saved frame, private memory or descriptor mismatch')


def controls(raw, log, expected, positive):
    changed = bytearray(raw)
    count = 0
    for at in range(0, len(changed), 8):
        changed[at] ^= 1
        try:
            compare(changed, expected)
        except ValueError:
            count += 1
        else:
            raise ValueError('unchecked report word')
        changed[at] ^= 1
    corrupt = [log+b'check_exception old: 0xffffffff new 0x6\n']
    if positive:
        for source, replacement in (
                (b'INT=0x31', b'INT=0x32'), (b'INT=0x32', b'INT=0x31'),
                (b'v=31', b'v=32'), (b'v=06', b'v=31'), (b'cpl=3', b'cpl=0'),
                (b'IP=0043:', b'IP=0018:'), (b'SP=003b:', b'SP=0010:'),
                (b'R15=0000000000000101', b'R15=0000000000000201'),
                (b'R15=0000000000000202', b'R15=0000000000000201'),
                (b'R13=0000000000000000', b'R13=0000000000000001'),
                (b'CR3=0000000000501000', b'CR3=0000000000502000'),
                (b'CR3=0000000000522000', b'CR3=0000000000502000'),
                (b'CR4=00000020', b'CR4=00000000'),
                (b'GS =0000 0000000000000000', b'GS =0000 0000000000500800'),
                (b'IDT=     000000000051f000', b'IDT=     000000000053f000'),
                (b'GDT=     0000000000534200', b'GDT=     0000000000514200'),
                (b'TR =0020 0000000000514100', b'TR =0020 0000000000534100')):
            require(source in log, 'missing negative target')
            corrupt.append(log.replace(source, replacement, 1))
        corrupt.extend((log[:-1], log+b'!'))
    for value in corrupt:
        try:
            model(value, positive)
        except ValueError:
            continue
        raise ValueError('modified CPU trace accepted')
    return count, len(corrupt)


def campaign(compiler, qemu, gate, entry, root, output, repeats, replay, pack):
    require(1 <= repeats <= 32 and (replay or not pack), 'repeats or --pack without --replay')
    require(digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'compiler or QEMU wrapper')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = inputs(root, gate, entry)
    sources = [p.read_bytes() for p in paths]
    inventory = {'summary.json'}
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    cases = [(case, board, i) for case in IMAGES for board in ('pc', 'q35')
             for i in range(repeats if case == 'user' else 1)]
    if packed:
        require(not pack and not archive.is_symlink(), 'archive path')
        limit = len(cases)*(46048+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=limit+1)
        require(len(data) <= limit and decoder.eof and not decoder.unused_data, 'archive bounds')
        inventory.add(archive.name)
    combined = bytearray()
    rows = []
    cursor = words = logs = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        meta = build(work, compiler, sources)
        for case, board, i in cases:
            positive = case == 'user'
            path = output/f'{case}-{board}-{i:02}.bin'
            logfile = path.with_suffix('.bin.interrupts')
            size = 8*(HEADER_WORDS+2*(AP_WORDS if positive else 512))
            if not replay:
                boot(qemu, work/case, board, path)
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
            expected, stats = model(log, positive)
            compare(raw, expected)
            if pack:
                combined.extend(struct.pack('<I', len(log))+raw+log)
            if i == 0:
                changed, traces = controls(raw, log, expected, positive)
                words += changed
                logs += traces
            rows.append(dict(case=case, board=board, file=path.name, sha256=digest(raw),
                             log_sha256=digest(log), **stats))
        require(not packed or cursor == len(data), 'trailing capture bytes')
        require(all(digest((work/name).read_bytes()) == identity for name, identity in IMAGES.items()),
                'image drift')
    require(sources == [p.read_bytes() for p in paths] and digest(qemu.read_bytes()) == QEMU and
            digest(compiler.read_bytes()) == selector.COMPILER, 'inputs changed')
    positive = 2*repeats
    totals = dict(boots=len(cases), user_boots=positive, refusal_boots=len(cases)-positive,
                  interrupts=128*positive, cr3_switches=128*positive, user_exits=2*positive,
                  altered_words_refused=words, altered_logs_refused=logs)
    summary = dict(schema='heptakernel.x86-smp-user-lapic.v1', full_linux_acceptance='HOLD',
                   scope='Two APs, two private CPL3 roots per AP, fixed non-yielding user loops, MTTCG',
                   gate_sha256=GATE, entry_sha256=ENTRY, scheduler_sha256=PROGRAMS,
                   object_sha256=OBJECTS, images=IMAGES, callbacks=CALLBACK,
                   compiler_sha256=selector.COMPILER, qemu_sha256=QEMU, admission_object=SYNC,
                   sources={p.name: digest(s) for p, s in zip(paths[2:], sources[2:], strict=True)},
                   observations=rows, **meta, **totals)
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
    for name in ('compiler', 'qemu', 'gate', 'entry', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.qemu.resolve(strict=True), args.gate, args.entry,
             args.root, args.output.resolve(), args.repeats, args.replay, args.pack)
