#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Dispatch actual sched_yield requests and retire a pair on exit_group."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_disk_init_timed_pair as prior
from test_disk_init_timed_pair import (
    COMPILER, QEMU, ITEMS, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'yield.hepta': '4661a36879dde50faca8564ca6c1d0b5bdc214bfc5f9bfe1608539cf980bf08d',
    'yield.raw.o': 'c69b5f21d37c20e66f75b1d3806edd66b0bf71357981201c73f9eeabac3c7117',
    'yield.o': 'be7487a558c64a5e1cb000615e0b28aaf24d5cb7d1ac30668f0048cb4d239fc1',
    'route.o': '40dbc0b6a88cacf6e336a4894618765a48a01198b4a89006568d3260ce81e629',
    'yield.elf': 'e13c30fd39d772d2c4082d3af16029f953bb531ab99671eb08cb3f4e94b76641',
    'yield': '748356638dba0b043663ac39715ff12e9b9015de4d697927eff23bd37aed2e34',
    'round.bin': '486853c1bb40f814f896f63ed028585e35e90050182771683e99d4a749796425',
    'early.bin': '9c73d74d17b21356e0a52c9b5cf3ec7dfbc9d0b34a59815fba865d02ced8432c',
    'wrong.bin': 'b1b1d8c16bd26cee2a681d46edb92830d9d0fd4111efd32432f14d8aa0832499',
}
AREAS = prior.AREAS+[(0x4145b0, 4), (0x480f60, 20)]
CASES = [(board+'-'+task, board, 'yield', task) for board in ('pc', 'q35')
         for task in ('round', 'early', 'wrong', 'job', 'reject')]


def candidate(work, compiler):
    program = composer.once((work/'timer.hepta').read_bytes(), b'exports(f0)\n', b'exports(f0,f23)\n')
    program += (HERE.parent/'src/disk_init_yield_v1.inc.hepta').read_bytes()
    (work/'yield.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'yield.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f23=native_disk_init_yield', 'yield.raw.o', 'yield.o', cwd=work)
    run('as', '--64', HERE/'fixtures/disk_init_yield_abi.S', '-o', 'route.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'yield.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'yield.elf', 'runtime.o', *objects,
        'route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'yield.elf', 'yield', cwd=work)
    raw = {}
    for early, task in enumerate(['round', 'early', 'wrong']):
        run('as', '--64', '--defsym', f'early={early}', HERE/'fixtures/disk_init_yield_jobs.S',
            '-o', task+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
        raw[task] = disk(init_elf((work/(task+'.bin')).read_bytes()))
    return raw


def build(root, work, compiler):
    raw, _ = prior.build(root, work, compiler)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'yield build '+name)
    require((work/'yield.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'yield.hepta').read_bytes(), env={'PATH': ''}), 'repeat compiler')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'yield.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x2417af, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x2417ea,
                    native_syscall_capture=0x22acc8, syscall_top=0x481000, halt_forever=0x100feb,
                    __wrap_native_disk_init_usercopy_frame=0x339605)
    require(expected.items() <= syms.items(), 'timed scheduler layout')
    route = run('objdump', '-d', '-M', 'intel', work/'yield.elf').decode()
    for location, mnemonic, symbol in [('bridge_call_site', 'call', '__wrap_native_disk_init_usercopy_frame'),
                                       ('__wrap_native_disk_init_usercopy_frame', 'call', 'native_disk_init_usercopy_frame'),
                                       ('__wrap_native_disk_init_usercopy_frame', 'jmp', 'native_disk_init_yield')]:
        body = route.split('<'+location+'>:\n', 1)[1].split('\n\n', 1)[0]
        require(re.search(r'\b'+mnemonic+r'\s+[0-9a-f]+ <'+symbol+'>', body), 'linked call '+symbol)
    return raw, stack_bounds(work/'yield.raw.o')


def stack_bounds(path):
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    roots = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f0|f23)>:', body, re.M)}
    frames, children = {}, {}
    for i, (offset, op) in enumerate(code):
        if op == 'push rbp':
            require(code[i+1][1] == 'mov rbp,rsp' and code[i+2][1].startswith('sub rsp,0x'),
                    'native prologue')
            fn = offset
            frames[fn] = int(code[i+2][1].split(',')[1], 16)+16
            children[fn] = []
        if op.startswith('call '):
            children[fn].append(int(op.split()[1], 16))
    require(len(frames) == 24 and body.count('cr3') == 0 and 'iret' not in body,
            'timer function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded timer calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    irq = 160+depth(roots['f0'])
    # Captured frame and six saved registers, return address and alignment.
    yield_path = 224+depth(roots['f23'])
    require(max(irq, yield_path) < 262144, 'callback depth')
    return dict(irq=irq, yield_path=yield_path)


def launch(qemu, kernel, raw_disk, board, folder, limit=120):
    folder.mkdir(exist_ok=False)
    image, trace = folder/'ext2.img', folder/'interrupts.log'
    image.write_bytes(raw_disk)
    parent, child = socket.socketpair()
    args = qemu_args(qemu, board, kernel, image)
    args += ['-chardev', 'socket,id=qmp,fd='+str(child.fileno()), '-mon', 'chardev=qmp,mode=control',
             '-icount', 'shift=3,align=off,sleep=on', '-d', 'int', '-D', str(trace)]
    (folder/'command.json').write_text(json.dumps(args)+'\n')
    started = time.monotonic_ns()
    monitor = proc = None
    try:
        with (folder/'qemu.log').open('wb') as f:
            proc = subprocess.Popen(args, stdout=f, stderr=f, pass_fds=(child.fileno(),))
        child.close()
        monitor = QMP(parent, folder/'qmp.jsonl')
        deadline = time.monotonic()+limit
        while time.monotonic() < deadline:
            time.sleep(0.15)
            state = monitor.physical(0x400070, 32)
            if not state[15] and state[2] != 16:
                continue
            monitor.command('stop')
            registers = monitor.human('info registers')
            if 'HLT=1' in registers and 'SMM=0' in registers:
                break
            monitor.command('cont')
        else:
            raise TimeoutError('disk init did not halt')
        require(monitor.command('query-status')['running'] is False, 'not paused')
        for address, count in AREAS:
            monitor.physical(address, count)
        monitor.command('quit')
        require(proc.wait(timeout=10) == 0, 'guest error')
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if monitor:
            monitor.close()
        child.close()
        parent.close()
    finished = time.monotonic_ns()
    require(image.read_bytes() == raw_disk and not (folder/'qemu.log').read_bytes(), 'disk or QEMU drift')
    return dict(started_ns=started, finished_ns=finished)


def syscall_frame(tag, counter, ip, flags, result, code=0, active=1):
    stack = 0x40007ff0 if tag == 0x102 else 0x40006ff0
    return [tag, counter, active, 0, flags, 0, 0, 0, 0, code, 0, 0, ip, 0, result,
            ip, 0x43, flags, stack, 0x3b]


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    saved, last = prior.frames(trace, task != 'reject')
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved if frame]
    parity = 0x202 | (4 if not (live[0] & 255).bit_count() % 2 else 0)
    if task in ('job', 'reject'):
        before = prior.snapshot(areas[:-2], cpu_text, trace, task == 'job')
        legacy = (syscall_frame(0x101, live[0], 0x400001b1, parity, 60, 42) if task == 'job'
                  else syscall_frame(0x103, 1500000, 0x4000019c, 0x246, 60, 42, 0))
        require(process == [1, 42, 60, 0] and request == legacy, 'prior process event')
        return dict(yields=0, **before)
    expect = list(prior.RUNTIME)
    wrong, early = task == 'wrong', task == 'early'
    count = 0 if wrong else 1 if early else 2
    if wrong:
        expect[2:6] = [12, 22, 3, 2]
        expect[15] = 1
        expect[27:29] = [0, 0]
        terminal = syscall_frame(0x103, live[0], 0x400001e7, 0x246, (1 << 64)-38)
    else:
        expect[4:6] = [4+count, 3+count]
        expect[14], expect[28] = int(early), 231
        terminal = syscall_frame(0x101+early, live[early], 0x4000020c, 0x246 if early else parity, 231, 42)
    require(process == ([0]*4 if wrong else [1, 42, 231, 0]) and request == terminal, 'process and syscall frame')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, 35, 1, 0, 36, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last, 'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if wrong else 0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    if wrong:
        a, b = 0x0a010100, 0x09000200
    else:
        a, b = 0x0b000180, 0x0a000280 if early else 0x0b000280
        saved[0] = syscall_frame(0x101, live[0], 0x400001e7, 0x297 if early else 0x246, 0)
        if not early:
            saved[1] = syscall_frame(0x102, live[1], 0x400001e7, 0x246, 0)
        struct.pack_into('<8Q', expected, 2240, count, 0x0a010100, 0 if early else 0x0a010200,
                         0x0a010200 if early else 0x0b010100,
                         0x0b010100 if early else 0x0b010200, 0, 0, 231)
    struct.pack_into('<2Q', expected, 0, a, b)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<3Q', expected, 832, 16, 2, 0)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'yield, timers or terminal tickets')
    return dict(irq0=35, switched=16+count, yields=count, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=None if wrong else 42, workspace_sha256=digest(actual))


def verify(capture, name, board, kernel, task, disk_hash):
    require(set(capture) == set(ITEMS) and capture['qemu.log'] == '', 'capture inventory')
    cmd = strict_json(capture['command.json'])
    image = Path(cmd[cmd.index('-kernel')+1])
    folder = Path(cmd[-1]).parent
    socket_arg = cmd[cmd.index('-chardev')+1]
    extra = ['-chardev', socket_arg, '-mon', 'chardev=qmp,mode=control',
             '-icount', 'shift=3,align=off,sleep=on', '-d', 'int', '-D', str(folder/'interrupts.log')]
    require(folder.name == name and image == folder.parent/'build'/kernel and
            re.fullmatch(r'socket,id=qmp,fd=[1-9][0-9]*', socket_arg) and
            qemu_args(cmd[0], board, image, folder/'ext2.img')+extra == cmd, 'launch command')
    info = strict_json(capture['times.json'])
    require(info.pop('disk_sha256') == disk_hash and info.pop('image_sha256') == PINS[kernel] and
            info.pop('qemu_sha256') == QEMU, 'launch identities')
    session = bound_journal(capture['qmp.jsonl'].encode(), capture['qmp-wire.jsonl'].encode(), **info)
    tx = session['transactions']

    def command(t):
        req = t['request']
        if req['execute'] == 'human-monitor-command':
            return req['arguments']['command-line']
        return req['execute']

    reads = [f'xp /{n}gx {a:#x}' for a, n in AREAS]
    terminal = ['stop', 'info registers', 'query-status']+reads+['quit']
    span = len(terminal)
    require(len(tx) >= span+2 and command(tx[0]) == 'qmp_capabilities' and
            list(map(command, tx[-span:])) == terminal and tx[2-span]['response']['running'] is False and
            tx[-1]['paused_epoch'] and all(t['paused_epoch'] == tx[-1]['paused_epoch'] for t in tx[1-span:]),
            'terminal QMP sequence')
    i = 1
    while i < len(tx)-span:
        require(command(tx[i]) == reads[0] and tx[i]['paused_epoch'] is None, 'poll')
        poll = physical_words(reads[0], tx[i]['response'])
        i += 1
        visible = bool(poll[15]) or poll[2] == 16
        if i == len(tx)-span:
            require(visible, 'terminal transition')
        elif visible:
            require(list(map(command, tx[i:i+3])) == ['stop', 'info registers', 'cont'] and
                    'HLT=1' not in tx[i+1]['response'], 'premature terminal transition')
            i += 3
    require(i == len(tx)-span, 'poll boundary')
    areas = [physical_words(cmd, t['response']) for cmd, t in zip(reads, tx[3-span:-1], strict=True)]
    regs, trace, variant = tx[1-span]['response'], capture['interrupts.log'], task
    observed = snapshot(areas, regs, trace, variant)
    rejected = 0
    changes = [(0, 27), (1, 1), (2, 4), (2, 30), (3, 0), (4, 18), (4, 38), (4, 40),
               (4, 49), (4, 55), (7, 17), (7, 23), (7, 31), (8, 0), (9, 14), (9, 18)]
    for page, word in changes:
        modified = [list(row) for row in areas]
        modified[page][word] ^= 1
        try:
            snapshot(modified, regs, trace, variant)
        except ValueError:
            rejected += 1
    for before, after in [('v=20 ', 'v=21 '), ('R15=0000', 'R15=8000'), ('CR3=000000000041f000', 'CR3=0000000000400000')]:
        try:
            snapshot(areas, regs, trace.replace(before, after, 1), variant)
        except ValueError:
            rejected += 1
    require(rejected == len(changes)+3, 'altered observation accepted')
    return dict(launch=name, disk_sha256=disk_hash, kernel=kernel, capture_sha256=digest(json_bytes(capture)),
                mutations_rejected=rejected, **observed)


def campaign(args, work, captures):
    output = args.output.resolve()
    captured = {}
    records = []
    disks, bound = build(args.root.resolve(), work, args.compiler.resolve())
    for name, board, image, task in CASES:
        folder = output/name
        raw = disks[task]
        if captures is not None:
            capture = captures[name]
        else:
            if not args.replay:
                info = launch(args.qemu.resolve(), work/image, raw, board, folder)
                info.update(disk_sha256=digest(raw), image_sha256=digest((work/image).read_bytes()),
                            qemu_sha256=QEMU)
                (folder/'times.json').write_bytes(json_bytes(info))
            require((folder/'ext2.img').read_bytes() == raw, 'disk mismatch')
            capture = read_capture(folder)
        records.append(verify(capture, name, board, image, task, digest(raw)))
        captured[name] = capture
        print(name, records[-1]['irq0'], records[-1]['switched'], flush=True)
    if captures is not None:
        require(captured == captures, 'capture set')
    summary = dict(records=records, boots=len(records), interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records), timed_wakes=8, forced_grants=8*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=4, retired_tickets=8, prior_regressions=4,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['yield'], parent_sha256=prior.PINS['pair'], compiler_sha256=COMPILER,
                   qemu_sha256=QEMU, stack_bound=bound,
                   full_linux_acceptance='HOLD', default_profile_changed=False)
    return json_bytes(summary), captured


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    global disk, init_elf, qemu_args, QMP, bound_journal, physical_words, strict_json
    prior.setup(args.root.resolve())
    disk, init_elf, qemu_args = prior.disk, prior.init_elf, prior.qemu_args
    QMP, bound_journal = prior.QMP, prior.bound_journal
    physical_words, strict_json = prior.physical_words, prior.strict_json
    output = args.output.resolve()
    if args.replay:
        packed = output/'captures.bin.xz'
        records = unpack(packed.read_bytes()) if packed.exists() else None
        with TemporaryDirectory(prefix='disk-yield-') as tmp:
            report, captures = campaign(args, Path(tmp), records)
        require((output/'summary.json').read_bytes() == report, 'summary drift')
        if args.pack:
            args.pack.mkdir(parents=True, exist_ok=False)
            (args.pack/'captures.bin.xz').write_bytes(compressed_snapshot(captures))
            (args.pack/'summary.json').write_bytes(report)
    else:
        require(not args.pack and args.qemu and digest(args.qemu.read_bytes()) == QEMU, 'fresh arguments')
        output.mkdir(parents=True, exist_ok=False)
        work = output/'build'
        work.mkdir()
        report, _ = campaign(args, work, None)
        (output/'summary.json').write_bytes(report)
    print('disk voluntary yield', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
