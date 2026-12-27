#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Drive timed waits from poll(NULL, 0, timeout) inside disk-init PID 1."""
import argparse
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_disk_init_timed_pair as prior
import test_disk_init_yield_jobs as old
import test_disk_init_thread_exit as threads
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'poll.hepta': 'da9653d9c419b6e7d3be8a87d320c18837d6fc1f0e62a4a73f193a603895f941',
    'poll.raw.o': '585d061bed1f667a57e5b0cd487d2456d4e9fb4f948a862b664526eedea01f5a',
    'poll.o': '71b81dcb8f3629613781eee3ea14fd3d13d7c298f7184f2d338075ea4bc67a1a',
    'poll.elf': 'eefc29c91d3c4f31bdc2c2bc0e9ae2a9318e5dbbf47c3c5deb3a3100ad4eccfb',
    'poll': '3743dce920a66d1be9a09bc456517ad7ffeb513d5caafb003091777459a57d76',
    'wait10.bin': '791f13b0596914795b55f5a1ef54ede65987411cedee8da57cba435f771cadd3',
    'wait11.bin': 'e3f4acaed6fe2a087fd3bcfcb29bf9e93192e61ba2bfa109d214d5fd1eb7e19a',
    'wait60.bin': '601be7795317e56381f83ef7cf27b759bfbefed4942a357f0a40276eb5891d81',
    'instant.bin': 'd12cb430fecf54cd44d0fdef1d2d137da4e0967906c5e0782f0689769fb1d89d',
    'badtag.bin': 'daded133e2206c82976c6912983088626d135d23aa62cd712f50fdc0fe9f2b0b',
    'unsupported.bin': 'c01d989122289f1feb405d5401fe91297671cb91ecfffa20f4b32fa951bf6497',
}
DELAYS = dict(wait10=10, wait11=11, wait60=60, instant=0, badtag=10, unsupported=61)
CASES = [(board+'-'+task, board, 'poll', task) for board in ('pc', 'q35') for task in DELAYS]
CASES += [(name, board, 'poll', task) for name, board, _, task in threads.CASES]


def host_object(work, compiler):
    main = (work/'poll.hepta').read_bytes()
    data = composer.once(main, b'exports(f0,f31)\n', b'exports(f0,f31,f32)\n')
    raw = run(compiler, input=data, cwd=work, env={'PATH': ''})
    (work/'observer.o').write_bytes(raw)
    for name in ('observer', 'poll.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'observer.txtbin').read_bytes().startswith((work/'poll.raw.txtbin').read_bytes()),
            'extra observation export changed guest code')


def candidate(work, compiler):
    program = composer.once((work/'dispatch.hepta').read_bytes(), b'exports(f0,f27)\n', b'exports(f0,f31)\n')
    program = composer.once(program, b'{"function":"f20"}', b'{"function":"f32"}')
    program += (HERE.parent/'src/disk_init_poll_wait_v1.inc.hepta').read_bytes()
    (work/'poll.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'poll.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f31=native_disk_init_yield', 'poll.raw.o', 'poll.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'poll.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'poll.elf', 'runtime.o', *objects,
        'route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'poll.elf', 'poll', cwd=work)
    raw = {}
    for job, delay in DELAYS.items():
        run('as', '--64', '--defsym', f'delay={delay}', '--defsym', 'mismatch='+str(int(job == 'badtag')),
            HERE/'fixtures/disk_init_poll_wait.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw


def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = threads.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'native yield build '+name)
    require((work/'poll.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'poll.hepta').read_bytes(), env={'PATH': ''}), 'repeat compiler')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'poll.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x2465ca, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x246605,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x31bdc7,
                    __wrap_native_disk_init_usercopy_frame=0x33ec14)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.interrupt', 0x4c0f60), ('.packet', 0x480f60),
                ('.tasks', 0x4d1700), ('.clock_state', 0x4c1500)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-z,noexecstack', *options, HERE/'fixtures/disk_init_poll_wait.c',
        'observer.o', '-o', 'model', cwd=work)
    require(run(work/'model') == b'62 model matches, 10 request refusals, 19 timer refusals\n',
            'host timer checks')
    return raw, threads.stack_bounds(work/'poll.elf', syms), controls


def snapshot(areas, cpu_text, trace, task, *, clock_ticks=None):
    if task not in DELAYS:
        return threads.snapshot(areas, cpu_text, trace, task)
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    rejected = task in ('unsupported', 'badtag')
    delay = DELAYS[task]
    span = (delay+9)//10+1 if delay and not rejected else 0
    if clock_ticks is not None:
        require(type(clock_ticks) is int and 0 <= clock_ticks <= 16 and
                bool(span) == bool(clock_ticks), 'poll delivery count')
        span = clock_ticks
    count = len(prior.SLOTS)+span
    with patch.object(prior, 'SLOTS', list(prior.SLOTS)+[1]*span):
        saved, last = prior.frames(trace, True)
    live = saved[0][1]+int(saved[0][15] in (0x40000180, 0x4000018a))
    parity = 0x202 | (4 if not (live & 255).bit_count() % 2 else 0)
    expect = list(prior.RUNTIME)
    expected = bytearray(2304)
    if rejected:
        expect[2:6] = [12, 22, 3, 2]
        expect[14:16] = [1, 1]
        expect[27:29] = [0, 0]
        terminal = old.syscall_frame(0x103 if task == 'badtag' else 0x101, live, 0x400001e7, 0x246, 7)
        ready = [0x0a010100, 0x09000200]
    else:
        expect[4:6] = [4, 3]
        expect[14], expect[28] = 0, 231
        terminal = old.syscall_frame(0x101, live, 0x4000020c, parity, 231, 42)
        if span:
            saved[0] = old.syscall_frame(0x101, live, 0x400001e7, 0x246, 0)
            saved[0][11] = delay
            ready = [0x0b000180, 0x0b000280]
            receipts = [2, 0x0a010100, 0x0a010200, 0x0b010100, 0x0b010200, 0, 0, 231]
            struct.pack_into('<5Q', expected, 856, len(prior.SLOTS), count, count, delay, count)
        else:
            ready = [0x0a000180, 0x0a000280]
            receipts = [0, 0, 0, 0x0a010100, 0x0a010200, 0, 0, 231]
        struct.pack_into('<8Q', expected, 2240, *receipts)
    terminal[11] = delay
    require(process == ([0]*4 if rejected else [1, 42, 231, 0]) and request == terminal,
            'process and poll frame')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, count, 1, 0, count+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last, 'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if rejected else 0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<3Q', expected, 832, 16, 2, 0)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'timeout, retirement or frame history')
    return dict(irq0=count, switched=18 if span else 16, yields=0, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=None if rejected else 42, poll_ms=delay, waiting_ticks=span,
                workspace_sha256=digest(actual))


def verify(capture, name, board, image, task, disk_hash):
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save):
        record = old.verify(capture, name, board, image, task, disk_hash)
    if task in DELAYS:
        areas, regs, trace, _ = observed
        for page, word in [(4, 11), (4, 43), (4, 44), (4, 45), (4, 46), (4, 47), (9, 11)]:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered timeout accepted')
    return record


def campaign(args, work, captures):
    output = args.output.resolve()
    captured = {}
    records = []
    disks, bound, controls = build(args, work)
    for name, board, image, task in CASES:
        folder = output/name
        raw = disks[task]
        if captures is not None:
            capture = captures[name]
        else:
            if not args.replay:
                info = old.launch(args.qemu.resolve(), work/image, raw, board, folder)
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
                   switches=sum(r['switched'] for r in records), timed_wakes=28, forced_grants=28*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=16, retired_tickets=32, prior_regressions=18,
                   timeouts=sum(r.get('waiting_ticks', 0) > 0 for r in records),
                   wait_interrupts=sum(r.get('waiting_ticks', 0) for r in records),
                   rejected_poll=4, immediate_poll=2, timer_checks=62, timer_refusals=29,
                   identity_returns=sum(r.get('identity_returns', 0) for r in records),
                   thread_exits=sum(r.get('thread_exit') is not None for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['poll'], parent_sha256=threads.PINS['dispatch'], compiler_sha256=COMPILER,
                   seed_sha256=SEED, adapter_compiler_sha256=VIEWS, adapter_controls=controls,
                   qemu_sha256=QEMU, stack_bound=bound,
                   full_linux_acceptance='HOLD', default_profile_changed=False)
    return json_bytes(summary), captured


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--bootcall', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    prior.setup(args.root.resolve())
    threads.disk, threads.init_elf = prior.disk, prior.init_elf
    # Reuse the exact prior observer with the extra identity and per-thread expectations.
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, poll=PINS['poll'])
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
    print('disk poll wait', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
