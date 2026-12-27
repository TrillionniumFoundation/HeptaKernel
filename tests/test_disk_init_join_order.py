#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run both orders of shared wait versus child exit in disk-init."""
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
import test_disk_init_futex_timer as timed
import test_disk_init_child_join as join
import test_disk_init_thread_exit as threads
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_join_order import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'order.hepta': '1996be890c15728f2ae63cb4c9cb0c347b9db2a0b21d25e7782a29cfca8c3780',
    'order.raw.o': '1150b5ebfb696c71e70af97c434a4aba51c68edd20df7ec3b8dc43a0b091f890',
    'order.o': '65e28c52326be2ada7d37d4e2d6ff276375644b338b0b6340f9b285e87c376b1',
    'order.elf': '17cdcc320948b1f184f6715a996f7447ef804cfdf8e78eecae15dced031f2159',
    'order': '53c78c16c7143c4be796bb3e09409da1602970d190e1f8a1595156138989ca1f',
    'shared.bin': '5479ccece713927216804a3b7858f3500afe4b857c8bca8847fdcdd99c4a4c6a',
    'earlier.bin': '0fa0b9bb4a1d7ba95fd2794a216afb185d561a422856e68a1d198f827035a686',
    'repeated.bin': '821b3601bb28ced8f15af57442d2e4cef3cb2ae478ed90cf154747fd26f849f8',
}
ORDERS = dict(shared=(0, 17), earlier=(1, 111), repeated=(2, 769))
CASES = [(board+'-'+task, board, 'order', task) for board in ('pc', 'q35') for task in ORDERS]
CASES += [(name, board, 'order', task) for name, board, _, task in join.CASES]


def host_object(work, compiler):
    main = (work/'order.hepta').read_bytes()
    data = composer.once(main, b'exports(f0,f54)\n', b'exports(f0,f54,f46)\n')
    raw = run(compiler, input=data, cwd=work, env={'PATH': ''})
    (work/'seenorder.o').write_bytes(raw)
    run('objcopy', '--redefine-sym', 'f54=native_disk_init_yield', 'seenorder.o', 'order-observer.o', cwd=work)
    for name in ('seenorder', 'order.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'seenorder.txtbin').read_bytes().startswith((work/'order.raw.txtbin').read_bytes()),
            'extra observation export changed guest code')


def candidate(work, compiler):
    program = compose((work/'join.hepta').read_bytes())
    (work/'order.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'order.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f54=native_disk_init_yield', 'order.raw.o', 'order.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'order.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'order.elf', 'runtime.o', *objects,
        'join-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'order.elf', 'order', cwd=work)
    raw = {}
    for job, (variant, result) in ORDERS.items():
        run('as', '--64', '--defsym', f'variant={variant}', '--defsym', f'result={result}',
            HERE/'fixtures/disk_init_join_order.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = join.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'order build '+name)
    require((work/'order.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'order.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'order.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x25651b, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x256556,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x32bd17,
                    __wrap_native_disk_init_usercopy_frame=0x34fc88)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.process', 0x4145b0), ('.packet', 0x480f60), ('.clock_state', 0x4c1500),
                ('.interrupt', 0x4c0f60), ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_join_order.c', 'join-route.raw.o', 'order-observer.o', '-o', 'probe-order', cwd=work)
    require(run(work/'probe-order') == b'64 parked, 64 early, 4096 late comparisons, 10496 refusals\n',
            'host join orders')
    return raw, timed.stack_bounds(work/'order.elf', syms), controls


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    variant, exit_status = ORDERS[task]
    ticks = 35
    saved, last = join.frames(trace, list(prior.SLOTS))
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    late = (0, 1, 64)[variant]
    entries = 7+late
    expect = list(prior.RUNTIME)
    expect[4:6] = [entries, entries-1]
    expect[14] = 1
    expect[28] = 231
    parity = 0x202 | (4 if not (live[0] & 255).bit_count() % 2 else 0)
    terminal = old.syscall_frame(0x101, live[0], 0x400002a4, parity, 231, 42)
    ready = [0x0b000180, 0x0a000280]
    terminal[10:12] = [0, 2]
    require(process == [1, 42, 231, 0] and request == terminal,
            'surviving parent and its final syscall')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    saved[0] = old.syscall_frame(0x101, live[0], 0x400001e7, 0x246, 0, 0x600000)
    saved[0][10:12] = [0, 2]
    if not late:
        struct.pack_into('<6Q', expected, 848, 0x600000, 0, 0x0a010100, 0x0a010200, 2, 0)
    struct.pack_into('<8Q', expected, 2240, 2, 0x0a010100, 0x0a010200, 0x0b010100,
                     exit_status & 255, 0x0b010100, 0x0a010200, 231)
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'child retirement and parent resumption')
    return dict(irq0=ticks, switched=18, yields=int(bool(late)),
                syscall_entries=runtime[4], syscall_returns=runtime[5], tag=terminal[0],
                diagnostic=runtime[3], exit_code=42, workspace_sha256=digest(actual),
                waits=int(not late), clones=1, eagain=late, late_compares=late,
                thread_exit=exit_status & 255, identity_returns=1, child_joins=1)


def verify(capture, name, board, image, task, disk_hash):
    if task not in ORDERS:
        return join.verify(capture, name, board, image, task, disk_hash)
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save):
        record = old.verify(capture, name, board, image, task, disk_hash)
    areas, regs, trace, _ = observed
    for page, words in [(4, [5, 9, 10, 11, 14, 29, 30, 31, 42, 43, 44, 45, 46, 47]),
                        (7, [24, 25, 26, 27, 28, 29, 30, 31]), (9, [5, 10, 11])]:
        for word in words:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered futex evidence accepted')
    for original, altered in [('RCX=0000000040000147', 'RCX=0000000040000146'),
                              ('RSI=0000000040007ff0', 'RSI=0000000040006ff0'),
                              ('RDI=0000000001250f00', 'RDI=0000000000050f00'),
                              ('R10=0000000000600000', 'R10=0000000000600004'),
                              ('RAX=0000000000000000', 'RAX=0000000000000001')]:
        idx = trace.index(original, trace.index('Servicing hardware INT=0x20'))
        try:
            snapshot(areas, regs, trace[:idx]+trace[idx:].replace(original, altered, 1), task)
        except ValueError:
            record['mutations_rejected'] += 1
        else:
            raise ValueError('altered clone register accepted')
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
                   switches=sum(r['switched'] for r in records), timed_wakes=78, forced_grants=78*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=60, retired_tickets=120, prior_regressions=74,
                   late_compares=sum(r.get('late_compares', 0) for r in records),
                   host_early_exits=64, host_parked_exits=64, host_late_compares=4096,
                   host_order_refusals=10496, host_order_ticks=256,
                   joins=sum(r.get('child_joins', 0) for r in records),
                   host_joins=256, host_join_mismatches=256, host_join_refusals=12385,
                   clones=sum(r.get('clones', 0) for r in records),
                   invalid_clones=sum(r.get('invalid_clone', 0) for r in records),
                   busy_clones=sum(r.get('busy_clone', 0) for r in records),
                   host_clones=64, host_clone_refusals=684,
                   futex_expired=sum(r.get('timeout_winner', 0) for r in records),
                   futex_time_refused=sum(r.get('rejected_time', 0) for r in records),
                   host_timed_active=81, host_timed_expired=19, host_timed_rejected=2732,
                   futex_parks=sum(r.get('waits', 0) for r in records),
                   futex_wakes=sum(r.get('wake_returns', 0) for r in records),
                   futex_eagain=sum(r.get('eagain', 0) for r in records),
                   futex_empty=sum(r.get('no_waiter', 0) for r in records),
                   futex_refusals=sum(r.get('refused_worker', 0) for r in records),
                   host_futex_pairs=34, host_futex_refusals=2142,
                   series_waits=sum(r.get('series_waits', 0) for r in records), rejected_series=2,
                   timeouts=sum(r.get('series_waits', int(r.get('waiting_ticks', 0) > 0)) for r in records),
                   host_series_waits=560, host_series_refusals=9685,
                   wait_interrupts=sum(r.get('waiting_ticks', 0) for r in records),
                   rejected_poll=4, immediate_poll=2, timer_checks=62, timer_refusals=29,
                   identity_returns=sum(r.get('identity_returns', 0) for r in records),
                   thread_exits=sum(r.get('thread_exit') is not None for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['order'], parent_sha256=join.PINS['join'], compiler_sha256=COMPILER,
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
    # Preserve the previous QMP and IRQ observers for every older disk.
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, order=PINS['order'])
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
    print('disk join order', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
