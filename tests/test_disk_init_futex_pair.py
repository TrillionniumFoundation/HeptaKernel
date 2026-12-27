#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run a private futex waiter and waker on two disk-init user contexts."""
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
import test_disk_init_poll_series as series
sys.path.insert(0, str(HERE.parent/'tools'))
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'futex-adapter.hepta': '16571d2d29aa48d31cb9fcce106bbfa6ea31f484871ddebc081ac174a709bd49',
    'futex-route.o': '5f2b6c3e19841d06b0c66cc1fd6fe3235b919b0b5d6e48ea14d14c99d21b26d0',
    'futex-route.raw.o': '3603d95a61ebc8a8895c3057fd62345459874e310f7dd8b54722f5c4b3165894',
    'futex.hepta': '7a60f98b2e44996ead9be3f8459ed021ebd88294ca1568757495756bac3b5ee2',
    'futex.raw.o': 'b4c584500756754225e9200e361200e6207d261205a8a15525f3d9571135410a',
    'futex.o': '292ff312f6879c93a1776e36500a6335ebd9feb2deebf5aa6fd579b119b0a4b0',
    'futex.elf': '35620141c5a755d01463328f277f1b1eab907de2496ac962dd27dcec9661e7c4',
    'futex': '1d94c8f889f1625b14c4b3c6c7bbf3b2fec585ce3ec275b3e33a23438397b27f',
    'notify.bin': '4010fc843e43239be5ca08eb1d55ee8ed9bdd26c8b95c031f1231cb042b20736',
    'unequal.bin': 'd1a7cf95072fb470bd79adc652ead821c36a46c3748f5a351d9f59acfcb4fe52',
    'different.bin': '3d01c028da192dcc3bb93cf73e280c09a968291f2b96efb0aa3734aaa1a29738',
    'stray.bin': 'f3f3b17ade0bab93d44430e0d95ad22910cb8ee695971f17d343d1711dfac3da',
}
VARIANTS = dict(notify=0, unequal=1, different=2, stray=3)
CASES = [(board+'-'+task, board, 'futex', task) for board in ('pc', 'q35') for task in VARIANTS]
CASES += [(name, board, 'futex', task) for name, board, _, task in series.CASES]


def candidate(work, compiler, views):
    program = composer.once((work/'series.hepta').read_bytes(), b'exports(f0,f31)\n', b'exports(f0,f40)\n')
    program += (HERE.parent/'src/disk_init_futex_pair_v1.inc.hepta').read_bytes()
    (work/'futex.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'futex.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f40=native_disk_init_yield', 'futex.raw.o', 'futex.o', cwd=work)
    adapter = (HERE.parent/'src/disk_init_yield_adapter_v1.hepta').read_bytes()
    start = adapter.index(b'block forward(')
    end = adapter.index(b'  status:u32 = call(', start)
    route = (HERE.parent/'src/disk_init_futex_route_v1.inc.hepta').read_bytes()
    adapter = adapter[:start]+route+adapter[end:]
    (work/'futex-adapter.hepta').write_bytes(adapter)
    raw_adapter = run(views, cwd=work, input=adapter, env={'PATH': ''})
    (work/'futex-route.raw.o').write_bytes(raw_adapter)
    run('objcopy', '--redefine-sym', 'native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
        '--redefine-sym', 'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame',
        'futex-route.raw.o', 'futex-route.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'futex.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'futex.elf', 'runtime.o', *objects,
        'futex-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'futex.elf', 'futex', cwd=work)
    raw = {}
    for job, value in VARIANTS.items():
        run('as', '--64', '--defsym', f'variant={value}',
            HERE/'fixtures/disk_init_futex_pair.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw


def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = series.build(args, work)
    views = work/'yieldcall-2'
    raw.update(candidate(work, compiler, views))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'futex build '+name)
    for name, exe, obj in [('futex', compiler, 'futex'), ('futex-adapter', views, 'futex-route')]:
        require((work/(obj+'.raw.o')).read_bytes() == run(exe, cwd=work,
                input=(work/(name+'.hepta')).read_bytes(), env={'PATH': ''}), 'repeat '+name)
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'futex.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x24b8c8, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x24b903,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x3210c7,
                    __wrap_native_disk_init_usercopy_frame=0x34445e)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    sections = [('.process', 0x4145b0), ('.packet', 0x480f60), ('.clock_state', 0x4c1500),
                ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_futex_pair.c', 'futex-route.raw.o', 'futex.o', '-o', 'probe-futex', cwd=work)
    require(run(work/'probe-futex') == b'34 matches, 34 unequal, 34 other keys, 34 repeats, 2142 refusals\n',
            'host word checks')
    return raw, threads.stack_bounds(work/'futex.elf', syms), controls


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    saved, last = prior.frames(trace, True)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    blocked, unequal = task == 'stray', task == 'unequal'
    woken = not blocked and not unequal
    steps = 2 if woken else int(blocked)
    entries = dict(notify=8, different=9, unequal=4, stray=5)[task]
    expect = list(prior.RUNTIME)
    expect[4:6] = [entries, entries-1]
    if blocked:
        expect[2:4] = [12, 22]
        expect[14:16] = [1, 1]
        expect[27:29] = [0, 0]
        terminal = old.syscall_frame(0x102, live[1], 0x40000249, 0x246, 202, 0x600000)
        terminal[0] = 0x103
        terminal[10:12] = [129, 1]
        ready = [0x0a000101, 0x0a010200]
        retired = [0, 0]
    else:
        expect[14] = (1 << 64)-11 if unequal else 0
        expect[28] = 231
        terminal = old.syscall_frame(0x101, live[0], 0x4000020c, 0x246, 231, 42)
        terminal[10:12] = [128, 0x81234566 if unequal else 0x81234567]
        generation = (10+int(woken)) << 24
        ready = [generation+0x180, generation+0x280]
        retired = [generation+0x10100, generation+0x10200]
    require(process == ([0]*4 if blocked else [1, 42, 231, 0]) and request == terminal,
            'process or futex terminal frame')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, 35, 1, 0, 36, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last, 'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if blocked else 0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    a = 0 if unequal else 0x0a010100
    b = 0x0a010200 if woken else 0
    if not unequal:
        saved[0] = old.syscall_frame(0x101, live[0], 0x400001e7, 0x246, 0, 0x600000)
        saved[0][10:12] = [128, 0x81234567]
        struct.pack_into('<6Q', expected, 848, 0x600000, 0, a, b, 0x81234567, 0)
    if woken:
        saved[1] = old.syscall_frame(0x102, live[1], 0x400001e7, 0x246, 0, 0x600000)
        saved[1][10:12] = [129, 1]
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, steps, a, b, *retired, 0, 0, 0 if blocked else 231)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'futex queue and switch records')
    return dict(irq0=35, switched=16+steps, yields=int(woken), syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=None if blocked else 42, workspace_sha256=digest(actual),
                waits=int(not unequal), wake_returns=int(woken), eagain=int(unequal),
                no_waiter=int(woken)+int(task == 'different'), refused_worker=int(blocked))


def verify(capture, name, board, image, task, disk_hash):
    if task not in VARIANTS:
        return series.verify(capture, name, board, image, task, disk_hash)
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save):
        record = old.verify(capture, name, board, image, task, disk_hash)
    areas, regs, trace, _ = observed
    for page, words in [(4, [9, 10, 11, 14, 29, 30, 31, 42, 44, 45, 46]),
                        (7, [24, 25, 26]), (9, [10, 11])]:
        for word in words:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered futex evidence accepted')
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
                   switches=sum(r['switched'] for r in records), timed_wakes=44, forced_grants=44*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=28, retired_tickets=56, prior_regressions=38,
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
                   image_sha256=PINS['futex'], parent_sha256=series.PINS['series'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, futex=PINS['futex'])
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
    print('disk futex pair', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
