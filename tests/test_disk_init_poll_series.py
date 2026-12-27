#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rearm a generation-checked wait up to 32 times inside disk-init PID 1."""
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
import test_disk_init_poll_wait as poll
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_disk_init_poll_series as chain
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'series.hepta': 'da31623629d2dde912b8a33d3e92d5ce055c089c739d70eebd86b843264a6bd2',
    'series.raw.o': '8dd9d0ddaa85c39f564509aa23cf0c96248b5d2ef79d1fd0db6c5098a5084f21',
    'series.o': '3b2c6ab30c250cef498250b4bca0f50f48e09d48d09c6f8338b7018bd3d74bdc',
    'series.elf': '1b8a23945219a6b8c1c3f0beae572c845b596215bb204dbef3b25ef86f6401d4',
    'series': '69d1487b5d32a5be541a1f3969f872000897bad334799cfcdaaf3844b1e92ca9',
    'twice.bin': '11df8445050505b5afe6817f6e1aa59cf07a948f396efae82c175adc65fd8684',
    'edge.bin': '6c1399af90d05e43dcf57465f34bcfd0c6e990be81c03dbb0a53cbe89347350b',
    'longest.bin': '2529c2c17e08f70266ec056addeb28e3f114aaa5153bc5b748806e0abf6bda48',
    'exhausted.bin': 'f3045eca080da7e9f8ab74ea0eaf46f0b567a986a09a917795d784edc1e60f77',
}
ROUNDS = dict(twice=2, edge=11, longest=32, exhausted=33)
CASES = [(board+'-'+task, board, 'series', task) for board in ('pc', 'q35') for task in ROUNDS]
CASES += [(name, board, 'series', task) for name, board, _, task in poll.CASES]


def host_object(work, compiler):
    main = (work/'series.hepta').read_bytes()
    data = composer.once(main, b'exports(f0,f31)\n', b'exports(f0,f31,f32)\n')
    raw = run(compiler, input=data, cwd=work, env={'PATH': ''})
    (work/'observer.o').write_bytes(raw)
    for name in ('observer', 'series.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'observer.txtbin').read_bytes().startswith((work/'series.raw.txtbin').read_bytes()),
            'extra observation export changed guest code')


def candidate(work, compiler):
    program = chain.compose((work/'poll.hepta').read_bytes(), chain.SERIES.read_bytes())
    (work/'series.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'series.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f31=native_disk_init_yield', 'series.raw.o', 'series.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'series.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'series.elf', 'runtime.o', *objects,
        'route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'series.elf', 'series', cwd=work)
    raw = {}
    for job, rounds in ROUNDS.items():
        run('as', '--64', '--defsym', f'rounds={rounds}',
            HERE/'fixtures/disk_init_poll_series.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw


def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = poll.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'native yield build '+name)
    require((work/'series.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'series.hepta').read_bytes(), env={'PATH': ''}), 'repeat compiler')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'series.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x2485c1, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x2485fc,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x31ddb7,
                    __wrap_native_disk_init_usercopy_frame=0x340c04)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.interrupt', 0x4c0f60), ('.packet', 0x480f60),
                ('.tasks', 0x4d1700), ('.clock_state', 0x4c1500)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-z,noexecstack', *options, HERE/'fixtures/disk_init_poll_series.c',
        'observer.o', '-o', 'model', cwd=work)
    require(run(work/'model') == b'560 waits, 6324 stale arm and 3360 stale wake refusals, 1 round limit\n',
            'host timer checks')
    return raw, threads.stack_bounds(work/'series.elf', syms), controls


def snapshot(areas, cpu_text, trace, task, *, clock_durations=None):
    if task not in ROUNDS:
        return poll.snapshot(areas, cpu_text, trace, task)
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    budget = ROUNDS[task]
    completed = min(32, budget)
    rejected = budget > completed
    delays = [budget-j for j in range(completed)]
    if clock_durations is None:
        durations = [1+(delay+9)//10 for delay in delays]
    else:
        require(len(clock_durations) == completed and
                all(type(n) is int and 0 < n <= 16 for n in clock_durations), 'clock history')
        durations = clock_durations
    count = len(prior.SLOTS)+sum(durations)
    with patch.object(prior, 'SLOTS', list(prior.SLOTS)+[1]*sum(durations)):
        saved, last = prior.frames(trace, True)
    live = saved[0][1]+int(saved[0][15] in (0x40000180, 0x4000018a))
    expect = list(prior.RUNTIME)
    entries = 3+completed
    expect[4:6] = [entries, entries-1]
    expect[14] = 0
    generation = (10+completed) << 24
    old_generation = generation-(1 << 24)
    if rejected:
        expect[2:4] = [12, 22]
        expect[15] = 1
        expect[27:29] = [0, 0]
        terminal = old.syscall_frame(0x101, live, 0x400001e7, 0x246, 7)
        terminal[3] = 1
        ready = [generation+0x10100, old_generation+0x200]
        retired = [0, 0]
    else:
        expect[28] = 231
        terminal = old.syscall_frame(0x101, live, 0x4000020c, 0x246, 231, 42)
        ready = [generation+0x180, generation+0x280]
        retired = [generation+0x10100, generation+0x10200]
    terminal[11] = 1
    require(process == ([0]*4 if rejected else [1, 42, 231, 0]) and request == terminal,
            'series terminal status')
    require(runtime == expect and faults == [0]*32, 'series runtime')
    require(irq == [1, count, 1, 0, count+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'series IRQ record')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if rejected else 0x100529, RSP=0x480f20,
                 R12=int(rejected), R13=1, R14=live, R15=0x101).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'series terminal CPU')
    expected = bytearray(2304)
    saved[0] = old.syscall_frame(0x101, live, 0x400001e7, 0x246, 0)
    saved[0][3] = saved[0][11] = delays[-1]
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<8Q', expected, 832, 16, 2, 0, count-durations[-1], count, count, delays[-1], count)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, completed*2, old_generation+0x10100, old_generation+0x10200,
                     *retired, 0, budget, 0 if rejected else 231)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'series generation and timeout history')
    return dict(irq0=count, switched=16+completed*2, yields=0, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=None if rejected else 42, series_waits=completed, waiting_ticks=sum(durations),
                generation=10+completed, workspace_sha256=digest(actual))


def verify(capture, name, board, image, task, disk_hash):
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save):
        record = old.verify(capture, name, board, image, task, disk_hash)
    if task in ROUNDS or task in poll.DELAYS:
        areas, regs, trace, _ = observed
        for page, word in [(4, 3), (4, 11), (4, 43), (4, 44), (4, 45), (4, 46), (4, 47), (7, 25), (7, 26), (7, 30), (9, 11)]:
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
                   switches=sum(r['switched'] for r in records), timed_wakes=36, forced_grants=36*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=22, retired_tickets=44, prior_regressions=30,
                   series_waits=sum(r.get('series_waits', 0) for r in records), rejected_series=2,
                   timeouts=sum(r.get('series_waits', int(r.get('waiting_ticks', 0) > 0)) for r in records),
                   host_series_waits=560, host_series_refusals=9685,
                   wait_interrupts=sum(r.get('waiting_ticks', 0) for r in records),
                   rejected_poll=4, immediate_poll=2, timer_checks=62, timer_refusals=29,
                   identity_returns=sum(r.get('identity_returns', 0) for r in records),
                   thread_exits=sum(r.get('thread_exit') is not None for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['series'], parent_sha256=poll.PINS['poll'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, series=PINS['series'])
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
    print('disk poll series', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
