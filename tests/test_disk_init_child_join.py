#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publish and clear a shared child TID and resume its parent through a private futex."""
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
import test_disk_init_clone_pair as clone
import test_disk_init_thread_exit as threads
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_child_join import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'join.hepta': '9bc169c80f19bfea7a5fff0935d8cf0a9616271730b9cfe5a4cfced9cafd2178',
    'join.raw.o': 'b674ef18909b0ee42382388cf4b945e8661c429b4d5f73511243254b856bf75c',
    'join.o': '73967c24c0a477f55d8e8a4a129cd8a0c3690818c314b28842d15bb79c49cec9',
    'join.elf': '7805dd25cd61c857dc8fe1b7e1a49299afed5ed858cb27b46bedd562134d5bb1',
    'join': '55728759f8b825f0f797156b65121a86a287dd8809c07eec610a0e18c9f2d174',
    'join-adapter.hepta': '4bc34990e153f54f1663934d1e9d5dbf47eadd3939f44f51bc49d40fcb251854',
    'join-route.raw.o': 'ae0187750a3a8377aefba772f849ee0b8be95410f0097aeb2b37c1fe9fb9b414',
    'join-route.o': '4d69355ee2790d13ca2026a449566ed0f281578349986d8f7b5835c1ccb84c5d',
    'joined.bin': 'd41f921724950eba2ae7df393cb6d2d8040ecb1c39f13db7e61e2a1a937b0085',
    'address.bin': '783d6fc5115c80bcbef8e5075290735a3bfb0483cc18c43bd414887536011639',
    'mismatch.bin': '508236670cac5186f67848a7467da3796a0dcec55dd7ec9180d3edebaab48a35',
}
JOINS = dict(joined=(0, 17), address=(1, 255), mismatch=(2, 513))
CASES = [(board+'-'+task, board, 'join', task) for board in ('pc', 'q35') for task in JOINS]
CASES += [(name, board, 'join', task) for name, board, _, task in clone.CASES]


def candidate(work, compiler, views):
    program, adapter = compose((work/'clone.hepta').read_bytes(),
                               (work/'timed-adapter.hepta').read_bytes())
    (work/'join.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'join.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f52=native_disk_init_yield', 'join.raw.o', 'join.o', cwd=work)
    (work/'join-adapter.hepta').write_bytes(adapter)
    raw_adapter = run(views, cwd=work, input=adapter, env={'PATH': ''})
    (work/'join-route.raw.o').write_bytes(raw_adapter)
    run('objcopy', '--redefine-sym', 'native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
        '--redefine-sym', 'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame',
        'join-route.raw.o', 'join-route.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'join.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'join.elf', 'runtime.o', *objects,
        'join-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'join.elf', 'join', cwd=work)
    raw = {}
    for job, (variant, result) in JOINS.items():
        run('as', '--64', '--defsym', f'variant={variant}', '--defsym', f'result={result}',
            HERE/'fixtures/disk_init_child_join.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = clone.build(args, work)
    views = work/'yieldcall-2'
    raw.update(candidate(work, compiler, views))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'join build '+name)
    for name, exe, obj in [('join', compiler, 'join'), ('join-adapter', views, 'join-route')]:
        require((work/(obj+'.raw.o')).read_bytes() == run(exe, cwd=work,
                input=(work/(name+'.hepta')).read_bytes(), env={'PATH': ''}), 'repeat '+name)
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'join.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x25233a, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x252375,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x327b37,
                    __wrap_native_disk_init_usercopy_frame=0x34baa8)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    sections = [('.process', 0x4145b0), ('.packet', 0x480f60), ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_child_join.c', 'join-route.raw.o', 'join.o', '-o', 'probe-join', cwd=work)
    require(run(work/'probe-join') == b'256 joins, 256 mismatches, 12385 refusals\n',
            'host child join')
    return raw, timed.stack_bounds(work/'join.elf', syms), controls


def frames(trace, slots):
    marker = 'Servicing hardware INT=0x20\n'
    n = len(slots)
    require(trace.count('Servicing hardware INT=') == trace.count('v=') == trace.count(marker) == n
            and 'check_exception' not in trace and 'Triple fault' not in trace, 'delivery count')
    counters = [0, 0]
    saved = [None, None]
    for i, body in enumerate(trace.split(marker)[1:]):
        rows = body.splitlines()
        require(len(rows) == 21, 'event size')
        cpu = prior.registers(body)
        slot = slots[i]
        ip = cpu['RIP']
        offsets = (0, 3, 7, 10)
        identify = slot+0x101
        sp = 0x40006ff0+slot*4096
        result = 0 if slot else 2
        expected = (f'{i:6}: v=20 e=0000 i=0 cpl=3 IP=0043:{ip:016x} pc={ip:016x} '
                    f'SP=003b:{sp:016x} env->regs[R_EAX]={result:016x}')
        require(rows[0] == expected and ip-0x40000180 in offsets and
                cpu['CPL'] == 3 and cpu['HLT'] == 0 and 'GS =0000 0000000000000000' in body,
                'interrupt provenance')
        require(cpu['R14'] > counters[slot] and cpu['RFL'] & ~0x8d5 == 0x202, 'progress or flags')
        counters[slot] = cpu['R14']
        frame = [identify, counters[slot], 0, 0, 0x246, 0x600000, 0, 0, 0, 0x1250f00, 0x40007ff0, 0,
                 0x40000147, 0, result, ip, 0x43, cpu['RFL'], sp, 0x3b]
        require([cpu[k] for k in prior.REGS] == frame, 'user register identity')
        frame[17] |= 1 << 16  # resume flag in the pushed hardware frame
        saved[slot] = frame
    return saved, frame


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    variant, exit_status = JOINS[task]
    ticks = 35
    saved, last = frames(trace, list(prior.SLOTS))
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    entries = 7+int(variant != 0)
    expect = list(prior.RUNTIME)
    expect[4:6] = [entries, entries-1]
    expect[14] = 1
    expect[28] = 231
    parity = 0x202 | (4 if not (live[0] & 255).bit_count() % 2 else 0)
    terminal = old.syscall_frame(0x101, live[0], 0x400002a4, parity, 231, 42)
    ready = [0x0b000180, 0x0a000280]
    terminal[10:12] = [128, 2]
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
    saved[0][10:12] = [128, 2]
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
    return dict(irq0=ticks, switched=18, yields=0,
                syscall_entries=runtime[4], syscall_returns=runtime[5], tag=terminal[0],
                diagnostic=runtime[3], exit_code=42, workspace_sha256=digest(actual),
                waits=1, clones=1, invalid_clone=int(variant == 1), eagain=int(variant == 2),
                thread_exit=exit_status & 255, identity_returns=1, child_joins=1)


def verify(capture, name, board, image, task, disk_hash):
    if task not in JOINS:
        return clone.verify(capture, name, board, image, task, disk_hash)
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
                   switches=sum(r['switched'] for r in records), timed_wakes=72, forced_grants=72*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=54, retired_tickets=108, prior_regressions=68,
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
                   image_sha256=PINS['join'], parent_sha256=clone.PINS['clone'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, join=PINS['join'])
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
    print('disk child join', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
