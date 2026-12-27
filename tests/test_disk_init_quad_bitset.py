#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select the first matching futex waiters with private bitset operations."""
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
import test_disk_init_thread_exit as threads
import test_disk_init_group_stop as group
import test_disk_init_trio_futex as park
import test_disk_init_trio_timeout as delay
import test_disk_init_trio_cancel as cancel
import test_disk_init_thread_quad as members
import test_disk_init_quad_quantum as slices
import test_disk_init_quad_stop as quartet
import test_disk_init_quad_futex as waiting
import test_disk_init_quad_cancel as ending
import test_disk_init_quad_timeout as timed_tail
import test_disk_init_clone_pair as clone
import test_disk_init_thread_trio as trio
import test_disk_init_trio_quantum as quantum
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_quad_bitset import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'filter': 'a3e9dfe7137e3207cabd22d41ce14b26c667b0a6ab3c7169b6d4670ddd8eb232',
    'filter.elf': 'a94bb700915f66b494ba3173e3fac0a42481ffe7939c0e6ef6ce648a9f27c2f5',
    'filter.hepta': '88aa09e428e0eff48a77fd8f88f0090cb956f7c25b358483631b5151ec789e4e',
    'filter.o': 'f79a82140d0f680e3d9c88da440e26d07817332b2fdfe121ab61f89e819d7c2f',
    'filter.raw.o': '8d16515b11845c9e1e425554a79ae40c2353d702e7cc12b48595d02a2e837a6d',
    'maskboth.bin': '5717780d8cbaa4339fbc8eb08d912471cfca69f52b6d35ca0dcaa743b52832e7',
    'maskfifo.bin': 'b20e52f4bac92a1567027fb3df01fad86e24bd01e68edf836b1beeef0be0aafd',
    'maskfirst.bin': '0d5fef0eb0941ed73d1815eb5437c86fa2856fb9d433ff3c0a70787b4875dae8',
    'maskhigh.bin': 'c60d9ffcaa342bd884ae1c8bf1a016d08114adad65e21e41a743642e85417953',
    'maskneither.bin': '2567a7c6e42c6e8063ffdfa67d283d44f7b28d3ea02f386926b1614631c21c9a',
    'masksecond.bin': '5c89de8f92bc30e2ca365d102719723470f03ba3b1ab6d4463eeda6e8fb38326',
}
# First and second wait masks, first wake mask, first quota, try empty masks.
MASKS = dict(maskfirst=(1, 2, 1, 2, 0), masksecond=(1, 2, 2, 2, 0),
             maskneither=(3, 2, 4, 2, 0), maskboth=(3, 2, 2, 2, 0),
             maskfifo=(3, 2, 2, 1, 0), maskhigh=(0x80000000, 1, 0x80000000, 1, 1))
CASES = [(board+'-'+task, board, 'filter', task) for board in ('pc', 'q35') for task in MASKS]
CASES += [(name, board, 'filter', task) for name, board, _, task in timed_tail.CASES]


def selected(head, tail, mask, quota):
    return [i for i, request in enumerate((head, tail)) if request & mask][:quota]


def candidate(work, compiler):
    program = compose((work/'tail.hepta').read_bytes())
    (work/'filter.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'filter.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f65=native_disk_init_yield', 'filter.raw.o', 'filter.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'filter.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'quad.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'filter.elf', 'runtime.o', *objects,
        'many-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'filter.elf', 'filter', cwd=work)
    raw = {}
    for job, (head, tail, mask, quota, empty) in MASKS.items():
        count = len(selected(head, tail, mask, quota))
        run('as', '--64', '--defsym', 'rounds=3', '--defsym', 'retry=0',
            '--defsym', f'head={head}', '--defsym', f'tail={tail}',
            '--defsym', f'mask={mask}', '--defsym', f'quota={quota}',
            '--defsym', f'first={count}', '--defsym', f'empty={empty}',
            HERE/'fixtures/disk_init_quad_bitset.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = timed_tail.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'filter build '+name)
    require((work/'filter.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'filter.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'filter.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x27c07b, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x27c0b6,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x351877,
                    __wrap_native_disk_init_usercopy_frame=0x3758ed, trio_state=0x4d2000,
                    trio_end=0x4d2100, quad_state=0x4d2100, quad_end=0x4d2200, __kernel_end=0x4d3000)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    sections = [('.process', 0x4145b0), ('.packet', 0x480f60), ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_quad_bitset.c', 'many-route.raw.o', 'filter.o', '-o', 'probe-filter', cwd=work)
    expected = (b'648 runs, selections 72/228/108/240, 2592 invalid masks, 1296 waits, 1296 mismatches, '
                b'1296 notified, 312 empty, 7776 handoffs, 8424 ids, 1944 exits, 1454184 refusals\n')
    require(run(work/'probe-filter') == expected, 'host bitset wake checks')
    return raw, timed.stack_bounds(work/'filter.elf', syms), controls


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    head, tail, mask, quota, empty = MASKS[task]
    rounds = 3
    saved, last = clone.frames(trace, list(prior.SLOTS), False)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    entries = 8+8*rounds+4*empty
    expected = list(prior.RUNTIME)
    expected[4:6] = [entries, entries-1]
    expected[14] = 1
    expected[28] = 231
    terminal = old.syscall_frame(0x101, live[0], 0x40000707, 0x246, 231, 42)
    terminal[3] = terminal[6] = rounds
    require(process == [1, 42, 231, 0] and request == terminal, 'group exit and survivor')
    require(runtime == expected and faults == [0]*32, 'runtime transition')
    require(irq == [1, 35, 1, 0, 36, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2816)
    counters = (live[0], live[1], live[0], live[0])
    for slot, sp in enumerate((0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0)):
        addr = 0x40000687 if slot else 0x40000647
        frame = old.syscall_frame(0x101, counters[slot], addr, 0x246, 60 if slot else 0, slot+1)
        frame[0] = 0x101+slot
        frame[3] = frame[6] = rounds
        frame[18] = sp
        struct.pack_into('<20Q', expected, (512, 672, 2304, 2560)[slot], *frame)
    tickets = [(gen+rounds) << 24 | (index+1) << 8 | 65536 for index, gen in enumerate((10, 9, 1, 1))]
    struct.pack_into('<4Q', expected, 0, *(ticket-65536+128 for ticket in tickets))
    chosen = selected(head, tail, mask, quota)
    pending = sum(1 << i for i in range(2) if i not in chosen)
    struct.pack_into('<8Q', expected, 832, 16, 2, 4 | pending, 0, head, tail,
                     quota << 32 | mask, 0x2ffffffff)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, rounds*4, tickets[0]-(1 << 24), tickets[1], tickets[2],
                     2, 3, 42, 231)
    struct.pack_into('<5Q', expected, 2464, 0x51554144, rounds, 4*rounds+1, tickets[0], tickets[0])
    struct.pack_into('<3Q', expected, 2720, tickets[3], 0, 4)
    first = len(chosen)
    struct.pack_into('<9Q', expected, 2744, 4, 0x0b010100, 0x0b010200, 0x03010300,
                     0x03010400, first, 2-first, 0, 0xcafe)
    actual = struct.pack('<352Q', *sum(pages, []))
    require(actual == expected, 'masked waits, counted wakes and four terminal tickets')
    return dict(irq0=35, switched=16+4*rounds, yields=4*rounds-5, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3], exit_code=42,
                workspace_sha256=digest(actual), clones=3, thread_exit=4,
                waits=2, wake_returns=2, no_waiter=int(first in (0, 2)),
                bitset_empty_masks=4*empty, first_matching_slots=chosen,
                first_count=first, second_count=2-first,
                thread_retirements=3, identity_returns=4*rounds+1, quad_handoffs=4*rounds)


def verify(capture, name, board, image, task, disk_hash):
    if task not in MASKS:
        return timed_tail.verify(capture, name, board, image, task, disk_hash)
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save), patch.object(old, 'AREAS', members.extended_areas()):
        record = old.verify(capture, name, board, image, task, disk_hash)
    areas, regs, trace, _ = observed
    for page, words in [(3, range(64)), (4, range(48)), (7, range(24, 96)), (9, [0, 3, 6, 14, 18])]:
        for word in words:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered four-thread evidence accepted')
    for original, altered in [('RCX=0000000040000147', 'RCX=0000000040000146'),
                              ('RSI=0000000040007ff0', 'RSI=0000000040006ff0'),
                              ('RDI=0000000000050f00', 'RDI=0000000000050e00'),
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
                areas = old.AREAS
                if (task in MASKS or task in timed_tail.DEADLINES or task in ending.CUTS
                        or task in waiting.QUEUES or task in quartet.STOPS
                        or task in slices.SLICES or task in members.QUADS):
                    areas = members.extended_areas()
                elif (task in cancel.STOPS or task in delay.TIMERS or task in park.WAITS
                      or task in group.STOPS or task in quantum.QUANTA or task in trio.TRIOS):
                    areas = trio.extended_areas()
                with patch.object(old, 'AREAS', areas):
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
                   switches=sum(r['switched'] for r in records), timed_wakes=176, forced_grants=176*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=158, retired_tickets=450+sum(r.get('last_tid', 0) for r in records),
                   trio_handoffs=sum(r.get('trio_handoffs', 0) for r in records),
                   host_trio_handoffs=108, host_trio_ids=116, host_trio_exits=16, host_trio_refusals=13268,
                   quantum_ticks=[sum(r['quantum_ticks'][i] for r in records if 'quantum_ticks' in r)
                                  for i in range(3)],
                   timer_handoffs=sum(r.get('timer_handoffs', 0) for r in records),
                   host_quantum_switches=30, host_quantum_resumes=30, host_quantum_refusals=8210,
                   host_quantum_ticks=70, host_quantum_exits=6,
                   host_early_groups=30, host_sibling_retirements=60, host_group_refusals=7140,
                   stopped_siblings=sum(r.get('stopped_siblings', 0) for r in records),
                   host_trio_waits=3, host_trio_compares=3, host_trio_futex_refusals=2085,
                   host_trio_wakes=3, host_trio_empty=9,
                   second_wakes=sum(r.get('second_wake', 0) for r in records),
                   host_trio_notified=81, host_trio_expired=18, host_trio_timer_errors=9801,
                   host_trio_timer_ticks=249, host_trio_late=315,
                   trio_timer_ticks=sum(r.get('trio_timer_ticks', 0) for r in records),
                   trio_notifications=sum(r.get('trio_notification', 0) for r in records),
                   host_cancel_plain=3, host_cancel_timed=162, host_cancel_ticks=336,
                   host_cancel_late=162, host_cancel_refusals=45705,
                   cancelled=sum(r.get('cancelled', 0) for r in records),
                   cancelled_timers=sum(r.get('aborted_deadline', 0) for r in records),
                   quad_handoffs=sum(r.get('quad_handoffs', 0) for r in records),
                   host_quad_handoffs=144, host_quad_ids=152, host_quad_exits=24, host_quad_refusals=20344,
                   quad_ticks=[sum(r['quad_ticks'][i] for r in records if 'quad_ticks' in r)
                               for i in range(4)],
                   host_slice_ticks=80, host_slice_switches=40, host_slice_resumes=40,
                   host_slice_exits=9, host_slice_refusals=10360,
                   host_quad_stops=40, host_quad_siblings=120, host_quad_stop_refusals=10480,
                   host_fifo_waits=12, host_fifo_mismatches=12, host_fifo_notified=12,
                   host_fifo_empty=5, host_fifo_refusals=13446,
                   first_fifo_wake=sum(r.get('first_count', 0) for r in records),
                   second_fifo_wake=sum(r.get('second_count', 0) for r in records),
                   host_detach_groups=4, host_detach_waits=4, host_detach_notified=3,
                   host_detach_refusals=1317,
                   ready_at_exit=sum(r.get('ready_at_exit', 0) for r in records),
                   parked_at_exit=sum(r.get('parked_at_exit', 0) for r in records),
                   host_tail_wins=81, host_tail_expired=18, host_tail_ticks=249, host_tail_late=216,
                   host_tail_refusals=235980,
                   tail_expired=sum(r.get('timed_tail_winner', 0) for r in records),
                   tail_ticks=sum(r.get('tail_ticks', 0) for r in records),
                   host_bitset_trials=648, host_bitset_choices=[72, 228, 108, 240],
                   host_bitset_empty_masks=2592, host_bitset_refusals=1454184,
                   bitset_empty_masks=sum(r.get('bitset_empty_masks', 0) for r in records),
                   prior_regressions=166, exhausted=sum(r.get('exhausted', 0) for r in records),
                   additional_joins=sum(r.get('resumed_parent', 0) for r in records),
                   host_successors=62, host_ticks=248, host_exhausted=4, host_series_errors=25048,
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
                   thread_exits=sum(r.get('thread_retirements', int(r.get('thread_exit') is not None))
                                    for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['filter'], parent_sha256=timed_tail.PINS['tail'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, filter=PINS['filter'])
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
    print('disk quad bitset', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
