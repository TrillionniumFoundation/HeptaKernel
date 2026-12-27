#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retire grouped threads during queueing, after partial wake or before resume."""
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
import test_disk_init_clone_pair as clone
import test_disk_init_thread_trio as trio
import test_disk_init_trio_quantum as quantum
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_quad_cancel import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'detach': 'e1a4346f81150bfc0cbe2ef6280db97287876587a292e6a233f6158a0b7be744',
    'detach.elf': 'f340364b7766cc43c17a1e539dd2dc7e5de7dd507b43c6a3bbd664b5f8c3a9fb',
    'detach.hepta': 'aab986a577136b8c7878c01b119592472ce0f7a4df2199a90cc75a4abf4d33c2',
    'detach.o': 'df8d438d8a4cb6ff02e22d1b11501d89939396ca93d7807ab33f3d2282adf813',
    'detach.raw.o': 'ea6aea67bb46050defa5ba36e100b33f4722aca0d60dd4113474a9b5739051a2',
    'stopboth.bin': '9010f90843a61b0d75039f774118e406f340b1b0cfb37a47417130f40822a296',
    'stopone.bin': 'ef0e22cc4ee86c56280b4679566fe1133859a7506ddbf05abeb0a6ac00abde5f',
    'stopready.bin': '02b1ca681f09b5cf059600273f84b0f977504e28c579ea431f1cea74f169c30f',
    'stoptail.bin': '7e480c20ec181fb2a1026addb77168d0eaa5d2f5d156cf8a3235c399c8d5d07d',
}
CUTS = dict(stopone=(2, 1), stopboth=(3, 1), stoptail=(4, 1), stopready=(4, 2))
CASES = [(board+'-'+task, board, 'detach', task) for board in ('pc', 'q35') for task in CUTS]
CASES += [(name, board, 'detach', task) for name, board, _, task in waiting.CASES]


def candidate(work, compiler):
    program = compose((work/'fifo.hepta').read_bytes())
    (work/'detach.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'detach.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f65=native_disk_init_yield', 'detach.raw.o', 'detach.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'detach.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'quad.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'detach.elf', 'runtime.o', *objects,
        'many-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'detach.elf', 'detach', cwd=work)
    raw = {}
    for job, (actor, quota) in CUTS.items():
        run('as', '--64', '--defsym', 'rounds=3', '--defsym', 'retry=0',
            '--defsym', f'actor={actor}', '--defsym', f'quota={quota}',
            HERE/'fixtures/disk_init_quad_cancel.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = waiting.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'detach build '+name)
    require((work/'detach.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'detach.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'detach.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x276a29, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x276a64,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x34c227,
                    __wrap_native_disk_init_usercopy_frame=0x37029d, trio_state=0x4d2000,
                    trio_end=0x4d2100, quad_state=0x4d2100, quad_end=0x4d2200, __kernel_end=0x4d3000)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    sections = [('.interrupt', 0x4c0f60), ('.clock_state', 0x4c1500),
                ('.process', 0x4145b0), ('.packet', 0x480f60), ('.tasks', 0x4d1700)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_quad_cancel.c', 'detach.raw.o', '-o', 'probe-detach', cwd=work)
    expected = b'4 groups, 4 cancelled, 3 notified, 1317 refusals\n'
    require(run(work/'probe-detach') == expected, 'host live group exit checks')
    return raw, timed.stack_bounds(work/'detach.elf', syms), controls


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    actor, quota = CUTS[task]
    turn = 4+actor-1
    saved, last = clone.frames(trace, list(prior.SLOTS), False)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    entries = 6+2*turn+int(actor == 4)
    expected = list(prior.RUNTIME)
    expected[4:6] = [entries, entries-1]
    expected[14] = actor
    expected[28] = 231
    stacks = (0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0)
    counters = (live[0], live[1], live[0], live[0])
    terminal = old.syscall_frame(0x100+actor, counters[actor-1], 0x40000707, 0x246, 231, 42)
    terminal[3], terminal[6], terminal[18] = 3, 1, stacks[actor-1]
    require(process == [1, 42, 231, 0] and request == terminal, 'group exit and cancelling task')
    require(runtime == expected and faults == [0]*32, 'runtime transition')
    require(irq == [1, 35, 1, 0, 36, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2816)
    tickets = [0x0a010100, 0x09000200, 0x01000300, 0x01000400]
    released = [0, 0, 0, 0]
    receipt = [0, 0, 0, 0]
    notified = quota if actor == 4 else 0
    parked = min(actor-1, 2)
    # Replay each handoff independently, including the original WAIT bits.
    for step in range(turn):
        slot = step % 4
        if step == 6:
            for waiter in range(notified):
                tickets[waiter] &= ~1
        frame = old.syscall_frame(0x101+slot, counters[slot], 0x40000647, 0x246, 0, slot+1)
        frame[3], frame[6], frame[18] = 3, step//4+1, stacks[slot]
        released[slot] = tickets[slot]
        tickets[slot] -= 65536
        if step >= 4:
            receipt[slot] = released[slot]
            if slot < 2:
                tickets[slot] |= 1
                frame[9:12] = [0x600000, 128, 0xcafe]
        struct.pack_into('<20Q', expected, (512, 672, 2304, 2560)[slot], *frame)
        tickets[(slot+1) % 4] += 0x1010000
    key = tickets[actor-1]
    struct.pack_into('<4Q', expected, 0, *(ticket & ~65537 | 128 for ticket in tickets))
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, turn, *released[:3], 0, 0, 42, 231)
    struct.pack_into('<12Q', expected, 2464, 0x51554144, 3, turn+1, key, key, 0,
                     actor, *tickets[:3], 3, 0x47524f55)
    struct.pack_into('<2Q', expected, 2720, released[3], tickets[3])
    struct.pack_into('<9Q', expected, 2744, 8+actor-1, *receipt, notified, 0, 0, 0xcafe)
    actual = struct.pack('<352Q', *sum(pages, []))
    require(actual == expected, 'four terminal entries, cancelled waits and wake counts')
    return dict(irq0=35, switched=16+turn, yields=turn-parked, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3], exit_code=42,
                workspace_sha256=digest(actual), clones=3, group_caller=actor,
                stopped_siblings=3, identity_returns=turn+1, quad_handoffs=turn,
                waits=parked, wake_returns=notified, cancelled=parked-notified,
                ready_at_exit=notified, parked_at_exit=parked-notified)


def verify(capture, name, board, image, task, disk_hash):
    if task not in CUTS:
        return waiting.verify(capture, name, board, image, task, disk_hash)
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
                if (task in CUTS or task in waiting.QUEUES or task in quartet.STOPS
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
                   switches=sum(r['switched'] for r in records), timed_wakes=156, forced_grants=156*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=138, retired_tickets=370+sum(r.get('last_tid', 0) for r in records),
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
                   prior_regressions=150, exhausted=sum(r.get('exhausted', 0) for r in records),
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
                   image_sha256=PINS['detach'], parent_sha256=waiting.PINS['fifo'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, detach=PINS['detach'])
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
    print('disk quad cancel', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
