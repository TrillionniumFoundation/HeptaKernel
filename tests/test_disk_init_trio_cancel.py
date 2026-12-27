#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retire a parked parent when a worker exits the entire user thread group."""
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
import test_disk_init_thread_trio as trio
import test_disk_init_trio_quantum as quantum
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_trio_cancel import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'cancel.hepta': '72efdc9891eac006377269cfe98d2a16373a690a70ace303beea796136127b99',
    'cancel.raw.o': '155f223a59bf968b5eb9c89a70949c66e35461f3933a1080592020c05f59f3a7',
    'cancel': 'a2fad197a9bbfca255dcdf1a0e82f531269b28006d718beca70d4120471cde08',
    'cancel.elf': '0cc47cfebe3404bd2c62f771e21bb32445e53d3bc9e4f46cea68b3e9dec7b5d3',
    'cancel.o': 'cb935422bef0416398fe52df1cf8114d155382a1cc1b3ea08b687f4d9b430b3e',
    'longstop.bin': '0f20f6c2bd9e6b9b94f43e59ab0843f70267ca6344acc88cf189a9a6e44accc0',
    'shortstop.bin': '3a28bd7dbf789ae1a22f01c3869ebbf2e4fde1fe1e5a5756ae68f06e00c8f766',
    'untimedstop.bin': '5e0141592af91806742278f4011b7837c1acec5df326fcb830d007e8f3499e5e',
}
STOPS = dict(untimedstop=(3, 0), shortstop=(5, 1), longstop=(8, 60000000))
CASES = [(board+'-'+task, board, 'cancel', task) for board in ('pc', 'q35') for task in STOPS]
CASES += [(name, board, 'cancel', task) for name, board, _, task in delay.CASES]


def host_object(work, compiler):
    main = (work/'cancel.hepta').read_bytes()
    program = composer.once(main, b'exports(f0,f65)\n', b'exports(f0,f65,f73)\n')
    obj = run(compiler, input=program, cwd=work, env={'PATH': ''})
    (work/'cancel-observer.o').write_bytes(obj)
    for name in ('cancel-observer', 'cancel.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'cancel-observer.txtbin').read_bytes().startswith((work/'cancel.raw.txtbin').read_bytes()),
            'additional export changed guest code')


def candidate(work, compiler):
    program = compose((work/'expiry.hepta').read_bytes())
    (work/'cancel.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'cancel.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f65=native_disk_init_yield', 'cancel.raw.o', 'cancel.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'cancel.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'trio.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'cancel.elf', 'runtime.o', *objects,
        'many-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'cancel.elf', 'cancel', cwd=work)
    raw = {}
    for job, (rounds, nanos) in STOPS.items():
        run('as', '--64', '--defsym', f'rounds={rounds}', '--defsym', 'retry=0',
            '--defsym', f'nanos={nanos}',
            HERE/'fixtures/disk_init_trio_cancel.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = delay.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'cancel build '+name)
    require((work/'cancel.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'cancel.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'cancel.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x26f818, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x26f853,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x345017,
                    __wrap_native_disk_init_usercopy_frame=0x36908d, trio_state=0x4d2000,
                    trio_end=0x4d2100, __kernel_end=0x4d3000)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.process', 0x4145b0), ('.interrupt', 0x4c0f60), ('.clock_state', 0x4c1500),
                ('.packet', 0x480f60), ('.tasks', 0x4d1700)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_trio_cancel.c', 'cancel-observer.o', '-o', 'probe-cancel', cwd=work)
    expected = b'3 plain, 162 timed, 336 prior ticks, 162 late ticks, 45705 refusals\n'
    require(run(work/'probe-cancel') == expected, 'host cancellation checks')
    return raw, timed.stack_bounds(work/'cancel.elf', syms), controls


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    rounds, nanos = STOPS[task]
    since, actor = rounds-1, 2
    turn = since*3+actor-1
    ticks, live, last, counts, inactive = group.history(trace, rounds, since, 1)
    entries = 8+turn
    expected = list(prior.RUNTIME)
    expected[4:6] = [entries, entries-1]
    # The previous return restored the worker loop with RAX=0, without another gettid.
    expected[14] = 0
    expected[28] = 231
    terminal = old.syscall_frame(0x100+actor, live[1 if actor == 2 else 0], 0x40000707, 0x246, 231, 42)
    terminal[3], terminal[6] = rounds, since
    terminal[18] = (0x40006ff0, 0x40007ff0, 0x40005ff0)[actor-1]
    require(process == [1, 42, 231, 0] and request == terminal, 'group exit by live member')
    require(runtime == expected and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2560)
    parent = old.syscall_frame(0x101, live[0], 0x40000647, 0x246, 0, 1)
    parent[3] = parent[6] = rounds
    parent[5] = 0x600008 if nanos else 0
    parent[9:12] = [0x600000, 128, turn]
    inactive[0] = parent
    for slot, frame in enumerate(inactive):
        struct.pack_into('<20Q', expected, (512, 672, 2304)[slot], *frame)
    prior_slots = [0x0a010100, 0x09000200, 0x01000300]
    released = [0, 0, 0]
    for handoff in range(turn):
        slot = handoff % 3
        released[slot] = prior_slots[slot]
        prior_slots[slot] -= 1 << 16
        prior_slots[(slot+1) % 3] += 0x1010000
    prior_slots[0] |= 1
    key = prior_slots[actor-1]
    struct.pack_into('<3Q', expected, 0, *(ticket & ~65537 | 128 for ticket in prior_slots))
    start = ticks if nanos else 0
    deadline = start+1+(nanos+9999999)//10000000 if nanos else 0
    struct.pack_into('<8Q', expected, 832, 16, 2, 0, start, nanos, deadline, start, 3)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, turn, *released, 0, 0, 42, 231)
    mark = 0x54520000+ticks-35 if ticks > 35 else 0
    struct.pack_into('<12Q', expected, 2464, 0x5452494f, rounds, turn, released[0], key, mark,
                     actor, *prior_slots, 2, 0x47524f55)
    actual = struct.pack('<320Q', *sum(pages, []))
    require(actual == expected, 'group status, original tickets and three inactive tasks')
    return dict(irq0=ticks, quantum_ticks=counts, timer_handoffs=turn-4,
                switched=16+turn, yields=3, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3], exit_code=42,
                workspace_sha256=digest(actual), clones=2, group_caller=actor,
                stopped_siblings=2, identity_returns=turn, trio_handoffs=turn,
                waits=1, cancelled=1, aborted_deadline=int(bool(nanos)))


def verify(capture, name, board, image, task, disk_hash):
    if task not in STOPS:
        return delay.verify(capture, name, board, image, task, disk_hash)
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save), patch.object(old, 'AREAS', trio.extended_areas()):
        record = old.verify(capture, name, board, image, task, disk_hash)
    areas, regs, trace, _ = observed
    for page, words in [(3, range(64)), (4, range(48)), (7, range(24, 64)), (9, [0, 3, 6, 14, 18])]:
        for word in words:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered three-thread evidence accepted')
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
    marker = 'Servicing hardware INT=0x20\n'
    parts = trace.split(marker)
    for index in range(36, len(parts)):
        bad = parts.copy()
        bad[index] = bad[index].replace('RCX=00000000400005c7', 'RCX=00000000400005c6', 1)
        require(bad[index] != parts[index], 'missing loop site')
        try:
            snapshot(areas, regs, marker.join(bad), task)
        except ValueError:
            record['mutations_rejected'] += 1
        else:
            raise ValueError('altered interrupted task accepted')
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
                with patch.object(old, 'AREAS', trio.extended_areas() if (
                        task in STOPS or task in delay.TIMERS or task in park.WAITS or task in group.STOPS or task in quantum.QUANTA
                        or task in trio.TRIOS) else old.AREAS):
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
                   switches=sum(r['switched'] for r in records), timed_wakes=122, forced_grants=122*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=104, retired_tickets=234+sum(r.get('last_tid', 0) for r in records),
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
                   prior_regressions=118, exhausted=sum(r.get('exhausted', 0) for r in records),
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
                   image_sha256=PINS['cancel'], parent_sha256=delay.PINS['expiry'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, cancel=PINS['cancel'])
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
    print('disk trio cancel', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
