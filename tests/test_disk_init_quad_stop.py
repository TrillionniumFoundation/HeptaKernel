#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exit a four-thread user group from any active member."""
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
import test_disk_init_clone_pair as clone
import test_disk_init_thread_trio as trio
import test_disk_init_trio_quantum as quantum
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_quad_stop import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'quartet.hepta': 'b27c06772988a5a8f80f31fea8823de4930fdca50db6bee378d6c17cdb7461a6',
    'quartet.raw.o': 'f5aa04c1687cc32dcc6a34e823e0881bee92a9ab85f479b1da7451433d579ad2',
    'quartet': 'f0e6cc5fc3bb5721f21780b4112ca81fbcee118005901b1614493108ccbe2723',
    'quartet.elf': 'd12cdc2392753941f9449f000fb3e8c8c2bce0c49f6d042eb3ea6468b236dbc1',
    'quartet.o': '44c50b94108977e302a51910842de3aaae7a3d8b55b5b2dba6987a1122d55ee2',
    'stopfirst.bin': 'aaf8cde1d41a0e7a01d593411178870cbd4bb9008d4b2c5b3102388969af43da',
    'stopfourth.bin': 'ba8cfc5795b251ce56e6363faa7dad81b0e6c41bc554195d8251358e3d74ca49',
    'stopsecond.bin': '14afe4409ac4caf8d64ba3a524f4f409a073edf2b5dc99ffc3b993a7fa7c1bfc',
    'stopthird.bin': '7ce771274cedaf89b8fead654866da1d200ce612b4b0c56c801080d7c9da5b4b',
}
STOPS = dict(stopfirst=(3, 1, 1), stopsecond=(5, 2, 2), stopthird=(5, 3, 3), stopfourth=(8, 6, 4))
CASES = [(board+'-'+task, board, 'quartet', task) for board in ('pc', 'q35') for task in STOPS]
CASES += [(name, board, 'quartet', task) for name, board, _, task in slices.CASES]


def candidate(work, compiler):
    program = compose((work/'slices.hepta').read_bytes())
    (work/'quartet.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'quartet.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f65=native_disk_init_yield', 'quartet.raw.o', 'quartet.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'quartet.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'quad.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'quartet.elf', 'runtime.o', *objects,
        'many-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'quartet.elf', 'quartet', cwd=work)
    raw = {}
    for job, (rounds, at, actor) in STOPS.items():
        run('as', '--64', '--defsym', f'rounds={rounds}', '--defsym', 'retry=0',
            '--defsym', f'at_round={at}', '--defsym', f'actor={actor}',
            HERE/'fixtures/disk_init_quad_stop.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = slices.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'quartet build '+name)
    require((work/'quartet.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'quartet.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'quartet.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x2728bb, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x2728f6,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x3480b7,
                    __wrap_native_disk_init_usercopy_frame=0x36c12d, trio_state=0x4d2000,
                    trio_end=0x4d2100, quad_state=0x4d2100, quad_end=0x4d2200, __kernel_end=0x4d3000)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    sections = [('.interrupt', 0x4c0f60), ('.clock_state', 0x4c1500),
                ('.process', 0x4145b0), ('.packet', 0x480f60), ('.tasks', 0x4d1700)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_quad_stop.c', 'quartet.raw.o', '-o', 'probe-quartet', cwd=work)
    expected = b'40 groups, 120 sibling retirements, 10480 refusals\n'
    require(run(work/'probe-quartet') == expected, 'host live group exit checks')
    return raw, timed.stack_bounds(work/'quartet.elf', syms), controls


def history(trace, rounds, since, actor):
    marker = 'Servicing hardware INT=0x20\n'
    total = 35+8*(since-1)+(0, 4, 6, 7)[actor-1]
    require(trace.count('Servicing hardware INT=') == trace.count('v=') == trace.count(marker) == total
            and 'check_exception' not in trace and 'Triple fault' not in trace, 'delivery count')
    parts = trace.split(marker)
    saved, current = clone.frames(marker.join(parts[:36]), list(prior.SLOTS), False)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    inactive = []
    for slot, sp in enumerate((0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0)):
        user = old.syscall_frame(0x101+slot, live[1 if slot == 1 else 0], 0x40000647, 0x246, 0, slot+1)
        user[3], user[6], user[18] = rounds, 1, sp
        inactive.append(user)
    counts = [0, 0, 0, 0]
    # Each delivery is logged before the IRQ callback. Reconstruct every register.
    for cycle in range(since):
        at = 35+cycle*8
        for slot, duration in enumerate((4, 2, 1, 1)):
            if at == total:
                break
            counter = 0
            sp = (0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0)[slot]
            for index in range(at, at+duration):
                item = parts[index+1]
                rows = item.splitlines()
                require(len(rows) == 21, 'IRQ event size')
                cpu = prior.registers(item)
                ip = cpu['RIP']
                expected = (f'{index:6}: v=20 e=0000 i=0 cpl=3 IP=0043:{ip:016x} pc={ip:016x} '
                            f'SP=003b:{sp:016x} env->regs[R_EAX]=0000000000000000')
                require(rows[0] == expected and ip-0x40000780 in (0, 3, 8, 12)
                        and cpu['CPL'] == 3 and cpu['HLT'] == 0 and 'GS =0000 0000000000000000' in item,
                        'user work loop')
                require(cpu['R8'] > counter and cpu['RFL'] & ~0x8d5 == 0x202, 'work or flags')
                counter = cpu['R8']
                current = [0x101+slot, live[1 if slot == 1 else 0], 1, rounds, 0x246, 0, cycle+2, counter,
                           0, slot+1, 0, 0, 0x400005c7, 0, 0, ip, 0x43, cpu['RFL'], sp, 0x3b]
                require([cpu[k] for k in prior.REGS] == current, 'interrupted task frame')
                counts[slot] += 1
            current[17] |= 1 << 16
            inactive[slot] = current
            at += duration
    return total, live, current, counts, inactive


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    rounds, since, actor = STOPS[task]
    turn = since*4+actor-1
    ticks, live, last, counts, inactive = history(trace, rounds, since, actor)
    entries = 10+turn
    expected = list(prior.RUNTIME)
    expected[4:6] = [entries, entries-1]
    expected[14] = actor
    expected[28] = 231
    terminal = old.syscall_frame(0x100+actor, live[1 if actor == 2 else 0], 0x40000707, 0x246, 231, 42)
    terminal[3], terminal[6] = rounds, since
    terminal[18] = (0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0)[actor-1]
    require(process == [1, 42, 231, 0] and request == terminal, 'group exit by live member')
    require(runtime == expected and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2816)
    for slot, frame in enumerate(inactive):
        struct.pack_into('<20Q', expected, (512, 672, 2304, 2560)[slot], *frame)
    prior_slots = [0x0a010100, 0x09000200, 0x01000300, 0x01000400]
    released = [0, 0, 0, 0]
    for handoff in range(turn):
        slot = handoff % 4
        released[slot] = prior_slots[slot]
        prior_slots[slot] -= 1 << 16
        prior_slots[(slot+1) % 4] += 0x1010000
    key = prior_slots[actor-1]
    struct.pack_into('<4Q', expected, 0, *(ticket & ~65536 | 128 for ticket in prior_slots))
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, turn, *released[:3], 0, 0, 42, 231)
    mark = 0x54520000+ticks-35 if ticks > 35 else 0
    struct.pack_into('<12Q', expected, 2464, 0x51554144, rounds, turn+1, key, key, mark,
                     actor, *prior_slots[:3], 3, 0x47524f55)
    struct.pack_into('<2Q', expected, 2720, released[3], prior_slots[3])
    actual = struct.pack('<352Q', *sum(pages, []))
    require(actual == expected, 'group status, original tickets and four inactive tasks')
    return dict(irq0=ticks, quad_ticks=counts, timer_handoffs=turn-4,
                switched=16+turn, yields=4, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3], exit_code=42,
                workspace_sha256=digest(actual), clones=3, group_caller=actor,
                stopped_siblings=3, identity_returns=turn+1, quad_handoffs=turn)


def verify(capture, name, board, image, task, disk_hash):
    if task not in STOPS:
        return slices.verify(capture, name, board, image, task, disk_hash)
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
                areas = old.AREAS
                if task in STOPS or task in slices.SLICES or task in members.QUADS:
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
                   switches=sum(r['switched'] for r in records), timed_wakes=142, forced_grants=142*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=124, retired_tickets=314+sum(r.get('last_tid', 0) for r in records),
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
                   prior_regressions=136, exhausted=sum(r.get('exhausted', 0) for r in records),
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
                   image_sha256=PINS['quartet'], parent_sha256=slices.PINS['slices'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, quartet=PINS['quartet'])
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
    print('disk quad stop', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
