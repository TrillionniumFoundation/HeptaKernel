#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply the existing PIT dispatch to a fourth user thread."""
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
import test_disk_init_clone_pair as clone
import test_disk_init_thread_trio as trio
import test_disk_init_trio_quantum as quantum
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_quad_quantum import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'slices.hepta': '28e0ffba37d4d07895cbc99a32b4bd7f7a1a782c9a4a5a24c523e128630617d2',
    'slices.raw.o': 'fd47d6a72cf681d44052a7cc1b52e3d2f857e58af38d8884ff2daa3ec8899b1d',
    'slices': 'a02f00cca7f9f2d0e0e438fd660ff030365a1c939854a43e83f149a1225802f3',
    'slices.elf': '12590e1c208698bc7b5eded5144f6e4a9d451e20cfa3485d2445d4bc0d11d166',
    'slices.o': '47c2c9c1d1173bdfd0b60c565557d64c9b26e579ad5d55070dd14c484d9ca9a8',
    'slice12.bin': '5385931a0b5f521a464ded8111cc0f736205a014cdac96535df539bb0ff10291',
    'slice24.bin': '4002e864136a29b2a391448b037fa56ff94962dabcd194f8ee5e3dd5e7c0e1e7',
    'slice4.bin': '54596b741712e0e9cbfd5120f7002032147e3efba9f15bc0057154c4a82ce2dc',
}
SLICES = dict(slice4=(3, 0), slice12=(5, 1), slice24=(8, 0))
CASES = [(board+'-'+task, board, 'slices', task) for board in ('pc', 'q35') for task in SLICES]
CASES += [(name, board, 'slices', task) for name, board, _, task in members.CASES]


def host_object(work, compiler):
    main = (work/'slices.hepta').read_bytes()
    program = composer.once(main, b'exports(f0,f65)\n', b'exports(f0,f65,f73)\n')
    obj = run(compiler, input=program, cwd=work, env={'PATH': ''})
    (work/'slices-observer.o').write_bytes(obj)
    for name in ('slices-observer', 'slices.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'slices-observer.txtbin').read_bytes().startswith((work/'slices.raw.txtbin').read_bytes()),
            'additional export changed guest code')


def candidate(work, compiler):
    program = compose((work/'quad.hepta').read_bytes())
    (work/'slices.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'slices.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f65=native_disk_init_yield', 'slices.raw.o', 'slices.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'slices.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'quad.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'slices.elf', 'runtime.o', *objects,
        'many-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'slices.elf', 'slices', cwd=work)
    raw = {}
    for job, (rounds, retry) in SLICES.items():
        run('as', '--64', '--defsym', f'rounds={rounds}', '--defsym', f'retry={retry}',
            HERE/'fixtures/disk_init_quad_quantum.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = members.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'slices build '+name)
    require((work/'slices.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'slices.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'slices.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x27236c, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x2723a7,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x347b67,
                    __wrap_native_disk_init_usercopy_frame=0x36bbdd, trio_state=0x4d2000,
                    trio_end=0x4d2100, quad_state=0x4d2100, quad_end=0x4d2200, __kernel_end=0x4d3000)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.process', 0x4145b0), ('.interrupt', 0x4c0f60), ('.clock_state', 0x4c1500),
                ('.packet', 0x480f60), ('.tasks', 0x4d1700)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_quad_quantum.c', 'slices-observer.o', '-o', 'probe-slices', cwd=work)
    expected = b'80 ticks, 40 switches, 40 resumes, 9 exits, 10360 refusals\n'
    require(run(work/'probe-slices') == expected, 'host four-way timer checks')
    return raw, timed.stack_bounds(work/'slices.elf', syms), controls


def history(trace, rounds):
    marker = 'Servicing hardware INT=0x20\n'
    total = 35+8*(rounds-2)
    require(trace.count('Servicing hardware INT=') == trace.count('v=') == trace.count(marker) == total
            and 'check_exception' not in trace and 'Triple fault' not in trace, 'delivery count')
    parts = trace.split(marker)
    saved, _ = clone.frames(marker.join(parts[:36]), list(prior.SLOTS), False)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    counts = [0, 0, 0, 0]
    # Each delivery is logged before the IRQ callback. Reconstruct every register.
    for cycle in range(rounds-2):
        at = 35+cycle*8
        for slot, duration in enumerate((4, 2, 1, 1)):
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
            at += duration
    current[17] |= 1 << 16
    return total, live, current, counts


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    rounds, retry = SLICES[task]
    ticks, live, last, counts = history(trace, rounds)
    entries = 14+4*rounds+retry
    expected = list(prior.RUNTIME)
    expected[4:6] = [entries, entries-1]
    expected[14] = 1
    expected[28] = 231
    terminal = old.syscall_frame(0x101, live[0], 0x40000707, 0x246, 231, 42)
    terminal[3] = terminal[6] = rounds
    require(process == [1, 42, 231, 0] and request == terminal, 'group exit and survivor')
    require(runtime == expected and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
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
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, rounds*4, tickets[0]-(1 << 24), tickets[1], tickets[2],
                     2, 3, 42, 231)
    struct.pack_into('<5Q', expected, 2464, 0x51554144, rounds, 4*rounds+1, tickets[0], tickets[0])
    struct.pack_into('<3Q', expected, 2720, tickets[3], 0, 4)
    struct.pack_into('<Q', expected, 2504, 0x54520000+ticks-35)
    actual = struct.pack('<352Q', *sum(pages, []))
    require(actual == expected, 'four distinct saved frames and terminal tickets')
    return dict(irq0=ticks, quad_ticks=counts, timer_handoffs=4*(rounds-2),
                switched=16+4*rounds, yields=5, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3], exit_code=42,
                workspace_sha256=digest(actual), clones=3, invalid_clone=retry, thread_exit=4,
                thread_retirements=3, identity_returns=4*rounds+1, quad_handoffs=4*rounds)


def verify(capture, name, board, image, task, disk_hash):
    if task not in SLICES:
        return members.verify(capture, name, board, image, task, disk_hash)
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
                if task in SLICES or task in members.QUADS:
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
                   switches=sum(r['switched'] for r in records), timed_wakes=134, forced_grants=134*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=116, retired_tickets=282+sum(r.get('last_tid', 0) for r in records),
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
                   prior_regressions=130, exhausted=sum(r.get('exhausted', 0) for r in records),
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
                   image_sha256=PINS['slices'], parent_sha256=members.PINS['quad'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, slices=PINS['slices'])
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
    print('disk quad quantum', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
