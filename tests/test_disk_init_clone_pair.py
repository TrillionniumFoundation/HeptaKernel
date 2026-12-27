#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create a shared child through clone and run both tasks through user scheduling and a futex."""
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
sys.path.insert(0, str(HERE.parent/'tools'))
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'clone.hepta': '60b8a60ad990fe557de298c1e6944c75b6ad99c9708e0db3fc19d91cc48da13a',
    'clone.raw.o': 'ad1692366199158a9d34ef16106dc704f26a8d2218b6c821194c288b3332888b',
    'clone.o': '9ba929e0b6dc37cff15751ec7d0fe6c4b03ab45a7f4efa3021a632e790973158',
    'clone.elf': '8c48b0e7a360356a238e45b2044a1feab7dcbe0c1671acb4cc84f0c1dd4afd93',
    'clone': '0df04d65b0b1d8af3b768276ae62bea3bb7f35d43925eba566b52224a4a7f2ea',
    'spawn.bin': 'b96f61a1a46c03fc6383174a96cc8244906302b5eac692f1cf7c57563d14bb4b',
    'expiry.bin': '1b7f23c8e599c0466b6748d6f013873c05e90b59bf50705e18ffe84a96820686',
    'flags.bin': '713bedcfebef070b8179e9983d3bfa1431895f286cc967983b0b3db3089c56e6',
    'alias.bin': '8583a81d8c47b48ade98b2d6a8f5b3eccfc05f83cbf9236c43ea0caad33f8ffe',
    'duplicate.bin': '3264e07422317abc164a0579d715c4efccc246c8feb0a4007d09118f57e441c3',
}
CLONES = dict(spawn=(0, 0), expiry=(0, 1), flags=(1, 0), alias=(2, 1), duplicate=(3, 0))
CASES = [(board+'-'+task, board, 'clone', task) for board in ('pc', 'q35') for task in CLONES]
CASES += [(name, board, 'clone', task) for name, board, _, task in timed.CASES]


def candidate(work, compiler):
    program = composer.once((work/'timed.hepta').read_bytes(), b'exports(f0,f44)\n', b'exports(f0,f49)\n')
    program += (HERE.parent/'src/disk_init_clone_pair_v1.inc.hepta').read_bytes()
    (work/'clone.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'clone.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f49=native_disk_init_yield', 'clone.raw.o', 'clone.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'clone.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'clone.elf', 'runtime.o', *objects,
        'timed-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'clone.elf', 'clone', cwd=work)
    raw = {}
    for job, (variant, passive) in CLONES.items():
        run('as', '--64', '--defsym', 'nanos=10000001', '--defsym', f'passive={passive}',
            '--defsym', f'variant={variant}',
            HERE/'fixtures/disk_init_clone_pair.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw


def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = timed.build(args, work)
    raw.update(candidate(work, compiler))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'clone build '+name)
    require((work/'clone.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'clone.hepta').read_bytes(), env={'PATH': ''}), 'repeat compilation')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'clone.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x24fd56, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x24fd91,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x325547,
                    __wrap_native_disk_init_usercopy_frame=0x349183)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    sections = [('.packet', 0x480f60), ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_clone_pair.c', 'timed-route.raw.o', 'clone.o', '-o', 'probe-clone', cwd=work)
    expected = b'64 pairs, 64 duplicates, 288 occupied words, 321 arguments, 11 frame refusals\n'
    require(run(work/'probe-clone') == expected, 'host clone checks')
    return raw, timed.stack_bounds(work/'clone.elf', syms), controls


def frames(trace, slots, duplicate):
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
        result = 0 if slot else (1 << 64)-11 if duplicate else 2
        expected = (f'{i:6}: v=20 e=0000 i=0 cpl=3 IP=0043:{ip:016x} pc={ip:016x} '
                    f'SP=003b:{sp:016x} env->regs[R_EAX]={result:016x}')
        require(rows[0] == expected and ip-0x40000180 in offsets and
                cpu['CPL'] == 3 and cpu['HLT'] == 0 and 'GS =0000 0000000000000000' in body,
                'interrupt provenance')
        require(cpu['R14'] > counters[slot] and cpu['RFL'] & ~0x8d5 == 0x202, 'progress or flags')
        counters[slot] = cpu['R14']
        frame = [identify, counters[slot], 0, 0, 0x246, 0, 0, 0, 0, 0x50f00, 0x40007ff0, 0,
                 0x40000147, 0, result, ip, 0x43, cpu['RFL'], sp, 0x3b]
        require([cpu[k] for k in prior.REGS] == frame, 'user register identity')
        frame[17] |= 1 << 16  # resume flag in the pushed hardware frame
        saved[slot] = frame
    return saved, frame


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    variant, passive = CLONES[task]
    ns = 10000001
    active = not passive
    extra = 3 if passive else 0
    ticks = 35+extra
    saved, last = frames(trace, list(prior.SLOTS)+[1]*extra, task == 'duplicate')
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    entries = (5 if passive else 9)+int(variant != 0)
    expect = list(prior.RUNTIME)
    expect[4:6] = [entries, entries-1]
    expect[14] = 0
    expect[28] = 231
    terminal = old.syscall_frame(0x101, live[0], 0x4000020c, 0x246, 231, 42)
    ready = [0x0b000180, 0x0b000280]
    terminal[5] = 0x600008
    terminal[10:12] = [128, 0x81234567]
    require(process == [1, 42, 231, 0] and request == terminal,
            'process and timed futex return')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    saved[0] = old.syscall_frame(0x101, live[0], 0x400001e7, 0x246, 0, 0x600000)
    saved[0][5] = 0x600008
    saved[0][10:12] = [128, 0x81234567]
    winner = (1 << 64)-110 if passive else 0x0a010200
    struct.pack_into('<6Q', expected, 848, 0x600000, 35, 0x0a010100, winner, 0x81234567, ticks)
    struct.pack_into('<8Q', expected, 2240, 2, 0x0a010100, 0x0a010200, 0x0b010100, 0x0b010200, 0, ns, 231)
    if active:
        saved[1] = old.syscall_frame(0x102, live[1], 0x400001e7, 0x246, 0, 0x600000)
        saved[1][10:12] = [129, 1]
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'timed futex slot and receipt')
    return dict(irq0=ticks, switched=18, yields=int(active),
                syscall_entries=runtime[4], syscall_returns=runtime[5], tag=terminal[0],
                diagnostic=runtime[3], exit_code=42, workspace_sha256=digest(actual),
                waits=1, wake_returns=int(active), no_waiter=int(active),
                timeout_winner=int(passive), requested_ns=ns, clones=1,
                invalid_clone=int(variant in (1, 2)), busy_clone=int(variant == 3),
                waiting_ticks=extra)


def verify(capture, name, board, image, task, disk_hash):
    if task not in CLONES:
        return timed.verify(capture, name, board, image, task, disk_hash)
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
                        (7, [24, 25, 26, 30, 31]), (9, [5, 10, 11])]:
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
                   switches=sum(r['switched'] for r in records), timed_wakes=66, forced_grants=66*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=48, retired_tickets=96, prior_regressions=58,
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
                   image_sha256=PINS['clone'], parent_sha256=timed.PINS['timed'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, clone=PINS['clone'])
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
    print('disk clone pair', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
