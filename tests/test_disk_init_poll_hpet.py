#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the first HPET deadline crossing on every rearmed PID 1 poll."""
import argparse
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "tools")]
import test_disk_init_futex_timer as timer
import test_disk_init_poll_series as series
import test_disk_init_futex_hpet as clock
from compose_disk_init_poll_hpet import compose
from test_disk_init_timed_pair import (
    COMPILER, QEMU, compressed_snapshot, digest, json_bytes, read_capture, require, run, unpack,
)

prior, old = timer.prior, timer.old
PINS = {
    'hp.ld': 'e538e8f3e57afb335113e15d5a83cc7e35412d792bc56db87c02388ae26caf61',
    'rearm.hepta': 'aff04ebf5d6726c6b5a1d3b349c0cc4df1f9f65d9b2c1803bcb1d3efb17b524d',
    'rearm.raw.o': '60c4a7574b94496ffcafa28b67d4dc96ac599328f7632634e60f63aa16826da6',
    'rearm.o': 'a44a150a35626a03fdf9746fb1e4ae5807bcee1dc2fcc5b83d506a58ade38379',
    'rearm.elf': '27bff9e5f6449b763e78e50a048d9d46f8719022cf1c9dfda3e781824bfbaae2',
    'rearm': '561ed7a852a21fba9638af7c96b469b6a79756142b758690ed447541234b8d2e',
}


def exercise(work, compiler, source):
    # Extra test exports may append jump stubs but must preserve all
    # machine instructions in the executable part of the guest object.
    exported = timer.composer.once(source, b'exports(f0,f44)\n', b'exports(f0,f44,f31,f32)\n')
    observed = run(compiler, cwd=work, input=exported, env={'PATH': ''})
    (work / 'poll-observer.o').write_bytes(observed)
    for name in ('rearm.raw', 'poll-observer'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.text', cwd=work)
    require((work/'poll-observer.text').read_bytes().startswith((work/'rearm.raw.text').read_bytes()),
            'host observation changed scheduler text')
    sections = dict(packet=0x480f60, interrupt=0x4c0f60, clock_state=0x4c1500,
                    tasks=0x4d1700, wait_clock=0x4d2000, test_pdpt=0x420000,
                    test_pd=0x4d3000, test_pt=0x4d4000)
    opts = [f'-Wl,--section-start=.{name}={address:#x}' for name, address in sections.items()]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-z,noexecstack', *opts, HERE/'fixtures/disk_init_poll_hpet.c', 'poll-observer.o',
        '-o', 'poll-model', cwd=work)
    require(run(work/'poll-model') == b'560 waits, 2808 receipts, 33033 refusals\n', 'synthetic HPET')


def build(args, work):
    disks, _ = clock.build(args, work)
    data = compose((work / 'monotonic.hepta').read_bytes())
    (work / 'rearm.hepta').write_bytes(data)
    comp = args.compiler.resolve()
    obj = run(comp, cwd=work, input=data, env={'PATH': ''})
    require(obj == run(comp, cwd=work, input=data, env={'PATH': ''}), 'nondeterministic HIA build')
    (work / 'rearm.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq', '--redefine-sym',
        'f44=native_disk_init_yield', 'rearm.raw.o', 'rearm.o', cwd=work)
    objects = sorted((work / 'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'object position')
    objects[44] = work / 'rearm.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'hp.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'rearm.elf', 'runtime.o', *objects,
        'timed-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'rearm.elf', 'rearm', cwd=work)
    for key, expected in PINS.items():
        require(digest((work / key).read_bytes()) == expected, 'clock build '+key)
    syms = {key: int(addr, 16) for addr, key in re.findall(
        r'^([0-9a-f]+) . (\w+)$', run('nm', work/'rearm.elf').decode(), re.M)}
    expected = dict(wait_clock=0x4d2000, hpet_pd=0x4d3000, hpet_pt=0x4d4000, pdpt=0x420000,
                    task_work=0x4d1700, task_end=0x4d2000, __kernel_end=0x4d5000,
                    native_disk_init_timer_irq=0x251d37, native_disk_init_yield=0x251d72,
                    native_disk_init_usercopy_frame=0x327537, __wrap_native_disk_init_usercopy_frame=0x34b173)
    require(expected.items() <= syms.items(), 'dedicated HPET tables or dispatch addresses')
    exercise(work, comp, data)
    return disks, timer.stack_bounds(work/'rearm.elf', syms)


def snapshot(areas, cpu, trace, task):
    require(len(areas[7]) == 168, 'poll clock extent')
    rows = areas[7][40:]
    trimmed = list(areas)
    trimmed[7] = trimmed[7][:32]
    if task in timer.DURATIONS:
        require(rows == [0]*128, 'futex touched poll history')
        trimmed[7] = areas[7][:40]
        observed = clock.snapshot(trimmed, cpu, trace, task)
        return dict(observed, futex_control=True)
    sequence = task in series.ROUNDS
    if sequence:
        budget = series.ROUNDS[task]
        completed = min(32, budget)
    else:
        budget = series.poll.DELAYS[task]
        completed = int(task in ('wait10', 'wait11', 'wait60'))
        if not completed:
            require(areas[7][32:] == [0]*136, 'nonblocking or invalid request touched the clock')
            observed = series.poll.snapshot(trimmed, cpu, trace, task, clock_ticks=0)
            return dict(observed, hpet_elapsed_ns=0, requested_ns=0, durations_ns=[], irq_deltas=[],
                        completed=0, refused=task != 'instant')
    require(rows[4*completed:] == [0]*(128-4*completed), 'unused poll receipt')
    last_tick, last_clock = len(prior.SLOTS), 0
    spans, actuals = [], []
    for index in range(completed):
        origin, previous, current, tick = rows[4*index:4*index+4]
        ms = budget-index
        deadline = origin+ms*100000
        span = tick-last_tick
        require(last_clock <= origin <= previous < deadline <= current and
                0 < span <= 16 and (previous == origin) == (span == 1),
                'poll crossing or generation order')
        # The first wait starts at PIT delivery 35. Generation i begins
        # after the previous timeout returns to the caller.
        spans.append(span)
        actuals.append((current-origin)*10)
        last_tick, last_clock = tick, current
    require(areas[7][32:40] == [ms*1000000, deadline, previous, current, origin, tick-span, tick, completed],
            'final poll arm and completion')
    if sequence:
        observed = series.snapshot(trimmed, cpu, trace, task, clock_durations=spans)
    else:
        observed = series.poll.snapshot(trimmed, cpu, trace, task, clock_ticks=spans[0])
    return dict(observed, hpet_elapsed_ns=sum(actuals), durations_ns=actuals, irq_deltas=spans,
                requested_ns=sum(budget-i for i in range(completed))*1000000, completed=completed,
                refused=sequence and budget>completed)


def verify(capture, name, board, task, disk_hash):
    saved = []

    def observe(*args):
        result = snapshot(*args)
        if not saved:
            saved.extend(args)
        return result

    with patch.object(old, 'snapshot', observe):
        result = old.verify(capture, name, board, 'rearm', task, disk_hash)
    rows, cpu, trace, _ = saved
    for i, word in enumerate(rows[7][32:]):
        changed = [r.copy() for r in rows]
        changed[7][32+i] = word ^ (1 << 63)
        if i == 3 and result.get('timeout_winner'):
            changed[7][35] = rows[7][33]-1
        if i >= 8 and (i-8)//4 < result.get('completed', 0):
            start = 40+4*((i-8)//4)
            end = rows[7][start]+((series.ROUNDS | series.poll.DELAYS)[task]-(i-8)//4)*100000
            if i % 4 == 1:
                changed[7][32+i] = end
            elif i % 4 == 2:
                changed[7][32+i] = end-1
            elif i % 4 == 3:
                changed[7][32+i] = rows[7][start-1] if start > 40 else len(prior.SLOTS)
        try:
            snapshot(changed, cpu, trace, task)
        except ValueError:
            result['mutations_rejected'] += 1
        else:
            raise ValueError(('damaged poll clock receipt', i, name))
    return result


def portable(capture, board, name):
    # Bind the raw launch first. Only the paths of the four local files
    # are changed, including the nested block descriptor.
    command = prior.strict_json(capture['command.json'])
    folder = Path(command[-1]).parent
    image = folder.parent/'build'/'rearm'
    original = prior.qemu_args(command[0], board, image, folder/'ext2.img')
    require(folder.name == name and command[:len(original)] == original and
            command[-2:] == ['-D', str(folder/'interrupts.log')], 'unexpected QEMU file layout')
    target = Path('/observations') / name
    portable_args = prior.qemu_args('/tools/qemu', board, target.parent/'build'/'rearm',
                                    target/'ext2.img')
    args = portable_args + command[len(original):-1] + [str(target/'interrupts.log')]
    return dict(capture, **{'command.json': json_bytes(args).decode()})


def campaign(args, work, captures):
    disks, bound = build(args, work)
    output = args.output.resolve()
    records, kept = [], {}
    for board in ('pc', 'q35'):
        for task in series.ROUNDS | series.poll.DELAYS | timer.DURATIONS:
            name = board+'-'+task
            disk = disks[task]
            folder = output / name
            if captures is not None:
                capture = captures[name]
            else:
                if not args.replay:
                    info = old.launch(args.qemu.resolve(), work / 'rearm', disk, board, folder)
                    info.update(disk_sha256=digest(disk), image_sha256=PINS['rearm'], qemu_sha256=QEMU)
                    (folder / 'times.json').write_bytes(json_bytes(info))
                require((folder/'ext2.img').read_bytes() == disk, 'disk identity')
                capture = portable(read_capture(folder), board, name)
            require(portable(capture, board, name) == capture, 'noncanonical capture')
            result = verify(capture, name, board, task, digest(disk))
            print(name, result['waiting_ticks'], result['hpet_elapsed_ns'], flush=True)
            records.append(result)
            kept[name] = capture
    require(captures is None or kept == captures, 'unexpected observations')
    polls = [r for r in records if not r.get('futex_control')]
    summary = dict(records=records, boots=len(records), stack_bound=bound, futex_controls=len(records)-len(polls),
                   interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records),
                   waits=sum(r['completed'] for r in polls),
                   refused=sum(r['refused'] for r in polls),
                   requested_ns=sum(r['requested_ns'] for r in polls),
                   elapsed_ns=sum(r['hpet_elapsed_ns'] for r in polls),
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   compiler_sha256=COMPILER, qemu_sha256=QEMU, hpet_period_fs=10000000,
                   image_sha256=PINS['rearm'], parent_sha256=clock.PINS['monotonic'],
                   full_linux_acceptance='HOLD', default_profile_changed=False)
    return json_bytes(summary), kept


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
    timer.threads.disk, timer.threads.init_elf = prior.disk, prior.init_elf
    # The last scheduler read now includes eight live clock words and 32 four-word records.
    old.AREAS = list(old.AREAS)
    require(old.AREAS[7] == (0x4d1f00, 32), 'scheduler capture extent')
    old.AREAS[7] = (0x4d1f00, 168)
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, rearm=PINS['rearm'])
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
    print('disk poll HPET', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
