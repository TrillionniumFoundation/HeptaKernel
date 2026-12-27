#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare physical elapsed HPET counts with timed private futex handoffs."""
import argparse
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "tools")]
import test_disk_init_futex_timer as timer
from compose_disk_init_futex_hpet import compose
from test_disk_init_timed_pair import (
    COMPILER, QEMU, compressed_snapshot, digest, json_bytes, read_capture, require, run, unpack,
)

prior, old = timer.prior, timer.old
PINS = {
    'hp.ld': 'e538e8f3e57afb335113e15d5a83cc7e35412d792bc56db87c02388ae26caf61',
    'monotonic.hepta': '01ecdcc1061c3f3fbdc06fcdc1bc1d4ea26509074e5b8bbde615c3b7b7254638',
    'monotonic.raw.o': '87f9e0d1ef0d04f99cc56e20154c08db78fa5c6e82e28efc2a789284554cc084',
    'monotonic.o': '39533141b7ea93d89df8f45f460cf0255cb666ab0fc23b60b2345893a5e5b1c0',
    'monotonic.elf': 'a9d2bbab9f32cb040a2d6041ca2f573a48a2a79f615d25179f0bd00ff9774b2c',
    'monotonic': '4543236af5431a7af47cc753a228b4645b8528634c952c79c0d3ca8c5d1a6c99',
}


def build(args, work):
    disks, _, _ = timer.build(args, work)
    data = compose((work / 'timed.hepta').read_bytes())
    (work / 'monotonic.hepta').write_bytes(data)
    comp = args.compiler.resolve()
    obj = run(comp, cwd=work, input=data, env={'PATH': ''})
    require(obj == run(comp, cwd=work, input=data, env={'PATH': ''}), 'nondeterministic HIA build')
    (work / 'monotonic.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq', '--redefine-sym',
        'f44=native_disk_init_yield', 'monotonic.raw.o', 'monotonic.o', cwd=work)
    tag = b'        __kernel_end = .;'
    extra = b'''        wait_clock = .;
        . += 4096;
        hpet_pd = .;
        . += 4096;
        hpet_pt = .;
        . += 4096;
'''
    (work / 'hp.ld').write_bytes(timer.composer.once((work / 'scheduler.ld').read_bytes(), tag, extra+tag))
    objects = sorted((work / 'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'object position')
    objects[44] = work / 'monotonic.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'hp.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'monotonic.elf', 'runtime.o', *objects,
        'timed-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'monotonic.elf', 'monotonic', cwd=work)
    for key, expected in PINS.items():
        require(digest((work / key).read_bytes()) == expected, 'clock build '+key)
    syms = {key: int(addr, 16) for addr, key in re.findall(
        r'^([0-9a-f]+) . (\w+)$', run('nm', work/'monotonic.elf').decode(), re.M)}
    expected = dict(wait_clock=0x4d2000, hpet_pd=0x4d3000, hpet_pt=0x4d4000, pdpt=0x420000,
                    task_work=0x4d1700, task_end=0x4d2000, __kernel_end=0x4d5000,
                    native_disk_init_timer_irq=0x2502ab, native_disk_init_yield=0x2502e6,
                    native_disk_init_usercopy_frame=0x325aa7, __wrap_native_disk_init_usercopy_frame=0x3496e3)
    require(expected.items() <= syms.items(), 'dedicated HPET tables or dispatch addresses')
    return disks, timer.stack_bounds(work/'monotonic.elf', syms)


def snapshot(areas, cpu, trace, task):
    ns, passive = timer.DURATIONS[task]
    require(len(areas[7]) == 40, 'clock receipt length')
    receipt = areas[7][32:]
    span, due, previous, current, origin, start, seen, guard = receipt
    if ns > 60000000:
        require(receipt == [0]*8, 'invalid wait touched clock')
    else:
        require(span == ns and start == 35 and guard == 0 and due == origin+(ns+9)//10,
                'deadline, arm stamp or request')
        if passive:
            require(start < seen and origin <= previous < due <= current and
                    (previous == origin) == (seen == start+1), 'first crossing')
        else:
            require(seen == start and previous == current == origin, 'active wake delivered by IRQ')
    trimmed = list(areas)
    trimmed[7] = trimmed[7][:32]
    observed = timer.snapshot(trimmed, cpu, trace, task, clock_ticks=seen-start)
    return dict(observed, hpet_origin=origin, hpet_deadline=due, hpet_before=previous,
                hpet_last=current, hpet_elapsed_ns=10*(current-origin))


def verify(capture, name, board, task, disk_hash):
    saved = []

    def observe(*args):
        result = snapshot(*args)
        if not saved:
            saved.extend(args)
        return result

    with patch.object(old, 'snapshot', observe):
        result = old.verify(capture, name, board, 'monotonic', task, disk_hash)
    rows, cpu, trace, _ = saved
    for i, word in enumerate(rows[7][32:]):
        changed = [r.copy() for r in rows]
        changed[7][32+i] = word ^ (1 << 63)
        if i == 3 and result['timeout_winner']:
            changed[7][35] = rows[7][33]-1
        try:
            snapshot(changed, cpu, trace, task)
        except ValueError:
            result['mutations_rejected'] += 1
        else:
            raise ValueError(('damaged clock receipt', i, name))
    return result


def portable(capture, board, name):
    # Bind the raw launch first. Only the paths of the four local files
    # are changed, including the nested block descriptor.
    command = prior.strict_json(capture['command.json'])
    folder = Path(command[-1]).parent
    image = folder.parent/'build'/'monotonic'
    original = prior.qemu_args(command[0], board, image, folder/'ext2.img')
    require(folder.name == name and command[:len(original)] == original and
            command[-2:] == ['-D', str(folder/'interrupts.log')], 'unexpected QEMU file layout')
    target = Path('/observations') / name
    portable_args = prior.qemu_args('/tools/qemu', board, target.parent/'build'/'monotonic',
                                    target/'ext2.img')
    args = portable_args + command[len(original):-1] + [str(target/'interrupts.log')]
    return dict(capture, **{'command.json': json_bytes(args).decode()})


def campaign(args, work, captures):
    disks, bound = build(args, work)
    output = args.output.resolve()
    records, kept = [], {}
    for board in ('pc', 'q35'):
        for task in timer.DURATIONS:
            name = board+'-'+task
            disk = disks[task]
            folder = output / name
            if captures is not None:
                capture = captures[name]
            else:
                if not args.replay:
                    info = old.launch(args.qemu.resolve(), work / 'monotonic', disk, board, folder)
                    info.update(disk_sha256=digest(disk), image_sha256=PINS['monotonic'], qemu_sha256=QEMU)
                    (folder / 'times.json').write_bytes(json_bytes(info))
                require((folder/'ext2.img').read_bytes() == disk, 'disk identity')
                capture = portable(read_capture(folder), board, name)
            require(portable(capture, board, name) == capture, 'noncanonical capture')
            result = verify(capture, name, board, task, digest(disk))
            print(name, result['waiting_ticks'], result['hpet_elapsed_ns'], flush=True)
            records.append(result)
            kept[name] = capture
    require(captures is None or kept == captures, 'unexpected observations')
    summary = dict(records=records, boots=len(records), stack_bound=bound,
                   interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records),
                   expired=sum(r['timeout_winner'] for r in records),
                   wakes=sum(r['wake_returns'] for r in records),
                   refused=sum(r['rejected_time'] for r in records),
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   compiler_sha256=COMPILER, qemu_sha256=QEMU, hpet_period_fs=10000000,
                   image_sha256=PINS['monotonic'], parent_sha256=timer.PINS['timed'],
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
    # The last scheduler read now includes eight clock words in the next page.
    old.AREAS = list(old.AREAS)
    require(old.AREAS[7] == (0x4d1f00, 32), 'scheduler capture extent')
    old.AREAS[7] = (0x4d1f00, 40)
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, monotonic=PINS['monotonic'])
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
    print('disk futex HPET', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
