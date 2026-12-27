#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check private HPET cleanup with and without the emulated device."""
import argparse
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_disk_init_poll_hpet as poll
import test_disk_init_hpet_claim as claim
from test_disk_init_timed_pair import (
    COMPILER, QEMU, compressed_snapshot, digest, json_bytes, read_capture, require, run, unpack,
)

prior, old, timer = poll.prior, poll.old, poll.timer
PINS = {
    'claim.hepta': claim.SOURCE,
    'claim.raw.o': claim.OBJECT,
    'claim.o': '652f33b8ee4725feae2410e8075d6d7c83f7aeef30851c81f012ab812ebc8129',
    'claim.elf': 'f93c1b58111732fcaec672ff1bc1d0054bd53d218e2d9b542078cff8e1c089fa',
    'claim': 'd209ae3076011987546e1b65310fc6147e16240691d95d1562062494c10371e9',
}


def build(args, work):
    disks, _ = poll.build(args, work)
    claim.check(work, args.compiler.resolve(), (work/'rearm.hepta').read_bytes())
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq', '--redefine-sym',
        'f44=native_disk_init_yield', 'claim.raw.o', 'claim.o', cwd=work)
    objects = sorted((work / 'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'object position')
    objects[44] = work / 'claim.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'hp.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'claim.elf', 'runtime.o', *objects,
        'timed-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'claim.elf', 'claim', cwd=work)
    for key, expected in PINS.items():
        require(digest((work / key).read_bytes()) == expected, 'clock build '+key)
    syms = {key: int(addr, 16) for addr, key in re.findall(
        r'^([0-9a-f]+) . (\w+)$', run('nm', work/'claim.elf').decode(), re.M)}
    expected = dict(wait_clock=0x4d2000, hpet_pd=0x4d3000, hpet_pt=0x4d4000, pdpt=0x420000,
                    task_work=0x4d1700, task_end=0x4d2000, __kernel_end=0x4d5000,
                    native_disk_init_timer_irq=0x2522a0, native_disk_init_yield=0x2522db,
                    native_disk_init_usercopy_frame=0x327a97, __wrap_native_disk_init_usercopy_frame=0x34b6d3)
    require(expected.items() <= syms.items(), 'dedicated HPET tables or dispatch addresses')
    return disks, timer.stack_bounds(work/'claim.elf', syms)


def snapshot(areas, cpu, trace, task):
    require(len(areas) == 13, 'physical claim inventory')
    pages = areas[-3:]
    if task == 'absent':
        require(pages == [[0], [0], [0]] and areas[7][32:] == [0]*136, 'failed probe left a claim')
        trimmed = list(areas[:10])
        trimmed[7] = trimmed[7][:32]
        # Same refusal frame as the out-of-range case, but the request is
        # a valid ten milliseconds and the disk image is bound separately.
        with patch.dict(poll.series.poll.DELAYS, unsupported=10):
            return poll.series.poll.snapshot(trimmed, cpu, trace, 'unsupported', clock_ticks=0)
    require(pages == [[0x4d3023], [0x4d4023], [0x80000000fed0007b]], 'active mapping words')
    return poll.snapshot(areas[:10], cpu, trace, task)


def check(capture, name, board, task, disk_hash):
    saved = []

    def observe(*args):
        result = snapshot(*args)
        if not saved:
            saved.extend(args)
        return result

    with patch.object(old, 'snapshot', observe):
        result = old.verify(capture, name, board, 'claim', task, disk_hash)
    rows, cpu, trace, _ = saved
    for page in (10, 11, 12):
        for bit in (0, 1, 2, 12, 63):
            changed = [r.copy() for r in rows]
            changed[page][0] ^= 1 << bit
            try:
                snapshot(changed, cpu, trace, task)
            except ValueError:
                result['mutations_rejected'] += 1
            else:
                raise ValueError('altered page table entry')
    return result


def portable(capture, board, name):
    # Bind the raw launch first. Only the paths of the four local files
    # are changed, including the nested block descriptor.
    command = prior.strict_json(capture['command.json'])
    folder = Path(command[-1]).parent
    image = folder.parent/'build'/'claim'
    original = prior.qemu_args(command[0], board, image, folder/'ext2.img')
    require(folder.name == name and command[:len(original)] == original and
            command[-2:] == ['-D', str(folder/'interrupts.log')], 'unexpected QEMU file layout')
    target = Path('/observations') / name
    portable_args = prior.qemu_args('/tools/qemu', board, target.parent/'build'/'claim',
                                    target/'ext2.img')
    args = portable_args + command[len(original):-1] + [str(target/'interrupts.log')]
    return dict(capture, **{'command.json': json_bytes(args).decode()})


def campaign(args, work, captures):
    disks, bound = build(args, work)
    output = args.output.resolve()
    records, kept = [], {}
    standard = prior.qemu_args

    def disabled(*args):
        argv = standard(*args)
        argv[argv.index('-machine')+1] += ',hpet=off'
        return argv

    for board in ('pc', 'q35'):
        for task in ('absent', 'wait10', 'twice', 'longest', 'exhausted', 'cap'):
            name = board+'-'+task
            disk = disks['wait10' if task == 'absent' else task]
            folder = output / name
            launch = disabled if task == 'absent' else standard
            with patch.object(old, 'qemu_args', launch), patch.object(prior, 'qemu_args', launch):
                if captures is not None:
                    capture = captures[name]
                else:
                    if not args.replay:
                        info = old.launch(args.qemu.resolve(), work/'claim', disk, board, folder)
                        info.update(disk_sha256=digest(disk), image_sha256=PINS['claim'], qemu_sha256=QEMU)
                        (folder/'times.json').write_bytes(json_bytes(info))
                    require((folder/'ext2.img').read_bytes() == disk, 'disk drift')
                    capture = portable(read_capture(folder), board, name)
                require(portable(capture, board, name) == capture, 'noncanonical capture')
                result = check(capture, name, board, task, digest(disk))
                print(name, result['irq0'], result['diagnostic'], flush=True)
                records.append(result)
                kept[name] = capture
    require(captures is None or kept == captures, 'observation count')
    summary = dict(records=records, boots=len(records), stack_bound=bound,
                   interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records),
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   absent=sum(r['launch'].endswith('-absent') for r in records),
                   compiler_sha256=COMPILER, qemu_sha256=QEMU, image_sha256=PINS['claim'],
                   parent_sha256=poll.PINS['rearm'], full_linux_acceptance='HOLD',
                   default_profile_changed=False)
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
    old.AREAS.extend([(0x420018, 1), (0x4d3fb0, 1), (0x4d4800, 1)])
    old.PINS = dict(old.PINS, claim=PINS['claim'])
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
    print('disk HPET mapping', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
