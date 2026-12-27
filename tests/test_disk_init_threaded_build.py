#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check direct three-thread builds against the staged kernel and 16 user images."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'tools')]
import build_disk_init_threaded as direct
import test_disk_init_clone_series as series
import test_disk_init_trio_timeout as final
from test_disk_init_trio_timeout import (
    digest, group, json_bytes, old, park, prior, quantum, read_capture, require, trio, unpack,
)

INPUTS = {
    'runtime.S': prior.PINS['runtime.S'],
    'trio.ld': trio.PINS['trio.ld'],
    'adapter.hepta': series.PINS['many-adapter.hepta'],
    'adapter.raw.o': series.PINS['many-route.raw.o'],
    'adapter.o': series.PINS['many-route.o'],
    'scheduler.hepta': final.PINS['expiry.hepta'],
    'scheduler.raw.o': final.PINS['expiry.raw.o'],
    'scheduler.o': final.PINS['expiry.o'],
    'kernel.elf': final.PINS['expiry.elf'],
    'kernel': final.PINS['expiry'],
}
TASKS = {job: module.PINS[job + '.bin']
         for module, cases in ((trio, trio.TRIOS), (quantum, quantum.QUANTA), (group, group.STOPS),
                               (park, park.WAITS), (final, final.TIMERS)) for job in cases}


def build(args, work):
    base = [sys.executable, '-IB', direct.__file__, '--root', args.root,
            '--compiler', args.compiler, '--program', 'maxtrio']
    seed = ['--bootcall', args.bootcall, '--hepta', args.hepta]
    first = work / 'build'
    second = work / 'repeat'
    subprocess.run(base + seed + ['--output', first], check=True)
    cached = ['--adapter-compiler', first / 'yieldcall-2']
    subprocess.run(base + cached + ['--output', second], check=True)
    manifest = json.loads((first / 'manifest.json').read_bytes())
    require(manifest['program'] == 'maxtrio' and manifest['copied_objects'] == 100, 'manifest')
    require(manifest['compiler'] == final.COMPILER and
            manifest['adapter_compiler'] == final.VIEWS, 'compiler identities')
    require(INPUTS.items() <= manifest['sha256'].items(), 'staged artifact digests')
    require(not (first / 'pair.elf').exists() and len(list(first.glob('*.elf'))) == 2,
            'intermediate kernel image')
    for name, expected in manifest['sha256'].items():
        data = (first / name).read_bytes()
        require(digest(data) == expected and (second / name).read_bytes() == data, 'repeat ' + name)
    report = (first / 'manifest.json').read_bytes()
    require(report == (second / 'manifest.json').read_bytes(), 'repeat manifest')
    for case, error in [(['--bootcall', args.bootcall], b'passed together'),
                        (['--adapter-compiler', args.compiler], b'unexpected adapter compiler'),
                        (cached + ['--program', 'missing'], b'invalid choice')]:
        proc = subprocess.run(base + case + ['--output', work / 'invalid'], stderr=subprocess.PIPE)
        require(proc.returncode != 0 and error in proc.stderr, 'CLI rejection')
    proc = subprocess.run(base + cached + ['--output', first], stderr=subprocess.PIPE)
    require(proc.returncode != 0 and b'FileExistsError' in proc.stderr and
            report == (first / 'manifest.json').read_bytes(), 'existing output')
    return first


def disks(work):
    require(set(TASKS) == set(direct.PROGRAMS) and len(TASKS) == 16, 'user programs')
    with TemporaryDirectory(dir=work) as tmp:
        stage = Path(tmp)
        for name, pin in TASKS.items():
            direct.make_disk(stage, name)
            code = (stage / 'init.bin').read_bytes()
            require(digest(code) == pin, 'fixture bytes ' + name)
            disk = (stage / 'ext2.img').read_bytes()
            require(disk == prior.disk(prior.init_elf(code)), 'fixture disk ' + name)
            if name == 'maxtrio':
                require(disk == (work / 'build/ext2.img').read_bytes(), 'default test disk')
            yield name, disk


def check(args, work):
    prior.setup(args.root.resolve())
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, kernel=final.PINS['expiry'], expiry=final.PINS['expiry'])
    first = build(args, work)
    if args.qemu:
        require(digest(args.qemu.read_bytes()) == final.QEMU, 'QEMU')
    records = []
    if args.captures:
        summary = json.loads((args.captures / 'summary.json').read_bytes())
        captures = unpack((args.captures / 'captures.bin.xz').read_bytes())
        expected = {r['launch']: r for r in summary['records']}
        require(summary['image_sha256'] == INPUTS['kernel'] and
                len(expected) == len(summary['records']) == len(final.CASES) and
                set(captures) == set(expected) == {case[0] for case in final.CASES}, 'archive')
    for task, raw in disks(work):
        disk_hash = digest(raw)
        for board in ('pc', 'q35'):
            name = board + '-' + task
            if args.captures:
                item = final.verify(captures[name], name, board, 'expiry', task, disk_hash)
                require(item == expected[name], 'staged replay ' + name)
            else:
                folder = work / name
                with patch.object(old, 'AREAS', trio.extended_areas()):
                    info = old.launch(args.qemu.resolve(), first / 'kernel', raw, board, folder)
                info.update(disk_sha256=disk_hash, image_sha256=INPUTS['kernel'], qemu_sha256=final.QEMU)
                (folder / 'times.json').write_bytes(json_bytes(info))
                item = final.verify(read_capture(folder), name, board, 'kernel', task, disk_hash)
            records.append(item)
            print(name, item['irq0'], item['switched'], flush=True)
    report = dict(mode='replay' if args.captures else 'fresh', kernel=INPUTS['kernel'],
                  programs=len(TASKS), launches=len(records), cli_refusals=4,
                  interrupts=sum(r['irq0'] for r in records),
                  switches=sum(r['switched'] for r in records),
                  mutations_rejected=sum(r['mutations_rejected'] for r in records))
    (work / 'report.json').write_bytes(json_bytes(report))
    print(json.dumps(report, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--bootcall', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--captures', type=Path)
    mode.add_argument('--qemu', type=Path)
    args = parser.parse_args()
    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    check(args, work)


if __name__ == '__main__':
    main()
