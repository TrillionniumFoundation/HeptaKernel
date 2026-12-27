#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Relocate the four command paths in a verified disk-init scheduler archive."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def relocate(runtime, text, name, kernel):
    board = name.partition('-')[0]
    require(board in ('pc', 'q35') and re.fullmatch(r'[a-z0-9-]+', name), 'launch name')
    require(re.fullmatch(r'[a-z0-9_-]+', kernel), 'kernel name')
    args = runtime.strict_json(text)
    require(type(args) is list and len(args) == 36 and all(type(v) is str for v in args)
            and text == json.dumps(args)+'\n', 'command encoding')
    qemu = Path(args[0])
    output = Path(args[-1]).parent.parent
    require(qemu.name == 'run-qemu' and '..' not in qemu.parts and '..' not in output.parts,
            'launch paths')
    channel = args[-9]
    require(re.fullmatch(r'socket,id=qmp,fd=[1-9][0-9]*', channel), 'QMP descriptor')

    def command(driver, root):
        folder = root/name
        return runtime.qemu_args(driver, board, root/'build'/kernel, folder/'ext2.img')+[
            '-chardev', channel, '-mon', 'chardev=qmp,mode=control',
            '-icount', 'shift=3,align=off,sleep=on', '-d', 'int', '-D', str(folder/'interrupts.log')]

    require(args == command(qemu, output), 'source launch command')
    new = command(Path('qemu/run-qemu'), Path('output'))
    require(all(old == changed or i in (0, 19, 21, 35)
                for i, (old, changed) in enumerate(zip(args, new, strict=True))), 'changed argument')
    prior = runtime.strict_json(args[21])
    replacement = runtime.strict_json(new[21])
    require(dict(prior, filename=replacement['filename']) == replacement, 'block device')
    return json.dumps(new)+'\n'


def normalize(runtime, source, output):
    require(not output.exists(), 'destination exists')
    blob = (source/'captures.bin.xz').read_bytes()
    original = (source/'summary.json').read_bytes()
    captures = runtime.unpack(blob)
    summary = runtime.strict_json(original)
    require(runtime.json_bytes(summary) == original, 'noncanonical summary')
    records = summary['records']
    require(len(records) == len(captures) == summary.get('boots', len(records)) and
            set(captures) == {row['launch'] for row in records}, 'launch inventory')
    normalized = {}
    report = deepcopy(summary)
    for row in report['records']:
        name = row['launch']
        before = captures[name]
        require(set(before) == set(runtime.ITEMS) and not before['qemu.log'], 'capture inventory')
        require(row['capture_sha256'] == digest(runtime.json_bytes(before)), 'capture binding')
        times = runtime.strict_json(before['times.json'])
        require(times['disk_sha256'] == row['disk_sha256'] and
                times['qemu_sha256'] == runtime.QEMU == summary['qemu_sha256'], 'input binding')
        after = before.copy()
        after['command.json'] = relocate(runtime, before['command.json'], name, row['kernel'])
        row['capture_sha256'] = digest(runtime.json_bytes(after))
        normalized[name] = after

    packed = runtime.compressed_snapshot(normalized)
    replay = runtime.unpack(packed)
    require(replay == normalized, 'encoding')
    for name, prior in captures.items():
        for key in runtime.ITEMS:
            if key != 'command.json':
                require(prior[key].encode() == replay[name][key].encode(), 'changed observation')
    encoded = runtime.json_bytes(report)
    require(b'/home/' not in runtime.json_bytes(replay) and b'/home/' not in encoded,
            'remaining host prefix')
    output.mkdir(parents=True, exist_ok=False)
    (output/'captures.bin.xz').write_bytes(packed)
    (output/'summary.json').write_bytes(encoded)
    return dict(launches=len(records), capture_sha256=digest(packed), summary_sha256=digest(encoded),
                original_capture_sha256=digest(blob), original_summary_sha256=digest(original))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    root = args.root.resolve()
    sys.path.insert(0, str(root/'tests'))
    import test_disk_init_timed_pair as runtime
    runtime.setup(root)
    print(json.dumps(normalize(runtime, args.source, args.output), sort_keys=True))


if __name__ == '__main__':
    main()
