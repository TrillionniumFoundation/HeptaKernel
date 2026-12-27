#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ensure host-path relocation preserves QMP, capture hashes and launch arguments."""
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import test_disk_init_timed_pair as runtime
from normalize_disk_init_scheduler_capture import normalize, relocate, digest


def require(check):
    if not check:
        raise ValueError('path relocation check failed')


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError('altered input accepted')


def main(root):
    runtime.setup(root)
    source = root/'validation/disk-init-timed-pair-20261226'
    captures = runtime.unpack((source/'captures.bin.xz').read_bytes())
    summary = runtime.strict_json((source/'summary.json').read_bytes())
    row = summary['records'][0]
    name, kernel = row['launch'], row['kernel']
    old = runtime.strict_json(captures[name]['command.json'])
    prefix = Path(old[35]).parent.parent
    synthetic = [s.replace(str(prefix)+'/', '/scratch/test-run/')
                 if i in (19, 21, 35) else s for i, s in enumerate(old)]
    synthetic[0] = '/scratch/tool/run-qemu'
    source_text = json.dumps(synthetic)+'\n'
    changed = relocate(runtime, source_text, name, kernel)
    require([i for i, (x, y) in enumerate(zip(synthetic, json.loads(changed), strict=True))
             if x != y] == [0, 19, 21, 35])
    require(changed == relocate(runtime, changed, name, kernel))
    for i in (0, 2, 5, 19, 21, 23, 25, 27, 31, 35):
        altered = synthetic.copy()
        altered[i] += '_altered'
        reject(relocate, runtime, json.dumps(altered)+'\n', name, kernel)
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        pack = path/'one'
        repeat = path/'two'
        normalize(runtime, source, pack)
        normalize(runtime, pack, repeat)
        for item in ('captures.bin.xz', 'summary.json'):
            require((pack/item).read_bytes() == (repeat/item).read_bytes())
        reloaded = runtime.unpack((pack/'captures.bin.xz').read_bytes())
        rows = runtime.strict_json((pack/'summary.json').read_bytes())['records']
        for record in rows:
            key = record['launch']
            require(record['capture_sha256'] == digest(runtime.json_bytes(reloaded[key])))
            for item in runtime.ITEMS:
                if item != 'command.json':
                    require(captures[key][item] == reloaded[key][item])
        reject(normalize, runtime, source, pack)
        invalid = deepcopy(captures)
        invalid[name]['qmp-wire.jsonl'] += '\n'
        (path/'summary.json').write_bytes(runtime.json_bytes(summary))
        (path/'captures.bin.xz').write_bytes(runtime.compressed_snapshot(invalid))
        reject(normalize, runtime, path, path/'bad')
    print('disk-init capture relocation checked')


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE.parent)
