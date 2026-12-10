#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute FIONREAD through the typed common router with complete root checks."""
from __future__ import annotations
import argparse
import gzip
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_hia_linux_vfs_dispatch as build
import test_hia_linux_vfs_dispatch as existing
import test_x86_vfs_fionread_syscalls as standalone
import vfs_unified_dispatch_support as common

ARENAS = (4192, 33264, 33272, 33288)
sha = build.sha


def frozen():
    names = {str(build.SOURCE.relative_to(ROOT)),
             str(standalone.ORIGINAL.relative_to(ROOT)),
             'tests/test_hia_linux_vfs_fionread_dispatch.py',
             'tools/vfs_native_fionread_dispatch.mk'}
    paths = {*build.prelink_input_paths(), *build.vectors.source_paths(),
             *build.positional_vectors.source_paths(), *build.positional_vectors2.source_paths(),
             *build.subviews.input_paths(), *build.disjoint.input_paths(),
             *(path for path, _ in build.ADAPTERS.values())}
    names.update(str(path.relative_to(ROOT)) for path in paths)
    names.update(str(module.SOURCE.relative_to(ROOT)) for module, _ in build.PROVIDERS.values())
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                names.add(str(path.relative_to(ROOT)))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def cases():
    rows = []
    previous = standalone.check
    try:
        standalone.check = lambda function, q, u, s: rows.append((bytes(q), bytes(u), bytes(s)))
        receipt = standalone.campaign(None)
    finally:
        standalone.check = previous
    assert len(rows) == receipt['calls']
    return rows, receipt


def extended(q, u, s, size, index):
    tail = bytes((i * 17 + index * 3 + 31) % 256 for i in range(size - 4096))
    pin = bytes((i * 31 + index * 7 + 191) % 256 for i in range(32))
    return q + common.namespace(), u + tail, s + pin


def expected(roots, oracles=None):
    q, a, s = roots
    if len(q) != 224 or len(a) not in ARENAS or len(s) != 9024:
        return (-5) & common.U64, q, a, s
    q = common.canonical(q)
    if common.get(q) != 16 and oracles is not None:
        value, request, arena, state = common.baseline(oracles, q, a[:4192], s)
        return value, request, arena + a[4192:], state
    value, user, state = standalone.expected(q[:128], a[:4096], s[:8992])
    return value & common.U64, q, user + a[4096:], state + s[8992:]


def campaign(function, output, oracles):
    samples, original = cases()
    counts = {str(size): 0 for size in ARENAS}
    path = output / 'complete-roots.jsonl.gz'
    with gzip.open(path, 'wt', encoding='ascii') as stream:
        for index, (q, u, s) in enumerate(samples):
            for size in ARENAS:
                before = extended(q, u, s, size, index)
                actual, wanted = common.invoke(function, *before), expected(before, oracles)
                assert actual == wanted, (index, size, existing.observations(actual),
                                           existing.observations(wanted))
                assert actual[3] == before[2]
                if len(q) == 128 and len(u) == 4096 and len(s) == 8992:
                    if common.get(common.canonical(before[0])) == 16:
                        assert actual[2][4096:] == before[1][4096:]
                    assert actual[1] == common.canonical(before[0])
                stream.write(json.dumps({'index': index, 'arena': size,
                    'before': [raw.hex() for raw in before],
                    'result': actual[0], 'after': [raw.hex() for raw in actual[1:]]},
                    sort_keys=True) + '\n')
                counts[str(size)] += 1
    return {'status': 'PASS', 'calls': sum(counts.values()), 'arena_calls': counts,
            'standalone_input_campaign': original, 'records': str(path),
            'records_sha256': sha(path.read_bytes()), 'full_roots_observed': True,
            'fionread_private_arena_tails_and_pin_bytes_preserved': True,
            'raw_syscall_normalized_before_provider': True}


def controls(args, output, production):
    source = build.SOURCE.read_bytes()
    specs = {
        'wrong-canonical-span': (
            b'fionread_state_size:usize = const() {"value":8992}',
            b'fionread_state_size:usize = const() {"value":9024}', standalone.request()),
        'unsigned-errno': (
            b'fionread_result:u64 = call(fionread_code) {"function":"unified_signed_u32"}',
            b'fionread_result:u64 = int.cast(fionread_code) {"mode":"wrap"}', standalone.request(fd=8)),
    }
    observations = {}
    for name, (old, new, q) in specs.items():
        assert source.count(old) == 1
        directory = output / name
        directory.mkdir()
        changed = source.replace(old, new)
        row = build.strict.compile_twice(args.subviews, directory, 'changed-router', changed)
        selected = production['objects']['router']
        assert row['object_sha256'] != selected['object_sha256']
        objects = list(production['object_paths'])
        hashes = list(production['prelink']['admitted_object_sha256'])
        index = objects.index(selected['path'])
        objects[index], hashes[index] = row['path'], row['object_sha256']
        linked = build.admit_and_link(args.compiler, directory, list(map(Path, objects)),
                                      expected_object_sha256=hashes)
        library, function, loaded = common.load_checked(linked['linked']['path'])
        before = extended(q, standalone.PAGE, standalone.layout().encode(), 33288, 3)
        actual, wanted = common.invoke(function, *before), expected(before)
        assert actual != wanted and actual[1] == wanted[1] and actual[3] == wanted[3]
        if name == 'wrong-canonical-span':
            assert actual[0] == (-5) & common.U64 and actual[2] == before[1]
        else:
            assert actual[1:] == wanted[1:]
        observations[name] = {'status': 'DETECTED', 'native': row, 'prelink': linked['prelink'],
                              'loaded': loaded, 'actual': existing.observations(actual),
                              'expected': existing.observations(wanted),
                              'normally_returned': True, 'same_symbol_replacement': True}
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'views', 'subviews', 'disjoint', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ('compiler', 'views', 'subviews', 'disjoint', 'output'):
        setattr(args, name, getattr(args, name).resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = frozen()
    report = {'schema': 'heptakernel.native-vfs-fionread-dispatch.v1', 'status': 'FAIL',
              'full_linux_acceptance': 'HOLD', 'guest_executions': 0, 'inputs': inputs}
    def save():
        (args.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        production = build.build_bundle(args.subviews, args.views, args.compiler,
            args.output / 'bundle', disjoint_compiler_dir=args.disjoint.parent)
        assert production['prelink']['objects'] == 23
        report['production'] = production
        library, function, report['loaded'] = common.load_checked(production['linked']['path'])
        functions, receipts, retained = common.originals(args.compiler, args.output / 'originals')
        report['original_providers'] = receipts
        report['campaign'] = campaign(function, args.output, functions)
        save()
        report['unchanged_original_routes'] = existing.campaign(function, functions, args.output)
        report['controls'] = controls(args, args.output, production)
        assert inputs == frozen(), 'native FIONREAD qualification source changed during execution'
        report['all_inputs_reread'] = True
        report['status'] = 'PASS'
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        save()
    print(json.dumps({'status': report['status'], 'calls': report['campaign']['calls'],
                      'original_calls': report['unchanged_original_routes']['calls'],
                      'controls': len(report['controls'])}, sort_keys=True))


if __name__ == '__main__':
    main()
