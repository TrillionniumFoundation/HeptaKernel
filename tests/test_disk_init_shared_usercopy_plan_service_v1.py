#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the shared-v2 planner through the existing public service ABI.

The subject is the admitted ordinary two-object graph.  The privileged
transfer is checked by the build reader but is never loaded by this test.
"""
from __future__ import annotations

import argparse
import collections
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared usercopy service qualification requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_shared_usercopy_plan_service_v1_build_support as support
import test_disk_init_shared_usercopy_plan as reference

SCHEMA = 'heptakernel.shared-usercopy-public-service-host.v1'
sha, identity, save = support.sha, support.identity, support.save
EXPORT = support.EXPORT
ROOT_BYTES = [64, 65600, 192]


def load_function(library):
    loaded = C.CDLL(str(library))
    fn = getattr(loaded, EXPORT)
    fn.argtypes = [C.c_void_p, C.c_uint64] * 3
    fn.restype = C.c_uint64
    return loaded, fn


def loaded_text(library, fn):
    parsed = support.common.object_support.elf(Path(library).read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(fn, C.c_void_p).value - parsed['symbols'][EXPORT]['value'] + section['address']
    actual = C.string_at(base, section['size'])
    assert actual == section['data']
    return dict(bytes=len(actual), sha256=sha(actual), complete_loaded_text_unchanged=True)


class Campaign(reference.Campaign):
    """Keep the independent interval oracle and replace only its subject."""
    def __init__(self, module, output, trace):
        self.built = module
        self.output, self.trace = output, trace
        self.library, self.fn = load_function(module['shared_library']['path'])
        self.counts, self.returns = collections.Counter(), collections.Counter()
        self.names, self.payloads = set(), {}
        (output / 'roots').mkdir()

    def loaded_text(self):
        return loaded_text(self.built['shared_library']['path'], self.fn)

    def retained(self, index, buffers, assignments):
        """Call one allocation set again; caller changes are explicit bytes."""
        preceding = [b.read() for b in buffers]
        assigned = {}
        for slot, raw in assignments.items():
            assert len(raw) == len(buffers[slot].data)
            C.memmove(buffers[slot].address, raw, len(raw))
            assigned[str(slot)] = self.retain(raw)
        roots = [b.read() for b in buffers]
        expected = reference.model(*roots)
        actual = self.fn(*[part for b in buffers for part in (b.address, len(b.data))])
        after = [b.read() for b in buffers]
        assert actual == expected['status']
        assert after == roots[:2] + [expected['output']]
        row = dict(index=index, status=actual, signed_status=expected['signed_status'],
            before=[self.retain(v) for v in roots], after=[self.retain(v) for v in after],
            preceding=[self.retain(v) for v in preceding], caller_assignments=assigned,
            payload_addresses=[b.address for b in buffers],
            all_guards_retained=True, expected_output_sha256=sha(expected['output']))
        self.counts['retained_service_calls'] += 1
        self.counts['retained_complete_root_bytes_compared'] += sum(map(len, roots))
        return row


def retained_history(campaign):
    original = reference.base_fixture(fragmented=True)
    frames = reference.available(original)
    heap = reference.repack(original, heap=frames[:2], hg=2, byte_epoch=2)
    byte_only = reference.repack(heap, current=reference.HEAP + 2 * reference.PAGE - 1,
                                byte_epoch=3)
    shrunk = reference.repack(byte_only, heap=frames[:1], hg=3, byte_epoch=4)
    replaced = reference.repack(shrunk, heap=frames[2:4], hg=4, byte_epoch=5)
    stale = reference.edited(replaced, 360, 3)
    q = reference.request(reference.HEAP + reference.PAGE - 7, 12, 1)
    buffers = [reference.Buffer(raw, guard) for raw, guard in zip(
        (q, original, reference.ownership.pattern(192, 79)), (0x91, 0xa3, 0xb5))]
    rows = []
    for index, assignments in enumerate(({}, {1: heap}, {1: byte_only}, {1: shrunk},
            {1: replaced}, {1: stale}, {1: replaced},
            {0: reference.edited(q, 0, 0)}, {0: q},
            {0: reference.request(reference.U64, 0)}, {0: q}), 1):
        rows.append(campaign.retained(index, buffers, assignments))
    assert rows[1]['after'][2] == rows[2]['after'][2]
    assert rows[4]['after'][2] != rows[3]['after'][2]
    assert rows[5]['status'] == reference.U64 - 4
    assert rows[5]['before'] == rows[5]['after']
    assert rows[7]['status'] == reference.U64 - 21
    assert len({tuple(row['payload_addresses']) for row in rows}) == 1
    return rows


def control_inputs(variant):
    owner = reference.base_fixture()
    q, before = reference.request(), reference.ownership.pattern(192, 67)
    if variant == 'owner-failure-returned-as-success':
        owner = reference.edited(owner, 0, 0)
    elif variant == 'truncated-shape-error':
        q = q[:-1]
    elif variant == 'anonymous-epoch-in-shared-plan':
        owner = reference.repack(owner, heap=reference.available(owner)[:1], hg=2, byte_epoch=2)
        q = reference.request(reference.HEAP + 3, 17)
    else:
        raise AssertionError(variant)
    return q, owner, before


def wrong_modules(campaign, built):
    rows = []
    for variant in support.CONTROL_EDITS:
        module = built['modules'][variant]
        library, fn = load_function(module['shared_library']['path'])
        first = loaded_text(module['shared_library']['path'], fn)
        roots = list(control_inputs(variant))
        expected = reference.model(*roots)
        buffers = [reference.Buffer(raw, guard) for raw, guard in zip(roots, (0x91, 0xa3, 0xb5))]
        actual = fn(*[part for b in buffers for part in (b.address, len(b.data))])
        after = [b.read() for b in buffers]
        assert after[:2] == roots[:2]
        assert (actual, after[2]) != (expected['status'], expected['output']), variant
        assert loaded_text(module['shared_library']['path'], fn) == first
        rows.append(dict(variant=variant, status=actual, expected_status=expected['status'],
            before=[campaign.retain(v) for v in roots], after=[campaign.retain(v) for v in after],
            expected_output_sha256=sha(expected['output']), wrong_native_implementation_detected=True,
            library=module['shared_library'], loaded_text=first))
    return rows


class Protected:
    def __init__(self, raw, readonly=False, inaccessible=False):
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
        self.libc.mmap.restype = C.c_void_p
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.mprotect.restype = C.c_int
        self.libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
        self.libc.munmap.restype = C.c_int
        self.size = ((len(raw) + 4095) // 4096 or 1) * 4096
        self.total = self.size + 8192
        self.base = self.libc.mmap(None, self.total, 0, 0x22, -1, 0)
        assert self.base not in (None, C.c_void_p(-1).value), C.get_errno()
        self.address = self.base + 4096 + self.size - len(raw)
        self.length = len(raw)
        self.inaccessible = inaccessible
        if not inaccessible:
            assert self.libc.mprotect(self.base + 4096, self.size, 3) == 0
            C.memmove(self.address, raw, len(raw))
            if readonly:
                assert self.libc.mprotect(self.base + 4096, self.size, 1) == 0

    def read(self):
        assert not self.inaccessible
        return C.string_at(self.address, self.length)

    def close(self):
        assert self.libc.munmap(self.base, self.total) == 0


GUARD_CASES = ('heap-cross-page', 'heap-prefix', 'readonly-initial', 'bad-owner',
               'bad-request', 'zero-invalid-address')


def guard_inputs(case):
    owner = reference.base_fixture()
    owner = reference.repack(owner, heap=reference.available(owner)[:2], hg=2, byte_epoch=2)
    q = reference.request(reference.HEAP + reference.PAGE - 7, 12, 1)
    if case == 'heap-prefix':
        owner = reference.repack(owner, heap=reference.owner_model(owner)['heap'][:1], hg=3, byte_epoch=3)
    elif case == 'readonly-initial':
        q = reference.request(reference.INITIAL, 16, 1)
    elif case == 'bad-owner':
        owner = reference.edited(owner, 360, 1)
    elif case == 'bad-request':
        q = reference.edited(q, 40, 1)
    elif case == 'zero-invalid-address':
        q = reference.request(reference.U64, 0)
    else:
        assert case == 'heap-cross-page'
    return [q, owner, reference.ownership.pattern(192, 87)]


def guard_worker(library, case, output):
    loaded, fn = load_function(library)
    text_before = loaded_text(library, fn)
    if case.startswith('shape-'):
        _, root, length = case.split('-')
        lengths = list(ROOT_BYTES)
        lengths[int(root)] = int(length)
        blocks = [Protected(bytes(1), inaccessible=True) for _ in range(3)]
        try:
            actual = fn(*[part for block, count in zip(blocks, lengths) for part in (block.address, count)])
            assert actual == reference.U64 - 21
            row = dict(case=case, status=actual, root_lengths=lengths, all_roots_no_access=True,
                       native_calls=1, subject_library=identity(library))
        finally:
            for block in blocks:
                block.close()
    else:
        roots = guard_inputs(case)
        expected = reference.model(*roots)
        blocks = [Protected(raw, readonly=i < 2) for i, raw in enumerate(roots)]
        try:
            actual = fn(*[part for block in blocks for part in (block.address, block.length)])
            after = [block.read() for block in blocks]
            assert actual == expected['status'] and after == roots[:2] + [expected['output']]
            row = dict(case=case, status=actual, before_hex=[raw.hex() for raw in roots],
                       after_hex=[raw.hex() for raw in after], native_calls=1,
                       readonly_inputs=True, exact_active_ends_at_guard=True,
                       subject_library=identity(library))
        finally:
            for block in blocks:
                block.close()
    assert loaded_text(library, fn) == text_before
    row['loaded_text'] = text_before
    save(output, row)


def guarded_campaign(output, library):
    cases = list(GUARD_CASES)
    for index, required in enumerate(ROOT_BYTES):
        cases.extend(f'shape-{index}-{length}' for length in (0, required - 1, required + 1))
    rows = []
    directory = output / 'guarded'
    directory.mkdir()
    for case in cases:
        result = directory / (case + '.json')
        command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                   '--guard-worker', case, '--library', str(library), '--output', str(result)]
        run = subprocess.run(command, capture_output=True, timeout=30, check=False)
        (directory / (case + '.stdout')).write_bytes(run.stdout)
        (directory / (case + '.stderr')).write_bytes(run.stderr)
        assert run.returncode == 0, (case, run.returncode, run.stderr.decode(errors='replace'))
        row = json.loads(result.read_bytes())
        assert row['case'] == case and row['native_calls'] == 1
        rows.append(dict(case=case, receipt=identity(result), exit_code=run.returncode))
    return rows


def qualify(output, build_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    built = support.verify(json.loads(Path(build_report).read_bytes()))
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        build_report=identity(build_report), source=identity(Path(__file__).resolve()),
        source_inputs={str(p.relative_to(ROOT)): identity(p) for p in support.source_paths()},
        python=identity(Path(sys.executable).resolve()), public_export=EXPORT,
        physical_transfer_calls=0, guest_executions=0, default_runtime_adopted=False,
        full_linux_acceptance='HOLD')
    try:
        trace = output / 'trace.jsonl.gz'
        with gzip.open(trace, 'wt', encoding='utf-8') as stream:
            campaign = Campaign(built['modules']['correct'], output, stream)
            first = campaign.loaded_text()
            states = reference.states()
            for function in (reference.normal_cases, reference.request_cases, reference.owner_cases,
                    reference.interval_samples, reference.heap_cases, reference.epoch_cases):
                function(campaign, states)
            reference.joint_lifetimes(campaign)
            report['retained_history'] = retained_history(campaign)
            report['compiled_controls'] = wrong_modules(campaign, built)
            assert campaign.loaded_text() == first
        report['guarded'] = guarded_campaign(output, built['modules']['correct']['shared_library']['path'])
        support.verify(built)
        assert campaign.counts['native_entry_calls'] == 1569
        assert campaign.counts['retained_service_calls'] == 11
        assert len(report['guarded']) == 15 and len(report['compiled_controls']) == 3
        report.update(status='PASS', counts=dict(campaign.counts),
            native_return_counts=dict(campaign.returns), trace=identity(trace),
            payloads=campaign.payloads, loaded_native_text=first,
            correct_service_calls=1569 + 11 + 15, compiled_wrong_module_calls=3,
            exact_complete_roots_compared=True, independent_interval_oracle=True,
            retained_allocation_snapshots_authored_by_reference=True,
            original_public_planner_native_text_preserved=True)
        from test_disk_init_shared_usercopy_plan_service_v1_saved import verify
        save(output / 'report.json', report)
        verify(output / 'report.json')
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        save(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--guard-worker', choices=(*GUARD_CASES,
        *(f'shape-{i}-{n}' for i, required in enumerate(ROOT_BYTES) for n in (0, required - 1, required + 1))))
    parser.add_argument('--library', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        assert args.library and not args.build_report
        guard_worker(args.library, args.guard_worker, args.output)
        return
    assert args.build_report and not args.library
    result = qualify(args.output, args.build_report)
    print(json.dumps({key: result[key] for key in ('status', 'correct_service_calls',
        'compiled_wrong_module_calls', 'physical_transfer_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
