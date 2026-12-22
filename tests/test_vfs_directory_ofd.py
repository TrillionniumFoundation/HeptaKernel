#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute directory reads on live canonical open/dup/close/seek ownership."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import random
import struct
import sys
import time
if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory owner qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import vfs_directory_ofd_support as native
import vfs_directory_ofd_reference as reference
from test_guest_open_native import get, put, words, invoke as original_invoke, signed
from test_guest_open_seek_native import Model
from test_x86_vfs_scalar_syscalls import saved, FILL
layout = native.author
MASK = (1 << 64) - 1
HELPERS = dict(owner='vfs_open_owner', install='vfs_fd_lifecycle', lifecycle='x86_vfs_lifecycle_syscalls', scalar='x86_vfs_scalar_syscalls')


def build_helpers(compiler, output):
    result, functions = {}, {}
    for name, source in HELPERS.items():
        directory = output / name; directory.mkdir(parents=True, exist_ok=False)
        data = (ROOT / 'src' / (source + '.hepta')).read_bytes(); (directory / 'subject.hepta').write_bytes(data)
        outputs = [native.run_logged(directory, 'compile-' + str(i), [compiler], stdin=data, env={'PATH': ''}) for i in range(2)]
        assert outputs[0] == outputs[1] and outputs[0].startswith(b'\x7fELF')
        obj, shared = directory / 'subject.o', directory / 'subject.so'; obj.write_bytes(outputs[0])
        native.run_logged(directory, 'link', ['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', shared, obj])
        assert not native.run_logged(directory, 'nm', ['nm', '-u', shared]).strip()
        library, fn, binding = native.common.load_shared(shared, obj, 'f0', C.c_uint32)
        fn._keep = library; functions[name] = fn
        result[name] = dict(source=native.identity(directory / 'subject.hepta'), object=native.identity(obj),
            shared=native.identity(shared), binding=binding, identical_compilations=2)
    return result, functions


class Session:
    def __init__(self, fn, helpers, image, payload, store, log, report, *, model=None, mapping=(2, 0)):
        self.fn, self.helpers, self.image, self.payload = fn, helpers, image, payload
        self.store, self.log, self.report = store, log, report
        self.model = copy.deepcopy(model) if model is not None else Model()
        self.root = native.common.GuardedView(reference.state(self.model.encode(), mapping=mapping), guard_end=True, salt=137)
        self.im = native.common.GuardedView(image, readonly=True, guard_end=True, salt=151)
        self.initial_address = self.root.address

    def snapshot(self): return C.string_at(self.root.address, self.root.length)
    def save(self, row):
        row.update(ordinal=self.report['entries'], root_address=self.initial_address)
        self.log.write(json.dumps(row, sort_keys=True) + '\n'); self.log.flush()
        self.report['entries'] += 1

    def call_owner(self, name, request, reply, expected_owner, label):
        before = self.snapshot(); q = native.common.GuardedView(request, readonly=True, guard_end=True)
        r = native.common.GuardedView(reply, guard_end=True)
        try:
            code = int(self.helpers[name](q.address, q.length, r.address, r.length,
                self.root.address + layout.OWNER_OFFSET, layout.OWNER_BYTES))
            response = C.string_at(r.address, r.length); after = self.snapshot()
            expected = before[:layout.OWNER_OFFSET] + expected_owner + before[layout.CONTEXT_OFFSET:]
            memory = [q.check(request), r.check(response), self.root.check(expected), self.im.check(self.image)]
            for row in memory: row.pop('payload_hex')
            assert after == expected and self.root.address == self.initial_address
            self.report['lifecycle_calls'] += 1
            self.save(dict(kind='lifecycle', operation=label, helper=name, result=code,
                request=self.store.put(request), reply_before=self.store.put(reply), reply_after=self.store.put(response),
                before=self.store.put(before), after=self.store.put(after), expected=self.store.put(expected), memory=memory))
            return code, response
        finally: q.close(); r.close()

    def operation(self, op, arg, extra=0, whence=0):
        before_owner = self.model.encode(); expected, _ = self.model.operate(op, arg, extra, whence)
        if op == 0:
            q = words(0, 0, arg, extra, 0, 0)
            code, plan = self.call_owner('owner', q, b'?' * 4216, before_owner, 'open-plan')
            assert code == 0
            if signed(get(plan, 8)):
                assert signed(get(plan, 8)) == expected; return expected
            _, _, result, fd, gen, obj, og, inode, mode, flags, side, refs = get(plan, 0, 12)
            assert result == expected
            request = words(fd, gen, 0, obj, mode)
            code, reply, stage = original_invoke(self.helpers['install'], request, b'?' * 40, before_owner[:256])
            self.report['staging_calls'] += 1
            self.save(dict(kind='stage', request=self.store.put(request), before=self.store.put(before_owner[:256]),
                reply=self.store.put(reply), after=self.store.put(stage), result=code))
            assert code == 0 and get(reply) == 0
            transaction = words(1) + q[8:] + reply + stage
            code, reply = self.call_owner('owner', transaction, b'?' * 4216, self.model.encode(), 'open-commit')
            assert code == 0 and get(reply, 8) == 0 and get(reply, 16) == expected
        else:
            number, helper = {1: (32, 'lifecycle'), 2: (3, 'lifecycle'), 7: (8, 'scalar')}[op]
            code, reply = self.call_owner(helper, saved(number, arg, extra, whence), FILL,
                self.model.encode(), {1: 'dup', 2: 'close', 7: 'lseek'}[op])
            assert code == 0 and signed(get(reply)) == expected and reply[8:] == bytes(88)
        return expected

    def read(self, fd, capacity, label, *, linear_return=None, output_size=None, expect_match=True):
        put_bytes = words(fd, capacity); C.memmove(self.root.address, put_bytes, len(put_bytes))
        before = self.snapshot(); size = (capacity & 0xffffffff) if output_size is None else output_size
        assert size <= 65536
        initial_output = reference.batch.poison(size + 17, 181)
        expected = reference.oracle(self.image, before, initial_output, self.payload, linear_return=linear_return)
        out = native.common.GuardedView(initial_output, guard_end=True, salt=173)
        try:
            code = int(self.fn(self.im.address, self.im.length, self.root.address, self.root.length, out.address, out.length))
            after, emitted = self.snapshot(), C.string_at(out.address, out.length)
            observed = code, after, emitted
            match = observed == expected
            memory = [self.im.check(self.image), self.root.check(after), out.check(emitted)]
            for row in memory: row.pop('payload_hex')
            self.report['directory_calls'] += 1
            self.save(dict(kind='directory', label=label, image=self.store.put(self.image), payload=self.store.put(self.payload),
                before=self.store.put(before), output_before=self.store.put(initial_output), result=code,
                after=self.store.put(after), output_after=self.store.put(emitted), expected_result=expected[0],
                expected=self.store.put(expected[1]), expected_output=self.store.put(expected[2]),
                whole_roots_equal=match, expected_match=expect_match, linear_return=linear_return, memory=memory))
            assert match is expect_match, (label, code, expected[0])
            if expect_match:
                for i, desc in enumerate(self.model.ofds):
                    desc[0] = get(expected[1], layout.OWNER_OFFSET + 384 + i * 48)
                    desc[2] = get(expected[1], layout.OWNER_OFFSET + 400 + i * 48)
                assert expected[1][layout.OWNER_OFFSET:layout.CONTEXT_OFFSET] == self.model.encode()
            return code, emitted
        finally: out.close()

    def close(self): self.root.close(); self.im.close()


def exercise(fn, helpers, store, log, report):
    payload = reference.batch.tombstone_payload(); image = reference.batch.with_payload(payload)
    s = Session(fn, helpers, image, payload, store, log, report)
    try:
        assert s.operation(0, 1, 1) == 0
        assert s.operation(1, 0) == 1
        assert s.read(0, 24, 'first-through-original')[0] == 24
        assert s.read(1, 32, 'next-through-dup')[0] == 32
        assert s.operation(0, 1, 1) == 2
        assert s.read(2, 24, 'independent-open-starts-at-zero')[0] == 24
        assert s.operation(2, 0) == 0
        assert s.read(0, 64, 'closed-original-is-ebadf')[0] == (-9) & MASK
        assert s.read(1, 24, 'alias-survives-original-close')[0] == 24
        assert s.read(1, 24, 'eof-through-alias')[0] == 0
        assert s.operation(7, 1, 0) == 0
        assert s.read(1, 0, 'zero-capacity-commits-skipped-tombstone')[0] == (-22) & MASK
        assert s.read(1, 23, 'short-first-record-preserves-cursor')[0] == (-22) & MASK
        assert s.read(1, 64, 'whole-prefix-two-records')[0] == 56
        assert s.read(1, 24, 'whole-prefix-last-record')[0] == 24
        assert s.read(1, 24, 'eof-again')[0] == 0
        assert s.operation(2, 1) == 0
        assert s.operation(0, 1, 1) == 0
        assert s.read(0, 24, 'reused-ofd-starts-at-zero')[0] == 24
        assert s.operation(7, 0, 0) == 0
        assert s.read((0xaabbccdd << 32), (1 << 32) | 24, 'low32-fd-and-count')[0] == 24
        assert s.operation(0, 2, 1) == 1
        assert s.read(1, 64, 'regular-inode-enotdir')[0] == (-20) & MASK
        assert s.operation(0, 1, 2) == 3
        assert s.read(3, 64, 'write-only-owner-ebadf')[0] == (-9) & MASK
        for fd in (8, 0xffffffff, MASK):
            assert s.read(fd, 64, 'invalid-fd-' + str(fd))[0] == (-9) & MASK
        for capacity in (0x80000000, 0xffffffff, 65):
            assert s.read(0, capacity, 'invalid-capacity-' + str(capacity), output_size=32)[0] == (-22) & MASK
        report['same_allocation_lifecycle'] = dict(status='PASS', root_address=s.initial_address,
            shared_cursor=True, independent_open=True, final_close_and_reuse=True, native_seek_rewind=True)
    finally: s.close()
    # Independent complete ext2 payloads include permuted indirect blocks and
    # retained debugfs directories; every emitted byte and owner field is checked.
    maximum, data, _ = reference.batch.linear.maximum_image()
    fixtures, provenance = native.batch.linear.image_reference()
    report['retained_image_reference'] = provenance
    targets = [('maximum', maximum, data, 2)] + [(row['name'], row['image'], row['directory'], row['inode']) for row in fixtures]
    report['complete_walks'] = []
    for name, im, data, inode in targets:
        s = Session(fn, helpers, im, data, store, log, report, mapping=(inode, 0))
        try:
            s.operation(0, 1, 1); s.operation(1, 0)
            rows = []; start = report['directory_calls']
            for i in range(2048):
                code, output = s.read(i % 2, 512, name + '-' + str(i))
                assert code < 1 << 63
                if code == 0: break
                rows += reference.batch.model.parse_dirents(output, code)
            else: raise AssertionError('complete directory walk did not reach EOF')
            assert rows == reference.batch.live_records(im, data)
            report['complete_walks'].append(dict(name=name, entries=len(rows), calls=report['directory_calls'] - start,
                final_cursor=s.model.ofds[0][2], directory_bytes=len(data), alternating_dup_descriptors=True))
        finally: s.close()
    # Repeated native lifetime operations preserve exactly the independently
    # expected owner graph, even as descriptor numbers and OFDs are reused.
    rng = random.Random(0xD1EC70)
    for trace in range(4):
        s = Session(fn, helpers, image, payload, store, log, report)
        try:
            s.operation(0, 1, 1)
            for step in range(32):
                live = [i for i, fd in enumerate(s.model.fds) if fd[1] is not None]
                choice = rng.randrange(5)
                if not live or choice == 0: s.operation(0, 1, 1)
                elif choice == 1: s.operation(1, rng.choice(live))
                elif choice == 2: s.operation(2, rng.choice(live))
                elif choice == 3: s.operation(7, rng.choice(live), 0)
                else: s.read(rng.choice(live), rng.choice((0, 23, 24, 32, 64)), 'mixed-%d-%d' % (trace, step))
        finally: s.close()


def fixed_case(fn, image, before, output, payload, store, log, report, label, linear_return=None):
    expected = reference.oracle(image, before, output, payload, linear_return=linear_return)
    report.setdefault('fixed_call_attempts', 0); report.setdefault('fixed_calls_completed', 0)
    observed = native.batch.linear.observe(fn, image, before, output, expected, report, 'fixed', request_readonly=False)
    row = dict(kind='fixed', label=label, image=store.put(image), before=store.put(before), payload=store.put(payload),
        output_before=store.put(output), result=observed['actual_return'], after=store.put(observed['request_after']),
        output_after=store.put(observed['output_after']), expected_result=expected[0], expected=store.put(expected[1]),
        expected_output=store.put(expected[2]), memory=observed['guarded_memory'], linear_return=linear_return)
    row['ordinal'] = report['entries']; report['entries'] += 1
    log.write(json.dumps(row, sort_keys=True) + '\n'); log.flush()
    assert observed['input_unchanged'] and observed['whole_buffer_oracle_matches'], label


def refusals(fn, store, log, report):
    model = Model(); model.operate(0, 1, 1); model.operate(1, 0)
    payload = reference.batch.tombstone_payload(); image = reference.batch.with_payload(payload)
    initial = reference.state(model.encode(), capacity=64); output = bytes([0x73]) * 81
    for at in (24, 256, 264, 384, 392, 400, 408, 416, 424, 456, 776, 4888):
        modified = bytearray(initial); put(modified, layout.OWNER_OFFSET + at, MASK)
        fixed_case(fn, image, bytes(modified), output, payload, store, log, report, 'owner-corruption-' + str(at))
    for size in (0, 63, layout.STATE_BYTES - 1, layout.STATE_BYTES + 1):
        fixed_case(fn, b'', (initial + b'X')[:size], b'', b'', store, log, report, 'root-shape-' + str(size))
    for cursor in (0, 1, len(payload), len(payload) + 1):
        changed = copy.deepcopy(model); changed.ofds[0][2] = cursor
        fixed_case(fn, image, reference.state(changed.encode(), capacity=64), output, payload,
            store, log, report, 'cursor-' + str(cursor))
    for cursor in (0, len(payload)):
        exhausted = copy.deepcopy(model); exhausted.ofds[0][0] = MASK; exhausted.ofds[0][2] = cursor
        fixed_case(fn, image, reference.state(exhausted.encode(), capacity=64), output, payload,
            store, log, report, 'generation-exhausted-' + str(cursor))
    fixed_case(fn, b'', initial, output, b'', store, log, report, 'empty-image', (-5) & MASK)


def verify_trace(output):
    report = json.loads((output / 'report.json').read_bytes())
    assert report['status'] == 'PASS'
    for name, row in report['sources'].items():
        path = Path(name)
        assert native.identity(path) == row
        assert (output / 'inputs' / path.relative_to(ROOT)).read_bytes() == path.read_bytes()
    bound_library, bound_function = native.restore(report['build'])
    helper_handles = []
    for name, row in report['helpers'].items():
        source = (ROOT / 'src' / (HELPERS[name] + '.hepta')).read_bytes()
        assert Path(row['source']['path']).read_bytes() == source
        for key in ('source', 'object', 'shared'):
            assert native.identity(row[key]['path']) == row[key]
        folder = Path(row['source']['path']).parent
        for i in range(2):
            assert (folder / ('compile-%d.stdout' % i)).read_bytes() == Path(row['object']['path']).read_bytes()
            status = json.loads((folder / ('compile-%d.status.json' % i)).read_bytes())
            assert status['process_started'] and status['exit_code'] == 0 and status['output_capture_complete']
        library, function, binding = native.common.load_shared(row['shared']['path'], row['object']['path'], 'f0', C.c_uint32)
        assert binding == row['binding']; helper_handles.append((library, function))
    store = native.batch.BufferStore(output)
    counts = dict(directory=0, lifecycle=0, stage=0, fixed=0)
    for ordinal, line in enumerate((output / 'trace.jsonl').read_text().splitlines()):
        row = json.loads(line); assert row['ordinal'] == ordinal; counts[row['kind']] += 1
        values = {name: store.get(value) for name, value in row.items() if isinstance(value, dict) and 'compressed_sha256' in value}
        if row['kind'] in ('directory', 'fixed'):
            expected = reference.oracle(values['image'], values['before'], values['output_before'], values['payload'], linear_return=row['linear_return'])
            assert expected == (row['expected_result'], values['expected'], values['expected_output'])
            assert expected == (row['result'], values['after'], values['output_after'])
        elif row['kind'] == 'lifecycle':
            assert values['after'] == values['expected']
        for memory in row.get('memory', []):
            assert memory['complete_mapping_matches'] and memory['canaries_unchanged']
    assert sum(counts.values()) == report['entries']
    assert counts['directory'] == report['directory_calls'] and counts['fixed'] == report['fixed_calls_completed']
    assert counts['lifecycle'] == report['lifecycle_calls'] and counts['stage'] == report['staging_calls']
    return dict(status='PASS', counts=counts, trace=native.identity(output / 'trace.jsonl'),
        all_complete_buffers_reread=True, current_sources_and_archived_inputs_equal=True,
        complete_loaded_native_text_rechecked=True, new_native_calls=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--disjoint-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        result = verify_trace(args.verify_only.resolve().parent)
        print(json.dumps(result, sort_keys=True)); return
    if not args.output: parser.error('--output is required')
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.vfs-directory-ofd.v1', status='RUNNING', started_unix=time.time(),
        entries=0, directory_calls=0, lifecycle_calls=0, staging_calls=0, actual_native_gate_calls=0,
        native_gate_call_attempts=0, default_syscall_integrated=False, full_linux_acceptance='HOLD', guest_boots=0)
    store = native.batch.BufferStore(output)
    try:
        if args.build_report:
            report['build_report'] = native.identity(args.build_report)
            build = json.loads(args.build_report.read_bytes()); library, fn = native.restore(build)
            core = Path(build['originals']['toolchains']['core_binary']['path'])
            report['new_subject_compilations'] = 0; report['reused_subject_compilations'] = 11
        else:
            if not all((args.core_compiler, args.views_compiler_dir, args.disjoint_compiler_dir)):
                parser.error('provide --build-report or all three compiler paths')
            build, handles = native.build(args.core_compiler, args.views_compiler_dir, args.disjoint_compiler_dir, output / 'build', report)
            library, fn = handles['owner']; core = args.core_compiler
            report['new_subject_compilations'] = 11; report['reused_subject_compilations'] = 0
        report['build'] = build
        report['helpers'], helpers = build_helpers(core, output / 'helpers')
        report['new_lifecycle_compilations'] = 8
        source_paths = {native.SOURCE, Path(__file__).resolve(), Path(reference.__file__), Path(native.__file__),
            Path(layout.__file__), *(ROOT / 'src' / (name + '.hepta') for name in HELPERS.values())}
        source_paths |= {Path(module.__file__).resolve() for module in tuple(sys.modules.values())
            if getattr(module, '__file__', None) and Path(module.__file__).resolve().is_relative_to(ROOT)}
        report['sources'] = {str(path): native.identity(path) for path in sorted(source_paths)}
        for path in source_paths:
            target = output / 'inputs' / path.relative_to(ROOT); target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        with (output / 'trace.jsonl').open('w') as log:
            exercise(fn, helpers, store, log, report)
            refusals(fn, store, log, report)
        report['linux_reference'] = reference.linux_reference()
        assert report['sources'] == {str(path): native.identity(path) for path in sorted(source_paths)}
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        report['finished_unix'] = time.time(); native.write_json(output / 'report.json', report)
    readback = verify_trace(output); native.write_json(output / 'readback.json', readback)
    print(json.dumps(dict(status=report['status'], directory_calls=report['directory_calls'],
        lifecycle_calls=report['lifecycle_calls'], staging_calls=report['staging_calls'], fixed_calls=report['fixed_calls_completed'],
        linux_getdents64_calls=report['linux_reference']['actual_getdents64_calls'], report=str(output / 'report.json')), sort_keys=True))


if __name__ == '__main__': main()
