#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute complete ordinary memory-start callers against old native and independent models."""
from __future__ import annotations
import argparse
import collections
import copy
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native caller verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_bitmap_pmm_callers_v2_native_support as support
import test_disk_init_pmm as boot_cases
import test_disk_init_pmm_reference as boot_model
import test_disk_init_user_memory_claim as claim_cases
import test_disk_init_user_memory_claim_reference as claim_model
import test_disk_init_memory_start as start_model
import test_pmm_multi_arena as arena_model
from hia_link_views_support import GuardedView

SCHEMA = 'heptakernel.disk-init-bitmap-pmm-callers-native.v2'
WORK_BYTES = 12288
BOOT_IO, CLAIM_IO = 8512, 8768
BOOT_REPLY, CLAIM_REPLY = 4384, 288
MASK = (1 << 64) - 1
ENTRY = {'boot': 'native_disk_init_pmm', 'claim': 'native_disk_init_user_memory_claim',
         'memory-start': 'native_disk_init_memory_start', 'boot-helper': 'pmm_count_call', 'claim-helper': 'um_call'}


def bytes_equal_except(actual, expected, ranges):
    assert len(actual) == len(expected)
    allowed = bytearray(len(actual))
    for start, count in ranges:
        assert start >= 0 and count >= 0
        end = min(len(actual), start + count)
        if start < end:
            allowed[start:end] = bytes([1]) * (end - start)
    assert all(flag or a == b for flag, a, b in zip(allowed, actual, expected)), next(
        (i for i, (flag, a, b) in enumerate(zip(allowed, actual, expected)) if not flag and a != b), None)
    return allowed.count(0)


def internal_prediction(kind, work):
    before = bytes(work); changed = bytearray(work)
    if kind == 'claim-helper':
        state_at, reply_at, request_at = 320, CLAIM_REPLY, 256
        count = struct.unpack_from('<Q', work, state_at + 16)[0]
        if not 1 <= count <= 32:
            return 4, [before]
        used = struct.unpack_from('<Q', work, state_at + 24 + 8 * count)[0]
        if not 105 <= used <= 4096:
            return 4, [before]
    else:
        state_at, reply_at, request_at = 4416, BOOT_REPLY, 4352
        used = struct.unpack_from('<Q', work, 4328)[0]
        assert 0 <= used <= 4096
    code, reply, state = arena_model.model(work[request_at:request_at + 32], 24, work[state_at:state_at + used])
    changed[reply_at:reply_at + 24] = reply
    changed[state_at:state_at + used] = state
    return code, [bytes(changed)]


def compare_pair(kind, before, lengths, expected, old, new):
    assert type(old['status']) is int and type(new['status']) is int
    assert old['status'] == new['status'] == expected['status']
    previous, current = [bytes.fromhex(v) for v in old['after']], [bytes.fromhex(v) for v in new['after']]
    assert len(previous) == len(current) == len(before)
    private = {index: [] for index in range(len(before))}
    if kind == 'boot':
        private[1] = [(BOOT_IO, 64)]
        assert previous[0] == before[0] and previous[2] == expected['metadata']
        assert previous[1][:128] == expected['receipt']
        if expected['work'] is None:
            bytes_equal_except(previous[1], before[1], [(128, 4176), (4320, 32), (4352, 32), (4384, 24), (4416, 4096)])
        else:
            assert previous[1] == expected['work']
    elif kind == 'claim':
        private[2] = [(CLAIM_IO, 64)]
        assert previous == [before[0], expected['metadata'], expected['work']]
    elif kind == 'memory-start':
        private[1] = [(start_model.PMM_AT + BOOT_IO, 64), (start_model.CLAIM_AT + CLAIM_IO, 64)]
        assert previous[0] == expected['after'][0] and previous[2] == expected['after'][2]
        bytes_equal_except(previous[1], expected['after'][1], expected['unconstrained_memory_ranges'])
    else:
        private[0] = [(BOOT_IO if kind == 'boot-helper' else CLAIM_IO, 64)]
        assert previous == expected['after']
    compared = 0
    for index, (prior, actual, initial) in enumerate(zip(previous, current, before)):
        compared += bytes_equal_except(actual, prior, private[index])
        for start, _ in private[index]:
            assert actual[start + 24:start + 32] == initial[start + 24:start + 32]
    if kind in ('boot', 'claim', 'memory-start'):
        assert current[0] == before[0]
    return current, compared


def check_mapping(record, before, after, readonly, salt):
    size = ((len(before) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
    first = bytes([salt]) * (size - len(before)) + before
    last = bytes([salt]) * (size - len(after)) + after
    expected = dict(logical_bytes=len(before), mapped_bytes=size, readonly_mapping=readonly,
        initial_complete_mapping_sha256=support.sha(first), observed_complete_mapping_sha256=support.sha(last),
        expected_complete_mapping_sha256=support.sha(last), complete_mapping_matches=True,
        payload_hex=after.hex(), canaries_unchanged=True, exact_logical_end_has_prot_none_page=True)
    assert support.canonical(record) == support.canonical(expected)
    if readonly:
        assert before == after


class Machine:
    def __init__(self, built, variant):
        row = built['graphs'][variant]; self.path = row['library']['path']
        self.library = C.CDLL(self.path); self.elf = support.elf(Path(self.path).read_bytes())
        self.text = self.elf['sections']['.text']
        entry = next(support.PUBLIC[name] for name in support.GRAPHS[variant])
        public = getattr(self.library, entry)
        self.base = C.cast(public, C.c_void_p).value - self.elf['symbols'][entry]['value']
        self.original = C.string_at(self.base + self.text['address'], self.text['size'])
        assert self.original == self.text['data']; self.functions = {}
        for kind, name in ENTRY.items():
            if name not in self.elf['symbols']:
                continue
            width = 1 if kind.endswith('-helper') else 3
            result = C.c_uint32 if width == 1 else C.c_uint64
            pointer = self.base + self.elf['symbols'][name]['value']
            self.functions[kind] = C.CFUNCTYPE(result, *([C.c_void_p, C.c_size_t] * width))(pointer)

    def call(self, kind, before, lengths):
        buffers = []
        try:
            for index, value in enumerate(before):
                buffers.append(GuardedView(value, readonly=index == 0 and not kind.endswith('-helper'),
                                           salt=0xa1 + index * 11, guard_end=True))
            spans = [(buf.address, buf.address + len(value)) for buf, value in zip(buffers, before)]
            assert all(b <= c or d <= a for i, (a, b) in enumerate(spans) for c, d in spans[i + 1:])
            code = self.functions[kind](*[part for buf, length in zip(buffers, lengths) for part in (buf.address, length)])
            after = [bytes(buf.mapping[buf.prefix + buf.offset:buf.prefix + buf.offset + buf.length]) for buf in buffers]
            maps = [buf.check(value) for buf, value in zip(buffers, after)]
            return dict(status=code, after=[value.hex() for value in after], mappings=maps,
                        addresses=[buf.address for buf in buffers])
        finally:
            for buf in buffers:
                buf.close()

    def finish(self):
        assert C.string_at(self.base + self.text['address'], self.text['size']) == self.original
        return dict(library=support.identity(self.path), base=self.base, text_address=self.base + self.text['address'],
                    text_bytes=self.text['size'], text_sha256=support.sha(self.original), unchanged=True)


class Observer:
    def __init__(self, built, stream, replay=False):
        self.built, self.stream, self.replay = built, stream, replay
        self.machines = {} if replay else {name: Machine(built, name) for name in support.GRAPHS}
        self.counts = collections.Counter(); self.compared = 0; self.actual_calls = 0; self.records = 0

    def observation(self, label, kind, before, lengths, variants):
        if self.replay:
            line = self.stream.readline(); assert line
            row = support.read_json(line)
        else:
            row = dict(index=self.records, label=label, kind=kind, lengths=lengths,
                       before=[value.hex() for value in before],
                       observations={name: self.machines[name + '-helper' if kind.endswith('-helper')
                           and name in ('old', 'new') else name].call(kind, before, lengths) for name in variants})
            self.stream.write(support.canonical(row) + '\n')
        assert set(row) == {'index', 'label', 'kind', 'lengths', 'before', 'observations'}
        assert type(row['index']) is int and row['index'] == self.records
        assert row['label'] == label and row['kind'] == kind and row['lengths'] == lengths
        assert row['before'] == [value.hex() for value in before] and set(row['observations']) == set(variants)
        for value in row['observations'].values():
            assert set(value) == {'status', 'after', 'mappings', 'addresses'}
            assert len(value['after']) == len(value['mappings']) == len(value['addresses']) == len(before)
            assert all(type(address) is int and address > 0 for address in value['addresses'])
            for index, (initial, encoded, mapped) in enumerate(zip(before, value['after'], value['mappings'])):
                actual = bytes.fromhex(encoded); assert len(actual) == len(initial)
                check_mapping(mapped, initial, actual, index == 0 and not kind.endswith('-helper'), 0xa1 + index * 11)
        self.records += 1; self.actual_calls += len(variants)
        return row['observations']

    def pair(self, label, kind, before, expected, lengths=None):
        before = list(map(bytes, before)); lengths = list(map(len, before)) if lengths is None else lengths
        rows = self.observation(label, kind, before, lengths, ('old', 'new'))
        after, compared = compare_pair(kind, before, lengths, expected, rows['old'], rows['new'])
        self.compared += compared; self.counts[kind] += 1
        return after


def helper_fixtures():
    pools = [('one-arena', boot_model.model(boot_model.boot_fixture())),
             ('two-arenas', boot_model.reference([(boot_model.WINDOW_LOW, 8 * 4096, 1, 1),
                 (boot_model.WINDOW_LOW + 16 * 4096, 8 * 4096, 1, 1)]))]
    for label, pool in pools:
        assert pool['status'] == 0
        for kind, at, reply, request in (('boot-helper', 4416, BOOT_REPLY, 4352),
                                         ('claim-helper', 320, CLAIM_REPLY, 256)):
            base = bytearray((i * 17 + 91) & 255 for i in range(WORK_BYTES))
            base[at:at + 4096] = pool['metadata']
            if kind == 'boot-helper':
                base[4320:4352] = boot_cases.words(0, pool['used_metadata_bytes'], pool['arena_count'], pool['free_pages'])
            for index, words in enumerate(((2, 0, 0, 0), (0, 1, 0, 0), (0, 16, 0, 0),
                                            (1, boot_model.WINDOW_LOW, 0, 0), (3, 0, 0, 0),
                                            (0, 3, 0, 0), (0, 1, 1, 0))):
                work = bytearray(base); work[request:request + 32] = boot_cases.words(*words)
                yield f'{label}-{kind}-operation-{index}', kind, bytes(work)
            base[request:request + 32] = boot_cases.words(0, 1, 0, 0)
            for defect, offset, value in (
                ('layout-magic', 0, 0), ('zero-arena-count', 16, 0), ('oversized-arena-count', 16, 33),
                ('used-too-small', 24 + 8 * pool['arena_count'], 104),
                ('used-too-large', 24 + 8 * pool['arena_count'], 4097)):
                work = bytearray(base); struct.pack_into('<Q', work, at + offset, value)
                if kind == 'boot-helper' and defect in ('used-too-small', 'used-too-large'):
                    # The boot helper gets its bounded logical extent from the
                    # original discover reply, so only the state table is bad.
                    assert struct.unpack_from('<Q', work, 4328)[0] == pool['used_metadata_bytes']
                yield f'{label}-{kind}-{defect}', kind, bytes(work)
            if pool['arena_count'] == 2:
                last = arena_model.decode(pool['packed_state'])[-1]['start']
                work = bytearray(base); struct.pack_into('<Q', work, at + last + 32, 7)
                yield f'{label}-{kind}-later-arena-free-count', kind, bytes(work)
            work = bytearray(base); work[at + pool['used_metadata_bytes'] - 1] |= 0x80
            yield f'{label}-{kind}-bitmap-last-byte', kind, bytes(work)


def campaign(observer):
    for label, boot, work, metadata in boot_cases.cases():
        before = [boot, work, metadata]
        observer.pair('boot/' + label, 'boot', before, boot_model.model(*before))
    baseline = None
    for label, boot, pool_fill, claim_fill in claim_cases.pool_cases():
        work = bytes(WORK_BYTES) if pool_fill == 0 else claim_cases.scratch(WORK_BYTES, pool_fill)
        initial = [boot, work, bytes(4096)]
        expected_pool = boot_model.model(*initial); assert expected_pool['status'] == 0
        actual_pool = observer.pair('pool/' + label, 'boot', initial, expected_pool)
        pool, metadata = actual_pool[1:]
        predicted_pool = dict(expected_pool, work=pool)
        claim_work = bytes(WORK_BYTES) if claim_fill == 0 else claim_cases.scratch(WORK_BYTES, claim_fill, 256)
        expected = claim_model.reference(predicted_pool, initial_work=claim_work, initial_metadata=metadata)
        after = observer.pair('claim/' + label, 'claim', [pool, metadata, claim_work], expected)
        if baseline is None:
            baseline = pool, metadata, predicted_pool
        if expected['status'] == 0:
            repeated = claim_model.reference(predicted_pool, initial_work=after[2], initial_metadata=after[1])
            observer.pair('claim/' + label + '/already-published', 'claim', after, repeated)
            stale = claim_model.reference(predicted_pool, initial_work=claim_work, initial_metadata=after[1])
            observer.pair('claim/' + label + '/already-claimed-metadata', 'claim', [pool, after[1], claim_work], stale)
    pool, metadata, expected_pool = baseline
    for label, pool_value, metadata_value, work, status in claim_cases.admission_cases(
            pool, metadata, expected_pool['used_metadata_bytes']):
        expected = claim_cases.early_refusal(status, metadata_value, work)
        observer.pair('claim-admission/' + label, 'claim', [pool_value, metadata_value, work], expected)
    early_refusals = 0; negative_work = None
    for label, kind, work in helper_fixtures():
        code, after = internal_prediction(kind, work)
        observer.pair('helper/' + label, kind, [work], dict(status=code, after=after))
        if kind == 'claim-helper' and code == 4 and after == [work]:
            early_refusals += 1; negative_work = work
    assert early_refusals >= 8 and negative_work is not None
    for index, case in enumerate(start_model.real_cases()):
        counters = boot_cases.words(MASK if index % 2 else 7, 0x1020304050607080, index, 0x8090a0b0c0d0e0f0)
        before = [case['boot'], case['memory'], counters]
        lengths = case.get('lengths', list(map(len, before)))
        expected = start_model.predict(before, lengths)
        after = observer.pair('memory-start/' + case['label'], 'memory-start', before, expected, lengths)
        if case.get('replay'):
            repeated = start_model.predict(after, lengths)
            observer.pair('memory-start/' + case['label'] + '/repeat', 'memory-start', after, repeated, lengths)
    bad = observer.observation('control/missing-private-reply-seed', 'claim-helper',
                               [negative_work], [WORK_BYTES], ('bad-seed',))['bad-seed']
    actual = bytes.fromhex(bad['after'][0]); wanted = bytearray(negative_work)
    wanted[CLAIM_REPLY:CLAIM_REPLY + 24] = negative_work[CLAIM_IO:CLAIM_IO + 24]
    assert type(bad['status']) is int and bad['status'] == 4
    assert actual == bytes(wanted) and actual[CLAIM_REPLY:CLAIM_REPLY + 24] != negative_work[CLAIM_REPLY:CLAIM_REPLY + 24]
    if observer.replay:
        assert not observer.stream.readline(), 'Unexpected extra trace record'
    return dict(status='PASS', cases=dict(observer.counts), paired_cases=sum(observer.counts.values()),
                ordinary_native_calls=observer.actual_calls - 1, compiled_incorrect_control_calls=1,
                compiled_incorrect_controls=1, trace_records=observer.records,
                whole_root_comparison_bytes=observer.compared, early_invoke_reply_preservation_cases=early_refusals,
                private_io_bytes_per_caller=64, preserved_io_gap_bytes=8,
                only_declared_private_io_differs=True, full_metadata_and_old_replies_compared=True,
                actual_memory_start_chain_executed=True, readonly_inputs_protected=True,
                exact_logical_end_guard_pages=True, guest_executions=0,
                physical_page_contents_accessed=False, default_runtime_installed=False,
                anon_vm_views_qualified=False, full_linux_acceptance='HOLD')


def worker(output):
    built = support.read_json((output / 'build/report.json').read_bytes())
    support.verify_build(built)
    with gzip.open(output / 'trace.jsonl.gz', 'wt', encoding='utf-8') as stream:
        observer = Observer(built, stream)
        summary = campaign(observer)
    loaded = {name: machine.finish() for name, machine in observer.machines.items()}
    support.verify_build(built)
    result = dict(schema=SCHEMA + '.observations', summary=summary, loaded_text=loaded,
                  build_report=support.identity(output / 'build/report.json'),
                  trace=support.identity(output / 'trace.jsonl.gz'))
    support.save(output / 'observations.json', result)
    print(json.dumps(summary, sort_keys=True))
    return result


RUNTIME_FILES = frozenset(('trace.jsonl.gz', 'observations.json', 'worker.command.json',
                            'worker.status.json', 'worker.stdout', 'worker.stderr'))


def execute(output, tools):
    output = output.resolve(); output.mkdir(parents=True, exist_ok=False)
    built = support.build(output / 'build', tools)
    argv = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--worker', str(output)]
    command = dict(argv=argv, interpreter=support.identity(sys.executable), runner=support.identity(__file__), timeout=180)
    support.save(output / 'worker.command.json', command)
    result = subprocess.run(argv, capture_output=True, timeout=180, check=False)
    (output / 'worker.stdout').write_bytes(result.stdout); (output / 'worker.stderr').write_bytes(result.stderr)
    process = dict(command, returncode=result.returncode, stdout=support.identity(output / 'worker.stdout'),
                   stderr=support.identity(output / 'worker.stderr'))
    support.save(output / 'worker.status.json', process)
    assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr.decode(errors='replace'))
    observed = support.read_json((output / 'observations.json').read_bytes())
    report = dict(schema=SCHEMA, status='PASS', output=str(output), summary=observed['summary'],
                  build_report=support.identity(output / 'build/report.json'),
                  artifacts={name: support.identity(output / name) for name in sorted(RUNTIME_FILES)},
                  default_runtime_installed=False, full_linux_acceptance='HOLD')
    support.save(output / 'report.json', report)
    return replay(output)


def replay(output, report=None):
    output = Path(output).resolve()
    report = support.read_json((output / 'report.json').read_bytes()) if report is None else report
    assert set(report) == {'schema', 'status', 'output', 'summary', 'build_report', 'artifacts',
                           'default_runtime_installed', 'full_linux_acceptance'}
    assert report['schema'] == SCHEMA and report['status'] == 'PASS' and report['output'] == str(output)
    assert report['default_runtime_installed'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert set(report['artifacts']) == RUNTIME_FILES
    assert {p.name for p in output.iterdir() if p.is_file()} == RUNTIME_FILES | {'report.json'}
    assert {p.name for p in output.iterdir() if p.is_dir()} == {'build'}
    for name in RUNTIME_FILES:
        support.bound_identity(output / name, report['artifacts'][name])
    support.bound_identity(output / 'build/report.json', report['build_report'])
    built = support.read_json((output / 'build/report.json').read_bytes()); support.verify_build(built)
    command = support.read_json((output / 'worker.command.json').read_bytes())
    assert set(command) == {'argv', 'interpreter', 'runner', 'timeout'}
    assert command['argv'] == [command['argv'][0], '-I', '-S', '-B', str(Path(__file__).resolve()), '--worker', str(output)]
    support.bound_identity(command['argv'][0], command['interpreter'])
    support.bound_identity(__file__, command['runner'])
    assert type(command['timeout']) is int and command['timeout'] == 180
    process = support.read_json((output / 'worker.status.json').read_bytes())
    expected = dict(command, returncode=0, stdout=support.identity(output / 'worker.stdout'),
                    stderr=support.identity(output / 'worker.stderr'))
    assert support.canonical(process) == support.canonical(expected) and (output / 'worker.stderr').read_bytes() == b''
    observed = support.read_json((output / 'observations.json').read_bytes())
    assert set(observed) == {'schema', 'summary', 'loaded_text', 'build_report', 'trace'}
    assert observed['schema'] == SCHEMA + '.observations'
    support.bound_identity(output / 'trace.jsonl.gz', observed['trace'])
    support.bound_identity(output / 'build/report.json', observed['build_report'])
    assert set(observed['loaded_text']) == set(support.GRAPHS)
    for name, row in observed['loaded_text'].items():
        assert set(row) == {'library', 'base', 'text_address', 'text_bytes', 'text_sha256', 'unchanged'}
        assert row['library'] == built['graphs'][name]['library']
        text = support.elf(Path(row['library']['path']).read_bytes())['sections']['.text']
        assert type(row['base']) is int and row['base'] > 0
        assert type(row['text_address']) is int and row['text_address'] == row['base'] + text['address']
        assert type(row['text_bytes']) is int and row['text_bytes'] == text['size']
        assert row['text_sha256'] == support.sha(text['data']) and row['unchanged'] is True
    with gzip.open(output / 'trace.jsonl.gz', 'rt', encoding='utf-8') as stream:
        summary = campaign(Observer(built, stream, replay=True))
    assert support.canonical(summary) == support.canonical(report['summary']) == support.canonical(observed['summary'])
    assert support.canonical(support.read_json((output / 'worker.stdout').read_bytes())) == support.canonical(summary)
    return dict(status='PASS', summary=summary, new_guest_boots=0, new_subject_calls=0, new_subject_compiles=0)


def replay_controls(output):
    baseline = replay(output); refused = []
    def reject(name, function):
        try:
            function()
        except (AssertionError, ValueError, KeyError, TypeError, FileNotFoundError):
            refused.append(dict(name=name, status='REFUSED'))
        else:
            raise AssertionError('Accepted changed evidence: ' + name)
    reject('duplicate-json-key', lambda: support.read_json('{"status":"FAIL","status":"PASS"}'))
    reject('nonfinite-json-number', lambda: support.read_json('{"count":NaN}'))
    report = support.read_json((output / 'report.json').read_bytes())
    for label, mutate in (
        ('empty-artifacts', lambda row: row.update(artifacts={})),
        ('missing-artifact', lambda row: row['artifacts'].pop('worker.stderr')),
        ('foreign-artifact', lambda row: row['artifacts'].update(foreign=row['artifacts']['worker.stderr'])),
        ('artifact-path-alias', lambda row: row['artifacts']['worker.stdout'].update(path=str(output / 'worker.stderr'))),
        ('boolean-empty-file-size', lambda row: row['artifacts']['worker.stderr'].update(bytes=False)),
        ('changed-native-call-count', lambda row: row['summary'].update(ordinary_native_calls=0)),
        ('invented-default-adoption', lambda row: row.update(default_runtime_installed=True)),
    ):
        changed = copy.deepcopy(report); mutate(changed)
        reject(label, lambda changed=changed: replay(output, changed))
    built = support.read_json((output / 'build/report.json').read_bytes())
    for field in ('source_inputs', 'artifacts', 'objects', 'graphs', 'qualifications'):
        changed = copy.deepcopy(built); changed[field] = {}
        reject('empty-build-' + field, lambda changed=changed: support.verify_build(changed))
    for field in ('prelink', 'bindings', 'stack', 'objects'):
        changed = copy.deepcopy(built); changed['graphs']['new'][field] = [] if field == 'bindings' else {}
        reject('empty-new-graph-' + field, lambda changed=changed: support.verify_build(changed))
    with gzip.open(output / 'trace.jsonl.gz', 'rt', encoding='utf-8') as stream:
        first = support.read_json(stream.readline())
    before = [bytes.fromhex(value) for value in first['before']]; expected = boot_model.model(*before)
    for label, target, root, offset in (
        ('new-old-reply-byte', 'new', 1, BOOT_REPLY), ('new-metadata-byte', 'new', 2, 0),
        ('new-preserved-io-gap', 'new', 1, BOOT_IO + 24), ('old-reference-byte', 'old', 1, 0),
        ('new-immutable-input', 'new', 0, 0),
    ):
        changed = copy.deepcopy(first['observations'])
        raw = bytearray.fromhex(changed[target]['after'][root]); raw[offset] ^= 1
        changed[target]['after'][root] = raw.hex()
        reject(label, lambda changed=changed: compare_pair('boot', before, first['lengths'], expected,
                                                         changed['old'], changed['new']))
    changed = copy.deepcopy(first['observations']); changed['new']['status'] = True
    reject('boolean-return-code', lambda: compare_pair('boot', before, first['lengths'], expected,
                                                      changed['old'], changed['new']))
    return dict(status='PASS', baseline=baseline, refusal_count=len(refused), controls=refused,
                new_guest_boots=0, new_subject_compiles=0, new_subject_calls=0)


def forbid_execution():
    def forbidden(*args, **kwargs):
        raise AssertionError('Saved replay attempted native construction or loading')
    C.CDLL = forbidden
    support.build = forbidden


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-directory', type=Path)
    parser.add_argument('--disjoint-compiler-directory', type=Path)
    parser.add_argument('--worker', type=Path)
    parser.add_argument('--verify-saved', type=Path)
    parser.add_argument('--check-replay', type=Path)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker.resolve()); return
    if args.verify_saved or args.check_replay:
        forbid_execution()
        result = replay_controls(args.check_replay.resolve()) if args.check_replay else replay(args.verify_saved.resolve())
    else:
        assert args.output and args.core_compiler and args.views_compiler_directory and args.disjoint_compiler_directory
        result = execute(args.output, dict(core=args.core_compiler,
            views=args.views_compiler_directory / 'compiler-rebuilt-2',
            disjoint=args.disjoint_compiler_directory / 'compiler-rebuilt-2'))
    if args.receipt:
        support.save(args.receipt, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
