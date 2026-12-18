#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute HIA HMAC against RFC 4231, Python hmac and normal provider refusals."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('HMAC host qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import hmac_sha256_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

sha, identity, elf = native.sha, native.identity, native.elf
MASK = (1 << 64) - 1
INVALID, OVERFLOW = (1 << 64) - 22, (1 << 64) - 75
KEY_LIMIT, MESSAGE_LIMIT = (1 << 61) - 1, (1 << 61) - 65
WORKSPACE_BYTES = 608

# RFC 4231 sections 4.2--4.8. Case 5 specifies only a 128-bit prefix.
RFC_VECTORS = [
    (b'\x0b' * 20, b'Hi There', 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'),
    (b'Jefe', b'what do ya want for nothing?', '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'),
    (b'\xaa' * 20, b'\xdd' * 50, '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'),
    (bytes(range(1, 26)), b'\xcd' * 50, '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'),
    (b'\x0c' * 20, b'Test With Truncation', 'a3b6167473100ee06e0c796c2955552b'),
    (b'\xaa' * 131, b'Test Using Larger Than Block-Size Key - Hash Key First',
     '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'),
    (b'\xaa' * 131,
     bytes.fromhex('5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920'
                   '616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320'
                   '746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e'),
     '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2')]


def derived(seed, label, count):
    return hashlib.shake_256(seed + b'\0' + label.encode()).digest(count)


def inventory(seed):
    rows = []
    def add(name, key, message, *, graph='original', lengths=None, fail_index=MASK,
            fail_status=0, rfc_prefix=None, reuse=False):
        lengths = list(lengths or (len(key), len(message), WORKSPACE_BYTES))
        backing = max(WORKSPACE_BYTES, lengths[2])
        rows.append(dict(name=name, graph=graph, key_hex=key.hex(), message_hex=message.hex(),
            lengths=lengths, initial_workspace_hex=derived(seed, name, backing).hex(),
            fail_index=fail_index, fail_status=fail_status, rfc_prefix=rfc_prefix, reuse=reuse))
    for index, (key, message, expected) in enumerate(RFC_VECTORS, 1):
        add(f'rfc4231-{index}', key, message, rfc_prefix=expected)
    key_sizes = [0, 1, 20, 31, 32, 55, 56, 63, 64, 65, 127, 128, 131, 255]
    message_sizes = [0, 1, 31, 32, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 255, 1024, 4096]
    for key_size in key_sizes:
        for message_size in message_sizes:
            name = f'boundary-{key_size}-{message_size}'
            add(name, derived(seed, name + '/key', key_size), derived(seed, name + '/message', message_size))
    for index in range(32):
        name = f'seeded-{index}'
        sizes = derived(seed, name + '/sizes', 4)
        key_size = int.from_bytes(sizes[:2], 'little') % 513
        message_size = int.from_bytes(sizes[2:], 'little') % 8193
        add(name, derived(seed, name + '/key', key_size), derived(seed, name + '/message', message_size))
    add('large-message', derived(seed, 'large-key', 1025), derived(seed, 'large-message', 65536))
    for index in range(16):
        add(f'reuse-{index}', derived(seed, 'reuse/key', 65), derived(seed, f'reuse/message-{index}', 56 + index),
            reuse=index != 0)
    for graph in ('original', 'controlled'):
        for size in (0, 1, 31, 32, 607, 609, 1024):
            add(f'{graph}-shape-{size}', b'key', b'message', graph=graph, lengths=[3, 7, size])
        for name, key_size, message_size in (
                ('key-overflow', KEY_LIMIT + 1, 7),
                ('message-overflow', 3, MESSAGE_LIMIT + 1),
                ('both-overflow', MASK, MASK)):
            # Invalid declared lengths are refused before payload access. This does
            # not pretend that the tiny real backing holds an enormous message.
            add(f'{graph}-{name}', b'key', b'message', graph=graph, lengths=[key_size, message_size, 608])
    for key_size, count in ((32, 8), (131, 11)):
        key = derived(seed, f'controlled-key-{key_size}', key_size)
        message = derived(seed, 'controlled-message', 93)
        add(f'controlled-success-{key_size}', key, message, graph='controlled')
        for position in range(count):
            for status in (1 << 32, MASK, INVALID):
                add(f'controlled-fail-{key_size}-{position}-{status}', key, message, graph='controlled',
                    fail_index=position, fail_status=status)
    assert len(rows) == len({row['name'] for row in rows}) == 373
    return rows


def predict(case, before):
    key, message = bytes.fromhex(case['key_hex']), bytes.fromhex(case['message_hex'])
    lengths = case['lengths']
    if lengths[2] != WORKSPACE_BYTES:
        return INVALID, before, []
    if lengths[0] > KEY_LIMIT or lengths[1] > MESSAGE_LIMIT:
        return OVERFLOW, before, []
    assert lengths[:2] == [len(key), len(message)] and len(before) == WORKSPACE_BYTES
    if case['graph'] == 'original':
        digest = hmac.digest(key, message, 'sha256')
        if case['rfc_prefix']:
            assert digest.hex().startswith(case['rfc_prefix'])
        return 0, digest + bytes(576), []
    work = bytearray(before[:32] + bytes(576))
    events = []
    class Refusal(Exception):
        pass
    def provider(operation, data=b'', target=32):
        index = len(events)
        prior = bytes(work)
        status = case['fail_status'] if index == case['fail_index'] else 0
        # The C fixture's arithmetic is only a known data-provider behavior;
        # no cryptographic correctness is attributed to this controlled graph.
        work[32:416] = bytes((i + 17 * index + 13 * operation) & 255 for i in range(384))
        if operation == 3:
            work[target:target + 32] = bytes((i + 29 * index + 0x41) & 255 for i in range(32))
        events.append(dict(operation=operation, input_bytes=len(data), target_offset=target,
            result=status, before_hex=prior.hex(), after_hex=bytes(work).hex(), input_hex=(data + bytes(256 - len(data))).hex()))
        if status:
            raise Refusal(status)
    try:
        if len(key) > 64:
            provider(1)
            provider(2, key)
            provider(3, target=416)
        else:
            work[416:416 + len(key)] = key
        provider(1)
        work[480:544] = bytes(value ^ 0x36 for value in work[416:480])
        provider(2, bytes(work[480:544]))
        provider(2, message)
        provider(3, target=544)
        provider(1)
        work[480:544] = bytes(value ^ 0x5c for value in work[416:480])
        provider(2, bytes(work[480:544]))
        provider(2, bytes(work[544:576]))
        provider(3, target=576)
        work[:32] = work[576:608]
        status = 0
    except Refusal as error:
        status = error.args[0]
    work[32:] = bytes(576)
    return status, bytes(work), events


class Root:
    def __init__(self, raw):
        self.owner = C.create_string_buffer(self.guarded(raw), len(raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


class Event(C.Structure):
    _fields_ = [('operation', C.c_uint64), ('input_bytes', C.c_uint64),
                ('target_offset', C.c_uint64), ('result', C.c_uint64),
                ('before', C.c_ubyte * 608), ('after', C.c_ubyte * 608),
                ('input', C.c_ubyte * 256)]


assert C.sizeof(Event) == 1504

DOUBLE_SOURCE = r'''#include <stdint.h>
#include <stddef.h>
struct event { uint64_t operation,input_bytes,target_offset,result; unsigned char before[608],after[608],input[256]; };
uint64_t hmac_test_config[3],hmac_test_stats[2];
struct event hmac_test_events[16];
static uint64_t observe(uint64_t operation,const unsigned char *data,uint64_t n,
                        unsigned char *target,uint64_t output_n,unsigned char *context,uint64_t context_n) {
    uint64_t index=hmac_test_stats[0]++;
    unsigned char *work=(unsigned char *)(uintptr_t)hmac_test_config[0];
    if (index>=16 || context!=work+32 || context_n!=384 || n>256 ||
        (operation==3 && (output_n!=32 || (target!=work+416 && target!=work+544 && target!=work+576)))) {
        hmac_test_stats[1]++; return UINT64_MAX-21;
    }
    struct event *e=&hmac_test_events[index];
    e->operation=operation;e->input_bytes=n;e->target_offset=operation==3?(uint64_t)(target-work):32;
    e->result=index==hmac_test_config[1]?hmac_test_config[2]:0;
    for(size_t i=0;i<608;i++)e->before[i]=work[i];
    for(size_t i=0;i<n;i++)e->input[i]=data[i];
    for(size_t i=0;i<384;i++)context[i]=(unsigned char)(i+17*index+13*operation);
    if(operation==3)for(size_t i=0;i<32;i++)target[i]=(unsigned char)(i+29*index+0x41);
    for(size_t i=0;i<608;i++)e->after[i]=work[i];
    return e->result;
}
uint64_t native_sha256_stream_init(unsigned char *context,uint64_t n) {
    return observe(1,0,0,0,0,context,n);
}
uint64_t native_sha256_stream_update(const unsigned char *message,uint64_t n,unsigned char *context,uint64_t c) {
    return observe(2,message,n,0,0,context,c);
}
uint64_t native_sha256_stream_final(unsigned char *digest,uint64_t n,unsigned char *context,uint64_t c) {
    return observe(3,0,0,digest,n,context,c);
}
'''


class Double:
    def __init__(self, library):
        self.config = (C.c_uint64 * 3).in_dll(library, 'hmac_test_config')
        self.stats = (C.c_uint64 * 2).in_dll(library, 'hmac_test_stats')
        self.events = (Event * 16).in_dll(library, 'hmac_test_events')

    def configure(self, address, case):
        for area in (self.config, self.stats, self.events):
            C.memset(C.addressof(area), 0, C.sizeof(area))
        self.config[:] = [address, case['fail_index'], case['fail_status']]

    def read(self):
        count, invalid = self.stats
        assert count <= 16 and invalid == 0
        return [dict(operation=int(e.operation), input_bytes=int(e.input_bytes),
            target_offset=int(e.target_offset), result=int(e.result), before_hex=bytes(e.before).hex(),
            after_hex=bytes(e.after).hex(), input_hex=bytes(e.input).hex()) for e in self.events[:count]]


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def replay(directory):
    directory = Path(directory)
    seed = (directory / 'seed.bin').read_bytes()
    assert len(seed) == 32
    cases = inventory(seed)
    assert json.loads((directory / 'case-inventory.json').read_bytes()) == cases
    journal = [json.loads(line) for line in (directory / 'journal.jsonl').read_text().splitlines()]
    assert len(journal) == 2 * len(cases)
    counts = dict(original_calls=0, controlled_calls=0, rfc_vectors=0,
        hashlib_hmac_comparisons=0, provider_failure_returns=0, shape_refusals=0,
        length_refusals=0, same_allocation_reuses=0, provider_observations=0,
        complete_root_bytes=0, guard_bytes=0, scratch_bytes_cleared=0)
    previous = None
    records = [json.loads(line) for line in gzip.open(directory / 'calls.jsonl.gz', 'rt')]
    assert len(records) == len(cases)
    for index, (case, record) in enumerate(zip(cases, records, strict=True)):
        assert record['case'] == case and record['index'] == index
        before = bytes.fromhex(record['workspace_before_hex'])
        if case['reuse']:
            assert previous is not None and case['graph'] == previous['case']['graph'] == 'original'
            assert before.hex() == previous['workspace_after_hex']
            assert record['addresses'][2] == previous['addresses'][2]
            counts['same_allocation_reuses'] += 1
        else:
            assert before.hex() == case['initial_workspace_hex']
        status, expected, events = predict(case, before)
        assert record['result'] == status
        assert record['workspace_after_hex'] == expected.hex() and record['events'] == events
        keys = [bytes.fromhex(case['key_hex']), bytes.fromhex(case['message_hex'])]
        assert record['guarded_before_hex'] == [Root.guarded(raw).hex() for raw in keys + [before]]
        assert record['guarded_after_hex'] == [Root.guarded(raw).hex() for raw in keys + [expected]]
        assert journal[2 * index] == dict(index=index, name=case['name'], state='start')
        assert journal[2 * index + 1] == dict(index=index, name=case['name'], state='returned', result=status)
        counts[case['graph'] + '_calls'] += 1
        counts['complete_root_bytes'] += sum(map(len, keys)) + len(before)
        counts['guard_bytes'] += 192
        counts['provider_observations'] += len(events)
        if case['lengths'][2] != 608:
            counts['shape_refusals'] += 1
        elif case['lengths'][0] > KEY_LIMIT or case['lengths'][1] > MESSAGE_LIMIT:
            counts['length_refusals'] += 1
        else:
            counts['scratch_bytes_cleared'] += 576
            if case['graph'] == 'original':
                counts['hashlib_hmac_comparisons'] += 1
                counts['rfc_vectors'] += bool(case['rfc_prefix'])
            elif status:
                counts['provider_failure_returns'] += 1
        previous = record
    assert counts['original_calls'] == 304 and counts['controlled_calls'] == 69
    assert counts['rfc_vectors'] == 7 and counts['provider_failure_returns'] == 57
    return dict(status='PASS', calls=len(cases), replay_adds_no_native_calls=True, **counts)


def verify_saved(directory):
    """Read the completed campaign and its exact inputs without native calls."""
    directory = Path(directory).resolve()
    report = json.loads((directory / 'report.json').read_bytes())
    assert report['schema'] == 'heptakernel.hmac-sha256-host.v1' and report['status'] == 'PASS'
    assert Path(report['output']).resolve() == directory
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert sha((directory / 'inputs' / name).read_bytes()) == row['sha256']
    for row in report['tools'].values():
        assert identity(row['path']) == row
    for name in ('hmac_module', 'hashlib_module', 'backend'):
        row = report['oracle'][name]
        assert identity(row['path']) == row
    for row in report['artifacts'].values():
        assert identity(row['path']) == row
    receipt = report['native_report']
    assert identity(receipt['path']) == receipt
    built = native.verify(json.loads(Path(receipt['path']).read_bytes()))
    controlled = report['controlled_graph']
    assert Path(controlled['source']['path']).read_text() == DOUBLE_SOURCE
    for row in controlled['objects'] + [controlled['source'], controlled['library']]:
        assert identity(row['path']) == row
    assert controlled['caller_binding'] == native.caller_text_binding(
        built['objects']['hmac'], controlled['library']['path'])
    assert controlled['production_gate_admitted'] is False and controlled['original_providers'] is False
    observed = replay(directory)
    assert report['observed'] == observed
    assert report['runtime_qualified'] is False and report['guest_executions'] == 0
    return observed


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.hmac-sha256-host.v1', status='FAIL', output=str(output),
        runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
        constant_time_verified=False, stack_and_register_secret_erasure_claimed=False)
    try:
        native_report = args.native_report.resolve()
        native_report_bytes = native_report.read_bytes()
        native_report_identity = dict(path=str(native_report), bytes=len(native_report_bytes),
                                      sha256=sha(native_report_bytes))
        built = native.verify(json.loads(native_report_bytes))
        report['native_report'] = native_report_identity
        sources = {Path(__file__).resolve(), *native.source_paths()}
        report['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in sorted(sources)}
        for name, row in report['source_inputs'].items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        tools = {name: identity(Path(shutil.which(name) or '').resolve()) for name in ('cc', 'ld', 'nm')}
        tools['python'] = identity(Path(sys.executable).resolve())
        import _hashlib
        report['tools'] = tools
        report['oracle'] = dict(hmac_module=identity(Path(hmac.__file__)),
            hashlib_module=identity(Path(hashlib.__file__)), backend=identity(Path(_hashlib.__file__)),
            reference='https://www.rfc-editor.org/rfc/rfc4231.txt', rfc_case5_checks_prefix_bytes=16)
        commands = []
        report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            result = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(result.stdout)
            stderr.write_bytes(result.stderr)
            commands.append(dict(argv=argv, returncode=result.returncode, stdout=identity(stdout), stderr=identity(stderr)))
            assert result.returncode == 0 and not result.stderr, commands[-1]
            return result.stdout
        fixture = output / 'controlled-provider.c'
        fixture.write_text(DOUBLE_SOURCE)
        objects = []
        for generation in range(2):
            path = output / f'controlled-provider-{generation}.o'
            command([tools['cc']['path'], '-std=c11', '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
                '-fno-stack-protector', '-Wall', '-Wextra', '-Werror', '-c', fixture, '-o', path])
            objects.append(identity(path))
        assert objects[0]['sha256'] == objects[1]['sha256']
        controlled = output / 'controlled.so'
        caller = built['objects']['hmac']
        paths = [Path(caller['path']), Path(objects[0]['path'])]
        digests = [caller['object_sha256'], objects[0]['sha256']]
        with sealed_objects(paths, digests) as sealed:
            command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', controlled,
                *sealed['paths']], pass_fds=sealed['descriptors'])
            verify_originals(paths, sealed['payloads'])
        assert not command([tools['nm']['path'], '-u', controlled])
        report['controlled_graph'] = dict(source=identity(fixture), objects=objects,
            library=identity(controlled), caller_binding=native.caller_text_binding(caller, controlled),
            original_providers=False, production_gate_admitted=False, identical_provider_compiles=2)
        original = load_function(built['shared_library']['path'])
        controlled_graph = load_function(controlled)
        double = Double(controlled_graph[0])
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        cases = inventory(seed)
        native.write_json(output / 'case-inventory.json', cases)
        previous_work = None
        with gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb', compresslevel=6, mtime=0) as trace, \
                (output / 'journal.jsonl').open('w') as journal:
            for index, case in enumerate(cases):
                key = Root(bytes.fromhex(case['key_hex']))
                message = Root(bytes.fromhex(case['message_hex']))
                work = previous_work if case['reuse'] else Root(bytes.fromhex(case['initial_workspace_hex']))
                assert work is not None
                before = work.read()
                status, expected, events = predict(case, before)
                graph = original if case['graph'] == 'original' else controlled_graph
                if case['graph'] == 'controlled':
                    double.configure(work.pointer, case)
                roots = [key, message, work]
                guarded_before = [root.owner.raw.hex() for root in roots]
                journal.write(json.dumps(dict(index=index, name=case['name'], state='start')) + '\n')
                journal.flush()
                arguments = [v for root, length in zip(roots, case['lengths'], strict=True) for v in (root.pointer, length)]
                result = graph[1](*arguments)
                journal.write(json.dumps(dict(index=index, name=case['name'], state='returned', result=result)) + '\n')
                journal.flush()
                observed_events = double.read() if case['graph'] == 'controlled' else []
                record = dict(index=index, case=case, addresses=[root.pointer for root in roots],
                    workspace_before_hex=before.hex(), workspace_after_hex=work.read().hex(),
                    guarded_before_hex=guarded_before, guarded_after_hex=[root.owner.raw.hex() for root in roots],
                    result=result, events=observed_events)
                trace.write((json.dumps(record, sort_keys=True) + '\n').encode())
                trace.flush()
                assert result == status and work.read() == expected and observed_events == events, case['name']
                assert key.read().hex() == case['key_hex'] and message.read().hex() == case['message_hex']
                previous_work = work
        observed = replay(output)
        for graph in (original, controlled_graph):
            graph[2]()
        for name, row in report['source_inputs'].items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        for row in objects + [report['controlled_graph']['source'], report['controlled_graph']['library']]:
            assert identity(row['path']) == row
        assert report['controlled_graph']['caller_binding'] == native.caller_text_binding(caller, controlled)
        native.verify(built)
        assert native_report.read_bytes() == native_report_bytes
        assert identity(native_report) == native_report_identity
        report.update(status='PASS', observed=observed,
            complete_loaded_text_reread=True, all_source_tools_objects_and_observations_reread=True,
            original_provider_bodies_unchanged=True,
            artifacts={p.name: identity(p) for p in sorted(output.iterdir()) if p.is_file()})
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.write_json(output / 'report.json', report)
    print(json.dumps(report['observed'], sort_keys=True))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        assert args.native_report is None and args.output is None
        print(json.dumps(verify_saved(args.replay), sort_keys=True))
    else:
        assert args.native_report is not None and args.output is not None
        run(args)


if __name__ == '__main__':
    main()
