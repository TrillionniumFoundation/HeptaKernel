#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native descriptor publication over complete resident roots.

Use --runtime-report to execute the owner from the actual default boot graph.
--compiler-dir is explicitly a separate development qualification. Neither
host mode executes LIDT/LTR or establishes physical-address provenance.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import random
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import bootstrap_hia_link_views as views
import disk_init_descriptor_support as oracle

SOURCE = ROOT / 'src/disk_init_descriptor_tables.hepta'
ABI = ROOT / 'compatibility/disk-init-descriptor-tables-abi.json'
SYMBOL = 'native_disk_init_descriptor_tables'
sha, identity = runtime.sha, runtime.identity


class Buffer:
    def __init__(self, payload):
        self.before = b'\x6d' * 32 + payload + b'\xb7' * 32
        self.owner = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.owner) + 32

    def observed(self):
        raw = self.owner.raw
        assert raw[:32] == self.before[:32] and raw[-32:] == self.before[-32:]
        return raw[32:-32]


def invoke(function, payloads, lengths=None):
    roots = [Buffer(payload) for payload in payloads]
    ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.before))
                    for root in roots)
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    sizes = list(map(len, payloads)) if lengths is None else lengths
    result = int(function(*[value for root, size in zip(roots, sizes)
                            for value in (root.pointer, size)]))
    return result, tuple(root.observed() for root in roots), ranges


def load_function(path):
    library = C.CDLL(str(path))
    function = getattr(library, SYMBOL)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    return library, function


def compile_source(compiler, output, label, source):
    output.mkdir(parents=True, exist_ok=False)
    row = runtime.native.unified.strict.compile_twice(compiler, output, label, source)
    library = output / (label + '.so')
    argv = ['ld', '-shared', '-z', 'noexecstack', '-o', str(library), row['path']]
    result = subprocess.run(argv, capture_output=True, timeout=30)
    (output / 'link.stdout').write_bytes(result.stdout)
    (output / 'link.stderr').write_bytes(result.stderr)
    assert result.returncode == 0, result.stderr
    return library, dict(native=row, linked=identity(library), link_command=argv)


def guarded_calls(function):
    """Real read-only request and guard boundaries, isolated in a child."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        signal.alarm(30)
        libc = C.CDLL(None, use_errno=True)
        libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        libc.mprotect.restype = C.c_int
        count = 0
        try:
            for right in (False, True):
                for kind in ('accepted', 'last-target', 'last-table'):
                    query, table, gdt = oracle.request(), bytes(4200), oracle.bootstrap_gdt(7)
                    wanted = 0
                    if kind == 'last-target':
                        query = query[:-8] + oracle.words(0)
                        wanted = 4
                    elif kind == 'last-table':
                        table = table[:-1] + b'\x01'
                        wanted = 3
                    payloads = query, table, gdt
                    expected = oracle.expected_roots(query, gdt) if wanted == 0 else payloads
                    mappings, addresses = [], []
                    for index, payload in enumerate(payloads):
                        pages = (len(payload) + 4095) // 4096
                        mapping = mmap.mmap(-1, (pages + 2) * 4096,
                                            prot=mmap.PROT_READ | mmap.PROT_WRITE)
                        base = C.addressof(C.c_char.from_buffer(mapping))
                        assert libc.mprotect(base, 4096, 0) == 0
                        assert libc.mprotect(base + (pages + 1) * 4096, 4096, 0) == 0
                        pointer = base + 4096 + (pages * 4096 - len(payload) if right else 0)
                        C.memmove(pointer, payload, len(payload))
                        if index == 0:
                            assert libc.mprotect(base + 4096, pages * 4096, mmap.PROT_READ) == 0
                        mappings.append(mapping)
                        addresses.append(pointer)
                    result = int(function(*[value for pointer, payload in zip(addresses, payloads)
                                            for value in (pointer, len(payload))]))
                    observed = tuple(C.string_at(pointer, len(payload))
                                     for pointer, payload in zip(addresses, payloads))
                    assert result == wanted and observed == expected, (kind, result, wanted)
                    for mapping in mappings:
                        mapping.close()
                    count += 1
            # Bad shape must return before touching any payload pointer.
            inaccessible = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(inaccessible))
            assert libc.mprotect(pointer, 4096, 0) == 0
            for root in range(3):
                sizes = list(oracle.ROOT_BYTES)
                sizes[root] -= 1
                result = int(function(*[value for size in sizes for value in (pointer, size)]))
                assert result == 1
                count += 1
            inaccessible.close()
            os.write(writer, json.dumps(dict(status='PASS', native_calls=count,
                     readonly_requests=6, protected_shape_calls=3)).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(status='FAIL', error=repr(error),
                                            native_calls=count)).encode())
            os._exit(1)
    os.close(writer)
    raw = os.read(reader, 65536)
    os.close(reader)
    _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 9
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--runtime-report', type=Path)
    mode.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-descriptor-tables-host.v2', status='FAIL',
                  full_linux_acceptance='HOLD', actual_guest_executions=0,
                  privileged_activation_qualified=False, host_physical_provenance_claimed=False,
                  native_calls=0, accepted_calls=0, refusal_calls=0,
                  complete_root_bytes_compared=0, cases=[], compiled_controls=[])
    save = lambda: (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        paths = {SOURCE, ABI, Path(__file__).resolve(), Path(oracle.__file__).resolve()}
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == row['sha256']
        report['source_inputs'] = inputs
        assert json.loads(ABI.read_bytes())['source_sha256'] == sha(SOURCE.read_bytes())
        if args.runtime_report:
            built = runtime.verify_runtime(args.runtime_report.resolve())
            graph = built['native']['boot_graph']
            library_path = Path(graph['linked']['path'])
            compiler = Path(built['native']['compiler_identities']['views']['path'])
            report.update(runtime_report=identity(args.runtime_report.resolve()),
                          native_graph=graph, actual_runtime_graph=True)
        else:
            receipt = views.validate_compiler(args.compiler_dir.resolve())
            compiler = args.compiler_dir.resolve() / 'compiler-rebuilt-2'
            library_path, native = compile_source(compiler, output / 'native', 'descriptors', SOURCE.read_bytes())
            report.update(development_build=native, compiler_receipt=receipt,
                          actual_runtime_graph=False)
        library, function = load_function(library_path)
        parsed = runtime.elf(library_path.read_bytes())
        load = C.cast(function, C.c_void_p).value - parsed['symbols'][SYMBOL]['value']
        text = parsed['sections']['.text']
        assert C.string_at(load + text['address'], text['size']) == text['data']
        rng = random.Random(0x4849414445534331)
        report['random_seed'] = 0x4849414445534331
        with gzip.open(output / 'calls.jsonl.gz', 'wt', encoding='utf-8') as trace:
            def execute(label, query, table=bytes(4200), gdt=None, wanted=0, lengths=None):
                gdt = oracle.bootstrap_gdt() if gdt is None else gdt
                before = query, table, gdt
                status, after, ranges = invoke(function, before, lengths)
                expected = oracle.expected_roots(query, gdt) if wanted == 0 else before
                assert status == wanted, (label, status, wanted)
                assert after == expected, (label, 'complete root mismatch')
                if wanted == 0:
                    oracle.assert_descriptor_fields(*after)
                row = dict(label=label, status=status,
                           root_lengths=list(map(len, before)) if lengths is None else lengths,
                           inputs_sha256=[sha(value) for value in before],
                           outputs_sha256=[sha(value) for value in after])
                trace.write(json.dumps(dict(row, before_hex=[v.hex() for v in before],
                            after_hex=[v.hex() for v in after], allocation_ranges=ranges), sort_keys=True) + '\n')
                report['cases'].append(row)
                report['native_calls'] += 1
                report['accepted_calls' if wanted == 0 else 'refusal_calls'] += 1
                report['complete_root_bytes_compared'] += sum(map(len, after))
                return after

            layouts = [(0x200000, 0x210000, 0x220000, 0x280000),
                       (0x100000, 0x101000, 0x103000, 0x120000),
                       (0x3fefb0, 0x100000, 0x102000, 0x300000),
                       (0x108000, 0x106000, 0x102000, 0x200000),
                       (0x200000, 0x210000, 0x220000, 0x3bf000),
                       (0x200000, 0x210000, 0x220000, 0x224000),
                       (0x100000, 0x101000, 0x220000, 0x1e0000),
                       (0x180000, 0x190000, 0x1a0000, 0x100000),
                       (0x400000, 0x410000, 0x420000, 0x480000),
                       (0x5defb0, 0x510000, 0x520000, 0x540000)]
            for ordinal, (gdt, idt, stack, irq_stack) in enumerate(layouts):
                targets = [0x100000, 0x3fefff] + [0x101000 + i * 11 for i in range(254)]
                for accessed in range(8):
                    execute(f'layout-{ordinal}-accessed-{accessed}',
                            oracle.request(gdt, idt, stack, targets, irq_stack=irq_stack),
                            gdt=oracle.bootstrap_gdt(accessed))
            for ordinal in range(32):
                shift = rng.randrange(0, 64) * 4096
                targets = [rng.randrange(0x100000, 0x5df000) for _ in range(256)]
                execute(f'random-layout-{ordinal}',
                        oracle.request(0x180000 + shift, 0x200000 + shift, 0x300000 + shift,
                                       targets, irq_stack=0x260000 + shift),
                        gdt=oracle.bootstrap_gdt(rng.randrange(8)))
            query = oracle.request()
            for root, size in enumerate(oracle.ROOT_BYTES):
                for length in (0, size - 1, size + 1, oracle.MASK):
                    lengths = list(oracle.ROOT_BYTES); lengths[root] = length
                    execute(f'shape-{root}-{length}', query, wanted=1, lengths=lengths)
            invalid = (
                (0, (0, 1, 3, oracle.MASK)),
                (1, (0, 0x101000, oracle.MASK)),
                (2, (0, 0x100000, 0x5df001, 0x5e0000, oracle.MASK)),
                (3, (0, 0xffff0, 0x200001, 0x5df000, oracle.MASK - 71, oracle.MASK)),
                (4, (0, 0xff000, 0x210001, 0x5de000, oracle.MASK - 4095)),
                (5, (0, 0x210000, 0x211001, oracle.MASK)),
                (6, (0, 0xffff0, 0x220001, 0x5db010, oracle.MASK - 16383)),
                (7, (0, 0x220000, 0x224001, oracle.MASK)),
                (8, (0, 0xffff0, 0x280001, 0x59f010, oracle.MASK - 262143, oracle.MASK)),
                (9, (0, 0x280000, 0x2c0001, oracle.MASK)),
            )
            for field, values in invalid:
                for value in values:
                    changed = bytearray(query); struct.pack_into('<Q', changed, field * 8, value)
                    execute(f'header-{field}-{value}', bytes(changed), wanted=2)
            for ordinal, layout in enumerate(((0x210000, 0x210000, 0x220000),
                    (0x211000, 0x210000, 0x220000), (0x220000, 0x210000, 0x220000),
                    (0x200000, 0x220000, 0x220000), (0x200000, 0x210000, 0x211000),
                    (0x223ff0, 0x210000, 0x220000))):
                execute(f'physical-overlap-{ordinal}', oracle.request(*layout), wanted=2)
            for ordinal, layout in enumerate((
                    dict(gdt=0x280000), dict(gdt=0x2bfff0),
                    dict(idt=0x280000), dict(idt=0x27f000),
                    dict(stack=0x280000), dict(stack=0x27c010),
                    dict(irq_stack=0x1fff00))):
                execute(f'irq-stack-overlap-{ordinal}', oracle.request(**layout), wanted=2)
            for address in (0, 0xffff0, 0x280001, 0x59f010,
                            oracle.MASK - 262143, oracle.MASK - 15):
                execute(f'irq-stack-extent-{address}', oracle.request(irq_stack=address), wanted=2)
            execute('legacy-request-length', query, wanted=1, lengths=[2112, 4200, 72])
            # Each target has independent admission; a bad final target cannot
            # expose any partially published earlier gate.
            for index in range(256):
                for address in (0, 0x5df000):
                    changed = bytearray(query); struct.pack_into('<Q', changed, 80 + index * 8, address)
                    execute(f'target-{index}-{address}', bytes(changed), wanted=4)
            for address in (0xfffff, 1 << 47, 0xffff800000100000, oracle.MASK):
                changed = query[:-8] + oracle.words(address)
                execute(f'last-target-boundary-{address}', changed, wanted=4)
            for index in range(4200):
                table = bytearray(4200); table[index] = 1
                execute(f'initial-table-byte-{index}', query, bytes(table), wanted=3)
            original = oracle.bootstrap_gdt()
            for bit in range(72 * 8):
                if bit in (8 * 8 + 40, 16 * 8 + 40, 24 * 8 + 40):
                    continue
                changed = bytearray(original); changed[bit // 8] ^= 1 << (bit % 8)
                execute(f'initial-gdt-bit-{bit}', query, gdt=bytes(changed), wanted=3)
            after = execute('published-state', query)
            execute('repeated-publication', query, after[1], after[2], wanted=3)
            execute('gdt-replay-after-clearing-tables', query, gdt=after[2], wanted=3)
        report['guards'] = guarded_calls(function)
        controls = [
            ('idt-fault-ist0', 'fault__bits:u64 = const() {"value":156134947684352}',
             'fault__bits:u64 = const() {"value":156130652717056}'),
            ('idt-irq-ist1', 'irq__bits:u64 = const() {"value":156130652717056}',
             'irq__bits:u64 = const() {"value":156134947684352}'),
            ('idt-wrong-irq-vector', 'start__irq_vector:usize = const() {"value":32}',
             'start__irq_vector:usize = const() {"value":33}'),
            ('tss-rsp0-fault-stack', 'state__irq_top_at:usize = const() {"value":72}',
             'state__irq_top_at:usize = const() {"value":56}'),
            ('tss-stack-bottom', 'state__top_at:usize = const() {"value":56}',
             'state__top_at:usize = const() {"value":48}'),
            ('tss-iomap', 'state__iomap:u64 = const() {"value":104}',
             'state__iomap:u64 = const() {"value":103}'),
        ]
        original = SOURCE.read_text()
        before = oracle.request(), bytes(4200), oracle.bootstrap_gdt(7)
        for label, old, new in controls:
            assert original.count(old) == 1, (label, old)
            candidate = original.replace(old, new).encode()
            path, build = compile_source(compiler, output / 'controls' / label, label, candidate)
            control_library, control = load_function(path)
            status, after, ranges = invoke(control, before)
            assert status == 0 and after != oracle.expected_roots(before[0], before[2]), label
            report['compiled_controls'].append(dict(label=label, detected=True, status=status,
                build=build, source_sha256=sha(candidate), outputs_sha256=[sha(v) for v in after],
                allocation_ranges=ranges))
        assert C.string_at(load + text['address'], text['size']) == text['data']
        if args.runtime_report:
            runtime.verify_runtime(args.runtime_report.resolve())
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        report.update(status='PASS', complete_roots_and_canaries_compared=True,
                      all256_targets_controlled=True, all4200_initial_table_bytes_controlled=True,
                      irq32_ist0_all_other_vectors_ist1=True,
                      distinct_rsp0_irq_and_ist1_fault_stacks=True,
                      irq_stack_size_alignment_extent_and_overlap_refusals=True,
                      complete_gdt_bit_controls=True, loaded_native_text_unchanged=True,
                      trace=identity(output / 'calls.jsonl.gz'))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ('status', 'native_calls', 'accepted_calls',
                                                     'refusal_calls', 'complete_root_bytes_compared')}))


if __name__ == '__main__':
    main()
