#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native coordinator control flow with explicitly ordinary providers.

The production privileged object is never loaded here. Both provider bodies
are replaced by pure integer functions; the coordinator body is unchanged.
Real MSR effects belong to the separate QEMU guest campaign.
"""
from __future__ import annotations

import argparse
import ctypes
import json
from pathlib import Path
import random
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-start host checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_syscall_start as author
import disk_init_syscall_start_build_support as support

MASK = (1 << 64) - 1
ALIAS = 0xffff800000000000
A, B = 0x100000001, 0x9e3779b1
FACTORS = [3, 5, 7, 11, 13, 17]
STATUSES = [0, 1, 6, 9, 16, 0xffffffff, 0x100000000, 0x100000006, MASK]


def provider_source():
    gs = '''fn ss_gs(d:u64,c:u64,s:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(d:u64,c:u64,s:u64)
  a:u64 = const() {"value":4294967297}
  b:u64 = const() {"value":2654435761}
  ca:u64 = int.mul.wrap(c,a)
  sb:u64 = int.mul.wrap(s,b)
  first:u64 = bit.xor(d,ca)
  result:u64 = bit.xor(first,sb)
  ret(result)
end
'''
    names = ['g', 't', 's', 'f', 'l', 'e']
    signature = ','.join(name + ':u64' for name in names)
    lines = ['fn ss_setup(' + signature + ') -> (u64) effects(privilege,read,trap) entry(start)',
             'block start(' + signature + ')']
    for name, factor in zip(names, FACTORS):
        lines += [f'  {name}_factor:u64 = const() {{"value":{factor}}}',
                  f'  {name}_part:u64 = int.mul.wrap({name},{name}_factor)']
    lines += ['  mix0:u64 = bit.xor(g_part,t_part)']
    for index, name in enumerate(names[2:], 1):
        lines += [f'  mix{index}:u64 = bit.xor(mix{index-1},{name}_part)']
    lines += ['  ret(mix4)', 'end', '']
    return gs + '\n'.join(lines)


def expected(arguments):
    descriptor, callback, stack, gdt, capture = arguments
    status = descriptor ^ (callback * A & MASK) ^ (stack * B & MASK)
    if status:
        return status
    values = [gdt, (capture + ALIAS) & MASK, 0, 0, 0, 0xd00]
    answer = 0
    for value, factor in zip(values, FACTORS):
        answer ^= value * factor & MASK
    return answer


def cases():
    rng = random.Random(0xA34B877D)
    captures = [0, 1, 0x100000, 0x5defff, 0x800000000000,
                0xffffffffffffffff, 0xffff800000000000, 0x7fffffffffffffff]
    rows = []
    for ordinal in range(16):
        callback, stack, gdt = (rng.getrandbits(64) for _ in range(3))
        capture = captures[ordinal] if ordinal < len(captures) else rng.getrandbits(64)
        for status in STATUSES:
            descriptor = status ^ (callback * A & MASK) ^ (stack * B & MASK)
            arguments = [descriptor, callback, stack, gdt, capture]
            rows.append(dict(arguments=arguments, gs_status=status, expected=expected(arguments)))
    return rows


def controlled_sources():
    original = author.COORDINATOR
    low = original.replace('  gs_ok:bool = compare.eq(gs_status,zero)',
        '  low:u32 = int.cast(gs_status) {"mode":"wrap"}\n'
        '  low_zero:u32 = const() {"value":0}\n'
        '  gs_ok:bool = compare.eq(low,low_zero)')
    swapped = original.replace('call(descriptor,callback,stack)', 'call(descriptor,stack,callback)')
    alias = original.replace('18446603336221196288', '0')
    efer = original.replace('{"value":3328}', '{"value":3329}')
    return {'ordinary-providers': original, 'low32-gs-status-control': low,
            'swapped-gs-arguments-control': swapped, 'missing-alias-control': alias,
            'wrong-efer-control': efer}


def observe_library(library, rows):
    loaded = ctypes.CDLL(str(library))
    function = loaded.f0
    function.argtypes = [ctypes.c_uint64] * 5
    function.restype = ctypes.c_uint64
    observations = []
    for row in rows:
        result = int(function(*row['arguments']))
        observations.append(dict(**row, actual=result, matches=result == row['expected']))
    return observations


def verify_saved(report_path):
    report_path = Path(report_path).resolve()
    report = json.loads(report_path.read_bytes())
    assert report['schema'] == 'heptakernel.disk-init-syscall-start-host.v1'
    assert report['status'] == 'PASS' and report['production_privileged_entries'] == 0
    support.verify(report['component_report']['path'])
    assert support.identity(report['component_report']['path']) == report['component_report']
    assert report['host_entries'] == 144 and report['controlled_mutant_entries'] == 576
    for path, expected_id in report['source_inputs'].items():
        assert support.identity(path) == expected_id
    for name, row in report['subjects'].items():
        assert support.identity(row['library']['path']) == row['library']
        compiled = row['compiled']
        expected_source = (author.HEADER + controlled_sources()[name] + provider_source()).encode()
        assert Path(compiled['source']['path']).read_bytes() == expected_source
        assert support.identity(compiled['source']['path']) == compiled['source']
        assert support.identity(compiled['raw_object']['path']) == compiled['raw_object']
        raw_object = Path(compiled['path']).read_bytes()
        assert support.sha(raw_object) == compiled['object_sha256']
        assert support.elf(Path(row['library']['path']).read_bytes())['sections']['.text']['data'] == support.elf(raw_object)['sections']['.text']['data']
        saved = json.loads(Path(row['observations']['path']).read_bytes())
        assert support.identity(row['observations']['path']) == row['observations']
        assert len(saved) == len(cases()) == 144
        for expected_row, observation in zip(cases(), saved):
            assert {key: observation[key] for key in expected_row} == expected_row
            assert observation['matches'] == (observation['actual'] == expected_row['expected'])
        mismatches = sum(not observation['matches'] for observation in saved)
        assert mismatches == row['mismatches']
        assert (mismatches == 0) == (name == 'ordinary-providers')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        report = verify_saved(args.verify_only)
        print(json.dumps(dict(status='PASS', saved_host_entries=report['host_entries'], new_host_entries=0)))
        return
    if not args.component_report or not args.output:
        parser.error('fresh run needs --component-report and --output')
    component = support.verify(args.component_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-syscall-start-host.v1', status='RUNNING',
        component_report=support.identity(args.component_report), subjects={},
        source_inputs={str(path): support.identity(path) for path in
            sorted({*support.source_paths(), Path(__file__).resolve()})},
        production_privileged_entries=0, guest_entries=0)
    try:
        for name, coordinator in controlled_sources().items():
            source = (author.HEADER + coordinator + provider_source()).encode()
            compiled = support.compile_source(output / name, name,
                Path(component['compiler']['path']), source)
            library = output / name / 'subject.so'
            subprocess.run(['ld', '-shared', '-z', 'noexecstack', '-o', str(library), compiled['path']],
                           check=True, capture_output=True, timeout=30)
            disassembly = subprocess.run(['objdump', '-d', str(library)],
                check=True, capture_output=True, text=True, timeout=30).stdout
            assert not re.search(r'\t(?:rdmsr|wrmsr|swapgs|iretq?|syscall)\b', disassembly)
            library_before = support.identity(library)
            assert support.elf(library.read_bytes())['sections']['.text']['data'] == support.elf(Path(compiled['path']).read_bytes())['sections']['.text']['data']
            observations = observe_library(library, cases())
            assert support.identity(library) == library_before
            path = output / name / 'observations.json'
            support.write_json(path, observations)
            mismatches = sum(not row['matches'] for row in observations)
            assert (mismatches == 0) == (name == 'ordinary-providers')
            report['subjects'][name] = dict(compiled=compiled, library=support.identity(library),
                observations=support.identity(path), entries=len(observations), mismatches=mismatches)
        report.update(status='PASS', host_entries=144, controlled_mutant_entries=576,
            full64_status_values=STATUSES, retained_coordinator_body=True,
            original_terminal_bodies_executed_on_host=False, full_linux_acceptance='HOLD')
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc))
        raise
    finally:
        support.write_json(output / 'report.json', report)
    verify_saved(output / 'report.json')
    print(json.dumps(dict(status='PASS', host_entries=144, compiled_controls=4,
                          controlled_mutant_entries=576, production_privileged_entries=0)))


if __name__ == '__main__':
    main()
