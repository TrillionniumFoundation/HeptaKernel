#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute exact anonymous-zero read helpers on ordinary host-owned byte arrays.

The complete privileged owner is compiled twice but never loaded. The separately
linked three-function test object contains only a scalar dispatcher and the exact
av_byte/av_load64 bodies. It neither enters the page-zero owner nor accesses CPU
control registers, page tables, guest memory, or a physical-address mapping.
"""
from __future__ import annotations

import argparse
import ctypes as C
import json
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native reader qualification requires Python assertions')

import disk_init_anon_privileged_build_support as support
from hia_link_scalar_support import elf

ROOT = support.ROOT
SOURCE = ROOT / support.ENTRIES['zero'][0]
SYMBOL = 'native_anon_zero_readers'


def helper_source(source):
    readers = b''.join(support._function(source, name) for name in ('av_byte', 'av_load64'))
    assert set(re.findall(rb'\bx86\.([a-z0-9_.]+)\(', readers)) == {b'mmio.read32'}
    assert b'write' not in readers and b'store' not in readers
    dispatcher = b'''fn f0(base:u64,index:u64,kind:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(base:u64,index:u64,kind:u64)
  zero:u64 = const() {"value":0}
  byte:bool = compare.eq(kind,zero)
  branch byte octet(base,index) word(base,index)
block octet(byte_address:u64,byte_at:u64)
  byte_value:u64 = call(byte_address,byte_at) {"function":"av_byte"}
  ret(byte_value)
block word(word_address:u64,word_at:u64)
  word_value:u64 = call(word_address,word_at) {"function":"av_load64"}
  ret(word_value)
end
'''
    result = support.PROFILE + dispatcher + readers
    assert re.findall(rb'^fn ([a-z0-9_]+)\(', result, re.MULTILINE) == [b'f0', b'av_byte', b'av_load64']
    for name in ('av_byte', 'av_load64'):
        assert support._function(result, name) == support._function(source, name)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    counts = dict(native_helper_calls=0, byte_calls=0, word_calls=0,
                  capacity_endpoint_calls=0, root_bytes_compared=0, canary_bytes_compared=0)
    report = dict(schema='heptakernel.disk-init-anon-zero-reader-host.v1', status='FAIL',
        full_linux_acceptance='HOLD', complete_zero_entry_calls=0,
        page_zero_operations=0, control_register_or_msr_accesses=0,
        actual_guest_executions=0, host_physical_provenance_claimed=False,
        helper_only=True, counts=counts)
    save = lambda: (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        binding = support.source_binding()
        paths = support.source_paths() | {Path(__file__).resolve(), ROOT / 'tests/hia_link_scalar_support.py'}
        inputs = {str(path.relative_to(ROOT)): support.identity(path) for path in sorted(paths)}
        for name, row in inputs.items():
            retained = output / 'inputs' / name
            retained.parent.mkdir(parents=True, exist_ok=True)
            retained.write_bytes((ROOT / name).read_bytes())
            assert support.sha(retained.read_bytes()) == row['sha256']
        compiler_dir = args.kernel_compiler_dir.resolve()
        qualification = support.standalone.kernel.validate_compiler(compiler_dir)
        compiler = compiler_dir / 'compiler-rebuilt-2'
        tools = {name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy')}
        tool_ids = {name: support.identity(path) for name, path in tools.items()}
        source = SOURCE.read_bytes()
        complete = support.standalone._compile_standalone(output / 'primitive', source,
            compiler, support.EXPORTS['zero'], tools)
        helper = support.standalone._compile_standalone(output / 'readers', helper_source(source),
            compiler, SYMBOL, tools)
        object_path = Path(helper['path'])
        object_raw = object_path.read_bytes()
        object_parsed = elf(object_raw)
        assert not {'.hia.abi', '.hia.vabi'} & set(object_parsed['sections'])
        assert '.rela.text' not in object_parsed['sections'] or not object_parsed['sections']['.rela.text']['size']
        shared = output / 'readers.so'
        with support.standalone.sealed_objects([object_path], [helper['object_sha256']]) as snapshot:
            command = [str(tools['ld']), '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
                       '-o', str(shared), *map(str, snapshot['paths'])]
            linked = subprocess.run(command, capture_output=True, timeout=60, pass_fds=snapshot['descriptors'])
            (output / 'link.stdout').write_bytes(linked.stdout)
            (output / 'link.stderr').write_bytes(linked.stderr)
            assert linked.returncode == 0, linked.stderr
            support.standalone.verify_originals([object_path], snapshot['payloads'])
            parsed = elf(shared.read_bytes())
            assert parsed['sections']['.text']['data'] == object_parsed['sections']['.text']['data']
            assert support.EXPORTS['zero'] not in parsed['symbols']
            seal = dict(object_sha256=snapshot['sha256'], linux_memfd_seals=snapshot['seals'],
                        complete_linked_text_identical=True, complete_zero_owner_loaded=False)
        library = C.CDLL(str(shared))
        function = getattr(library, SYMBOL)
        function.argtypes = [C.c_uint64] * 3
        function.restype = C.c_uint64
        load = C.cast(function, C.c_void_p).value - parsed['symbols'][SYMBOL]['value']
        text = parsed['sections']['.text']
        assert C.string_at(load + text['address'], text['size']) == text['data']
        rng = random.Random(2026121212)
        patterns = [bytes(((index * 131) ^ (index >> 3) ^ 0xa7) & 255 for index in range(4096)),
                    bytes(rng.randrange(256) for _ in range(4096))]
        cases = []
        for pattern_index, pattern in enumerate(patterns):
            for capacity in (64, 4096):
                payload = pattern[:capacity]
                before = bytes([0xa5]) * 32 + payload + bytes([0x5a]) * 32
                owner = (C.c_ubyte * len(before)).from_buffer_copy(before)
                pointer = C.addressof(owner) + 32
                assert pointer % 8 == 0
                initial_calls = counts['native_helper_calls']

                def execute(offset, size, endpoint=False):
                    assert size in (1, 8) and 0 <= offset <= capacity - size
                    touched_words = [(index & ~3) for index in range(offset, offset + size)]
                    assert all(0 <= at and at + 4 <= capacity for at in touched_words)
                    actual = int(function(pointer, offset, 0 if size == 1 else 1))
                    expected = int.from_bytes(payload[offset:offset + size], 'little')
                    assert actual == expected, (pattern_index, capacity, offset, size, actual, expected)
                    assert bytes(owner) == before
                    counts['native_helper_calls'] += 1
                    counts['byte_calls' if size == 1 else 'word_calls'] += 1
                    counts['capacity_endpoint_calls'] += int(endpoint)
                    counts['root_bytes_compared'] += capacity
                    counts['canary_bytes_compared'] += 64

                for offset in range(capacity):
                    execute(offset, 1)
                for offset in range(capacity - 7):
                    execute(offset, 8)
                if capacity == 4096:
                    for used in range(105, 4097):
                        execute(used - 1, 1, True)
                        execute(used - 8, 8, True)
                cases.append(dict(pattern=pattern_index, backing_capacity=capacity,
                    native_helper_calls=counts['native_helper_calls'] - initial_calls,
                    all_byte_offsets=True, all_valid_word_offsets=True,
                    aligned_and_unaligned_word_offsets=True, roots_and_canaries_unchanged=True))
        assert counts['native_helper_calls'] == 32580
        assert C.string_at(load + text['address'], text['size']) == text['data']
        assert support.source_binding() == binding
        assert support.standalone.kernel.validate_compiler(compiler_dir) == qualification
        assert inputs == {name: support.identity(ROOT / name) for name in inputs}
        assert tool_ids == {name: support.identity(path) for name, path in tools.items()}
        for row in (complete, helper):
            assert support.sha(Path(row['path']).read_bytes()) == row['object_sha256']
            for name in ('native', 'source', 'compiler'):
                assert support.identity(row[name]['path']) == row[name]
        report.update(status='PASS', source_inputs=inputs, source_binding=binding,
            compiler_qualification=qualification, tools=tool_ids, complete_owner_compile=complete,
            helper_compile=helper, shared_library=support.identity(shared), sealed_link=seal,
            cases=cases, random_seed=2026121212, logical_used_endpoint_range=[105, 4096],
            logical_used_endpoint_cases=3992, backing_capacities=[64, 4096],
            loaded_complete_helper_text_reread=True, source_and_tools_reread_unchanged=True,
            logical_used_is_test_endpoint_not_native_length_argument=True,
            semantic_scope='Exact readers only; full page-zero admission and privileged effects are not executed.')
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status=report['status'], output=str(output), counts=counts), sort_keys=True))


if __name__ == '__main__':
    main()
