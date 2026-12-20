#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author/check the HIA getrusage coordinator for one admitted mapped page."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Mapped getrusage source checks require assertions')

TOOLS = Path(__file__).resolve().parent
PINS = {
    'author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3',
    'author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73',
}
for name, digest in PINS.items():
    if hashlib.sha256((TOOLS / name).read_bytes()).hexdigest() != digest:
        raise RuntimeError('Mapped getrusage source-author dependency changed: ' + name)
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS
from author_task_rusage_adjusted_snapshot import borrow, end

EXPORT = 'native_task_getrusage_mapped_copyout'
PROVIDER = 'native_task_getrusage_values_step'
INVALID = (1 << 64) - 22
FAULT = (1 << 64) - 14

COPY = r'''fn gmc_copy144(start_source:readbuf,start_page:mutbuf,start_offset:u64) -> (u32) effects(read,write,trap) entry(start)
block start(start_source:readbuf,start_page:mutbuf,start_offset:u64)
  start_zero:u64 = const() {"value":0}
  jump loop(start_source,start_page,start_offset,start_zero)
block loop(loop_source:readbuf,loop_page:mutbuf,loop_offset:u64,loop_index:u64)
  loop_length:u64 = const() {"value":144}
  loop_more:bool = compare.lt(loop_index,loop_length)
  branch loop_more byte(loop_source,loop_page,loop_offset,loop_index) done()
block byte(byte_source:readbuf,byte_page:mutbuf,byte_offset:u64,byte_index:u64)
  byte_source_at:usize = int.cast(byte_index) {"mode":"wrap"}
  byte_value:u8 = buffer.load(byte_source,byte_source_at)
  byte_destination:u64 = int.add.wrap(byte_offset,byte_index)
  byte_destination_at:usize = int.cast(byte_destination) {"mode":"wrap"}
  _ = buffer.store(byte_page,byte_destination_at,byte_value)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_index,byte_one)
  jump loop(byte_source,byte_page,byte_offset,byte_next)
block done()
  done_zero:u32 = const() {"value":0}
  ret(done_zero)
end
'''


def source():
    f = Function(EXPORT, (('request', 'readbuf'), ('work', 'mutbuf'), ('page', 'mutbuf')))
    checks = []
    for name, size in (('request', 296), ('work', 288), ('page', 4096)):
        actual = f.op('buffer.len', 'usize', (name,))
        checks.append(f.op('compare.eq', 'bool', (actual, f.const(size, 'usize'))))
    f.branch(f.all(checks), 'version', ('request', 'work', 'page'), 'invalid')

    f.block('version', (('version_request', 'readbuf'), ('version_work', 'mutbuf'),
                        ('version_page', 'mutbuf')))
    version = f.read('version_request', 0)
    good_version = f.op('compare.eq', 'bool', (version, f.const(1)))
    f.branch(good_version, 'project', ('version_request', 'version_work', 'version_page'), 'invalid')

    f.block('project', (('project_request', 'readbuf'), ('project_work', 'mutbuf'),
                        ('project_page', 'mutbuf')))
    which = f.read('project_request', 8)
    values = borrow(f, 'project_request', 32, 264, False)
    status = f.call(PROVIDER, 'u64', which, values, 'project_work')
    end(f, values)
    okay = f.op('compare.eq', 'bool', (status, f.const(0)))
    f.branch(okay, 'mapping', ('project_request', 'project_work', 'project_page'),
             'refused', (status,))

    f.block('mapping', (('mapping_request', 'readbuf'), ('mapping_work', 'mutbuf'),
                        ('mapping_page', 'mutbuf')))
    base = f.read('mapping_request', 24)
    positive = f.op('compare.lt', 'bool', (f.const(0), base))
    low_bits = f.op('bit.and', 'u64', (base, f.const(4095)))
    aligned = f.op('compare.eq', 'bool', (low_bits, f.const(0)))
    fits_user = f.op('compare.le', 'bool', (base, f.const((1 << 47) - 4096)))
    f.branch(f.all((positive, aligned, fits_user)), 'address',
             ('mapping_request', 'mapping_work', 'mapping_page', base), 'invalid')

    f.block('address', (('address_request', 'readbuf'), ('address_work', 'mutbuf'),
                        ('address_page', 'mutbuf'), ('address_base', 'u64')))
    address = f.read('address_request', 16)
    after_base = f.op('compare.le', 'bool', ('address_base', address))
    f.branch(after_base, 'range', ('address_work', 'address_page', 'address_base', address), 'fault')

    f.block('range', (('range_work', 'mutbuf'), ('range_page', 'mutbuf'),
                      ('range_base', 'u64'), ('range_address', 'u64')))
    offset = f.op('int.sub.wrap', 'u64', ('range_address', 'range_base'))
    fits = f.op('compare.le', 'bool', (offset, f.const(4096 - 144)))
    f.branch(fits, 'copy', ('range_work', 'range_page', offset), 'fault')

    f.block('copy', (('copy_work', 'mutbuf'), ('copy_page', 'mutbuf'), ('copy_offset', 'u64')))
    output = borrow(f, 'copy_work', 0, 144, False)
    f.call('gmc_copy144', 'u32', output, 'copy_page', 'copy_offset')
    end(f, output)
    f.ret(f.const(0))

    f.block('refused', (('refused_status', 'u64'),))
    f.ret('refused_status')
    f.block('invalid')
    f.ret(f.const(INVALID))
    f.block('fault')
    f.ret(f.const(FAULT))

    # Reuse the original bytewise little-endian read helper. Providers retain
    # their own complete object text, helper functions and exported records.
    read_helper = HELPERS.split('fn rr_write64', 1)[0].replace('rr_read64', 'gmc_read64')
    body = f.finish().replace('"rr_read64"', '"gmc_read64"')
    header = ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
              'exports(' + EXPORT + ')\n'
              'import ' + PROVIDER + '(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n')
    return (header + body + read_helper + COPY).encode('ascii')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--check', type=Path)
    args = parser.parse_args()
    raw = source()
    if args.check:
        if args.check.read_bytes() != raw:
            raise RuntimeError('Mapped getrusage source differs from author')
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(raw)
    print(json.dumps({'status': 'SOURCE_TEXT_MATCH', 'bytes': len(raw),
                      'sha256': hashlib.sha256(raw).hexdigest(),
                      'exports': [EXPORT], 'imports': [PROVIDER],
                      'native_executed': False}, sort_keys=True))


if __name__ == '__main__':
    main()
