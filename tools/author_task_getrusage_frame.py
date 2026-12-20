#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author/check a captured-frame HIA getrusage composition."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Frame getrusage source checks require assertions')

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / 'tools'
ADAPTER = ROOT / 'src/x86_vfs_syscall_frame.hepta'
ADAPTER_SHA256 = '4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326'
PINS = {
    'author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3',
    'author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73',
}
for name, digest in PINS.items():
    if hashlib.sha256((TOOLS / name).read_bytes()).hexdigest() != digest:
        raise RuntimeError('Frame getrusage author dependency changed: ' + name)
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function
from author_task_rusage_adjusted_snapshot import borrow, end, COPY

EXPORT = 'native_task_getrusage_frame'
PROVIDER = 'native_task_getrusage_mapped_copyout'
RENAMES = {'f0': 'grf_adapter', 'read_req': 'grf_read_req',
           'read_frame': 'grf_read_frame', 'write_word': 'grf_write_word'}
HANDLED = 0
INVALID = (1 << 64) - 22
UNSUPPORTED = (1 << 64) - 38
INTERNAL = (1 << 64) - 5
FAULT = (1 << 64) - 14


def read(f, root, offset):
    return f.call('grf_read_frame', 'u64', root, f.const(offset, 'usize'))


def write(f, root, offset, value):
    return f.call('grf_write_word', 'u32', root, f.const(offset, 'usize'), value)


def apply_adapter(f, raw, context):
    request = borrow(f, context, 864, 16, False)
    saved = borrow(f, context, 880, 128, True)
    result = f.call('grf_adapter', 'u32', request, saved, raw)
    end(f, saved)
    end(f, request)
    return result


def wrapper():
    f = Function(EXPORT, (('raw', 'mutbuf'), ('context', 'mutbuf'), ('page', 'mutbuf')))
    checks = []
    for name, size in (('raw', 160), ('context', 1008), ('page', 4096)):
        actual = f.op('buffer.len', 'usize', (name,))
        checks.append(f.op('compare.eq', 'bool', (actual, f.const(size, 'usize'))))
    f.branch(f.all(checks), 'version', ('raw', 'context', 'page'), 'invalid')

    f.block('version', (('version_raw', 'mutbuf'), ('version_context', 'mutbuf'),
                        ('version_page', 'mutbuf')))
    version = read(f, 'version_context', 0)
    valid = f.op('compare.eq', 'bool', (version, f.const(1)))
    f.branch(valid, 'initialize', ('version_raw', 'version_context', 'version_page'), 'invalid')

    f.block('initialize', (('initialize_raw', 'mutbuf'), ('initialize_context', 'mutbuf'),
                           ('initialize_page', 'mutbuf')))
    zero = f.const(0)
    write(f, 'initialize_context', 864, zero)
    write(f, 'initialize_context', 872, zero)
    status = apply_adapter(f, 'initialize_raw', 'initialize_context')
    okay = f.op('compare.eq', 'bool', (status, f.const(0, 'u32')))
    f.branch(okay, 'number', ('initialize_raw', 'initialize_context', 'initialize_page'), 'internal')

    f.block('number', (('number_raw', 'mutbuf'), ('number_context', 'mutbuf'),
                       ('number_page', 'mutbuf')))
    incoming = read(f, 'number_context', 880)
    number = f.op('int.cast', 'u32', (incoming,), {'mode': 'wrap'})
    selected = f.op('compare.eq', 'bool', (number, f.const(98, 'u32')))
    f.branch(selected, 'request', ('number_raw', 'number_context', 'number_page'), 'unsupported')

    f.block('request', (('request_raw', 'mutbuf'), ('request_context', 'mutbuf'),
                        ('request_page', 'mutbuf')))
    # Original adapter saved RDI is24 and saved RSI is32, not the PIT frame order.
    which = read(f, 'request_context', 880 + 24)
    destination = read(f, 'request_context', 880 + 32)
    base = read(f, 'request_context', 8)
    write(f, 'request_context', 280, f.const(1))
    write(f, 'request_context', 288, which)
    write(f, 'request_context', 296, destination)
    write(f, 'request_context', 304, base)
    values = borrow(f, 'request_context', 16, 264, False)
    copied = borrow(f, 'request_context', 312, 264, True)
    f.call('grf_copy', 'u32', values, copied)
    end(f, copied)
    end(f, values)
    f.lines.append('  jump execute(request_raw,request_context,request_page)')

    f.block('execute', (('execute_raw', 'mutbuf'), ('execute_context', 'mutbuf'),
                        ('execute_page', 'mutbuf')))
    request = borrow(f, 'execute_context', 280, 296, False)
    work = borrow(f, 'execute_context', 576, 288, True)
    result = f.call(PROVIDER, 'u64', request, work, 'execute_page')
    end(f, work)
    end(f, request)
    okay = f.op('compare.eq', 'bool', (result, f.const(0)))
    fault = f.op('compare.eq', 'bool', (result, f.const(FAULT)))
    known = f.op('bool.or', 'bool', (okay, fault))
    f.branch(known, 'publish', ('execute_raw', 'execute_context', result),
             'classify_invalid', ('execute_raw', 'execute_context', result))

    f.block('classify_invalid', (('classify_raw', 'mutbuf'), ('classify_context', 'mutbuf'),
                                 ('classify_result', 'u64')))
    invalid = f.op('compare.eq', 'bool', ('classify_result', f.const(INVALID)))
    f.branch(invalid, 'invalid_selector', ('classify_raw', 'classify_context', 'classify_result'),
             'internal')

    f.block('invalid_selector', (('selector_raw', 'mutbuf'), ('selector_context', 'mutbuf'),
                                 ('selector_result', 'u64')))
    raw_which = read(f, 'selector_context', 880 + 24)
    selector = f.op('int.cast', 'u32', (raw_which,), {'mode': 'wrap'})
    self_value = f.op('compare.eq', 'bool', (selector, f.const(0, 'u32')))
    thread_value = f.op('compare.eq', 'bool', (selector, f.const(1, 'u32')))
    children_value = f.op('compare.eq', 'bool', (selector, f.const((1 << 32) - 1, 'u32')))
    own_value = f.op('bool.or', 'bool', (self_value, thread_value))
    supported = f.op('bool.or', 'bool', (own_value, children_value))
    # A valid selector makes -22 an internal supplied-state failure, not a
    # Linux argument error. Only an unsupported int who publishes EINVAL.
    f.branch(supported, 'internal', (), 'publish',
             ('selector_raw', 'selector_context', 'selector_result'))

    f.block('publish', (('publish_raw', 'mutbuf'), ('publish_context', 'mutbuf'),
                        ('publish_result', 'u64')))
    write(f, 'publish_context', 864, f.const(1))
    write(f, 'publish_context', 872, 'publish_result')
    status = apply_adapter(f, 'publish_raw', 'publish_context')
    okay = f.op('compare.eq', 'bool', (status, f.const(0, 'u32')))
    f.branch(okay, 'handled', (), 'internal')

    for name, value in (('handled', HANDLED), ('invalid', INVALID),
                        ('unsupported', UNSUPPORTED), ('internal', INTERNAL)):
        f.block(name)
        f.ret(f.const(value))
    return f.finish()


def adapter_body():
    original = ADAPTER.read_bytes()
    if hashlib.sha256(original).hexdigest() != ADAPTER_SHA256:
        raise RuntimeError('Original frame adapter identity changed')
    header, body = original.split(b'\n', 1)
    if header != b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf':
        raise RuntimeError('Original frame adapter header changed')
    names = set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(', body, re.M))
    if names != {name.encode() for name in RENAMES}:
        raise RuntimeError('Original frame adapter function set changed')
    for old, new in RENAMES.items():
        body = body.replace(('fn ' + old + '(').encode(), ('fn ' + new + '(').encode())
        body = body.replace(('"function":"' + old + '"').encode(),
                            ('"function":"' + new + '"').encode())
    return body


def source():
    header = ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
              'exports(' + EXPORT + ')\n'
              'import ' + PROVIDER + '(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n')
    return (header.encode() + wrapper().encode() + adapter_body()
            + COPY.replace('rac_copy', 'grf_copy').encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--check', type=Path)
    args = parser.parse_args()
    raw = source()
    if args.check:
        if args.check.read_bytes() != raw:
            raise RuntimeError('Frame getrusage source differs from author')
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(raw)
    print(json.dumps({'status': 'SOURCE_TEXT_MATCH', 'bytes': len(raw),
                      'sha256': hashlib.sha256(raw).hexdigest(),
                      'exports': [EXPORT], 'imports': [PROVIDER],
                      'native_executed': False}, sort_keys=True))


if __name__ == '__main__':
    main()
