#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate the six-word ordinary x86 frame/owned-umask composition."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'src/fs_umask_frame_v1.hepta'
ABI = 'compatibility/native-fs-umask-frame-v1-abi.json'
HELPERS = 'src/task_getrusage_frame.hepta'
HELPERS_BLOB = '7ba6f792fe63aa74a3dfb37eef32a824f7f62c08'
PROVIDER = 'src/fs_umask_owner_v1.hepta'
PROVIDER_SHA = '83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c'
EXPORT = 'native_fs_umask_frame_v1'

class Body:
    def __init__(self):
        self.lines = []
        self.serial = 0
    def emit(self, value):
        self.lines.append(value)
    def op(self, kind, expression):
        self.serial += 1
        name = 'uf' + str(self.serial)
        self.emit(f'  {name}:{kind} = {expression}')
        return name
    def const(self, value, kind='u64'):
        return self.op(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))
    def read(self, root, at):
        index = self.const(at, 'usize')
        return self.op('u64', f'call({root},{index}) {{"function":"umf_read"}}')
    def write(self, root, at, value):
        index = self.const(at, 'usize')
        return self.op('u32', f'call({root},{index},{value}) {{"function":"umf_write"}}')
    def compare(self, operation, left, right):
        return self.op('bool', f'compare.{operation}({left},{right})')
    def all(self, items):
        value = items[0]
        for item in items[1:]:
            value = self.op('bool', f'bool.and({value},{item})')
        return value

def function(source, old, new):
    start = source.index('fn ' + old + '(')
    stop = source.index('\nend\n', start) + len('\nend\n')
    return source[start:stop].replace(old, new)

def generate(root=ROOT):
    root = Path(root)
    helper = (root / HELPERS).read_bytes()
    blob = hashlib.sha1(b'blob ' + str(len(helper)).encode() + b'\0' + helper).hexdigest()
    if blob != HELPERS_BLOB:
        raise ValueError('canonical frame helper input changed')
    if hashlib.sha256((root / PROVIDER).read_bytes()).hexdigest() != PROVIDER_SHA:
        raise ValueError('owned umask provider input changed')
    b = Body()
    b.emit('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    b.emit('exports(' + EXPORT + ')')
    b.emit('import native_fs_umask_owner_exchange_v1(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    b.emit('fn ' + EXPORT + '(raw:mutbuf,owner:mutbuf,context:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    b.emit('block start(raw:mutbuf,owner:mutbuf,context:mutbuf)')
    checks = []
    for name, size in (('raw', 160), ('owner', 64), ('context', 112)):
        actual = b.op('usize', f'buffer.len({name})')
        expected = b.const(size, 'usize')
        checks.append(b.compare('eq', actual, expected))
    ok = b.all(checks)
    b.emit(f'  branch {ok} context_format(raw,owner,context) invalid()')
    b.emit('block context_format(format_raw:mutbuf,format_owner:mutbuf,format_context:mutbuf)')
    version = b.read('format_context', 0)
    one = b.const(1)
    valid = b.compare('eq', version, one)
    b.emit(f'  branch {valid} frame_check(format_raw,format_owner,format_context) invalid()')
    b.emit('block frame_check(check_raw:mutbuf,check_owner:mutbuf,check_context:mutbuf)')
    frame_ok = b.op('bool', 'call(check_raw) {"function":"umf_valid_frame"}')
    b.emit(f'  branch {frame_ok} number(check_raw,check_owner,check_context) invalid_frame()')
    b.emit('block number(number_raw:mutbuf,number_owner:mutbuf,number_context:mutbuf)')
    number = b.read('number_raw', 112)
    low = b.op('u32', f'int.cast({number}) {{"mode":"wrap"}}')
    wanted = b.const(95, 'u32')
    supported = b.compare('eq', low, wanted)
    b.emit(f'  branch {supported} prepare(number_raw,number_owner,number_context) unsupported()')
    b.emit('block prepare(prepare_raw:mutbuf,prepare_owner:mutbuf,prepare_context:mutbuf)')
    context_id = b.read('prepare_context', 8)
    incarnation = b.read('prepare_context', 16)
    revision = b.read('prepare_context', 24)
    mask = b.read('prepare_raw', 72)
    one, number, zero = b.const(1), b.const(95), b.const(0)
    for at, value in ((32, one), (40, number), (48, context_id), (56, incarnation),
                      (64, revision), (72, mask), (80, zero), (88, zero)):
        b.write('prepare_context', at, value)
    b.emit('  jump exchange(prepare_raw,prepare_owner,prepare_context)')
    b.emit('block exchange(exchange_raw:mutbuf,exchange_owner:mutbuf,exchange_context:mutbuf)')
    request_at, request_len = b.const(32, 'usize'), b.const(64, 'usize')
    output_at, output_len = b.const(96, 'usize'), b.const(16, 'usize')
    request = b.op('readbuf', f'borrow.read_range(exchange_context,{request_at},{request_len})')
    output = b.op('mutbuf', f'borrow.mut_range(exchange_context,{output_at},{output_len})')
    status = b.op('u64', f'call({request},exchange_owner,{output}) {{"function":"native_fs_umask_owner_exchange_v1"}}')
    b.emit(f'  _ = loan.end({output})')
    b.emit(f'  _ = loan.end({request})')
    zero = b.const(0)
    succeeded = b.compare('eq', status, zero)
    b.emit(f'  branch {succeeded} publish(exchange_raw,exchange_context) refused({status})')
    b.emit('block publish(publish_raw:mutbuf,publish_context:mutbuf)')
    old, current = b.read('publish_context', 96), b.read('publish_context', 104)
    b.write('publish_context', 24, current)
    b.write('publish_raw', 112, old)
    succeeded = b.const(0)
    b.emit(f'  ret({succeeded})')
    for label, status in (('invalid', (1 << 64) - 22), ('invalid_frame', (1 << 64) - 5),
                          ('unsupported', (1 << 64) - 38)):
        b.emit('block ' + label + '()')
        value = b.const(status)
        b.emit(f'  ret({value})')
    b.emit('block refused(provider_status:u64)')
    b.emit('  ret(provider_status)')
    b.emit('end')
    b.emit('fn umf_valid_frame(frame:mutbuf) -> (bool) effects(read,trap) entry(start)')
    b.emit('block start(frame:mutbuf)')
    values = {at: b.read('frame', at) for at in (128, 152, 120, 144, 136, 96, 32)}
    cs, ss, low, high = b.const(67), b.const(59), b.const(4096), b.const(1 << 47)
    checks = [b.compare('eq', values[128], cs), b.compare('eq', values[152], ss)]
    for at in (120, 144):
        checks.extend((b.compare('ge', values[at], low), b.compare('lt', values[at], high)))
    allowed, required = b.const(2428887), b.const(514)
    permitted = b.op('u64', f'bit.and({values[136]},{allowed})')
    present = b.op('u64', f'bit.and({values[136]},{required})')
    checks.extend((b.compare('eq', permitted, values[136]), b.compare('eq', present, required),
                   b.compare('eq', values[96], values[120]), b.compare('eq', values[32], values[136])))
    valid = b.all(checks)
    b.emit(f'  ret({valid})')
    b.emit('end')
    text = '\n'.join(b.lines) + '\n'
    text += function(helper.decode(), 'grf_read_frame', 'umf_read')
    text += function(helper.decode(), 'grf_write_word', 'umf_write')
    raw = text.encode()
    return raw

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    raw = generate()
    path = ROOT / SOURCE
    if args.check:
        if not path.is_file() or path.read_bytes() != raw:
            raise SystemExit('generated source differs')
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    print(json.dumps({'status': 'PASS', 'check_only': args.check,
                      'source_sha256': hashlib.sha256(raw).hexdigest()}))

if __name__ == '__main__':
    main()
