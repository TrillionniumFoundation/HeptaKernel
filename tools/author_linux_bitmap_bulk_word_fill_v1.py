#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive bitmap zero/fill calls while preserving the frozen bounded owner."""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_bitmap_bulk_word_fill_v1.hepta'
ABI = ROOT / 'compatibility/native-linux-bitmap-bulk-word-fill-v1-abi.json'
ORIGINAL = ROOT / 'src/linux_bitmap_bulk_v1.hepta'
PROVIDER = ROOT / 'src/linux_memset_words_v1.hepta'
ORIGINAL_SHA256 = '2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6'
PROVIDER_SHA256 = '1856e1b1386385998d25a82c11d6b8c59770ecf6289df529f6400541980b3241'
EXPORTS = {f'native_linux_bitmap_{operation}{bits}_v1':
           dict(parameters=[6,7,1] if operation == 'copy' else [7,1],
                effects=14 if operation == 'copy' else 12)
           for bits in (32,64) for operation in ('zero','fill','copy')}
PROVIDER_EXPORTS = {f'native_linux_memset{bits}_v1':dict(parameters=[7,1,1,1],effects=12)
                    for bits in (16,32,64)}
IMPORTS = {f'native_linux_memset{bits}_v1':dict(parameters=[7,1,1,1],effects=12,calls=2)
           for bits in (32,64)}


def sha(raw): return hashlib.sha256(raw).hexdigest()

def functions(raw):
    rows = re.findall(rb'(?m)^fn (\w+)\([^\n]*\n[\s\S]*?^end\n',raw)
    result = {}
    for name in rows:
        matches = re.findall(rb'(?m)^fn '+name+rb'\([^\n]*\n[\s\S]*?^end\n',raw)
        assert len(matches) == 1
        result[name.decode()] = matches[0]
    assert len(result) == 6
    return result


def compose():
    original = ORIGINAL.read_bytes()
    assert sha(original) == ORIGINAL_SHA256
    assert sha(PROVIDER.read_bytes()) == PROVIDER_SHA256
    header, exports, _ = original.split(b'\n',2)
    bodies = functions(original)
    output = header+b'\n'+exports+b'\n'
    for name in IMPORTS:
        output += f'import {name}(mutbuf,u64,u64,u64) -> (u64) effects(write,trap)\n'.encode()
    for name in EXPORTS:
        body = bodies[name]
        if '_copy' not in name:
            bits = 32 if '32_' in name else 64
            value = (1 << 64)-1 if '_fill' in name else 0
            old = b'  branch ex_enough initialize(ex_destination,ex_required) invalid()\n'
            assert body.count(old) == 1
            body = body.replace(old,b'  branch ex_enough delegate(ex_destination,ex_words) invalid()\n')
            begin, end = body.index(b'block initialize('),body.index(b'block success()')
            delegation = ('block delegate(provider_destination:mutbuf,provider_words:u64)\n'
                '  provider_offset:u64 = const() {"value":0}\n'
                f'  provider_value:u64 = const() {{"value":{value}}}\n'
                '  provider_result:u64 = call(provider_destination,provider_offset,provider_value,provider_words) '
                f'{{"function":"native_linux_memset{bits}_v1"}}\n'
                '  ret(provider_result)\n').encode()
            body = body[:begin]+delegation+body[end:]
        output += body
    new = functions(output)
    for bits in (32,64):
        name = f'native_linux_bitmap_copy{bits}_v1'
        assert new[name] == bodies[name]
    return output


def contract():
    return dict(schema='heptakernel.native-linux-bitmap-bulk-word-fill-v1-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),profile='hepta.hia.program.disjoint.v1',
        exports=EXPORTS,imports=IMPORTS,provider_exports=PROVIDER_EXPORTS,
        original_source=str(ORIGINAL.relative_to(ROOT)),original_sha256=ORIGINAL_SHA256,
        provider_source=str(PROVIDER.relative_to(ROOT)),provider_sha256=PROVIDER_SHA256,
        objects=2,external_call_sites=4,provider_source_unchanged=True,copy_functions_byte_identical=True,
        raw_nbits='u64 carrier narrowed to Linux unsigned int low32 before arithmetic',
        maximum_root_bytes=4096,maximum_nbits=32768,
        zero_count='shape admission precedes zero-length success; no provider or payload access',
        rounded_extent='ceil(nbits/word_bits) complete words; final word is not masked',
        failure_result=(1<<64)-22,success_result=0,
        provider_arguments='whole admitted destination, offset zero, zero/all-ones value, rounded word count',
        provider_error_unreachable_after_bitmap_admission=True,
        source_destination='independent resident roots for copy; source read only',
        byte_order='little',unaligned_destinations=True,
        stack_capacity_bytes=65536,atomic_stores=False,mmio_supported=False,
        default_runtime_integrated=False,guest_executions=0,full_linux_acceptance='HOLD')


def encoded(value): return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true')
    args=parser.parse_args();source,abi=compose(),encoded(contract())
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',exports=6,imports=2,copy_bodies_preserved=2)))
if __name__=='__main__':main()
