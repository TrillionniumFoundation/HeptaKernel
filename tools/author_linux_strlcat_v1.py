#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author checked, truncating Linux strlcat in ordinary HIA."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_strlcat_v1.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-strlcat-v1-abi.json'
MASK = (1 << 64) - 1
INVALID = (-256) & MASK
EXPORTS = {'native_linux_strlcat_v1': dict(parameters=[6, 7, 1], effects=14)}


def source():
    result = '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_strlcat_v1)
fn native_linux_strlcat_v1(source:readbuf,destination:mutbuf,count:u64) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,destination:mutbuf,count:u64)
  source_extent:usize = buffer.len(source)
  destination_extent:usize = buffer.len(destination)
  source_length:u64 = int.cast(source_extent) {"mode":"wrap"}
  destination_length:u64 = int.cast(destination_extent) {"mode":"wrap"}
  maximum:u64 = const() {"value":9223372036854775807}
  source_ok:bool = compare.le(source_length,maximum)
  destination_ok:bool = compare.le(destination_length,maximum)
  shape_ok:bool = bool.and(source_ok,destination_ok)
  inside:bool = compare.le(count,destination_length)
  zero:u64 = const() {"value":0}
  nonzero:bool = compare.gt(count,zero)
  count_ok:bool = bool.and(inside,nonzero)
  admitted:bool = bool.and(shape_ok,count_ok)
  branch admitted destination_scan(source,destination,count,zero) invalid()
block destination_scan(source:readbuf,destination:mutbuf,count:u64,index:u64)
  inside:bool = compare.lt(index,count)
  branch inside destination_load(source,destination,count,index) invalid()
block destination_load(source:readbuf,destination:mutbuf,count:u64,index:u64)
  at:usize = int.cast(index) {"mode":"wrap"}
  byte:u8 = buffer.load(destination,at)
  nul:u8 = const() {"value":0}
  ended:bool = compare.eq(byte,nul)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(index,one)
  zero:u64 = const() {"value":0}
  branch ended source_scan(source,destination,count,index,zero) destination_scan(source,destination,count,next)
block source_scan(source:readbuf,destination:mutbuf,count:u64,start:u64,index:u64)
  extent:usize = buffer.len(source)
  length:u64 = int.cast(extent) {"mode":"wrap"}
  inside:bool = compare.lt(index,length)
  branch inside source_load(source,destination,count,start,index) invalid()
block source_load(source:readbuf,destination:mutbuf,count:u64,start:u64,index:u64)
  at:usize = int.cast(index) {"mode":"wrap"}
  byte:u8 = buffer.load(source,at)
  nul:u8 = const() {"value":0}
  ended:bool = compare.eq(byte,nul)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(index,one)
  branch ended capacity(source,destination,count,start,index) source_scan(source,destination,count,start,next)
block capacity(source:readbuf,destination:mutbuf,count:u64,start:u64,length:u64)
  one:u64 = const() {"value":1}
  remaining:u64 = int.sub.wrap(count,start)
  available:u64 = int.sub.wrap(remaining,one)
  truncated:bool = compare.gt(length,available)
  copied:u64 = select(truncated,available,length)
  total:u64 = int.add.wrap(start,length)
  zero:u64 = const() {"value":0}
  jump copy(source,destination,start,total,copied,zero)
block copy(source:readbuf,destination:mutbuf,start:u64,total:u64,copied:u64,index:u64)
  more:bool = compare.lt(index,copied)
  branch more store(source,destination,start,total,copied,index) finish(destination,start,total,copied)
block store(source:readbuf,destination:mutbuf,start:u64,total:u64,copied:u64,index:u64)
  at:usize = int.cast(index) {"mode":"wrap"}
  position:u64 = int.add.wrap(start,index)
  out:usize = int.cast(position) {"mode":"wrap"}
  byte:u8 = buffer.load(source,at)
  _ = buffer.store(destination,out,byte)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(index,one)
  jump copy(source,destination,start,total,copied,next)
block finish(destination:mutbuf,start:u64,total:u64,copied:u64)
  position:u64 = int.add.wrap(start,copied)
  out:usize = int.cast(position) {"mode":"wrap"}
  nul:u8 = const() {"value":0}
  _ = buffer.store(destination,out,nul)
  ret(total)
block invalid()
  result:u64 = const() {"value":18446744073709551360}
  ret(result)
end
'''
    edits = []
    for number, match in enumerate(re.finditer(r'(?m)^block (\w+)\(([^\n]*)\)\n([\s\S]*?)(?=^block |^end$)', result)):
        label, parameters, body = match.groups()
        if label == 'start':
            continue
        names = re.findall(r'\b([A-Za-z_]\w*):[A-Za-z0-9_]+', parameters + '\n' + body)
        renames = {name: f'b{number}_{name}' for name in names if name != '_'}
        def substitute(text):
            return re.sub(r'"(?:\\.|[^"\\])*"|\b[A-Za-z_]\w*\b', lambda m: renames.get(m[0], m[0]), text)
        edits.append((match.start(), match.end(), f'block {label}({substitute(parameters)})\n{substitute(body)}'))
    for start, end, changed in reversed(edits):
        result = result[:start] + changed + result[end:]
    return result


def contract():
    return dict(schema='heptakernel.native-linux-strlcat-v1-abi.v1', source=str(SOURCE.relative_to(ROOT)),
        profile='hepta.hia.program.disjoint.v1', exports=EXPORTS, maximum_root_bytes=(1 << 63) - 1,
        parameter_order=['source:readbuf', 'destination:mutbuf', 'capacity:u64'], invalid_result=INVALID,
        success_result='original destination NUL offset plus full source NUL offset, including truncated source bytes',
        count_semantics='full-width capacity including NUL; must be positive and within the destination view',
        admission='destination NUL must precede capacity; source must have a NUL within its view; all admission precedes stores',
        failure_preserves_destination=True, overlapping_roots_supported=False, source_stability_required=True,
        destination_exclusive=True, mmio_supported=False, ordinary_memory_only=True,
        linux_reference='tests/linux_reference/bitmap_replace_locked/lib/string.c',
        linux_reference_lock='compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json',
        linux_bug_on_case='dsize >= count is an ordinary no-store -256 refusal instead of BUG_ON',
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def check():
    if SOURCE.read_text() != source() or json.loads(CONTRACT.read_bytes()) != contract():
        raise ValueError('Authored HIA source or contract differs')
    return dict(status='PASS', exports=1, source_bytes=len(source().encode()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    if parser.parse_args().check:
        print(json.dumps(check()))
    else:
        SOURCE.write_text(source())
        CONTRACT.write_text(json.dumps(contract(), sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
