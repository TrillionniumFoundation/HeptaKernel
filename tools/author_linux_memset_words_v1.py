#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded little-endian Linux memset16/32/64 in native HIA."""
import argparse
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_memset_words_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-memset-words-v1-abi.json'
INVALID=(1 << 64)-256
EXPORTS={f'native_linux_memset{bits}_v1':dict(parameters=[7,1,1,1],effects=12) for bits in (16,32,64)}

def function(bits):
    width=bits//8;log_width={2:1,4:2,8:3}[width]
    stores=''.join(f'''  shift{i}:u64 = const() {{"value":{i*8}}}
  part{i}:u64 = int.shr.checked(wvalue,shift{i})
  byte{i}:u8 = int.cast(part{i}) {{"mode":"wrap"}}
  delta{i}:u64 = const() {{"value":{i}}}
  position{i}:u64 = int.add.wrap(wbase,delta{i})
  at{i}:usize = int.cast(position{i}) {{"mode":"wrap"}}
  _ = buffer.store(wroot,at{i},byte{i})
''' for i in range(width))
    return f'''fn native_linux_memset{bits}_v1(root:mutbuf,offset:u64,value:u64,count:u64) -> (u64) effects(write,trap) entry(start)
block start(root:mutbuf,offset:u64,value:u64,count:u64)
  extent:usize = buffer.len(root)
  length:u64 = int.cast(extent) {{"mode":"wrap"}}
  maximum:u64 = const() {{"value":9223372036854775807}}
  shape_ok:bool = compare.le(length,maximum)
  offset_ok:bool = compare.le(offset,length)
  available:u64 = int.sub.wrap(length,offset)
  log_width:u64 = const() {{"value":{log_width}}}
  available_words:u64 = int.shr.checked(available,log_width)
  count_ok:bool = compare.le(count,available_words)
  geometry_ok:bool = bool.and(shape_ok,offset_ok)
  valid:bool = bool.and(geometry_ok,count_ok)
  branch valid loop(root,offset,value,count) invalid()
block loop(lroot:mutbuf,lbase:u64,lvalue:u64,lremaining:u64)
  zero:u64 = const() {{"value":0}}
  more:bool = compare.ne(lremaining,zero)
  branch more write(lroot,lbase,lvalue,lremaining) success()
block write(wroot:mutbuf,wbase:u64,wvalue:u64,wremaining:u64)
{stores}  width:u64 = const() {{"value":{width}}}
  one:u64 = const() {{"value":1}}
  next_base:u64 = int.add.wrap(wbase,width)
  next_remaining:u64 = int.sub.wrap(wremaining,one)
  jump loop(wroot,next_base,wvalue,next_remaining)
block success()
  result:u64 = const() {{"value":0}}
  ret(result)
block invalid()
  invalid_result:u64 = const() {{"value":{INVALID}}}
  ret(invalid_result)
end
'''

def source():
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+
            ''.join(function(bits) for bits in (16,32,64)))

def contract():
    return dict(schema='heptakernel.native-linux-memset-words-v1-abi.v1',
        source='src/linux_memset_words_v1.hepta',profile='hepta.hia.program.disjoint.v1',exports=EXPORTS,
        byte_order='little',maximum_root_bytes=(1 << 63)-1,
        parameter_order=['root:mutbuf','byte_offset:u64','value:u64','element_count:u64'],success_result=0,invalid_result=INVALID,
        count='complete u64 element count; compare to available bytes shifted before any write',
        value='low 16/32/64 bits, little endian',
        admission='extent <= INT64_MAX; offset <= extent; count <= (extent-offset) >> log2(width)',
        failure='return -256 and preserve the complete root',zero_count='no payload access after shape and offset admission',
        root_access='exclusive ordinary mutable borrowed byte view; byte-aligned offsets supported',
        linux_reference='tests/linux_reference/bitmap_replace_locked/lib/string.c',
        linux_reference_lock='compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json',
        linux_pointer_return='destination pointer represented by success status zero',
        c_oracle_alignment='exact typed C definitions compared on naturally aligned destinations',
        atomic_stores=False,concurrent_access=False,mmio_supported=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');args=p.parse_args()
    abi=json.dumps(contract(),sort_keys=True,indent=2)+'\n'
    if not args.check:SOURCE.write_text(source());CONTRACT.write_text(abi)
    if SOURCE.read_text()!=source() or CONTRACT.read_text()!=abi:raise ValueError('Word-fill source or ABI differs')
    print(json.dumps(dict(status='PASS',exports=len(EXPORTS))))

if __name__=='__main__':main()
