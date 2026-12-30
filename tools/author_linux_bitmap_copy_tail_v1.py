#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose LE64 copy/clear-tail/extend from complete qualified HIA providers."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_bitmap_copy_tail_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-bitmap-copy-tail-v1-abi.json'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-bitmap-copy-tail-v1-linux-source-lock.json'
PARENTS={
 'src/linux_bitmap_bulk_v1.hepta':(15021,'2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6',
     'native_linux_bitmap_copy64_v1',2967,'eb5c24321abdf7608e06e7f89181fa39b61036ea7161f97690b16dd3e0388782'),
 'src/linux_bitmap_range_v1.hepta':(21511,'2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9',
     'native_linux_bitmap_clear64_v1',5400,'dce8ff07fb85ac53f21fda80e5656bd674cc59e4d0e4043f5ad02b4b21243089'),
}
PINS={
 'tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h':
     (31839,'394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f'),
}
EXPORTS={
 'native_linux_bitmap_copy_clear_tail64_v1':dict(parameters=[6,7,1],effects=14),
 'native_linux_bitmap_copy_and_extend64_v1':dict(parameters=[6,7,1,1],effects=14),
}
ABI=dict(schema='heptakernel.native-linux-bitmap-copy-tail.v1',source='src/linux_bitmap_copy_tail_v1.hepta',
 exports=EXPORTS,linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
 linux_source_lock='compatibility/native-linux-bitmap-copy-tail-v1-linux-source-lock.json',
 profile='LE64, unsigned long is 64 bits, dynamic unsigned-int count and size',
 complete_copied_functions={v[2]:dict(parent=k,bytes=v[3],sha256=v[4]) for k,v in PARENTS.items()},
 readonly_capture_max=4096,mutable_capture_max=4096,normalized_count_max=32768,normalized_size_max=32768,
 scalar_normalization='Each raw u64 count/size independently narrows to unsigned low32; clear_tail uses size=count',
 admission_order=['Destination cap','Source cap','Independent low32 count/size','Both normalized bounds',
                  'ceil(count/64) <= ceil(size/64)','Complete size-word destination extent','Complete count-word source extent'],
 count_may_exceed_size_in_same_word=True,
 required_source_extent='8 * ceil(count / 64)',required_destination_extent='8 * ceil(size / 64)',
 success='Copy the complete count-word prefix, preserve source bits below count, clear [count,64*ceil(size/64)); return 0',
 original_c_return='Both original helpers return void; record the actual absent scalar return',
 refusal_u64=(-22)&((1<<64)-1),all_refusals_precede_any_store=True,
 source_unchanged=True,destination_tail_outside_required_extent_unchanged=True,
 source_and_destination_disjoint=True,hia_byte_alignment=1,original_c_word_alignment=8,
 native_access_order_equivalence_claimed=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')

WRAPPERS='''fn native_linux_bitmap_copy_clear_tail64_v1(captured:readbuf,destination:mutbuf,raw_count:u64) -> (u64) effects(read,write,trap) entry(start)
block start(captured:readbuf,destination:mutbuf,raw_count:u64)
  result:u64 = call(captured,destination,raw_count,raw_count) {"function":"bitmap_copy_tail_commit_v1"}
  ret(result)
end
fn native_linux_bitmap_copy_and_extend64_v1(captured:readbuf,destination:mutbuf,raw_count:u64,raw_size:u64) -> (u64) effects(read,write,trap) entry(start)
block start(captured:readbuf,destination:mutbuf,raw_count:u64,raw_size:u64)
  result:u64 = call(captured,destination,raw_count,raw_size) {"function":"bitmap_copy_tail_commit_v1"}
  ret(result)
end
'''

COORDINATOR='''fn bitmap_copy_tail_commit_v1(captured:readbuf,destination:mutbuf,raw_count:u64,raw_size:u64) -> (u64) effects(read,write,trap) entry(start)
block start(captured:readbuf,destination:mutbuf,raw_count:u64,raw_size:u64)
  destination_length:usize = buffer.len(destination)
  destination_length64:u64 = int.cast(destination_length) {"mode":"wrap"}
  destination_limit:u64 = const() {"value":4096}
  destination_ok:bool = compare.le(destination_length64,destination_limit)
  branch destination_ok source_cap(captured,destination,raw_count,raw_size) refused()
block source_cap(cap_source:readbuf,cap_destination:mutbuf,cap_count:u64,cap_size:u64)
  source_length:usize = buffer.len(cap_source)
  source_length64:u64 = int.cast(source_length) {"mode":"wrap"}
  source_limit:u64 = const() {"value":4096}
  source_ok:bool = compare.le(source_length64,source_limit)
  branch source_ok normalize(cap_source,cap_destination,cap_count,cap_size) refused()
block normalize(normal_source:readbuf,normal_destination:mutbuf,normal_raw_count:u64,normal_raw_size:u64)
  u32_mask:u64 = const() {"value":4294967295}
  normalized_count:u64 = bit.and(normal_raw_count,u32_mask)
  normalized_size:u64 = bit.and(normal_raw_size,u32_mask)
  count_limit:u64 = const() {"value":32768}
  count_ok:bool = compare.le(normalized_count,count_limit)
  branch count_ok size_bound(normal_source,normal_destination,normalized_count,normalized_size) refused()
block size_bound(bound_source:readbuf,bound_destination:mutbuf,bound_count:u64,bound_size:u64)
  size_limit:u64 = const() {"value":32768}
  size_ok:bool = compare.le(bound_size,size_limit)
  branch size_ok words(bound_source,bound_destination,bound_count,bound_size) refused()
block words(word_source:readbuf,word_destination:mutbuf,word_count:u64,word_size:u64)
  rounding:u64 = const() {"value":63}
  word_shift:u64 = const() {"value":6}
  byte_shift:u64 = const() {"value":3}
  rounded_count:u64 = int.add.wrap(word_count,rounding)
  rounded_size:u64 = int.add.wrap(word_size,rounding)
  copy_words:u64 = int.shr.checked(rounded_count,word_shift)
  size_words:u64 = int.shr.checked(rounded_size,word_shift)
  copy_bytes:u64 = int.shl.checked(copy_words,byte_shift)
  size_bytes:u64 = int.shl.checked(size_words,byte_shift)
  extent_order:bool = compare.le(copy_bytes,size_bytes)
  branch extent_order destination_extent(word_source,word_destination,word_count,word_size,copy_bytes,size_bytes) refused()
block destination_extent(dest_source:readbuf,dest_destination:mutbuf,dest_count:u64,dest_size:u64,dest_copy_bytes:u64,dest_size_bytes:u64)
  dest_length:usize = buffer.len(dest_destination)
  dest_length64:u64 = int.cast(dest_length) {"mode":"wrap"}
  dest_extent_ok:bool = compare.le(dest_size_bytes,dest_length64)
  branch dest_extent_ok source_extent(dest_source,dest_destination,dest_count,dest_size,dest_copy_bytes,dest_size_bytes) refused()
block source_extent(ext_source:readbuf,ext_destination:mutbuf,ext_count:u64,ext_size:u64,ext_copy_bytes:u64,ext_size_bytes:u64)
  ext_length:usize = buffer.len(ext_source)
  ext_length64:u64 = int.cast(ext_length) {"mode":"wrap"}
  source_extent_ok:bool = compare.le(ext_copy_bytes,ext_length64)
  branch source_extent_ok copy(ext_source,ext_destination,ext_count,ext_size,ext_size_bytes) refused()
block copy(copy_source:readbuf,copy_destination:mutbuf,copy_count:u64,copy_size:u64,copy_extent:u64)
  copy_result:u64 = call(copy_source,copy_destination,copy_count) {"function":"native_linux_bitmap_copy64_v1"}
  success:u64 = const() {"value":0}
  copied:bool = compare.eq(copy_result,success)
  branch copied clear_tail(copy_destination,copy_count,copy_size,copy_extent) finished(copy_result)
block clear_tail(clear_destination:mutbuf,clear_start:u64,clear_size:u64,clear_extent:u64)
  to_bits:u64 = const() {"value":3}
  clear_end:u64 = int.shl.checked(clear_extent,to_bits)
  clear_count:u64 = int.sub.wrap(clear_end,clear_start)
  clear_result:u64 = call(clear_destination,clear_start,clear_count) {"function":"native_linux_bitmap_clear64_v1"}
  ret(clear_result)
block finished(value:u64)
  ret(value)
block refused()
  bad:u64 = const() {"value":18446744073709551594}
  ret(bad)
end
'''


def retained_functions():
    result=[]
    for path,(size,digest,name,function_size,function_digest) in PARENTS.items():
        raw=(ROOT/path).read_bytes()
        assert len(raw)==size and hashlib.sha256(raw).hexdigest()==digest, path
        source=raw.decode(); marker='fn '+name+'('
        assert source.count(marker)==1
        start=source.index(marker); end=source.index('\nend\n',start)+5
        body=source[start:end]
        assert len(body.encode())==function_size and hashlib.sha256(body.encode()).hexdigest()==function_digest, name
        result.append(body)
    return result


def render():
    for name,(size,digest) in PINS.items():
        raw=(ROOT/name).read_bytes()
        assert len(raw)==size and hashlib.sha256(raw).hexdigest()==digest, name
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+
            ','.join(EXPORTS)+')\n'+WRAPPERS+COORDINATOR+''.join(retained_functions()))


def source_paths():
    return [Path(__file__).resolve(),SOURCE,CONTRACT,REFERENCE_LOCK,
            *(ROOT/name for name in PARENTS),*(ROOT/name for name in PINS)]


def check():
    assert SOURCE.read_text()==render(), 'Copy/tail wrappers or complete providers changed'
    assert json.loads(CONTRACT.read_text())==ABI, 'Copy/tail ABI changed'
    return dict(status='SOURCE_PASS',hia_functions=5,exports=2,retained_complete_providers=2,
                new_compilers=0,new_native_calls=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    if args.write:
        SOURCE.write_text(render()); CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+'\n')
    print(json.dumps(check(),sort_keys=True))
