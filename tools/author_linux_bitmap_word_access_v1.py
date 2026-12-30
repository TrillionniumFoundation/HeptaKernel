#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded LE64 bitmap word access in ordinary typed HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_word_access_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-bitmap-word-access-v1-abi.json"
HEADER = "tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h"
LOCK = "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
PINS = {
    HEADER: (31839, "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"),
    LOCK: (14542, "8e9f4a795f82dec3bfdaef5f789522cebbd0426b915d2bb716823f8e3e30cc17"),
}
EXPORTS = {
    "native_linux_bitmap_read64_v1": {"parameters": [6, 7, 1, 1], "effects": 14},
    "native_linux_bitmap_write64_v1": {"parameters": [7, 1, 1, 1], "effects": 14},
    "native_linux_bitmap_get_value8_64_v1": {"parameters": [6, 7, 1], "effects": 14},
    "native_linux_bitmap_set_value8_64_v1": {"parameters": [7, 1, 1], "effects": 14},
}
ABI = dict(
    schema="heptakernel.native-linux-bitmap-word-access.v1",
    source="src/linux_bitmap_word_access_v1.hepta", exports=EXPORTS,
    linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d", linux_source=HEADER,
    linux_source_lock=LOCK, profile="LE64, unsigned long and size_t are 64 bits",
    carrier_bits=64, extent_max=(1 << 63)-1,
    success_u64=0, refusal_u64=(1 << 64)-22,
    result="Read/get8 publish the full u64 value into the first eight little-endian output bytes; return is admission status.",
    read_result_minimum_bytes=8, read_result_tail_unchanged=True,
    required_map_extent="Complete original one or two unsigned-long words, including bytes outside the selected bits.",
    read_invalid_width_scope="The generic API documents invalid widths as undefined; only the exact selected implementation zero result is retained.",
    no_access_widths="After metadata admission, nbits=0 or nbits>64 returns original implementation value zero or performs no write; bitmap is not accessed.",
    refusal_all_bytes_unchanged=True, map_result_roots_disjoint=True,
    hia_byte_alignment=1, original_c_word_alignment=8,
    native_access_order_equivalence_claimed=False,
    default_runtime_integrated=False, full_linux_acceptance="HOLD",
)

READ = '''fn native_linux_bitmap_read64_v1(bitmap:readbuf,result:mutbuf,bit_start:u64,nbits:u64) -> (u64) effects(read,write,trap) entry(start)
block start(bitmap:readbuf,result:mutbuf,bit_start:u64,nbits:u64)
  map_extent:usize = buffer.len(bitmap)
  result_extent:usize = buffer.len(result)
  map_length:u64 = int.cast(map_extent) {"mode":"wrap"}
  result_length:u64 = int.cast(result_extent) {"mode":"wrap"}
  maximum:u64 = const() {"value":9223372036854775807}
  result_required:u64 = const() {"value":8}
  map_canonical:bool = compare.le(map_length,maximum)
  result_canonical:bool = compare.le(result_length,maximum)
  result_fits:bool = compare.ge(result_length,result_required)
  metadata_ok:bool = bool.and(map_canonical,result_canonical)
  admitted:bool = bool.and(metadata_ok,result_fits)
  branch admitted width(bitmap,result,bit_start,nbits,map_length) invalid()
block width(width_map:readbuf,width_result:mutbuf,width_start:u64,width_count:u64,width_length:u64)
  zero:u64 = const() {"value":0}
  width_word_bits:u64 = const() {"value":64}
  nonempty:bool = compare.ne(width_count,zero)
  within_word:bool = compare.le(width_count,width_word_bits)
  valid_width:bool = bool.and(nonempty,within_word)
  branch valid_width extent(width_map,width_result,width_start,width_count,width_length) emit(width_result,zero,zero)
block extent(extent_map:readbuf,extent_result:mutbuf,extent_start:u64,extent_count:u64,extent_length:u64)
  word_shift:u64 = const() {"value":6}
  extent_byte_shift:u64 = const() {"value":3}
  word_mask:u64 = const() {"value":63}
  word_bits:u64 = const() {"value":64}
  word_index:u64 = int.shr.checked(extent_start,word_shift)
  words_available:u64 = int.shr.checked(extent_length,extent_byte_shift)
  word_offset:u64 = bit.and(extent_start,word_mask)
  word_space:u64 = int.sub.wrap(word_bits,word_offset)
  crosses_word:bool = compare.gt(extent_count,word_space)
  no_extra:u64 = const() {"value":0}
  one_extra:u64 = const() {"value":1}
  extra_words:u64 = select(crosses_word,one_extra,no_extra)
  last_word:u64 = int.add.wrap(word_index,extra_words)
  complete_words:bool = compare.lt(last_word,words_available)
  branch complete_words initialize(extent_map,extent_result,extent_start,extent_count) invalid()
block initialize(initial_map:readbuf,initial_result:mutbuf,initial_start:u64,initial_count:u64)
  initial_byte_shift:u64 = const() {"value":3}
  initial_byte_mask:u64 = const() {"value":7}
  base_byte:u64 = int.shr.checked(initial_start,initial_byte_shift)
  base_bit:u64 = bit.and(initial_start,initial_byte_mask)
  first:u64 = const() {"value":0}
  jump read_bit(initial_map,initial_result,base_byte,base_bit,initial_count,first,first)
block read_bit(read_map:readbuf,read_result:mutbuf,read_base:u64,read_offset:u64,read_count:u64,read_index:u64,read_value:u64)
  read_byte_shift:u64 = const() {"value":3}
  read_byte_mask:u64 = const() {"value":7}
  one:u64 = const() {"value":1}
  relative_bit:u64 = int.add.wrap(read_offset,read_index)
  relative_byte:u64 = int.shr.checked(relative_bit,read_byte_shift)
  byte_index:u64 = int.add.wrap(read_base,relative_byte)
  byte_offset:usize = int.cast(byte_index) {"mode":"wrap"}
  byte_value:u8 = buffer.load(read_map,byte_offset)
  widened_byte:u64 = int.cast(byte_value) {"mode":"wrap"}
  bit_shift:u64 = bit.and(relative_bit,read_byte_mask)
  shifted_byte:u64 = int.shr.checked(widened_byte,bit_shift)
  selected_bit:u64 = bit.and(shifted_byte,one)
  placed_bit:u64 = int.shl.checked(selected_bit,read_index)
  combined:u64 = bit.or(read_value,placed_bit)
  next_bit:u64 = int.add.wrap(read_index,one)
  more:bool = compare.lt(next_bit,read_count)
  first_output:u64 = const() {"value":0}
  branch more read_bit(read_map,read_result,read_base,read_offset,read_count,next_bit,combined) emit(read_result,combined,first_output)
block emit(emit_result:mutbuf,emit_value:u64,emit_index:u64)
  bits_per_byte:u64 = const() {"value":8}
  emit_one:u64 = const() {"value":1}
  shift:u64 = int.mul.wrap(emit_index,bits_per_byte)
  shifted:u64 = int.shr.checked(emit_value,shift)
  output_byte:u8 = int.cast(shifted) {"mode":"wrap"}
  output_at:usize = int.cast(emit_index) {"mode":"wrap"}
  _ = buffer.store(emit_result,output_at,output_byte)
  next_output:u64 = int.add.wrap(emit_index,emit_one)
  more_output:bool = compare.lt(next_output,bits_per_byte)
  branch more_output emit(emit_result,emit_value,next_output) success()
block success()
  success_code:u64 = const() {"value":0}
  ret(success_code)
block invalid()
  invalid_code:u64 = const() {"value":18446744073709551594}
  ret(invalid_code)
end
'''

WRITE = '''fn native_linux_bitmap_write64_v1(bitmap:mutbuf,value:u64,bit_start:u64,nbits:u64) -> (u64) effects(read,write,trap) entry(start)
block start(bitmap:mutbuf,value:u64,bit_start:u64,nbits:u64)
  map_extent:usize = buffer.len(bitmap)
  map_length:u64 = int.cast(map_extent) {"mode":"wrap"}
  maximum:u64 = const() {"value":9223372036854775807}
  map_canonical:bool = compare.le(map_length,maximum)
  branch map_canonical width(bitmap,value,bit_start,nbits,map_length) invalid()
block width(width_map:mutbuf,width_value:u64,width_start:u64,width_count:u64,width_length:u64)
  zero:u64 = const() {"value":0}
  width_word_bits:u64 = const() {"value":64}
  nonempty:bool = compare.ne(width_count,zero)
  within_word:bool = compare.le(width_count,width_word_bits)
  valid_width:bool = bool.and(nonempty,within_word)
  branch valid_width extent(width_map,width_value,width_start,width_count,width_length) success()
block extent(extent_map:mutbuf,extent_value:u64,extent_start:u64,extent_count:u64,extent_length:u64)
  word_shift:u64 = const() {"value":6}
  extent_byte_shift:u64 = const() {"value":3}
  word_mask:u64 = const() {"value":63}
  word_bits:u64 = const() {"value":64}
  word_index:u64 = int.shr.checked(extent_start,word_shift)
  words_available:u64 = int.shr.checked(extent_length,extent_byte_shift)
  word_offset:u64 = bit.and(extent_start,word_mask)
  word_space:u64 = int.sub.wrap(word_bits,word_offset)
  crosses_word:bool = compare.gt(extent_count,word_space)
  no_extra:u64 = const() {"value":0}
  one_extra:u64 = const() {"value":1}
  extra_words:u64 = select(crosses_word,one_extra,no_extra)
  last_word:u64 = int.add.wrap(word_index,extra_words)
  complete_words:bool = compare.lt(last_word,words_available)
  branch complete_words initialize(extent_map,extent_value,extent_start,extent_count) invalid()
block initialize(initial_map:mutbuf,initial_value:u64,initial_start:u64,initial_count:u64)
  initial_byte_shift:u64 = const() {"value":3}
  initial_byte_mask:u64 = const() {"value":7}
  base_byte:u64 = int.shr.checked(initial_start,initial_byte_shift)
  base_bit:u64 = bit.and(initial_start,initial_byte_mask)
  first:u64 = const() {"value":0}
  jump write_bit(initial_map,initial_value,base_byte,base_bit,initial_count,first)
block write_bit(write_map:mutbuf,write_value:u64,write_base:u64,write_offset:u64,write_count:u64,write_index:u64)
  write_byte_shift:u64 = const() {"value":3}
  write_byte_mask:u64 = const() {"value":7}
  one:u64 = const() {"value":1}
  relative_bit:u64 = int.add.wrap(write_offset,write_index)
  relative_byte:u64 = int.shr.checked(relative_bit,write_byte_shift)
  byte_index:u64 = int.add.wrap(write_base,relative_byte)
  byte_offset:usize = int.cast(byte_index) {"mode":"wrap"}
  old_byte:u8 = buffer.load(write_map,byte_offset)
  old_value:u64 = int.cast(old_byte) {"mode":"wrap"}
  bit_shift:u64 = bit.and(relative_bit,write_byte_mask)
  bit_mask:u64 = int.shl.checked(one,bit_shift)
  inverse_mask:u64 = bit.not(bit_mask)
  kept_value:u64 = bit.and(old_value,inverse_mask)
  shifted_value:u64 = int.shr.checked(write_value,write_index)
  selected_bit:u64 = bit.and(shifted_value,one)
  placed_bit:u64 = int.shl.checked(selected_bit,bit_shift)
  combined:u64 = bit.or(kept_value,placed_bit)
  new_byte:u8 = int.cast(combined) {"mode":"wrap"}
  _ = buffer.store(write_map,byte_offset,new_byte)
  next_bit:u64 = int.add.wrap(write_index,one)
  more:bool = compare.lt(next_bit,write_count)
  branch more write_bit(write_map,write_value,write_base,write_offset,write_count,next_bit) success()
block success()
  success_code:u64 = const() {"value":0}
  ret(success_code)
block invalid()
  invalid_code:u64 = const() {"value":18446744073709551594}
  ret(invalid_code)
end
'''

WRAPPERS = '''fn native_linux_bitmap_get_value8_64_v1(bitmap:readbuf,result:mutbuf,bit_start:u64) -> (u64) effects(read,write,trap) entry(start)
block start(bitmap:readbuf,result:mutbuf,bit_start:u64)
  width:u64 = const() {"value":8}
  status:u64 = call(bitmap,result,bit_start,width) {"function":"native_linux_bitmap_read64_v1"}
  ret(status)
end
fn native_linux_bitmap_set_value8_64_v1(bitmap:mutbuf,value:u64,bit_start:u64) -> (u64) effects(read,write,trap) entry(start)
block start(bitmap:mutbuf,value:u64,bit_start:u64)
  width:u64 = const() {"value":8}
  status:u64 = call(bitmap,value,bit_start,width) {"function":"native_linux_bitmap_write64_v1"}
  ret(status)
end
'''


def render():
    for name, (size, checksum) in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert len(raw) == size and hashlib.sha256(raw).hexdigest() == checksum, name
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" +
            ",".join(EXPORTS) + ")\n" + READ + WRITE + WRAPPERS)


def check():
    assert SOURCE.read_text() == render(), "typed bitmap source changed"
    assert json.loads(CONTRACT.read_text()) == ABI, "bitmap ABI changed"
    return dict(status="SOURCE_PASS", exports=4, full_linux_acceptance="HOLD",
                default_runtime_integrated=False, new_compilers=0, new_native_calls=0)


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, *(ROOT / name for name in PINS)]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        SOURCE.write_text(render())
        CONTRACT.write_text(json.dumps(ABI, indent=2, sort_keys=True) + "\n")
    print(json.dumps(check(), sort_keys=True))
