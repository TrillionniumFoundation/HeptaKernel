#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded LE64 HIA bitmap_weight_from implementation and its ABI."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_weight_from_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-bitmap-weight-from-v1-abi.json"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-bitmap-weight-from-v1-linux-source-lock.json"
EXPORT = "native_linux_bitmap_weight_from64_v1"
PINS = {
    "tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h":
        (31839, "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"),
    "tests/linux_reference/bitmap_replace_locked/lib/bitmap.c":
        (27989, "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"),
}
ABI = dict(
    schema="heptakernel.native-linux-bitmap-weight-from.v1",
    source="src/linux_bitmap_weight_from_v1.hepta",
    exports={EXPORT: dict(parameters=[6, 1, 1], effects=10)},
    linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    linux_header="tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h",
    linux_source_lock="compatibility/native-linux-bitmap-weight-from-v1-linux-source-lock.json",
    profile="LE64, unsigned long is 64 bits; dynamic unsigned-int start and end",
    scalar_normalization="Both raw u64 carriers independently normalize to unsigned low32",
    readonly_capture_max=4096, nonempty_end_max=32768,
    admission_order=["Capture cap", "Both low32 normalizations", "start >= end returns normalized end without loads",
                     "Nonempty end <= 32768", "Complete LE64 word extent through end", "Count [start,end)"],
    empty_interval_result="Normalized end, including values above 32768 through UINT32_MAX",
    success_result="For start < end, the number of set bits in [start,end)",
    refusal_u64=(-22) & ((1 << 64)-1),
    required_nonempty_extent="ceil(normalized end / 64) * 8 bytes",
    all_root_bytes_unchanged=True, hia_byte_alignment=1, original_c_word_alignment=8,
    source_padding_excluded_from_count=True, native_access_order_equivalence_claimed=False,
    default_runtime_integrated=False, full_linux_acceptance="HOLD",
)

TEXT = '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_bitmap_weight_from64_v1)
fn native_linux_bitmap_weight_from64_v1(bitmap:readbuf,raw_start:u64,raw_end:u64) -> (u64) effects(read,trap) entry(start)
block start(bitmap:readbuf,raw_start:u64,raw_end:u64)
  captured:usize = buffer.len(bitmap)
  captured64:u64 = int.cast(captured) {"mode":"wrap"}
  cap:u64 = const() {"value":4096}
  within_cap:bool = compare.le(captured64,cap)
  branch within_cap normalize(bitmap,raw_start,raw_end,captured64) refused()
block normalize(normal_map:readbuf,normal_raw_start:u64,normal_raw_end:u64,normal_length:u64)
  u32_mask:u64 = const() {"value":4294967295}
  first:u64 = bit.and(normal_raw_start,u32_mask)
  end:u64 = bit.and(normal_raw_end,u32_mask)
  empty:bool = compare.ge(first,end)
  branch empty finished(end) extent(normal_map,first,end,normal_length)
block extent(extent_map:readbuf,extent_start:u64,extent_end:u64,extent_length:u64)
  limit:u64 = const() {"value":32768}
  bounded:bool = compare.le(extent_end,limit)
  branch bounded complete_words(extent_map,extent_start,extent_end,extent_length) refused()
block complete_words(word_map:readbuf,word_start:u64,word_end:u64,word_length:u64)
  rounding:u64 = const() {"value":63}
  word_shift:u64 = const() {"value":6}
  byte_shift:u64 = const() {"value":3}
  rounded:u64 = int.add.wrap(word_end,rounding)
  words:u64 = int.shr.checked(rounded,word_shift)
  required:u64 = int.shl.checked(words,byte_shift)
  enough:bool = compare.le(required,word_length)
  zero:u64 = const() {"value":0}
  branch enough count_bit(word_map,word_start,word_end,zero) refused()
block count_bit(bit_map:readbuf,bit_index:u64,bit_end:u64,bit_sum:u64)
  index_shift:u64 = const() {"value":3}
  bit_mask:u64 = const() {"value":7}
  one:u64 = const() {"value":1}
  byte_index:u64 = int.shr.checked(bit_index,index_shift)
  byte_offset:usize = int.cast(byte_index) {"mode":"wrap"}
  byte:u8 = buffer.load(bit_map,byte_offset)
  wide:u64 = int.cast(byte) {"mode":"wrap"}
  shift:u64 = bit.and(bit_index,bit_mask)
  shifted:u64 = int.shr.checked(wide,shift)
  selected:u64 = bit.and(shifted,one)
  next_sum:u64 = int.add.wrap(bit_sum,selected)
  next_index:u64 = int.add.wrap(bit_index,one)
  more:bool = compare.lt(next_index,bit_end)
  branch more count_bit(bit_map,next_index,bit_end,next_sum) finished(next_sum)
block finished(value:u64)
  ret(value)
block refused()
  bad:u64 = const() {"value":18446744073709551594}
  ret(bad)
end
'''


def render():
    for path, (size, digest) in PINS.items():
        raw = (ROOT/path).read_bytes()
        assert len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, path
    return TEXT


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, REFERENCE_LOCK, *(ROOT/path for path in PINS)]


def check():
    assert SOURCE.read_text() == render()
    assert json.loads(CONTRACT.read_text()) == ABI
    return dict(status="SOURCE_PASS", hia_functions=1, exports=1, new_compilers=0,
                new_native_calls=0, default_runtime_integrated=False, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        SOURCE.write_text(render())
        CONTRACT.write_text(json.dumps(ABI, sort_keys=True, indent=2)+"\n")
    print(json.dumps(check(), sort_keys=True))
