#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose weighted LE64 bitmap OR/XOR with complete retained HIA providers."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_weighted_binary_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-bitmap-weighted-binary-v1-abi.json"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-bitmap-weighted-binary-v1-linux-source-lock.json"
PARENT = ROOT / "src/linux_bitmap_binary_v1.hepta"
PARENT_SHA = "130aa0048abd2aa161d24998441feb54f35ef612a1506480789cccc5f2d8a957"
FUNCTIONS = {
    "native_linux_bitmap_or64_v1": (3965, "1cf6a978925350064c8d090766be42a8eb554d7316652a177f07881d475bc980"),
    "native_linux_bitmap_xor64_v1": (4066, "e18f098e0ef5883fc9be40a665cd0b295ee24dfb9d0a1529d3ff36194fc015b9"),
}
PINS = {
    "tests/linux_reference/bitmap_replace_locked/lib/bitmap.c":
        (27989, "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"),
    "tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h":
        (31839, "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"),
    "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json":
        (14542, "8e9f4a795f82dec3bfdaef5f789522cebbd0426b915d2bb716823f8e3e30cc17"),
}
EXPORTS = {f"native_linux_bitmap_weighted_{op}64_v1": {"parameters": [6, 1, 1, 7], "effects": 14}
           for op in ("or", "xor")}
ABI = dict(
    schema="heptakernel.native-linux-bitmap-weighted-binary.v1",
    source="src/linux_bitmap_weighted_binary_v1.hepta", exports=EXPORTS,
    linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    linux_source="tests/linux_reference/bitmap_replace_locked/lib/bitmap.c",
    linux_header="tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h",
    linux_source_lock="compatibility/native-linux-bitmap-weighted-binary-v1-linux-source-lock.json",
    profile="LE64, unsigned long is 64 bits; dynamic unsigned-int nbits",
    parent_source="src/linux_bitmap_binary_v1.hepta", parent_sha256=PARENT_SHA,
    complete_copied_functions={name: {"bytes": size, "sha256": digest} for name, (size, digest) in FUNCTIONS.items()},
    count_normalization="raw nbits modulo 2^32", right_offset_bits=64,
    paired_readonly_capture_max=8192, mutable_output_max=4096, normalized_nbits_max=32768,
    success_result="Number of set bits in [0, normalized nbits), from 0 through 32768",
    refusal_u64=(1 << 64)-22, refusal_preserves_all_roots=True,
    required_extent="ceil(normalized nbits / 64) * 8 bytes for both source slices and destination",
    copied_provider_admission="Destination cap, pair cap, low32 zero count, bit limit, complete destination/left/right extents; all precede the first store",
    zero_count="After both capture caps, succeeds without access and ignores full-width right offset",
    stored_padding="OR/XOR writes the complete last word, including source-derived padding bits; only the returned count masks padding",
    destination_tail_unchanged=True, source_slices_may_overlap=True,
    destination_disjoint_from_readonly_root=True, hia_byte_alignment=1,
    original_c_word_alignment=8,
    original_c_projection="The direct C comparison preserves the readonly slice aliases and requires right offset <= pair extent and divisible by 8; other HIA-valid cases are explicitly C-skipped.",
    native_access_order_equivalence_claimed=False,
    default_runtime_integrated=False, full_linux_acceptance="HOLD",
)

COUNTER = '''fn bitmap_weighted_count_after_write_v1(destination:mutbuf,count:u64) -> (u64) effects(read,trap) entry(start)
block start(destination:mutbuf,count:u64)
  zero:u64 = const() {"value":0}
  nonempty:bool = compare.gt(count,zero)
  branch nonempty initialize(destination,count) finished(zero)
block initialize(initial_map:mutbuf,initial_count:u64)
  first:u64 = const() {"value":0}
  jump count_bit(initial_map,initial_count,first,first)
block count_bit(bit_map:mutbuf,bit_count:u64,bit_index:u64,bit_sum:u64)
  byte_shift:u64 = const() {"value":3}
  bit_mask:u64 = const() {"value":7}
  one:u64 = const() {"value":1}
  byte_index:u64 = int.shr.checked(bit_index,byte_shift)
  byte_offset:usize = int.cast(byte_index) {"mode":"wrap"}
  captured:u8 = buffer.load(bit_map,byte_offset)
  widened:u64 = int.cast(captured) {"mode":"wrap"}
  shift:u64 = bit.and(bit_index,bit_mask)
  shifted:u64 = int.shr.checked(widened,shift)
  selected:u64 = bit.and(shifted,one)
  next_sum:u64 = int.add.wrap(bit_sum,selected)
  next_index:u64 = int.add.wrap(bit_index,one)
  more:bool = compare.lt(next_index,bit_count)
  branch more count_bit(bit_map,bit_count,next_index,next_sum) finished(next_sum)
block finished(total:u64)
  ret(total)
end
'''


def wrapper(operation):
    return f'''fn native_linux_bitmap_weighted_{operation}64_v1(pair:readbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(pair:readbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf)
  status:u64 = call(pair,raw_nbits,raw_right_offset,destination) {{"function":"native_linux_bitmap_{operation}64_v1"}}
  success:u64 = const() {{"value":0}}
  admitted:bool = compare.eq(status,success)
  branch admitted count(destination,raw_nbits) refused(status)
block count(count_map:mutbuf,count_raw:u64)
  u32_mask:u64 = const() {{"value":4294967295}}
  normalized_bits:u64 = bit.and(count_raw,u32_mask)
  weight:u64 = call(count_map,normalized_bits) {{"function":"bitmap_weighted_count_after_write_v1"}}
  ret(weight)
block refused(refused_status:u64)
  ret(refused_status)
end
'''


def retained_functions():
    raw = PARENT.read_bytes()
    assert len(raw) == 42815 and hashlib.sha256(raw).hexdigest() == PARENT_SHA
    text = raw.decode()
    result = []
    for name, (size, digest) in FUNCTIONS.items():
        marker = "fn " + name + "("
        assert text.count(marker) == 1
        start = text.index(marker); end = text.index("\nend\n", start)+5
        body = text[start:end]
        assert len(body.encode()) == size and hashlib.sha256(body.encode()).hexdigest() == digest
        result.append(body)
    return result


def render():
    for name, (size, digest) in PINS.items():
        raw = (ROOT/name).read_bytes()
        assert len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, name
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+
            ",".join(EXPORTS)+")\n"+"".join(wrapper(op) for op in ("or", "xor"))+
            COUNTER+"".join(retained_functions()))


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, REFERENCE_LOCK, PARENT, *(ROOT/name for name in PINS)]


def check():
    assert SOURCE.read_text() == render(), "Weighted wrappers or complete providers changed"
    assert json.loads(CONTRACT.read_text()) == ABI, "Weighted bitmap contract changed"
    return dict(status="SOURCE_PASS", hia_functions=5, exports=2, retained_complete_providers=2,
                new_compilers=0, new_native_calls=0, default_runtime_integrated=False,
                full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        SOURCE.write_text(render()); CONTRACT.write_text(json.dumps(ABI, sort_keys=True, indent=2)+"\n")
    print(json.dumps(check(), sort_keys=True))
