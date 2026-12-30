#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded LE64 bitmap_parse with retained HIA decoding and clearing."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_parse_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-bitmap-parse-v1-abi.json"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-bitmap-parse-v1-linux-source-lock.json"
PARENTS = {
    "src/linux_hex_v1.hepta": {
        "bytes": 9942,
        "sha256": "f95c55c647ed08bfd3951e4acf60807172fa6f35e6203e352c07a1b47ea88c62",
        "function": "native_linux_hex_to_bin_v1", "function_bytes": 1022,
        "function_sha256": "2cbe01dcd5486731e03ce4073eae5e7a25de7fb7124f63933aff3e085a2f0401",
    },
    "src/linux_bitmap_range_v1.hepta": {
        "bytes": 21511,
        "sha256": "2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9",
        "function": "native_linux_bitmap_clear64_v1", "function_bytes": 5400,
        "function_sha256": "dce8ff07fb85ac53f21fda80e5656bd674cc59e4d0e4043f5ad02b4b21243089",
    },
}
PINS = {
    "tests/linux_reference/string_token_v1_locked/lib/bitmap-str.c":
        (13789, "ed21695664478be6a386bfd0e20ed2986d93fd01ab287553eb0d2c7a2d8c492b"),
    "compatibility/native-linux-string-token-v1-linux-source-lock.json":
        (5221, "e333be0f41bf4fc676ed300da0f1b5f337f9acaa64ac8e538a4034ec88981e31"),
}
ABI = dict(
    schema="heptakernel.native-linux-bitmap-parse.v1", source="src/linux_bitmap_parse_v1.hepta",
    exports={"native_linux_bitmap_parse64_v1": {"parameters": [6, 7, 1, 1], "effects": 14}},
    linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    linux_source="tests/linux_reference/string_token_v1_locked/lib/bitmap-str.c",
    linux_source_lock="compatibility/native-linux-bitmap-parse-v1-linux-source-lock.json",
    profile="LE64; Linux unsigned int and int are 32 bits; unsigned long is 64 bits",
    raw_carrier_bits=64, normalization="buflen and nmaskbits use their low 32 bits",
    nmaskbits_min=0, nmaskbits_max=32768, bitmap_extent_max=4096, text_extent_max=(1 << 63)-1,
    required_bitmap_extent="ceil(normalized nmaskbits / 64) * 8 bytes, admitted before any access",
    bounded_source_admission="The first normalized buflen bytes or an earlier NUL/newline must lie in the text view before any bitmap write.",
    result_u64={"success": 0, "invalid": (1 << 64)-22, "overflow": (1 << 64)-75},
    metadata_refusal_preserves_all_roots=True,
    parse_error_preservation="Original parse errors retain all lower u32 chunks already written; high-bit overflow is checked after writing the final chunk.",
    accepted_separators=[9, 10, 11, 12, 13, 32, 44, 160],
    newline_rule="The forward source scan terminates at the first newline before reverse parsing.",
    ninth_byte_rule="After exactly eight hex digits, a preceding nonseparator hex byte overflows; a preceding nonhex byte is consumed and ignored.",
    tail_clear_rule="Successful short input clears only [32 * parsed_chunks, nmaskbits), preserving higher padding bits.",
    input_output_roots_disjoint=True, hia_byte_alignment=1, original_c_word_alignment=8,
    original_c_prefix_required=True, retained_hia_functions=PARENTS,
    native_access_order_equivalence_claimed=False, default_runtime_integrated=False,
    full_linux_acceptance="HOLD",
)

PARSER = '''fn native_linux_bitmap_parse64_v1(text:readbuf,bitmap:mutbuf,raw_buflen:u64,raw_nmaskbits:u64) -> (u64) effects(read,write,trap) entry(start)
block start(text:readbuf,bitmap:mutbuf,raw_buflen:u64,raw_nmaskbits:u64)
  text_extent:usize = buffer.len(text)
  map_extent:usize = buffer.len(bitmap)
  text_length:u64 = int.cast(text_extent) {"mode":"wrap"}
  map_length:u64 = int.cast(map_extent) {"mode":"wrap"}
  text_maximum:u64 = const() {"value":9223372036854775807}
  map_maximum:u64 = const() {"value":4096}
  text_canonical:bool = compare.le(text_length,text_maximum)
  map_bounded:bool = compare.le(map_length,map_maximum)
  metadata_ok:bool = bool.and(text_canonical,map_bounded)
  branch metadata_ok normalize(text,bitmap,raw_buflen,raw_nmaskbits,text_length,map_length) invalid()
block normalize(normal_text:readbuf,normal_map:mutbuf,normal_raw_length:u64,normal_raw_bits:u64,normal_text_length:u64,normal_map_length:u64)
  u32_mask:u64 = const() {"value":4294967295}
  normalized_length:u64 = bit.and(normal_raw_length,u32_mask)
  normalized_bits:u64 = bit.and(normal_raw_bits,u32_mask)
  maximum_bits:u64 = const() {"value":32768}
  bits_bounded:bool = compare.le(normalized_bits,maximum_bits)
  branch bits_bounded extent(normal_text,normal_map,normalized_length,normalized_bits,normal_text_length,normal_map_length) invalid()
block extent(extent_text:readbuf,extent_map:mutbuf,extent_count:u64,extent_bits:u64,extent_text_length:u64,extent_map_length:u64)
  word_padding:u64 = const() {"value":63}
  word_shift:u64 = const() {"value":6}
  word_bytes:u64 = const() {"value":8}
  padded_bits:u64 = int.add.wrap(extent_bits,word_padding)
  required_words:u64 = int.shr.checked(padded_bits,word_shift)
  required_bytes:u64 = int.mul.wrap(required_words,word_bytes)
  complete_map:bool = compare.le(required_bytes,extent_map_length)
  first_scan:u64 = const() {"value":0}
  branch complete_map scan(extent_text,extent_map,extent_count,extent_bits,extent_text_length,first_scan) invalid()
block scan(scan_text:readbuf,scan_map:mutbuf,scan_count:u64,scan_bits:u64,scan_length:u64,scan_index:u64)
  scan_more:bool = compare.lt(scan_index,scan_count)
  branch scan_more scan_bound(scan_text,scan_map,scan_count,scan_bits,scan_length,scan_index) begin(scan_text,scan_map,scan_bits,scan_index)
block scan_bound(bound_text:readbuf,bound_map:mutbuf,bound_count:u64,bound_bits:u64,bound_length:u64,bound_index:u64)
  scan_captured:bool = compare.lt(bound_index,bound_length)
  branch scan_captured scan_byte(bound_text,bound_map,bound_count,bound_bits,bound_length,bound_index) invalid()
block scan_byte(byte_text:readbuf,byte_map:mutbuf,byte_count:u64,byte_bits:u64,byte_length:u64,byte_index:u64)
  scan_offset:usize = int.cast(byte_index) {"mode":"wrap"}
  scanned_byte:u8 = buffer.load(byte_text,scan_offset)
  nul_byte:u8 = const() {"value":0}
  newline_byte:u8 = const() {"value":10}
  is_nul:bool = compare.eq(scanned_byte,nul_byte)
  is_newline:bool = compare.eq(scanned_byte,newline_byte)
  terminal:bool = bool.or(is_nul,is_newline)
  scan_one:u64 = const() {"value":1}
  scan_next:u64 = int.add.wrap(byte_index,scan_one)
  branch terminal begin(byte_text,byte_map,byte_bits,byte_index) scan(byte_text,byte_map,byte_count,byte_bits,byte_length,scan_next)
block begin(begin_text:readbuf,begin_map:mutbuf,begin_bits:u64,begin_end:u64)
  chunk_padding:u64 = const() {"value":31}
  chunk_shift:u64 = const() {"value":5}
  chunk_padded:u64 = int.add.wrap(begin_bits,chunk_padding)
  chunk_limit:u64 = int.shr.checked(chunk_padded,chunk_shift)
  first_chunk:u64 = const() {"value":0}
  jump skip(begin_text,begin_map,begin_end,begin_bits,first_chunk,chunk_limit,first_chunk)
block skip(skip_text:readbuf,skip_map:mutbuf,skip_end:u64,skip_bits:u64,skip_chunk:u64,skip_limit:u64,skip_last:u64)
  skip_zero:u64 = const() {"value":0}
  has_text:bool = compare.gt(skip_end,skip_zero)
  branch has_text skip_byte(skip_text,skip_map,skip_end,skip_bits,skip_chunk,skip_limit,skip_last) finish(skip_map,skip_bits,skip_chunk,skip_last)
block skip_byte(space_text:readbuf,space_map:mutbuf,space_end:u64,space_bits:u64,space_chunk:u64,space_limit:u64,space_last:u64)
  skip_one:u64 = const() {"value":1}
  skipped_index:u64 = int.sub.wrap(space_end,skip_one)
  skipped_offset:usize = int.cast(skipped_index) {"mode":"wrap"}
  skipped_byte:u8 = buffer.load(space_text,skipped_offset)
  skipped_value:u64 = int.cast(skipped_byte) {"mode":"wrap"}
  separator_result:u64 = call(skipped_value) {"function":"bitmap_parse_v1_separator"}
  separator_zero:u64 = const() {"value":0}
  is_separator:bool = compare.ne(separator_result,separator_zero)
  branch is_separator skip(space_text,space_map,skipped_index,space_bits,space_chunk,space_limit,space_last) begin_chunk(space_text,space_map,space_end,space_bits,space_chunk,space_limit)
block begin_chunk(chunk_text:readbuf,chunk_map:mutbuf,chunk_end:u64,chunk_bits:u64,chunk_index:u64,chunk_capacity:u64)
  has_chunk:bool = compare.lt(chunk_index,chunk_capacity)
  first_digit:u64 = const() {"value":0}
  branch has_chunk digit(chunk_text,chunk_map,chunk_end,chunk_bits,chunk_index,chunk_capacity,first_digit,first_digit) overflow()
block digit(digit_text:readbuf,digit_map:mutbuf,digit_end:u64,digit_bits:u64,digit_chunk:u64,digit_limit:u64,digit_index:u64,digit_value:u64)
  digit_one:u64 = const() {"value":1}
  digit_at:u64 = int.sub.wrap(digit_end,digit_one)
  digit_offset:usize = int.cast(digit_at) {"mode":"wrap"}
  digit_byte:u8 = buffer.load(digit_text,digit_offset)
  digit_character:u64 = int.cast(digit_byte) {"mode":"wrap"}
  decoded:u64 = call(digit_character) {"function":"native_linux_hex_to_bin_v1"}
  maximum_digit:u64 = const() {"value":15}
  valid_digit:bool = compare.le(decoded,maximum_digit)
  branch valid_digit accumulate(digit_text,digit_map,digit_at,digit_bits,digit_chunk,digit_limit,digit_index,digit_value,decoded) invalid()
'''

PARSER += '''block accumulate(acc_text:readbuf,acc_map:mutbuf,acc_end:u64,acc_bits:u64,acc_chunk:u64,acc_limit:u64,acc_index:u64,acc_value:u64,acc_digit:u64)
  nibble_bits:u64 = const() {"value":4}
  nibble_shift:u64 = int.mul.wrap(acc_index,nibble_bits)
  placed_digit:u64 = int.shl.checked(acc_digit,nibble_shift)
  combined_value:u64 = bit.or(acc_value,placed_digit)
  digit_increment:u64 = const() {"value":1}
  next_digit:u64 = int.add.wrap(acc_index,digit_increment)
  end_zero:u64 = const() {"value":0}
  more_prefix:bool = compare.gt(acc_end,end_zero)
  branch more_prefix peek(acc_text,acc_map,acc_end,acc_bits,acc_chunk,acc_limit,next_digit,combined_value) emit_begin(acc_text,acc_map,acc_end,acc_bits,acc_chunk,acc_limit,combined_value)
block peek(peek_text:readbuf,peek_map:mutbuf,peek_end:u64,peek_bits:u64,peek_chunk:u64,peek_limit:u64,peek_index:u64,peek_value:u64)
  peek_one:u64 = const() {"value":1}
  peek_at:u64 = int.sub.wrap(peek_end,peek_one)
  peek_offset:usize = int.cast(peek_at) {"mode":"wrap"}
  peek_byte:u8 = buffer.load(peek_text,peek_offset)
  peek_character:u64 = int.cast(peek_byte) {"mode":"wrap"}
  peek_separator:u64 = call(peek_character) {"function":"bitmap_parse_v1_separator"}
  peek_zero:u64 = const() {"value":0}
  ended_chunk:bool = compare.ne(peek_separator,peek_zero)
  branch ended_chunk emit_begin(peek_text,peek_map,peek_end,peek_bits,peek_chunk,peek_limit,peek_value) width(peek_text,peek_map,peek_end,peek_bits,peek_chunk,peek_limit,peek_index,peek_value,peek_character)
block width(width_text:readbuf,width_map:mutbuf,width_end:u64,width_bits:u64,width_chunk:u64,width_limit:u64,width_index:u64,width_value:u64,width_character:u64)
  eight_digits:u64 = const() {"value":8}
  chunk_full:bool = compare.eq(width_index,eight_digits)
  branch chunk_full ninth(width_text,width_map,width_end,width_bits,width_chunk,width_limit,width_value,width_character) digit(width_text,width_map,width_end,width_bits,width_chunk,width_limit,width_index,width_value)
block ninth(ninth_text:readbuf,ninth_map:mutbuf,ninth_end:u64,ninth_bits:u64,ninth_chunk:u64,ninth_limit:u64,ninth_value:u64,ninth_character:u64)
  ninth_decoded:u64 = call(ninth_character) {"function":"native_linux_hex_to_bin_v1"}
  ninth_maximum:u64 = const() {"value":15}
  ninth_hex:bool = compare.le(ninth_decoded,ninth_maximum)
  ninth_one:u64 = const() {"value":1}
  consumed_end:u64 = int.sub.wrap(ninth_end,ninth_one)
  branch ninth_hex overflow() emit_begin(ninth_text,ninth_map,consumed_end,ninth_bits,ninth_chunk,ninth_limit,ninth_value)
block emit_begin(emit_text:readbuf,emit_map:mutbuf,emit_end:u64,emit_bits:u64,emit_chunk:u64,emit_limit:u64,emit_value:u64)
  first_byte:u64 = const() {"value":0}
  jump emit_byte(emit_text,emit_map,emit_end,emit_bits,emit_chunk,emit_limit,emit_value,first_byte)
block emit_byte(store_text:readbuf,store_map:mutbuf,store_end:u64,store_bits:u64,store_chunk:u64,store_limit:u64,store_value:u64,store_index:u64)
  bytes_per_chunk:u64 = const() {"value":4}
  bits_per_byte:u64 = const() {"value":8}
  store_base:u64 = int.mul.wrap(store_chunk,bytes_per_chunk)
  store_at:u64 = int.add.wrap(store_base,store_index)
  store_offset:usize = int.cast(store_at) {"mode":"wrap"}
  store_shift:u64 = int.mul.wrap(store_index,bits_per_byte)
  shifted_value:u64 = int.shr.checked(store_value,store_shift)
  stored_byte:u8 = int.cast(shifted_value) {"mode":"wrap"}
  _ = buffer.store(store_map,store_offset,stored_byte)
  store_one:u64 = const() {"value":1}
  next_byte:u64 = int.add.wrap(store_index,store_one)
  more_bytes:bool = compare.lt(next_byte,bytes_per_chunk)
  branch more_bytes emit_byte(store_text,store_map,store_end,store_bits,store_chunk,store_limit,store_value,next_byte) advance(store_text,store_map,store_end,store_bits,store_chunk,store_limit,store_value)
block advance(advance_text:readbuf,advance_map:mutbuf,advance_end:u64,advance_bits:u64,advance_chunk:u64,advance_limit:u64,advance_value:u64)
  chunk_one:u64 = const() {"value":1}
  next_chunk:u64 = int.add.wrap(advance_chunk,chunk_one)
  jump skip(advance_text,advance_map,advance_end,advance_bits,next_chunk,advance_limit,advance_value)
block finish(finish_map:mutbuf,finish_bits:u64,finish_chunks:u64,finish_last:u64)
  bits_per_chunk:u64 = const() {"value":32}
  parsed_bits:u64 = int.mul.wrap(finish_chunks,bits_per_chunk)
  needs_clear:bool = compare.lt(parsed_bits,finish_bits)
  branch needs_clear clear_tail(finish_map,parsed_bits,finish_bits) check_padding(finish_bits,finish_last)
block clear_tail(clear_map:mutbuf,clear_start:u64,clear_end:u64)
  clear_count:u64 = int.sub.wrap(clear_end,clear_start)
  clear_status:u64 = call(clear_map,clear_start,clear_count) {"function":"native_linux_bitmap_clear64_v1"}
  ret(clear_status)
block check_padding(padding_bits:u64,padding_last:u64)
  remainder_mask:u64 = const() {"value":31}
  used_last_bits:u64 = bit.and(padding_bits,remainder_mask)
  padding_zero:u64 = const() {"value":0}
  whole_chunks:bool = compare.eq(used_last_bits,padding_zero)
  branch whole_chunks success() high_bits(padding_last,used_last_bits)
block high_bits(high_value:u64,high_shift:u64)
  extra_bits:u64 = int.shr.checked(high_value,high_shift)
  extra_zero:u64 = const() {"value":0}
  no_extra_bits:bool = compare.eq(extra_bits,extra_zero)
  branch no_extra_bits success() overflow()
block success()
  success_code:u64 = const() {"value":0}
  ret(success_code)
block invalid()
  invalid_code:u64 = const() {"value":18446744073709551594}
  ret(invalid_code)
block overflow()
  overflow_code:u64 = const() {"value":18446744073709551541}
  ret(overflow_code)
end
'''

SEPARATOR = '''fn bitmap_parse_v1_separator(character:u64) -> (u64) effects() entry(start)
block start(character:u64)
  whitespace_first:u64 = const() {"value":9}
  whitespace_last:u64 = const() {"value":13}
  ordinary_space:u64 = const() {"value":32}
  comma:u64 = const() {"value":44}
  nonbreaking_space:u64 = const() {"value":160}
  after_first:bool = compare.ge(character,whitespace_first)
  before_last:bool = compare.le(character,whitespace_last)
  in_range:bool = bool.and(after_first,before_last)
  is_space:bool = compare.eq(character,ordinary_space)
  is_comma:bool = compare.eq(character,comma)
  is_nonbreaking:bool = compare.eq(character,nonbreaking_space)
  low_separators:bool = bool.or(in_range,is_space)
  high_separators:bool = bool.or(is_comma,is_nonbreaking)
  selected:bool = bool.or(low_separators,high_separators)
  jump result(selected)
block result(result_selected:bool)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  code:u64 = select(result_selected,one,zero)
  ret(code)
end
'''


def retained_functions():
    functions = []
    for path, pin in PARENTS.items():
        raw = (ROOT / path).read_bytes()
        assert len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"], path
        text = raw.decode()
        marker = "fn " + pin["function"] + "("
        assert text.count(marker) == 1, marker
        start = text.index(marker)
        stop = text.index("\nend\n", start) + 5
        function = text[start:stop]
        assert len(function.encode()) == pin["function_bytes"]
        assert hashlib.sha256(function.encode()).hexdigest() == pin["function_sha256"]
        functions.append(function)
    return functions


def render():
    for path, (size, digest) in PINS.items():
        raw = (ROOT / path).read_bytes()
        assert len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, path
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
            "exports(native_linux_bitmap_parse64_v1)\n" + PARSER + SEPARATOR + "".join(retained_functions()))


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, REFERENCE_LOCK,
            *(ROOT / path for path in PARENTS), *(ROOT / path for path in PINS)]


def check():
    assert SOURCE.read_text() == render(), "bitmap parser or retained helpers changed"
    assert json.loads(CONTRACT.read_text()) == ABI, "bitmap parser ABI changed"
    return dict(status="SOURCE_PASS", hia_functions=4, exports=1,
                complete_retained_helpers=2, new_compilers=0, new_native_calls=0,
                default_runtime_integrated=False, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        SOURCE.write_text(render())
        CONTRACT.write_text(json.dumps(ABI, indent=2, sort_keys=True) + "\n")
    print(json.dumps(check(), sort_keys=True))
