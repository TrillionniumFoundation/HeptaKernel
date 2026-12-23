#!/usr/bin/env python3
"""Author the ordinary time64 value component; no native code generation or execution."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SOURCE = "src/linux_time64_values_v1.hepta"
ABI = "compatibility/native-linux-time64-values-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-time64-values-v1-linux-source-lock.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
HEADER = "hia-asm.v1 " + PROFILE + " selfhost_elf\n"
EXPORTS = (
    "native_linux_ns_to_timespec64_v1",
    "native_linux_timespec64_to_ns_v1",
    "native_linux_timespec64_validate_v1",
    "native_linux_timespec64_compare_v1",
    "native_linux_timespec64_add_safe_v1",
)
STORAGE_SOURCE = "src/linux_dirent64_batch.hepta"
STORAGE_RENAMES = {
    "dirent64_snapshot_word": "ltv_read_word_v1",
    "dirent64_write_word": "ltv_write_word_v1",
}
COMPILER_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"

LINUX_PINS = {
    "tests/linux_reference/time64_locked/include/linux/time64.h": {
        "bytes": 4793,
        "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
        "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e",
        "upstream_path": "include/linux/time64.h",
        "url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h"
    },
    "tests/linux_reference/time64_locked/include/vdso/time64.h": {
        "bytes": 426,
        "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
        "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
        "upstream_path": "include/vdso/time64.h",
        "url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/time64.h"
    },
    "tests/linux_reference/time64_locked/include/uapi/linux/time_types.h": {
        "bytes": 1292,
        "sha256": "45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a",
        "git_blob": "03a0d8aaadca59152e84f4b461759846423b898a",
        "upstream_path": "include/uapi/linux/time_types.h",
        "url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/time_types.h"
    },
    "tests/linux_reference/time64_locked/kernel/time/time.c": {
        "bytes": 27895,
        "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
        "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
        "upstream_path": "kernel/time/time.c",
        "url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c"
    }
}
STORAGE_PIN = {
    "bytes": 15405,
    "sha256": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c",
    "git_blob": "7766cedb71ca87e49752e8d6c36b0c55ddcb9731"
}
COMPILER_PIN = {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
}

NEW_FUNCTIONS = r'''fn native_linux_ns_to_timespec64_v1(raw:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(raw:u64,output:mutbuf)
  output_length:usize = buffer.len(output)
  output_extent:usize = const() {"value":16}
  shape_valid:bool = compare.eq(output_length,output_extent)
  branch shape_valid admitted(raw,output) invalid()
block admitted(admitted_raw:u64,admitted_output:mutbuf)
  sign_bit:u64 = const() {"value":9223372036854775808}
  nonnegative:bool = compare.lt(admitted_raw,sign_bit)
  branch nonnegative positive(admitted_raw,admitted_output) negative(admitted_raw,admitted_output)
block positive(positive_raw:u64,positive_output:mutbuf)
  positive_quotient:u64 = call(positive_raw) {"function":"ltv_div_nsec_v1"}
  positive_billion:u64 = const() {"value":1000000000}
  positive_whole:u64 = int.mul.wrap(positive_quotient,positive_billion)
  positive_remainder:u64 = int.sub.wrap(positive_raw,positive_whole)
  positive_result:u64 = call(positive_output,positive_quotient,positive_remainder) {"function":"ltv_publish_timespec_v1"}
  ret(positive_result)
block negative(negative_raw:u64,negative_output:mutbuf)
  all_bits:u64 = const() {"value":18446744073709551615}
  abs_minus_one:u64 = int.sub.wrap(all_bits,negative_raw)
  negative_quotient:u64 = call(abs_minus_one) {"function":"ltv_div_nsec_v1"}
  negative_billion:u64 = const() {"value":1000000000}
  negative_whole:u64 = int.mul.wrap(negative_quotient,negative_billion)
  negative_remainder:u64 = int.sub.wrap(abs_minus_one,negative_whole)
  negative_zero:u64 = const() {"value":0}
  negative_one:u64 = const() {"value":1}
  negated_quotient:u64 = int.sub.wrap(negative_zero,negative_quotient)
  earlier_second:u64 = int.sub.wrap(negated_quotient,negative_one)
  remaining_nanoseconds:u64 = int.sub.wrap(negative_billion,negative_remainder)
  normalized_nanoseconds:u64 = int.sub.wrap(remaining_nanoseconds,negative_one)
  negative_result:u64 = call(negative_output,earlier_second,normalized_nanoseconds) {"function":"ltv_publish_timespec_v1"}
  ret(negative_result)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
fn native_linux_timespec64_to_ns_v1(value:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(value:readbuf,output:mutbuf)
  value_length:usize = buffer.len(value)
  output_length:usize = buffer.len(output)
  value_extent:usize = const() {"value":16}
  output_extent:usize = const() {"value":8}
  value_shape:bool = compare.eq(value_length,value_extent)
  output_shape:bool = compare.eq(output_length,output_extent)
  shape_valid:bool = bool.and(value_shape,output_shape)
  branch shape_valid decode(value,output) invalid()
block decode(decode_value:readbuf,decode_output:mutbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  word_width:u64 = const() {"value":8}
  seconds:u64 = call(decode_value,sec_offset,word_width) {"function":"ltv_read_word_v1"}
  nanoseconds:u64 = call(decode_value,nsec_offset,word_width) {"function":"ltv_read_word_v1"}
  billion:u64 = const() {"value":1000000000}
  canonical:bool = compare.lt(nanoseconds,billion)
  branch canonical signed_range(decode_output,seconds,nanoseconds) invalid()
block signed_range(range_output:mutbuf,range_seconds:u64,range_nanoseconds:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  nonnegative:bool = compare.lt(range_seconds,sign_bit)
  branch nonnegative positive(range_output,range_seconds,range_nanoseconds) negative(range_output,range_seconds,range_nanoseconds)
block positive(positive_output:mutbuf,positive_seconds:u64,positive_nanoseconds:u64)
  maximum_seconds:u64 = const() {"value":9223372036}
  upper_saturation:bool = compare.ge(positive_seconds,maximum_seconds)
  branch upper_saturation saturate_max(positive_output) calculate(positive_output,positive_seconds,positive_nanoseconds)
block negative(negative_output:mutbuf,negative_seconds:u64,negative_nanoseconds:u64)
  minimum_seconds_bits:u64 = const() {"value":18446744064486179580}
  lower_saturation:bool = compare.le(negative_seconds,minimum_seconds_bits)
  branch lower_saturation saturate_min(negative_output) calculate(negative_output,negative_seconds,negative_nanoseconds)
block calculate(calculate_output:mutbuf,calculate_seconds:u64,calculate_nanoseconds:u64)
  calculate_billion:u64 = const() {"value":1000000000}
  whole_nanoseconds:u64 = int.mul.wrap(calculate_seconds,calculate_billion)
  total_nanoseconds:u64 = int.add.wrap(whole_nanoseconds,calculate_nanoseconds)
  calculated_result:u64 = call(calculate_output,total_nanoseconds) {"function":"ltv_publish_word_v1"}
  ret(calculated_result)
block saturate_max(max_output:mutbuf)
  maximum_value:u64 = const() {"value":9223372036854775807}
  max_result:u64 = call(max_output,maximum_value) {"function":"ltv_publish_word_v1"}
  ret(max_result)
block saturate_min(min_output:mutbuf)
  minimum_value_bits:u64 = const() {"value":9223372036854775808}
  min_result:u64 = call(min_output,minimum_value_bits) {"function":"ltv_publish_word_v1"}
  ret(min_result)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
fn native_linux_timespec64_validate_v1(value:readbuf,mode:u64) -> (u64) effects(read,trap) entry(start)
block start(value:readbuf,mode:u64)
  value_length:usize = buffer.len(value)
  value_extent:usize = const() {"value":16}
  shape_valid:bool = compare.eq(value_length,value_extent)
  branch shape_valid check_mode(mode,value) invalid()
block check_mode(check_mode_value:u64,check_value:readbuf)
  last_mode:u64 = const() {"value":2}
  mode_valid:bool = compare.le(check_mode_value,last_mode)
  branch mode_valid decode(check_mode_value,check_value) invalid()
block decode(decode_mode:u64,decode_value:readbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  word_width:u64 = const() {"value":8}
  seconds:u64 = call(decode_value,sec_offset,word_width) {"function":"ltv_read_word_v1"}
  nanoseconds:u64 = call(decode_value,nsec_offset,word_width) {"function":"ltv_read_word_v1"}
  normal_valid:bool = call(seconds,nanoseconds) {"function":"ltv_nonnegative_valid_v1"}
  branch normal_valid select_mode(decode_mode,seconds) false_result()
block select_mode(select_value:u64,select_seconds:u64)
  normal_mode:u64 = const() {"value":0}
  normal:bool = compare.eq(select_value,normal_mode)
  branch normal true_result() select_strict(select_value,select_seconds)
block select_strict(strict_mode_value:u64,strict_seconds:u64)
  strict_mode:u64 = const() {"value":1}
  strict:bool = compare.eq(strict_mode_value,strict_mode)
  branch strict strict_bound(strict_seconds) settod_bound(strict_seconds)
block strict_bound(strict_bound_seconds:u64)
  strict_limit:u64 = const() {"value":9223372036}
  strict_valid:bool = compare.lt(strict_bound_seconds,strict_limit)
  branch strict_valid true_result() false_result()
block settod_bound(settod_seconds:u64)
  settod_limit:u64 = const() {"value":8277292036}
  settod_valid:bool = compare.lt(settod_seconds,settod_limit)
  branch settod_valid true_result() false_result()
block true_result()
  true_word:u64 = const() {"value":1}
  ret(true_word)
block false_result()
  false_word:u64 = const() {"value":0}
  ret(false_word)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
fn native_linux_timespec64_compare_v1(lhs:readbuf,rhs:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(lhs:readbuf,rhs:readbuf,output:mutbuf)
  lhs_length:usize = buffer.len(lhs)
  rhs_length:usize = buffer.len(rhs)
  output_length:usize = buffer.len(output)
  input_extent:usize = const() {"value":16}
  output_extent:usize = const() {"value":8}
  lhs_shape:bool = compare.eq(lhs_length,input_extent)
  rhs_shape:bool = compare.eq(rhs_length,input_extent)
  output_shape:bool = compare.eq(output_length,output_extent)
  inputs_shape:bool = bool.and(lhs_shape,rhs_shape)
  shape_valid:bool = bool.and(inputs_shape,output_shape)
  branch shape_valid decode(lhs,rhs,output) invalid()
block decode(decode_lhs:readbuf,decode_rhs:readbuf,decode_output:mutbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  word_width:u64 = const() {"value":8}
  lhs_seconds:u64 = call(decode_lhs,sec_offset,word_width) {"function":"ltv_read_word_v1"}
  lhs_nanoseconds:u64 = call(decode_lhs,nsec_offset,word_width) {"function":"ltv_read_word_v1"}
  rhs_seconds:u64 = call(decode_rhs,sec_offset,word_width) {"function":"ltv_read_word_v1"}
  rhs_nanoseconds:u64 = call(decode_rhs,nsec_offset,word_width) {"function":"ltv_read_word_v1"}
  billion:u64 = const() {"value":1000000000}
  lhs_canonical:bool = compare.lt(lhs_nanoseconds,billion)
  rhs_canonical:bool = compare.lt(rhs_nanoseconds,billion)
  canonical:bool = bool.and(lhs_canonical,rhs_canonical)
  branch canonical seconds_compare(decode_output,lhs_seconds,lhs_nanoseconds,rhs_seconds,rhs_nanoseconds) invalid()
block seconds_compare(compare_output:mutbuf,compare_lhs_sec:u64,compare_lhs_nsec:u64,compare_rhs_sec:u64,compare_rhs_nsec:u64)
  seconds_result:u64 = call(compare_lhs_sec,compare_rhs_sec) {"function":"ltv_signed_compare_v1"}
  zero:u64 = const() {"value":0}
  seconds_equal:bool = compare.eq(seconds_result,zero)
  branch seconds_equal nanoseconds_compare(compare_output,compare_lhs_nsec,compare_rhs_nsec) publish(compare_output,seconds_result)
block nanoseconds_compare(nsec_output:mutbuf,nsec_lhs:u64,nsec_rhs:u64)
  difference:u64 = int.sub.wrap(nsec_lhs,nsec_rhs)
  jump publish(nsec_output,difference)
block publish(publish_output:mutbuf,publish_value:u64)
  publish_result:u64 = call(publish_output,publish_value) {"function":"ltv_publish_word_v1"}
  ret(publish_result)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
fn native_linux_timespec64_add_safe_v1(lhs:readbuf,rhs:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(lhs:readbuf,rhs:readbuf,output:mutbuf)
  lhs_length:usize = buffer.len(lhs)
  rhs_length:usize = buffer.len(rhs)
  output_length:usize = buffer.len(output)
  extent:usize = const() {"value":16}
  lhs_shape:bool = compare.eq(lhs_length,extent)
  rhs_shape:bool = compare.eq(rhs_length,extent)
  output_shape:bool = compare.eq(output_length,extent)
  inputs_shape:bool = bool.and(lhs_shape,rhs_shape)
  shape_valid:bool = bool.and(inputs_shape,output_shape)
  branch shape_valid decode(lhs,rhs,output) invalid()
block decode(decode_lhs:readbuf,decode_rhs:readbuf,decode_output:mutbuf)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  word_width:u64 = const() {"value":8}
  lhs_seconds:u64 = call(decode_lhs,sec_offset,word_width) {"function":"ltv_read_word_v1"}
  lhs_nanoseconds:u64 = call(decode_lhs,nsec_offset,word_width) {"function":"ltv_read_word_v1"}
  rhs_seconds:u64 = call(decode_rhs,sec_offset,word_width) {"function":"ltv_read_word_v1"}
  rhs_nanoseconds:u64 = call(decode_rhs,nsec_offset,word_width) {"function":"ltv_read_word_v1"}
  lhs_valid:bool = call(lhs_seconds,lhs_nanoseconds) {"function":"ltv_nonnegative_valid_v1"}
  rhs_valid:bool = call(rhs_seconds,rhs_nanoseconds) {"function":"ltv_nonnegative_valid_v1"}
  inputs_valid:bool = bool.and(lhs_valid,rhs_valid)
  branch inputs_valid add(decode_output,lhs_seconds,lhs_nanoseconds,rhs_seconds,rhs_nanoseconds) invalid()
block add(add_output:mutbuf,add_lhs_sec:u64,add_lhs_nsec:u64,add_rhs_sec:u64,add_rhs_nsec:u64)
  seconds_sum:u64 = int.add.wrap(add_lhs_sec,add_rhs_sec)
  nanoseconds_sum:u64 = int.add.wrap(add_lhs_nsec,add_rhs_nsec)
  billion:u64 = const() {"value":1000000000}
  needs_carry:bool = compare.ge(nanoseconds_sum,billion)
  branch needs_carry carry(add_output,seconds_sum,nanoseconds_sum) finish(add_output,seconds_sum,nanoseconds_sum)
block carry(carry_output:mutbuf,carry_seconds:u64,carry_nanoseconds:u64)
  one:u64 = const() {"value":1}
  carry_billion:u64 = const() {"value":1000000000}
  carried_seconds:u64 = int.add.wrap(carry_seconds,one)
  carried_nanoseconds:u64 = int.sub.wrap(carry_nanoseconds,carry_billion)
  jump finish(carry_output,carried_seconds,carried_nanoseconds)
block finish(finish_output:mutbuf,finish_seconds:u64,finish_nanoseconds:u64)
  signed_maximum:u64 = const() {"value":9223372036854775807}
  no_overflow:bool = compare.le(finish_seconds,signed_maximum)
  branch no_overflow publish(finish_output,finish_seconds,finish_nanoseconds) saturated(finish_output)
block saturated(saturated_output:mutbuf)
  maximum_seconds:u64 = const() {"value":9223372036854775807}
  zero_nanoseconds:u64 = const() {"value":0}
  jump publish(saturated_output,maximum_seconds,zero_nanoseconds)
block publish(publish_output:mutbuf,publish_seconds:u64,publish_nanoseconds:u64)
  publish_result:u64 = call(publish_output,publish_seconds,publish_nanoseconds) {"function":"ltv_publish_timespec_v1"}
  ret(publish_result)
block invalid()
  invalid_errno:u64 = const() {"value":18446744073709551594}
  ret(invalid_errno)
end
fn ltv_div_nsec_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  bit_count:u64 = const() {"value":63}
  initial_quotient:u64 = const() {"value":0}
  initial_remainder:u64 = const() {"value":0}
  jump loop(value,bit_count,initial_quotient,initial_remainder)
block loop(loop_value:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)
  zero:u64 = const() {"value":0}
  more:bool = compare.gt(loop_index,zero)
  branch more next_bit(loop_value,loop_index,loop_quotient,loop_remainder) done(loop_quotient)
block next_bit(bit_value:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  billion:u64 = const() {"value":1000000000}
  next_index:u64 = int.sub.wrap(bit_index,one)
  shifted_value:u64 = int.shr.checked(bit_value,next_index)
  digit:u64 = bit.and(shifted_value,one)
  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)
  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)
  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)
  takes_one:bool = compare.ge(remainder_candidate,billion)
  branch takes_one subtract(bit_value,next_index,doubled_quotient,remainder_candidate) keep(bit_value,next_index,doubled_quotient,remainder_candidate)
block subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)
  subtract_one:u64 = const() {"value":1}
  subtract_billion:u64 = const() {"value":1000000000}
  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)
  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_billion)
  jump loop(subtract_value,subtract_index,advanced_quotient,reduced_remainder)
block keep(keep_value:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)
  jump loop(keep_value,keep_index,keep_quotient,keep_remainder)
block done(done_quotient:u64)
  ret(done_quotient)
end
fn ltv_nonnegative_valid_v1(seconds:u64,nanoseconds:u64) -> (bool) effects() entry(start)
block start(seconds:u64,nanoseconds:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  billion:u64 = const() {"value":1000000000}
  nonnegative:bool = compare.lt(seconds,sign_bit)
  canonical:bool = compare.lt(nanoseconds,billion)
  valid:bool = bool.and(nonnegative,canonical)
  ret(valid)
end
fn ltv_signed_compare_v1(lhs:u64,rhs:u64) -> (u64) effects() entry(start)
block start(lhs:u64,rhs:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  ordered_lhs:u64 = int.add.wrap(lhs,sign_bit)
  ordered_rhs:u64 = int.add.wrap(rhs,sign_bit)
  less:bool = compare.lt(ordered_lhs,ordered_rhs)
  branch less less_result() not_less(ordered_lhs,ordered_rhs)
block not_less(not_less_lhs:u64,not_less_rhs:u64)
  greater:bool = compare.gt(not_less_lhs,not_less_rhs)
  branch greater greater_result() equal_result()
block less_result()
  negative_one:u64 = const() {"value":18446744073709551615}
  ret(negative_one)
block greater_result()
  positive_one:u64 = const() {"value":1}
  ret(positive_one)
block equal_result()
  zero:u64 = const() {"value":0}
  ret(zero)
end
fn ltv_publish_word_v1(output:mutbuf,value:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,value:u64)
  offset:u64 = const() {"value":0}
  width:u64 = const() {"value":8}
  stored:u32 = call(output,offset,value,width) {"function":"ltv_write_word_v1"}
  success:u64 = const() {"value":0}
  ret(success)
end
fn ltv_publish_timespec_v1(output:mutbuf,seconds:u64,nanoseconds:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,seconds:u64,nanoseconds:u64)
  sec_offset:u64 = const() {"value":0}
  nsec_offset:u64 = const() {"value":8}
  width:u64 = const() {"value":8}
  seconds_stored:u32 = call(output,sec_offset,seconds,width) {"function":"ltv_write_word_v1"}
  nanoseconds_stored:u32 = call(output,nsec_offset,nanoseconds,width) {"function":"ltv_write_word_v1"}
  success:u64 = const() {"value":0}
  ret(success)
end
'''

def identity(raw: bytes) -> dict:
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }

def canonical_json(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")

def functions(text: str) -> dict[str, str]:
    pieces = re.findall(r"^fn ([A-Za-z_][A-Za-z0-9_]*)\b[\s\S]*?^end\n", text, re.M)
    blocks = re.findall(r"^fn [A-Za-z_][A-Za-z0-9_]*\b[\s\S]*?^end\n", text, re.M)
    assert len(pieces) == len(set(pieces)) == len(blocks)
    return dict(zip(pieces, blocks))

def pinned(root: Path, relative: str, expected: dict) -> bytes:
    raw = (root / relative).read_bytes()
    observed = identity(raw)
    for key in ("bytes", "sha256", "git_blob"):
        assert observed[key] == expected[key], (relative, key, observed, expected)
    return raw

def inputs(root: Path) -> dict:
    result = {}
    for path, expected in LINUX_PINS.items():
        result[path] = identity(pinned(root, path, expected))
    result[STORAGE_SOURCE] = identity(pinned(root, STORAGE_SOURCE, STORAGE_PIN))
    result[COMPILER_LOCK] = identity(pinned(root, COMPILER_LOCK, COMPILER_PIN))
    lock = json.loads((root / COMPILER_LOCK).read_bytes())
    assert lock["profile"] == PROFILE
    assert lock["public_view_runtime_alias_check"] is False
    assert lock["link_payload_limits"] == {"blocks": 1536, "functions": 128, "instructions": 8192}
    assert lock["capacity_extension"] is False
    return result

def derive_source(root: Path) -> tuple[bytes, dict]:
    checked = inputs(root)
    original = functions((root / STORAGE_SOURCE).read_text(encoding="utf-8"))
    copied = []
    proof = {}
    for old, new in STORAGE_RENAMES.items():
        body = original[old]
        renamed = body.replace(old, new)
        assert renamed.replace(new, old) == body
        copied.append(renamed)
        proof[old] = {"renamed_to": new, "original": identity(body.encode("utf-8")),
                      "derived": identity(renamed.encode("utf-8")), "full_inverse_equal": True}
    result = (HEADER + "exports(" + ",".join(EXPORTS) + ")\n" + NEW_FUNCTIONS + "".join(copied)).encode("utf-8")
    actual = functions(result.decode("utf-8"))
    assert len(actual) == 12 and set(EXPORTS) <= set(actual)
    stats = {"functions": len(actual),
             "blocks": len(re.findall(rb"^block ", result, re.M)),
             "instructions": len(re.findall(rb"^  ", result, re.M))}
    assert stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["instructions"] <= 8192
    for name in actual:
        signature = actual[name].splitlines()[0]
        parameters = signature.split("(", 1)[1].split(")", 1)[0]
        count = len(parameters.split(",")) if parameters else 0
        assert count <= 16, (name, count)
    proof = {"storage_input": checked[STORAGE_SOURCE], "helper_inverse": proof,
             "new_function_count": 10, "unchanged_helpers_after_name_inverse": 2,
             "counts": stats, "no_existing_source_modified": True}
    return result, proof

def export_record(name: str, parameters: list[str], codes: list[int], effects: list[str], effect_mask: int) -> dict:
    words = sum(2 if code in (6, 7) else 1 for code in codes)
    assert words <= 6
    return {"name": name, "parameters": parameters, "parameter_codes": codes,
            "scalar_register_words": words, "result": "u64", "result_code": 1,
            "effects": effects, "effect_mask": effect_mask, "metadata_contract": 1}

def make_abi(source: bytes, proof: dict) -> dict:
    exports = [
        export_record(EXPORTS[0], ["raw:u64", "output:mutbuf"], [1, 7], ["write", "trap"], 12),
        export_record(EXPORTS[1], ["value:readbuf", "output:mutbuf"], [6, 7], ["read", "write", "trap"], 14),
        export_record(EXPORTS[2], ["value:readbuf", "mode:u64"], [6, 1], ["read", "trap"], 10),
        export_record(EXPORTS[3], ["lhs:readbuf", "rhs:readbuf", "output:mutbuf"], [6, 6, 7], ["read", "write", "trap"], 14),
        export_record(EXPORTS[4], ["lhs:readbuf", "rhs:readbuf", "output:mutbuf"], [6, 6, 7], ["read", "write", "trap"], 14),
    ]
    return {
        "schema": "heptakernel.native-linux-time64-values-v1-abi.v1",
        "source": SOURCE, "source_identity": identity(source), "author": "tools/author_linux_time64_values_v1.py",
        "profile": PROFILE, "compiler_lock": COMPILER_LOCK, "compiler_lock_identity": COMPILER_PIN,
        "exports": exports, "imports": [], "import_count": 0, "export_count": 5,
        "metadata_contract": 1, "authorship": proof,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LINUX_LOCK},
        "timespec64": {"exact_bytes": 16, "byte_order": "little",
                       "fields": {"tv_sec": [0, 8], "tv_nsec": [8, 8]},
                       "integer_encoding": "signed 64-bit two's-complement carried by u64 words",
                       "no_native_alignment_requirement": True},
        "constants_decimal": {
            "NSEC_PER_SEC": "1000000000", "TIME64_MAX": "9223372036854775807",
            "TIME64_MIN": "-9223372036854775808", "KTIME_SEC_MAX": "9223372036",
            "KTIME_SEC_MIN": "-9223372036", "TIME_SETTOD_SEC_MAX": "8277292036",
            "EINVAL_u64": "18446744073709551594",
        },
        "returns": {"success_with_output": 0, "validation_boolean": [0, 1],
                    "shape_content_or_unknown_mode_error": -22,
                    "error_encoding": "u64 two's-complement", "saturation_is_success": True},
        "shape_and_failure_order": [
            "Check every public byte-view length for exact equality before any input load.",
            "For validate, reject any full-u64 mode outside 0,1,2 before loading the value.",
            "For to_ns and compare, require each nsec word to encode 0..999999999; seconds admit the full signed64 range.",
            "For add_safe, require nonnegative seconds and canonical nsec in both inputs.",
            "Only after complete admission calculate and publish the complete output; all errno paths leave every root unchanged.",
        ],
        "operations": {
            EXPORTS[0]: {"inputs": "raw arbitrary u64 interpreted as signed64", "output_bytes": 16,
                         "semantics": "floor quotient and nonnegative remainder; preserve INT64_MIN without signed negation",
                         "linux_function": "ns_to_timespec64"},
            EXPORTS[1]: {"input_bytes": 16, "output_bytes": 8,
                         "semantics": "sec>=9223372036 -> INT64_MAX; sec<=-9223372036 -> INT64_MIN; otherwise sec*1e9+nsec",
                         "linux_function": "timespec64_to_ns",
                         "full_domain_roundtrip_identity": False},
            EXPORTS[2]: {"input_bytes": 16, "output_bytes": 0, "arbitrary_raw_sec_nsec": True,
                         "mode_match": "full u64, no truncation",
                         "modes": {"0": "normal: sec>=0 and 0<=nsec<1e9",
                                   "1": "strict: normal and sec<9223372036",
                                   "2": "settod: normal and sec<8277292036"},
                         "semantic_invalid_is_false_not_errno": True,
                         "linux_functions": ["timespec64_valid", "timespec64_valid_strict", "timespec64_valid_settod"]},
            EXPORTS[3]: {"input_bytes_each": 16, "output_bytes": 8,
                         "semantics": "different seconds -> signed -1/1; equal seconds -> signed lhs.nsec-rhs.nsec",
                         "canonical_nsec_bounded_contract": True, "linux_function": "timespec64_compare"},
            EXPORTS[4]: {"input_bytes_each": 16, "output_bytes": 16,
                         "semantics": "nonnegative normalized sum; only signed-second overflow yields TIME64_MAX,0",
                         "maximum_second_plus_subsecond_preserved": True, "linux_function": "timespec64_add_safe"},
        },
        "arithmetic_proof_obligations": {
            "division": "private unsigned input <= INT64_MAX; exactly 63 steps; shifts 62..0; remainder always <1e9 between steps",
            "negative_ns": "abs_minus_one=UINT64_MAX-raw; sec=-quotient-1; nsec=1e9-remainder-1",
            "signed_comparison": "add 2^63 modulo 2^64 then compare unsigned",
            "add_safe": "two sec<=INT64_MAX sum to <=UINT64_MAX-1; optional nsec carry keeps u64 sum<=UINT64_MAX; compare to INT64_MAX",
        },
        "preconditions": [
            "All views are valid resident byte mappings for the complete call.",
            "Every mutable output is disjoint from all live arguments; two read-only inputs may alias under the unchanged Disjoint contract.",
            "Inputs remain stable and output is exclusively owned; no concurrency, unmap, or partial physical fault is modeled.",
        ],
        "commit": {"atomicity": "logical admission-before-write only, not hardware-atomic publication",
                   "all_errno_paths_all_roots_unchanged": True,
                   "all_read_only_roots_unchanged": True,
                   "validate_never_writes": True},
        "excluded": ["clock hardware", "current time", "time setting", "timers", "sleep and scheduling",
                     "user pointers and copyout", "syscall routing", "default runtime", "compat layouts"],
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }

def make_linux_lock() -> dict:
    return {"schema": "heptakernel.native-linux-time64-values-v1-linux-source-lock.v1",
            "repository": "torvalds/linux", "commit": LINUX_COMMIT, "files": LINUX_PINS,
            "scope": "Pinned source text for value representations and operations only",
            "source_functions": ["ns_to_timespec64", "timespec64_to_ns", "timespec64_valid",
                                 "timespec64_valid_strict", "timespec64_valid_settod",
                                 "timespec64_compare", "timespec64_add_safe", "set_normalized_timespec64"],
            "clock_syscall_statuses_changed": False}

def outputs(root: Path) -> dict[str, bytes]:
    source, proof = derive_source(root)
    return {SOURCE: source, ABI: canonical_json(make_abi(source, proof)),
            LINUX_LOCK: canonical_json(make_linux_lock())}

def check(root: Path) -> dict:
    expected = outputs(root)
    for path, raw in expected.items():
        assert (root / path).read_bytes() == raw, path
    return {"status": "SOURCE_BOUND", "source": identity(expected[SOURCE]),
            "abi": identity(expected[ABI]), "linux_lock": identity(expected[LINUX_LOCK]),
            "authorship": make_abi(expected[SOURCE], derive_source(root)[1])["authorship"],
            "hia_compilers": 0, "native_subject_calls": 0, "guests": 0}

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    root = args.root.resolve()
    if args.write:
        for relative, raw in outputs(root).items():
            target = root / relative
            if target.exists():
                assert target.read_bytes() == raw, ("refuse overwrite", relative)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(raw)
    print(json.dumps(check(root), sort_keys=True))

if __name__ == "__main__":
    main()
