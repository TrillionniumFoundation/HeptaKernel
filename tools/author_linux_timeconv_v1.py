# SPDX-License-Identifier: LGPL-2.0-or-later
"""Author the sampled-value Linux time64_to_tm LP64 boundary; no machine code generation."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "tools/author_linux_timeconv_v1.py"
SOURCE = "src/linux_timeconv_v1.hepta"
ABI = "compatibility/native-linux-timeconv-v1-abi.json"
LOCK = "compatibility/native-linux-timeconv-v1-linux-source-lock.json"
LICENSE = "src/linux_timeconv_v1.hepta.LICENSE"
LOCK_SHA256 = "c1199d90c70179027dc3f71e300d488b86c775dfa03d3d6c378ed512713b1247"
EXPORTS = ("native_linux_time64_to_tm_v1",)

SOURCE_TEXT = r"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_time64_to_tm_v1)
fn native_linux_time64_to_tm_v1(result:mutbuf,raw_seconds:u64,raw_offset:u64) -> (u64) effects(write,trap) entry(start)
block start(result:mutbuf,raw_seconds:u64,raw_offset:u64)
  captured:usize = buffer.len(result)
  minimum:usize = const() {"value":40}
  maximum:usize = const() {"value":9223372036854775807}
  enough:bool = compare.ge(captured,minimum)
  bounded:bool = compare.le(captured,maximum)
  shape_ok:bool = bool.and(enough,bounded)
  branch shape_ok calculate(result,raw_seconds,raw_offset) invalid()
block calculate(output:mutbuf,seconds:u64,offset:u64)
  days:u64 = call(seconds,offset) {"function":"timeconv_normalized_days_v1"}
  signed_offset:u64 = call(offset) {"function":"timeconv_sign_extend32_v1"}
  local_seconds_word:u64 = int.add.wrap(seconds,signed_offset)
  day_size:u64 = const() {"value":86400}
  consumed_days_word:u64 = int.mul.wrap(days,day_size)
  rem:u64 = int.sub.wrap(local_seconds_word,consumed_days_word)
  hour_size:u64 = const() {"value":3600}
  hour:u64 = call(rem,hour_size) {"function":"timeconv_div_small_v1"}
  consumed_hours:u64 = int.mul.wrap(hour,hour_size)
  after_hour:u64 = int.sub.wrap(rem,consumed_hours)
  minute_size:u64 = const() {"value":60}
  minute:u64 = call(after_hour,minute_size) {"function":"timeconv_div_small_v1"}
  consumed_minutes:u64 = int.mul.wrap(minute,minute_size)
  second:u64 = int.sub.wrap(after_hour,consumed_minutes)
  weekday:u64 = call(days) {"function":"timeconv_weekday_v1"}
  march_epoch:u64 = const() {"value":2305843009213814918}
  udays:u64 = int.add.wrap(days,march_epoch)
  four:u64 = const() {"value":4}
  three:u64 = const() {"value":3}
  scaled_days:u64 = int.mul.wrap(udays,four)
  u64tmp:u64 = int.add.wrap(scaled_days,three)
  days_per_four_centuries:u64 = const() {"value":146097}
  century:u64 = call(u64tmp,days_per_four_centuries) {"function":"timeconv_div_small_v1"}
  consumed_centuries:u64 = int.mul.wrap(century,days_per_four_centuries)
  century_remainder:u64 = int.sub.wrap(u64tmp,consumed_centuries)
  two:u64 = const() {"value":2}
  day_of_century:u64 = int.shr.checked(century_remainder,two)
  scaled_century_day:u64 = int.mul.wrap(day_of_century,four)
  century_day_plus_three:u64 = int.add.wrap(scaled_century_day,three)
  u32_mask:u64 = const() {"value":4294967295}
  u32tmp:u64 = bit.and(century_day_plus_three,u32_mask)
  year_scale:u64 = const() {"value":2939745}
  year_product:u64 = int.mul.wrap(year_scale,u32tmp)
  thirty_two:u64 = const() {"value":32}
  year_of_century:u64 = int.shr.checked(year_product,thirty_two)
  year_low:u64 = bit.and(year_product,u32_mask)
  quarter_day:u64 = call(year_low,year_scale) {"function":"timeconv_div_small_v1"}
  day_of_year:u64 = int.shr.checked(quarter_day,two)
  one_hundred:u64 = const() {"value":100}
  century_years:u64 = int.mul.wrap(one_hundred,century)
  computational_year:u64 = int.add.wrap(century_years,year_of_century)
  is_leap:u64 = call(century,year_of_century) {"function":"timeconv_leap_v1"}
  month_scale:u64 = const() {"value":2141}
  month_bias:u64 = const() {"value":132377}
  month_product:u64 = int.mul.wrap(month_scale,day_of_year)
  month_sum:u64 = int.add.wrap(month_product,month_bias)
  month_u32:u64 = bit.and(month_sum,u32_mask)
  sixteen:u64 = const() {"value":16}
  month:u64 = int.shr.checked(month_u32,sixteen)
  u16_mask:u64 = const() {"value":65535}
  day_low:u64 = bit.and(month_u32,u16_mask)
  day:u64 = call(day_low,month_scale) {"function":"timeconv_div_small_v1"}
  january_boundary:u64 = const() {"value":306}
  jan_or_feb:bool = compare.ge(day_of_year,january_boundary)
  branch jan_or_feb jan_feb(output,computational_year,month,day,day_of_year,hour,minute,second,weekday) march_dec(output,computational_year,month,day,day_of_year,hour,minute,second,weekday,is_leap)
block jan_feb(j_output:mutbuf,j_year:u64,j_month:u64,j_day:u64,j_day_of_year:u64,j_hour:u64,j_minute:u64,j_second:u64,j_weekday:u64)
  j_one:u64 = const() {"value":1}
  j_epoch:u64 = const() {"value":6313183731940000}
  j_next_year:u64 = int.add.wrap(j_year,j_one)
  j_gregorian_year:u64 = int.sub.wrap(j_next_year,j_epoch)
  j_twelve:u64 = const() {"value":12}
  j_gregorian_month:u64 = int.sub.wrap(j_month,j_twelve)
  j_306:u64 = const() {"value":306}
  j_gregorian_yday:u64 = int.sub.wrap(j_day_of_year,j_306)
  jump publish(j_output,j_gregorian_year,j_gregorian_month,j_day,j_gregorian_yday,j_hour,j_minute,j_second,j_weekday)
block march_dec(m_output:mutbuf,m_year:u64,m_month:u64,m_day:u64,m_day_of_year:u64,m_hour:u64,m_minute:u64,m_second:u64,m_weekday:u64,m_leap:u64)
  m_epoch:u64 = const() {"value":6313183731940000}
  m_gregorian_year:u64 = int.sub.wrap(m_year,m_epoch)
  m_59:u64 = const() {"value":59}
  m_year_prefix:u64 = int.add.wrap(m_59,m_leap)
  m_gregorian_yday:u64 = int.add.wrap(m_day_of_year,m_year_prefix)
  jump publish(m_output,m_gregorian_year,m_month,m_day,m_gregorian_yday,m_hour,m_minute,m_second,m_weekday)
block publish(p_output:mutbuf,p_year:u64,p_month:u64,p_day:u64,p_yday:u64,p_hour:u64,p_minute:u64,p_second:u64,p_weekday:u64)
  tm_year_base:u64 = const() {"value":1900}
  tm_year:u64 = int.sub.wrap(p_year,tm_year_base)
  day_one:u64 = const() {"value":1}
  tm_mday:u64 = int.add.wrap(p_day,day_one)
  at_hour:usize = const() {"value":8}
  _ = call(p_output,at_hour,p_hour) {"function":"timeconv_store_le32_v1"}
  at_minute:usize = const() {"value":4}
  _ = call(p_output,at_minute,p_minute) {"function":"timeconv_store_le32_v1"}
  at_second:usize = const() {"value":0}
  _ = call(p_output,at_second,p_second) {"function":"timeconv_store_le32_v1"}
  at_weekday:usize = const() {"value":32}
  _ = call(p_output,at_weekday,p_weekday) {"function":"timeconv_store_le32_v1"}
  at_year:usize = const() {"value":24}
  _ = call(p_output,at_year,tm_year) {"function":"timeconv_store_le64_v1"}
  at_month:usize = const() {"value":16}
  _ = call(p_output,at_month,p_month) {"function":"timeconv_store_le32_v1"}
  at_mday:usize = const() {"value":12}
  _ = call(p_output,at_mday,tm_mday) {"function":"timeconv_store_le32_v1"}
  at_yday:usize = const() {"value":36}
  _ = call(p_output,at_yday,p_yday) {"function":"timeconv_store_le32_v1"}
  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  refusal:u64 = const() {"value":18446744073709551594}
  ret(refusal)
end
fn timeconv_div_small_v1(numerator:u64,divisor:u64) -> (u64) effects(trap) entry(start)
block start(numerator:u64,divisor:u64)
  width:u64 = const() {"value":64}
  initial_q:u64 = const() {"value":0}
  initial_r:u64 = const() {"value":0}
  jump scan(numerator,divisor,width,initial_q,initial_r)
block scan(scan_n:u64,scan_d:u64,remaining:u64,quotient:u64,remainder:u64)
  scan_zero:u64 = const() {"value":0}
  more:bool = compare.gt(remaining,scan_zero)
  branch more step(scan_n,scan_d,remaining,quotient,remainder) done(quotient)
block step(step_n:u64,step_d:u64,step_count:u64,step_q:u64,step_r:u64)
  step_one:u64 = const() {"value":1}
  next_count:u64 = int.sub.wrap(step_count,step_one)
  shifted_n:u64 = int.shr.checked(step_n,next_count)
  next_bit:u64 = bit.and(shifted_n,step_one)
  twice_r:u64 = int.shl.checked(step_r,step_one)
  extended_r:u64 = bit.or(twice_r,next_bit)
  twice_q:u64 = int.shl.checked(step_q,step_one)
  subtract_needed:bool = compare.ge(extended_r,step_d)
  branch subtract_needed reduce(step_n,step_d,next_count,twice_q,extended_r) keep(step_n,step_d,next_count,twice_q,extended_r)
block reduce(reduce_n:u64,reduce_d:u64,reduce_count:u64,reduce_q:u64,reduce_r:u64)
  reduce_one:u64 = const() {"value":1}
  reduced_r:u64 = int.sub.wrap(reduce_r,reduce_d)
  increased_q:u64 = int.add.wrap(reduce_q,reduce_one)
  jump scan(reduce_n,reduce_d,reduce_count,increased_q,reduced_r)
block keep(keep_n:u64,keep_d:u64,keep_count:u64,keep_q:u64,keep_r:u64)
  jump scan(keep_n,keep_d,keep_count,keep_q,keep_r)
block done(final_q:u64)
  ret(final_q)
end
fn timeconv_sign_extend32_v1(raw:u64) -> (u64) effects() entry(start)
block start(raw:u64)
  low_mask:u64 = const() {"value":4294967295}
  sign_limit:u64 = const() {"value":2147483648}
  selected:u64 = bit.and(raw,low_mask)
  is_negative:bool = compare.ge(selected,sign_limit)
  branch is_negative negative(selected) positive(selected)
block negative(negative_value:u64)
  high_mask:u64 = const() {"value":18446744069414584320}
  extended:u64 = bit.or(negative_value,high_mask)
  ret(extended)
block positive(positive_value:u64)
  ret(positive_value)
end
fn timeconv_abs64_v1(raw_value:u64) -> (u64) effects() entry(start)
block start(raw_value:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  is_negative:bool = compare.ge(raw_value,sign_bit)
  branch is_negative negative(raw_value) positive(raw_value)
block negative(negative_value:u64)
  zero:u64 = const() {"value":0}
  magnitude:u64 = int.sub.wrap(zero,negative_value)
  ret(magnitude)
block positive(positive_value:u64)
  ret(positive_value)
end
fn timeconv_normalized_days_v1(raw_seconds:u64,raw_offset:u64) -> (u64) effects(trap) entry(start)
block start(raw_seconds:u64,raw_offset:u64)
  seconds_per_day:u64 = const() {"value":86400}
  sign_bit:u64 = const() {"value":9223372036854775808}
  magnitude:u64 = call(raw_seconds) {"function":"timeconv_abs64_v1"}
  unsigned_days:u64 = call(magnitude,seconds_per_day) {"function":"timeconv_div_small_v1"}
  day_product:u64 = int.mul.wrap(unsigned_days,seconds_per_day)
  unsigned_rem:u64 = int.sub.wrap(magnitude,day_product)
  seconds_negative:bool = compare.ge(raw_seconds,sign_bit)
  branch seconds_negative negative_seconds(unsigned_days,unsigned_rem,raw_offset) positive_seconds(unsigned_days,unsigned_rem,raw_offset)
block negative_seconds(neg_days:u64,neg_rem:u64,neg_offset:u64)
  negate_zero:u64 = const() {"value":0}
  signed_days:u64 = int.sub.wrap(negate_zero,neg_days)
  signed_rem:u64 = int.sub.wrap(negate_zero,neg_rem)
  jump adjust(signed_days,signed_rem,neg_offset)
block positive_seconds(pos_days:u64,pos_rem:u64,pos_offset:u64)
  jump adjust(pos_days,pos_rem,pos_offset)
block adjust(base_days:u64,base_rem:u64,offset_input:u64)
  signed_offset:u64 = call(offset_input) {"function":"timeconv_sign_extend32_v1"}
  combined_rem:u64 = int.add.wrap(base_rem,signed_offset)
  adjust_magnitude:u64 = call(combined_rem) {"function":"timeconv_abs64_v1"}
  adjust_day_size:u64 = const() {"value":86400}
  adjustment:u64 = call(adjust_magnitude,adjust_day_size) {"function":"timeconv_div_small_v1"}
  adjustment_product:u64 = int.mul.wrap(adjustment,adjust_day_size)
  adjustment_tail:u64 = int.sub.wrap(adjust_magnitude,adjustment_product)
  adjust_sign:u64 = const() {"value":9223372036854775808}
  adjust_negative:bool = compare.ge(combined_rem,adjust_sign)
  branch adjust_negative negative_adjustment(base_days,adjustment,adjustment_tail) positive_adjustment(base_days,adjustment)
block negative_adjustment(negative_days:u64,negative_adjust:u64,negative_tail:u64)
  truncated_days:u64 = int.sub.wrap(negative_days,negative_adjust)
  tail_zero:u64 = const() {"value":0}
  has_tail:bool = compare.ne(negative_tail,tail_zero)
  branch has_tail floor_adjustment(truncated_days) finished(truncated_days)
block floor_adjustment(floor_base:u64)
  floor_one:u64 = const() {"value":1}
  floor_days:u64 = int.sub.wrap(floor_base,floor_one)
  ret(floor_days)
block positive_adjustment(positive_days:u64,positive_adjust:u64)
  increased_days:u64 = int.add.wrap(positive_days,positive_adjust)
  ret(increased_days)
block finished(finished_days:u64)
  ret(finished_days)
end
fn timeconv_weekday_v1(day_number:u64) -> (u64) effects(trap) entry(start)
block start(day_number:u64)
  thursday:u64 = const() {"value":4}
  week:u64 = const() {"value":7}
  relative:u64 = int.add.wrap(day_number,thursday)
  magnitude:u64 = call(relative) {"function":"timeconv_abs64_v1"}
  quotient:u64 = call(magnitude,week) {"function":"timeconv_div_small_v1"}
  full_weeks:u64 = int.mul.wrap(quotient,week)
  residual:u64 = int.sub.wrap(magnitude,full_weeks)
  sign:u64 = const() {"value":9223372036854775808}
  negative:bool = compare.ge(relative,sign)
  branch negative before_epoch(residual) done(residual)
block before_epoch(before_residual:u64)
  zero:u64 = const() {"value":0}
  exact_week:bool = compare.eq(before_residual,zero)
  branch exact_week done(before_residual) complement(before_residual)
block complement(complement_input:u64)
  seven:u64 = const() {"value":7}
  positive_weekday:u64 = int.sub.wrap(seven,complement_input)
  ret(positive_weekday)
block done(final_weekday:u64)
  ret(final_weekday)
end
fn timeconv_leap_v1(century:u64,year_of_century:u64) -> (u64) effects() entry(start)
block start(century:u64,year_of_century:u64)
  zero:u64 = const() {"value":0}
  century_start:bool = compare.eq(year_of_century,zero)
  branch century_start from_century(century) from_year(year_of_century)
block from_century(century_value:u64)
  jump test_four(century_value)
block from_year(year_value:u64)
  jump test_four(year_value)
block test_four(dividend:u64)
  three:u64 = const() {"value":3}
  rem:u64 = bit.and(dividend,three)
  zero_rem:u64 = const() {"value":0}
  divisible:bool = compare.eq(rem,zero_rem)
  branch divisible leap() ordinary()
block leap()
  leap_value:u64 = const() {"value":1}
  ret(leap_value)
block ordinary()
  ordinary_value:u64 = const() {"value":0}
  ret(ordinary_value)
end
fn timeconv_store_le32_v1(view:mutbuf,offset:usize,value:u64) -> () effects(write,trap) entry(start)
block start(view:mutbuf,offset:usize,value:u64)
  delta_0:usize = const() {"value":0}
  address_0:usize = int.add.wrap(offset,delta_0)
  shift_0:u64 = const() {"value":0}
  shifted_0:u64 = int.shr.checked(value,shift_0)
  octet_0:u8 = int.cast(shifted_0) {"mode":"wrap"}
  _ = buffer.store(view,address_0,octet_0)
  delta_1:usize = const() {"value":1}
  address_1:usize = int.add.wrap(offset,delta_1)
  shift_1:u64 = const() {"value":8}
  shifted_1:u64 = int.shr.checked(value,shift_1)
  octet_1:u8 = int.cast(shifted_1) {"mode":"wrap"}
  _ = buffer.store(view,address_1,octet_1)
  delta_2:usize = const() {"value":2}
  address_2:usize = int.add.wrap(offset,delta_2)
  shift_2:u64 = const() {"value":16}
  shifted_2:u64 = int.shr.checked(value,shift_2)
  octet_2:u8 = int.cast(shifted_2) {"mode":"wrap"}
  _ = buffer.store(view,address_2,octet_2)
  delta_3:usize = const() {"value":3}
  address_3:usize = int.add.wrap(offset,delta_3)
  shift_3:u64 = const() {"value":24}
  shifted_3:u64 = int.shr.checked(value,shift_3)
  octet_3:u8 = int.cast(shifted_3) {"mode":"wrap"}
  _ = buffer.store(view,address_3,octet_3)
  ret()
end
fn timeconv_store_le64_v1(view:mutbuf,offset:usize,value:u64) -> () effects(write,trap) entry(start)
block start(view:mutbuf,offset:usize,value:u64)
  delta_0:usize = const() {"value":0}
  address_0:usize = int.add.wrap(offset,delta_0)
  shift_0:u64 = const() {"value":0}
  shifted_0:u64 = int.shr.checked(value,shift_0)
  octet_0:u8 = int.cast(shifted_0) {"mode":"wrap"}
  _ = buffer.store(view,address_0,octet_0)
  delta_1:usize = const() {"value":1}
  address_1:usize = int.add.wrap(offset,delta_1)
  shift_1:u64 = const() {"value":8}
  shifted_1:u64 = int.shr.checked(value,shift_1)
  octet_1:u8 = int.cast(shifted_1) {"mode":"wrap"}
  _ = buffer.store(view,address_1,octet_1)
  delta_2:usize = const() {"value":2}
  address_2:usize = int.add.wrap(offset,delta_2)
  shift_2:u64 = const() {"value":16}
  shifted_2:u64 = int.shr.checked(value,shift_2)
  octet_2:u8 = int.cast(shifted_2) {"mode":"wrap"}
  _ = buffer.store(view,address_2,octet_2)
  delta_3:usize = const() {"value":3}
  address_3:usize = int.add.wrap(offset,delta_3)
  shift_3:u64 = const() {"value":24}
  shifted_3:u64 = int.shr.checked(value,shift_3)
  octet_3:u8 = int.cast(shifted_3) {"mode":"wrap"}
  _ = buffer.store(view,address_3,octet_3)
  delta_4:usize = const() {"value":4}
  address_4:usize = int.add.wrap(offset,delta_4)
  shift_4:u64 = const() {"value":32}
  shifted_4:u64 = int.shr.checked(value,shift_4)
  octet_4:u8 = int.cast(shifted_4) {"mode":"wrap"}
  _ = buffer.store(view,address_4,octet_4)
  delta_5:usize = const() {"value":5}
  address_5:usize = int.add.wrap(offset,delta_5)
  shift_5:u64 = const() {"value":40}
  shifted_5:u64 = int.shr.checked(value,shift_5)
  octet_5:u8 = int.cast(shifted_5) {"mode":"wrap"}
  _ = buffer.store(view,address_5,octet_5)
  delta_6:usize = const() {"value":6}
  address_6:usize = int.add.wrap(offset,delta_6)
  shift_6:u64 = const() {"value":48}
  shifted_6:u64 = int.shr.checked(value,shift_6)
  octet_6:u8 = int.cast(shifted_6) {"mode":"wrap"}
  _ = buffer.store(view,address_6,octet_6)
  delta_7:usize = const() {"value":7}
  address_7:usize = int.add.wrap(offset,delta_7)
  shift_7:u64 = const() {"value":56}
  shifted_7:u64 = int.shr.checked(value,shift_7)
  octet_7:u8 = int.cast(shifted_7) {"mode":"wrap"}
  _ = buffer.store(view,address_7,octet_7)
  ret()
end
"""

ABI_JSON = r"""{
  "schema": "heptakernel.native-linux-timeconv-v1-abi.v1",
  "profile": "hepta.hia.program.disjoint.v1",
  "source": "src/linux_timeconv_v1.hepta",
  "source_identity": {
    "path": "src/linux_timeconv_v1.hepta",
    "bytes": 16878,
    "sha256": "122986db3adb31c15e7b14cc464e6c5e451e26386f28d4e5181f3e9279cda9be",
    "git_blob": "b99aa49005019bd34ffe2c57f9df9193e15fd8a5",
    "mode": 420,
    "functions": 9,
    "blocks": 38,
    "status": "SOURCE_WRITTEN_UNEXECUTED"
  },
  "author": "tools/author_linux_timeconv_v1.py",
  "linux_reference": {
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "lock": "compatibility/native-linux-timeconv-v1-linux-source-lock.json",
    "lock_sha256": "c1199d90c70179027dc3f71e300d488b86c775dfa03d3d6c378ed512713b1247",
    "function": "time64_to_tm",
    "prototype": "void time64_to_tm(time64_t totalsecs, int offset, struct tm *result)"
  },
  "compiler_lock": "compatibility/hia-link-disjoint-toolchain-lock.json",
  "exports": [
    {
      "name": "native_linux_time64_to_tm_v1",
      "parameters": [
        "result:mutbuf",
        "raw_seconds:u64",
        "raw_offset:u64"
      ],
      "parameter_codes": [
        7,
        1,
        1
      ],
      "result": "u64",
      "result_code": 1,
      "metadata_contract": 1,
      "effects": [
        "write",
        "trap"
      ],
      "effect_mask": 12,
      "scalar_register_words": 4
    }
  ],
  "imports": [],
  "export_count": 1,
  "import_count": 0,
  "integer_contract": {
    "seconds": "All raw u64 words denote the original two's-complement signed64 time64_t.",
    "offset": "Select low32, interpret as the original signed int32; ignore all high32 bits.",
    "normalization": "Preserve original truncating signed division and offset normalization. HIA computes normalized days before obtaining remainder by modular subtraction, so seconds+offset is never treated as a signed64 value.",
    "internal_unsigned_operations": "Preserve the original u32/u16 reductions and u64 add/multiply/subtract semantics.",
    "year": "Full LP64 signed long tm_year; no int32 truncation or saturation.",
    "calendar": "Exact pinned Linux Gregorian computational-calendar formula, including negative and extreme time64_t values; no userspace timezone or leap-second table."
  },
  "output": {
    "root_count": 1,
    "exclusive": true,
    "min_bytes": 40,
    "max_capture_bytes": "9223372036854775807",
    "shape_refusal_status_u64": "18446744073709551594",
    "success_status_u64": 0,
    "endianness": "little",
    "layout": "Linux x86-64 LP64 struct tm",
    "alignment_required_by_HIA": 1,
    "alignment_required_by_original_C": 8,
    "fields": [
      [
        "tm_sec",
        0,
        4,
        "signed-int32"
      ],
      [
        "tm_min",
        4,
        4,
        "signed-int32"
      ],
      [
        "tm_hour",
        8,
        4,
        "signed-int32"
      ],
      [
        "tm_mday",
        12,
        4,
        "signed-int32"
      ],
      [
        "tm_mon",
        16,
        4,
        "signed-int32"
      ],
      [
        "tm_year",
        24,
        8,
        "signed-long64"
      ],
      [
        "tm_wday",
        32,
        4,
        "signed-int32"
      ],
      [
        "tm_yday",
        36,
        4,
        "signed-int32"
      ]
    ],
    "preserved_padding": [
      [
        20,
        24
      ]
    ],
    "all_outside_bytes_unchanged": true,
    "refusal": "Validate the complete output extent before every store; invalid raw NULL metadata has no dereference.",
    "status_is_separate_from_calendar_data": true
  },
  "c_reference": {
    "export": "oracle_time64_to_tm",
    "parameters": [
      "signed-long-long64",
      "signed-int32",
      "mutable-void-pointer"
    ],
    "result": "void",
    "output_is_actual_original_struct": true,
    "hidden_original_symbols_required": true,
    "source_only": true
  },
  "authorship": {
    "functions": 9,
    "blocks": 38,
    "buffer_reads": 0,
    "small_divisor_helper": "Private 64-step unsigned restoring division, used only with fixed positive divisors at most 2939745; no imported arithmetic or compiler replacement.",
    "published_source_untouched": true
  },
  "excluded": [
    "hardware clock reads",
    "RTC device access",
    "timekeeper ownership",
    "timer delivery",
    "timezone and daylight-saving rule lookup",
    "syscalls or usercopy",
    "SMP and locking",
    "default runtime adoption"
  ],
  "default_runtime_integrated": false,
  "full_linux_acceptance": "HOLD",
  "qualification": "SOURCE_PREPARED_UNEXECUTED"
}
"""

def source():
    return SOURCE_TEXT


def abi():
    return json.loads(ABI_JSON)


def _params(value):
    if not value:
        return []
    return [tuple(part.strip().split(":")) for part in value.split(",")]


def structure(text):
    lines = text.splitlines()
    if lines[:2] != [
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(native_linux_time64_to_tm_v1)",
    ]:
        raise ValueError("HIA profile/export header differs")
    functions = {}
    current = None
    block = None
    for line in lines[2:]:
        if line.startswith("fn "):
            if current is not None:
                raise ValueError("Nested HIA function")
            match = re.fullmatch(
                r"fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\) entry\((\w+)\)", line
            )
            if not match or match[1] in functions:
                raise ValueError("Invalid or duplicate function")
            current = {"parameters": _params(match[2]), "result": match[3],
                       "effects": set(filter(None, match[4].split(","))),
                       "entry": match[5], "blocks": {}, "definitions": set()}
            functions[match[1]] = current
            block = None
        elif line.startswith("block "):
            if current is None:
                raise ValueError("Block outside function")
            match = re.fullmatch(r"block (\w+)\((.*?)\)", line)
            if not match or match[1] in current["blocks"]:
                raise ValueError("Invalid or duplicate block")
            block = {"parameters": _params(match[2]), "instructions": []}
            current["blocks"][match[1]] = block
            for name, kind in block["parameters"]:
                if name in current["definitions"]:
                    raise ValueError("Function-wide duplicate SSA parameter: " + name)
                current["definitions"].add(name)
        elif line == "end":
            if current is None or block is None:
                raise ValueError("Unbalanced function end")
            current = block = None
        elif line.startswith("  ") and current is not None and block is not None:
            block["instructions"].append(line.strip())
            match = re.match(r"(\w+):(\w+) = ", line.strip())
            if match:
                if match[1] in current["definitions"]:
                    raise ValueError("Function-wide duplicate SSA value: " + match[1])
                current["definitions"].add(match[1])
        else:
            raise ValueError("Unrecognized HIA source line: " + line)
    if current is not None or len(functions) != 9:
        raise ValueError("Incomplete function inventory")
    call_graph = {}
    block_count = 0
    for name, function in functions.items():
        blocks = function["blocks"]
        if function["entry"] not in blocks:
            raise ValueError("Missing function entry")
        if blocks[function["entry"]]["parameters"] != function["parameters"]:
            raise ValueError("Entry parameters differ")
        edges = {}
        calls = set()
        for label, item in blocks.items():
            block_count += 1
            local = dict(item["parameters"])
            instructions = item["instructions"]
            if not instructions:
                raise ValueError("Empty block")
            for instruction in instructions[:-1]:
                match = re.fullmatch(r"(?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?", instruction)
                if not match:
                    raise ValueError("Invalid typed instruction: " + instruction)
                destination, result_type, discard, operation, argument_text, attributes_text = match.groups()
                arguments = [] if not argument_text else argument_text.split(",")
                if any(argument not in local for argument in arguments):
                    raise ValueError("Use outside block SSA scope: " + instruction)
                attributes = json.loads(attributes_text) if attributes_text else {}
                if operation == "call":
                    target = attributes.get("function")
                    if target not in functions:
                        raise ValueError("Unknown helper")
                    expected = functions[target]
                    if [local[x] for x in arguments] != [kind for _, kind in expected["parameters"]]:
                        raise ValueError("Call parameter types differ: " + instruction)
                    if ("" if discard else result_type) != expected["result"]:
                        raise ValueError("Call result type differs: " + instruction)
                    if not expected["effects"].issubset(function["effects"]):
                        raise ValueError("Callee effects not declared")
                    calls.add(target)
                elif operation == "buffer.store":
                    if not discard or [local[x] for x in arguments] != ["mutbuf", "usize", "u8"]:
                        raise ValueError("Store transport differs")
                    if "write" not in function["effects"]:
                        raise ValueError("Store without write effect")
                elif operation not in {
                    "const", "buffer.len", "compare.ge", "compare.le", "compare.gt",
                    "compare.eq", "compare.ne", "bool.and", "bit.and", "bit.or",
                    "int.add.wrap", "int.sub.wrap", "int.mul.wrap",
                    "int.shl.checked", "int.shr.checked", "int.cast",
                }:
                    raise ValueError("Unexpected HIA primitive")
                if destination is not None:
                    local[destination] = result_type
            terminator = instructions[-1]
            successors = []
            if terminator.startswith("ret(") and terminator.endswith(")"):
                arguments = terminator[4:-1].split(",") if terminator[4:-1] else []
                if any(x not in local for x in arguments):
                    raise ValueError("Return outside scope")
                expected = [] if not function["result"] else [function["result"]]
                if [local[x] for x in arguments] != expected:
                    raise ValueError("Return type differs")
            elif terminator.startswith("jump "):
                successors = [terminator[5:]]
            elif terminator.startswith("branch "):
                condition, *successors = terminator[7:].split(" ")
                if local.get(condition) != "bool" or len(successors) != 2:
                    raise ValueError("Branch condition differs")
            else:
                raise ValueError("Missing control-flow terminator")
            destinations = []
            for successor in successors:
                match = re.fullmatch(r"(\w+)\((.*?)\)", successor)
                if not match or match[1] not in blocks:
                    raise ValueError("Unknown control-flow destination")
                arguments = match[2].split(",") if match[2] else []
                if any(x not in local for x in arguments):
                    raise ValueError("Edge uses out-of-scope value")
                if [local[x] for x in arguments] != [kind for _, kind in blocks[match[1]]["parameters"]]:
                    raise ValueError("Edge parameter types differ")
                destinations.append(match[1])
            edges[label] = destinations
        reached = set()
        pending = [function["entry"]]
        while pending:
            label = pending.pop()
            if label not in reached:
                reached.add(label)
                pending.extend(edges[label])
        if reached != set(blocks):
            raise ValueError("Unreachable HIA blocks")
        call_graph[name] = sorted(calls)
    reachable = set()
    pending = ["native_linux_time64_to_tm_v1"]
    while pending:
        name = pending.pop()
        if name not in reachable:
            reachable.add(name)
            pending.extend(call_graph[name])
    if reachable != set(functions) or block_count != 38:
        raise ValueError("Unreachable helper or wrong block inventory")
    return {"functions": len(functions), "blocks": block_count,
            "exports": 1, "physical_export_words": 4, "call_graph": call_graph}


def source_paths():
    return [ROOT / path for path in (SOURCE, ABI, LOCK, LICENSE, AUTHOR)]


def check():
    generated = source().encode()
    if (ROOT / SOURCE).read_bytes() != generated:
        raise ValueError("Authored HIA file changed")
    if json.loads((ROOT / ABI).read_text()) != abi():
        raise ValueError("Authored ABI changed")
    if hashlib.sha256((ROOT / LOCK).read_bytes()).hexdigest() != LOCK_SHA256:
        raise ValueError("Exact upstream source lock changed")
    report = structure(source())
    report.update(schema="heptakernel.native-linux-timeconv-v1-source.v1",
                  status="SOURCE_PASS", source_bytes=len(generated),
                  source_sha256=hashlib.sha256(generated).hexdigest(),
                  C_compilations=0, C_target_calls=0, HIA_compilations=0,
                  HIA_target_calls=0, guest_executions=0,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.write:
        (ROOT / SOURCE).write_text(source())
        (ROOT / ABI).write_text(ABI_JSON)
    result = check()
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
