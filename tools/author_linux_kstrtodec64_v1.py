#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded unsigned/signed decimal64 conversions; source-only operations."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_kstrtodec64_v1.hepta"
ABI=ROOT/"compatibility/native-linux-kstrtodec64-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-kstrtodec64-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/kstrtodec64_v1_locked"
PARENT=ROOT/"tests/fixtures/linux_kstrtodec64_v1/kstrtoull-parent.hepta.txt"
PARENT_GIT="a87252559eed7a75df1cb85fc1a9c509abd03924"
PARENT_SHA="7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88"
PARENT_COMMIT="6a524085989e5029d0ada56cccd2310ae106eebe"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
EXPORTS=("native_linux_kstrtoudec64_v1","native_linux_kstrtodec64_v1")
EXPORT=EXPORTS[0]
CONVERTER="kstrtodec64_v1_convert"
HELPERS=("kstrtodec64_v1_nul","kstrtodec64_v1_at")
VARIANTS=("correct","drop-fraction","retain-scale-high32","reject-int64-min")
MASK64=(1<<64)-1
MASK32=(1<<32)-1
EINVAL=(-22)&MASK64
ERANGE=(-34)&MASK64
MAX_CAPTURE=4096
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=[
  [
    "include/linux/args.h",
    1021,
    "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd"
  ],
  [
    "include/linux/ctype.h",
    1912,
    "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
  ],
  [
    "include/linux/errno.h",
    1481,
    "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  ],
  [
    "include/linux/kstrtox.h",
    6840,
    "b41b9736886ff043f13bceb676e829603f128548",
    "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171"
  ],
  [
    "include/linux/math.h",
    6091,
    "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  ],
  [
    "include/linux/overflow.h",
    20051,
    "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  ],
  [
    "include/linux/types.h",
    7039,
    "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  ],
  [
    "include/uapi/asm-generic/errno-base.h",
    1612,
    "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  ],
  [
    "lib/ctype.c",
    1426,
    "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
  ],
  [
    "lib/kstrtox.c",
    14368,
    "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8"
  ],
  [
    "lib/kstrtox.h",
    833,
    "73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b",
    "7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c"
  ],
  [
    "lib/math/int_pow.c",
    629,
    "0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c",
    "10275c5f460e7d053a46b1847d5bf4dc9ee01d2dd74bbff8b2d3e01197b668f3"
  ],
  [
    "lib/test-kstrtox.c",
    22514,
    "9255234752db0314ee34d730788636e79792ddb1",
    "44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab"
  ]
]
MUTATIONS={
  "drop-fraction": [
    "  v53:bool = compare.lt(v52,fraction_loop_scale)",
    "  v53:bool = compare.lt(v52,v52)"
  ],
  "retain-scale-high32": [
    "  v9:u64 = bit.and(normalize_raw_scale,v8)",
    "  v9:u64 = bit.or(normalize_raw_scale,normalize_raw_scale)"
  ],
  "reject-int64-min": [
    "  v117:u64 = const() {\"value\":9223372036854775808}",
    "  v117:u64 = const() {\"value\":9223372036854775807}"
  ]
}
CORRECT_TEMPLATE="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtoudec64_v1,native_linux_kstrtodec64_v1)\nfn native_linux_kstrtoudec64_v1(captured:readbuf,raw_scale:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_scale:u64,output:mutbuf)\n  v0:u64 = const() {\"value\":0}\n  v1:u64 = call(captured,raw_scale,output,v0) {\"function\":\"kstrtodec64_v1_convert\"}\n  ret(v1)\nend\nfn native_linux_kstrtodec64_v1(captured:readbuf,raw_scale:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_scale:u64,output:mutbuf)\n  v0:u64 = const() {\"value\":1}\n  v1:u64 = call(captured,raw_scale,output,v0) {\"function\":\"kstrtodec64_v1_convert\"}\n  ret(v1)\nend\nfn kstrtodec64_v1_convert(input:readbuf,raw_scale:u64,output:mutbuf,signed:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(input:readbuf,raw_scale:u64,output:mutbuf,signed:u64)\n  v0:usize = buffer.len(output)\n  v1:usize = const() {\"value\":8}\n  v2:bool = compare.eq(v0,v1)\n  branch v2 capture_shape(input,raw_scale,output,signed) invalid()\nblock capture_shape(capture_shape_input:readbuf,capture_shape_raw_scale:u64,capture_shape_output:mutbuf,capture_shape_signed:u64)\n  v3:usize = buffer.len(capture_shape_input)\n  v4:usize = const() {\"value\":0}\n  v5:bool = compare.gt(v3,v4)\n  branch v5 capture_extent(capture_shape_input,capture_shape_raw_scale,capture_shape_output,capture_shape_signed,v3) invalid()\nblock capture_extent(capture_extent_input:readbuf,capture_extent_raw_scale:u64,capture_extent_output:mutbuf,capture_extent_signed:u64,capture_extent_length:usize)\n  v6:usize = const() {\"value\":4096}\n  v7:bool = compare.le(capture_extent_length,v6)\n  branch v7 normalize(capture_extent_input,capture_extent_raw_scale,capture_extent_output,capture_extent_signed) invalid()\nblock normalize(normalize_input:readbuf,normalize_raw_scale:u64,normalize_output:mutbuf,normalize_signed:u64)\n  v8:u64 = const() {\"value\":4294967295}\n  v9:u64 = bit.and(normalize_raw_scale,v8)\n  v10:u64 = call(normalize_input) {\"function\":\"kstrtodec64_v1_nul\"}\n  v11:u64 = const() {\"value\":18446744073709551615}\n  v12:bool = compare.ne(v10,v11)\n  branch v12 sign(normalize_input,normalize_output,v10,v9,normalize_signed) invalid()\nblock sign(sign_input:readbuf,sign_output:mutbuf,sign_end:u64,sign_scale:u64,sign_signed:u64)\n  v13:u64 = const() {\"value\":0}\n  v14:u64 = call(sign_input,sign_end,v13) {\"function\":\"kstrtodec64_v1_at\"}\n  v15:u64 = const() {\"value\":45}\n  v16:bool = compare.eq(v14,v15)\n  branch v16 minus(sign_input,sign_output,sign_end,sign_scale,sign_signed) plus(sign_input,sign_output,sign_end,sign_scale,sign_signed,v14)\nblock minus(minus_input:readbuf,minus_output:mutbuf,minus_end:u64,minus_scale:u64,minus_signed:u64)\n  v17:u64 = const() {\"value\":0}\n  v18:bool = compare.ne(minus_signed,v17)\n  branch v18 negative(minus_input,minus_output,minus_end,minus_scale,minus_signed) invalid()\nblock negative(negative_input:readbuf,negative_output:mutbuf,negative_end:u64,negative_scale:u64,negative_signed:u64)\n  v19:u64 = const() {\"value\":1}\n  jump integer_start(negative_input,negative_output,negative_end,negative_scale,negative_signed,v19,v19)\nblock plus(plus_input:readbuf,plus_output:mutbuf,plus_end:u64,plus_scale:u64,plus_signed:u64,plus_character:u64)\n  v20:u64 = const() {\"value\":43}\n  v21:bool = compare.eq(plus_character,v20)\n  branch v21 after_plus(plus_input,plus_output,plus_end,plus_scale,plus_signed) unsigned_start(plus_input,plus_output,plus_end,plus_scale,plus_signed)\nblock after_plus(after_plus_input:readbuf,after_plus_output:mutbuf,after_plus_end:u64,after_plus_scale:u64,after_plus_signed:u64)\n  v22:u64 = const() {\"value\":0}\n  v23:u64 = const() {\"value\":1}\n  jump integer_start(after_plus_input,after_plus_output,after_plus_end,after_plus_scale,after_plus_signed,v22,v23)\nblock unsigned_start(unsigned_start_input:readbuf,unsigned_start_output:mutbuf,unsigned_start_end:u64,unsigned_start_scale:u64,unsigned_start_signed:u64)\n  v24:u64 = const() {\"value\":0}\n  jump integer_start(unsigned_start_input,unsigned_start_output,unsigned_start_end,unsigned_start_scale,unsigned_start_signed,v24,v24)\nblock integer_start(integer_start_input:readbuf,integer_start_output:mutbuf,integer_start_end:u64,integer_start_scale:u64,integer_start_signed:u64,integer_start_negative:u64,integer_start_first:u64)\n  v25:u64 = const() {\"value\":0}\n  jump integer_loop(integer_start_input,integer_start_output,integer_start_end,integer_start_scale,integer_start_signed,integer_start_negative,integer_start_first,integer_start_first,v25,v25)\nblock integer_loop(integer_loop_input:readbuf,integer_loop_output:mutbuf,integer_loop_end:u64,integer_loop_scale:u64,integer_loop_signed:u64,integer_loop_negative:u64,integer_loop_first:u64,integer_loop_index:u64,integer_loop_value:u64,integer_loop_overflow:u64)\n  v26:u64 = call(integer_loop_input,integer_loop_end,integer_loop_index) {\"function\":\"kstrtodec64_v1_at\"}\n  v27:u64 = const() {\"value\":48}\n  v28:u64 = int.sub.wrap(v26,v27)\n  v29:u64 = const() {\"value\":9}\n  v30:bool = compare.le(v28,v29)\n  branch v30 integer_bound(integer_loop_input,integer_loop_output,integer_loop_end,integer_loop_scale,integer_loop_signed,integer_loop_negative,integer_loop_first,integer_loop_index,integer_loop_value,integer_loop_overflow,v28) integer_finish(integer_loop_input,integer_loop_output,integer_loop_end,integer_loop_scale,integer_loop_signed,integer_loop_negative,integer_loop_first,integer_loop_index,integer_loop_value,integer_loop_overflow,v26)\nblock integer_bound(integer_bound_input:readbuf,integer_bound_output:mutbuf,integer_bound_end:u64,integer_bound_scale:u64,integer_bound_signed:u64,integer_bound_negative:u64,integer_bound_first:u64,integer_bound_index:u64,integer_bound_value:u64,integer_bound_overflow:u64,integer_bound_digit:u64)\n  v31:u64 = const() {\"value\":1844674407370955161}\n  v32:bool = compare.gt(integer_bound_value,v31)\n  branch v32 integer_saturate(integer_bound_input,integer_bound_output,integer_bound_end,integer_bound_scale,integer_bound_signed,integer_bound_negative,integer_bound_first,integer_bound_index,integer_bound_value,integer_bound_overflow) integer_equal(integer_bound_input,integer_bound_output,integer_bound_end,integer_bound_scale,integer_bound_signed,integer_bound_negative,integer_bound_first,integer_bound_index,integer_bound_value,integer_bound_overflow,integer_bound_digit,v31)\nblock integer_equal(integer_equal_input:readbuf,integer_equal_output:mutbuf,integer_equal_end:u64,integer_equal_scale:u64,integer_equal_signed:u64,integer_equal_negative:u64,integer_equal_first:u64,integer_equal_index:u64,integer_equal_value:u64,integer_equal_overflow:u64,integer_equal_digit:u64,integer_equal_limit:u64)\n  v33:bool = compare.eq(integer_equal_value,integer_equal_limit)\n  branch v33 integer_last(integer_equal_input,integer_equal_output,integer_equal_end,integer_equal_scale,integer_equal_signed,integer_equal_negative,integer_equal_first,integer_equal_index,integer_equal_value,integer_equal_overflow,integer_equal_digit) integer_accept(integer_equal_input,integer_equal_output,integer_equal_end,integer_equal_scale,integer_equal_signed,integer_equal_negative,integer_equal_first,integer_equal_index,integer_equal_value,integer_equal_overflow,integer_equal_digit)\nblock integer_last(integer_last_input:readbuf,integer_last_output:mutbuf,integer_last_end:u64,integer_last_scale:u64,integer_last_signed:u64,integer_last_negative:u64,integer_last_first:u64,integer_last_index:u64,integer_last_value:u64,integer_last_overflow:u64,integer_last_digit:u64)\n  v34:u64 = const() {\"value\":5}\n  v35:bool = compare.gt(integer_last_digit,v34)\n  branch v35 integer_saturate(integer_last_input,integer_last_output,integer_last_end,integer_last_scale,integer_last_signed,integer_last_negative,integer_last_first,integer_last_index,integer_last_value,integer_last_overflow) integer_accept(integer_last_input,integer_last_output,integer_last_end,integer_last_scale,integer_last_signed,integer_last_negative,integer_last_first,integer_last_index,integer_last_value,integer_last_overflow,integer_last_digit)\nblock integer_accept(integer_accept_input:readbuf,integer_accept_output:mutbuf,integer_accept_end:u64,integer_accept_scale:u64,integer_accept_signed:u64,integer_accept_negative:u64,integer_accept_first:u64,integer_accept_index:u64,integer_accept_value:u64,integer_accept_overflow:u64,integer_accept_digit:u64)\n  v36:u64 = const() {\"value\":10}\n  v37:u64 = int.mul.wrap(integer_accept_value,v36)\n  v38:u64 = int.add.wrap(v37,integer_accept_digit)\n  v39:u64 = const() {\"value\":1}\n  v40:u64 = int.add.wrap(integer_accept_index,v39)\n  jump integer_loop(integer_accept_input,integer_accept_output,integer_accept_end,integer_accept_scale,integer_accept_signed,integer_accept_negative,integer_accept_first,v40,v38,integer_accept_overflow)\nblock integer_saturate(integer_saturate_input:readbuf,integer_saturate_output:mutbuf,integer_saturate_end:u64,integer_saturate_scale:u64,integer_saturate_signed:u64,integer_saturate_negative:u64,integer_saturate_first:u64,integer_saturate_index:u64,integer_saturate_value:u64,integer_saturate_overflow:u64)\n  v41:u64 = const() {\"value\":1}\n  v42:u64 = int.add.wrap(integer_saturate_index,v41)\n  v43:u64 = const() {\"value\":18446744073709551615}\n  jump integer_loop(integer_saturate_input,integer_saturate_output,integer_saturate_end,integer_saturate_scale,integer_saturate_signed,integer_saturate_negative,integer_saturate_first,v42,v43,v41)\nblock integer_finish(integer_finish_input:readbuf,integer_finish_output:mutbuf,integer_finish_end:u64,integer_finish_scale:u64,integer_finish_signed:u64,integer_finish_negative:u64,integer_finish_first:u64,integer_finish_index:u64,integer_finish_value:u64,integer_finish_overflow:u64,integer_finish_character:u64)\n  v44:u64 = const() {\"value\":0}\n  v45:bool = compare.ne(integer_finish_overflow,v44)\n  branch v45 range_error() dot(integer_finish_input,integer_finish_output,integer_finish_end,integer_finish_scale,integer_finish_signed,integer_finish_negative,integer_finish_first,integer_finish_index,integer_finish_value,integer_finish_character)\nblock dot(dot_input:readbuf,dot_output:mutbuf,dot_end:u64,dot_scale:u64,dot_signed:u64,dot_negative:u64,dot_first:u64,dot_index:u64,dot_value:u64,dot_character:u64)\n  v46:u64 = int.sub.wrap(dot_index,dot_first)\n  v47:u64 = const() {\"value\":46}\n  v48:bool = compare.eq(dot_character,v47)\n  branch v48 after_dot(dot_input,dot_output,dot_end,dot_scale,dot_signed,dot_negative,v46,dot_index,dot_value) fraction_start(dot_input,dot_output,dot_end,dot_scale,dot_signed,dot_negative,v46,dot_index,dot_value)\nblock after_dot(after_dot_input:readbuf,after_dot_output:mutbuf,after_dot_end:u64,after_dot_scale:u64,after_dot_signed:u64,after_dot_negative:u64,after_dot_integer_count:u64,after_dot_index:u64,after_dot_value:u64)\n  v49:u64 = const() {\"value\":1}\n  v50:u64 = int.add.wrap(after_dot_index,v49)\n  jump fraction_start(after_dot_input,after_dot_output,after_dot_end,after_dot_scale,after_dot_signed,after_dot_negative,after_dot_integer_count,v50,after_dot_value)\nblock fraction_start(fraction_start_input:readbuf,fraction_start_output:mutbuf,fraction_start_end:u64,fraction_start_scale:u64,fraction_start_signed:u64,fraction_start_negative:u64,fraction_start_integer_count:u64,fraction_start_index:u64,fraction_start_value:u64)\n  v51:u64 = const() {\"value\":0}\n  jump fraction_loop(fraction_start_input,fraction_start_output,fraction_start_end,fraction_start_scale,fraction_start_signed,fraction_start_negative,fraction_start_integer_count,fraction_start_index,fraction_start_index,fraction_start_value,v51)\nblock fraction_loop(fraction_loop_input:readbuf,fraction_loop_output:mutbuf,fraction_loop_end:u64,fraction_loop_scale:u64,fraction_loop_signed:u64,fraction_loop_negative:u64,fraction_loop_integer_count:u64,fraction_loop_fraction_start:u64,fraction_loop_index:u64,fraction_loop_value:u64,fraction_loop_overflow:u64)\n  v52:u64 = int.sub.wrap(fraction_loop_index,fraction_loop_fraction_start)\n  v53:bool = compare.lt(v52,fraction_loop_scale)\n  branch v53 fraction_character(fraction_loop_input,fraction_loop_output,fraction_loop_end,fraction_loop_scale,fraction_loop_signed,fraction_loop_negative,fraction_loop_integer_count,fraction_loop_fraction_start,fraction_loop_index,fraction_loop_value,fraction_loop_overflow) fraction_finish(fraction_loop_input,fraction_loop_output,fraction_loop_end,fraction_loop_scale,fraction_loop_signed,fraction_loop_negative,fraction_loop_integer_count,fraction_loop_fraction_start,fraction_loop_index,fraction_loop_value,fraction_loop_overflow)\nblock fraction_character(fraction_character_input:readbuf,fraction_character_output:mutbuf,fraction_character_end:u64,fraction_character_scale:u64,fraction_character_signed:u64,fraction_character_negative:u64,fraction_character_integer_count:u64,fraction_character_fraction_start:u64,fraction_character_index:u64,fraction_character_value:u64,fraction_character_overflow:u64)\n  v54:u64 = call(fraction_character_input,fraction_character_end,fraction_character_index) {\"function\":\"kstrtodec64_v1_at\"}\n  v55:u64 = const() {\"value\":48}\n  v56:u64 = int.sub.wrap(v54,v55)\n  v57:u64 = const() {\"value\":9}\n  v58:bool = compare.le(v56,v57)\n  branch v58 fraction_bound(fraction_character_input,fraction_character_output,fraction_character_end,fraction_character_scale,fraction_character_signed,fraction_character_negative,fraction_character_integer_count,fraction_character_fraction_start,fraction_character_index,fraction_character_value,fraction_character_overflow,v56) fraction_finish(fraction_character_input,fraction_character_output,fraction_character_end,fraction_character_scale,fraction_character_signed,fraction_character_negative,fraction_character_integer_count,fraction_character_fraction_start,fraction_character_index,fraction_character_value,fraction_character_overflow)\nblock fraction_bound(fraction_bound_input:readbuf,fraction_bound_output:mutbuf,fraction_bound_end:u64,fraction_bound_scale:u64,fraction_bound_signed:u64,fraction_bound_negative:u64,fraction_bound_integer_count:u64,fraction_bound_fraction_start:u64,fraction_bound_index:u64,fraction_bound_value:u64,fraction_bound_overflow:u64,fraction_bound_digit:u64)\n  v59:u64 = const() {\"value\":1844674407370955161}\n  v60:bool = compare.gt(fraction_bound_value,v59)\n  branch v60 fraction_saturate(fraction_bound_input,fraction_bound_output,fraction_bound_end,fraction_bound_scale,fraction_bound_signed,fraction_bound_negative,fraction_bound_integer_count,fraction_bound_fraction_start,fraction_bound_index,fraction_bound_value,fraction_bound_overflow) fraction_equal(fraction_bound_input,fraction_bound_output,fraction_bound_end,fraction_bound_scale,fraction_bound_signed,fraction_bound_negative,fraction_bound_integer_count,fraction_bound_fraction_start,fraction_bound_index,fraction_bound_value,fraction_bound_overflow,fraction_bound_digit,v59)\nblock fraction_equal(fraction_equal_input:readbuf,fraction_equal_output:mutbuf,fraction_equal_end:u64,fraction_equal_scale:u64,fraction_equal_signed:u64,fraction_equal_negative:u64,fraction_equal_integer_count:u64,fraction_equal_fraction_start:u64,fraction_equal_index:u64,fraction_equal_value:u64,fraction_equal_overflow:u64,fraction_equal_digit:u64,fraction_equal_limit:u64)\n  v61:bool = compare.eq(fraction_equal_value,fraction_equal_limit)\n  branch v61 fraction_last(fraction_equal_input,fraction_equal_output,fraction_equal_end,fraction_equal_scale,fraction_equal_signed,fraction_equal_negative,fraction_equal_integer_count,fraction_equal_fraction_start,fraction_equal_index,fraction_equal_value,fraction_equal_overflow,fraction_equal_digit) fraction_accept(fraction_equal_input,fraction_equal_output,fraction_equal_end,fraction_equal_scale,fraction_equal_signed,fraction_equal_negative,fraction_equal_integer_count,fraction_equal_fraction_start,fraction_equal_index,fraction_equal_value,fraction_equal_overflow,fraction_equal_digit)\nblock fraction_last(fraction_last_input:readbuf,fraction_last_output:mutbuf,fraction_last_end:u64,fraction_last_scale:u64,fraction_last_signed:u64,fraction_last_negative:u64,fraction_last_integer_count:u64,fraction_last_fraction_start:u64,fraction_last_index:u64,fraction_last_value:u64,fraction_last_overflow:u64,fraction_last_digit:u64)\n  v62:u64 = const() {\"value\":5}\n  v63:bool = compare.gt(fraction_last_digit,v62)\n  branch v63 fraction_saturate(fraction_last_input,fraction_last_output,fraction_last_end,fraction_last_scale,fraction_last_signed,fraction_last_negative,fraction_last_integer_count,fraction_last_fraction_start,fraction_last_index,fraction_last_value,fraction_last_overflow) fraction_accept(fraction_last_input,fraction_last_output,fraction_last_end,fraction_last_scale,fraction_last_signed,fraction_last_negative,fraction_last_integer_count,fraction_last_fraction_start,fraction_last_index,fraction_last_value,fraction_last_overflow,fraction_last_digit)\nblock fraction_accept(fraction_accept_input:readbuf,fraction_accept_output:mutbuf,fraction_accept_end:u64,fraction_accept_scale:u64,fraction_accept_signed:u64,fraction_accept_negative:u64,fraction_accept_integer_count:u64,fraction_accept_fraction_start:u64,fraction_accept_index:u64,fraction_accept_value:u64,fraction_accept_overflow:u64,fraction_accept_digit:u64)\n  v64:u64 = const() {\"value\":10}\n  v65:u64 = int.mul.wrap(fraction_accept_value,v64)\n  v66:u64 = int.add.wrap(v65,fraction_accept_digit)\n  v67:u64 = const() {\"value\":1}\n  v68:u64 = int.add.wrap(fraction_accept_index,v67)\n  jump fraction_loop(fraction_accept_input,fraction_accept_output,fraction_accept_end,fraction_accept_scale,fraction_accept_signed,fraction_accept_negative,fraction_accept_integer_count,fraction_accept_fraction_start,v68,v66,fraction_accept_overflow)\nblock fraction_saturate(fraction_saturate_input:readbuf,fraction_saturate_output:mutbuf,fraction_saturate_end:u64,fraction_saturate_scale:u64,fraction_saturate_signed:u64,fraction_saturate_negative:u64,fraction_saturate_integer_count:u64,fraction_saturate_fraction_start:u64,fraction_saturate_index:u64,fraction_saturate_value:u64,fraction_saturate_overflow:u64)\n  v69:u64 = const() {\"value\":1}\n  v70:u64 = int.add.wrap(fraction_saturate_index,v69)\n  v71:u64 = const() {\"value\":18446744073709551615}\n  jump fraction_loop(fraction_saturate_input,fraction_saturate_output,fraction_saturate_end,fraction_saturate_scale,fraction_saturate_signed,fraction_saturate_negative,fraction_saturate_integer_count,fraction_saturate_fraction_start,v70,v71,v69)\nblock fraction_finish(fraction_finish_input:readbuf,fraction_finish_output:mutbuf,fraction_finish_end:u64,fraction_finish_scale:u64,fraction_finish_signed:u64,fraction_finish_negative:u64,fraction_finish_integer_count:u64,fraction_finish_fraction_start:u64,fraction_finish_index:u64,fraction_finish_value:u64,fraction_finish_overflow:u64)\n  v72:u64 = const() {\"value\":0}\n  v73:bool = compare.ne(fraction_finish_overflow,v72)\n  branch v73 range_error() presence_integer(fraction_finish_input,fraction_finish_output,fraction_finish_end,fraction_finish_scale,fraction_finish_signed,fraction_finish_negative,fraction_finish_integer_count,fraction_finish_fraction_start,fraction_finish_index,fraction_finish_value,fraction_finish_overflow)\nblock presence_integer(presence_integer_input:readbuf,presence_integer_output:mutbuf,presence_integer_end:u64,presence_integer_scale:u64,presence_integer_signed:u64,presence_integer_negative:u64,presence_integer_integer_count:u64,presence_integer_fraction_start:u64,presence_integer_index:u64,presence_integer_value:u64,presence_integer_overflow:u64)\n  v74:u64 = int.sub.wrap(presence_integer_index,presence_integer_fraction_start)\n  v75:u64 = const() {\"value\":0}\n  v76:bool = compare.ne(presence_integer_integer_count,v75)\n  branch v76 discard(presence_integer_input,presence_integer_output,presence_integer_end,presence_integer_scale,presence_integer_signed,presence_integer_negative,v74,presence_integer_index,presence_integer_value) presence_fraction(presence_integer_input,presence_integer_output,presence_integer_end,presence_integer_scale,presence_integer_signed,presence_integer_negative,v74,presence_integer_index,presence_integer_value)\nblock presence_fraction(presence_fraction_input:readbuf,presence_fraction_output:mutbuf,presence_fraction_end:u64,presence_fraction_scale:u64,presence_fraction_signed:u64,presence_fraction_negative:u64,presence_fraction_fraction_count:u64,presence_fraction_index:u64,presence_fraction_value:u64)\n  v77:u64 = const() {\"value\":0}\n  v78:bool = compare.ne(presence_fraction_fraction_count,v77)\n  branch v78 discard(presence_fraction_input,presence_fraction_output,presence_fraction_end,presence_fraction_scale,presence_fraction_signed,presence_fraction_negative,presence_fraction_fraction_count,presence_fraction_index,presence_fraction_value) presence_truncated(presence_fraction_input,presence_fraction_output,presence_fraction_end,presence_fraction_scale,presence_fraction_signed,presence_fraction_negative,presence_fraction_fraction_count,presence_fraction_index,presence_fraction_value)\nblock presence_truncated(presence_truncated_input:readbuf,presence_truncated_output:mutbuf,presence_truncated_end:u64,presence_truncated_scale:u64,presence_truncated_signed:u64,presence_truncated_negative:u64,presence_truncated_fraction_count:u64,presence_truncated_index:u64,presence_truncated_value:u64)\n  v79:u64 = call(presence_truncated_input,presence_truncated_end,presence_truncated_index) {\"function\":\"kstrtodec64_v1_at\"}\n  v80:u64 = const() {\"value\":48}\n  v81:u64 = int.sub.wrap(v79,v80)\n  v82:u64 = const() {\"value\":9}\n  v83:bool = compare.le(v81,v82)\n  branch v83 discard(presence_truncated_input,presence_truncated_output,presence_truncated_end,presence_truncated_scale,presence_truncated_signed,presence_truncated_negative,presence_truncated_fraction_count,presence_truncated_index,presence_truncated_value) invalid()\nblock discard(discard_input:readbuf,discard_output:mutbuf,discard_end:u64,discard_scale:u64,discard_signed:u64,discard_negative:u64,discard_fraction_count:u64,discard_index:u64,discard_value:u64)\n  v84:u64 = call(discard_input,discard_end,discard_index) {\"function\":\"kstrtodec64_v1_at\"}\n  v85:u64 = const() {\"value\":48}\n  v86:u64 = int.sub.wrap(v84,v85)\n  v87:u64 = const() {\"value\":9}\n  v88:bool = compare.le(v86,v87)\n  branch v88 discard_next(discard_input,discard_output,discard_end,discard_scale,discard_signed,discard_negative,discard_fraction_count,discard_index,discard_value) newline(discard_input,discard_output,discard_end,discard_scale,discard_signed,discard_negative,discard_fraction_count,discard_index,discard_value,v84)\nblock discard_next(discard_next_input:readbuf,discard_next_output:mutbuf,discard_next_end:u64,discard_next_scale:u64,discard_next_signed:u64,discard_next_negative:u64,discard_next_fraction_count:u64,discard_next_index:u64,discard_next_value:u64)\n  v89:u64 = const() {\"value\":1}\n  v90:u64 = int.add.wrap(discard_next_index,v89)\n  jump discard(discard_next_input,discard_next_output,discard_next_end,discard_next_scale,discard_next_signed,discard_next_negative,discard_next_fraction_count,v90,discard_next_value)\nblock newline(newline_input:readbuf,newline_output:mutbuf,newline_end:u64,newline_scale:u64,newline_signed:u64,newline_negative:u64,newline_fraction_count:u64,newline_index:u64,newline_value:u64,newline_character:u64)\n  v91:u64 = const() {\"value\":10}\n  v92:bool = compare.eq(newline_character,v91)\n  branch v92 after_newline(newline_input,newline_output,newline_end,newline_scale,newline_signed,newline_negative,newline_fraction_count,newline_index,newline_value) tail(newline_input,newline_output,newline_end,newline_scale,newline_signed,newline_negative,newline_fraction_count,newline_index,newline_value,newline_character)\nblock after_newline(after_newline_input:readbuf,after_newline_output:mutbuf,after_newline_end:u64,after_newline_scale:u64,after_newline_signed:u64,after_newline_negative:u64,after_newline_fraction_count:u64,after_newline_index:u64,after_newline_value:u64)\n  v93:u64 = const() {\"value\":1}\n  v94:u64 = int.add.wrap(after_newline_index,v93)\n  v95:u64 = call(after_newline_input,after_newline_end,v94) {\"function\":\"kstrtodec64_v1_at\"}\n  jump tail(after_newline_input,after_newline_output,after_newline_end,after_newline_scale,after_newline_signed,after_newline_negative,after_newline_fraction_count,after_newline_index,after_newline_value,v95)\nblock tail(tail_input:readbuf,tail_output:mutbuf,tail_end:u64,tail_scale:u64,tail_signed:u64,tail_negative:u64,tail_fraction_count:u64,tail_index:u64,tail_value:u64,tail_character:u64)\n  v96:u64 = const() {\"value\":0}\n  v97:bool = compare.eq(tail_character,v96)\n  branch v97 padding(tail_output,tail_scale,tail_signed,tail_negative,tail_fraction_count,tail_value) invalid()\nblock padding(padding_output:mutbuf,padding_scale:u64,padding_signed:u64,padding_negative:u64,padding_fraction_count:u64,padding_value:u64)\n  v98:u64 = const() {\"value\":0}\n  v99:bool = compare.eq(padding_value,v98)\n  branch v99 signed_range(padding_output,padding_signed,padding_negative,padding_value) padding_extent(padding_output,padding_scale,padding_signed,padding_negative,padding_fraction_count,padding_value)\nblock padding_extent(padding_extent_output:mutbuf,padding_extent_scale:u64,padding_extent_signed:u64,padding_extent_negative:u64,padding_extent_fraction_count:u64,padding_extent_value:u64)\n  v100:u64 = int.sub.wrap(padding_extent_scale,padding_extent_fraction_count)\n  v101:u64 = const() {\"value\":19}\n  v102:bool = compare.le(v100,v101)\n  branch v102 padding_loop(padding_extent_output,padding_extent_signed,padding_extent_negative,padding_extent_value,v100) range_error()\nblock padding_loop(padding_loop_output:mutbuf,padding_loop_signed:u64,padding_loop_negative:u64,padding_loop_value:u64,padding_loop_remaining:u64)\n  v103:u64 = const() {\"value\":0}\n  v104:bool = compare.eq(padding_loop_remaining,v103)\n  branch v104 signed_range(padding_loop_output,padding_loop_signed,padding_loop_negative,padding_loop_value) padding_bound(padding_loop_output,padding_loop_signed,padding_loop_negative,padding_loop_value,padding_loop_remaining)\nblock padding_bound(padding_bound_output:mutbuf,padding_bound_signed:u64,padding_bound_negative:u64,padding_bound_value:u64,padding_bound_remaining:u64)\n  v105:u64 = const() {\"value\":1844674407370955161}\n  v106:bool = compare.le(padding_bound_value,v105)\n  branch v106 padding_multiply(padding_bound_output,padding_bound_signed,padding_bound_negative,padding_bound_value,padding_bound_remaining) range_error()\nblock padding_multiply(padding_multiply_output:mutbuf,padding_multiply_signed:u64,padding_multiply_negative:u64,padding_multiply_value:u64,padding_multiply_remaining:u64)\n  v107:u64 = const() {\"value\":10}\n  v108:u64 = int.mul.wrap(padding_multiply_value,v107)\n  v109:u64 = const() {\"value\":1}\n  v110:u64 = int.sub.wrap(padding_multiply_remaining,v109)\n  jump padding_loop(padding_multiply_output,padding_multiply_signed,padding_multiply_negative,v108,v110)\nblock signed_range(signed_range_output:mutbuf,signed_range_signed:u64,signed_range_negative:u64,signed_range_value:u64)\n  v111:u64 = const() {\"value\":0}\n  v112:bool = compare.eq(signed_range_signed,v111)\n  branch v112 publish(signed_range_output,signed_range_value) signed_sign(signed_range_output,signed_range_negative,signed_range_value)\nblock signed_sign(signed_sign_output:mutbuf,signed_sign_negative:u64,signed_sign_value:u64)\n  v113:u64 = const() {\"value\":0}\n  v114:bool = compare.ne(signed_sign_negative,v113)\n  branch v114 negative_bound(signed_sign_output,signed_sign_value) positive_bound(signed_sign_output,signed_sign_value)\nblock positive_bound(positive_bound_output:mutbuf,positive_bound_value:u64)\n  v115:u64 = const() {\"value\":9223372036854775807}\n  v116:bool = compare.le(positive_bound_value,v115)\n  branch v116 publish(positive_bound_output,positive_bound_value) range_error()\nblock negative_bound(negative_bound_output:mutbuf,negative_bound_value:u64)\n  v117:u64 = const() {\"value\":9223372036854775808}\n  v118:bool = compare.le(negative_bound_value,v117)\n  branch v118 negate(negative_bound_output,negative_bound_value) range_error()\nblock negate(negate_output:mutbuf,negate_value:u64)\n  v119:u64 = const() {\"value\":0}\n  v120:u64 = int.sub.wrap(v119,negate_value)\n  jump publish(negate_output,v120)\nblock publish(publish_output:mutbuf,publish_value:u64)\n  v121:usize = const() {\"value\":0}\n  v122:u64 = const() {\"value\":0}\n  v123:u64 = int.shr.checked(publish_value,v122)\n  v124:u8 = int.cast(v123) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v121,v124)\n  v125:usize = const() {\"value\":1}\n  v126:u64 = const() {\"value\":8}\n  v127:u64 = int.shr.checked(publish_value,v126)\n  v128:u8 = int.cast(v127) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v125,v128)\n  v129:usize = const() {\"value\":2}\n  v130:u64 = const() {\"value\":16}\n  v131:u64 = int.shr.checked(publish_value,v130)\n  v132:u8 = int.cast(v131) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v129,v132)\n  v133:usize = const() {\"value\":3}\n  v134:u64 = const() {\"value\":24}\n  v135:u64 = int.shr.checked(publish_value,v134)\n  v136:u8 = int.cast(v135) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v133,v136)\n  v137:usize = const() {\"value\":4}\n  v138:u64 = const() {\"value\":32}\n  v139:u64 = int.shr.checked(publish_value,v138)\n  v140:u8 = int.cast(v139) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v137,v140)\n  v141:usize = const() {\"value\":5}\n  v142:u64 = const() {\"value\":40}\n  v143:u64 = int.shr.checked(publish_value,v142)\n  v144:u8 = int.cast(v143) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v141,v144)\n  v145:usize = const() {\"value\":6}\n  v146:u64 = const() {\"value\":48}\n  v147:u64 = int.shr.checked(publish_value,v146)\n  v148:u8 = int.cast(v147) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v145,v148)\n  v149:usize = const() {\"value\":7}\n  v150:u64 = const() {\"value\":56}\n  v151:u64 = int.shr.checked(publish_value,v150)\n  v152:u8 = int.cast(v151) {\"mode\":\"wrap\"}\n  _ = buffer.store(publish_output,v149,v152)\n  v153:u64 = const() {\"value\":0}\n  ret(v153)\nblock invalid()\n  v154:u64 = const() {\"value\":18446744073709551594}\n  ret(v154)\nblock range_error()\n  v155:u64 = const() {\"value\":18446744073709551582}\n  ret(v155)\nend\nfn kstrtodec64_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\nfn kstrtodec64_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n"
def require(condition,message):
 if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def identity(path):
 raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def fixed_inputs():
 observed={}
 for path,size,blob,digest in PINS:
  p=ROOT/LOCKED/path;raw=p.read_bytes()
  require(len(raw)==size and git_blob(raw)==blob and sha(raw)==digest,"Changed fixed Linux file: "+path)
  observed[path]=identity(p)
 raw=PARENT.read_bytes()
 require(len(raw)==14965 and git_blob(raw)==PARENT_GIT and sha(raw)==PARENT_SHA,"Changed bounded-input helper parent")
 text=raw.decode("ascii")
 start=text.index("fn kstrtoull_v1_nul(");end=text.index("fn kstrtoull_v1_digit(",start)
 helpers=text[start:end].replace("kstrtoull_v1_","kstrtodec64_v1_")
 require(CORRECT_TEMPLATE.endswith(helpers),"Bounded-load helper derivation changed")
 return observed
def template(variant="correct"):
 require(type(variant) is str and variant in VARIANTS,"Unknown declared implementation")
 raw=CORRECT_TEMPLATE.encode("ascii")
 if variant!="correct":
  before,after=MUTATIONS[variant]
  require(raw.count(before.encode("ascii"))==1,"Mutation site is not unique")
  raw=raw.replace(before.encode("ascii"),after.encode("ascii"),1)
 return raw
def operands(text):
 if not text:return []
 values=text.split(",")
 require(all(re.fullmatch(IDENTIFIER,value) for value in values),"Invalid operand list")
 return values
def parameters(text):
 if not text:return []
 values=[]
 for item in text.split(","):
  match=re.fullmatch("("+IDENTIFIER+r"):(u64|usize|u8|bool|readbuf|mutbuf)",item)
  require(match is not None,"Invalid parameter")
  values.append(match.groups())
 require(len({name for name,_ in values})==len(values),"Duplicate parameter")
 return values
def parse_structure(raw):
 text=raw.decode("ascii");lines=text.splitlines()
 require(raw.endswith(b"\n") and all(lines),"Empty line or missing final LF")
 require(lines[:2]==["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                    "exports("+",".join(EXPORTS)+")"],"Profile or exports changed")
 functions=[];names=set();current=None;block=None
 numeric={"u64","usize","u8"}
 binary={"bit.and","bit.or","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked"}
 compares={"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
 for line in lines[2:]:
  match=re.fullmatch("fn ("+IDENTIFIER+r")\(([^()]*)\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if match:
   require(current is None,"Nested function")
   name,params,effects=match.groups();require(name not in names,"Duplicate function")
   effect_list=effects.split(",") if effects else []
   require(effect_list==[x for x in ("read","write","trap") if x in effect_list],"Invalid or repeated effects")
   names.add(name);current=dict(name=name,parameters=parameters(params),effects=effect_list,
    blocks={},definitions=set(),assignments=0,stores=0,terminators=0,edges=[],calls=[],loads=0)
   block=None;continue
  require(current is not None,"Line outside function")
  if line=="end":
   require(block is not None and block["terminator"] is not None,"Incomplete final block")
   require("start" in current["blocks"],"Missing entry")
   require(current["blocks"]["start"]["parameters"]==current["parameters"],"Entry parameters differ")
   functions.append(current);current=None;block=None;continue
  match=re.fullmatch("block ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   require(block is None or block["terminator"] is not None,"Missing block terminator")
   name,params=match.groups();require(name not in current["blocks"],"Duplicate block")
   pairs=parameters(params)
   for value,kind in pairs:
    require(value not in current["definitions"],"Duplicate function-wide definition")
    current["definitions"].add(value)
   block=dict(name=name,parameters=pairs,locals=dict(pairs),statements=[],terminator=None)
   current["blocks"][name]=block;continue
  require(block is not None and block["terminator"] is None,"Statement outside open block")
  match=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|usize|u8|bool) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?",line)
  if match:
   name,kind,op,args,attrs=match.groups();args=operands(args)
   require(name not in current["definitions"],"Duplicate function-wide definition")
   require(all(value in block["locals"] for value in args),"Undefined block-local operand")
   types=[block["locals"][value] for value in args];attributes=json.loads(attrs) if attrs else {}
   if op=="const":
    limit={"u64":MASK64,"usize":MASK64,"u8":255}.get(kind)
    require(limit is not None and not args and set(attributes)=={"value"} and
            type(attributes["value"]) is int and 0<=attributes["value"]<=limit,"Invalid integer constant")
   elif op in binary:
    require(kind in numeric and types==[kind,kind] and not attributes,"Invalid integer operation")
   elif op in compares:
    require(kind=="bool" and len(types)==2 and types[0] in numeric and types[0]==types[1] and not attributes,"Invalid comparison")
   elif op=="int.cast":
    require(kind in numeric and len(types)==1 and types[0] in numeric and attributes=={"mode":"wrap"},"Invalid numeric cast")
   elif op=="buffer.len":
    require(kind=="usize" and len(types)==1 and types[0] in ("readbuf","mutbuf") and not attributes,"Invalid view length")
   elif op=="buffer.load":
    require(kind=="u8" and types==["readbuf","usize"] and not attributes and "read" in current["effects"],"Invalid readonly load")
    current["loads"]+=1
   elif op=="call":
    require(kind=="u64" and set(attributes)=={"function"} and type(attributes["function"]) is str,"Invalid internal call")
    current["calls"].append(dict(callee=attributes["function"],types=types,block=block["name"]))
   else:raise ValueError("Unsupported operation: "+op)
   block["statements"].append(dict(name=name,kind=kind,op=op,args=args,attrs=attributes))
   block["locals"][name]=kind;current["definitions"].add(name);current["assignments"]+=1
   continue
  match=re.fullmatch(r"  _ = buffer.store\(([^()]*)\)",line)
  if match:
   args=operands(match.group(1));require(all(value in block["locals"] for value in args),"Undefined store operand")
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"],"Invalid mutable byte store")
   block["statements"].append(dict(name=None,kind=None,op="buffer.store",args=args,attrs={}))
   current["stores"]+=1;continue
  match=re.fullmatch(r"  ret\(("+IDENTIFIER+r")\)",line)
  if match:
   require(block["locals"].get(match.group(1))=="u64","Invalid return")
   block["terminator"]=("ret",match.group(1));current["terminators"]+=1;continue
  match=re.fullmatch(r"  jump ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   target,args=match.groups();targets=[(target,operands(args))]
   terminator=("jump",target,operands(args))
  else:
   match=re.fullmatch(r"  branch ("+IDENTIFIER+r") ("+IDENTIFIER+r")\(([^()]*)\) ("+IDENTIFIER+r")\(([^()]*)\)",line)
   require(match is not None,"Malformed terminator")
   condition,left,la,right,ra=match.groups()
   require(block["locals"].get(condition)=="bool","Branch condition is not local bool")
   targets=[(left,operands(la)),(right,operands(ra))]
   terminator=("branch",condition,left,operands(la),right,operands(ra))
  for target,args in targets:
   require(all(value in block["locals"] for value in args),"Undefined edge operand")
   current["edges"].append(dict(source=block["name"],target=target,types=[block["locals"][value] for value in args]))
  block["terminator"]=terminator;current["terminators"]+=1
 require(current is None and functions,"Unclosed or missing function")
 by_name={fn["name"]:fn for fn in functions}
 require(set(by_name)==set((*EXPORTS,CONVERTER,*HELPERS)),"Wrong complete function set")
 expected={EXPORTS[0]:["readbuf","u64","mutbuf"],EXPORTS[1]:["readbuf","u64","mutbuf"],
           CONVERTER:["readbuf","u64","mutbuf","u64"],HELPERS[0]:["readbuf"],HELPERS[1]:["readbuf","u64","u64"]}
 for fn in functions:
  require([kind for _,kind in fn["parameters"]]==expected[fn["name"]],"Wrong signature")
  require(fn["effects"]==(["read","trap"] if fn["name"] in HELPERS else ["read","write","trap"]),"Wrong function effects")
  for edge in fn["edges"]:
   require(edge["target"] in fn["blocks"],"Unknown block target")
   require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],"Wrong edge arity or type")
  for call in fn["calls"]:
   require(call["callee"] in by_name,"External or unknown call")
   callee=by_name[call["callee"]]
   require(call["types"]==[kind for _,kind in callee["parameters"]],"Wrong call arity or type")
   require(set(callee["effects"])<=set(fn["effects"]),"Undeclared call effect")
  reached={"start"};pending=["start"]
  while pending:
   here=pending.pop()
   for edge in fn["edges"]:
    if edge["source"]==here and edge["target"] not in reached:
     reached.add(edge["target"]);pending.append(edge["target"])
  require(reached==set(fn["blocks"]),"Unreachable block")
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==3,"Changed maximum call depth")
 return by_name

def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(name):name for name in VARIANTS}
 require(len(choices)==4,"Declared complete templates must be distinct")
 require(raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),typed_internal_calls=len(fn["calls"]),
            callees=sorted({call["callee"] for call in fn["calls"]}),
            function_wide_definitions_unique=True,block_local_operands_typed=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,general_unrestricted_HIA_verifier=False,
             external_imports=0,maximum_call_depth=3)
def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw
def source_lock():
 fixed_inputs()
 return dict(schema="heptakernel.linux-kstrtodec64-source-lock.v1",
  repository="gregkh/linux",commit=LINUX_COMMIT,
  files=[dict(upstream_path=path,local_path=LOCKED+"/"+path,bytes=size,git_blob=blob,sha256=digest,
              url="https://github.com/gregkh/linux/blob/"+LINUX_COMMIT+"/"+path)
         for path,size,blob,digest in PINS],
  entry_functions=["kstrtoudec64","kstrtodec64"],
  private_dependencies=["_kstrtoudec64","_parse_integer_limit","_parse_integer argument-count macros",
                        "isdigit","check_mul_overflow","check_add_overflow","int_pow"],
  compiled_originals=[],original_source_modifications=[],
  reference_originals=[row[0] for row in PINS],
  upstream_decimal_test_rows=dict(unsigned_ok=43,unsigned_fail=17,signed_ok=33,signed_fail=15),
  helper_parent=dict(repository="TrillionniumFoundation/HeptaKernel",commit=PARENT_COMMIT,
    upstream_path="src/linux_kstrtoull_v1.hepta",local_path=str(PARENT.relative_to(ROOT)),
    bytes=14965,git_blob=PARENT_GIT,sha256=PARENT_SHA,
    derivation="Two complete nul/at helper bodies; only kstrtoull_v1_ function-name prefix renamed.",
    source_only_reuse=True),
  host_environment_required=dict(CHAR_BIT=8,unsigned_int_bits=32,unsigned_long_long_bits=64,
                                  signed_long_long_bits=64,twos_complement=True),
  original_contract=dict(c_string="NUL-terminated; one optional final newline.",
    scale="unsigned int; the adapter projects raw_scale to low32.",
    sign="One optional plus in either entry; one optional minus only in signed entry.",
    fraction="Retain at most scale decimal digits, then truncate further digits.",
    zero_scale="A digit after a decimal point can prove nonempty input even when retained fraction count is zero.",
    zero_value="Zero bypasses all post-scaling checks, including remaining scale above 19.",
    errno_order=["integer accumulation","fraction accumulation","nonempty digit condition",
                 "truncated tail and optional newline","nonzero padding overflow","signed range"],
    unchanged_output_on_error=True),
  scope="Complete selected semantic/header/test originals; not a preprocessed host compilation closure. Only ordinary bounded captured-string APIs are in scope; no _from_user invocation.",
  stage="source_only",compiler_calls=0,original_C_calls=0,native_calls=0,guest_calls=0)

def contract(raw):
 fixed_inputs();checked=validate(raw)
 require(checked["variant"]=="correct","ABI only describes correct subject")
 counts={name:sum(row[name] for row in checked["functions"])
         for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 return dict(schema="heptakernel.native-linux-kstrtodec64-abi.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  profile="hepta.hia.program.disjoint.v1",exports={name:dict(parameters=[6,1,7],effects=14) for name in EXPORTS},
  arguments={name:["captured:readbuf","raw_scale:u64","output:mutbuf"] for name in EXPORTS},
  register_words={name:5 for name in EXPORTS},result="u64",external_imports=0,
  scalar_projection="scale=raw_scale & 0xffffffff; every projected scale 0..UINT_MAX is in domain.",
  capture=dict(minimum=1,maximum=MAX_CAPTURE,requires_first_NUL=True,
    first_NUL_suffix="Retained in the complete readonly root, ignored and never loaded.",
    admission="Shape before input loads; a bounded NUL scan precedes parsing.",
    memory_order_scope="The preliminary bounded scan is wrapper admission, not a claim about original C load order."),
  output=dict(bytes=8,byte_order="little",unsigned_encoding="u64",
    signed_encoding="two's-complement u64 bits",success_status=0,
    failure_returns=dict(invalid=EINVAL,range=ERANGE),
    failure_preserves_entire_output_root=True,publication="Eight ordered byte stores after all checks; no hardware atomicity claim."),
  input_is_readonly=True,stable_disjoint_views_required=True,
  preconditions=["Complete input and output views are resident and stable for the call.",
    "Output is exclusively mutable and physically disjoint from captured input.",
    "No live user pointer, concurrent mutation, fault recovery or ownership transfer is modeled."],
  admission_order=["output length exactly 8","captured length 1..4096","scale low32 projection",
    "first NUL inside capture","one allowed leading sign","integer decimal accumulation and sticky overflow",
    "optional dot","fraction accumulation limited by scale and sticky overflow",
    "at least one integer/retained/truncated decimal digit","discard excess decimal digits",
    "at most one trailing newline then NUL","zero bypass or nonzero remaining<=19 checked scaling",
    "signed range if selected","eight output byte stores"],
  decimal_semantics=dict(integer_only=True,fraction_only=True,truncation="toward zero",
    whitespace=False,scientific_notation=False,hexadecimal=False,
    arbitrary_uint32_scale=True,nonzero_padding_bound=19,
    integer_overflow_precedes_tail_error=True,fraction_overflow_precedes_tail_error=True,
    padding_overflow_follows_tail_error=True,signed_range_is_last=True),
  source_bounds=dict(maximum_call_depth=3,recursive_calls=0,maximum_capture_bytes=4096,
    integer_and_fraction_scans="Bounded by the captured first NUL.",
    discarded_fraction_scan="Bounded by the captured first NUL.",
    final_padding_iterations=19,
    final_padding_method="Repeated exact checked multiplication by ten, equivalent to original positive accumulator * int_pow(10,remaining) for remaining<=19."),
  source_binding=dict(complete_correct_template=True,complete_three_single_line_variants=True,
    all_instructions_and_CFG_edges_bound=True,general_unrestricted_HIA_verifier=False),
  reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,lock=str(LOCK.relative_to(ROOT))),
  qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,default_runtime_adopted=False,
  full_linux_acceptance="HOLD")

def structural_controls():
 raw=template();bad=[]
 def add(label,before,after):
  left=before.encode("ascii");right=after.encode("ascii")
  require(raw.count(left)==1,"Control edit not unique: "+label)
  bad.append((label,raw.replace(left,right,1)))
 add("output-shape-bypass","  branch v2 capture_shape(input,raw_scale,output,signed) invalid()",
     "  jump capture_shape(input,raw_scale,output,signed)")
 add("scale-projection-mask",'  v8:u64 = const() {"value":4294967295}',
     '  v8:u64 = const() {"value":255}')
 add("fraction-loop-bound","  v53:bool = compare.lt(v52,fraction_loop_scale)",
     "  v53:bool = compare.le(v52,fraction_loop_scale)")
 add("negative-signed-limit",'  v117:u64 = const() {"value":9223372036854775808}',
     '  v117:u64 = const() {"value":9223372036854775809}')
 add("source-effect-write-removed",
     "fn "+CONVERTER+"(input:readbuf,raw_scale:u64,output:mutbuf,signed:u64) -> (u64) effects(read,write,trap) entry(start)",
     "fn "+CONVERTER+"(input:readbuf,raw_scale:u64,output:mutbuf,signed:u64) -> (u64) effects(read,trap) entry(start)")
 add("private-entry-arity","block start(input:readbuf,raw_scale:u64,output:mutbuf,signed:u64)",
     "block start(input:readbuf,raw_scale:u64,output:mutbuf)")
 add("duplicate-private-block-parameter","block start(input:readbuf,raw_scale:u64,output:mutbuf,signed:u64)",
     "block start(input:readbuf,raw_scale:u64,output:mutbuf,raw_scale:u64)")
 add("block-param-SSA-collision","  v0:usize = buffer.len(output)","  output:usize = buffer.len(output)")
 add("store-index-outside-output",'  v149:usize = const() {"value":7}',
     '  v149:usize = const() {"value":8}')
 bad.extend([("missing-final-LF",raw[:-1]),("extra-empty-line",raw+b"\n"),
             ("missing-first-function",raw[raw.index(b"fn "+EXPORTS[1].encode()):]),
             ("duplicate-profile-line",raw.splitlines(keepends=True)[0]+raw),
             ("empty-source",b"")])
 result=[]
 for label,changed in bad:
  try:validate(changed)
  except (ValueError,UnicodeError) as error:
   result.append(dict(label=label,rejected=True,error=str(error),changed_sha256=sha(changed),
                      changed_bytes=len(changed)))
  else:raise ValueError("Malformed source accepted: "+label)
 return result
def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")
def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Source differs from complete correct template")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI bytes differ")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock bytes differ")
 variants={name:dict(sha256=sha(generate(name)),bytes=len(generate(name)),
                     structural=validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.kstrtodec64-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(Path(__file__).resolve()),abi=identity(ABI),source_lock=identity(LOCK),
  helper_parent=identity(PARENT),originals=fixed_inputs(),variants=variants,
  malformed_source_rejections=len(controls),controls=controls,
  compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,guest_calls=0,
  HIA_interpretation=False,machine_stack_not_yet_measured=True)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument("--write",action="store_true");mode.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path)
 args=parser.parse_args()
 if args.write:
  raw=generate();outputs={SOURCE:raw,ABI:canonical(contract(raw)),LOCK:canonical(source_lock())}
  for path,value in outputs.items():
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open("xb") as stream:stream.write(value)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps(dict(status=report["status"],source=report["source"],abi=report["abi"],
                       source_lock=report["source_lock"],variants=len(VARIANTS),
                       malformed_source_rejections=report["malformed_source_rejections"],
                       compiler_calls=0,native_calls=0),sort_keys=True))
if __name__=="__main__":main()
