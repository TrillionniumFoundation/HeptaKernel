#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary bounded memparse/get_option adapters; source data only."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_cmdline_scalar_v1.hepta"
ABI=ROOT/"compatibility/native-linux-cmdline-scalar-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-cmdline-scalar-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/cmdline_scalar_v1_locked"
PARENT=ROOT/"tests/fixtures/linux_cmdline_scalar_v1/typed-author-parent.py.txt"
PARENT_COMMIT="5348be2ba7d9f8edcb1a3f2a5c5b63d87f9ecbde"
PARENT_GIT="bfdd198eccd6ef5bc64702a6c296d8fd79cb4d09"
PARENT_SHA="f2d5e456385b62b4b055dc068efbaefd5e72aa25759973b1ea625459e39f0504"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
GAP_AUDIT_COMMIT="ae4f1da70c2d5c17b6275e8857ddc8c35bcb3622"
EXPORTS=("native_linux_memparse_v1","native_linux_get_option_v1")
EXPORT=EXPORTS[0]
VARIANTS=("correct","integer-overflow-zero","consume-bare-suffix","keep-no-digit-output")
MASK64=(1<<64)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
SIGNATURES={
  "native_linux_memparse_v1": [
    "readbuf",
    "mutbuf"
  ],
  "native_linux_get_option_v1": [
    "readbuf",
    "u64",
    "mutbuf"
  ],
  "cmdline_scalar_v1_first_nul": [
    "readbuf"
  ],
  "cmdline_scalar_v1_digit": [
    "u64"
  ],
  "cmdline_scalar_v1_radix": [
    "readbuf",
    "u64",
    "u64"
  ],
  "cmdline_scalar_v1_integer_end": [
    "readbuf",
    "u64",
    "u64",
    "u64"
  ],
  "cmdline_scalar_v1_integer_value": [
    "readbuf",
    "u64",
    "u64",
    "u64"
  ],
  "cmdline_scalar_v1_suffix_shift": [
    "u64"
  ],
  "cmdline_scalar_v1_store": [
    "mutbuf",
    "usize",
    "u64",
    "usize"
  ]
}
EFFECTS={
  "native_linux_memparse_v1": [
    "read",
    "write",
    "trap"
  ],
  "native_linux_get_option_v1": [
    "read",
    "write",
    "trap"
  ],
  "cmdline_scalar_v1_first_nul": [
    "read",
    "trap"
  ],
  "cmdline_scalar_v1_digit": [],
  "cmdline_scalar_v1_radix": [
    "read",
    "trap"
  ],
  "cmdline_scalar_v1_integer_end": [
    "read",
    "trap"
  ],
  "cmdline_scalar_v1_integer_value": [
    "read",
    "trap"
  ],
  "cmdline_scalar_v1_suffix_shift": [],
  "cmdline_scalar_v1_store": [
    "write",
    "trap"
  ]
}
PINS=[
  [
    "lib/cmdline.c",
    6720,
    "40b98d943a9ae5e670fb2912174b65c2eb43ce0a",
    "ab8dea19d720ea8ea974a090e63f927ac7f8d2a37241732875b8b5abbbf1083e"
  ],
  [
    "lib/vsprintf.c",
    92468,
    "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c"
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
    "lib/ctype.c",
    1426,
    "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
  ],
  [
    "lib/tests/cmdline_kunit.c",
    9362,
    "12b85f255b651c2acfb54d8dfdf7991563a6fc8a",
    "84f38a99a481f078a93240be12fb3975fca69fca1e8cf22d78dace6a66258ed8"
  ],
  [
    "include/linux/kernel.h",
    6096,
    "24414c79e59abec64ce4befc14db7f24b001ba92",
    "e68328a050fb0101556f4c2267bad00ee6a433942c31accee5f8a337a2fb44a8"
  ],
  [
    "include/linux/kstrtox.h",
    6840,
    "b41b9736886ff043f13bceb676e829603f128548",
    "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171"
  ],
  [
    "include/linux/string.h",
    19201,
    "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  ],
  [
    "include/linux/ctype.h",
    1912,
    "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
  ],
  [
    "include/linux/overflow.h",
    20051,
    "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  ],
  [
    "include/linux/args.h",
    1021,
    "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd"
  ],
  [
    "include/linux/types.h",
    7039,
    "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  ],
  [
    "include/linux/limits.h",
    809,
    "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33"
  ],
  [
    "include/linux/sizes.h",
    1999,
    "f1f1a055b0471fff4e33927069907b5df68e2a6c",
    "9aeebd2f071d26f4d74657b8331d75299d530742516864bb7913e0178a876f72"
  ],
  [
    "init/main.c",
    43347,
    "4efcb9956c39c0664f1ae596cfa571d6d56e5b62",
    "943bb2b3edc715b2cf93c19393ca4ffbadba53386abee6f0c47aec1106693aab"
  ],
  [
    "kernel/crash_reserve.c",
    13493,
    "eee37a11380cec82a4a8dcb2f262ea8b032fe2f8",
    "659d2986d0a36002712745a238f46b27251ca44d46509107e64a54577b003a7e"
  ]
]
REGIONS=[
  {
    "function": "simple_strntoull",
    "source_upstream_path": "lib/vsprintf.c",
    "source_local_path": "tests/linux_reference/cmdline_scalar_v1_locked/lib/vsprintf.c",
    "source_bytes": 92468,
    "source_git_blob": "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "source_sha256": "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c",
    "byte_offset": 2057,
    "bytes": 610,
    "sha256": "687ca1942c16f2c304ca58967b07e09f5278307d3bb20bbe7edc7ccc110f30d9",
    "source_line_start": 78,
    "source_line_end": 101
  },
  {
    "function": "simple_strtoull",
    "source_upstream_path": "lib/vsprintf.c",
    "source_local_path": "tests/linux_reference/cmdline_scalar_v1_locked/lib/vsprintf.c",
    "source_bytes": 92468,
    "source_git_blob": "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "source_sha256": "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c",
    "byte_offset": 2939,
    "bytes": 147,
    "sha256": "79c362fa79b3ad045061cca417031b6d0f690e5ed0de7b37f0f06c147b00454c",
    "source_line_start": 111,
    "source_line_end": 115
  },
  {
    "function": "simple_strtoul",
    "source_upstream_path": "lib/vsprintf.c",
    "source_local_path": "tests/linux_reference/cmdline_scalar_v1_locked/lib/vsprintf.c",
    "source_bytes": 92468,
    "source_git_blob": "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "source_sha256": "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c",
    "byte_offset": 3383,
    "bytes": 122,
    "sha256": "f161219299b8fee30faee3cfa0c92066fa923bf4d14dc4b8aa7bce107638642f",
    "source_line_start": 126,
    "source_line_end": 129
  },
  {
    "function": "simple_strtol",
    "source_upstream_path": "lib/vsprintf.c",
    "source_local_path": "tests/linux_reference/cmdline_scalar_v1_locked/lib/vsprintf.c",
    "source_bytes": 92468,
    "source_git_blob": "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "source_sha256": "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c",
    "byte_offset": 3796,
    "bytes": 175,
    "sha256": "658242254f05c8910e5bee053b7b2a3de35545f80b0728c13de271a7ea45ec7d",
    "source_line_start": 140,
    "source_line_end": 146
  },
  {
    "function": "simple_strntoll",
    "source_upstream_path": "lib/vsprintf.c",
    "source_local_path": "tests/linux_reference/cmdline_scalar_v1_locked/lib/vsprintf.c",
    "source_bytes": 92468,
    "source_git_blob": "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "source_sha256": "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c",
    "byte_offset": 4002,
    "bytes": 499,
    "sha256": "0438f34ad82793b0a7f91c6a47a6cead95eb56dcc5d7bff83fb6c0df28f5b72b",
    "source_line_start": 149,
    "source_line_end": 162
  },
  {
    "function": "simple_strtoll",
    "source_upstream_path": "lib/vsprintf.c",
    "source_local_path": "tests/linux_reference/cmdline_scalar_v1_locked/lib/vsprintf.c",
    "source_bytes": 92468,
    "source_git_blob": "1d95ab9314bf7d16623129d51930a0e17cd60bd6",
    "source_sha256": "39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c",
    "byte_offset": 4768,
    "bytes": 127,
    "sha256": "cae4f497fa5c3c61377cf7f143e6906b9401e9dd4cf0831f1e1378566cec4c0e",
    "source_line_start": 172,
    "source_line_end": 175
  }
]
CORRECT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_memparse_v1,native_linux_get_option_v1)\nfn native_linux_memparse_v1(captured:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,output:mutbuf)\n  v0:usize = buffer.len(captured)\n  v1:usize = buffer.len(output)\n  v2:usize = const() {\"value\":1}\n  v3:usize = const() {\"value\":4096}\n  v4:usize = const() {\"value\":16}\n  v5:bool = compare.lt(v0,v2)\n  v6:bool = compare.gt(v0,v3)\n  v7:bool = compare.ne(v1,v4)\n  v8:bool = bool.or(v5,v6)\n  v9:bool = bool.or(v8,v7)\n  branch v9 bad_shape() admitted(captured,output)\nblock admitted(admitted_captured:readbuf,admitted_output:mutbuf)\n  v10:u64 = call(admitted_captured) {\"function\":\"cmdline_scalar_v1_first_nul\"}\n  v11:u64 = const() {\"value\":18446744073709551615}\n  v12:bool = compare.eq(v10,v11)\n  branch v12 bad_shape() parse(admitted_captured,admitted_output,v10)\nblock parse(parse_captured:readbuf,parse_output:mutbuf,parse_nul:u64)\n  v13:u64 = const() {\"value\":0}\n  v14:u64 = call(parse_captured,v13,parse_nul) {\"function\":\"cmdline_scalar_v1_radix\"}\n  v15:u64 = const() {\"value\":65535}\n  v16:u64 = bit.and(v14,v15)\n  v17:u64 = const() {\"value\":16}\n  v18:u64 = int.shr.checked(v14,v17)\n  v19:u64 = call(parse_captured,v16,v18,parse_nul) {\"function\":\"cmdline_scalar_v1_integer_end\"}\n  v20:u64 = call(parse_captured,v16,v19,v18) {\"function\":\"cmdline_scalar_v1_integer_value\"}\n  v21:bool = compare.gt(v19,v13)\n  branch v21 suffix_limit(parse_captured,parse_output,parse_nul,v19,v20) publish(parse_output,v20,v19)\nblock suffix_limit(suffix_limit_captured:readbuf,suffix_limit_output:mutbuf,suffix_limit_nul:u64,suffix_limit_end:u64,suffix_limit_value:u64)\n  v22:bool = compare.lt(suffix_limit_end,suffix_limit_nul)\n  branch v22 suffix(suffix_limit_captured,suffix_limit_output,suffix_limit_end,suffix_limit_value) publish(suffix_limit_output,suffix_limit_value,suffix_limit_end)\nblock suffix(suffix_captured:readbuf,suffix_output:mutbuf,suffix_end:u64,suffix_value:u64)\n  v23:usize = int.cast(suffix_end) {\"mode\":\"wrap\"}\n  v24:u8 = buffer.load(suffix_captured,v23)\n  v25:u64 = int.cast(v24) {\"mode\":\"wrap\"}\n  v26:u64 = call(v25) {\"function\":\"cmdline_scalar_v1_suffix_shift\"}\n  v27:u64 = const() {\"value\":0}\n  v28:bool = compare.gt(v26,v27)\n  branch v28 scale_limit(suffix_output,suffix_end,suffix_value,v26) publish(suffix_output,suffix_value,suffix_end)\nblock scale_limit(scale_limit_output:mutbuf,scale_limit_end:u64,scale_limit_value:u64,scale_limit_shift:u64)\n  v29:u64 = const() {\"value\":18446744073709551615}\n  v30:u64 = int.shr.checked(v29,scale_limit_shift)\n  v31:bool = compare.gt(scale_limit_value,v30)\n  branch v31 saturated(scale_limit_output,scale_limit_end) scaled(scale_limit_output,scale_limit_end,scale_limit_value,scale_limit_shift)\nblock saturated(saturated_output:mutbuf,saturated_end:u64)\n  v32:u64 = const() {\"value\":18446744073709551615}\n  v33:u64 = const() {\"value\":1}\n  v34:u64 = int.add.wrap(saturated_end,v33)\n  jump publish(saturated_output,v32,v34)\nblock scaled(scaled_output:mutbuf,scaled_end:u64,scaled_value:u64,scaled_shift:u64)\n  v35:u64 = int.shl.checked(scaled_value,scaled_shift)\n  v36:u64 = const() {\"value\":1}\n  v37:u64 = int.add.wrap(scaled_end,v36)\n  jump publish(scaled_output,v35,v37)\nblock publish(publish_output:mutbuf,publish_value:u64,publish_cursor:u64)\n  v38:usize = const() {\"value\":0}\n  v39:usize = const() {\"value\":8}\n  v40:u64 = call(publish_output,v38,publish_value,v39) {\"function\":\"cmdline_scalar_v1_store\"}\n  v41:u64 = call(publish_output,v39,publish_cursor,v39) {\"function\":\"cmdline_scalar_v1_store\"}\n  v42:u64 = const() {\"value\":0}\n  ret(v42)\nblock bad_shape()\n  v43:u64 = const() {\"value\":18446744073709551360}\n  ret(v43)\nend\nfn native_linux_get_option_v1(captured:readbuf,want_value:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,want_value:u64,output:mutbuf)\n  v0:usize = buffer.len(captured)\n  v1:usize = buffer.len(output)\n  v2:usize = const() {\"value\":1}\n  v3:usize = const() {\"value\":4096}\n  v4:usize = const() {\"value\":16}\n  v5:bool = compare.lt(v0,v2)\n  v6:bool = compare.gt(v0,v3)\n  v7:bool = compare.ne(v1,v4)\n  v8:bool = bool.or(v5,v6)\n  v9:bool = bool.or(v8,v7)\n  v10:u64 = const() {\"value\":1}\n  v11:bool = compare.gt(want_value,v10)\n  v12:bool = bool.or(v9,v11)\n  branch v12 bad_shape() admitted(captured,want_value,output)\nblock admitted(admitted_captured:readbuf,admitted_want_value:u64,admitted_output:mutbuf)\n  v13:u64 = call(admitted_captured) {\"function\":\"cmdline_scalar_v1_first_nul\"}\n  v14:u64 = const() {\"value\":18446744073709551615}\n  v15:bool = compare.eq(v13,v14)\n  branch v15 bad_shape() empty_check(admitted_captured,admitted_want_value,admitted_output,v13)\nblock empty_check(empty_check_captured:readbuf,empty_check_want_value:u64,empty_check_output:mutbuf,empty_check_nul:u64)\n  v16:u64 = const() {\"value\":0}\n  v17:bool = compare.eq(empty_check_nul,v16)\n  branch v17 empty(empty_check_output) sign(empty_check_captured,empty_check_want_value,empty_check_output,empty_check_nul)\nblock sign(sign_captured:readbuf,sign_want_value:u64,sign_output:mutbuf,sign_nul:u64)\n  v18:usize = const() {\"value\":0}\n  v19:u8 = buffer.load(sign_captured,v18)\n  v20:u8 = const() {\"value\":45}\n  v21:bool = compare.eq(v19,v20)\n  v22:u64 = const() {\"value\":1}\n  v23:u64 = const() {\"value\":0}\n  v24:u64 = select(v21,v22,v23)\n  v25:u64 = call(sign_captured,v24,sign_nul) {\"function\":\"cmdline_scalar_v1_radix\"}\n  jump parse(sign_captured,sign_want_value,sign_output,sign_nul,v24,v21,v25)\nblock parse(parse_captured:readbuf,parse_want_value:u64,parse_output:mutbuf,parse_nul:u64,parse_begin:u64,parse_negative:bool,parse_packed:u64)\n  v26:u64 = const() {\"value\":65535}\n  v27:u64 = bit.and(parse_packed,v26)\n  v28:u64 = const() {\"value\":16}\n  v29:u64 = int.shr.checked(parse_packed,v28)\n  v30:u64 = call(parse_captured,v27,v29,parse_nul) {\"function\":\"cmdline_scalar_v1_integer_end\"}\n  v31:u64 = call(parse_captured,v27,v30,v29) {\"function\":\"cmdline_scalar_v1_integer_value\"}\n  v32:u64 = const() {\"value\":0}\n  v33:u64 = int.sub.wrap(v32,v31)\n  v34:u64 = select(parse_negative,v33,v31)\n  v35:u64 = const() {\"value\":4294967295}\n  v36:u64 = bit.and(v34,v35)\n  v37:bool = compare.ne(v30,parse_begin)\n  v38:u64 = const() {\"value\":1}\n  v39:bool = compare.eq(parse_want_value,v38)\n  branch v39 write_value(parse_captured,parse_output,parse_nul,v30,v36,v37) status(parse_captured,parse_output,parse_nul,v30,v37)\nblock write_value(write_value_captured:readbuf,write_value_output:mutbuf,write_value_nul:u64,write_value_end:u64,write_value_value:u64,write_value_found:bool)\n  v40:usize = const() {\"value\":8}\n  v41:usize = const() {\"value\":4}\n  v42:u64 = call(write_value_output,v40,write_value_value,v41) {\"function\":\"cmdline_scalar_v1_store\"}\n  jump status(write_value_captured,write_value_output,write_value_nul,write_value_end,write_value_found)\nblock status(status_captured:readbuf,status_output:mutbuf,status_nul:u64,status_end:u64,status_found:bool)\n  v43:u64 = const() {\"value\":0}\n  branch status_found delimiter_limit(status_captured,status_output,status_nul,status_end) publish(status_output,status_end,v43)\nblock delimiter_limit(delimiter_limit_captured:readbuf,delimiter_limit_output:mutbuf,delimiter_limit_nul:u64,delimiter_limit_end:u64)\n  v44:bool = compare.lt(delimiter_limit_end,delimiter_limit_nul)\n  branch v44 delimiter(delimiter_limit_captured,delimiter_limit_output,delimiter_limit_end) ordinary(delimiter_limit_output,delimiter_limit_end)\nblock delimiter(delimiter_captured:readbuf,delimiter_output:mutbuf,delimiter_end:u64)\n  v45:usize = int.cast(delimiter_end) {\"mode\":\"wrap\"}\n  v46:u8 = buffer.load(delimiter_captured,v45)\n  v47:u8 = const() {\"value\":44}\n  v48:bool = compare.eq(v46,v47)\n  branch v48 comma(delimiter_output,delimiter_end) hyphen(delimiter_output,delimiter_end,v46)\nblock comma(comma_output:mutbuf,comma_end:u64)\n  v49:u64 = const() {\"value\":1}\n  v50:u64 = int.add.wrap(comma_end,v49)\n  v51:u64 = const() {\"value\":2}\n  jump publish(comma_output,v50,v51)\nblock hyphen(hyphen_output:mutbuf,hyphen_end:u64,hyphen_character:u8)\n  v52:u8 = const() {\"value\":45}\n  v53:bool = compare.eq(hyphen_character,v52)\n  v54:u64 = const() {\"value\":3}\n  v55:u64 = const() {\"value\":1}\n  v56:u64 = select(v53,v54,v55)\n  jump publish(hyphen_output,hyphen_end,v56)\nblock ordinary(ordinary_output:mutbuf,ordinary_end:u64)\n  v57:u64 = const() {\"value\":1}\n  jump publish(ordinary_output,ordinary_end,v57)\nblock empty(empty_output:mutbuf)\n  v58:u64 = const() {\"value\":0}\n  jump publish(empty_output,v58,v58)\nblock publish(publish_output:mutbuf,publish_cursor:u64,publish_status:u64)\n  v59:usize = const() {\"value\":0}\n  v60:usize = const() {\"value\":8}\n  v61:u64 = call(publish_output,v59,publish_cursor,v60) {\"function\":\"cmdline_scalar_v1_store\"}\n  ret(publish_status)\nblock bad_shape()\n  v62:u64 = const() {\"value\":18446744073709551360}\n  ret(v62)\nend\nfn cmdline_scalar_v1_first_nul(captured:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(captured:readbuf)\n  v0:usize = buffer.len(captured)\n  v1:usize = const() {\"value\":0}\n  jump check(captured,v0,v1)\nblock check(check_captured:readbuf,check_length:usize,check_index:usize)\n  v2:bool = compare.lt(check_index,check_length)\n  branch v2 load(check_captured,check_length,check_index) absent()\nblock load(load_captured:readbuf,load_length:usize,load_index:usize)\n  v3:u8 = buffer.load(load_captured,load_index)\n  v4:u8 = const() {\"value\":0}\n  v5:bool = compare.eq(v3,v4)\n  branch v5 found(load_index) advance(load_captured,load_length,load_index)\nblock advance(advance_captured:readbuf,advance_length:usize,advance_index:usize)\n  v6:usize = const() {\"value\":1}\n  v7:usize = int.add.wrap(advance_index,v6)\n  jump check(advance_captured,advance_length,v7)\nblock found(found_index:usize)\n  v8:u64 = int.cast(found_index) {\"mode\":\"wrap\"}\n  ret(v8)\nblock absent()\n  v9:u64 = const() {\"value\":18446744073709551615}\n  ret(v9)\nend\nfn cmdline_scalar_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  v0:u64 = const() {\"value\":48}\n  v1:u64 = const() {\"value\":57}\n  v2:bool = compare.ge(character,v0)\n  v3:bool = compare.le(character,v1)\n  v4:bool = bool.and(v2,v3)\n  branch v4 decimal(character) alphabetic(character)\nblock decimal(decimal_character:u64)\n  v5:u64 = const() {\"value\":48}\n  v6:u64 = int.sub.wrap(decimal_character,v5)\n  ret(v6)\nblock alphabetic(alphabetic_character:u64)\n  v7:u64 = const() {\"value\":32}\n  v8:u64 = bit.or(alphabetic_character,v7)\n  v9:u64 = const() {\"value\":97}\n  v10:u64 = const() {\"value\":102}\n  v11:bool = compare.ge(v8,v9)\n  v12:bool = compare.le(v8,v10)\n  v13:bool = bool.and(v11,v12)\n  branch v13 hexadecimal(v8) invalid()\nblock hexadecimal(hexadecimal_lower:u64)\n  v14:u64 = const() {\"value\":87}\n  v15:u64 = int.sub.wrap(hexadecimal_lower,v14)\n  ret(v15)\nblock invalid()\n  v16:u64 = const() {\"value\":18446744073709551615}\n  ret(v16)\nend\nfn cmdline_scalar_v1_radix(captured:readbuf,begin:u64,nul:u64) -> (u64) effects(read,trap) entry(start)\nblock start(captured:readbuf,begin:u64,nul:u64)\n  v0:bool = compare.lt(begin,nul)\n  branch v0 first(captured,begin,nul) decimal(begin)\nblock first(first_captured:readbuf,first_begin:u64,first_nul:u64)\n  v1:usize = int.cast(first_begin) {\"mode\":\"wrap\"}\n  v2:u8 = buffer.load(first_captured,v1)\n  v3:u8 = const() {\"value\":48}\n  v4:bool = compare.eq(v2,v3)\n  branch v4 second_limit(first_captured,first_begin,first_nul) decimal(first_begin)\nblock second_limit(second_limit_captured:readbuf,second_limit_begin:u64,second_limit_nul:u64)\n  v5:u64 = const() {\"value\":1}\n  v6:u64 = int.add.wrap(second_limit_begin,v5)\n  v7:bool = compare.lt(v6,second_limit_nul)\n  branch v7 second(second_limit_captured,second_limit_begin,second_limit_nul,v6) octal(second_limit_begin)\nblock second(second_captured:readbuf,second_begin:u64,second_nul:u64,second_index:u64)\n  v8:usize = int.cast(second_index) {\"mode\":\"wrap\"}\n  v9:u8 = buffer.load(second_captured,v8)\n  v10:u64 = int.cast(v9) {\"mode\":\"wrap\"}\n  v11:u64 = const() {\"value\":32}\n  v12:u64 = bit.or(v10,v11)\n  v13:u64 = const() {\"value\":120}\n  v14:bool = compare.eq(v12,v13)\n  branch v14 digit_limit(second_captured,second_begin,second_nul) octal(second_begin)\nblock digit_limit(digit_limit_captured:readbuf,digit_limit_begin:u64,digit_limit_nul:u64)\n  v15:u64 = const() {\"value\":2}\n  v16:u64 = int.add.wrap(digit_limit_begin,v15)\n  v17:bool = compare.lt(v16,digit_limit_nul)\n  branch v17 digit(digit_limit_captured,digit_limit_begin,v16) octal(digit_limit_begin)\nblock digit(digit_captured:readbuf,digit_begin:u64,digit_index:u64)\n  v18:usize = int.cast(digit_index) {\"mode\":\"wrap\"}\n  v19:u8 = buffer.load(digit_captured,v18)\n  v20:u64 = int.cast(v19) {\"mode\":\"wrap\"}\n  v21:u64 = call(v20) {\"function\":\"cmdline_scalar_v1_digit\"}\n  v22:u64 = const() {\"value\":16}\n  v23:bool = compare.lt(v21,v22)\n  branch v23 hexadecimal(digit_index) octal(digit_begin)\nblock decimal(decimal_begin:u64)\n  v24:u64 = const() {\"value\":655360}\n  v25:u64 = bit.or(decimal_begin,v24)\n  ret(v25)\nblock octal(octal_begin:u64)\n  v26:u64 = const() {\"value\":524288}\n  v27:u64 = bit.or(octal_begin,v26)\n  ret(v27)\nblock hexadecimal(hexadecimal_begin:u64)\n  v28:u64 = const() {\"value\":1048576}\n  v29:u64 = bit.or(hexadecimal_begin,v28)\n  ret(v29)\nend\nfn cmdline_scalar_v1_integer_end(captured:readbuf,begin:u64,base:u64,nul:u64) -> (u64) effects(read,trap) entry(start)\nblock start(captured:readbuf,begin:u64,base:u64,nul:u64)\n  jump check(captured,begin,base,nul)\nblock check(check_captured:readbuf,check_index:u64,check_base:u64,check_nul:u64)\n  v0:bool = compare.lt(check_index,check_nul)\n  branch v0 load(check_captured,check_index,check_base,check_nul) finish(check_index)\nblock load(load_captured:readbuf,load_index:u64,load_base:u64,load_nul:u64)\n  v1:usize = int.cast(load_index) {\"mode\":\"wrap\"}\n  v2:u8 = buffer.load(load_captured,v1)\n  v3:u64 = int.cast(v2) {\"mode\":\"wrap\"}\n  v4:u64 = call(v3) {\"function\":\"cmdline_scalar_v1_digit\"}\n  v5:bool = compare.lt(v4,load_base)\n  branch v5 advance(load_captured,load_index,load_base,load_nul) finish(load_index)\nblock advance(advance_captured:readbuf,advance_index:u64,advance_base:u64,advance_nul:u64)\n  v6:u64 = const() {\"value\":1}\n  v7:u64 = int.add.wrap(advance_index,v6)\n  jump check(advance_captured,v7,advance_base,advance_nul)\nblock finish(finish_index:u64)\n  ret(finish_index)\nend\nfn cmdline_scalar_v1_integer_value(captured:readbuf,begin:u64,end:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(captured:readbuf,begin:u64,end:u64,base:u64)\n  v0:u64 = const() {\"value\":10}\n  v1:u64 = const() {\"value\":8}\n  v2:bool = compare.eq(base,v0)\n  v3:bool = compare.eq(base,v1)\n  v4:u64 = const() {\"value\":1844674407370955161}\n  v5:u64 = const() {\"value\":2305843009213693951}\n  v6:u64 = const() {\"value\":1152921504606846975}\n  v7:u64 = const() {\"value\":5}\n  v8:u64 = const() {\"value\":7}\n  v9:u64 = const() {\"value\":15}\n  v10:u64 = select(v3,v5,v6)\n  v11:u64 = select(v2,v4,v10)\n  v12:u64 = select(v3,v8,v9)\n  v13:u64 = select(v2,v7,v12)\n  v14:u64 = const() {\"value\":0}\n  jump check(captured,begin,end,base,v11,v13,v14)\nblock check(check_captured:readbuf,check_index:u64,check_end:u64,check_base:u64,check_limit:u64,check_remainder:u64,check_accumulator:u64)\n  v15:bool = compare.lt(check_index,check_end)\n  branch v15 load(check_captured,check_index,check_end,check_base,check_limit,check_remainder,check_accumulator) finish(check_accumulator)\nblock load(load_captured:readbuf,load_index:u64,load_end:u64,load_base:u64,load_limit:u64,load_remainder:u64,load_accumulator:u64)\n  v16:usize = int.cast(load_index) {\"mode\":\"wrap\"}\n  v17:u8 = buffer.load(load_captured,v16)\n  v18:u64 = int.cast(v17) {\"mode\":\"wrap\"}\n  v19:u64 = call(v18) {\"function\":\"cmdline_scalar_v1_digit\"}\n  v20:bool = compare.gt(load_accumulator,load_limit)\n  v21:bool = compare.eq(load_accumulator,load_limit)\n  v22:bool = compare.gt(v19,load_remainder)\n  v23:bool = bool.and(v21,v22)\n  v24:bool = bool.or(v20,v23)\n  branch v24 saturated() advance(load_captured,load_index,load_end,load_base,load_limit,load_remainder,load_accumulator,v19)\nblock advance(advance_captured:readbuf,advance_index:u64,advance_end:u64,advance_base:u64,advance_limit:u64,advance_remainder:u64,advance_accumulator:u64,advance_digit:u64)\n  v25:u64 = int.mul.wrap(advance_accumulator,advance_base)\n  v26:u64 = int.add.wrap(v25,advance_digit)\n  v27:u64 = const() {\"value\":1}\n  v28:u64 = int.add.wrap(advance_index,v27)\n  jump check(advance_captured,v28,advance_end,advance_base,advance_limit,advance_remainder,v26)\nblock finish(finish_accumulator:u64)\n  ret(finish_accumulator)\nblock saturated()\n  v29:u64 = const() {\"value\":18446744073709551615}\n  ret(v29)\nend\nfn cmdline_scalar_v1_suffix_shift(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  v0:u64 = const() {\"value\":32}\n  v1:u64 = bit.or(character,v0)\n  jump test_e(v1)\nblock test_e(test_e_lower:u64)\n  v2:u64 = const() {\"value\":101}\n  v3:bool = compare.eq(test_e_lower,v2)\n  branch v3 shift_e() test_p(test_e_lower)\nblock test_p(test_p_lower:u64)\n  v4:u64 = const() {\"value\":112}\n  v5:bool = compare.eq(test_p_lower,v4)\n  branch v5 shift_p() test_t(test_p_lower)\nblock test_t(test_t_lower:u64)\n  v6:u64 = const() {\"value\":116}\n  v7:bool = compare.eq(test_t_lower,v6)\n  branch v7 shift_t() test_g(test_t_lower)\nblock test_g(test_g_lower:u64)\n  v8:u64 = const() {\"value\":103}\n  v9:bool = compare.eq(test_g_lower,v8)\n  branch v9 shift_g() test_m(test_g_lower)\nblock test_m(test_m_lower:u64)\n  v10:u64 = const() {\"value\":109}\n  v11:bool = compare.eq(test_m_lower,v10)\n  branch v11 shift_m() test_k(test_m_lower)\nblock test_k(test_k_lower:u64)\n  v12:u64 = const() {\"value\":107}\n  v13:bool = compare.eq(test_k_lower,v12)\n  branch v13 shift_k() none()\nblock shift_e()\n  v14:u64 = const() {\"value\":60}\n  ret(v14)\nblock shift_p()\n  v15:u64 = const() {\"value\":50}\n  ret(v15)\nblock shift_t()\n  v16:u64 = const() {\"value\":40}\n  ret(v16)\nblock shift_g()\n  v17:u64 = const() {\"value\":30}\n  ret(v17)\nblock shift_m()\n  v18:u64 = const() {\"value\":20}\n  ret(v18)\nblock shift_k()\n  v19:u64 = const() {\"value\":10}\n  ret(v19)\nblock none()\n  v20:u64 = const() {\"value\":0}\n  ret(v20)\nend\nfn cmdline_scalar_v1_store(output:mutbuf,offset:usize,value:u64,count:usize) -> (u64) effects(write,trap) entry(start)\nblock start(output:mutbuf,offset:usize,value:u64,count:usize)\n  v0:usize = const() {\"value\":0}\n  jump check(output,offset,value,count,v0)\nblock check(check_output:mutbuf,check_offset:usize,check_value:u64,check_count:usize,check_index:usize)\n  v1:bool = compare.lt(check_index,check_count)\n  branch v1 write(check_output,check_offset,check_value,check_count,check_index) finish()\nblock write(write_output:mutbuf,write_offset:usize,write_value:u64,write_count:usize,write_index:usize)\n  v2:u64 = int.cast(write_index) {\"mode\":\"wrap\"}\n  v3:u64 = const() {\"value\":8}\n  v4:u64 = int.mul.wrap(v2,v3)\n  v5:u64 = int.shr.checked(write_value,v4)\n  v6:u8 = int.cast(v5) {\"mode\":\"wrap\"}\n  v7:usize = int.add.wrap(write_offset,write_index)\n  _ = buffer.store(write_output,v7,v6)\n  v8:usize = const() {\"value\":1}\n  v9:usize = int.add.wrap(write_index,v8)\n  jump check(write_output,write_offset,write_value,write_count,v9)\nblock finish()\n  v10:u64 = const() {\"value\":0}\n  ret(v10)\nend\n"
CHANGES={
  "integer-overflow-zero": {
    "function": "cmdline_scalar_v1_integer_value",
    "before": "  v29:u64 = const() {\"value\":18446744073709551615}",
    "after": "  v29:u64 = const() {\"value\":0}"
  },
  "consume-bare-suffix": {
    "function": "native_linux_memparse_v1",
    "before": "  v21:bool = compare.gt(v19,v13)",
    "after": "  v21:bool = compare.ge(v19,v13)"
  },
  "keep-no-digit-output": {
    "function": "native_linux_get_option_v1",
    "before": "  branch v39 write_value(parse_captured,parse_output,parse_nul,v30,v36,v37) status(parse_captured,parse_output,parse_nul,v30,v37)",
    "after": "  branch v37 write_value(parse_captured,parse_output,parse_nul,v30,v36,v37) status(parse_captured,parse_output,parse_nul,v30,v37)"
  }
}
def require(condition,message):
 if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
 return result
def fixed_inputs():
 result=[]
 for path,size,blob,digest in PINS:
  local=ROOT/LOCKED/path;raw=local.read_bytes()
  require(len(raw)==size and sha(raw)==digest and git_blob(raw)==blob,"Original identity: "+path)
  result.append(dict(upstream_path=path,**identity(local)))
 for region in REGIONS:
  whole=(ROOT/region["source_local_path"]).read_bytes()
  raw=whole[region["byte_offset"]:region["byte_offset"]+region["bytes"]]
  require(len(whole)==region["source_bytes"] and sha(whole)==region["source_sha256"] and
          git_blob(whole)==region["source_git_blob"],"Complete region source identity")
  require(len(raw)==region["bytes"] and sha(raw)==region["sha256"],"Exact function region identity")
 parent=PARENT.read_bytes()
 require(len(parent)==37220 and sha(parent)==PARENT_SHA and git_blob(parent)==PARENT_GIT,
         "Frozen typed author parent identity")
 return result
def replace_function(text,name,before,after):
 start=text.index("fn "+name+"(");end=text.index("\nend\n",start)+5
 body=text[start:end]
 require(body.count(before)==1,"Function-scoped edit is not unique: "+name)
 return text[:start]+body.replace(before,after,1)+text[end:]
def template(variant="correct"):
 require(variant in VARIANTS,"Unknown variant")
 text=CORRECT
 if variant!="correct":
  change=CHANGES[variant]
  text=replace_function(text,change["function"],change["before"],change["after"])
 return text.encode("ascii")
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
   types=[block["locals"][value] for value in args];attributes=json.loads(attrs,object_pairs_hook=unique_object) if attrs else {}
   if op=="const":
    limit={"u64":MASK64,"usize":MASK64,"u8":255}.get(kind)
    require(limit is not None and not args and set(attributes)=={"value"} and
            type(attributes["value"]) is int and 0<=attributes["value"]<=limit,"Invalid integer constant")
   elif op in binary:
    require(kind in numeric and types==[kind,kind] and not attributes,"Invalid integer operation")
   elif op in ("bool.and","bool.or"):
    require(kind=="bool" and types==["bool","bool"] and not attributes,"Invalid boolean operation")
   elif op=="select":
    require(kind in numeric|{"bool"} and types==["bool",kind,kind] and not attributes,"Invalid typed select")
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
 require(set(by_name)==set(SIGNATURES),"Wrong complete function set")
 expected=SIGNATURES
 expected_effects=EFFECTS
 for fn in functions:
  require([kind for _,kind in fn["parameters"]]==expected[fn["name"]],"Wrong signature")
  require(fn["effects"]==expected_effects[fn["name"]],"Wrong function effects")
  for b in fn["blocks"].values():
   require(len(b["statements"])+1<=16,"More than16 operations including terminator")
   require(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"])<=16,"Block parameter word bound")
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
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1
               for _,kind in b["parameters"]) for b in fn["blocks"].values()),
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
 return dict(schema="heptakernel.linux-cmdline-scalar-source-lock.v1",
  repository="gregkh/linux",commit=LINUX_COMMIT,
  files=[dict(upstream_path=path,local_path=LOCKED+"/"+path,bytes=size,git_blob=blob,sha256=digest,
              url="https://github.com/gregkh/linux/blob/"+LINUX_COMMIT+"/"+path)
         for path,size,blob,digest in PINS],
  entry_functions=["memparse","get_option"],
  private_dependencies=["simple_strtoull","simple_strntoull","_parse_integer_fixup_radix",
                        "_parse_integer_limit","check_mul_overflow","check_add_overflow","check_shl_overflow","isxdigit"],
  compiled_originals=[],compiled_regions=[],original_source_modifications=[],
  prospective_whole_translation_units=["lib/cmdline.c","lib/kstrtox.c","lib/ctype.c"],
  prospective_compiled_regions=[dict(row) for row in REGIONS if row["function"] in ("simple_strntoull","simple_strtoull")],
  inspected_additional_regions=[dict(row) for row in REGIONS if row["function"] not in ("simple_strntoull","simple_strtoull")],
  region_policy="A future host reference may extract these exact byte regions while retaining and binding the complete original vsprintf.c. It must record actual compiled_regions separately; this is not a whole-vsprintf translation-unit compilation.",
  test_originals=["lib/tests/cmdline_kunit.c"],
  original_tests_executed=False,original_KUnit_random_generation_executed=False,
  consumer_originals=["init/main.c","kernel/crash_reserve.c"],
  consumer_calls={"loglevel":"get_option","parse_crashkernel_simple":"memparse"},
  consumers_executed=False,prototypes_original="include/linux/string.h",
  author_parser_parent=dict(repository="TrillionniumFoundation/HeptaKernel",commit=PARENT_COMMIT,
    upstream_path="tools/author_linux_uuid_guid_v1.py",local_path=str(PARENT.relative_to(ROOT)),
    bytes=37220,git_blob=PARENT_GIT,sha256=PARENT_SHA,
    use="Typed statement/CFG parser source adapted to this exact nine-function template; parent fixture is data and is never imported or executed."),
  original_contract=dict(radix="Base 0: hexadecimal only when 0x/0X is followed by a hexadecimal digit; otherwise leading zero selects octal, else decimal.",
    unsigned_integer_overflow="Saturate to ULLONG_MAX and continue consuming every valid digit.",
    memparse_suffix="K/M/G/T/P/E, either case, multiply by 2**10 through 2**60 with saturation; consume a suffix only after at least one number character.",
    get_option_minus="Consume one leading minus, apply unsigned u64 negation, then retain low32 bits for the int result.",
    get_option_narrowing="LP64/GCC two's-complement int32 conversion must be separately asserted by any future host reference.",
    get_option_no_digits="For a nonempty original string and a requested value, write zero even when no digits were found; a lone minus leaves cursor1.",
    get_option_empty="No int output update; caller cursor remains at zero.",
    get_option_delimiters="A comma is consumed and returns2; a following hyphen is not consumed and returns3; other accepted numbers return1.",
    NUL="A resident first NUL terminates input; bytes after it do not participate in parsing."),
  excluded_functions=["get_options","get_range","parse_option_str","next_arg"],
  source_only_scope="Ordinary resident disjoint buffers; no kernel command-line integration, usercopy, RNG, guest, or default-runtime adoption.",
  stage="source_only",compiler_calls=0,original_C_calls=0,native_calls=0,guest_calls=0)
def contract(raw):
 fixed_inputs();checked=validate(raw)
 require(checked["variant"]=="correct","ABI only describes correct subject")
 counts={name:sum(row[name] for row in checked["functions"])
         for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 return dict(schema="heptakernel.native-linux-cmdline-scalar-abi.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  profile="hepta.hia.program.disjoint.v1",
  exports={EXPORTS[0]:dict(parameters=[6,7],effects=14),
           EXPORTS[1]:dict(parameters=[6,1,7],effects=14)},
  arguments={EXPORTS[0]:["captured:readbuf","output:mutbuf"],
             EXPORTS[1]:["captured:readbuf","want_value:u64","output:mutbuf"]},
  register_words={EXPORTS[0]:4,EXPORTS[1]:5},result="u64",external_imports=0,
  capture=dict(minimum=1,maximum=4096,first_NUL_required=True,
    ignored_suffix="Complete input bytes after the first NUL remain unchanged and are never loaded.",
    missing_NUL="HIA_BAD_SHAPE after a bounded readonly scan; output remains unchanged."),
  output=dict(exact_length=16,shape_refusal=HIA_BAD_SHAPE,shape_or_NUL_refusal_preserves_all_bytes=True,
    memparse_layout=[dict(offset=0,bytes=8,encoding="little-endian u64",field="saturated value"),
                    dict(offset=8,bytes=8,encoding="little-endian u64",field="relative cursor")],
    get_option_layout=[dict(offset=0,bytes=8,encoding="little-endian u64",field="relative cursor",write="every admitted call"),
                       dict(offset=8,bytes=4,encoding="little-endian u32",field="int bit pattern",write="want_value==1 and first NUL is not at zero"),
                       dict(offset=12,bytes=4,field="retained caller bytes",write="never")],
    no_output_data_loads=True,byte_store_atomicity_not_claimed=True),
  memparse=dict(return_code=0,unsigned_saturation=MASK64,base=0,
    suffix_shifts={"K":10,"M":20,"G":30,"T":40,"P":50,"E":60},suffix_case_insensitive=True,
    no_digit_return="value0 and cursor0, even for a bare recognized suffix"),
  get_option=dict(want_value="The complete u64 must equal0 or1; high bits are not masked.",
    returns={"no_integer":0,"integer":1,"integer_and_consumed_comma":2,"integer_before_unconsumed_hyphen":3},
    output_value_bits=32,negative="Unsigned u64 negation before the final low32 projection.",
    empty_string="Cursor0 is stored; value and tail bytes stay unchanged.",
    nonempty_no_digits="If want_value==1, store0 to bytes8..11. Consume a leading minus but no comma.",
    want_zero="Bytes8..15 stay unchanged for every admitted call."),
  input_is_readonly=True,stable_disjoint_views_required=True,
  preconditions=["Every view's complete declared length is resident.",
    "Captured input remains stable across the NUL, digit-end, and saturating-value passes.",
    "Output is exclusively mutable and physically disjoint from captured input.",
    "No NULL input pointer, concurrent mutation, page-fault recovery, ownership transfer, or physical-address operation is modeled."],
  admission_order=["Check input1..4096, output exactly16, and complete want_value when present without data access.",
    "Scan for the first NUL within the bounded readonly input.",
    "Choose radix and scan the complete valid digit prefix; calculate its saturated u64 value.",
    "Apply memparse suffix or get_option sign, low32 value output and delimiter/cursor side effects.",
    "Publish ordinary little-endian byte stores in the documented order and return."],
  source_bounds=dict(maximum_call_depth=3,recursive_calls=0,maximum_input_load_index=4095,
    maximum_output_store_index=15,maximum_input_loads_conservative=3*4096+8,
    first_NUL_scan_iterations_maximum=4096,digit_end_iterations_maximum=4095,
    digit_value_iterations_maximum=4095,maximum_byte_stores=16,
    checked_shifts="Radix unpack16; suffix10,20,30,40,50,60; output byte shifts0,8,...56.",
    shape_refusal_data_loads=0,shape_refusal_data_stores=0,missing_NUL_output_stores=0,
    all_input_data_loads_at_or_before_first_NUL=True),
  source_binding=dict(complete_correct_template=True,complete_three_declared_variants=True,
    all_instructions_and_CFG_edges_bound=True,typed_CFG_and_call_checks=True,general_unrestricted_HIA_verifier=False),
  reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,lock=str(LOCK.relative_to(ROOT))),
  qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,default_runtime_adopted=False,
  machine_stack_measured=False,unchanged_native_stack_budget=65536,full_linux_acceptance="HOLD")

def structural_controls():
 raw=template();bad=[]
 def add(label,function,before,after,typed=False):
  changed=replace_function(raw.decode("ascii"),function,before,after).encode("ascii")
  require(changed!=raw,"Ineffective malformed-source control")
  bad.append((label,changed,typed))
 add("memparse-shape-bypass",EXPORTS[0],
     "  branch v9 bad_shape() admitted(captured,output)","  jump admitted(captured,output)")
 add("get-option-shape-and-want-bypass",EXPORTS[1],
     "  branch v12 bad_shape() admitted(captured,want_value,output)","  jump admitted(captured,want_value,output)")
 add("memparse-NUL-refusal-bypass",EXPORTS[0],
     "  branch v12 bad_shape() parse(admitted_captured,admitted_output,v10)",
     "  jump parse(admitted_captured,admitted_output,v10)")
 add("input-maximum-changed",EXPORTS[0],
     '  v3:usize = const() {"value":4096}','  v3:usize = const() {"value":4097}')
 add("output-exact-size-changed",EXPORTS[1],
     '  v4:usize = const() {"value":16}','  v4:usize = const() {"value":15}')
 add("want-high-bits-accepted",EXPORTS[1],
     '  v10:u64 = const() {"value":1}','  v10:u64 = const() {"value":4294967297}')
 add("integer-saturation-value-changed","cmdline_scalar_v1_integer_value",
     '  v29:u64 = const() {"value":18446744073709551615}','  v29:u64 = const() {"value":1}')
 add("decimal-limit-changed","cmdline_scalar_v1_integer_value",
     '  v4:u64 = const() {"value":1844674407370955161}','  v4:u64 = const() {"value":1844674407370955162}')
 add("octal-limit-changed","cmdline_scalar_v1_integer_value",
     '  v5:u64 = const() {"value":2305843009213693951}','  v5:u64 = const() {"value":2305843009213693952}')
 add("hex-limit-changed","cmdline_scalar_v1_integer_value",
     '  v6:u64 = const() {"value":1152921504606846975}','  v6:u64 = const() {"value":1152921504606846976}')
 add("hex-prefix-digit-check-bypass","cmdline_scalar_v1_radix",
     "  branch v23 hexadecimal(digit_index) octal(digit_begin)","  jump hexadecimal(digit_index)")
 add("value-width-changed",EXPORTS[1],
     '  v35:u64 = const() {"value":4294967295}','  v35:u64 = const() {"value":18446744073709551615}')
 add("comma-not-consumed",EXPORTS[1],
     "  v50:u64 = int.add.wrap(comma_end,v49)","  v50:u64 = int.sub.wrap(comma_end,v49)")
 add("hyphen-status-changed",EXPORTS[1],
     '  v54:u64 = const() {"value":3}','  v54:u64 = const() {"value":2}')
 add("suffix-magnitude-changed","cmdline_scalar_v1_suffix_shift",
     '  v14:u64 = const() {"value":60}','  v14:u64 = const() {"value":59}')
 add("store-byte-stride-changed","cmdline_scalar_v1_store",
     '  v3:u64 = const() {"value":8}','  v3:u64 = const() {"value":7}')
 add("duplicate-block-parameter","cmdline_scalar_v1_first_nul",
     "block check(check_captured:readbuf,check_length:usize,check_index:usize)",
     "block check(check_captured:readbuf,check_length:usize,check_index:usize,check_index:usize)",True)
 add("block-param-SSA-collision",EXPORTS[0],
     "  v0:usize = buffer.len(captured)","  captured:usize = buffer.len(captured)",True)
 add("wrong-comparison-result-type",EXPORTS[0],
     "  v5:bool = compare.lt(v0,v2)","  v5:u64 = compare.lt(v0,v2)",True)
 add("edge-arity","cmdline_scalar_v1_first_nul",
     "  jump check(captured,v0,v1)","  jump check(captured,v0)",True)
 add("undefined-view-edge-operand","cmdline_scalar_v1_first_nul",
     "  jump check(captured,v0,v1)","  jump check(absent_captured,v0,v1)",True)
 add("undefined-edge-operand","cmdline_scalar_v1_first_nul",
     "  jump check(captured,v0,v1)","  jump check(captured,v0,not_defined)",True)
 add("unknown-block-target","cmdline_scalar_v1_first_nul",
     "  jump check(captured,v0,v1)","  jump absent_block(captured,v0,v1)",True)
 add("unknown-callee","cmdline_scalar_v1_radix",
     '  v21:u64 = call(v20) {"function":"cmdline_scalar_v1_digit"}',
     '  v21:u64 = call(v20) {"function":"unknown_provider"}',True)
 add("wrong-call-type","cmdline_scalar_v1_radix",
     '  v21:u64 = call(v20) {"function":"cmdline_scalar_v1_digit"}',
     '  v21:u64 = call(v19) {"function":"cmdline_scalar_v1_digit"}',True)
 add("write-effect-removed","cmdline_scalar_v1_store",
     "effects(write,trap)","effects(trap)",True)
 add("missing-block-terminator","cmdline_scalar_v1_digit",
     "  ret(v6)\nblock alphabetic","block alphabetic",True)
 add("duplicate-attribute","cmdline_scalar_v1_suffix_shift",
     '  v14:u64 = const() {"value":60}','  v14:u64 = const() {"value":60,"value":60}',True)
 add("select-condition-type",EXPORTS[1],
     "  v24:u64 = select(v21,v22,v23)","  v24:u64 = select(v22,v22,v23)",True)
 add("recursive-call","cmdline_scalar_v1_digit",
     "  v6:u64 = int.sub.wrap(decimal_character,v5)",
     '  v6:u64 = call(decimal_character) {"function":"cmdline_scalar_v1_digit"}',True)
 add("unreachable-block","cmdline_scalar_v1_suffix_shift",
     '  ret(v20)\nend\n',
     '  ret(v20)\nblock unused()\n  v21:u64 = const() {"value":0}\n  ret(v21)\nend\n',True)
 add("out-of-range-constant","cmdline_scalar_v1_suffix_shift",
     '  v14:u64 = const() {"value":60}','  v14:u64 = const() {"value":18446744073709551616}',True)
 bad.extend([("missing-final-LF",raw[:-1],True),("extra-empty-line",raw+b"\n",True),
             ("empty-source",b"",True)])
 result=[]
 for label,changed,typed in bad:
  try:validate(changed)
  except (ValueError,UnicodeError) as error:binding_error=str(error)
  else:raise ValueError("Changed source admitted: "+label)
  typed_error=None
  if typed:
   try:parse_structure(changed)
   except (ValueError,UnicodeError) as error:typed_error=str(error)
   else:raise ValueError("Typed malformed source admitted: "+label)
  result.append(dict(label=label,rejected=True,complete_binding_error=binding_error,
                     independent_typed_parser_rejection_required=typed,typed_parser_error=typed_error,
                     changed_sha256=sha(changed),changed_bytes=len(changed)))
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
 return dict(schema="heptakernel.cmdline-scalar-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(Path(__file__).resolve()),abi=identity(ABI),source_lock=identity(LOCK),
  typed_parser_parent=identity(PARENT),originals=fixed_inputs(),variants=variants,
  malformed_source_rejections=len(controls),typed_parser_rejections=sum(c["independent_typed_parser_rejection_required"] for c in controls),
  controls=controls,compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,guest_calls=0,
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
                       typed_parser_rejections=report["typed_parser_rejections"],
                       compiler_calls=0,native_calls=0),sort_keys=True))
if __name__=="__main__":main()
