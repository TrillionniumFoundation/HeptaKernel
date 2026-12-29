#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded parse_option_str/next_arg HIA templates; ordinary source data only."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_cmdline_helpers_v1.hepta"
ABI=ROOT/"compatibility/native-linux-cmdline-helpers-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-cmdline-helpers-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/cmdline_helpers_v1_locked"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="728a6c966a2c349ad90fccba72168985b71df5ca"
BASE_TREE="48c69c7059efda3b294bfb1eee39dd956413b6f6"
EXPORTS=("native_linux_parse_option_str_v1","native_linux_next_arg_v1")
EXPORT=EXPORTS[0]
VARIANTS=("correct","prefix-boundary-dropped","nbsp-not-space","closing-quote-retained")
MASK64=(1<<64)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=json.loads(r'''[
  {
    "upstream_path": "lib/cmdline.c",
    "bytes": 6720,
    "sha256": "ab8dea19d720ea8ea974a090e63f927ac7f8d2a37241732875b8b5abbbf1083e",
    "git_blob": "40b98d943a9ae5e670fb2912174b65c2eb43ce0a"
  },
  {
    "upstream_path": "lib/ctype.c",
    "bytes": 1426,
    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59",
    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0"
  },
  {
    "upstream_path": "include/linux/ctype.h",
    "bytes": 1912,
    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50",
    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c"
  },
  {
    "upstream_path": "include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542"
  },
  {
    "upstream_path": "lib/tests/cmdline_kunit.c",
    "bytes": 9362,
    "sha256": "84f38a99a481f078a93240be12fb3975fca69fca1e8cf22d78dace6a66258ed8",
    "git_blob": "12b85f255b651c2acfb54d8dfdf7991563a6fc8a"
  },
  {
    "upstream_path": "lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c"
  },
  {
    "upstream_path": "lib/string_helpers.c",
    "bytes": 25180,
    "sha256": "674e41d0f69f197783bc6970fd887a52e2cd92ff7956ac6b2d0bb700c2969535",
    "git_blob": "98d6ed0eaab7e9f3d54e420c404629a28b925bf4"
  }
]''')
PARENTS=json.loads(r'''[
  {
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "728a6c966a2c349ad90fccba72168985b71df5ca",
    "upstream_path": "tools/author_linux_cmdline_scalar_v1.py",
    "local_path": "tests/fixtures/linux_cmdline_helpers_v1/typed-author-parent.py.txt",
    "bytes": 57737,
    "sha256": "4a25e5adcd9f956f6371397b32371cd1f64ba629d56f0faadf035e26b3afdb83",
    "git_blob": "afaed1a0bfdc2dee59026765a8423edabb1399fa"
  },
  {
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "728a6c966a2c349ad90fccba72168985b71df5ca",
    "upstream_path": "tests/linux_cmdline_scalar_v1_source_eval.py",
    "local_path": "tests/fixtures/linux_cmdline_helpers_v1/source-evaluator-parent.py.txt",
    "bytes": 18707,
    "sha256": "9e8cf035b07169be40d1c42e92c11644afb107484389f1a24f41cea7e0c19fc4",
    "git_blob": "e2a29d961485fcf241ce7933278078e21e42d3f1"
  },
  {
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "728a6c966a2c349ad90fccba72168985b71df5ca",
    "upstream_path": "src/linux_cmdline_scalar_v1.hepta",
    "local_path": "tests/fixtures/linux_cmdline_helpers_v1/hia-parent.hepta.txt",
    "bytes": 19293,
    "sha256": "90424ceaf4956b9ecdd5ed8e93ad82a649d083e9faf1731af4d3baf9211be43e",
    "git_blob": "453221cdce76bdc3a95ad69e66f7b8c598f86748"
  }
]''')
REGIONS=json.loads(r'''[
  {
    "function": "parse_option_str",
    "upstream_path": "lib/cmdline.c",
    "byte_offset": 5438,
    "bytes": 292,
    "sha256": "6218bb78fb6326f9d5608abee32f52fc291b873e35bb8701e9aed9e45a36492f",
    "git_blob": "141fa250a3b9ebc6ad6f83fa995dba5ada2bc1f1"
  },
  {
    "function": "next_arg",
    "upstream_path": "lib/cmdline.c",
    "byte_offset": 5893,
    "bytes": 802,
    "sha256": "f0199b7e58216ef3f5b8c8224baacc322381c61b57f4e414db89ac9dd71bcb41",
    "git_blob": "c45d9544b5be2f55b824682a795fcfffb58c679a"
  },
  {
    "function": "strncmp",
    "upstream_path": "lib/string.c",
    "byte_offset": 6275,
    "bytes": 221,
    "sha256": "f40835b17d5cd17b0cf1ce7493e604011127e968cc2356be910e9a9389ab6cc4",
    "git_blob": "785429ce04afaed9bf92f778f88a841478563931"
  },
  {
    "function": "strlen",
    "upstream_path": "lib/string.c",
    "byte_offset": 8748,
    "bytes": 117,
    "sha256": "dc6f15f56588bcd027a2e43a1437c9de975f53b195918f008c0cfe4e2db304c1",
    "git_blob": "20159f688be8c92813e2597ecf2676895793f33b"
  },
  {
    "function": "skip_spaces",
    "upstream_path": "lib/string_helpers.c",
    "byte_offset": 19743,
    "bytes": 92,
    "sha256": "94e2390e696ae87bc8ac198e06bbf3f7197cbc175f8e123612e4c4d9d6e10dad",
    "git_blob": "9862e9982156939c15bfc15b3fb9d1adcc241c3b"
  }
]''')
SIGNATURES=json.loads(r'''{
  "native_linux_parse_option_str_v1": [
    "readbuf",
    "readbuf"
  ],
  "native_linux_next_arg_v1": [
    "mutbuf",
    "mutbuf"
  ],
  "cmdline_helpers_v1_first_nul_ro": [
    "readbuf"
  ],
  "cmdline_helpers_v1_first_nul_rw": [
    "mutbuf"
  ],
  "cmdline_helpers_v1_prefix_equal": [
    "readbuf",
    "readbuf",
    "u64",
    "u64",
    "u64"
  ],
  "cmdline_helpers_v1_is_space": [
    "u8"
  ],
  "cmdline_helpers_v1_trim_last_quote": [
    "mutbuf",
    "u64",
    "u64"
  ],
  "cmdline_helpers_v1_skip_spaces": [
    "mutbuf",
    "u64",
    "u64"
  ],
  "cmdline_helpers_v1_store": [
    "mutbuf",
    "usize",
    "u64",
    "usize"
  ]
}''')
EFFECTS=json.loads(r'''{
  "native_linux_parse_option_str_v1": [
    "read",
    "trap"
  ],
  "native_linux_next_arg_v1": [
    "read",
    "write",
    "trap"
  ],
  "cmdline_helpers_v1_first_nul_ro": [
    "read",
    "trap"
  ],
  "cmdline_helpers_v1_first_nul_rw": [
    "read",
    "trap"
  ],
  "cmdline_helpers_v1_prefix_equal": [
    "read",
    "trap"
  ],
  "cmdline_helpers_v1_is_space": [],
  "cmdline_helpers_v1_trim_last_quote": [
    "read",
    "write",
    "trap"
  ],
  "cmdline_helpers_v1_skip_spaces": [
    "read",
    "trap"
  ],
  "cmdline_helpers_v1_store": [
    "write",
    "trap"
  ]
}''')
CHANGES=json.loads(r'''{
  "prefix-boundary-dropped": {
    "function": "native_linux_parse_option_str_v1",
    "before": "  v23:bool = compare.eq(v22,matched_nul)",
    "after": "  v23:bool = compare.le(v22,matched_nul)"
  },
  "nbsp-not-space": {
    "function": "cmdline_helpers_v1_is_space",
    "before": "  v7:u8 = const() {\"value\":160}",
    "after": "  v7:u8 = const() {\"value\":161}"
  },
  "closing-quote-retained": {
    "function": "cmdline_helpers_v1_trim_last_quote",
    "before": "  v5:u8 = const() {\"value\":34}",
    "after": "  v5:u8 = const() {\"value\":35}"
  }
}''')
CORRECT=r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_parse_option_str_v1,native_linux_next_arg_v1)
fn native_linux_parse_option_str_v1(captured:readbuf,option:readbuf) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,option:readbuf)
  v0:usize = buffer.len(captured)
  v1:usize = buffer.len(option)
  v2:usize = const() {"value":1}
  v3:usize = const() {"value":4096}
  v4:bool = compare.lt(v0,v2)
  v5:bool = compare.gt(v0,v3)
  v6:bool = compare.lt(v1,v2)
  v7:bool = compare.gt(v1,v3)
  v8:bool = bool.or(v4,v5)
  v9:bool = bool.or(v6,v7)
  v10:bool = bool.or(v8,v9)
  branch v10 bad_shape() captured_nul(captured,option)
block captured_nul(captured_nul_captured:readbuf,captured_nul_option:readbuf)
  v11:u64 = call(captured_nul_captured) {"function":"cmdline_helpers_v1_first_nul_ro"}
  v12:u64 = const() {"value":18446744073709551615}
  v13:bool = compare.eq(v11,v12)
  branch v13 bad_shape() option_nul(captured_nul_captured,captured_nul_option,v11)
block option_nul(option_nul_captured:readbuf,option_nul_option:readbuf,option_nul_nul:u64)
  v14:u64 = call(option_nul_option) {"function":"cmdline_helpers_v1_first_nul_ro"}
  v15:u64 = const() {"value":18446744073709551615}
  v16:bool = compare.eq(v14,v15)
  branch v16 bad_shape() initialize(option_nul_captured,option_nul_option,option_nul_nul,v14)
block initialize(initialize_captured:readbuf,initialize_option:readbuf,initialize_nul:u64,initialize_option_length:u64)
  v17:u64 = const() {"value":0}
  jump check(initialize_captured,initialize_option,initialize_nul,initialize_option_length,v17)
block check(check_captured:readbuf,check_option:readbuf,check_nul:u64,check_option_length:u64,check_cursor:u64)
  v18:bool = compare.lt(check_cursor,check_nul)
  branch v18 prefix(check_captured,check_option,check_nul,check_option_length,check_cursor) false()
block prefix(prefix_captured:readbuf,prefix_option:readbuf,prefix_nul:u64,prefix_option_length:u64,prefix_cursor:u64)
  v19:u64 = call(prefix_captured,prefix_option,prefix_cursor,prefix_option_length,prefix_nul) {"function":"cmdline_helpers_v1_prefix_equal"}
  v20:u64 = const() {"value":0}
  v21:bool = compare.ne(v19,v20)
  branch v21 matched(prefix_captured,prefix_option,prefix_nul,prefix_option_length,prefix_cursor) scan(prefix_captured,prefix_option,prefix_nul,prefix_option_length,prefix_cursor)
block matched(matched_captured:readbuf,matched_option:readbuf,matched_nul:u64,matched_option_length:u64,matched_cursor:u64)
  v22:u64 = int.add.wrap(matched_cursor,matched_option_length)
  v23:bool = compare.eq(v22,matched_nul)
  branch v23 true() boundary(matched_captured,matched_option,matched_nul,matched_option_length,v22)
block boundary(boundary_captured:readbuf,boundary_option:readbuf,boundary_nul:u64,boundary_option_length:u64,boundary_cursor:u64)
  v24:usize = int.cast(boundary_cursor) {"mode":"wrap"}
  v25:u8 = buffer.load(boundary_captured,v24)
  v26:u8 = const() {"value":44}
  v27:bool = compare.eq(v25,v26)
  branch v27 true() scan(boundary_captured,boundary_option,boundary_nul,boundary_option_length,boundary_cursor)
block scan(scan_captured:readbuf,scan_option:readbuf,scan_nul:u64,scan_option_length:u64,scan_cursor:u64)
  v28:bool = compare.lt(scan_cursor,scan_nul)
  branch v28 scan_byte(scan_captured,scan_option,scan_nul,scan_option_length,scan_cursor) false()
block scan_byte(scan_byte_captured:readbuf,scan_byte_option:readbuf,scan_byte_nul:u64,scan_byte_option_length:u64,scan_byte_cursor:u64)
  v29:usize = int.cast(scan_byte_cursor) {"mode":"wrap"}
  v30:u8 = buffer.load(scan_byte_captured,v29)
  v31:u8 = const() {"value":44}
  v32:bool = compare.eq(v30,v31)
  v33:u64 = const() {"value":1}
  v34:u64 = int.add.wrap(scan_byte_cursor,v33)
  branch v32 check(scan_byte_captured,scan_byte_option,scan_byte_nul,scan_byte_option_length,v34) scan(scan_byte_captured,scan_byte_option,scan_byte_nul,scan_byte_option_length,v34)
block true()
  v35:u64 = const() {"value":1}
  ret(v35)
block false()
  v36:u64 = const() {"value":0}
  ret(v36)
block bad_shape()
  v37:u64 = const() {"value":18446744073709551360}
  ret(v37)
end
fn native_linux_next_arg_v1(arguments:mutbuf,result:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(arguments:mutbuf,result:mutbuf)
  v0:usize = buffer.len(arguments)
  v1:usize = buffer.len(result)
  v2:usize = const() {"value":1}
  v3:usize = const() {"value":16}
  v4:usize = const() {"value":4096}
  v5:bool = compare.lt(v0,v2)
  v6:bool = compare.gt(v0,v4)
  v7:bool = compare.lt(v1,v3)
  v8:bool = compare.gt(v1,v4)
  v9:bool = bool.or(v5,v6)
  v10:bool = bool.or(v7,v8)
  v11:bool = bool.or(v9,v10)
  branch v11 bad_shape() admitted(arguments,result)
block admitted(admitted_arguments:mutbuf,admitted_result:mutbuf)
  v12:u64 = call(admitted_arguments) {"function":"cmdline_helpers_v1_first_nul_rw"}
  v13:u64 = const() {"value":18446744073709551615}
  v14:bool = compare.eq(v12,v13)
  branch v14 bad_shape() initialize(admitted_arguments,admitted_result,v12)
block initialize(initialize_arguments:mutbuf,initialize_result:mutbuf,initialize_nul:u64)
  v15:usize = const() {"value":0}
  v16:u8 = buffer.load(initialize_arguments,v15)
  v17:u8 = const() {"value":34}
  v18:bool = compare.eq(v16,v17)
  v19:u64 = const() {"value":0}
  v20:u64 = const() {"value":1}
  v21:u64 = select(v18,v20,v19)
  jump scan(initialize_arguments,initialize_result,initialize_nul,v21,v21,v21,v19)
block scan(scan_arguments:mutbuf,scan_result:mutbuf,scan_nul:u64,scan_base:u64,scan_index:u64,scan_in_quote:u64,scan_equals:u64)
  v22:bool = compare.lt(scan_index,scan_nul)
  branch v22 scan_byte(scan_arguments,scan_result,scan_nul,scan_base,scan_index,scan_in_quote,scan_equals) delimiter(scan_arguments,scan_result,scan_nul,scan_base,scan_index,scan_equals)
block scan_byte(scan_byte_arguments:mutbuf,scan_byte_result:mutbuf,scan_byte_nul:u64,scan_byte_base:u64,scan_byte_index:u64,scan_byte_in_quote:u64,scan_byte_equals:u64)
  v23:usize = int.cast(scan_byte_index) {"mode":"wrap"}
  v24:u8 = buffer.load(scan_byte_arguments,v23)
  v25:u64 = call(v24) {"function":"cmdline_helpers_v1_is_space"}
  v26:u64 = const() {"value":0}
  v27:bool = compare.ne(v25,v26)
  v28:bool = compare.eq(scan_byte_in_quote,v26)
  v29:bool = bool.and(v27,v28)
  branch v29 delimiter(scan_byte_arguments,scan_byte_result,scan_byte_nul,scan_byte_base,scan_byte_index,scan_byte_equals) update_equals(scan_byte_arguments,scan_byte_result,scan_byte_nul,scan_byte_base,scan_byte_index,scan_byte_in_quote,scan_byte_equals,v24)
block update_equals(update_equals_arguments:mutbuf,update_equals_result:mutbuf,update_equals_nul:u64,update_equals_base:u64,update_equals_index:u64,update_equals_in_quote:u64,update_equals_equals:u64,update_equals_character:u8)
  v30:u64 = const() {"value":0}
  v31:u8 = const() {"value":61}
  v32:bool = compare.eq(update_equals_equals,v30)
  v33:bool = compare.eq(update_equals_character,v31)
  v34:bool = bool.and(v32,v33)
  v35:u64 = int.sub.wrap(update_equals_index,update_equals_base)
  v36:u64 = select(v34,v35,update_equals_equals)
  jump update_quote(update_equals_arguments,update_equals_result,update_equals_nul,update_equals_base,update_equals_index,update_equals_in_quote,v36,update_equals_character)
block update_quote(update_quote_arguments:mutbuf,update_quote_result:mutbuf,update_quote_nul:u64,update_quote_base:u64,update_quote_index:u64,update_quote_in_quote:u64,update_quote_equals:u64,update_quote_character:u8)
  v37:u8 = const() {"value":34}
  v38:bool = compare.eq(update_quote_character,v37)
  v39:u64 = const() {"value":1}
  v40:u64 = int.sub.wrap(v39,update_quote_in_quote)
  v41:u64 = select(v38,v40,update_quote_in_quote)
  v42:u64 = int.add.wrap(update_quote_index,v39)
  jump scan(update_quote_arguments,update_quote_result,update_quote_nul,update_quote_base,v42,v41,update_quote_equals)
block delimiter(delimiter_arguments:mutbuf,delimiter_result:mutbuf,delimiter_nul:u64,delimiter_base:u64,delimiter_stop:u64,delimiter_equals:u64)
  v43:u64 = const() {"value":0}
  v44:bool = compare.ne(delimiter_equals,v43)
  branch v44 split(delimiter_arguments,delimiter_result,delimiter_nul,delimiter_base,delimiter_stop,delimiter_equals) absent(delimiter_arguments,delimiter_result,delimiter_nul,delimiter_base,delimiter_stop)
block split(split_arguments:mutbuf,split_result:mutbuf,split_nul:u64,split_base:u64,split_stop:u64,split_equals:u64)
  v45:u64 = int.add.wrap(split_base,split_equals)
  v46:usize = int.cast(v45) {"mode":"wrap"}
  v47:u8 = const() {"value":0}
  _ = buffer.store(split_arguments,v46,v47)
  v48:u64 = const() {"value":1}
  v49:u64 = int.add.wrap(v45,v48)
  v50:usize = int.cast(v49) {"mode":"wrap"}
  v51:u8 = buffer.load(split_arguments,v50)
  v52:u8 = const() {"value":34}
  v53:bool = compare.eq(v51,v52)
  branch v53 value_quote(split_arguments,split_result,split_nul,split_base,split_stop,v49) outer_quote(split_arguments,split_result,split_nul,split_base,split_stop,v49)
block value_quote(value_quote_arguments:mutbuf,value_quote_result:mutbuf,value_quote_nul:u64,value_quote_base:u64,value_quote_stop:u64,value_quote_value:u64)
  v54:u64 = const() {"value":1}
  v55:u64 = int.add.wrap(value_quote_value,v54)
  v56:u64 = call(value_quote_arguments,value_quote_base,value_quote_stop) {"function":"cmdline_helpers_v1_trim_last_quote"}
  jump outer_quote(value_quote_arguments,value_quote_result,value_quote_nul,value_quote_base,value_quote_stop,v55)
block absent(absent_arguments:mutbuf,absent_result:mutbuf,absent_nul:u64,absent_base:u64,absent_stop:u64)
  v57:u64 = const() {"value":18446744073709551615}
  jump outer_quote(absent_arguments,absent_result,absent_nul,absent_base,absent_stop,v57)
block outer_quote(outer_quote_arguments:mutbuf,outer_quote_result:mutbuf,outer_quote_nul:u64,outer_quote_base:u64,outer_quote_stop:u64,outer_quote_value:u64)
  v58:u64 = const() {"value":1}
  v59:bool = compare.eq(outer_quote_base,v58)
  branch v59 trim_outer(outer_quote_arguments,outer_quote_result,outer_quote_nul,outer_quote_base,outer_quote_stop,outer_quote_value) terminal(outer_quote_arguments,outer_quote_result,outer_quote_nul,outer_quote_base,outer_quote_stop,outer_quote_value)
block trim_outer(trim_outer_arguments:mutbuf,trim_outer_result:mutbuf,trim_outer_nul:u64,trim_outer_base:u64,trim_outer_stop:u64,trim_outer_value:u64)
  v60:u64 = call(trim_outer_arguments,trim_outer_base,trim_outer_stop) {"function":"cmdline_helpers_v1_trim_last_quote"}
  jump terminal(trim_outer_arguments,trim_outer_result,trim_outer_nul,trim_outer_base,trim_outer_stop,trim_outer_value)
block terminal(terminal_arguments:mutbuf,terminal_result:mutbuf,terminal_nul:u64,terminal_base:u64,terminal_stop:u64,terminal_value:u64)
  v61:usize = int.cast(terminal_stop) {"mode":"wrap"}
  v62:u8 = buffer.load(terminal_arguments,v61)
  v63:u8 = const() {"value":0}
  v64:bool = compare.ne(v62,v63)
  branch v64 terminate(terminal_arguments,terminal_result,terminal_nul,terminal_base,terminal_stop,terminal_value) skip(terminal_arguments,terminal_result,terminal_nul,terminal_base,terminal_stop,terminal_value)
block terminate(terminate_arguments:mutbuf,terminate_result:mutbuf,terminate_nul:u64,terminate_base:u64,terminate_stop:u64,terminate_value:u64)
  v65:usize = int.cast(terminate_stop) {"mode":"wrap"}
  v66:u8 = const() {"value":0}
  _ = buffer.store(terminate_arguments,v65,v66)
  v67:u64 = const() {"value":1}
  v68:u64 = int.add.wrap(terminate_stop,v67)
  jump skip(terminate_arguments,terminate_result,terminate_nul,terminate_base,v68,terminate_value)
block skip(skip_arguments:mutbuf,skip_result:mutbuf,skip_nul:u64,skip_base:u64,skip_stop:u64,skip_value:u64)
  v69:u64 = call(skip_arguments,skip_stop,skip_nul) {"function":"cmdline_helpers_v1_skip_spaces"}
  v70:usize = const() {"value":0}
  v71:usize = const() {"value":8}
  v72:u64 = call(skip_result,v70,skip_base,v71) {"function":"cmdline_helpers_v1_store"}
  v73:u64 = call(skip_result,v71,skip_value,v71) {"function":"cmdline_helpers_v1_store"}
  ret(v69)
block bad_shape()
  v74:u64 = const() {"value":18446744073709551360}
  ret(v74)
end
fn cmdline_helpers_v1_first_nul_ro(captured:readbuf) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf)
  v0:usize = buffer.len(captured)
  v1:usize = const() {"value":0}
  jump check(captured,v0,v1)
block check(check_captured:readbuf,check_length:usize,check_index:usize)
  v2:bool = compare.lt(check_index,check_length)
  branch v2 load(check_captured,check_length,check_index) absent()
block load(load_captured:readbuf,load_length:usize,load_index:usize)
  v3:u8 = buffer.load(load_captured,load_index)
  v4:u8 = const() {"value":0}
  v5:bool = compare.eq(v3,v4)
  branch v5 found(load_index) advance(load_captured,load_length,load_index)
block advance(advance_captured:readbuf,advance_length:usize,advance_index:usize)
  v6:usize = const() {"value":1}
  v7:usize = int.add.wrap(advance_index,v6)
  jump check(advance_captured,advance_length,v7)
block found(found_index:usize)
  v8:u64 = int.cast(found_index) {"mode":"wrap"}
  ret(v8)
block absent()
  v9:u64 = const() {"value":18446744073709551615}
  ret(v9)
end
fn cmdline_helpers_v1_first_nul_rw(captured:mutbuf) -> (u64) effects(read,trap) entry(start)
block start(captured:mutbuf)
  v0:usize = buffer.len(captured)
  v1:usize = const() {"value":0}
  jump check(captured,v0,v1)
block check(check_captured:mutbuf,check_length:usize,check_index:usize)
  v2:bool = compare.lt(check_index,check_length)
  branch v2 load(check_captured,check_length,check_index) absent()
block load(load_captured:mutbuf,load_length:usize,load_index:usize)
  v3:u8 = buffer.load(load_captured,load_index)
  v4:u8 = const() {"value":0}
  v5:bool = compare.eq(v3,v4)
  branch v5 found(load_index) advance(load_captured,load_length,load_index)
block advance(advance_captured:mutbuf,advance_length:usize,advance_index:usize)
  v6:usize = const() {"value":1}
  v7:usize = int.add.wrap(advance_index,v6)
  jump check(advance_captured,advance_length,v7)
block found(found_index:usize)
  v8:u64 = int.cast(found_index) {"mode":"wrap"}
  ret(v8)
block absent()
  v9:u64 = const() {"value":18446744073709551615}
  ret(v9)
end
fn cmdline_helpers_v1_prefix_equal(captured:readbuf,option:readbuf,cursor:u64,length:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,option:readbuf,cursor:u64,length:u64,nul:u64)
  v0:u64 = const() {"value":0}
  jump check(captured,option,cursor,length,nul,v0)
block check(check_captured:readbuf,check_option:readbuf,check_cursor:u64,check_length:u64,check_nul:u64,check_index:u64)
  v1:bool = compare.lt(check_index,check_length)
  branch v1 limit(check_captured,check_option,check_cursor,check_length,check_nul,check_index) true()
block limit(limit_captured:readbuf,limit_option:readbuf,limit_cursor:u64,limit_length:u64,limit_nul:u64,limit_index:u64)
  v2:u64 = int.add.wrap(limit_cursor,limit_index)
  v3:bool = compare.lt(v2,limit_nul)
  branch v3 compare(limit_captured,limit_option,limit_cursor,limit_length,limit_nul,limit_index,v2) false()
block compare(compare_captured:readbuf,compare_option:readbuf,compare_cursor:u64,compare_length:u64,compare_nul:u64,compare_index:u64,compare_absolute:u64)
  v4:usize = int.cast(compare_absolute) {"mode":"wrap"}
  v5:u8 = buffer.load(compare_captured,v4)
  v6:usize = int.cast(compare_index) {"mode":"wrap"}
  v7:u8 = buffer.load(compare_option,v6)
  v8:bool = compare.eq(v5,v7)
  branch v8 advance(compare_captured,compare_option,compare_cursor,compare_length,compare_nul,compare_index) false()
block advance(advance_captured:readbuf,advance_option:readbuf,advance_cursor:u64,advance_length:u64,advance_nul:u64,advance_index:u64)
  v9:u64 = const() {"value":1}
  v10:u64 = int.add.wrap(advance_index,v9)
  jump check(advance_captured,advance_option,advance_cursor,advance_length,advance_nul,v10)
block true()
  v11:u64 = const() {"value":1}
  ret(v11)
block false()
  v12:u64 = const() {"value":0}
  ret(v12)
end
fn cmdline_helpers_v1_is_space(character:u8) -> (u64) effects() entry(start)
block start(character:u8)
  v0:u8 = const() {"value":9}
  v1:u8 = const() {"value":13}
  v2:bool = compare.ge(character,v0)
  v3:bool = compare.le(character,v1)
  v4:bool = bool.and(v2,v3)
  v5:u8 = const() {"value":32}
  v6:bool = compare.eq(character,v5)
  v7:u8 = const() {"value":160}
  v8:bool = compare.eq(character,v7)
  v9:bool = bool.or(v4,v6)
  v10:bool = bool.or(v9,v8)
  v11:u64 = const() {"value":0}
  v12:u64 = const() {"value":1}
  v13:u64 = select(v10,v12,v11)
  ret(v13)
end
fn cmdline_helpers_v1_trim_last_quote(arguments:mutbuf,base:u64,stop:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arguments:mutbuf,base:u64,stop:u64)
  v0:bool = compare.gt(stop,base)
  branch v0 last(arguments,stop) finish()
block last(last_arguments:mutbuf,last_stop:u64)
  v1:u64 = const() {"value":1}
  v2:u64 = int.sub.wrap(last_stop,v1)
  v3:usize = int.cast(v2) {"mode":"wrap"}
  v4:u8 = buffer.load(last_arguments,v3)
  v5:u8 = const() {"value":34}
  v6:bool = compare.eq(v4,v5)
  branch v6 erase(last_arguments,v3) finish()
block erase(erase_arguments:mutbuf,erase_index:usize)
  v7:u8 = const() {"value":0}
  _ = buffer.store(erase_arguments,erase_index,v7)
  jump finish()
block finish()
  v8:u64 = const() {"value":0}
  ret(v8)
end
fn cmdline_helpers_v1_skip_spaces(arguments:mutbuf,begin:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(arguments:mutbuf,begin:u64,nul:u64)
  jump check(arguments,begin,nul)
block check(check_arguments:mutbuf,check_index:u64,check_nul:u64)
  v0:bool = compare.lt(check_index,check_nul)
  branch v0 load(check_arguments,check_index,check_nul) finish(check_index)
block load(load_arguments:mutbuf,load_index:u64,load_nul:u64)
  v1:usize = int.cast(load_index) {"mode":"wrap"}
  v2:u8 = buffer.load(load_arguments,v1)
  v3:u64 = call(v2) {"function":"cmdline_helpers_v1_is_space"}
  v4:u64 = const() {"value":0}
  v5:bool = compare.ne(v3,v4)
  branch v5 advance(load_arguments,load_index,load_nul) finish(load_index)
block advance(advance_arguments:mutbuf,advance_index:u64,advance_nul:u64)
  v6:u64 = const() {"value":1}
  v7:u64 = int.add.wrap(advance_index,v6)
  jump check(advance_arguments,v7,advance_nul)
block finish(finish_index:u64)
  ret(finish_index)
end
fn cmdline_helpers_v1_store(output:mutbuf,offset:usize,value:u64,count:usize) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,offset:usize,value:u64,count:usize)
  v0:usize = const() {"value":0}
  jump check(output,offset,value,count,v0)
block check(check_output:mutbuf,check_offset:usize,check_value:u64,check_count:usize,check_index:usize)
  v1:bool = compare.lt(check_index,check_count)
  branch v1 write(check_output,check_offset,check_value,check_count,check_index) finish()
block write(write_output:mutbuf,write_offset:usize,write_value:u64,write_count:usize,write_index:usize)
  v2:u64 = int.cast(write_index) {"mode":"wrap"}
  v3:u64 = const() {"value":8}
  v4:u64 = int.mul.wrap(v2,v3)
  v5:u64 = int.shr.checked(write_value,v4)
  v6:u8 = int.cast(v5) {"mode":"wrap"}
  v7:usize = int.add.wrap(write_offset,write_index)
  _ = buffer.store(write_output,v7,v6)
  v8:usize = const() {"value":1}
  v9:usize = int.add.wrap(write_index,v8)
  jump check(write_output,write_offset,write_value,write_count,v9)
block finish()
  v10:u64 = const() {"value":0}
  ret(v10)
end
'''
MAX_VIEW=4096
MAX_NON_NUL=4095
SOURCE_BUDGETS={
 EXPORTS[0]:dict(instructions=240000000,loads=33554432,stores=0),
 EXPORTS[1]:dict(instructions=400000,loads=12304,stores=19)}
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
 for row in PINS:
  path=ROOT/LOCKED/row["upstream_path"];raw=path.read_bytes()
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],"Complete Linux original changed: "+row["upstream_path"])
  result.append(dict(upstream_path=row["upstream_path"],**identity(path)))
 for row in PARENTS:
  path=ROOT/row["local_path"];raw=path.read_bytes()
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],"Frozen donor changed: "+row["local_path"])
 for row in REGIONS:
  raw=(ROOT/LOCKED/row["upstream_path"]).read_bytes()[row["byte_offset"]:row["byte_offset"]+row["bytes"]]
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],"Fixed complete function region changed")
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
    require(kind=="u8" and types in (["readbuf","usize"],["mutbuf","usize"]) and not attributes and "read" in current["effects"] and "trap" in current["effects"],"Invalid resident-view load")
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
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"] and "trap" in current["effects"],"Invalid mutable byte store")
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
 return dict(schema="heptakernel.linux-cmdline-helpers-source-lock.v1",
  repository="gregkh/linux",commit=LINUX_COMMIT,
  files=[dict(**r,local_path=LOCKED+"/"+r["upstream_path"]) for r in PINS],
  inspected_function_regions=[dict(**r,local_path=LOCKED+"/"+r["upstream_path"]) for r in REGIONS],
  compiled_originals=[],compiled_regions=[],original_C_calls=0,
  prospective_reference="Only a later separately reviewed reference may compile exact target/string helper regions and the fixed ctype table. No complete string_helpers.c or cmdline.c translation unit compilation is claimed here.",
  generic_string_choice="Inspected strncmp/strlen are complete generic definitions guarded by __HAVE_ARCH_STRNCMP/STRLEN; any later reference must declare its generic selection explicitly.",
  frozen_framework_donors=PARENTS,
  published_baseline=dict(repository="TrillionniumFoundation/HeptaKernel",commit=BASE_COMMIT,tree=BASE_TREE),
  parser_derivation="Frozen scalar operands/parameters/parse_structure/validate/generate region; exactly two type-rule edits add mutbuf loads with read+trap and require trap for byte stores. Signatures/effects and complete templates belong to this version.",
  HIA_helper_derivations=[
   dict(function="cmdline_helpers_v1_first_nul_ro",parent="cmdline_scalar_v1_first_nul",change="Namespace only; full instruction bytes otherwise unchanged."),
   dict(function="cmdline_helpers_v1_first_nul_rw",parent="cmdline_scalar_v1_first_nul",change="Namespace and readbuf-to-mutbuf parameter types only."),
   dict(function="cmdline_helpers_v1_store",parent="cmdline_scalar_v1_store",change="Namespace only; full instruction bytes otherwise unchanged.")],
  source_only=True,default_runtime_adopted=False,full_linux_acceptance="HOLD")
def contract(raw):
 fixed_inputs();checked=validate(raw)
 require(checked["variant"]=="correct","ABI only describes correct subject")
 counts={name:sum(row[name] for row in checked["functions"]) for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 return dict(schema="heptakernel.native-linux-cmdline-helpers-abi.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  profile="hepta.hia.program.disjoint.v1",
  exports={EXPORTS[0]:dict(parameters=[6,6],effects=10),EXPORTS[1]:dict(parameters=[7,7],effects=14)},
  arguments={EXPORTS[0]:["captured:readbuf","option:readbuf"],EXPORTS[1]:["arguments:mutbuf","result:mutbuf"]},
  register_words={EXPORTS[0]:4,EXPORTS[1]:4},result="u64",external_imports=0,
  shape_refusal=HIA_BAD_SHAPE,view_length_bits=64,
  parse_option_str=dict(input_lengths=[1,4096],first_NUL_in_both_required=True,
   strict_both_view_admission_even_if_captured_empty=True,normal_returns=[0,1],
   full_roots_unchanged=True,case_sensitive=True,delimiter_byte=44,whitespace_trim=False,
   prefix_match_failed_boundary="Resume comma search after the entire matching candidate; do not restart it at the old token start.",
   empty_option="May match only a reached comma; empty captured string always returns0."),
  next_arg=dict(arguments_length=[1,4096],result_length=[16,4096],first_NUL_in_arguments_required=True,
   normal_return="Relative next offset in0..first_NUL; no pointer arithmetic outside resident views.",
   metadata=[dict(offset=0,bytes=8,encoding="little-endian u64",field="relative parameter offset"),
             dict(offset=8,bytes=8,encoding="little-endian u64",field="relative value offset or UINT64_MAX")],
   absent_value=MASK64,present_empty_value_has_valid_offset=True,
   equals_sentinel="A relative '=' at index0 leaves the sentinel0; a later '=' can become the delimiter.",
   leading_quote="Only byte0 can advance the parameter base; a bare quote returns base1 with no underflow.",
   quote_behavior="Every quote toggles; backslash does not escape; unmatched quotes are accepted.",
   normalizes_hyphen_or_underscore=False,pre_skips_leading_whitespace=False,
   whitespace_bytes=[9,10,11,12,13,32,160],
   argument_write_order=["Selected equals byte becomes zero.","A final quote may become zero during value-quote handling.","Outer-quote handling observes any earlier zero.","The terminating whitespace byte, if present, becomes zero."],
   maximum_argument_zero_stores=3,metadata_byte_store_order=list(range(16)),
   metadata_stored_after_argument_mutations=True,
   suffixes="All unmodified argument bytes including the original-NUL suffix and all result[16:] bytes retain their caller values.",
   metadata_is_not_read=True,original_char_pointer_output_aliasing_not_modeled=True),
  preconditions=["Every admitted view's entire declared length is resident;16 is only the metadata access prefix.",
   "All distinct roots are physically disjoint; argument/result roots are exclusively mutable and readonly roots remain stable.",
   "No NULL/raw-pointer, overlapping-root, concurrent mutation, page-fault recovery, ownership transfer, or physical-address operation is modeled."],
  admission_order=["Check both complete u64 declared lengths with no data load/store.",
   "Bounded first-NUL scan of captured then option for parse_option_str, or arguments only for next_arg.",
   "Run the selected ordinary parser only after complete shape/NUL admission.",
   "On next_arg success, preserve original ordered in-place zero writes then publish the16-byte offset pair."],
  source_bounds=dict(maximum_call_depth=3,recursive_calls=0,budgets=SOURCE_BUDGETS,
   parse_prefix_attempts_at_most=4095,parse_candidate_comparisons_per_attempt_at_most=4095,
   parse_instruction_bound_formula="14*N*N + 40*N + 24*V + 512 with N=4095,V=4096, including all statements and terminators.",
   parse_instruction_bound=14*4095*4095+40*4095+24*4096+512,
   parse_load_bound_formula="2*N*N + 2*N + 2*V =33554432",
   parse_termination="Every unsuccessful outer attempt advances the cursor beyond the next comma or to NUL; prefix comparison indices strictly increase.",
   next_instruction_bound_formula="80*V+2048=329728; first-NUL, scan, skip, helpers and16 byte stores all included.",
   next_instruction_bound=80*4096+2048,next_load_bound_formula="3*V+16=12304",
   next_scan_steps_at_most=4095,next_skip_steps_at_most=4095,
   all_load_offsets_at_or_before_original_first_NUL=True,
   shape_refusal_loads=0,shape_refusal_stores=0,NUL_refusal_stores=0,
   maximum_loaded_or_stored_argument_offset=4095,maximum_metadata_store_offset=15,
   checked_shifts="Exactly metadata byte shifts0,8,...56.",old_scalar_and_options_limits_unchanged=True),
  source_binding=dict(complete_correct_template=True,complete_three_declared_variants=True,
   all_instructions_and_CFG_edges_bound=True,typed_CFG_and_call_checks=True,general_unrestricted_HIA_verifier=False),
  reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,lock=str(LOCK.relative_to(ROOT))),
  qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,subject_library_loads=0,
  machine_stack_measured=False,unchanged_native_stack_budget=65536,default_runtime_adopted=False,full_linux_acceptance="HOLD")
def structural_controls():
 raw=template();bad=[]
 def add(label,function,before,after,typed=False):
  changed=replace_function(raw.decode("ascii"),function,before,after).encode("ascii")
  require(changed!=raw and changed not in {template(v) for v in VARIANTS},"Malformed-source control ineffective or declared")
  bad.append((label,changed,typed))
 add("parse-shape-bypass",EXPORTS[0],"  branch v10 bad_shape() captured_nul(captured,option)","  jump captured_nul(captured,option)")
 add("parse-first-NUL-bypass",EXPORTS[0],"  branch v13 bad_shape() option_nul(captured_nul_captured,captured_nul_option,v11)","  jump option_nul(captured_nul_captured,captured_nul_option,v11)")
 add("next-shape-bypass",EXPORTS[1],"  branch v11 bad_shape() admitted(arguments,result)","  jump admitted(arguments,result)")
 add("parse-max-view-changed",EXPORTS[0],'  v3:usize = const() {"value":4096}','  v3:usize = const() {"value":4097}')
 add("first-NUL-guard-bypass","cmdline_helpers_v1_first_nul_rw","  jump check(captured,v0,v1)","  jump load(captured,v0,v1)")
 add("prefix-range-guard-bypass","cmdline_helpers_v1_prefix_equal","  branch v3 compare(limit_captured,limit_option,limit_cursor,limit_length,limit_nul,limit_index,v2) false()","  jump compare(limit_captured,limit_option,limit_cursor,limit_length,limit_nul,limit_index,v2)")
 add("quote-underflow-guard-bypass","cmdline_helpers_v1_trim_last_quote","  branch v0 last(arguments,stop) finish()","  jump last(arguments,stop)")
 add("prefix-continuation-changed",EXPORTS[0],"  v22:u64 = int.add.wrap(matched_cursor,matched_option_length)","  v22:u64 = int.add.wrap(matched_cursor,matched_cursor)")
 add("metadata-byte-stride-changed","cmdline_helpers_v1_store",'  v3:u64 = const() {"value":8}','  v3:u64 = const() {"value":7}')
 add("duplicate-block-parameter","cmdline_helpers_v1_first_nul_ro","block check(check_captured:readbuf,check_length:usize,check_index:usize)","block check(check_captured:readbuf,check_length:usize,check_index:usize,check_index:usize)",True)
 add("SSA-collision",EXPORTS[0],"  v0:usize = buffer.len(captured)","  captured:usize = buffer.len(captured)",True)
 add("comparison-result-type",EXPORTS[0],"  v4:bool = compare.lt(v0,v2)","  v4:u64 = compare.lt(v0,v2)",True)
 add("edge-arity","cmdline_helpers_v1_first_nul_ro","  jump check(captured,v0,v1)","  jump check(captured,v0)",True)
 add("undefined-edge-operand","cmdline_helpers_v1_first_nul_ro","  jump check(captured,v0,v1)","  jump check(unknown,v0,v1)",True)
 add("unknown-edge","cmdline_helpers_v1_first_nul_ro","  jump check(captured,v0,v1)","  jump nowhere(captured,v0,v1)",True)
 add("unknown-callee",EXPORTS[0],'"function":"cmdline_helpers_v1_prefix_equal"','"function":"unknown_provider"',True)
 add("readonly-effect-removed","cmdline_helpers_v1_first_nul_ro","effects(read,trap)","effects(trap)",True)
 add("mutable-load-read-effect-removed","cmdline_helpers_v1_first_nul_rw","effects(read,trap)","effects(trap)",True)
 add("write-effect-removed","cmdline_helpers_v1_store","effects(write,trap)","effects(trap)",True)
 add("byte-store-width","cmdline_helpers_v1_store","  v6:u8 = int.cast(v5)","  v6:u64 = int.cast(v5)",True)
 add("undefined-return","cmdline_helpers_v1_is_space","  ret(v13)","  ret(unknown)",True)
 add("duplicate-attribute","cmdline_helpers_v1_is_space",'  v12:u64 = const() {"value":1}','  v12:u64 = const() {"value":1,"value":1}',True)
 add("out-of-range-constant","cmdline_helpers_v1_is_space",'  v12:u64 = const() {"value":1}','  v12:u64 = const() {"value":18446744073709551616}',True)
 add("select-condition-type","cmdline_helpers_v1_is_space","  v13:u64 = select(v10,v12,v11)","  v13:u64 = select(v12,v12,v11)",True)
 add("recursive-call","cmdline_helpers_v1_is_space",'  v13:u64 = select(v10,v12,v11)','  v13:u64 = call(character) {"function":"cmdline_helpers_v1_is_space"}',True)
 add("unreachable-block","cmdline_helpers_v1_is_space","  ret(v13)\nend\n",'  ret(v13)\nblock unused()\n  v14:u64 = const() {"value":0}\n  ret(v14)\nend\n',True)
 bad.extend([("missing-final-LF",raw[:-1],True),("extra-empty-line",raw+b"\n",True),("empty-source",b"",True)])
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
  result.append(dict(label=label,rejected=True,complete_binding_error=binding_error,independent_typed_parser_rejection_required=typed,
                     typed_parser_error=typed_error,changed_sha256=sha(changed),changed_bytes=len(changed)))
 return result
def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")
def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Source differs from complete correct template")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI bytes differ")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock bytes differ")
 variants={name:dict(sha256=sha(template(name)),bytes=len(template(name)),structural=validate(template(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.cmdline-helpers-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(Path(__file__).resolve()),abi=identity(ABI),source_lock=identity(LOCK),
  framework_donors=[identity(ROOT/r["local_path"]) for r in PARENTS],originals=fixed_inputs(),variants=variants,
  malformed_source_rejections=len(controls),typed_parser_rejections=sum(r["independent_typed_parser_rejection_required"] for r in controls),
  controls=controls,source_budgets=SOURCE_BUDGETS,compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,
  guest_calls=0,HIA_interpretation=False,machine_stack_not_yet_measured=True)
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
 print(json.dumps(dict(status=report["status"],source=report["source"],abi=report["abi"],source_lock=report["source_lock"],
  source_counts=contract(SOURCE.read_bytes())["source_counts"],variants=len(VARIANTS),malformed_source_rejections=report["malformed_source_rejections"],
  typed_parser_rejections=report["typed_parser_rejections"],compiler_calls=0,native_calls=0,original_C_calls=0),sort_keys=True))
if __name__=="__main__":main()
