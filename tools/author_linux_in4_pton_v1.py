#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Author a bounded Linux in4_pton adapter with explicit result and end state."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_in4_pton_v1.hepta"
ABI=ROOT/"compatibility/native-linux-in4-pton-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-in4-pton-v1-linux-source-lock.json"
MASK64=(1<<64)-1
MAX_VIEW=(1<<31)-1
HIA_BAD_SHAPE=(-256)&MASK64
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=[{'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'net/core/utils.c', 'local_path': 'tests/linux_reference/in4_pton_v1_locked/net/core/utils.c', 'bytes': 11960, 'sha256': 'f837dc42a7cf1dd4c222f0a3a872dda41de8f9761f76406bec6fce2a8695e73d', 'git_blob': 'dd86913988f4db771269a12b4dfc1278568e7a24'}, {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'include/linux/inet.h', 'local_path': 'tests/linux_reference/in4_pton_v1_locked/include/linux/inet.h', 'bytes': 2708, 'sha256': 'b55afc51640e7dc403ef205c803fb0215c181257169debc3d844a79a249c095a', 'git_blob': '9158772f355972d8c112962c39c6749796251ae1'}, {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'include/linux/hex.h', 'local_path': 'tests/linux_reference/in4_pton_v1_locked/include/linux/hex.h', 'bytes': 884, 'sha256': 'b367b30dcb8c0e971110bc73ee1c06801d1059336646e626ce84d66f1f8f6774', 'git_blob': '2618382e5b0c2d14e3222799375d0faf9301a806'}, {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'lib/hexdump.c', 'local_path': 'tests/linux_reference/in4_pton_v1_locked/lib/hexdump.c', 'bytes': 8700, 'sha256': '8dc7763f4e57463bdd71dbc6c07dabc75c01ac42413c1ae09073794e859c7f2b', 'git_blob': '2e5cd8c24769d79d5efb86b43857f458697de127'}, {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'lib/string.c', 'local_path': 'tests/linux_reference/in4_pton_v1_locked/lib/string.c', 'bytes': 18566, 'sha256': '708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497', 'git_blob': 'a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c'}, {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'include/linux/string.h', 'local_path': 'tests/linux_reference/in4_pton_v1_locked/include/linux/string.h', 'bytes': 19201, 'sha256': '4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5', 'git_blob': '5702daca4326b7ebbfcecf6a84f710fe75ef8542'}, {'repository': 'TrillionniumFoundation/HeptaKernel', 'commit': '724cabd0fac82ddce130a59295d044612ff9389b', 'upstream_path': 'tools/author_linux_string_token_v1.py', 'local_path': 'tests/fixtures/linux_in4_pton_v1/typed-author-parent.py.txt', 'role': 'unchanged-typed-CFG-and-view-origin-parser', 'bytes': 39082, 'sha256': 'e3d8e68011cd7eabd3cc01fe323537fc870784710ad52e6ed4b6054c22d5b620', 'git_blob': '494fac324db74cdeea43c5ad09a979f1961add57'}]
EXPORTS=['native_linux_in4_pton_v1']
SIGNATURES={'native_linux_in4_pton_v1': ['readbuf', 'mutbuf', 'u64', 'u64'], 'in4_pton_v1_cstring_length': ['readbuf'], 'in4_pton_v1_classify': ['u64', 'u64'], 'in4_pton_v1_publish': ['mutbuf', 'u64', 'u64', 'u64']}
EFFECTS={'native_linux_in4_pton_v1': ['read', 'write', 'trap'], 'in4_pton_v1_cstring_length': ['read', 'trap'], 'in4_pton_v1_classify': [], 'in4_pton_v1_publish': ['write', 'trap']}
CHANGES={'octet-limit-256': {'function': 'native_linux_in4_pton_v1', 'before': '  v40:u64 = const() {"value":255}', 'after': '  v40:u64 = const() {"value":256}'}, 'colon-not-terminator': {'function': 'in4_pton_v1_classify', 'before': '  v34:u64 = const() {"value":2}', 'after': '  v34:u64 = const() {"value":0}'}, 'skip-failed-end': {'function': 'in4_pton_v1_publish', 'before': '  branch v1 octets_setup(result,packed,end_offset,status) end_setup(result,end_offset,status)', 'after': '  branch v1 octets_setup(result,packed,end_offset,status) finish(status)'}}
VARIANTS=('correct',*CHANGES)
CORRECT='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_in4_pton_v1)\nfn native_linux_in4_pton_v1(source:readbuf,result:mutbuf,srclen:u64,delimiter:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(source:readbuf,result:mutbuf,srclen:u64,delimiter:u64)\n  v0:usize = buffer.len(source)\n  v1:usize = buffer.len(result)\n  v2:usize = const() {"value":2147483647}\n  v3:usize = const() {"value":12}\n  v4:bool = compare.gt(v0,v2)\n  v5:bool = compare.ne(v1,v3)\n  v6:bool = bool.or(v4,v5)\n  branch v6 invalid() signed_inputs(source,result,srclen,delimiter)\nblock signed_inputs(signed_inputs_source:readbuf,signed_inputs_result:mutbuf,signed_inputs_srclen:u64,signed_inputs_delimiter:u64)\n  v7:u64 = const() {"value":2147483647}\n  v8:u64 = const() {"value":18446744071562067968}\n  v9:bool = compare.le(signed_inputs_srclen,v7)\n  v10:bool = compare.ge(signed_inputs_srclen,v8)\n  v11:bool = bool.or(v9,v10)\n  v12:bool = compare.le(signed_inputs_delimiter,v7)\n  v13:bool = compare.ge(signed_inputs_delimiter,v8)\n  v14:bool = bool.or(v12,v13)\n  v15:bool = bool.and(v11,v14)\n  branch v15 length_mode(signed_inputs_source,signed_inputs_result,signed_inputs_srclen,signed_inputs_delimiter) invalid()\nblock length_mode(length_mode_source:readbuf,length_mode_result:mutbuf,length_mode_srclen:u64,length_mode_delimiter:u64)\n  v16:u64 = const() {"value":2147483647}\n  v17:bool = compare.gt(length_mode_srclen,v16)\n  branch v17 measure(length_mode_source,length_mode_result,length_mode_delimiter) initialize(length_mode_source,length_mode_result,length_mode_srclen,length_mode_delimiter)\nblock measure(measure_source:readbuf,measure_result:mutbuf,measure_delimiter:u64)\n  v18:u64 = call(measure_source) {"function":"in4_pton_v1_cstring_length"}\n  v19:u64 = const() {"value":18446744073709551360}\n  v20:bool = compare.eq(v18,v19)\n  branch v20 invalid() initialize(measure_source,measure_result,v18,measure_delimiter)\nblock initialize(initialize_source:readbuf,initialize_result:mutbuf,initialize_srclen:u64,initialize_delimiter:u64)\n  v21:u64 = const() {"value":0}\n  jump loop(initialize_source,initialize_result,initialize_srclen,initialize_delimiter,v21,v21,v21,v21,v21)\nblock loop(loop_source:readbuf,loop_result:mutbuf,loop_length:u64,loop_delimiter:u64,loop_position:u64,loop_groups:u64,loop_value:u64,loop_digits:u64,loop_packed:u64)\n  v22:bool = compare.lt(loop_position,loop_length)\n  branch v22 resident(loop_source,loop_result,loop_length,loop_delimiter,loop_position,loop_groups,loop_value,loop_digits,loop_packed) virtual(loop_source,loop_result,loop_length,loop_delimiter,loop_position,loop_groups,loop_value,loop_digits,loop_packed)\nblock resident(resident_source:readbuf,resident_result:mutbuf,resident_length:u64,resident_delimiter:u64,resident_position:u64,resident_groups:u64,resident_value:u64,resident_digits:u64,resident_packed:u64)\n  v23:usize = buffer.len(resident_source)\n  v24:u64 = int.cast(v23) {"mode":"wrap"}\n  v25:bool = compare.lt(resident_position,v24)\n  branch v25 load(resident_source,resident_result,resident_length,resident_delimiter,resident_position,resident_groups,resident_value,resident_digits,resident_packed) invalid()\nblock virtual(virtual_source:readbuf,virtual_result:mutbuf,virtual_length:u64,virtual_delimiter:u64,virtual_position:u64,virtual_groups:u64,virtual_value:u64,virtual_digits:u64,virtual_packed:u64)\n  v26:u64 = const() {"value":0}\n  jump dispatch(virtual_source,virtual_result,virtual_length,virtual_delimiter,virtual_position,virtual_groups,virtual_value,virtual_digits,virtual_packed,v26)\nblock load(load_source:readbuf,load_result:mutbuf,load_length:u64,load_delimiter:u64,load_position:u64,load_groups:u64,load_value:u64,load_digits:u64,load_packed:u64)\n  v27:usize = int.cast(load_position) {"mode":"wrap"}\n  v28:u8 = buffer.load(load_source,v27)\n  v29:u64 = int.cast(v28) {"mode":"wrap"}\n  jump dispatch(load_source,load_result,load_length,load_delimiter,load_position,load_groups,load_value,load_digits,load_packed,v29)\nblock dispatch(dispatch_source:readbuf,dispatch_result:mutbuf,dispatch_length:u64,dispatch_delimiter:u64,dispatch_position:u64,dispatch_groups:u64,dispatch_value:u64,dispatch_digits:u64,dispatch_packed:u64,dispatch_byte:u64)\n  v30:u64 = call(dispatch_byte,dispatch_delimiter) {"function":"in4_pton_v1_classify"}\n  v31:u64 = const() {"value":0}\n  v32:bool = compare.eq(v30,v31)\n  branch v32 parse_fail(dispatch_result,dispatch_position) kind(dispatch_source,dispatch_result,dispatch_length,dispatch_delimiter,dispatch_position,dispatch_groups,dispatch_value,dispatch_digits,dispatch_packed,v30)\nblock kind(kind_source:readbuf,kind_result:mutbuf,kind_length:u64,kind_delimiter:u64,kind_position:u64,kind_groups:u64,kind_value:u64,kind_digits:u64,kind_packed:u64,kind_code:u64)\n  v33:u64 = const() {"value":16}\n  v34:bool = compare.ge(kind_code,v33)\n  branch v34 digit(kind_source,kind_result,kind_length,kind_delimiter,kind_position,kind_groups,kind_value,kind_digits,kind_packed,kind_code) boundary(kind_source,kind_result,kind_length,kind_delimiter,kind_position,kind_groups,kind_value,kind_digits,kind_packed,kind_code)\nblock digit(digit_source:readbuf,digit_result:mutbuf,digit_length:u64,digit_delimiter:u64,digit_position:u64,digit_groups:u64,digit_value:u64,digit_digits:u64,digit_packed:u64,digit_code:u64)\n  v35:u64 = const() {"value":16}\n  v36:u64 = int.sub.wrap(digit_code,v35)\n  v37:u64 = const() {"value":10}\n  v38:u64 = int.mul.wrap(digit_value,v37)\n  v39:u64 = int.add.wrap(v38,v36)\n  v40:u64 = const() {"value":255}\n  v41:bool = compare.gt(v39,v40)\n  branch v41 parse_fail(digit_result,digit_position) accept_digit(digit_source,digit_result,digit_length,digit_delimiter,digit_position,digit_groups,v39,digit_packed)\nblock accept_digit(accept_digit_source:readbuf,accept_digit_result:mutbuf,accept_digit_length:u64,accept_digit_delimiter:u64,accept_digit_position:u64,accept_digit_groups:u64,accept_digit_value:u64,accept_digit_packed:u64)\n  v42:u64 = const() {"value":1}\n  v43:u64 = int.add.wrap(accept_digit_position,v42)\n  jump loop(accept_digit_source,accept_digit_result,accept_digit_length,accept_digit_delimiter,v43,accept_digit_groups,accept_digit_value,v42,accept_digit_packed)\nblock boundary(boundary_source:readbuf,boundary_result:mutbuf,boundary_length:u64,boundary_delimiter:u64,boundary_position:u64,boundary_groups:u64,boundary_value:u64,boundary_digits:u64,boundary_packed:u64,boundary_code:u64)\n  v44:u64 = const() {"value":0}\n  v45:bool = compare.eq(boundary_digits,v44)\n  branch v45 parse_fail(boundary_result,boundary_position) append_group(boundary_source,boundary_result,boundary_length,boundary_delimiter,boundary_position,boundary_groups,boundary_value,boundary_digits,boundary_packed,boundary_code)\nblock append_group(append_group_source:readbuf,append_group_result:mutbuf,append_group_length:u64,append_group_delimiter:u64,append_group_position:u64,append_group_groups:u64,append_group_value:u64,append_group_digits:u64,append_group_packed:u64,append_group_code:u64)\n  v46:u64 = const() {"value":8}\n  v47:u64 = int.shl.checked(append_group_packed,v46)\n  v48:u64 = bit.or(v47,append_group_value)\n  v49:u64 = const() {"value":1}\n  v50:u64 = int.add.wrap(append_group_groups,v49)\n  v51:u64 = const() {"value":3}\n  v52:bool = compare.eq(append_group_code,v51)\n  branch v52 dot(append_group_source,append_group_result,append_group_length,append_group_delimiter,append_group_position,v50,v48) end_group(append_group_result,append_group_position,v50,v48)\nblock dot(dot_source:readbuf,dot_result:mutbuf,dot_length:u64,dot_delimiter:u64,dot_position:u64,dot_groups:u64,dot_packed:u64)\n  v53:u64 = const() {"value":4}\n  v54:bool = compare.lt(dot_groups,v53)\n  branch v54 next_group(dot_source,dot_result,dot_length,dot_delimiter,dot_position,dot_groups,dot_packed) parse_fail(dot_result,dot_position)\nblock next_group(next_group_source:readbuf,next_group_result:mutbuf,next_group_length:u64,next_group_delimiter:u64,next_group_position:u64,next_group_groups:u64,next_group_packed:u64)\n  v55:u64 = const() {"value":1}\n  v56:u64 = int.add.wrap(next_group_position,v55)\n  v57:u64 = const() {"value":0}\n  jump loop(next_group_source,next_group_result,next_group_length,next_group_delimiter,v56,next_group_groups,v57,v57,next_group_packed)\nblock end_group(end_group_result:mutbuf,end_group_position:u64,end_group_groups:u64,end_group_packed:u64)\n  v58:u64 = const() {"value":4}\n  v59:bool = compare.eq(end_group_groups,v58)\n  branch v59 parse_success(end_group_result,end_group_position,end_group_packed) parse_fail(end_group_result,end_group_position)\nblock parse_success(parse_success_result:mutbuf,parse_success_position:u64,parse_success_packed:u64)\n  v60:u64 = const() {"value":1}\n  v61:u64 = call(parse_success_result,parse_success_packed,parse_success_position,v60) {"function":"in4_pton_v1_publish"}\n  ret(v61)\nblock parse_fail(parse_fail_result:mutbuf,parse_fail_position:u64)\n  v62:u64 = const() {"value":0}\n  v63:u64 = call(parse_fail_result,v62,parse_fail_position,v62) {"function":"in4_pton_v1_publish"}\n  ret(v63)\nblock invalid()\n  v64:u64 = const() {"value":18446744073709551360}\n  ret(v64)\nend\nfn in4_pton_v1_cstring_length(source:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(source:readbuf)\n  v0:u64 = const() {"value":0}\n  jump check(source,v0)\nblock check(check_source:readbuf,check_position:u64)\n  v1:usize = buffer.len(check_source)\n  v2:u64 = int.cast(v1) {"mode":"wrap"}\n  v3:bool = compare.lt(check_position,v2)\n  branch v3 load(check_source,check_position) invalid()\nblock load(load_source:readbuf,load_position:u64)\n  v4:usize = int.cast(load_position) {"mode":"wrap"}\n  v5:u8 = buffer.load(load_source,v4)\n  v6:u8 = const() {"value":0}\n  v7:bool = compare.eq(v5,v6)\n  branch v7 finish(load_position) advance(load_source,load_position)\nblock advance(advance_source:readbuf,advance_position:u64)\n  v8:u64 = const() {"value":1}\n  v9:u64 = int.add.wrap(advance_position,v8)\n  jump check(advance_source,v9)\nblock finish(finish_position:u64)\n  ret(finish_position)\nblock invalid()\n  v10:u64 = const() {"value":18446744073709551360}\n  ret(v10)\nend\nfn in4_pton_v1_classify(byte:u64,delimiter:u64) -> (u64) effects() entry(start)\nblock start(byte:u64,delimiter:u64)\n  v0:u64 = const() {"value":128}\n  v1:bool = compare.ge(byte,v0)\n  v2:u64 = const() {"value":18446744073709551360}\n  v3:u64 = int.add.wrap(byte,v2)\n  v4:u64 = select(v1,v3,byte)\n  v5:u64 = const() {"value":0}\n  v6:bool = compare.eq(byte,v5)\n  v7:bool = compare.eq(v4,delimiter)\n  v8:bool = bool.or(v6,v7)\n  branch v8 end() colon(byte,delimiter)\nblock colon(colon_byte:u64,colon_delimiter:u64)\n  v9:u64 = const() {"value":58}\n  v10:bool = compare.eq(colon_byte,v9)\n  branch v10 colon_result() dot(colon_byte,colon_delimiter)\nblock dot(dot_byte:u64,dot_delimiter:u64)\n  v11:u64 = const() {"value":46}\n  v12:bool = compare.eq(dot_byte,v11)\n  branch v12 dot_result() decimal(dot_byte,dot_delimiter)\nblock decimal(decimal_byte:u64,decimal_delimiter:u64)\n  v13:u64 = const() {"value":48}\n  v14:u64 = const() {"value":57}\n  v15:bool = compare.ge(decimal_byte,v13)\n  v16:bool = compare.le(decimal_byte,v14)\n  v17:bool = bool.and(v15,v16)\n  branch v17 digit_result(decimal_byte) hexadecimal(decimal_byte,decimal_delimiter)\nblock hexadecimal(hexadecimal_byte:u64,hexadecimal_delimiter:u64)\n  v18:u64 = const() {"value":65}\n  v19:u64 = const() {"value":70}\n  v20:u64 = const() {"value":97}\n  v21:u64 = const() {"value":102}\n  v22:bool = compare.ge(hexadecimal_byte,v18)\n  v23:bool = compare.le(hexadecimal_byte,v19)\n  v24:bool = compare.ge(hexadecimal_byte,v20)\n  v25:bool = compare.le(hexadecimal_byte,v21)\n  v26:bool = bool.and(v22,v23)\n  v27:bool = bool.and(v24,v25)\n  v28:bool = bool.or(v26,v27)\n  branch v28 invalid() unknown(hexadecimal_delimiter)\nblock unknown(unknown_delimiter:u64)\n  v29:u64 = const() {"value":18446744073709551615}\n  v30:bool = compare.eq(unknown_delimiter,v29)\n  branch v30 end() invalid()\nblock digit_result(digit_result_byte:u64)\n  v31:u64 = const() {"value":32}\n  v32:u64 = int.sub.wrap(digit_result_byte,v31)\n  ret(v32)\nblock end()\n  v33:u64 = const() {"value":1}\n  ret(v33)\nblock colon_result()\n  v34:u64 = const() {"value":2}\n  ret(v34)\nblock dot_result()\n  v35:u64 = const() {"value":3}\n  ret(v35)\nblock invalid()\n  v36:u64 = const() {"value":0}\n  ret(v36)\nend\nfn in4_pton_v1_publish(result:mutbuf,packed:u64,end_offset:u64,status:u64) -> (u64) effects(write,trap) entry(start)\nblock start(result:mutbuf,packed:u64,end_offset:u64,status:u64)\n  v0:u64 = const() {"value":1}\n  v1:bool = compare.eq(status,v0)\n  branch v1 octets_setup(result,packed,end_offset,status) end_setup(result,end_offset,status)\nblock octets_setup(octets_setup_result:mutbuf,octets_setup_packed:u64,octets_setup_end_offset:u64,octets_setup_status:u64)\n  v2:u64 = const() {"value":0}\n  jump octets(octets_setup_result,octets_setup_packed,octets_setup_end_offset,octets_setup_status,v2)\nblock octets(octets_result:mutbuf,octets_packed:u64,octets_end_offset:u64,octets_status:u64,octets_index:u64)\n  v3:u64 = const() {"value":4}\n  v4:bool = compare.lt(octets_index,v3)\n  branch v4 octet_store(octets_result,octets_packed,octets_end_offset,octets_status,octets_index) end_setup(octets_result,octets_end_offset,octets_status)\nblock octet_store(octet_store_result:mutbuf,octet_store_packed:u64,octet_store_end_offset:u64,octet_store_status:u64,octet_store_index:u64)\n  v5:u64 = const() {"value":3}\n  v6:u64 = int.sub.wrap(v5,octet_store_index)\n  v7:u64 = const() {"value":8}\n  v8:u64 = int.mul.wrap(v6,v7)\n  v9:u64 = int.shr.checked(octet_store_packed,v8)\n  v10:u8 = int.cast(v9) {"mode":"wrap"}\n  v11:usize = int.cast(octet_store_index) {"mode":"wrap"}\n  _ = buffer.store(octet_store_result,v11,v10)\n  v12:u64 = const() {"value":1}\n  v13:u64 = int.add.wrap(octet_store_index,v12)\n  jump octets(octet_store_result,octet_store_packed,octet_store_end_offset,octet_store_status,v13)\nblock end_setup(end_setup_result:mutbuf,end_setup_end_offset:u64,end_setup_status:u64)\n  v14:u64 = const() {"value":0}\n  jump end_bytes(end_setup_result,end_setup_end_offset,end_setup_status,v14)\nblock end_bytes(end_bytes_result:mutbuf,end_bytes_end_offset:u64,end_bytes_status:u64,end_bytes_index:u64)\n  v15:u64 = const() {"value":8}\n  v16:bool = compare.lt(end_bytes_index,v15)\n  branch v16 end_store(end_bytes_result,end_bytes_end_offset,end_bytes_status,end_bytes_index) finish(end_bytes_status)\nblock end_store(end_store_result:mutbuf,end_store_end_offset:u64,end_store_status:u64,end_store_index:u64)\n  v17:u64 = const() {"value":8}\n  v18:u64 = int.mul.wrap(end_store_index,v17)\n  v19:u64 = int.shr.checked(end_store_end_offset,v18)\n  v20:u8 = int.cast(v19) {"mode":"wrap"}\n  v21:u64 = const() {"value":4}\n  v22:u64 = int.add.wrap(end_store_index,v21)\n  v23:usize = int.cast(v22) {"mode":"wrap"}\n  _ = buffer.store(end_store_result,v23,v20)\n  v24:u64 = const() {"value":1}\n  v25:u64 = int.add.wrap(end_store_index,v24)\n  jump end_bytes(end_store_result,end_store_end_offset,end_store_status,v25)\nblock finish(finish_status:u64)\n  ret(finish_status)\nend\n'

def require(condition,message):
 if not condition:raise ValueError(message)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def bytes_identity(raw):
 return dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))


def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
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


def verify_view_origins(fn):
 """Require one fixed entry-view origin at each block view parameter."""
 views={"readbuf","mutbuf"}
 origins={"start":{name:name for name,kind in fn["parameters"] if kind in views}}
 pending=["start"]
 while pending:
  source=pending.pop();block=fn["blocks"][source];available=origins[source]
  for statement in block["statements"]:
   require(statement["kind"] not in views,"View-valued expressions need an explicit origin rule")
  term=block["terminator"]
  if term[0]=="ret":targets=[]
  elif term[0]=="jump":targets=[(term[1],term[2])]
  else:
   require(term[0]=="branch","Unknown origin-transfer terminator")
   targets=[(term[2],term[3]),(term[4],term[5])]
  for target,args in targets:
   mapped={}
   for (formal,kind),actual in zip(fn["blocks"][target]["parameters"],args,strict=True):
    if kind in views:
     require(actual in available,"Undefined view origin: "+fn["name"]+"/"+source+"/"+actual)
     mapped[formal]=available[actual]
   if target in origins:
    require(set(mapped)==set(origins[target]),"Incomplete block view-origin binding")
    for formal,origin in mapped.items():
     require(origins[target][formal]==origin,
             "View origin conflict: "+fn["name"]+"/"+target+"/"+formal)
   else:
    origins[target]=mapped;pending.append(target)
 require(set(origins)==set(fn["blocks"]),"Unreachable origin-transfer block")
 return origins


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
  verify_view_origins(fn)
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==2,"Changed maximum call depth")
 return by_name


def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(variant):variant for variant in VARIANTS}
 require(len(choices)==4 and raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            function_wide_definitions_unique=True,block_local_operands_typed=True,
            view_origins_fixed_per_block_parameter=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,external_imports=0,maximum_call_depth=2,
             general_unrestricted_HIA_verifier=False)


def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw


def canonical(value):
 return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")



def fixed_inputs():
 for pin in PINS:
  raw=(ROOT/pin["local_path"]).read_bytes()
  require(bytes_identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Fixed source changed: "+pin["local_path"])
 donor=(ROOT/"tests/fixtures/linux_in4_pton_v1/typed-author-parent.py.txt").read_text()
 def functions(text):
  lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
 old,new=functions(donor),functions(Path(__file__).read_text())
 for name in ("operands","parameters","verify_view_origins","parse_structure"):
  require(old[name]==new[name],"Unchanged typed parser differs: "+name)
 return PINS

def original_region(path,signature):
 raw=(ROOT/"tests/linux_reference/in4_pton_v1_locked"/path).read_bytes()
 needle=signature.encode("ascii")
 start=raw.find(needle)
 require(start>=0 and raw.find(needle,start+1)<0,"Original function signature must be unique")
 brace=raw.find(b"{",start);require(brace>=0,"Original body missing")
 depth=0;end=None
 for position in range(brace,len(raw)):
  if raw[position]==123:depth+=1
  elif raw[position]==125:
   depth-=1
   if depth==0:end=position+1;break
 require(end is not None and raw[end:end+1]==b"\n","Original body boundary differs")
 end+=1;body=raw[start:end]
 return dict(upstream_path=path,signature=signature,byte_offset=start,**bytes_identity(body))

def source_lock():
 fixed_inputs()
 regions=[original_region("net/core/utils.c","static inline int xdigit2bin("),
          original_region("net/core/utils.c","int in4_pton("),
          original_region("net/core/utils.c","static int inet4_pton("),
          original_region("lib/hexdump.c","int hex_to_bin(")]
 return dict(schema="heptakernel.linux-in4-pton-source-lock.v1",repository="gregkh/linux",
  commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",files=[p for p in PINS if p["repository"]=="gregkh/linux"],
  donors=[p for p in PINS if p["repository"]!="gregkh/linux"],exact_function_regions=regions,
  original_functions=["in4_pton"],transitive_original_helpers=["xdigit2bin","hex_to_bin","strlen","memcpy"],
  readonly_consumer="inet4_pton in the complete original net/core/utils.c",
  consumer_functions_executed=False,original_C_text_modified=False,compiled_originals=[],compiled_regions=[],
  qualification_stage="source_only",compiler_calls=0,native_calls=0,original_C_calls=0,
  parser_derivation="operands, parameters, verify_view_origins and parse_structure are byte-identical to the retained published string-token author.")

def contract(raw):
 info=validate(raw);require(info["variant"]=="correct","ABI binds correct source")
 counts={key:sum(row[key] for row in info["functions"]) for key in ("blocks","assignment_operations","terminators","instructions","loads","stores")}
 counts["functions"]=len(info["functions"])
 return dict(schema="heptakernel.native-linux-in4-pton-abi.v1",profile="hepta.hia.program.disjoint.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  exports={EXPORTS[0]:dict(parameters=[6,7,1,1],effects=14)},register_words={EXPORTS[0]:6},
  arguments=["source:readbuf","result:mutbuf","srclen:u64","delimiter:u64"],result_type="u64",
  returns={"success":1,"Linux_parse_failure":0,"bounded_view_or_integer_refusal":HIA_BAD_SHAPE},
  maximum_source_length=(1<<31)-1,result_view_bytes=12,
  signed_int_encoding="srclen and delimiter are canonical sign extensions of signed 32-bit integers, represented as full u64. Other bit patterns are refused without data access.",
  planned_C_target="LP64, 32-bit int, 8-bit signed plain char, defined wrapping signed arithmetic; native qualification remains pending.",
  result_layout=[{"offset":0,"bytes":4,"meaning":"IPv4 octets in network order; written only on Linux success."},
                 {"offset":4,"bytes":8,"meaning":"Little-endian source-relative end offset; written on Linux return 0 and return 1."}],
  admission_order=["Check complete source/result shapes and both canonical integer arguments before data reads.",
                   "For every negative srclen, find the first resident source NUL before parsing, matching the original strlen step.",
                   "For nonnegative srclen, use a virtual NUL at that length; perform bounds checks before every earlier required source read.",
                   "Publish only after a complete Linux success/failure decision; a missing required read returns bounded refusal with all result bytes unchanged."],
  delimiter_semantics=["NUL and an exact signed-char-to-int delimiter match take precedence.",
                       "Colon terminates a nonempty fourth group even for a different requested delimiter.",
                       "Dot separates groups unless dot itself is the chosen delimiter.",
                       "ASCII hex letters are invalid IPv4 digits, including delimiter=-1.",
                       "Other unrecognized bytes terminate only for delimiter=-1."],
  caller_preconditions=["All admitted extents are fully resident; source is stable and result is exclusive.",
                        "The source and result roots are physically disjoint.",
                        "Result publication is ordinary byte stores without concurrent observation, MMIO or fault recovery."],
  source_bounds={"maximum_call_depth":2,"maximum_result_stores_on_success":12,"maximum_result_stores_on_Linux_failure":8,
                 "bounded_refusal_stores":0,"recursive_calls":0,"source_readonly":True,
                 "termination":"Source positions strictly increase under a <=INT32_MAX extent. Output byte loops have limits 4 and 8."},
  qualification_variants=list(VARIANTS[1:]),source_stage="source_only",compiler_calls=0,native_calls=0,
  original_C_calls=0,subject_library_loads=0,guest_calls=0,machine_stack_measured=False,
  unchanged_native_stack_budget=65536,default_runtime_adopted=False,full_linux_acceptance="HOLD")

def structural_controls():
 rows=[]
 candidates=[
  ("shape-bypass",CORRECT.replace("  branch v6 invalid() signed_inputs(source,result,srclen,delimiter)","  jump signed_inputs(source,result,srclen,delimiter)",1),False),
  ("noncanonical-extent-constant",CORRECT.replace('  v2:usize = const() {"value":2147483647}','  v2:usize = const() {"value":18446744073709551616}',1),True),
  ("duplicate-constant-attribute",CORRECT.replace('  v2:usize = const() {"value":2147483647}','  v2:usize = const() {"value":2147483647,"value":1}',1),True),
  ("undefined-return",replace_function(CORRECT,"in4_pton_v1_publish","  ret(finish_status)","  ret(missing_value)"),True),
  ("missing-write-effect",replace_function(CORRECT,"in4_pton_v1_publish","effects(write,trap)","effects(trap)"),True),
  ("incorrect-result-size",CORRECT.replace('  v3:usize = const() {"value":12}','  v3:usize = const() {"value":11}',1),False),
 ]
 for label,text,typed in candidates:
  raw=text.encode("ascii");require(raw!=template(),"Negative control did not change source")
  try:(parse_structure if typed else validate)(raw)
  except ValueError as error:rows.append(dict(label=label,stage="typed-CFG" if typed else "complete-template",refusal=str(error),source_sha256=sha(raw)))
  else:raise ValueError("Structural control accepted: "+label)
 return rows

def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Published source differs")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI differs")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock differs")
 variants={name:dict(bytes_identity(generate(name)),**validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.linux-in4-pton-author-check.v1",status="PASS_SOURCE_ONLY",
  source=bytes_identity(raw),variants=variants,structural_refusals=controls,structural_refusal_count=len(controls),
  fixed_inputs=PINS,compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,maximum_call_depth=2)

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 action=parser.add_mutually_exclusive_group(required=True)
 action.add_argument("--write",action="store_true");action.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path);args=parser.parse_args()
 if args.write:
  raw=generate()
  for path,data in ((SOURCE,raw),(ABI,canonical(contract(raw))),(LOCK,canonical(source_lock()))):
   path.parent.mkdir(parents=True,exist_ok=True)
   if path.exists():require(path.read_bytes()==data,"Refuse to overwrite different frozen bytes")
   else:
    with path.open("xb") as stream:stream.write(data)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps({"status":report["status"],"source":report["source"],"variants":len(report["variants"]),"structural_refusals":len(report["structural_refusals"]),"compiler_calls":0,"native_calls":0},sort_keys=True))
if __name__=="__main__":main()
