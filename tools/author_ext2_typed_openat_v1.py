#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a bounded ordinary typed openat entry from exact published helpers.

This author neither compiles nor loads code. Its new pathname stage only reads
three admitted buffers. The two explicit-inode adapters preserve complete old
functions through reversible, enumerated text changes; the old module is frozen.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
 raise SystemExit("Source checks require assertions enabled")
ROOT=Path(__file__).resolve().parents[1]
SOURCE_REL="src/ext2_typed_openat_v1.hepta"
ABI_REL="compatibility/native-ext2-typed-openat-v1-abi.json"
SOURCE=ROOT/SOURCE_REL
ABI=ROOT/ABI_REL
EXPORT="native_ext2_typed_openat_v1"
IMPORT="native_ext2_dir_linear"
OWNER="src/ext2_regular_fd_read_dispatch_v1.hepta"
OWNER_ABI="compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json"
PARSER="src/ext2_readonly.hepta"
LINEAR="src/ext2_dir_linear.hepta"
LINEAR_ABI="compatibility/native-ext2-dir-linear-abi.json"
LOCK="compatibility/hia-link-disjoint-toolchain-lock.json"
LINUX_LOCK="compatibility/native-ext2-typed-openat-v1-linux-source-lock.json"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PINS={
  "src/ext2_regular_fd_read_dispatch_v1.hepta": {
    "bytes": 244244,
    "sha256": "cbd2fa3b503fddd0278d0bdd59b3346485f2ce3105662cd8fef533b61ff2c302",
    "git_blob": "aa57a3ba938a8b717dcedc255b97a7bc597a1bc8"
  },
  "compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json": {
    "bytes": 42214,
    "sha256": "e260b7a3944c254d020fc76aa10b74ea26931a67bc38ce56a4c9b2459a305085",
    "git_blob": "52ffc478709e3de2893e3d1d2de1bd5c22e8722a"
  },
  "src/ext2_readonly.hepta": {
    "bytes": 57666,
    "sha256": "e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6",
    "git_blob": "5d4f9c9d7b7cf5ce162424db2c2ac719a597af76"
  },
  "src/ext2_dir_linear.hepta": {
    "bytes": 37782,
    "sha256": "28b6e511b40ce7302802f0cb29d1269bcc110111592f139adc7cbb72de8a1b9d",
    "git_blob": "944812fc213e6f9d1a2787fd6802076cffc55139"
  },
  "compatibility/native-ext2-dir-linear-abi.json": {
    "bytes": 2708,
    "sha256": "28d943ef24efb11c4c42b1c074b7e38a65c0f73154dc46011f2b13d79d1c87ab",
    "git_blob": "485de00bf09a55d4d3450069897cf42fda2d83ab"
  },
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/native-ext2-typed-openat-v1-linux-source-lock.json": {
    "bytes": 1058,
    "sha256": "dcca3ef117d1a60295771cedea5b81c2c0ceeef0441c9e97438ad69c76b1492a",
    "git_blob": "51e7a3de904d6a291ea933749e0da713b915abd4"
  },
  "tests/linux_reference/typed_openat_locked/fs/namei.c": {
    "bytes": 182863,
    "sha256": "f578a73e653e159b69e38714b350dd48754ca5f53224a8e89b67bf70dc831fb0",
    "git_blob": "e45e30603215d3c65cc8c7509d56c02bdc5c27b0"
  },
  "tests/linux_reference/typed_openat_locked/fs/open.c": {
    "bytes": 41201,
    "sha256": "cb7fb8c14ecdad66a3bd1c83f1c520dcf498991288edb597c12e67cd9f7371d6",
    "git_blob": "6b1c14e684a93b2ec74e3b5f22fe7dd562a249e1"
  },
  "tests/linux_reference/typed_openat_locked/include/linux/file.h": {
    "bytes": 8081,
    "sha256": "33a3333977ffcffb0cb22290b9718c4359cf3939e77ea9876341fc5d664d2637",
    "git_blob": "27484b444d3155685cdbb89f546f26ef66e3e1b4"
  }
}
OLD_OPENS=("native_ext2_dir_fd_open","native_ext2_regular_fd_open_v1")
SHARED=("block_size","div32","file_size","inode_get","inode_size","r16","r32","super_validate")
RAW_NAMES=("resolve","dir_find","name_equal","name_valid","r32","r16","map_block","block_get","div32","block_size","file_size","inode_get","inode_size","super_validate")
RAW_RENAMES={name:("dfstat1_ext2_"+name if name in SHARED else "top_raw_"+name) for name in RAW_NAMES}
RAW_RENAMES["resolve"]="top_resolve_at_v1"
ADAPTER_NAMES={"native_ext2_dir_fd_open":"top_dir_open_explicit_v1","native_ext2_regular_fd_open_v1":"top_regular_open_explicit_v1"}
HEADER="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORT+")\nimport "+IMPORT+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
ADAPTER_EDITS={
  "native_ext2_dir_fd_open": [
    [
      "fn native_ext2_dir_fd_open(start_image:readbuf,start_context:mutbuf,start_output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_output:mutbuf)\n  v41:bool = call(start_context,start_output) {\"function\":\"dfo_shape\"}",
      "fn top_dir_open_explicit_v1(start_image:readbuf,start_context:mutbuf,start_inode:u64,start_flags:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_inode:u64,start_flags:u64)\n  v41:bool = call(start_context) {\"function\":\"top_context_shape_v1\"}"
    ],
    [
      "branch v41 bound(start_image,start_context) invalid()",
      "branch v41 bound(start_image,start_context,start_inode,start_flags) invalid()"
    ],
    [
      "block bound(bound_image:readbuf,bound_context:mutbuf)",
      "block bound(bound_image:readbuf,bound_context:mutbuf,bound_inode:u64,bound_flags:u64)"
    ],
    [
      "branch v42 flags(bound_image,bound_context) bad()",
      "branch v42 flags(bound_image,bound_context,bound_inode,bound_flags) bad()"
    ],
    [
      "block flags(flags_image:readbuf,flags_context:mutbuf)\n  v43:u64 = const() {\"value\":32}\n  v44:u64 = call(flags_context,v43) {\"function\":\"dfo_op_state_at\"}",
      "block flags(flags_image:readbuf,flags_context:mutbuf,flags_inode:u64,flags_raw:u64)"
    ],
    [
      "v46:u64 = bit.and(v44,v45)",
      "v46:u64 = bit.and(flags_raw,v45)"
    ],
    [
      "branch v50 supported(flags_image,flags_context,v46) write_mode()",
      "branch v50 supported(flags_image,flags_context,v46,flags_inode) write_mode()"
    ],
    [
      "block supported(supported_image:readbuf,supported_context:mutbuf,supported_flags:u64)",
      "block supported(supported_image:readbuf,supported_context:mutbuf,supported_flags:u64,supported_inode:u64)"
    ],
    [
      "branch v54 allocate(supported_image,supported_context,supported_flags) unsupported()",
      "branch v54 allocate(supported_image,supported_context,supported_flags,supported_inode) unsupported()"
    ],
    [
      "block allocate(allocate_image:readbuf,allocate_context:mutbuf,allocate_flags:u64)",
      "block allocate(allocate_image:readbuf,allocate_context:mutbuf,allocate_flags:u64,allocate_inode:u64)"
    ],
    [
      "branch v60 linear(allocate_image,allocate_context,allocate_flags,v58) returned(v58)",
      "branch v60 linear(allocate_image,allocate_context,allocate_flags,v58,allocate_inode) returned(v58)"
    ],
    [
      "block linear(linear_image:readbuf,linear_context:mutbuf,linear_flags:u64,linear_plan:u64)\n  v61:u64 = const() {\"value\":24}\n  v62:u64 = call(linear_context,v61) {\"function\":\"dfo_op_state_at\"}",
      "block linear(linear_image:readbuf,linear_context:mutbuf,linear_flags:u64,linear_plan:u64,linear_inode:u64)"
    ],
    [
      "v64:u32 = call(linear_context,v63,v62) {\"function\":\"dfo_op_put\"}",
      "v64:u32 = call(linear_context,v63,linear_inode) {\"function\":\"dfo_op_put\"}"
    ],
    [
      "branch v73 publish(linear_context,linear_flags,linear_plan,v62,v71) returned(v71)",
      "branch v73 publish(linear_context,linear_flags,linear_plan,linear_inode,v71) returned(v71)"
    ]
  ],
  "native_ext2_regular_fd_open_v1": [
    [
      "fn native_ext2_regular_fd_open_v1(start_image:readbuf,start_context:mutbuf,start_output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_output:mutbuf)\n  v0:bool = call(start_context,start_output) {\"function\":\"dfo_shape\"}",
      "fn top_regular_open_explicit_v1(start_image:readbuf,start_context:mutbuf,start_inode:u64,start_flags:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_inode:u64,start_flags:u64)\n  v0:bool = call(start_context) {\"function\":\"top_context_shape_v1\"}"
    ],
    [
      "branch v0 bound(start_image,start_context) invalid()",
      "branch v0 bound(start_image,start_context,start_inode,start_flags) invalid()"
    ],
    [
      "block bound(bound_image:readbuf,bound_context:mutbuf)",
      "block bound(bound_image:readbuf,bound_context:mutbuf,bound_inode:u64,bound_flags:u64)"
    ],
    [
      "branch v1 flags(bound_image,bound_context) bad()",
      "branch v1 flags(bound_image,bound_context,bound_inode,bound_flags) bad()"
    ],
    [
      "block flags(flags_image:readbuf,flags_context:mutbuf)\n  v2:u64 = const() {\"value\":32}\n  v3:u64 = call(flags_context,v2) {\"function\":\"dfo_op_state_at\"}",
      "block flags(flags_image:readbuf,flags_context:mutbuf,flags_inode:u64,flags_raw:u64)"
    ],
    [
      "v5:u64 = bit.and(v3,v4)",
      "v5:u64 = bit.and(flags_raw,v4)"
    ],
    [
      "branch v9 known_flags(flags_image,flags_context,v5) unsupported()",
      "branch v9 known_flags(flags_image,flags_context,v5,flags_inode) unsupported()"
    ],
    [
      "block known_flags(known_flags_image:readbuf,known_flags_context:mutbuf,known_flags_flags:u64)",
      "block known_flags(known_flags_image:readbuf,known_flags_context:mutbuf,known_flags_flags:u64,known_flags_inode:u64)"
    ],
    [
      "branch v13 directory_flag(known_flags_image,known_flags_context,known_flags_flags) unsupported()",
      "branch v13 directory_flag(known_flags_image,known_flags_context,known_flags_flags,known_flags_inode) unsupported()"
    ],
    [
      "block directory_flag(directory_flag_image:readbuf,directory_flag_context:mutbuf,directory_flag_flags:u64)",
      "block directory_flag(directory_flag_image:readbuf,directory_flag_context:mutbuf,directory_flag_flags:u64,directory_flag_inode:u64)"
    ],
    [
      "branch v17 allocate(directory_flag_image,directory_flag_context,directory_flag_flags) notdir()",
      "branch v17 allocate(directory_flag_image,directory_flag_context,directory_flag_flags,directory_flag_inode) notdir()"
    ],
    [
      "block allocate(allocate_image:readbuf,allocate_context:mutbuf,allocate_flags:u64)",
      "block allocate(allocate_image:readbuf,allocate_context:mutbuf,allocate_flags:u64,allocate_inode:u64)"
    ],
    [
      "branch v23 metadata(allocate_image,allocate_context,allocate_flags,v21) error(v21)",
      "branch v23 metadata(allocate_image,allocate_context,allocate_flags,v21,allocate_inode) error(v21)"
    ],
    [
      "block metadata(metadata_image:readbuf,metadata_context:mutbuf,metadata_flags:u64,metadata_plan:u64)\n  v24:u64 = const() {\"value\":24}\n  v25:u64 = call(metadata_context,v24) {\"function\":\"dfo_op_state_at\"}",
      "block metadata(metadata_image:readbuf,metadata_context:mutbuf,metadata_flags:u64,metadata_plan:u64,metadata_inode:u64)"
    ],
    [
      "v26:u64 = call(metadata_image,v25) {\"function\":\"drf1_regular_size\"}",
      "v26:u64 = call(metadata_image,metadata_inode) {\"function\":\"drf1_regular_size\"}"
    ],
    [
      "branch v28 publish(metadata_context,metadata_flags,metadata_plan,v25,v26) error(v26)",
      "branch v28 publish(metadata_context,metadata_flags,metadata_plan,metadata_inode,v26) error(v26)"
    ]
  ]
}
RESOLVE_EDITS=[
  [
    "fn resolve(im:readbuf,req:readbuf)",
    "fn resolve(im:readbuf,req:readbuf,initial_inode:u64)"
  ],
  [
    "block start(im:readbuf,req:readbuf)",
    "block start(im:readbuf,req:readbuf,initial_inode:u64)"
  ],
  [
    "  v2:u64 = const() {\"value\":32}\n  v3:u64 = const() {\"value\":2}\n  jump loop(im,req,v1,v2,v3)\n",
    "  v2:u64 = const() {\"value\":0}\n  jump loop(im,req,v1,v2,initial_inode)\n"
  ],
  [
    "scan(character_im,character_req,character_end,character_pos,character_at,character_pos)",
    "scan(character_im,character_req,character_end,character_pos,character_at,character_pos,character_ino)"
  ],
  [
    "block scan(scan_im:readbuf,scan_req:readbuf,scan_end:u64,scan_start:u64,scan_at:u64,scan_pos:u64)",
    "block scan(scan_im:readbuf,scan_req:readbuf,scan_end:u64,scan_start:u64,scan_at:u64,scan_pos:u64,scan_ino:u64)"
  ],
  [
    "scanbyte(scan_im,scan_req,scan_end,scan_start,scan_at,scan_pos) lookup(scan_im,scan_req,scan_end,scan_start,scan_at,scan_pos)",
    "scanbyte(scan_im,scan_req,scan_end,scan_start,scan_at,scan_pos,scan_ino) lookup(scan_im,scan_req,scan_end,scan_start,scan_at,scan_pos,scan_ino)"
  ],
  [
    "block scanbyte(scanbyte_im:readbuf,scanbyte_req:readbuf,scanbyte_end:u64,scanbyte_start:u64,scanbyte_at:u64,scanbyte_pos:u64)",
    "block scanbyte(scanbyte_im:readbuf,scanbyte_req:readbuf,scanbyte_end:u64,scanbyte_start:u64,scanbyte_at:u64,scanbyte_pos:u64,scanbyte_ino:u64)"
  ],
  [
    "lookup(scanbyte_im,scanbyte_req,scanbyte_end,scanbyte_start,scanbyte_at,scanbyte_pos) scan(scanbyte_im,scanbyte_req,scanbyte_end,scanbyte_start,scanbyte_at,v27)",
    "lookup(scanbyte_im,scanbyte_req,scanbyte_end,scanbyte_start,scanbyte_at,scanbyte_pos,scanbyte_ino) scan(scanbyte_im,scanbyte_req,scanbyte_end,scanbyte_start,scanbyte_at,v27,scanbyte_ino)"
  ],
  [
    "block lookup(lookup_im:readbuf,lookup_req:readbuf,lookup_end:u64,lookup_start:u64,lookup_at:u64,lookup_pos:u64)\n  v28:u64 = const() {\"value\":32}\n  v29:u64 = int.shl.checked(lookup_start,v28)\n  v30:u64 = int.sub.wrap(lookup_pos,lookup_start)\n  v31:u64 = bit.or(v29,v30)\n  v32:u64 = call(lookup_im,lookup_req,lookup_at,v31) {\"function\":\"dir_find\"}\n  v33:u64 = const() {\"value\":9223372036854775808}\n  v34:bool = compare.lt(v32,v33)\n  branch v34 loop(lookup_im,lookup_req,lookup_end,lookup_pos,v32) error(v32)\n",
    "block lookup(lookup_im:readbuf,lookup_req:readbuf,lookup_end:u64,lookup_start:u64,lookup_at:u64,lookup_pos:u64,lookup_ino:u64)\n  lookup_length:u64 = int.sub.wrap(lookup_pos,lookup_start)\n  lookup_class:u64 = call(lookup_req,lookup_start,lookup_length) {\"function\":\"top_component_class_v1\"}\n  lookup_limit:u64 = const() {\"value\":9223372036854775808}\n  lookup_valid:bool = compare.lt(lookup_class,lookup_limit)\n  branch lookup_valid special(lookup_im,lookup_req,lookup_end,lookup_start,lookup_at,lookup_pos,lookup_ino,lookup_class) error(lookup_class)\nblock special(special_im:readbuf,special_req:readbuf,special_end:u64,special_start:u64,special_at:u64,special_pos:u64,special_ino:u64,special_class:u64)\n  special_one:u64 = const() {\"value\":1}\n  special_dot:bool = compare.eq(special_class,special_one)\n  branch special_dot loop(special_im,special_req,special_end,special_pos,special_ino) parent_kind(special_im,special_req,special_end,special_start,special_at,special_pos,special_ino,special_class)\nblock parent_kind(parent_kind_im:readbuf,parent_kind_req:readbuf,parent_kind_end:u64,parent_kind_start:u64,parent_kind_at:u64,parent_kind_pos:u64,parent_kind_ino:u64,parent_kind_class:u64)\n  parent_kind_two:u64 = const() {\"value\":2}\n  parent_kind_is:bool = compare.eq(parent_kind_class,parent_kind_two)\n  branch parent_kind_is parent_root(parent_kind_im,parent_kind_req,parent_kind_end,parent_kind_pos,parent_kind_ino) geometry(parent_kind_im,parent_kind_req,parent_kind_end,parent_kind_start,parent_kind_at,parent_kind_pos)\nblock parent_root(parent_root_im:readbuf,parent_root_req:readbuf,parent_root_end:u64,parent_root_pos:u64,parent_root_ino:u64)\n  parent_root_two:u64 = const() {\"value\":2}\n  parent_root_ok:bool = compare.eq(parent_root_ino,parent_root_two)\n  branch parent_root_ok loop(parent_root_im,parent_root_req,parent_root_end,parent_root_pos,parent_root_ino) unsupported()\nblock geometry(geometry_im:readbuf,geometry_req:readbuf,geometry_end:u64,geometry_start:u64,geometry_at:u64,geometry_pos:u64)\n  geometry_result:u64 = call(geometry_im,geometry_at) {\"function\":\"top_dir_geometry_v1\"}\n  geometry_limit:u64 = const() {\"value\":9223372036854775808}\n  geometry_ok:bool = compare.lt(geometry_result,geometry_limit)\n  branch geometry_ok find(geometry_im,geometry_req,geometry_end,geometry_start,geometry_at,geometry_pos) error(geometry_result)\nblock find(find_im:readbuf,find_req:readbuf,find_end:u64,find_start:u64,find_at:u64,find_pos:u64)\n  v28:u64 = const() {\"value\":32}\n  v29:u64 = int.shl.checked(find_start,v28)\n  v30:u64 = int.sub.wrap(find_pos,find_start)\n  v31:u64 = bit.or(v29,v30)\n  v32:u64 = call(find_im,find_req,find_at,v31) {\"function\":\"dir_find\"}\n  v33:u64 = const() {\"value\":9223372036854775808}\n  v34:bool = compare.lt(v32,v33)\n  branch v34 loop(find_im,find_req,find_end,find_pos,v32) error(v32)\n"
  ],
  [
    "block done(done_ino:u64)\n",
    "block unsupported()\n  unsupported_value:u64 = const() {\"value\":18446744073709551521}\n  ret(unsupported_value)\nblock done(done_ino:u64)\n"
  ]
]
NEW_FUNCTIONS={
 "native_ext2_typed_openat_v1": "fn native_ext2_typed_openat_v1(start_image:readbuf,start_context:mutbuf,start_path:readbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_path:readbuf)\n  entry_plan:u64 = call(start_image,start_context,start_path) {\"function\":\"top_prepare_v1\"}\n  entry_limit:u64 = const() {\"value\":9223372036854775808}\n  entry_ok:bool = compare.lt(entry_plan,entry_limit)\n  branch entry_ok target(start_image,start_context,entry_plan) returned(entry_plan)\nblock target(target_image:readbuf,target_context:mutbuf,target_plan:u64)\n  target_mask:u64 = const() {\"value\":4294967295}\n  target_inode:u64 = bit.and(target_plan,target_mask)\n  target_shift:u64 = const() {\"value\":32}\n  target_kind:u64 = int.shr.checked(target_plan,target_shift)\n  target_two:u64 = const() {\"value\":2}\n  target_directory:bool = compare.eq(target_kind,target_two)\n  target_flags_at:u64 = const() {\"value\":40}\n  target_flags:u64 = call(target_context,target_flags_at) {\"function\":\"dfo_op_state_at\"}\n  branch target_directory directory(target_image,target_context,target_inode,target_flags) regular(target_image,target_context,target_inode,target_flags)\nblock directory(directory_image:readbuf,directory_context:mutbuf,directory_inode:u64,directory_flags:u64)\n  directory_result:u64 = call(directory_image,directory_context,directory_inode,directory_flags) {\"function\":\"top_dir_open_explicit_v1\"}\n  ret(directory_result)\nblock regular(regular_image:readbuf,regular_context:mutbuf,regular_inode:u64,regular_flags:u64)\n  regular_result:u64 = call(regular_image,regular_context,regular_inode,regular_flags) {\"function\":\"top_regular_open_explicit_v1\"}\n  ret(regular_result)\nblock returned(returned_value:u64)\n  ret(returned_value)\nend\n",
 "top_prepare_v1": "fn top_prepare_v1(start_image:readbuf,start_context:mutbuf,start_path:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_path:readbuf)\n  prepare_context_ok:bool = call(start_context) {\"function\":\"top_context_shape_v1\"}\n  prepare_path_len:usize = buffer.len(start_path)\n  prepare_page:usize = const() {\"value\":4096}\n  prepare_path_ok:bool = compare.eq(prepare_path_len,prepare_page)\n  prepare_shape:bool = bool.and(prepare_context_ok,prepare_path_ok)\n  branch prepare_shape bound(start_image,start_context,start_path) invalid()\nblock bound(bound_image:readbuf,bound_context:mutbuf,bound_path:readbuf)\n  bound_valid:bool = call(bound_context) {\"function\":\"dfo_bound\"}\n  branch bound_valid number(bound_image,bound_context,bound_path) bad()\nblock number(number_image:readbuf,number_context:mutbuf,number_path:readbuf)\n  number_at:u64 = const() {\"value\":0}\n  number_raw:u64 = call(number_context,number_at) {\"function\":\"dfo_op_state_at\"}\n  number_expected:u64 = const() {\"value\":257}\n  number_ok:bool = compare.eq(number_raw,number_expected)\n  branch number_ok flags(number_image,number_context,number_path) unknown()\nblock flags(flags_image:readbuf,flags_context:mutbuf,flags_path:readbuf)\n  flags_at:u64 = const() {\"value\":40}\n  flags_raw:u64 = call(flags_context,flags_at) {\"function\":\"dfo_op_state_at\"}\n  flags_low_mask:u64 = const() {\"value\":4294967295}\n  flags_low:u64 = bit.and(flags_raw,flags_low_mask)\n  flags_reject_mask:u64 = const() {\"value\":18446744073708961791}\n  flags_rejected:u64 = bit.and(flags_low,flags_reject_mask)\n  flags_zero:u64 = const() {\"value\":0}\n  flags_ok:bool = compare.eq(flags_rejected,flags_zero)\n  branch flags_ok capacity(flags_image,flags_context,flags_path) unsupported()\nblock capacity(capacity_image:readbuf,capacity_context:mutbuf,capacity_path:readbuf)\n  capacity_start:usize = const() {\"value\":704}\n  capacity_bytes:usize = const() {\"value\":8992}\n  capacity_state:mutbuf = borrow.mut_range(capacity_context,capacity_start,capacity_bytes)\n  capacity_plan:u64 = call(capacity_state) {\"function\":\"dfo_op_allocate\"}\n  _ = loan.end(capacity_state)\n  capacity_limit:u64 = const() {\"value\":9223372036854775808}\n  capacity_ok:bool = compare.lt(capacity_plan,capacity_limit)\n  branch capacity_ok capture(capacity_image,capacity_context,capacity_path) returned(capacity_plan)\nblock capture(capture_image:readbuf,capture_context:mutbuf,capture_path:readbuf)\n  capture_length:u64 = call(capture_path) {\"function\":\"top_capture_v1\"}\n  capture_limit:u64 = const() {\"value\":9223372036854775808}\n  capture_ok:bool = compare.lt(capture_length,capture_limit)\n  branch capture_ok nonempty(capture_image,capture_context,capture_path,capture_length) returned(capture_length)\nblock nonempty(nonempty_image:readbuf,nonempty_context:mutbuf,nonempty_path:readbuf,nonempty_length:u64)\n  nonempty_zero:u64 = const() {\"value\":0}\n  nonempty_ok:bool = compare.gt(nonempty_length,nonempty_zero)\n  branch nonempty_ok resolve(nonempty_image,nonempty_context,nonempty_path,nonempty_length) empty()\nblock resolve(resolve_image:readbuf,resolve_context:mutbuf,resolve_path:readbuf,resolve_length:u64)\n  resolve_zero:usize = const() {\"value\":0}\n  resolve_count:usize = int.cast(resolve_length) {\"mode\":\"wrap\"}\n  resolve_name:readbuf = borrow.read_range(resolve_path,resolve_zero,resolve_count)\n  resolve_result:u64 = call(resolve_image,resolve_context,resolve_name) {\"function\":\"top_start_v1\"}\n  _ = loan.end(resolve_name)\n  ret(resolve_result)\nblock returned(returned_value:u64)\n  ret(returned_value)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nblock bad()\n  bad_value:u64 = const() {\"value\":18446744073709551611}\n  ret(bad_value)\nblock unknown()\n  unknown_value:u64 = const() {\"value\":18446744073709551578}\n  ret(unknown_value)\nblock unsupported()\n  unsupported_value:u64 = const() {\"value\":18446744073709551521}\n  ret(unsupported_value)\nblock empty()\n  empty_value:u64 = const() {\"value\":18446744073709551614}\n  ret(empty_value)\nend\n",
 "top_capture_v1": "fn top_capture_v1(start_path:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(start_path:readbuf)\n  capture_first:u64 = const() {\"value\":0}\n  jump scan(start_path,capture_first)\nblock scan(scan_path:readbuf,scan_index:u64)\n  scan_limit:u64 = const() {\"value\":4096}\n  scan_inside:bool = compare.lt(scan_index,scan_limit)\n  branch scan_inside byte(scan_path,scan_index) too_long()\nblock byte(byte_path:readbuf,byte_index:u64)\n  byte_at:usize = int.cast(byte_index) {\"mode\":\"wrap\"}\n  byte_raw:u8 = buffer.load(byte_path,byte_at)\n  byte_value:u64 = int.cast(byte_raw) {\"mode\":\"wrap\"}\n  byte_zero:u64 = const() {\"value\":0}\n  byte_end:bool = compare.eq(byte_value,byte_zero)\n  byte_one:u64 = const() {\"value\":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  branch byte_end done(byte_index) scan(byte_path,byte_next)\nblock done(done_index:u64)\n  ret(done_index)\nblock too_long()\n  too_long_value:u64 = const() {\"value\":18446744073709551580}\n  ret(too_long_value)\nend\n",
 "top_start_v1": "fn top_start_v1(start_image:readbuf,start_context:mutbuf,start_path:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_path:readbuf)\n  start_zero:usize = const() {\"value\":0}\n  start_byte:u8 = buffer.load(start_path,start_zero)\n  start_value:u64 = int.cast(start_byte) {\"mode\":\"wrap\"}\n  start_slash:u64 = const() {\"value\":47}\n  start_absolute:bool = compare.eq(start_value,start_slash)\n  branch start_absolute root(start_image,start_path) relative(start_image,start_context,start_path)\nblock relative(relative_image:readbuf,relative_context:mutbuf,relative_path:readbuf)\n  relative_at:u64 = const() {\"value\":24}\n  relative_raw:u64 = call(relative_context,relative_at) {\"function\":\"dfo_op_state_at\"}\n  relative_mask:u64 = const() {\"value\":4294967295}\n  relative_fd:u64 = bit.and(relative_raw,relative_mask)\n  relative_cwd:u64 = const() {\"value\":4294967196}\n  relative_fixed:bool = compare.eq(relative_fd,relative_cwd)\n  branch relative_fixed root(relative_image,relative_path) lookup(relative_image,relative_context,relative_path,relative_fd)\nblock root(root_image:readbuf,root_path:readbuf)\n  root_inode:u64 = const() {\"value\":2}\n  root_unbound:u64 = const() {\"value\":0}\n  root_result:u64 = call(root_image,root_path,root_inode,root_unbound) {\"function\":\"top_resolve_admit_v1\"}\n  ret(root_result)\nblock lookup(lookup_image:readbuf,lookup_context:mutbuf,lookup_path:readbuf,lookup_fd:u64)\n  lookup_index:u64 = call(lookup_context,lookup_fd) {\"function\":\"dfo_lookup\"}\n  lookup_count:u64 = const() {\"value\":8}\n  lookup_live:bool = compare.lt(lookup_index,lookup_count)\n  branch lookup_live kind(lookup_image,lookup_context,lookup_path,lookup_index) badfd()\nblock kind(kind_image:readbuf,kind_context:mutbuf,kind_path:readbuf,kind_index:u64)\n  kind_width:u64 = const() {\"value\":64}\n  kind_offset:u64 = int.mul.wrap(kind_index,kind_width)\n  kind_base:u64 = const() {\"value\":192}\n  kind_row:u64 = int.add.wrap(kind_offset,kind_base)\n  kind_value:u64 = call(kind_context,kind_row) {\"function\":\"dfo_op_state_at\"}\n  kind_two:u64 = const() {\"value\":2}\n  kind_directory:bool = compare.eq(kind_value,kind_two)\n  branch kind_directory bound(kind_image,kind_context,kind_path,kind_row) notdir()\nblock bound(bound_image:readbuf,bound_context:mutbuf,bound_path:readbuf,bound_row:u64)\n  bound_inode_field:u64 = const() {\"value\":24}\n  bound_inode_at:u64 = int.add.wrap(bound_row,bound_inode_field)\n  bound_inode:u64 = call(bound_context,bound_inode_at) {\"function\":\"dfo_op_state_at\"}\n  bound_size_field:u64 = const() {\"value\":32}\n  bound_size_at:u64 = int.add.wrap(bound_row,bound_size_field)\n  bound_size:u64 = call(bound_context,bound_size_at) {\"function\":\"dfo_op_state_at\"}\n  bound_result:u64 = call(bound_image,bound_path,bound_inode,bound_size) {\"function\":\"top_resolve_admit_v1\"}\n  ret(bound_result)\nblock badfd()\n  badfd_value:u64 = const() {\"value\":18446744073709551607}\n  ret(badfd_value)\nblock notdir()\n  notdir_value:u64 = const() {\"value\":18446744073709551596}\n  ret(notdir_value)\nend\n",
 "top_resolve_admit_v1": "fn top_resolve_admit_v1(start_image:readbuf,start_path:readbuf,start_inode:u64,start_bound_size:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_image:readbuf,start_path:readbuf,start_inode:u64,start_bound_size:u64)\n  admit_super:u64 = call(start_image) {\"function\":\"dfstat1_ext2_super_validate\"}\n  admit_limit:u64 = const() {\"value\":9223372036854775808}\n  admit_super_ok:bool = compare.lt(admit_super,admit_limit)\n  branch admit_super_ok inode(start_image,start_path,start_inode,start_bound_size) returned(admit_super)\nblock inode(inode_image:readbuf,inode_path:readbuf,inode_number:u64,inode_bound_size:u64)\n  inode_at:u64 = call(inode_image,inode_number) {\"function\":\"dfstat1_ext2_inode_get\"}\n  inode_limit:u64 = const() {\"value\":9223372036854775808}\n  inode_ok:bool = compare.lt(inode_at,inode_limit)\n  branch inode_ok kind(inode_image,inode_path,inode_number,inode_bound_size,inode_at) returned(inode_at)\nblock kind(kind_image:readbuf,kind_path:readbuf,kind_number:u64,kind_bound_size:u64,kind_at:u64)\n  kind_raw:u64 = call(kind_image,kind_at) {\"function\":\"dfstat1_ext2_r16\"}\n  kind_mask:u64 = const() {\"value\":61440}\n  kind_mode:u64 = bit.and(kind_raw,kind_mask)\n  kind_dir:u64 = const() {\"value\":16384}\n  kind_ok:bool = compare.eq(kind_mode,kind_dir)\n  branch kind_ok binding(kind_image,kind_path,kind_number,kind_bound_size,kind_at) wrong_kind(kind_bound_size)\nblock binding(binding_image:readbuf,binding_path:readbuf,binding_number:u64,binding_size:u64,binding_at:u64)\n  binding_zero:u64 = const() {\"value\":0}\n  binding_needed:bool = compare.ne(binding_size,binding_zero)\n  branch binding_needed size(binding_image,binding_path,binding_number,binding_size,binding_at) resolve(binding_image,binding_path,binding_number)\nblock size(size_image:readbuf,size_path:readbuf,size_number:u64,size_expected:u64,size_at:u64)\n  size_actual:u64 = call(size_image,size_at) {\"function\":\"dfstat1_ext2_file_size\"}\n  size_equal:bool = compare.eq(size_actual,size_expected)\n  branch size_equal resolve(size_image,size_path,size_number) bad()\nblock resolve(resolve_image:readbuf,resolve_path:readbuf,resolve_number:u64)\n  resolve_inode:u64 = call(resolve_image,resolve_path,resolve_number) {\"function\":\"top_resolve_at_v1\"}\n  resolve_limit:u64 = const() {\"value\":9223372036854775808}\n  resolve_ok:bool = compare.lt(resolve_inode,resolve_limit)\n  branch resolve_ok target(resolve_image,resolve_inode) returned(resolve_inode)\nblock target(target_image:readbuf,target_inode:u64)\n  target_result:u64 = call(target_image,target_inode) {\"function\":\"top_target_v1\"}\n  ret(target_result)\nblock wrong_kind(wrong_kind_size:u64)\n  wrong_kind_zero:u64 = const() {\"value\":0}\n  wrong_kind_bound:bool = compare.ne(wrong_kind_size,wrong_kind_zero)\n  branch wrong_kind_bound bad() notdir()\nblock returned(returned_value:u64)\n  ret(returned_value)\nblock bad()\n  bad_value:u64 = const() {\"value\":18446744073709551611}\n  ret(bad_value)\nblock notdir()\n  notdir_value:u64 = const() {\"value\":18446744073709551596}\n  ret(notdir_value)\nend\n",
 "top_target_v1": "fn top_target_v1(start_image:readbuf,start_inode:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_image:readbuf,start_inode:u64)\n  target_at:u64 = call(start_image,start_inode) {\"function\":\"dfstat1_ext2_inode_get\"}\n  target_limit:u64 = const() {\"value\":9223372036854775808}\n  target_valid:bool = compare.lt(target_at,target_limit)\n  branch target_valid kind(start_image,start_inode,target_at) returned(target_at)\nblock kind(kind_image:readbuf,kind_inode:u64,kind_at:u64)\n  kind_raw:u64 = call(kind_image,kind_at) {\"function\":\"dfstat1_ext2_r16\"}\n  kind_mask:u64 = const() {\"value\":61440}\n  kind_type:u64 = bit.and(kind_raw,kind_mask)\n  kind_directory:u64 = const() {\"value\":16384}\n  kind_is_directory:bool = compare.eq(kind_type,kind_directory)\n  kind_two:u64 = const() {\"value\":2}\n  kind_three:u64 = const() {\"value\":3}\n  kind_tag:u64 = select(kind_is_directory,kind_two,kind_three)\n  kind_shift:u64 = const() {\"value\":32}\n  kind_high:u64 = int.shl.checked(kind_tag,kind_shift)\n  kind_result:u64 = bit.or(kind_high,kind_inode)\n  ret(kind_result)\nblock returned(returned_value:u64)\n  ret(returned_value)\nend\n",
 "top_component_class_v1": "fn top_component_class_v1(start_path:readbuf,start_offset:u64,start_length:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_path:readbuf,start_offset:u64,start_length:u64)\n  component_max:u64 = const() {\"value\":255}\n  component_short:bool = compare.le(start_length,component_max)\n  branch component_short length(start_path,start_offset,start_length) too_long()\nblock length(length_path:readbuf,length_offset:u64,length_count:u64)\n  length_two:u64 = const() {\"value\":2}\n  length_small:bool = compare.le(length_count,length_two)\n  branch length_small first(length_path,length_offset,length_count) ordinary()\nblock first(first_path:readbuf,first_offset:u64,first_count:u64)\n  first_at:usize = int.cast(first_offset) {\"mode\":\"wrap\"}\n  first_raw:u8 = buffer.load(first_path,first_at)\n  first_value:u64 = int.cast(first_raw) {\"mode\":\"wrap\"}\n  first_dot:u64 = const() {\"value\":46}\n  first_equal:bool = compare.eq(first_value,first_dot)\n  branch first_equal width(first_path,first_offset,first_count) ordinary()\nblock width(width_path:readbuf,width_offset:u64,width_count:u64)\n  width_one:u64 = const() {\"value\":1}\n  width_single:bool = compare.eq(width_count,width_one)\n  branch width_single dot() second(width_path,width_offset)\nblock second(second_path:readbuf,second_offset:u64)\n  second_one:u64 = const() {\"value\":1}\n  second_next:u64 = int.add.wrap(second_offset,second_one)\n  second_at:usize = int.cast(second_next) {\"mode\":\"wrap\"}\n  second_raw:u8 = buffer.load(second_path,second_at)\n  second_value:u64 = int.cast(second_raw) {\"mode\":\"wrap\"}\n  second_dot:u64 = const() {\"value\":46}\n  second_equal:bool = compare.eq(second_value,second_dot)\n  branch second_equal parent() ordinary()\nblock ordinary()\n  ordinary_value:u64 = const() {\"value\":0}\n  ret(ordinary_value)\nblock dot()\n  dot_value:u64 = const() {\"value\":1}\n  ret(dot_value)\nblock parent()\n  parent_value:u64 = const() {\"value\":2}\n  ret(parent_value)\nblock too_long()\n  too_long_value:u64 = const() {\"value\":18446744073709551580}\n  ret(too_long_value)\nend\n",
 "top_dir_geometry_v1": "fn top_dir_geometry_v1(start_image:readbuf,start_inode_at:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_image:readbuf,start_inode_at:u64)\n  geometry_size:u64 = call(start_image,start_inode_at) {\"function\":\"dfstat1_ext2_file_size\"}\n  geometry_max:u64 = const() {\"value\":1048576}\n  geometry_supported:bool = compare.le(geometry_size,geometry_max)\n  branch geometry_supported shape(start_image,geometry_size) unsupported()\nblock shape(shape_image:readbuf,shape_size:u64)\n  shape_bs:u64 = call(shape_image) {\"function\":\"dfstat1_ext2_block_size\"}\n  shape_one:u64 = const() {\"value\":1}\n  shape_mask:u64 = int.sub.wrap(shape_bs,shape_one)\n  shape_low:u64 = bit.and(shape_size,shape_mask)\n  shape_zero:u64 = const() {\"value\":0}\n  shape_aligned:bool = compare.eq(shape_low,shape_zero)\n  shape_nonzero:bool = compare.gt(shape_size,shape_zero)\n  shape_valid:bool = bool.and(shape_aligned,shape_nonzero)\n  shape_blocks_at:u64 = const() {\"value\":1028}\n  shape_blocks:u64 = call(shape_image,shape_blocks_at) {\"function\":\"dfstat1_ext2_r32\"}\n  shape_volume:u64 = int.mul.wrap(shape_blocks,shape_bs)\n  shape_inside:bool = compare.le(shape_size,shape_volume)\n  shape_ok:bool = bool.and(shape_valid,shape_inside)\n  branch shape_ok done() bad()\nblock done()\n  done_value:u64 = const() {\"value\":0}\n  ret(done_value)\nblock bad()\n  bad_value:u64 = const() {\"value\":18446744073709551611}\n  ret(bad_value)\nblock unsupported()\n  unsupported_value:u64 = const() {\"value\":18446744073709551521}\n  ret(unsupported_value)\nend\n",
 "top_context_shape_v1": "fn top_context_shape_v1(start_context:mutbuf) -> (bool) effects(read,trap) entry(start)\nblock start(start_context:mutbuf)\n  shape_length:usize = buffer.len(start_context)\n  shape_expected:usize = const() {\"value\":1336192}\n  shape_ok:bool = compare.eq(shape_length,shape_expected)\n  ret(shape_ok)\nend\n",
}

def require(condition,detail):
 if not condition:raise ValueError(detail)

def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def validate_inputs(inputs):
 require(set(inputs)==set(PINS),"Pinned input inventory differs")
 for path,pin in PINS.items():
  require(type(inputs[path]) is bytes,("not bytes",path))
  require(identity(inputs[path])==pin,("Pinned full input differs",path))
 linux=json.loads(inputs[LINUX_LOCK])
 require(linux["commit"]==LINUX_COMMIT and linux["repository"]=="torvalds/linux","Linux source lock")
 for rel,row in linux["files"].items():
  require(rel in inputs and identity(inputs[rel])=={k:row[k] for k in ("bytes","sha256","git_blob")},("Linux file",rel))

def read_inputs():
 inputs={path:(ROOT/path).read_bytes() for path in PINS}
 validate_inputs(inputs)
 return inputs

def functions(text):
 found=list(re.finditer(r"^fn ([^\s(]+)[\s\S]*?^end\n",text,re.M))
 result={m[1]:m[0] for m in found}
 require(len(found)==len(result)==len(re.findall(r"^fn ",text,re.M)),"Function inventory")
 return result

def calls(body):
 return set(re.findall(r'\{"function":"([^"]+)"\}',body))

def closure(table,entries):
 wanted=set(entries);pending=list(entries);external=set()
 while pending:
  name=pending.pop()
  require(name in table,("Missing entry",name))
  for dep in calls(table[name]):
   if dep not in table:external.add(dep)
   elif dep not in wanted:wanted.add(dep);pending.append(dep)
 return {name:table[name] for name in sorted(wanted)},external

def replace_once(text,old,new):
 require(old!=new and text.count(old)==1,("Non-unique transformation",old))
 return text.replace(old,new,1)

def apply_edits(text,edits):
 for old,new in edits:text=replace_once(text,old,new)
 return text

def reverse_edits(text,edits):
 for old,new in reversed(edits):text=replace_once(text,new,old)
 return text

def rename(text,mapping):
 for old,new in mapping.items():
  text=text.replace("fn "+old+"(","fn "+new+"(").replace('{"function":"'+old+'"}','{"function":"'+new+'"}')
 return text

def module_capacity(source,inputs):
 counts={"functions":len(functions(source)),"blocks":len(re.findall(r"^block ",source,re.M)),"instructions":sum(line.startswith("  ") for line in source.splitlines())}
 lock=json.loads(inputs[LOCK]);limits=lock["link_payload_limits"]
 require(limits==lock["ordinary_core_limits"]=={"functions":128,"blocks":1536,"instructions":8192},"Original payload limits")
 require(all(counts[key]<=limits[key] for key in limits),("Payload capacity",counts,limits))
 require(lock["public_parameters"].endswith("total at most six"),"Public word contract")
 return {"counts":counts,"limits":limits,"public_register_words":6,"compiler_sha256":lock["compiler_sha256"],"scope":"Source count only; no compiler or stack qualification"}

def derive_source(inputs):
 validate_inputs(inputs)
 own=functions(inputs[OWNER].decode());raw=functions(inputs[PARSER].decode())
 require(len(own)==128,"Original owner function inventory")
 selected,external=closure(own,OLD_OPENS+("dfo_lookup",))
 require(external=={IMPORT},"Original open dependency closure")
 old_open_closure,old_external=closure(own,OLD_OPENS)
 require(len(old_open_closure)==36 and old_external=={IMPORT},"Original two-open closure")
 raw_selected,raw_external=closure(raw,("resolve","super_validate"))
 require(set(raw_selected)==set(RAW_NAMES) and not raw_external,"Original parser closure")
 for name in SHARED:
  require(rename(raw[name],RAW_RENAMES)==own["dfstat1_ext2_"+name],("Shared complete helper differs",name))
 pieces=[HEADER]
 pieces.extend(NEW_FUNCTIONS.values())
 for name in OLD_OPENS:
  adapted=apply_edits(own[name],ADAPTER_EDITS[name])
  require(reverse_edits(adapted,ADAPTER_EDITS[name])==own[name],("Adapter inverse",name))
  pieces.append(adapted)
 for name in RAW_NAMES:
  if name in SHARED:continue
  body=apply_edits(raw[name],RESOLVE_EDITS) if name=="resolve" else raw[name]
  renamed=rename(body,RAW_RENAMES)
  inverse=rename(renamed,{new:old for old,new in RAW_RENAMES.items()})
  require(inverse==body,("Parser token inverse",name))
  if name=="resolve":require(reverse_edits(inverse,RESOLVE_EDITS)==raw[name],"Complete resolve inverse")
  pieces.append(renamed)
 for name,body in selected.items():
  if name not in OLD_OPENS:pieces.append(body)
 source="\n".join(piece.rstrip("\n") for piece in pieces)+"\n"
 table=functions(source)
 require(calls(source)-set(table)=={IMPORT},"New closed dependency set")
 require(source.count('{"function":"'+IMPORT+'"}')==1,"Unique original linear call")
 require(OLD_OPENS[0] not in table and OLD_OPENS[1] not in table,"Private adapter visibility")
 for name,body in NEW_FUNCTIONS.items():require(table[name]==body,("New body",name))
 for name,body in selected.items():
  if name not in OLD_OPENS:require(table[name]==body,("Whole retained owner helper",name))
 module_capacity(source,inputs)
 return source.encode()

def inverse_report(source,inputs):
 validate_inputs(inputs)
 table=functions(source.decode() if isinstance(source,bytes) else source)
 own=functions(inputs[OWNER].decode());raw=functions(inputs[PARSER].decode())
 selected,external=closure(own,OLD_OPENS+("dfo_lookup",))
 adapters=[]
 for old in OLD_OPENS:
  restored=reverse_edits(table[ADAPTER_NAMES[old]],ADAPTER_EDITS[old])
  require(restored==own[old],("Complete adapter inverse",old))
  adapters.append({"original":old,"derived":ADAPTER_NAMES[old],"exact_edits":len(ADAPTER_EDITS[old]),"restored":identity(restored.encode()),"complete_body_equal":True})
 raw_rows=[]
 for old in RAW_NAMES:
  restored=rename(table[RAW_RENAMES[old]],{new:name for name,new in RAW_RENAMES.items()})
  if old=="resolve":restored=reverse_edits(restored,RESOLVE_EDITS)
  require(restored==raw[old],("Complete parser inverse",old))
  raw_rows.append({"original_name":old,"derived":RAW_RENAMES[old],"semantic_edits":len(RESOLVE_EDITS) if old=="resolve" else 0,"complete_body_equal":True,"original":identity(raw[old].encode())})
 retained=[name for name in selected if name not in OLD_OPENS]
 for name in retained:require(table[name]==own[name],("Retained helper",name))
 return {"original_owner_functions":len(own),"original_two_open_closure_functions":36,"complete_old_helper_count":len(retained),"complete_old_helper_names":retained,"private_adapters_inverse":adapters,"parser_inverses":raw_rows,"resolve_inverse":{"complete_body_equal":True,"exact_edits":len(RESOLVE_EDITS),"original":identity(raw["resolve"].encode())},"shared_parser_helpers":list(SHARED),"external_imports":[IMPORT],"new_function_names":list(NEW_FUNCTIONS),"actual_functions":len(table),"functions":len(table)}

def linear_import(inputs):
 owner=json.loads(inputs[OWNER_ABI])
 matches=[row for row in owner["imports"] if row["name"]==IMPORT]
 require(len(matches)==1,"Original linear ABI record")
 record=dict(matches[0]);abi=json.loads(inputs[LINEAR_ABI])
 codes={"readbuf":6,"mutbuf":7}
 extracted=[codes[p.split(":")[1]] for p in abi["parameters"]]
 require(record["parameters"]==extracted and record["effects"]==abi["effect_mask"] and record["contract"]==abi["metadata_contract"] and record["register_words"]==abi["scalar_register_words"],"Original linear ABI cross-binding")
 require(record["result"]==1 and record["source_call_sites"]==1,"Original linear result/call count")
 return record

def request_boundary():
 return {
  "request_bytes":[0,128],"request_writes":False,
  "new_prepare_functions":"read/trap only, no buffer store, no state publication",
  "adapters":"Explicit inode and full raw flags scalars; neither adapter reads request[24] or request[32]; full inverse to pinned old inode-open functions",
  "write_roots":{"canonical":[704,9696],"typed_rows":[192,704],"mirror":[9696,18688],"directory_query":[23328,23336],"linear_output":[23424,1072000]},
  "normal_negative_return":{"prepare":"All roots unchanged","regular_adapter":"All roots unchanged","directory_adapter":"Only context[23328:23336] may change; image/path/request and every other context byte remain unchanged"},
  "proof_scope":"Complete pinned helper bodies and explicit adapter write offsets, under immutable image, exclusive disjoint resident buffers and no synchronous memory fault; no physical ownership or fault rollback proof",
 }

def abi_document(inputs):
 source=derive_source(inputs);proof=inverse_report(source,inputs)
 return {
 "schema":"heptakernel.native-ext2-typed-openat-v1-abi.v1",
 "profile":"hepta.hia.program.disjoint.v1","export":EXPORT,"exports":[EXPORT],
 "parameters":["image:readbuf","context:mutbuf","captured_path:readbuf"],"parameter_codes":[6,7,6],
 "parameter_names":["image:readbuf","context:mutbuf","captured_path:readbuf"],
 "result":1,"effects":14,"register_words":6,"contract":1,
 "imports":[linear_import(inputs)],"source":{"path":SOURCE_REL,**identity(source)},
 "source_inputs":PINS,"derivation":proof,"ordinary_payload_capacity":module_capacity(source.decode(),inputs),
 "request":{"exact_preserved_prefix_bytes":128,"number_u64":0,"openat_number":257,"dirfd_low32":24,"opaque_original_path_pointer_never_dereferenced":32,"flags_low32":40,"ignored_noncreate_mode_u64":48},
 "preparation_result":{"private_only":True,"success":"(kind << 32) | inode_u32; kind 2 directory or 3 regular; less than 2^63","failure":"Original negative errno encoded as u64 >= 2^63","public_result":"FD 0..7 or two-complement negative errno"},
 "context":{"exact_bytes":1336192,"bound":"Complete original header/canonical/mirror and all typed rows","exclusive":True},
 "captured_path":{"exact_bytes":4096,"readonly":True,"first_nul_terminates":True,"suffix_after_nul_ignored_and_preserved":True,"first_nul_zero_errno":-2,"missing_nul_errno":-36,"maximum_name_bytes":4095,"component_maximum_bytes":255,"encoding":"Uninterpreted Linux pathname bytes; no UTF-8 validation"},
 "flags":{"accepted_low32":[0,65536,524288,589824],"names":["O_RDONLY","O_DIRECTORY","O_CLOEXEC"],"unrecognized_or_write_access_errno":-95,"regular_with_directory_errno":-20,"high32_ignored":True,"scope":"Four-flag read-only profile, not full Linux flags"},
 "start":{"absolute":"Mountless inode 2; dirfd ignored after outer gates","relative_at_fdcwd_low32":4294967196,"relative_cwd":"Explicit fixed mountless inode 2, not a process cwd","relative_fd":"Original low32 FD lookup; kind 2 required; real ext2 inode and size must match typed row","bad_fd_errno":-9,"non_directory_fd_errno":-20,"admitted_relative_nondirectory_or_size_mismatch_errno":-5,"original_inode_admission_errors_preserved":True,"original_inode_admission_precedes_binding":True},
 "components":{"dot":"Identity of admitted current directory; disk '.' entry not read","dotdot_at_inode2":"Clamp to inode 2","dotdot_nonroot_errno":-95,"nonroot_parent_chain_implemented":False,"repeated_slashes":True,"trailing_slash_requires_directory":True,"selected_symlink_errno":-40,"final_type_from_inode_mode":True,"searched_directory_bytes_max":1048576,"searched_directory_shape":"Nonempty, aligned to actual 1/2/4 KiB block size and no larger than declared volume","dir_find_scope":"Exact original full scan: second match of selected name is EIO, and later malformed live records still reject; not all unmatched names are unique and not all unselected inode allocations are checked","root_or_final_dot":"Final directory open maps complete payload through original linear provider; it does not add an unnecessary dirent record scan"},
 "order":["context/path shape","complete original bound","full-u64 syscall number","four-flag profile","original readonly FD/OFD capacity and generation check","first NUL and empty capture","absolute/fixed-root/typed-relative start selection","original superblock and initial inode gates; typed relative type/size binding","per component current inode/type, length, dot/dotdot, then ordinary-name geometry and full dir_find","final inode/type admission","unchanged adapter checks and publication"],
 "mutation":request_boundary(),
 "preconditions":["Three synchronous borrowed buffers; image and captured_path may share immutable reads, but the entire mutable context must be physically disjoint from both; no runtime alias detection is claimed.","Stable complete immutable ext2 image and exclusive context; no concurrent changes, unmap or synchronous memory faults.","Caller captured a 4096-byte readable pathname page; this entry performs no usercopy.","Directory scratch is private. Full-context success mutation remains exactly the old typed open publication."],
 "linux_order_source":{"commit":LINUX_COMMIT,"files":["fs/open.c","fs/namei.c","include/linux/file.h"],"claim":"getname creates a filename or ERR_PTR; __FD_PREPARE_INIT calls get_unused_fd_flags before evaluating do_file_open, so bounded FD capacity rejection precedes empty/no-NUL errors in this fixed profile"},
 "excluded":["Non-root '..' VFS parent relationships, mounts, rename and path races","Symlink following, credentials/permissions, complete open/openat flag semantics, create/truncate/write","Process cwd lifecycle, user pointer access, syscall/default-runtime integration","Physical admission, ownership transfer, lease/activation, privileged code or guests"],
 "default_runtime_integrated":False,"full_linux_acceptance":"HOLD","execution_credit":"Source derivation only; compiler, link, whole-caller stack and native validation remain separate",
 }

def abi_bytes(inputs):
 return (json.dumps(abi_document(inputs),indent=2,sort_keys=True)+"\n").encode()

def source_paths():
 return sorted({ROOT/path for path in (*PINS,SOURCE_REL,ABI_REL,"tools/author_ext2_typed_openat_v1.py","tests/test_author_ext2_typed_openat_v1.py")},key=str)

def check():
 inputs=read_inputs();expected=derive_source(inputs)
 require(SOURCE.read_bytes()==expected,"Candidate source differs from authoritative derivation")
 require(ABI.read_bytes()==abi_bytes(inputs),"Candidate ABI differs from authoritative derivation")
 result={"schema":"heptakernel.ext2-typed-openat-v1-source-check.v1","status":"SOURCE_PASS","source":identity(expected),"abi":identity(ABI.read_bytes()),"source_inputs":PINS,**inverse_report(expected,inputs),"capacity":module_capacity(expected.decode(),inputs),"request_write_boundary":request_boundary(),"new_compilers":0,"new_native_calls":0,"new_guests":0}
 require(json.loads(json.dumps(result,sort_keys=True))==result,"JSON roundtrip")
 return result

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("--write",action="store_true")
 ap.add_argument("--check",action="store_true",help="Explicit spelling of the default check")
 ap.add_argument("--manifest",type=Path)
 ns=ap.parse_args()
 require(not(ns.write and ns.check),"Choose --write or --check")
 if ns.write:
  inputs=read_inputs();SOURCE.write_bytes(derive_source(inputs));ABI.write_bytes(abi_bytes(inputs))
 result=check()
 if ns.manifest:ns.manifest.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
