#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exact-template author for Linux Base64 ordinary byte conversion."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_base64_v1.hepta"
ABI=ROOT/"compatibility/native-linux-base64-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-base64-v1-linux-source-lock.json"
MASK64=(1<<64)-1
MAX_SOURCE=(1<<31)-1
MAX_DESTINATION=(1<<63)-1
HIA_BAD_SHAPE=(-256)&MASK64
DECODE_ERROR=MASK64
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=[{"repository":"TrillionniumFoundation/HeptaKernel","commit":"1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20","upstream_path":"tests/linux_in4_pton_v1_source_eval.py","local_path":"tests/fixtures/linux_base64_v1/source-interpreter-parent.py.txt","bytes":11841,"sha256":"eb62da73d4449e3671c55c4aa28754453aab61daf94735e5b64ee915360201c6","git_blob":"12077eac854ec5cbda3e698d9fed0f9d6d7acee6","role":"complete inert published IPv4 source donor"},{"repository":"TrillionniumFoundation/HeptaKernel","commit":"1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20","upstream_path":"tools/author_linux_in4_pton_v1.py","local_path":"tests/fixtures/linux_base64_v1/typed-author-parent.py.txt","bytes":40999,"sha256":"bae2747a1feecd4f4ce6bbb6a53af2c00d0fa92774ebe8e5c9b0067c3dbb560f","git_blob":"78c4ffa51b13298f47534296f658be42b6ea1a49","role":"complete inert published IPv4 source donor"},{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"include/linux/base64.h","local_path":"tests/linux_reference/base64_v1_locked/include/linux/base64.h","bytes":607,"sha256":"6f30e5758d432e2fc11db2ebf3eedaee9ec23a29414d37038adc6dc94371247b","git_blob":"a2c6c9222da36a308c4f91267e9c70a4c48c2e5b","role":"complete unchanged fixed Linux original"},{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"lib/base64.c","local_path":"tests/linux_reference/base64_v1_locked/lib/base64.c","bytes":5351,"sha256":"832166e9b148438a27b56c92fd8c77814b5ac33ae0aefa6f73221df6f3b6f2aa","git_blob":"325c7332b049288421bb8d059bfbe09c6e210492","role":"complete unchanged fixed Linux original"},{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"lib/tests/base64_kunit.c","local_path":"tests/linux_reference/base64_v1_locked/lib/tests/base64_kunit.c","bytes":10616,"sha256":"9f74d6b700a38018c13e21a965a5949c5ccad2d187fb699f61fea208d4e20b0f","git_blob":"f7252070c3593b4a8f68734e11f0f22f606d3c8a","role":"complete unchanged fixed Linux original"}]
EXPORTS=["native_linux_base64_encode_v1","native_linux_base64_decode_v1"]
SIGNATURES={"native_linux_base64_encode_v1":["readbuf","mutbuf","u64","u64"],"native_linux_base64_decode_v1":["readbuf","mutbuf","u64","u64"],"base64_v1_symbol":["u64","u64"],"base64_v1_reverse":["u64","u64"]}
EFFECTS={"native_linux_base64_encode_v1":["read","write","trap"],"native_linux_base64_decode_v1":["read","write","trap"],"base64_v1_symbol":[],"base64_v1_reverse":[]}
CHANGES={"urlsafe-slash":{"function":"base64_v1_symbol","before":"  v24:u64 = const() {\"value\":95}","after":"  v24:u64 = const() {\"value\":47}"},"ignore-tail-pad-bits":{"function":"native_linux_base64_decode_v1","before":"  v126:u64 = const() {\"value\":15}","after":"  v126:u64 = const() {\"value\":0}"},"drop-complete-quartet-writes":{"function":"native_linux_base64_decode_v1","before":"  v71:u64 = const() {\"value\":3}","after":"  v71:u64 = const() {\"value\":0}"}}
VARIANTS=("correct",*CHANGES)
CORRECT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_base64_encode_v1,native_linux_base64_decode_v1)\nfn native_linux_base64_encode_v1(source:readbuf,destination:mutbuf,padding:u64,variant:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(source:readbuf,destination:mutbuf,padding:u64,variant:u64)\n  v0:usize = buffer.len(source)\n  v1:usize = buffer.len(destination)\n  v2:usize = const() {\"value\":2147483647}\n  v3:usize = const() {\"value\":9223372036854775807}\n  v4:bool = compare.gt(v0,v2)\n  v5:bool = compare.gt(v1,v3)\n  v6:bool = bool.or(v4,v5)\n  v7:u64 = int.cast(v0) {\"mode\":\"wrap\"}\n  v8:u64 = int.cast(v1) {\"mode\":\"wrap\"}\n  branch v6 invalid() flags(source,destination,padding,variant,v7,v8)\nblock flags(flags_source:readbuf,flags_destination:mutbuf,flags_padding:u64,flags_variant:u64,flags_length:u64,flags_capacity:u64)\n  v9:u64 = const() {\"value\":1}\n  v10:u64 = const() {\"value\":2}\n  v11:bool = compare.le(flags_padding,v9)\n  v12:bool = compare.le(flags_variant,v10)\n  v13:bool = bool.and(v11,v12)\n  branch v13 capacity(flags_source,flags_destination,flags_padding,flags_variant,flags_length,flags_capacity) invalid()\nblock capacity(capacity_source:readbuf,capacity_destination:mutbuf,capacity_padding:u64,capacity_variant:u64,capacity_length:u64,capacity_capacity:u64)\n  v14:u64 = const() {\"value\":2863311531}\n  v15:u64 = const() {\"value\":33}\n  v16:u64 = int.mul.wrap(capacity_length,v14)\n  v17:u64 = int.shr.checked(v16,v15)\n  v18:u64 = const() {\"value\":3}\n  v19:u64 = const() {\"value\":4}\n  v20:u64 = int.mul.wrap(v17,v18)\n  v21:u64 = int.sub.wrap(capacity_length,v20)\n  v22:u64 = int.mul.wrap(v17,v19)\n  v23:u64 = const() {\"value\":0}\n  v24:bool = compare.eq(v21,v23)\n  branch v24 capacity_ready(capacity_source,capacity_destination,capacity_padding,capacity_variant,capacity_length,capacity_capacity,v22) capacity_tail(capacity_source,capacity_destination,capacity_padding,capacity_variant,capacity_length,capacity_capacity,v22,v21)\nblock capacity_tail(capacity_tail_source:readbuf,capacity_tail_destination:mutbuf,capacity_tail_padding:u64,capacity_tail_variant:u64,capacity_tail_length:u64,capacity_tail_capacity:u64,capacity_tail_base:u64,capacity_tail_remainder:u64)\n  v25:u64 = const() {\"value\":1}\n  v26:u64 = const() {\"value\":4}\n  v27:u64 = int.add.wrap(capacity_tail_remainder,v25)\n  v28:bool = compare.eq(capacity_tail_padding,v25)\n  v29:u64 = select(v28,v26,v27)\n  v30:u64 = int.add.wrap(capacity_tail_base,v29)\n  jump capacity_ready(capacity_tail_source,capacity_tail_destination,capacity_tail_padding,capacity_tail_variant,capacity_tail_length,capacity_tail_capacity,v30)\nblock capacity_ready(capacity_ready_source:readbuf,capacity_ready_destination:mutbuf,capacity_ready_padding:u64,capacity_ready_variant:u64,capacity_ready_length:u64,capacity_ready_capacity:u64,capacity_ready_required:u64)\n  v31:u64 = const() {\"value\":2147483647}\n  v32:bool = compare.gt(capacity_ready_required,v31)\n  v33:bool = compare.lt(capacity_ready_capacity,capacity_ready_required)\n  v34:bool = bool.or(v32,v33)\n  branch v34 invalid() initialize(capacity_ready_source,capacity_ready_destination,capacity_ready_padding,capacity_ready_variant,capacity_ready_length)\nblock initialize(initialize_source:readbuf,initialize_destination:mutbuf,initialize_padding:u64,initialize_variant:u64,initialize_length:u64)\n  v35:u64 = const() {\"value\":0}\n  jump loop(initialize_source,initialize_destination,initialize_padding,initialize_variant,initialize_length,v35,v35)\nblock loop(loop_source:readbuf,loop_destination:mutbuf,loop_padding:u64,loop_variant:u64,loop_length:u64,loop_position:u64,loop_used:u64)\n  v36:u64 = int.sub.wrap(loop_length,loop_position)\n  v37:u64 = const() {\"value\":3}\n  v38:bool = compare.ge(v36,v37)\n  branch v38 group3(loop_source,loop_destination,loop_padding,loop_variant,loop_length,loop_position,loop_used) tail_dispatch(loop_source,loop_destination,loop_padding,loop_variant,loop_length,loop_position,loop_used,v36)\nblock group3(group3_source:readbuf,group3_destination:mutbuf,group3_padding:u64,group3_variant:u64,group3_length:u64,group3_position:u64,group3_used:u64)\n  v39:u64 = const() {\"value\":1}\n  v40:u64 = const() {\"value\":2}\n  v41:usize = int.cast(group3_position) {\"mode\":\"wrap\"}\n  v42:u8 = buffer.load(group3_source,v41)\n  v43:u64 = int.cast(v42) {\"mode\":\"wrap\"}\n  v44:u64 = int.add.wrap(group3_position,v39)\n  v45:usize = int.cast(v44) {\"mode\":\"wrap\"}\n  v46:u8 = buffer.load(group3_source,v45)\n  v47:u64 = int.cast(v46) {\"mode\":\"wrap\"}\n  v48:u64 = int.add.wrap(group3_position,v40)\n  v49:usize = int.cast(v48) {\"mode\":\"wrap\"}\n  v50:u8 = buffer.load(group3_source,v49)\n  v51:u64 = int.cast(v50) {\"mode\":\"wrap\"}\n  jump pack3(group3_source,group3_destination,group3_padding,group3_variant,group3_length,group3_position,group3_used,v43,v47,v51)\nblock pack3(pack3_source:readbuf,pack3_destination:mutbuf,pack3_padding:u64,pack3_variant:u64,pack3_length:u64,pack3_position:u64,pack3_used:u64,pack3_x:u64,pack3_y:u64,pack3_z:u64)\n  v52:u64 = const() {\"value\":16}\n  v53:u64 = const() {\"value\":8}\n  v54:u64 = int.shl.checked(pack3_x,v52)\n  v55:u64 = int.shl.checked(pack3_y,v53)\n  v56:u64 = bit.or(v54,v55)\n  v57:u64 = bit.or(v56,pack3_z)\n  v58:u64 = const() {\"value\":3}\n  jump emit_setup(pack3_source,pack3_destination,pack3_padding,pack3_variant,pack3_length,pack3_position,pack3_used,v57,v58)\nblock tail_dispatch(tail_dispatch_source:readbuf,tail_dispatch_destination:mutbuf,tail_dispatch_padding:u64,tail_dispatch_variant:u64,tail_dispatch_length:u64,tail_dispatch_position:u64,tail_dispatch_used:u64,tail_dispatch_remainder:u64)\n  v59:u64 = const() {\"value\":0}\n  v60:bool = compare.eq(tail_dispatch_remainder,v59)\n  branch v60 finish(tail_dispatch_used) tail_first(tail_dispatch_source,tail_dispatch_destination,tail_dispatch_padding,tail_dispatch_variant,tail_dispatch_length,tail_dispatch_position,tail_dispatch_used,tail_dispatch_remainder)\nblock tail_first(tail_first_source:readbuf,tail_first_destination:mutbuf,tail_first_padding:u64,tail_first_variant:u64,tail_first_length:u64,tail_first_position:u64,tail_first_used:u64,tail_first_remainder:u64)\n  v61:usize = int.cast(tail_first_position) {\"mode\":\"wrap\"}\n  v62:u8 = buffer.load(tail_first_source,v61)\n  v63:u64 = int.cast(v62) {\"mode\":\"wrap\"}\n  v64:u64 = const() {\"value\":16}\n  v65:u64 = int.shl.checked(v63,v64)\n  v66:u64 = const() {\"value\":2}\n  v67:bool = compare.eq(tail_first_remainder,v66)\n  branch v67 tail_second(tail_first_source,tail_first_destination,tail_first_padding,tail_first_variant,tail_first_length,tail_first_position,tail_first_used,v65,tail_first_remainder) emit_setup(tail_first_source,tail_first_destination,tail_first_padding,tail_first_variant,tail_first_length,tail_first_position,tail_first_used,v65,tail_first_remainder)\nblock tail_second(tail_second_source:readbuf,tail_second_destination:mutbuf,tail_second_padding:u64,tail_second_variant:u64,tail_second_length:u64,tail_second_position:u64,tail_second_used:u64,tail_second_packed:u64,tail_second_width:u64)\n  v68:u64 = const() {\"value\":1}\n  v69:u64 = int.add.wrap(tail_second_position,v68)\n  v70:usize = int.cast(v69) {\"mode\":\"wrap\"}\n  v71:u8 = buffer.load(tail_second_source,v70)\n  v72:u64 = int.cast(v71) {\"mode\":\"wrap\"}\n  v73:u64 = const() {\"value\":8}\n  v74:u64 = int.shl.checked(v72,v73)\n  v75:u64 = bit.or(tail_second_packed,v74)\n  jump emit_setup(tail_second_source,tail_second_destination,tail_second_padding,tail_second_variant,tail_second_length,tail_second_position,tail_second_used,v75,tail_second_width)\nblock emit_setup(emit_setup_source:readbuf,emit_setup_destination:mutbuf,emit_setup_padding:u64,emit_setup_variant:u64,emit_setup_length:u64,emit_setup_position:u64,emit_setup_used:u64,emit_setup_packed:u64,emit_setup_width:u64)\n  v76:u64 = const() {\"value\":1}\n  v77:u64 = int.add.wrap(emit_setup_width,v76)\n  v78:u64 = const() {\"value\":0}\n  jump emit_loop(emit_setup_source,emit_setup_destination,emit_setup_padding,emit_setup_variant,emit_setup_length,emit_setup_position,emit_setup_used,emit_setup_packed,emit_setup_width,v77,v78)\nblock emit_loop(emit_loop_source:readbuf,emit_loop_destination:mutbuf,emit_loop_padding:u64,emit_loop_variant:u64,emit_loop_length:u64,emit_loop_position:u64,emit_loop_used:u64,emit_loop_packed:u64,emit_loop_width:u64,emit_loop_characters:u64,emit_loop_index:u64)\n  v79:bool = compare.lt(emit_loop_index,emit_loop_characters)\n  branch v79 emit_body(emit_loop_source,emit_loop_destination,emit_loop_padding,emit_loop_variant,emit_loop_length,emit_loop_position,emit_loop_used,emit_loop_packed,emit_loop_width,emit_loop_characters,emit_loop_index) group_done(emit_loop_source,emit_loop_destination,emit_loop_padding,emit_loop_variant,emit_loop_length,emit_loop_position,emit_loop_used,emit_loop_width,emit_loop_characters)\nblock emit_body(emit_body_source:readbuf,emit_body_destination:mutbuf,emit_body_padding:u64,emit_body_variant:u64,emit_body_length:u64,emit_body_position:u64,emit_body_used:u64,emit_body_packed:u64,emit_body_width:u64,emit_body_characters:u64,emit_body_index:u64)\n  v80:u64 = const() {\"value\":18}\n  v81:u64 = const() {\"value\":6}\n  v82:u64 = int.mul.wrap(emit_body_index,v81)\n  v83:u64 = int.sub.wrap(v80,v82)\n  v84:u64 = int.shr.checked(emit_body_packed,v83)\n  v85:u64 = const() {\"value\":63}\n  v86:u64 = bit.and(v84,v85)\n  v87:u64 = call(v86,emit_body_variant) {\"function\":\"base64_v1_symbol\"}\n  v88:u64 = int.add.wrap(emit_body_used,emit_body_index)\n  v89:usize = int.cast(v88) {\"mode\":\"wrap\"}\n  v90:u8 = int.cast(v87) {\"mode\":\"wrap\"}\n  _ = buffer.store(emit_body_destination,v89,v90)\n  v91:u64 = const() {\"value\":1}\n  v92:u64 = int.add.wrap(emit_body_index,v91)\n  jump emit_loop(emit_body_source,emit_body_destination,emit_body_padding,emit_body_variant,emit_body_length,emit_body_position,emit_body_used,emit_body_packed,emit_body_width,emit_body_characters,v92)\nblock group_done(group_done_source:readbuf,group_done_destination:mutbuf,group_done_padding:u64,group_done_variant:u64,group_done_length:u64,group_done_position:u64,group_done_used:u64,group_done_width:u64,group_done_characters:u64)\n  v93:u64 = const() {\"value\":3}\n  v94:bool = compare.eq(group_done_width,v93)\n  branch v94 advance(group_done_source,group_done_destination,group_done_padding,group_done_variant,group_done_length,group_done_position,group_done_used) tail_done(group_done_destination,group_done_padding,group_done_used,group_done_characters)\nblock advance(advance_source:readbuf,advance_destination:mutbuf,advance_padding:u64,advance_variant:u64,advance_length:u64,advance_position:u64,advance_used:u64)\n  v95:u64 = const() {\"value\":3}\n  v96:u64 = const() {\"value\":4}\n  v97:u64 = int.add.wrap(advance_position,v95)\n  v98:u64 = int.add.wrap(advance_used,v96)\n  jump loop(advance_source,advance_destination,advance_padding,advance_variant,advance_length,v97,v98)\nblock tail_done(tail_done_destination:mutbuf,tail_done_padding:u64,tail_done_used:u64,tail_done_characters:u64)\n  v99:u64 = const() {\"value\":1}\n  v100:bool = compare.eq(tail_done_padding,v99)\n  branch v100 padding_loop(tail_done_destination,tail_done_used,tail_done_characters) tail_finish(tail_done_used,tail_done_characters)\nblock padding_loop(padding_loop_destination:mutbuf,padding_loop_used:u64,padding_loop_characters:u64)\n  v101:u64 = const() {\"value\":4}\n  v102:bool = compare.lt(padding_loop_characters,v101)\n  branch v102 padding_store(padding_loop_destination,padding_loop_used,padding_loop_characters) tail_finish(padding_loop_used,padding_loop_characters)\nblock padding_store(padding_store_destination:mutbuf,padding_store_used:u64,padding_store_characters:u64)\n  v103:u64 = const() {\"value\":61}\n  v104:u64 = int.add.wrap(padding_store_used,padding_store_characters)\n  v105:usize = int.cast(v104) {\"mode\":\"wrap\"}\n  v106:u8 = int.cast(v103) {\"mode\":\"wrap\"}\n  _ = buffer.store(padding_store_destination,v105,v106)\n  v107:u64 = const() {\"value\":1}\n  v108:u64 = int.add.wrap(padding_store_characters,v107)\n  jump padding_loop(padding_store_destination,padding_store_used,v108)\nblock tail_finish(tail_finish_used:u64,tail_finish_characters:u64)\n  v109:u64 = int.add.wrap(tail_finish_used,tail_finish_characters)\n  ret(v109)\nblock finish(finish_used:u64)\n  ret(finish_used)\nblock invalid()\n  v110:u64 = const() {\"value\":18446744073709551360}\n  ret(v110)\nend\nfn native_linux_base64_decode_v1(source:readbuf,destination:mutbuf,padding:u64,variant:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(source:readbuf,destination:mutbuf,padding:u64,variant:u64)\n  v0:usize = buffer.len(source)\n  v1:usize = buffer.len(destination)\n  v2:usize = const() {\"value\":2147483647}\n  v3:usize = const() {\"value\":9223372036854775807}\n  v4:bool = compare.gt(v0,v2)\n  v5:bool = compare.gt(v1,v3)\n  v6:bool = bool.or(v4,v5)\n  v7:u64 = int.cast(v0) {\"mode\":\"wrap\"}\n  v8:u64 = int.cast(v1) {\"mode\":\"wrap\"}\n  branch v6 invalid() flags(source,destination,padding,variant,v7,v8)\nblock flags(flags_source:readbuf,flags_destination:mutbuf,flags_padding:u64,flags_variant:u64,flags_length:u64,flags_capacity:u64)\n  v9:u64 = const() {\"value\":1}\n  v10:u64 = const() {\"value\":2}\n  v11:bool = compare.le(flags_padding,v9)\n  v12:bool = compare.le(flags_variant,v10)\n  v13:bool = bool.and(v11,v12)\n  branch v13 capacity(flags_source,flags_destination,flags_padding,flags_variant,flags_length,flags_capacity) invalid()\nblock capacity(capacity_source:readbuf,capacity_destination:mutbuf,capacity_padding:u64,capacity_variant:u64,capacity_length:u64,capacity_capacity:u64)\n  v14:u64 = const() {\"value\":2}\n  v15:u64 = const() {\"value\":3}\n  v16:u64 = int.shr.checked(capacity_length,v14)\n  v17:u64 = bit.and(capacity_length,v15)\n  v18:u64 = int.mul.wrap(v16,v15)\n  v19:u64 = const() {\"value\":0}\n  v20:bool = compare.eq(capacity_padding,v19)\n  v21:bool = compare.ge(v17,v14)\n  v22:bool = bool.and(v20,v21)\n  branch v22 capacity_tail(capacity_source,capacity_destination,capacity_padding,capacity_variant,capacity_length,capacity_capacity,v18,v17) capacity_ready(capacity_source,capacity_destination,capacity_padding,capacity_variant,capacity_length,capacity_capacity,v18)\nblock capacity_tail(capacity_tail_source:readbuf,capacity_tail_destination:mutbuf,capacity_tail_padding:u64,capacity_tail_variant:u64,capacity_tail_length:u64,capacity_tail_capacity:u64,capacity_tail_base:u64,capacity_tail_remainder:u64)\n  v23:u64 = const() {\"value\":1}\n  v24:u64 = int.sub.wrap(capacity_tail_remainder,v23)\n  v25:u64 = int.add.wrap(capacity_tail_base,v24)\n  jump capacity_ready(capacity_tail_source,capacity_tail_destination,capacity_tail_padding,capacity_tail_variant,capacity_tail_length,capacity_tail_capacity,v25)\nblock capacity_ready(capacity_ready_source:readbuf,capacity_ready_destination:mutbuf,capacity_ready_padding:u64,capacity_ready_variant:u64,capacity_ready_length:u64,capacity_ready_capacity:u64,capacity_ready_required:u64)\n  v26:bool = compare.lt(capacity_ready_capacity,capacity_ready_required)\n  branch v26 invalid() initialize(capacity_ready_source,capacity_ready_destination,capacity_ready_padding,capacity_ready_variant,capacity_ready_length)\nblock initialize(initialize_source:readbuf,initialize_destination:mutbuf,initialize_padding:u64,initialize_variant:u64,initialize_length:u64)\n  v27:u64 = const() {\"value\":0}\n  jump loop(initialize_source,initialize_destination,initialize_padding,initialize_variant,initialize_length,v27,v27)\nblock loop(loop_source:readbuf,loop_destination:mutbuf,loop_padding:u64,loop_variant:u64,loop_length:u64,loop_position:u64,loop_used:u64)\n  v28:u64 = int.sub.wrap(loop_length,loop_position)\n  v29:u64 = const() {\"value\":4}\n  v30:bool = compare.ge(v28,v29)\n  branch v30 group_first(loop_source,loop_destination,loop_padding,loop_variant,loop_length,loop_position,loop_used) tail_dispatch(loop_source,loop_destination,loop_padding,loop_variant,loop_length,loop_position,loop_used,v28)\nblock group_first(group_first_source:readbuf,group_first_destination:mutbuf,group_first_padding:u64,group_first_variant:u64,group_first_length:u64,group_first_position:u64,group_first_used:u64)\n  v31:u64 = const() {\"value\":1}\n  v32:usize = int.cast(group_first_position) {\"mode\":\"wrap\"}\n  v33:u8 = buffer.load(group_first_source,v32)\n  v34:u64 = int.cast(v33) {\"mode\":\"wrap\"}\n  v35:u64 = int.add.wrap(group_first_position,v31)\n  v36:usize = int.cast(v35) {\"mode\":\"wrap\"}\n  v37:u8 = buffer.load(group_first_source,v36)\n  v38:u64 = int.cast(v37) {\"mode\":\"wrap\"}\n  jump group_second(group_first_source,group_first_destination,group_first_padding,group_first_variant,group_first_length,group_first_position,group_first_used,v34,v38)\nblock group_second(group_second_source:readbuf,group_second_destination:mutbuf,group_second_padding:u64,group_second_variant:u64,group_second_length:u64,group_second_position:u64,group_second_used:u64,group_second_b0:u64,group_second_b1:u64)\n  v39:u64 = const() {\"value\":2}\n  v40:u64 = const() {\"value\":3}\n  v41:u64 = int.add.wrap(group_second_position,v39)\n  v42:usize = int.cast(v41) {\"mode\":\"wrap\"}\n  v43:u8 = buffer.load(group_second_source,v42)\n  v44:u64 = int.cast(v43) {\"mode\":\"wrap\"}\n  v45:u64 = int.add.wrap(group_second_position,v40)\n  v46:usize = int.cast(v45) {\"mode\":\"wrap\"}\n  v47:u8 = buffer.load(group_second_source,v46)\n  v48:u64 = int.cast(v47) {\"mode\":\"wrap\"}\n  jump group_map(group_second_source,group_second_destination,group_second_padding,group_second_variant,group_second_length,group_second_position,group_second_used,group_second_b0,group_second_b1,v44,v48)\nblock group_map(group_map_source:readbuf,group_map_destination:mutbuf,group_map_padding:u64,group_map_variant:u64,group_map_length:u64,group_map_position:u64,group_map_used:u64,group_map_b0:u64,group_map_b1:u64,group_map_b2:u64,group_map_b3:u64)\n  v49:u64 = call(group_map_b0,group_map_variant) {\"function\":\"base64_v1_reverse\"}\n  v50:u64 = call(group_map_b1,group_map_variant) {\"function\":\"base64_v1_reverse\"}\n  v51:u64 = call(group_map_b2,group_map_variant) {\"function\":\"base64_v1_reverse\"}\n  v52:u64 = call(group_map_b3,group_map_variant) {\"function\":\"base64_v1_reverse\"}\n  jump group_valid(group_map_source,group_map_destination,group_map_padding,group_map_variant,group_map_length,group_map_position,group_map_used,v49,v50,v51,v52,group_map_b2,group_map_b3)\nblock group_valid(group_valid_source:readbuf,group_valid_destination:mutbuf,group_valid_padding:u64,group_valid_variant:u64,group_valid_length:u64,group_valid_position:u64,group_valid_used:u64,group_valid_a:u64,group_valid_b:u64,group_valid_c:u64,group_valid_d:u64,group_valid_b2:u64,group_valid_b3:u64)\n  v53:u64 = const() {\"value\":63}\n  v54:bool = compare.le(group_valid_a,v53)\n  v55:bool = compare.le(group_valid_b,v53)\n  v56:bool = bool.and(v54,v55)\n  v57:bool = compare.le(group_valid_c,v53)\n  v58:bool = compare.le(group_valid_d,v53)\n  v59:bool = bool.and(v57,v58)\n  v60:bool = bool.and(v56,v59)\n  branch v60 pack_group(group_valid_source,group_valid_destination,group_valid_padding,group_valid_variant,group_valid_length,group_valid_position,group_valid_used,group_valid_a,group_valid_b,group_valid_c,group_valid_d) group_invalid(group_valid_source,group_valid_destination,group_valid_padding,group_valid_variant,group_valid_length,group_valid_position,group_valid_used,group_valid_b2,group_valid_b3)\nblock pack_group(pack_group_source:readbuf,pack_group_destination:mutbuf,pack_group_padding:u64,pack_group_variant:u64,pack_group_length:u64,pack_group_position:u64,pack_group_used:u64,pack_group_a:u64,pack_group_b:u64,pack_group_c:u64,pack_group_d:u64)\n  v61:u64 = const() {\"value\":18}\n  v62:u64 = const() {\"value\":12}\n  v63:u64 = const() {\"value\":6}\n  v64:u64 = int.shl.checked(pack_group_a,v61)\n  v65:u64 = int.shl.checked(pack_group_b,v62)\n  v66:u64 = bit.or(v64,v65)\n  v67:u64 = int.shl.checked(pack_group_c,v63)\n  v68:u64 = bit.or(v67,pack_group_d)\n  v69:u64 = bit.or(v66,v68)\n  jump group_emit_setup(pack_group_source,pack_group_destination,pack_group_padding,pack_group_variant,pack_group_length,pack_group_position,pack_group_used,v69)\nblock group_emit_setup(group_emit_setup_source:readbuf,group_emit_setup_destination:mutbuf,group_emit_setup_padding:u64,group_emit_setup_variant:u64,group_emit_setup_length:u64,group_emit_setup_position:u64,group_emit_setup_used:u64,group_emit_setup_packed:u64)\n  v70:u64 = const() {\"value\":0}\n  v71:u64 = const() {\"value\":3}\n  jump group_emit_loop(group_emit_setup_source,group_emit_setup_destination,group_emit_setup_padding,group_emit_setup_variant,group_emit_setup_length,group_emit_setup_position,group_emit_setup_used,group_emit_setup_packed,v70,v71)\nblock group_emit_loop(group_emit_loop_source:readbuf,group_emit_loop_destination:mutbuf,group_emit_loop_padding:u64,group_emit_loop_variant:u64,group_emit_loop_length:u64,group_emit_loop_position:u64,group_emit_loop_used:u64,group_emit_loop_packed:u64,group_emit_loop_index:u64,group_emit_loop_limit:u64)\n  v72:bool = compare.lt(group_emit_loop_index,group_emit_loop_limit)\n  branch v72 group_emit_body(group_emit_loop_source,group_emit_loop_destination,group_emit_loop_padding,group_emit_loop_variant,group_emit_loop_length,group_emit_loop_position,group_emit_loop_used,group_emit_loop_packed,group_emit_loop_index,group_emit_loop_limit) advance(group_emit_loop_source,group_emit_loop_destination,group_emit_loop_padding,group_emit_loop_variant,group_emit_loop_length,group_emit_loop_position,group_emit_loop_used)\nblock group_emit_body(group_emit_body_source:readbuf,group_emit_body_destination:mutbuf,group_emit_body_padding:u64,group_emit_body_variant:u64,group_emit_body_length:u64,group_emit_body_position:u64,group_emit_body_used:u64,group_emit_body_packed:u64,group_emit_body_index:u64,group_emit_body_limit:u64)\n  v73:u64 = const() {\"value\":2}\n  v74:u64 = const() {\"value\":8}\n  v75:u64 = int.sub.wrap(v73,group_emit_body_index)\n  v76:u64 = int.mul.wrap(v75,v74)\n  v77:u64 = int.shr.checked(group_emit_body_packed,v76)\n  v78:u64 = int.add.wrap(group_emit_body_used,group_emit_body_index)\n  v79:usize = int.cast(v78) {\"mode\":\"wrap\"}\n  v80:u8 = int.cast(v77) {\"mode\":\"wrap\"}\n  _ = buffer.store(group_emit_body_destination,v79,v80)\n  v81:u64 = const() {\"value\":1}\n  v82:u64 = int.add.wrap(group_emit_body_index,v81)\n  jump group_emit_loop(group_emit_body_source,group_emit_body_destination,group_emit_body_padding,group_emit_body_variant,group_emit_body_length,group_emit_body_position,group_emit_body_used,group_emit_body_packed,v82,group_emit_body_limit)\nblock advance(advance_source:readbuf,advance_destination:mutbuf,advance_padding:u64,advance_variant:u64,advance_length:u64,advance_position:u64,advance_used:u64)\n  v83:u64 = const() {\"value\":4}\n  v84:u64 = const() {\"value\":3}\n  v85:u64 = int.add.wrap(advance_position,v83)\n  v86:u64 = int.add.wrap(advance_used,v84)\n  jump loop(advance_source,advance_destination,advance_padding,advance_variant,advance_length,v85,v86)\nblock group_invalid(group_invalid_source:readbuf,group_invalid_destination:mutbuf,group_invalid_padding:u64,group_invalid_variant:u64,group_invalid_length:u64,group_invalid_position:u64,group_invalid_used:u64,group_invalid_b2:u64,group_invalid_b3:u64)\n  v87:u64 = const() {\"value\":1}\n  v88:u64 = const() {\"value\":4}\n  v89:u64 = const() {\"value\":61}\n  v90:u64 = int.sub.wrap(group_invalid_length,group_invalid_position)\n  v91:bool = compare.eq(group_invalid_padding,v87)\n  v92:bool = compare.eq(v90,v88)\n  v93:bool = bool.and(v91,v92)\n  v94:bool = compare.eq(group_invalid_b3,v89)\n  v95:bool = bool.and(v93,v94)\n  branch v95 padded_tail(group_invalid_source,group_invalid_destination,group_invalid_variant,group_invalid_position,group_invalid_used,group_invalid_b2) error()\nblock padded_tail(padded_tail_source:readbuf,padded_tail_destination:mutbuf,padded_tail_variant:u64,padded_tail_position:u64,padded_tail_used:u64,padded_tail_b2:u64)\n  v96:u64 = const() {\"value\":61}\n  v97:u64 = const() {\"value\":2}\n  v98:u64 = const() {\"value\":3}\n  v99:bool = compare.eq(padded_tail_b2,v96)\n  v100:u64 = select(v99,v97,v98)\n  jump tail_read2(padded_tail_source,padded_tail_destination,padded_tail_variant,padded_tail_position,padded_tail_used,v100)\nblock tail_dispatch(tail_dispatch_source:readbuf,tail_dispatch_destination:mutbuf,tail_dispatch_padding:u64,tail_dispatch_variant:u64,tail_dispatch_length:u64,tail_dispatch_position:u64,tail_dispatch_used:u64,tail_dispatch_remainder:u64)\n  v101:u64 = const() {\"value\":0}\n  v102:bool = compare.eq(tail_dispatch_remainder,v101)\n  branch v102 finish(tail_dispatch_used) tail_mode(tail_dispatch_source,tail_dispatch_destination,tail_dispatch_padding,tail_dispatch_variant,tail_dispatch_length,tail_dispatch_position,tail_dispatch_used,tail_dispatch_remainder)\nblock tail_mode(tail_mode_source:readbuf,tail_mode_destination:mutbuf,tail_mode_padding:u64,tail_mode_variant:u64,tail_mode_length:u64,tail_mode_position:u64,tail_mode_used:u64,tail_mode_remainder:u64)\n  v103:u64 = const() {\"value\":1}\n  v104:bool = compare.eq(tail_mode_padding,v103)\n  v105:bool = compare.eq(tail_mode_remainder,v103)\n  v106:bool = bool.or(v104,v105)\n  branch v106 error() tail_read2(tail_mode_source,tail_mode_destination,tail_mode_variant,tail_mode_position,tail_mode_used,tail_mode_remainder)\nblock tail_read2(tail_read2_source:readbuf,tail_read2_destination:mutbuf,tail_read2_variant:u64,tail_read2_position:u64,tail_read2_used:u64,tail_read2_width:u64)\n  v107:u64 = const() {\"value\":1}\n  v108:usize = int.cast(tail_read2_position) {\"mode\":\"wrap\"}\n  v109:u8 = buffer.load(tail_read2_source,v108)\n  v110:u64 = int.cast(v109) {\"mode\":\"wrap\"}\n  v111:u64 = int.add.wrap(tail_read2_position,v107)\n  v112:usize = int.cast(v111) {\"mode\":\"wrap\"}\n  v113:u8 = buffer.load(tail_read2_source,v112)\n  v114:u64 = int.cast(v113) {\"mode\":\"wrap\"}\n  v115:u64 = call(v110,tail_read2_variant) {\"function\":\"base64_v1_reverse\"}\n  v116:u64 = call(v114,tail_read2_variant) {\"function\":\"base64_v1_reverse\"}\n  v117:u64 = const() {\"value\":2}\n  v118:bool = compare.eq(tail_read2_width,v117)\n  branch v118 tail2_valid(tail_read2_destination,tail_read2_used,v115,v116) tail_read3(tail_read2_source,tail_read2_destination,tail_read2_variant,tail_read2_position,tail_read2_used,v115,v116)\nblock tail_read3(tail_read3_source:readbuf,tail_read3_destination:mutbuf,tail_read3_variant:u64,tail_read3_position:u64,tail_read3_used:u64,tail_read3_a:u64,tail_read3_b:u64)\n  v119:u64 = const() {\"value\":2}\n  v120:u64 = int.add.wrap(tail_read3_position,v119)\n  v121:usize = int.cast(v120) {\"mode\":\"wrap\"}\n  v122:u8 = buffer.load(tail_read3_source,v121)\n  v123:u64 = int.cast(v122) {\"mode\":\"wrap\"}\n  v124:u64 = call(v123,tail_read3_variant) {\"function\":\"base64_v1_reverse\"}\n  jump tail3_valid(tail_read3_destination,tail_read3_used,tail_read3_a,tail_read3_b,v124)\nblock tail2_valid(tail2_valid_destination:mutbuf,tail2_valid_used:u64,tail2_valid_a:u64,tail2_valid_b:u64)\n  v125:u64 = const() {\"value\":63}\n  v126:u64 = const() {\"value\":15}\n  v127:u64 = const() {\"value\":0}\n  v128:bool = compare.le(tail2_valid_a,v125)\n  v129:bool = compare.le(tail2_valid_b,v125)\n  v130:bool = bool.and(v128,v129)\n  v131:u64 = bit.and(tail2_valid_b,v126)\n  v132:bool = compare.eq(v131,v127)\n  v133:bool = bool.and(v130,v132)\n  branch v133 tail2_store(tail2_valid_destination,tail2_valid_used,tail2_valid_a,tail2_valid_b) error()\nblock tail2_store(tail2_store_destination:mutbuf,tail2_store_used:u64,tail2_store_a:u64,tail2_store_b:u64)\n  v134:u64 = const() {\"value\":2}\n  v135:u64 = const() {\"value\":4}\n  v136:u64 = int.shl.checked(tail2_store_a,v134)\n  v137:u64 = int.shr.checked(tail2_store_b,v135)\n  v138:u64 = bit.or(v136,v137)\n  v139:usize = int.cast(tail2_store_used) {\"mode\":\"wrap\"}\n  v140:u8 = int.cast(v138) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail2_store_destination,v139,v140)\n  v141:u64 = const() {\"value\":1}\n  v142:u64 = int.add.wrap(tail2_store_used,v141)\n  ret(v142)\nblock tail3_valid(tail3_valid_destination:mutbuf,tail3_valid_used:u64,tail3_valid_a:u64,tail3_valid_b:u64,tail3_valid_c:u64)\n  v143:u64 = const() {\"value\":63}\n  v144:u64 = const() {\"value\":3}\n  v145:u64 = const() {\"value\":0}\n  v146:bool = compare.le(tail3_valid_a,v143)\n  v147:bool = compare.le(tail3_valid_b,v143)\n  v148:bool = bool.and(v146,v147)\n  v149:bool = compare.le(tail3_valid_c,v143)\n  v150:bool = bool.and(v148,v149)\n  v151:u64 = bit.and(tail3_valid_c,v144)\n  v152:bool = compare.eq(v151,v145)\n  v153:bool = bool.and(v150,v152)\n  branch v153 tail3_pack(tail3_valid_destination,tail3_valid_used,tail3_valid_a,tail3_valid_b,tail3_valid_c) error()\nblock tail3_pack(tail3_pack_destination:mutbuf,tail3_pack_used:u64,tail3_pack_a:u64,tail3_pack_b:u64,tail3_pack_c:u64)\n  v154:u64 = const() {\"value\":12}\n  v155:u64 = const() {\"value\":6}\n  v156:u64 = int.shl.checked(tail3_pack_a,v154)\n  v157:u64 = int.shl.checked(tail3_pack_b,v155)\n  v158:u64 = bit.or(v156,v157)\n  v159:u64 = bit.or(v158,tail3_pack_c)\n  jump tail3_store(tail3_pack_destination,tail3_pack_used,v159)\nblock tail3_store(tail3_store_destination:mutbuf,tail3_store_used:u64,tail3_store_packed:u64)\n  v160:u64 = const() {\"value\":10}\n  v161:u64 = const() {\"value\":2}\n  v162:u64 = int.shr.checked(tail3_store_packed,v160)\n  v163:u64 = int.shr.checked(tail3_store_packed,v161)\n  v164:usize = int.cast(tail3_store_used) {\"mode\":\"wrap\"}\n  v165:u8 = int.cast(v162) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail3_store_destination,v164,v165)\n  v166:u64 = const() {\"value\":1}\n  v167:u64 = int.add.wrap(tail3_store_used,v166)\n  v168:usize = int.cast(v167) {\"mode\":\"wrap\"}\n  v169:u8 = int.cast(v163) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail3_store_destination,v168,v169)\n  v170:u64 = int.add.wrap(tail3_store_used,v161)\n  ret(v170)\nblock finish(finish_used:u64)\n  ret(finish_used)\nblock error()\n  v171:u64 = const() {\"value\":18446744073709551615}\n  ret(v171)\nblock invalid()\n  v172:u64 = const() {\"value\":18446744073709551360}\n  ret(v172)\nend\nfn base64_v1_symbol(index:u64,variant:u64) -> (u64) effects() entry(start)\nblock start(index:u64,variant:u64)\n  v0:u64 = const() {\"value\":26}\n  v1:bool = compare.lt(index,v0)\n  branch v1 upper(index) lower_check(index,variant)\nblock upper(upper_index:u64)\n  v2:u64 = const() {\"value\":65}\n  v3:u64 = int.add.wrap(upper_index,v2)\n  ret(v3)\nblock lower_check(lower_check_index:u64,lower_check_variant:u64)\n  v4:u64 = const() {\"value\":52}\n  v5:bool = compare.lt(lower_check_index,v4)\n  branch v5 lower(lower_check_index) digit_check(lower_check_index,lower_check_variant)\nblock lower(lower_index:u64)\n  v6:u64 = const() {\"value\":71}\n  v7:u64 = int.add.wrap(lower_index,v6)\n  ret(v7)\nblock digit_check(digit_check_index:u64,digit_check_variant:u64)\n  v8:u64 = const() {\"value\":62}\n  v9:bool = compare.lt(digit_check_index,v8)\n  branch v9 digit(digit_check_index) special(digit_check_index,digit_check_variant)\nblock digit(digit_index:u64)\n  v10:u64 = const() {\"value\":4}\n  v11:u64 = int.sub.wrap(digit_index,v10)\n  ret(v11)\nblock special(special_index:u64,special_variant:u64)\n  v12:u64 = const() {\"value\":62}\n  v13:bool = compare.eq(special_index,v12)\n  branch v13 symbol62(special_variant) symbol63(special_variant)\nblock symbol62(symbol62_variant:u64)\n  v14:u64 = const() {\"value\":1}\n  v15:u64 = const() {\"value\":45}\n  v16:u64 = const() {\"value\":43}\n  v17:bool = compare.eq(symbol62_variant,v14)\n  v18:u64 = select(v17,v15,v16)\n  ret(v18)\nblock symbol63(symbol63_variant:u64)\n  v19:u64 = const() {\"value\":0}\n  v20:bool = compare.eq(symbol63_variant,v19)\n  branch v20 slash() url_or_imap(symbol63_variant)\nblock slash()\n  v21:u64 = const() {\"value\":47}\n  ret(v21)\nblock url_or_imap(url_or_imap_variant:u64)\n  v22:u64 = const() {\"value\":1}\n  v23:bool = compare.eq(url_or_imap_variant,v22)\n  branch v23 underscore() comma()\nblock underscore()\n  v24:u64 = const() {\"value\":95}\n  ret(v24)\nblock comma()\n  v25:u64 = const() {\"value\":44}\n  ret(v25)\nend\nfn base64_v1_reverse(byte:u64,variant:u64) -> (u64) effects() entry(start)\nblock start(byte:u64,variant:u64)\n  v0:u64 = const() {\"value\":65}\n  v1:u64 = const() {\"value\":90}\n  v2:bool = compare.ge(byte,v0)\n  v3:bool = compare.le(byte,v1)\n  v4:bool = bool.and(v2,v3)\n  branch v4 upper(byte) lower_check(byte,variant)\nblock upper(upper_byte:u64)\n  v5:u64 = const() {\"value\":65}\n  v6:u64 = int.sub.wrap(upper_byte,v5)\n  ret(v6)\nblock lower_check(lower_check_byte:u64,lower_check_variant:u64)\n  v7:u64 = const() {\"value\":97}\n  v8:u64 = const() {\"value\":122}\n  v9:bool = compare.ge(lower_check_byte,v7)\n  v10:bool = compare.le(lower_check_byte,v8)\n  v11:bool = bool.and(v9,v10)\n  branch v11 lower(lower_check_byte) digit_check(lower_check_byte,lower_check_variant)\nblock lower(lower_byte:u64)\n  v12:u64 = const() {\"value\":71}\n  v13:u64 = int.sub.wrap(lower_byte,v12)\n  ret(v13)\nblock digit_check(digit_check_byte:u64,digit_check_variant:u64)\n  v14:u64 = const() {\"value\":48}\n  v15:u64 = const() {\"value\":57}\n  v16:bool = compare.ge(digit_check_byte,v14)\n  v17:bool = compare.le(digit_check_byte,v15)\n  v18:bool = bool.and(v16,v17)\n  branch v18 digit(digit_check_byte) variant(digit_check_byte,digit_check_variant)\nblock digit(digit_byte:u64)\n  v19:u64 = const() {\"value\":4}\n  v20:u64 = int.add.wrap(digit_byte,v19)\n  ret(v20)\nblock variant(variant_byte:u64,variant_variant:u64)\n  v21:u64 = const() {\"value\":1}\n  v22:bool = compare.eq(variant_variant,v21)\n  branch v22 url(variant_byte) std_or_imap(variant_byte,variant_variant)\nblock url(url_byte:u64)\n  v23:u64 = const() {\"value\":45}\n  v24:bool = compare.eq(url_byte,v23)\n  branch v24 value62() url63(url_byte)\nblock url63(url63_byte:u64)\n  v25:u64 = const() {\"value\":95}\n  v26:bool = compare.eq(url63_byte,v25)\n  branch v26 value63() invalid()\nblock std_or_imap(std_or_imap_byte:u64,std_or_imap_variant:u64)\n  v27:u64 = const() {\"value\":43}\n  v28:bool = compare.eq(std_or_imap_byte,v27)\n  branch v28 value62() last_special(std_or_imap_byte,std_or_imap_variant)\nblock last_special(last_special_byte:u64,last_special_variant:u64)\n  v29:u64 = const() {\"value\":0}\n  v30:u64 = const() {\"value\":47}\n  v31:u64 = const() {\"value\":44}\n  v32:bool = compare.eq(last_special_variant,v29)\n  v33:u64 = select(v32,v30,v31)\n  v34:bool = compare.eq(last_special_byte,v33)\n  branch v34 value63() invalid()\nblock value62()\n  v35:u64 = const() {\"value\":62}\n  ret(v35)\nblock value63()\n  v36:u64 = const() {\"value\":63}\n  ret(v36)\nblock invalid()\n  v37:u64 = const() {\"value\":64}\n  ret(v37)\nend\n"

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

def canonical(value):
 return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")

def fixed_inputs():
 for pin in PINS:
  raw=(ROOT/pin["local_path"]).read_bytes()
  require(bytes_identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Fixed source changed: "+pin["local_path"])
 donor=(ROOT/"tests/fixtures/linux_base64_v1/typed-author-parent.py.txt").read_text()
 def functions(text):
  lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
 old,new=functions(donor),functions(Path(__file__).read_text())
 for name in ("operands","parameters","verify_view_origins","parse_structure"):
  require(old[name]==new[name],"Unchanged typed parser differs: "+name)
 return PINS

def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw

def original_region(signature):
 raw=(ROOT/"tests/linux_reference/base64_v1_locked/lib/base64.c").read_bytes()
 needle=signature.encode("ascii");start=raw.find(needle)
 require(start>=0 and raw.find(needle,start+1)<0,"Original function signature must be unique")
 brace=raw.find(b"{",start);require(brace>=0,"Original function body missing")
 depth=0;end=None
 for position in range(brace,len(raw)):
  if raw[position]==123:depth+=1
  elif raw[position]==125:
   depth-=1
   if depth==0:end=position+1;break
 require(end is not None and raw[end:end+1]==b"\n","Original function boundary differs")
 end+=1
 return dict(upstream_path="lib/base64.c",signature=signature,byte_offset=start,**bytes_identity(raw[start:end]))

def source_lock():
 fixed_inputs()
 raw=(ROOT/"tests/linux_reference/base64_v1_locked/lib/base64.c").read_bytes()
 start=raw.index(b"static const char base64_tables")
 end=raw.index(b"/**",start)
 table_region=dict(upstream_path="lib/base64.c",byte_offset=start,**bytes_identity(raw[start:end]))
 alphabets=re.findall(rb'\[BASE64_(STD|URLSAFE|IMAP)\] = "([^"]+)"',raw)
 require(alphabets==[(b"STD",b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
                     (b"URLSAFE",b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),
                     (b"IMAP",b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,")],"Complete original alphabets differ")
 return dict(schema="heptakernel.linux-base64-source-lock.v1",repository="gregkh/linux",
  commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  files=[p for p in PINS if p["repository"]=="gregkh/linux"],
  donors=[p for p in PINS if p["repository"]!="gregkh/linux"],
  exact_function_regions=[original_region("int base64_encode("),original_region("int base64_decode(")],
  complete_forward_reverse_table_macro_region=table_region,
  variant_order=["BASE64_STD","BASE64_URLSAFE","BASE64_IMAP"],
  forward_alphabets=[value.decode("ascii") for _,value in alphabets],
  reverse_map_domain=256,reverse_invalid_value=-1,
  original_C_text_modified=False,compiled_originals=[],compiled_regions=[],
  original_KUnit_executed=False,original_KUnit_RNG_or_benchmark_executed=False,
  qualification_stage="source_only",compiler_calls=0,native_calls=0,original_C_calls=0,
  parser_derivation="operands, parameters, verify_view_origins and parse_structure are byte-identical to the retained published IPv4 author.",
  reference_semantics=dict(url="https://gcc.gnu.org/onlinedocs/gcc/Integers-implementation.html",
   section="4.5 Integers; signed bitwise operations and signed-left-shift C extension",
   retrieved_complete_HTML_bytes=5679,
   retrieved_complete_HTML_sha256="b7c6d4d8720e3db4a0508aee4241cc1d7950b252bae18f0682dfd2e9c07d5561",
   planned_profile="GNU C, LP64, 32-bit int, 8-bit s8/u8; GCC representation-based bitwise and signed-left-shift extension.",
   ISO_C_negative_left_shift_guarantee=False,
   fwrapv_alone_is_not_a_signed_shift_justification=True,
   actual_C_compiler_and_object_qualification_pending=True))

def contract(raw):
 info=validate(raw);require(info["variant"]=="correct","ABI binds only the complete correct template")
 counts={key:sum(row[key] for row in info["functions"]) for key in ("blocks","assignment_operations","terminators","instructions","loads","stores")}
 counts["functions"]=len(info["functions"])
 return dict(schema="heptakernel.native-linux-base64-abi.v1",profile="hepta.hia.program.disjoint.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  exports={name:dict(parameters=[6,7,1,1],effects=14) for name in EXPORTS},
  register_words={name:6 for name in EXPORTS},result_type="u64",
  arguments=["source:readbuf","destination:mutbuf","padding:u64","variant:u64"],
  source_length_domain=[0,MAX_SOURCE],destination_length_domain=[0,MAX_DESTINATION],
  padding_domain=[0,1],variant_domain=[0,1,2],
  scalar_encoding="Both complete u64 words are checked without narrowing; padding and variant have strict domains.",
  variants={"0":"STD (+/)","1":"URLSAFE (-_)","2":"IMAP (+,)"},
  returns={"success":"Exact number of destination bytes written, between 0 and INT32_MAX.",
           "original_decode_error_u64":DECODE_ERROR,"adapter_metadata_or_capacity_refusal_u64":HIA_BAD_SHAPE},
  required_capacity={
   "encode":"q=n//3; r=n%3; 4*q + (0 if r==0 else (4 if padding==1 else r+1)). Refuse if this exceeds INT32_MAX.",
   "decode":"q=n//4; r=n%4; 3*q + (r-1 if padding==0 and r>=2 else 0).",
   "semantics":"These content-independent sufficient bounds are checked before any data access. A padded final quartet may write only 1 or 2 bytes while still requiring capacity 3.",
   "largest_encodable_source_padded":1610612733,"largest_encodable_source_unpadded":1610612735},
  admission_order=["Validate complete source and destination extents before any byte access.",
                   "Validate full padding and variant u64 words.",
                   "Compute the content-independent capacity using u64 arithmetic; enforce encode return-domain bound.",
                   "Refuse insufficient destination capacity before all loads and stores.",
                   "Run exact source-length conversion; neither operation requires or appends a NUL."],
  output_effects={"adapter_refusal":"No byte loads or stores; both complete roots unchanged.",
   "encode_success":"Write exactly the returned prefix; preserve complete destination suffix.",
   "decode_success":"Write exactly the returned prefix; preserve complete destination suffix.",
   "decode_error":"Return u64(-1), retaining each already-emitted valid full quartet's 3 bytes. No stores for the failing tail or quartet; remaining destination bytes retain their initial values.",
   "source":"Read only, including embedded NUL bytes as ordinary input data."},
  caller_preconditions=["All admitted extents are physically resident; source is stable and destination exclusive.",
                        "The source and destination roots are physically disjoint.",
                        "No concurrent observers, MMIO, fault recovery or volatile per-access compatibility is claimed."],
  original_domain_scope="Nonnegative original int source lengths and representable original int encoded returns. Negative original lengths and oversized encoded returns are excluded by this explicit adapter.",
  C_reference_profile="GCC's documented two's-complement/bitwise/signed-left-shift extension is required for original invalid s8 sentinel shifts. This is not an ISO C guarantee or a consequence of -fwrapv alone.",
  source_bounds={"maximum_call_depth":2,"recursive_calls":0,
   "instruction_bound":"300*n + 1000 source-interpreter instructions, including internal calls; n is the admitted source length.",
   "full_INT32_domain_instruction_bound":644245095100,
   "encoder_source_loads":"Exactly n on success; zero on admission refusal.",
   "decoder_source_loads":"At most n+3, including reread of a final padded tail; zero on admission refusal.",
   "destination_store_offset":"A monotone prefix strictly below the checked required capacity.",
   "termination":"Full encode groups advance source position by 3; full decode groups by 4. Symbol loops have at most 4 or 3 iterations. All remaining paths are finite tails.",
   "fixture_budget":"Actual source campaigns use allocated small/long fixtures and separate no-access invalid metadata; no maximum-domain allocation or execution is implied."},
  qualification_variants=list(VARIANTS[1:]),source_stage="source_only",compiler_calls=0,native_calls=0,
  original_C_calls=0,subject_library_loads=0,guest_calls=0,machine_stack_measured=False,
  unchanged_native_stack_budget=65536,default_runtime_adopted=False,full_linux_acceptance="HOLD")

def structural_controls():
 rows=[]
 candidates=[
  ("profile",CORRECT.replace("selfhost_elf","wrong_profile",1),False),
  ("first-shape-guard-bypass",CORRECT.replace("  branch v6 invalid() flags(source,destination,padding,variant,v7,v8)","  jump flags(source,destination,padding,variant,v7,v8)",1),False),
  ("smaller-int-domain",CORRECT.replace('{"value":2147483647}','{"value":2147483646}',1),False),
  ("wrong-padding-constant",replace_function(CORRECT,EXPORTS[0],'  v9:u64 = const() {"value":1}','  v9:u64 = const() {"value":2}'),False),
  ("two-single-point-variants",replace_function(template("urlsafe-slash").decode(),CHANGES["ignore-tail-pad-bits"]["function"],CHANGES["ignore-tail-pad-bits"]["before"],CHANGES["ignore-tail-pad-bits"]["after"]),False),
  ("undefined-first-operand",CORRECT.replace("buffer.len(source)","buffer.len(missing)",1),True),
  ("wrong-view-length-type",CORRECT.replace("v0:usize = buffer.len(source)","v0:u64 = buffer.len(source)",1),True),
  ("duplicate-SSA-definition",CORRECT.replace("v1:usize = buffer.len(destination)","v0:usize = buffer.len(destination)",1),True),
  ("missing-read-effect",CORRECT.replace("effects(read,write,trap)","effects(write,trap)",1),True),
  ("missing-trap-effect",CORRECT.replace("effects(read,write,trap)","effects(read,write)",1),True),
  ("readonly-byte-store",CORRECT.replace("buffer.store(emit_body_destination,","buffer.store(emit_body_source,",1),True),
  ("external-call",CORRECT.replace('"function":"base64_v1_symbol"','"function":"unknown_external"',1),True),
  ("unsupported-operation",CORRECT.replace("int.mul.wrap","int.divide.untyped",1),True),
  ("out-of-width-constant",CORRECT.replace('{"value":2863311531}','{"value":18446744073709551616}',1),True),
  ("duplicate-constant-attribute",CORRECT.replace('{"value":2863311531}','{"value":2863311531,"value":0}',1),True),
  ("missing-final-linefeed",CORRECT[:-1],True),
 ]
 for label,text,typed in candidates:
  raw=text.encode("ascii");require(raw!=template(),"Negative control did not change source: "+label)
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
 return dict(schema="heptakernel.linux-base64-author-check.v1",status="PASS_SOURCE_ONLY",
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
