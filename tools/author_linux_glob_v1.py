#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic bounded Linux glob_match source and typed source checks."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_glob_v1.hepta"
ABI=ROOT/"compatibility/native-linux-glob-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-glob-v1-linux-source-lock.json"
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
HIA_BAD_SHAPE=(-256)&MASK64
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
EXPORTS=["native_linux_glob_match_v1"]
EXPORT=EXPORTS[0]
SIGNATURES={EXPORT:["readbuf","readbuf"],"glob_v1_read":["readbuf","u64"],
            "glob_v1_class":["readbuf","u64","u64"]}
EFFECTS={name:["read","trap"] for name in SIGNATURES}
PINS=json.loads(r'''[{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"lib/glob.c","local_path":"tests/linux_reference/glob_v1_locked/lib/glob.c","role":"complete fixed original","bytes":4636,"sha256":"cc6839be18d762ce5f23fc30c67a3a441d25ac9cc5618fe6c3c95f548de9f1ff","git_blob":"c80d9dd736b4f928cc6a6646a616eb7d4844673e"},{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"include/linux/glob.h","local_path":"tests/linux_reference/glob_v1_locked/include/linux/glob.h","role":"complete fixed original","bytes":330,"sha256":"9b00eeea75caa1fed7b687b6d3383d473bebd361e9e899b869520629e1e7ff9c","git_blob":"91595e750936e515ba0d829c53b31f89cd2fb943"},{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"lib/tests/glob_kunit.c","local_path":"tests/linux_reference/glob_v1_locked/lib/tests/glob_kunit.c","role":"original KUnit data, not executed","bytes":5044,"sha256":"e2b90056f2429fd41e7d5ef60171970f6e11091c4948a2f8f4446035c5ba9c04","git_blob":"362b1eda8e5bc49781a20d1dc7d2d65bf2b68248"},{"repository":"gregkh/linux","commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","upstream_path":"drivers/ata/libata-core.c","local_path":"tests/linux_reference/glob_v1_locked/drivers/ata/libata-core.c","role":"read-only real consumer evidence, not implemented or executed","bytes":185473,"sha256":"e2c66a39cee20c89824d29e447c119794a79cf0aeac95b2430f4645845bf95c0","git_blob":"f218773f187fc4fc9b8c04bd3e8a49a720d7881e"},{"repository":"TrillionniumFoundation/HeptaKernel","commit":"04670543f1cf2ab7b5317030ea6f7d5e587c75d8","upstream_path":"tools/author_linux_in_aton_v1.py","role":"typed-author","bytes":32382,"sha256":"9405104346eb42b7abd9beb02ad5ff0a6bfd7e8aa4785bf77f523bf958168c13","git_blob":"3833e6da93deb6b1e7421ef4613681aa23e67640","local_path":"tests/fixtures/linux_glob_v1/typed-author-parent.py.txt"},{"repository":"TrillionniumFoundation/HeptaKernel","commit":"04670543f1cf2ab7b5317030ea6f7d5e587c75d8","upstream_path":"tests/linux_in_aton_v1_source_eval.py","role":"source-interpreter","bytes":10428,"sha256":"fc2be2687e9485ee5b03aac1ba48aad6d4f14f282d9e3c1f7dc1147e3228bc0a","git_blob":"8565050d29a2ef5b5cae2ae1ab330afc7d9df46d","local_path":"tests/fixtures/linux_glob_v1/source-interpreter-parent.py.txt"},{"repository":"TrillionniumFoundation/Hepta","commit":"f33d8da316de8fdf27b504371f1a5310997ff548","upstream_path":"tools/hia_selfhost_effects.py","local_path":"tests/fixtures/linux_glob_v1/operation-effects-parent.py.txt","role":"inert fixed operation-effect contract, parsed as AST literals only","bytes":13948,"sha256":"7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf","git_blob":"63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"}]''')
CHANGES={
 "question-matches-nul":{"function":EXPORT,"before":'  v19:u64 = const() {"value":0}',"after":'  v19:u64 = const() {"value":1}'},
 "class-caret-negation":{"function":"glob_v1_class","before":'  v6:u64 = const() {"value":33}',"after":'  v6:u64 = const() {"value":94}'},
 "star-skip-byte":{"function":EXPORT,"before":'  v56:u64 = const() {"value":1}',"after":'  v56:u64 = const() {"value":2}'}}
VARIANTS=("correct",*CHANGES)
CORRECT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_glob_match_v1)\nfn native_linux_glob_match_v1(pattern:readbuf,string:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(pattern:readbuf,string:readbuf)\n  v0:usize = buffer.len(pattern)\n  v1:usize = buffer.len(string)\n  v2:usize = const() {\"value\":9223372036854775807}\n  v3:bool = compare.gt(v0,v2)\n  v4:bool = compare.gt(v1,v2)\n  v5:bool = bool.or(v3,v4)\n  branch v5 invalid() initialize(pattern,string)\nblock initialize(initialize_pattern:readbuf,initialize_string:readbuf)\n  v6:u64 = const() {\"value\":0}\n  v7:u64 = const() {\"value\":18446744073709551615}\n  jump loop(initialize_pattern,initialize_string,v6,v6,v7,v6)\nblock loop(loop_pattern:readbuf,loop_string:readbuf,loop_p:u64,loop_s:u64,loop_back_p:u64,loop_back_s:u64)\n  v8:u64 = call(loop_string,loop_s) {\"function\":\"glob_v1_read\"}\n  v9:u64 = const() {\"value\":18446744073709551360}\n  v10:bool = compare.eq(v8,v9)\n  branch v10 invalid() pattern_byte(loop_pattern,loop_string,loop_p,loop_s,loop_back_p,loop_back_s,v8)\nblock pattern_byte(pattern_byte_pattern:readbuf,pattern_byte_string:readbuf,pattern_byte_p:u64,pattern_byte_s:u64,pattern_byte_back_p:u64,pattern_byte_back_s:u64,pattern_byte_c:u64)\n  v11:u64 = call(pattern_byte_pattern,pattern_byte_p) {\"function\":\"glob_v1_read\"}\n  v12:u64 = const() {\"value\":18446744073709551360}\n  v13:bool = compare.eq(v11,v12)\n  branch v13 invalid() advance(pattern_byte_pattern,pattern_byte_string,pattern_byte_p,pattern_byte_s,pattern_byte_back_p,pattern_byte_back_s,pattern_byte_c,v11)\nblock advance(advance_pattern:readbuf,advance_string:readbuf,advance_p:u64,advance_s:u64,advance_back_p:u64,advance_back_s:u64,advance_c:u64,advance_d:u64)\n  v14:u64 = const() {\"value\":1}\n  v15:u64 = int.add.wrap(advance_p,v14)\n  v16:u64 = int.add.wrap(advance_s,v14)\n  v17:u64 = const() {\"value\":63}\n  v18:bool = compare.eq(advance_d,v17)\n  branch v18 question(advance_pattern,advance_string,v15,v16,advance_back_p,advance_back_s,advance_c) dispatch_star(advance_pattern,advance_string,v15,v16,advance_back_p,advance_back_s,advance_c,advance_d)\nblock question(question_pattern:readbuf,question_string:readbuf,question_p:u64,question_s:u64,question_back_p:u64,question_back_s:u64,question_c:u64)\n  v19:u64 = const() {\"value\":0}\n  v20:bool = compare.eq(question_c,v19)\n  branch v20 no() loop(question_pattern,question_string,question_p,question_s,question_back_p,question_back_s)\nblock dispatch_star(dispatch_star_pattern:readbuf,dispatch_star_string:readbuf,dispatch_star_p:u64,dispatch_star_s:u64,dispatch_star_back_p:u64,dispatch_star_back_s:u64,dispatch_star_c:u64,dispatch_star_d:u64)\n  v21:u64 = const() {\"value\":42}\n  v22:bool = compare.eq(dispatch_star_d,v21)\n  branch v22 star(dispatch_star_pattern,dispatch_star_string,dispatch_star_p,dispatch_star_s) dispatch_class(dispatch_star_pattern,dispatch_star_string,dispatch_star_p,dispatch_star_s,dispatch_star_back_p,dispatch_star_back_s,dispatch_star_c,dispatch_star_d)\nblock star(star_pattern:readbuf,star_string:readbuf,star_p:u64,star_s:u64)\n  v23:u64 = call(star_pattern,star_p) {\"function\":\"glob_v1_read\"}\n  v24:u64 = const() {\"value\":18446744073709551360}\n  v25:bool = compare.eq(v23,v24)\n  branch v25 invalid() star_tail(star_pattern,star_string,star_p,star_s,v23)\nblock star_tail(star_tail_pattern:readbuf,star_tail_string:readbuf,star_tail_p:u64,star_tail_s:u64,star_tail_byte:u64)\n  v26:u64 = const() {\"value\":0}\n  v27:bool = compare.eq(star_tail_byte,v26)\n  branch v27 yes() star_remember(star_tail_pattern,star_tail_string,star_tail_p,star_tail_s)\nblock star_remember(star_remember_pattern:readbuf,star_remember_string:readbuf,star_remember_p:u64,star_remember_s:u64)\n  v28:u64 = const() {\"value\":1}\n  v29:u64 = int.sub.wrap(star_remember_s,v28)\n  jump loop(star_remember_pattern,star_remember_string,star_remember_p,v29,star_remember_p,v29)\nblock dispatch_class(dispatch_class_pattern:readbuf,dispatch_class_string:readbuf,dispatch_class_p:u64,dispatch_class_s:u64,dispatch_class_back_p:u64,dispatch_class_back_s:u64,dispatch_class_c:u64,dispatch_class_d:u64)\n  v30:u64 = const() {\"value\":91}\n  v31:bool = compare.eq(dispatch_class_d,v30)\n  branch v31 class_start(dispatch_class_pattern,dispatch_class_string,dispatch_class_p,dispatch_class_s,dispatch_class_back_p,dispatch_class_back_s,dispatch_class_c) dispatch_escape(dispatch_class_pattern,dispatch_class_string,dispatch_class_p,dispatch_class_s,dispatch_class_back_p,dispatch_class_back_s,dispatch_class_c,dispatch_class_d)\nblock class_start(class_start_pattern:readbuf,class_start_string:readbuf,class_start_p:u64,class_start_s:u64,class_start_back_p:u64,class_start_back_s:u64,class_start_c:u64)\n  v32:u64 = const() {\"value\":0}\n  v33:bool = compare.eq(class_start_c,v32)\n  branch v33 no() class_parse(class_start_pattern,class_start_string,class_start_p,class_start_s,class_start_back_p,class_start_back_s,class_start_c)\nblock class_parse(class_parse_pattern:readbuf,class_parse_string:readbuf,class_parse_p:u64,class_parse_s:u64,class_parse_back_p:u64,class_parse_back_s:u64,class_parse_c:u64)\n  v34:u64 = call(class_parse_pattern,class_parse_p,class_parse_c) {\"function\":\"glob_v1_class\"}\n  v35:u64 = const() {\"value\":18446744073709551360}\n  v36:bool = compare.eq(v34,v35)\n  branch v36 invalid() class_kind(class_parse_pattern,class_parse_string,class_parse_p,class_parse_s,class_parse_back_p,class_parse_back_s,class_parse_c,v34)\nblock class_kind(class_kind_pattern:readbuf,class_kind_string:readbuf,class_kind_p:u64,class_kind_s:u64,class_kind_back_p:u64,class_kind_back_s:u64,class_kind_c:u64,class_kind_result:u64)\n  v37:u64 = const() {\"value\":18446744073709551613}\n  v38:bool = compare.eq(class_kind_result,v37)\n  branch v38 class_literal(class_kind_pattern,class_kind_string,class_kind_p,class_kind_s,class_kind_back_p,class_kind_back_s,class_kind_c) class_result(class_kind_pattern,class_kind_string,class_kind_s,class_kind_back_p,class_kind_back_s,class_kind_c,class_kind_result)\nblock class_literal(class_literal_pattern:readbuf,class_literal_string:readbuf,class_literal_p:u64,class_literal_s:u64,class_literal_back_p:u64,class_literal_back_s:u64,class_literal_c:u64)\n  v39:u64 = const() {\"value\":91}\n  jump literal(class_literal_pattern,class_literal_string,class_literal_p,class_literal_s,class_literal_back_p,class_literal_back_s,class_literal_c,v39)\nblock class_result(class_result_pattern:readbuf,class_result_string:readbuf,class_result_s:u64,class_result_back_p:u64,class_result_back_s:u64,class_result_c:u64,class_result_value:u64)\n  v40:u64 = const() {\"value\":18446744073709551614}\n  v41:bool = compare.eq(class_result_value,v40)\n  branch v41 backtrack(class_result_pattern,class_result_string,class_result_back_p,class_result_back_s,class_result_c) loop(class_result_pattern,class_result_string,class_result_value,class_result_s,class_result_back_p,class_result_back_s)\nblock dispatch_escape(dispatch_escape_pattern:readbuf,dispatch_escape_string:readbuf,dispatch_escape_p:u64,dispatch_escape_s:u64,dispatch_escape_back_p:u64,dispatch_escape_back_s:u64,dispatch_escape_c:u64,dispatch_escape_d:u64)\n  v42:u64 = const() {\"value\":92}\n  v43:bool = compare.eq(dispatch_escape_d,v42)\n  branch v43 escape(dispatch_escape_pattern,dispatch_escape_string,dispatch_escape_p,dispatch_escape_s,dispatch_escape_back_p,dispatch_escape_back_s,dispatch_escape_c) literal(dispatch_escape_pattern,dispatch_escape_string,dispatch_escape_p,dispatch_escape_s,dispatch_escape_back_p,dispatch_escape_back_s,dispatch_escape_c,dispatch_escape_d)\nblock escape(escape_pattern:readbuf,escape_string:readbuf,escape_p:u64,escape_s:u64,escape_back_p:u64,escape_back_s:u64,escape_c:u64)\n  v44:u64 = call(escape_pattern,escape_p) {\"function\":\"glob_v1_read\"}\n  v45:u64 = const() {\"value\":18446744073709551360}\n  v46:bool = compare.eq(v44,v45)\n  branch v46 invalid() escaped(escape_pattern,escape_string,escape_p,escape_s,escape_back_p,escape_back_s,escape_c,v44)\nblock escaped(escaped_pattern:readbuf,escaped_string:readbuf,escaped_p:u64,escaped_s:u64,escaped_back_p:u64,escaped_back_s:u64,escaped_c:u64,escaped_d:u64)\n  v47:u64 = const() {\"value\":1}\n  v48:u64 = int.add.wrap(escaped_p,v47)\n  jump literal(escaped_pattern,escaped_string,v48,escaped_s,escaped_back_p,escaped_back_s,escaped_c,escaped_d)\nblock literal(literal_pattern:readbuf,literal_string:readbuf,literal_p:u64,literal_s:u64,literal_back_p:u64,literal_back_s:u64,literal_c:u64,literal_d:u64)\n  v49:bool = compare.eq(literal_c,literal_d)\n  branch v49 equal(literal_pattern,literal_string,literal_p,literal_s,literal_back_p,literal_back_s,literal_d) backtrack(literal_pattern,literal_string,literal_back_p,literal_back_s,literal_c)\nblock equal(equal_pattern:readbuf,equal_string:readbuf,equal_p:u64,equal_s:u64,equal_back_p:u64,equal_back_s:u64,equal_d:u64)\n  v50:u64 = const() {\"value\":0}\n  v51:bool = compare.eq(equal_d,v50)\n  branch v51 yes() loop(equal_pattern,equal_string,equal_p,equal_s,equal_back_p,equal_back_s)\nblock backtrack(backtrack_pattern:readbuf,backtrack_string:readbuf,backtrack_p:u64,backtrack_s:u64,backtrack_c:u64)\n  v52:u64 = const() {\"value\":0}\n  v53:bool = compare.eq(backtrack_c,v52)\n  branch v53 no() backtrack_saved(backtrack_pattern,backtrack_string,backtrack_p,backtrack_s)\nblock backtrack_saved(backtrack_saved_pattern:readbuf,backtrack_saved_string:readbuf,backtrack_saved_p:u64,backtrack_saved_s:u64)\n  v54:u64 = const() {\"value\":18446744073709551615}\n  v55:bool = compare.eq(backtrack_saved_p,v54)\n  branch v55 no() retry(backtrack_saved_pattern,backtrack_saved_string,backtrack_saved_p,backtrack_saved_s)\nblock retry(retry_pattern:readbuf,retry_string:readbuf,retry_p:u64,retry_s:u64)\n  v56:u64 = const() {\"value\":1}\n  v57:u64 = int.add.wrap(retry_s,v56)\n  jump loop(retry_pattern,retry_string,retry_p,v57,retry_p,v57)\nblock yes()\n  v58:u64 = const() {\"value\":1}\n  ret(v58)\nblock no()\n  v59:u64 = const() {\"value\":0}\n  ret(v59)\nblock invalid()\n  v60:u64 = const() {\"value\":18446744073709551360}\n  ret(v60)\nend\nfn glob_v1_read(root:readbuf,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(root:readbuf,index:u64)\n  v0:usize = buffer.len(root)\n  v1:u64 = int.cast(v0) {\"mode\":\"wrap\"}\n  v2:bool = compare.lt(index,v1)\n  branch v2 load(root,index) invalid()\nblock load(load_root:readbuf,load_index:u64)\n  v3:usize = int.cast(load_index) {\"mode\":\"wrap\"}\n  v4:u8 = buffer.load(load_root,v3)\n  v5:u64 = int.cast(v4) {\"mode\":\"wrap\"}\n  ret(v5)\nblock invalid()\n  v6:u64 = const() {\"value\":18446744073709551360}\n  ret(v6)\nend\nfn glob_v1_class(pattern:readbuf,offset:u64,character:u64) -> (u64) effects(read,trap) entry(start)\nblock start(pattern:readbuf,offset:u64,character:u64)\n  v0:usize = buffer.len(pattern)\n  v1:u64 = int.cast(v0) {\"mode\":\"wrap\"}\n  v2:bool = compare.lt(offset,v1)\n  branch v2 complement(pattern,offset,character) invalid()\nblock complement(complement_pattern:readbuf,complement_start:u64,complement_character:u64)\n  v3:usize = int.cast(complement_start) {\"mode\":\"wrap\"}\n  v4:u8 = buffer.load(complement_pattern,v3)\n  v5:u64 = int.cast(v4) {\"mode\":\"wrap\"}\n  v6:u64 = const() {\"value\":33}\n  v7:bool = compare.eq(v5,v6)\n  v8:u64 = const() {\"value\":0}\n  v9:u64 = const() {\"value\":1}\n  v10:u64 = select(v7,v9,v8)\n  v11:u64 = int.add.wrap(complement_start,v10)\n  jump first_bounds(complement_pattern,v11,complement_character,v10)\nblock first_bounds(first_bounds_pattern:readbuf,first_bounds_position:u64,first_bounds_character:u64,first_bounds_inverted:u64)\n  v12:usize = buffer.len(first_bounds_pattern)\n  v13:u64 = int.cast(v12) {\"mode\":\"wrap\"}\n  v14:bool = compare.lt(first_bounds_position,v13)\n  branch v14 first_load(first_bounds_pattern,first_bounds_position,first_bounds_character,first_bounds_inverted) invalid()\nblock first_load(first_load_pattern:readbuf,first_load_position:u64,first_load_character:u64,first_load_inverted:u64)\n  v15:usize = int.cast(first_load_position) {\"mode\":\"wrap\"}\n  v16:u8 = buffer.load(first_load_pattern,v15)\n  v17:u64 = int.cast(v16) {\"mode\":\"wrap\"}\n  v18:u64 = const() {\"value\":1}\n  v19:u64 = int.add.wrap(first_load_position,v18)\n  v20:u64 = const() {\"value\":0}\n  jump member(first_load_pattern,v19,first_load_character,first_load_inverted,v20,v17)\nblock member(member_pattern:readbuf,member_position:u64,member_character:u64,member_inverted:u64,member_match:u64,member_a:u64)\n  v21:u64 = const() {\"value\":0}\n  v22:bool = compare.eq(member_a,v21)\n  branch v22 malformed() peek_bounds(member_pattern,member_position,member_character,member_inverted,member_match,member_a)\nblock peek_bounds(peek_bounds_pattern:readbuf,peek_bounds_position:u64,peek_bounds_character:u64,peek_bounds_inverted:u64,peek_bounds_match:u64,peek_bounds_a:u64)\n  v23:usize = buffer.len(peek_bounds_pattern)\n  v24:u64 = int.cast(v23) {\"mode\":\"wrap\"}\n  v25:bool = compare.lt(peek_bounds_position,v24)\n  branch v25 peek_load(peek_bounds_pattern,peek_bounds_position,peek_bounds_character,peek_bounds_inverted,peek_bounds_match,peek_bounds_a) invalid()\nblock peek_load(peek_load_pattern:readbuf,peek_load_position:u64,peek_load_character:u64,peek_load_inverted:u64,peek_load_match:u64,peek_load_a:u64)\n  v26:usize = int.cast(peek_load_position) {\"mode\":\"wrap\"}\n  v27:u8 = buffer.load(peek_load_pattern,v26)\n  v28:u64 = int.cast(v27) {\"mode\":\"wrap\"}\n  v29:u64 = const() {\"value\":45}\n  v30:bool = compare.eq(v28,v29)\n  branch v30 range_bounds(peek_load_pattern,peek_load_position,peek_load_character,peek_load_inverted,peek_load_match,peek_load_a) record(peek_load_pattern,peek_load_position,peek_load_character,peek_load_inverted,peek_load_match,peek_load_a,peek_load_a)\nblock range_bounds(range_bounds_pattern:readbuf,range_bounds_position:u64,range_bounds_character:u64,range_bounds_inverted:u64,range_bounds_match:u64,range_bounds_a:u64)\n  v31:u64 = const() {\"value\":1}\n  v32:u64 = int.add.wrap(range_bounds_position,v31)\n  v33:usize = buffer.len(range_bounds_pattern)\n  v34:u64 = int.cast(v33) {\"mode\":\"wrap\"}\n  v35:bool = compare.lt(v32,v34)\n  branch v35 range_peek(range_bounds_pattern,range_bounds_position,range_bounds_character,range_bounds_inverted,range_bounds_match,range_bounds_a,v32) invalid()\nblock range_peek(range_peek_pattern:readbuf,range_peek_position:u64,range_peek_character:u64,range_peek_inverted:u64,range_peek_match:u64,range_peek_a:u64,range_peek_index:u64)\n  v36:usize = int.cast(range_peek_index) {\"mode\":\"wrap\"}\n  v37:u8 = buffer.load(range_peek_pattern,v36)\n  v38:u64 = int.cast(v37) {\"mode\":\"wrap\"}\n  v39:u64 = const() {\"value\":93}\n  v40:bool = compare.eq(v38,v39)\n  branch v40 record(range_peek_pattern,range_peek_position,range_peek_character,range_peek_inverted,range_peek_match,range_peek_a,range_peek_a) range_load(range_peek_pattern,range_peek_position,range_peek_character,range_peek_inverted,range_peek_match,range_peek_a,range_peek_index)\nblock range_load(range_load_pattern:readbuf,range_load_position:u64,range_load_character:u64,range_load_inverted:u64,range_load_match:u64,range_load_a:u64,range_load_index:u64)\n  v41:usize = int.cast(range_load_index) {\"mode\":\"wrap\"}\n  v42:u8 = buffer.load(range_load_pattern,v41)\n  v43:u64 = int.cast(v42) {\"mode\":\"wrap\"}\n  v44:u64 = const() {\"value\":0}\n  v45:bool = compare.eq(v43,v44)\n  branch v45 malformed() range_consume(range_load_pattern,range_load_position,range_load_character,range_load_inverted,range_load_match,range_load_a,v43)\nblock range_consume(range_consume_pattern:readbuf,range_consume_position:u64,range_consume_character:u64,range_consume_inverted:u64,range_consume_match:u64,range_consume_a:u64,range_consume_b:u64)\n  v46:u64 = const() {\"value\":2}\n  v47:u64 = int.add.wrap(range_consume_position,v46)\n  jump record(range_consume_pattern,v47,range_consume_character,range_consume_inverted,range_consume_match,range_consume_a,range_consume_b)\nblock record(record_pattern:readbuf,record_position:u64,record_character:u64,record_inverted:u64,record_match:u64,record_a:u64,record_b:u64)\n  v48:bool = compare.le(record_a,record_character)\n  v49:bool = compare.le(record_character,record_b)\n  v50:bool = bool.and(v48,v49)\n  v51:u64 = const() {\"value\":1}\n  v52:u64 = select(v50,v51,record_match)\n  jump next_bounds(record_pattern,record_position,record_character,record_inverted,v52)\nblock next_bounds(next_bounds_pattern:readbuf,next_bounds_position:u64,next_bounds_character:u64,next_bounds_inverted:u64,next_bounds_match:u64)\n  v53:usize = buffer.len(next_bounds_pattern)\n  v54:u64 = int.cast(v53) {\"mode\":\"wrap\"}\n  v55:bool = compare.lt(next_bounds_position,v54)\n  branch v55 next_load(next_bounds_pattern,next_bounds_position,next_bounds_character,next_bounds_inverted,next_bounds_match) invalid()\nblock next_load(next_load_pattern:readbuf,next_load_position:u64,next_load_character:u64,next_load_inverted:u64,next_load_match:u64)\n  v56:usize = int.cast(next_load_position) {\"mode\":\"wrap\"}\n  v57:u8 = buffer.load(next_load_pattern,v56)\n  v58:u64 = int.cast(v57) {\"mode\":\"wrap\"}\n  v59:u64 = const() {\"value\":1}\n  v60:u64 = int.add.wrap(next_load_position,v59)\n  v61:u64 = const() {\"value\":93}\n  v62:bool = compare.eq(v58,v61)\n  branch v62 finish(v60,next_load_inverted,next_load_match) member(next_load_pattern,v60,next_load_character,next_load_inverted,next_load_match,v58)\nblock finish(finish_position:u64,finish_inverted:u64,finish_match:u64)\n  v63:bool = compare.eq(finish_match,finish_inverted)\n  branch v63 mismatch() accepted(finish_position)\nblock accepted(accepted_position:u64)\n  ret(accepted_position)\nblock malformed()\n  v64:u64 = const() {\"value\":18446744073709551613}\n  ret(v64)\nblock mismatch()\n  v65:u64 = const() {\"value\":18446744073709551614}\n  ret(v65)\nblock invalid()\n  v66:u64 = const() {\"value\":18446744073709551360}\n  ret(v66)\nend\n"

def require(condition,message):
 if not condition:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def bytes_identity(raw):return dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate JSON key");result[key]=value
 return result
def replace_function(text,name,before,after):
 begin=text.index("fn "+name+"(");end=text.index("\nend\n",begin)+5
 part=text[begin:end];require(part.count(before)==1,"Variant site is not unique")
 return text[:begin]+part.replace(before,after)+text[end:]
def template(variant="correct"):
 require(variant in VARIANTS,"Unknown source variant")
 if variant=="correct":return CORRECT.encode("ascii")
 row=CHANGES[variant]
 return replace_function(CORRECT,row["function"],row["before"],row["after"]).encode("ascii")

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



def operation_effect_literals():
 path=ROOT/"tests/fixtures/linux_glob_v1/operation-effects-parent.py.txt"
 pin=next(row for row in PINS if row["local_path"]==str(path.relative_to(ROOT)))
 raw=path.read_bytes()
 require(bytes_identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Fixed opcode-effect source changed")
 found={}
 for node in ast.parse(raw.decode("utf-8")).body:
  if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
   name=node.targets[0].id
   if name in ("EFFECT_BITS","OPERATION_EFFECTS"):
    require(name not in found,"Repeated fixed effect literal")
    found[name]=ast.literal_eval(node.value)
 require(found["EFFECT_BITS"]=={"alloc":1,"read":2,"write":4,"trap":8},"Fixed effect bits differ")
 require(found["OPERATION_EFFECTS"]["int.shl.checked"]==8 and
         found["OPERATION_EFFECTS"]["int.shr.checked"]==8,"Checked shifts must declare trap")
 return found

def verify_operation_effects(raw):
 """Use the complete fixed opcode table and actual callee declarations."""
 literals=operation_effect_literals();bits=literals["EFFECT_BITS"];required=literals["OPERATION_EFFECTS"]
 pure={"const","buffer.len","int.cast","int.add.wrap","int.sub.wrap","int.mul.wrap",
       "bit.and","bit.or","bool.and","bool.or","select","compare.eq","compare.ne",
       "compare.lt","compare.le","compare.gt","compare.ge"}
 declared={};rows=[];name=None;block=None
 for line in raw.decode("ascii").splitlines():
  header=re.fullmatch("fn ("+IDENTIFIER+r")\([^()]*\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if header:
   name,effects=header.groups();require(name not in declared,"Duplicate effect function")
   flags=effects.split(",") if effects else []
   require(all(flag in bits for flag in flags) and len(flags)==len(set(flags)),"Unknown or duplicate effect")
   declared[name]=sum(bits[flag] for flag in flags);block=None;continue
  if line=="end":name=None;block=None;continue
  label=re.fullmatch("block ("+IDENTIFIER+r")\([^()]*\)",line)
  if label:block=label.group(1);continue
  stmt=re.fullmatch(r"  (?:(?P<ssa>"+IDENTIFIER+r"):(?:u64|usize|u8|bool)|_) = (?P<op>[a-z][a-z0-9_.]*)\(([^()]*)\)(?: (?P<attrs>\{.*\}))?",line)
  if stmt:
   require(name is not None and block is not None,"Opcode outside function or block")
   op=stmt.group("op");attrs=json.loads(stmt.group("attrs"),object_pairs_hook=unique_object) if stmt.group("attrs") else {}
   require(op in pure or op in required or op=="call","Opcode has no fixed effect rule: "+op)
   mask=required.get(op,0)
   if op=="int.cast" and attrs.get("mode")=="checked":mask|=bits["trap"]
   rows.append(dict(function=name,block=block,ssa=stmt.group("ssa"),opcode=op,required_mask=mask,attrs=attrs))
 for row in rows:
  if row["opcode"]=="call":
   callee=row["attrs"].get("function");require(callee in declared,"Unknown effect callee")
   row["required_mask"]|=declared[callee]
  row["declared_mask"]=declared[row["function"]]
  require(row["declared_mask"]&row["required_mask"]==row["required_mask"],
          "Undeclared operation effect: "+row["function"]+"/"+row["block"]+"/"+str(row["ssa"])+"/"+row["opcode"])
 return dict(fixed_effect_literal_source="tests/fixtures/linux_glob_v1/operation-effects-parent.py.txt",
             original_effect_module_executed=False,constant_operands_do_not_waive_effect=True,
             per_function_masks=declared,nonzero_requirements=[row for row in rows if row["required_mask"]],
             checked_shift_count=sum(row["opcode"] in ("int.shl.checked","int.shr.checked") for row in rows))

def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(variant):variant for variant in VARIANTS}
 require(len(choices)==4 and raw in choices,"Source differs from all four complete declared templates")
 effects=verify_operation_effects(raw);tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            loads=fn["loads"],stores=fn["stores"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            function_wide_definitions_unique=True,block_local_operands_typed=True,view_origins_fixed_per_block_parameter=True)
       for fn in tree.values()]
 require(sum(row["stores"] for row in rows)==0,"Readonly glob contains a store")
 return dict(variant=choices[raw],functions=rows,operation_effects=effects,
             complete_template_binding=True,all_CFG_instructions_and_edges_bound=True,
             external_imports=0,maximum_call_depth=2,general_unrestricted_HIA_verifier=False)

def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw

def canonical(value):
 return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")

def fixed_inputs():
 for pin in PINS:
  raw=(ROOT/pin["local_path"]).read_bytes()
  require(bytes_identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Fixed source changed: "+pin["local_path"])
 def functions(text):
  lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
 donor=(ROOT/"tests/fixtures/linux_glob_v1/typed-author-parent.py.txt").read_text()
 old,new=functions(donor),functions(Path(__file__).read_text())
 for name in ("operands","parameters","verify_view_origins","parse_structure"):
  require(old[name]==new[name],"Unchanged typed parser differs: "+name)
 operation_effect_literals()
 return PINS

def original_region(raw,signature):
 matches=list(re.finditer(re.escape(signature)+rb"\s*\{",raw))
 require(len(matches)==1,"Original definition is not unique")
 start=matches[0].start();begin=raw.index(b"{",start);depth=0;end=None
 for i in range(begin,len(raw)):
  if raw[i]==123:depth+=1
  elif raw[i]==125:
   depth-=1
   if depth==0:end=i+1;break
 require(end is not None and raw[end:end+1]==b"\n","Original function boundary differs")
 end+=1
 return dict(signature=signature.decode(),byte_offset=start,**bytes_identity(raw[start:end]))

def source_lock():
 fixed_inputs();raw=(ROOT/"tests/linux_reference/glob_v1_locked/lib/glob.c").read_bytes()
 signatures=[b"bool __pure glob_match(char const *pat, char const *str)",
             b"bool __pure glob_match_len(char const *pat, char const *str, size_t len)",
             b"static bool __pure glob_match_str(char const *pat, char const *str,\n\t\t\t\t  char const *str_end)"]
 consumer=(ROOT/"tests/linux_reference/glob_v1_locked/drivers/ata/libata-core.c").read_bytes()
 consumers=[b"static u64 ata_dev_quirks(const struct ata_device *dev)",
            b"static u64 ata_dev_get_max_sec_quirk_value(struct ata_device *dev)"]
 return dict(schema="heptakernel.linux-glob-source-lock.v1",repository="gregkh/linux",
  commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",files=[p for p in PINS if p["repository"]=="gregkh/linux"],
  donors=[p for p in PINS if p["repository"]!="gregkh/linux"],
  original_function_regions=[original_region(raw,signature) for signature in signatures],
  target_original="glob_match",private_original="glob_match_str with str_end == NULL",
  glob_match_len_implemented=False,
  consumer_regions=[original_region(consumer,signature) for signature in consumers],
  consumer_file="drivers/ata/libata-core.c",consumer_calls="Device model and optional firmware-revision quirk matching",
  consumer_execution=False,original_kernel_tests_executed=False,
  original_C_text_modified=False,compiled_originals=[],compiled_regions=[],qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,
  parser_derivation="Four typed CFG and view-origin functions are byte-identical to the fixed in_aton R2 author; the complete opcode-effect pass is separate.",
  effect_derivation="Read the full fixed EFFECT_BITS and OPERATION_EFFECTS AST literals, then enforce local operations and each internal callee's declared mask. No fixed compiler module is imported or executed.")

def contract(raw):
 info=validate(raw);require(info["variant"]=="correct","ABI requires correct source")
 counts={key:sum(row[key] for row in info["functions"]) for key in ("blocks","assignment_operations","terminators","instructions","loads","stores")}
 counts["functions"]=len(info["functions"])
 return dict(schema="heptakernel.native-linux-glob-abi.v1",profile="hepta.hia.program.disjoint.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  exports={EXPORT:dict(parameters=[6,6],effects=10)},register_words={EXPORT:4},
  arguments=["pattern:readbuf","string:readbuf"],result_type="u64",
  returns={"match":1,"no_match":0,"bounded_refusal":HIA_BAD_SHAPE},
  maximum_view_length=MAX_VIEW,arbitrary_small_length_limit=None,
  admission_order=["Reject either view length above INT64_MAX before every data access.",
   "At each outer step, require and load the current string byte before the pattern byte.",
   "Require each additional pattern/class/escape byte only on the branch that actually needs it.",
   "An unavailable required byte returns bounded refusal; no synthetic terminating NUL is supplied."],
  source_semantics={"target":"glob_match, not glob_match_len",
   "question":"Matches one non-NUL byte; NUL returns no-match immediately.",
   "star":"Matches zero or more non-NUL bytes. A resident pattern NUL immediately after star returns match after the outer string-byte load.",
   "bracket":"A leading ! complements a class. A leading ] is a member. Ranges compare unsigned bytes. Descending ranges add no members.",
   "caret":"An ordinary class byte, never an inversion marker.",
   "malformed_bracket":"A class scan reaching a resident NUL falls back to literal opening [. Its saved pattern position remains immediately after that opening bracket.",
   "backslash":"Quotes exactly the following pattern byte, including NUL; a final backslash can therefore match an empty remaining string.",
   "slash_dot_newline":"No pathname or leading-dot exception; wildcards can match slash, dot, newline, and all other nonzero bytes.",
   "suffix":"Bytes not reached by the original branch order are not required, scanned, or modified.",
   "backtracking":"Retain the most recent star position and retry it one string byte later on mismatch."},
  caller_preconditions=["Both declared extents are resident and stable for the entire call.",
   "Initial validation scope uses two independently owned, disjoint readonly buffers; aliasing is not qualified.",
   "No concurrent mutation, MMIO, kernel pointer, page-fault recovery, guest or default-runtime integration is represented."],
  source_bounds={"maximum_call_depth":2,"recursive_calls":0,"data_stores":0,"shape_refusal_loads":0,
   "cursor_arithmetic":"Every read index is checked below its view length. Post-read cursors and class lookahead positions remain at most INT64_MAX + 1; unsigned arithmetic does not wrap.",
   "termination":"Without a star, pattern positions advance. Each retry strictly advances the most recent star's string checkpoint. Class scans advance and stop at a resident close/NUL or an unavailable required byte.",
   "complexity":"Bounded nonrecursive matching with repeated pattern scans; no measured machine-time claim."},
  qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
  machine_stack_measured=False,unchanged_native_stack_budget=65536,default_runtime_adopted=False,full_linux_acceptance="HOLD")

def structural_controls():
 edits=[
  ("shape-bypass",EXPORT,"  branch v5 invalid() initialize(pattern,string)","  jump initialize(pattern,string)","template"),
  ("required-read-bypass","glob_v1_read","  branch v2 load(root,index) invalid()","  jump load(root,index)","template"),
  ("read-order-change",EXPORT,'  v8:u64 = call(loop_string,loop_s) {"function":"glob_v1_read"}','  v8:u64 = call(loop_pattern,loop_s) {"function":"glob_v1_read"}',"template"),
  ("view-origin-swap",EXPORT,"loop(question_pattern,question_string,question_p,question_s,question_back_p,question_back_s)","loop(question_string,question_pattern,question_p,question_s,question_back_p,question_back_s)","typed"),
  ("constant-overflow",EXPORT,'  v2:usize = const() {"value":9223372036854775807}','  v2:usize = const() {"value":18446744073709551616}',"typed"),
  ("duplicate-attribute",EXPORT,'  v2:usize = const() {"value":9223372036854775807}','  v2:usize = const() {"value":9223372036854775807,"value":1}',"typed"),
  ("undefined-return","glob_v1_read","  ret(v5)","  ret(undefined_value)","typed"),
  ("private-load-missing-trap","glob_v1_read","effects(read,trap)","effects(read)","effects"),
  ("call-missing-effects",EXPORT,"effects(read,trap)","effects()","effects")]
 rows=[]
 for label,function,before,after,stage in edits:
  raw=replace_function(CORRECT,function,before,after).encode()
  checker={"template":validate,"typed":parse_structure,"effects":verify_operation_effects}[stage]
  try:checker(raw)
  except ValueError as error:rows.append(dict(label=label,stage=stage,refusal=str(error),source_sha256=sha(raw)))
  else:raise ValueError("Structural control accepted: "+label)
 for op in ("int.shl.checked","int.shr.checked"):
  raw=("fn checked_shift_case(value:u64) -> (u64) effects() entry(start)\n"
       "block start(value:u64)\n  v0:u64 = const() {\"value\":0}\n"
       "  v1:u64 = "+op+"(value,v0)\n  ret(v1)\nend\n").encode()
  try:verify_operation_effects(raw)
  except ValueError as error:
   require(str(error)=="Undeclared operation effect: checked_shift_case/start/v1/"+op,"Wrong checked-shift refusal reason")
   rows.append(dict(label=op+"-requires-trap-even-for-zero-shift",stage="effects",refusal=str(error),source_sha256=sha(raw)))
  else:raise ValueError("Checked shift without trap accepted")
  positive=raw.replace(b"effects()",b"effects(trap)")
  require(verify_operation_effects(positive)["checked_shift_count"]==1,"Declared checked-shift control differs")
 return rows

def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Frozen correct source differs")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI differs")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock differs")
 variants={name:dict(bytes_identity(generate(name)),**validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.linux-glob-author-check.v1",status="PASS_SOURCE_ONLY",
  source=bytes_identity(raw),variants=variants,structural_refusals=controls,structural_refusal_count=len(controls),
  fixed_inputs=PINS,compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,maximum_call_depth=2)

def main():
 parser=argparse.ArgumentParser(description=__doc__);group=parser.add_mutually_exclusive_group(required=True)
 group.add_argument("--write",action="store_true");group.add_argument("--check",action="store_true")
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
 print(json.dumps(dict(status=report["status"],source=report["source"],variants=len(report["variants"]),
                       structural_refusals=len(report["structural_refusals"]),compiler_calls=0,native_calls=0),sort_keys=True))
if __name__=="__main__":main()
