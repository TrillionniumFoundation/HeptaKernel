#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author two checked sequential list operations using the frozen v1 helpers."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER_SOURCE = ROOT / "src/linux_list_v1.hepta"
HELPER_BLOB = "c08e21eada41e8e56217b1c36d881dcb853754f0"
HEADER = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_list_replace_init_v1,native_linux_list_rotate_left_v1)\n"
BODIES = r'''fn native_linux_list_replace_init_v1(arena:mutbuf,old:u64,new:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,old:u64,new:u64)
  start_old_valid:bool = call(arena,old) {"function":"list_ext_v1_valid"}
  start_new_valid:bool = call(arena,new) {"function":"list_ext_v1_valid"}
  start_distinct:bool = compare.ne(old,new)
  start_offsets_valid:bool = bool.and(start_old_valid,start_new_valid)
  start_admitted:bool = bool.and(start_offsets_valid,start_distinct)
  branch start_admitted links(arena,old,new) invalid()
block links(link_arena:mutbuf,link_old:u64,link_new:u64)
  links_old_linked:bool = call(link_arena,link_old) {"function":"list_ext_v1_links"}
  branch links_old_linked detached(link_arena,link_old,link_new) invalid()
block detached(det_arena:mutbuf,det_old:u64,det_new:u64)
  detached_eight:u64 = const() {"value":8}
  detached_new_prev_at:u64 = int.add.wrap(det_new,detached_eight)
  detached_next:u64 = call(det_arena,det_new) {"function":"list_ext_v1_load"}
  detached_prev:u64 = call(det_arena,detached_new_prev_at) {"function":"list_ext_v1_load"}
  detached_next_self:bool = compare.eq(detached_next,det_new)
  detached_prev_self:bool = compare.eq(detached_prev,det_new)
  detached_self_linked:bool = bool.and(detached_next_self,detached_prev_self)
  branch detached_self_linked inspect(det_arena,det_old,det_new) invalid()
block inspect(inspect_arena:mutbuf,inspect_old:u64,inspect_new:u64)
  inspect_eight:u64 = const() {"value":8}
  inspect_old_prev_at:u64 = int.add.wrap(inspect_old,inspect_eight)
  inspect_next:u64 = call(inspect_arena,inspect_old) {"function":"list_ext_v1_load"}
  inspect_prev:u64 = call(inspect_arena,inspect_old_prev_at) {"function":"list_ext_v1_load"}
  inspect_detached_old:bool = compare.eq(inspect_next,inspect_old)
  branch inspect_detached_old done() replace(inspect_arena,inspect_old,inspect_new,inspect_next,inspect_prev)
block replace(replace_arena:mutbuf,replace_old:u64,replace_new:u64,replace_next:u64,replace_prev:u64)
  replace_eight:u64 = const() {"value":8}
  replace_new_prev_at:u64 = int.add.wrap(replace_new,replace_eight)
  replace_next_prev_at:u64 = int.add.wrap(replace_next,replace_eight)
  replace_old_prev_at:u64 = int.add.wrap(replace_old,replace_eight)
  replace_new_next_written:u64 = call(replace_arena,replace_new,replace_next) {"function":"list_ext_v1_store"}
  replace_new_prev_written:u64 = call(replace_arena,replace_new_prev_at,replace_prev) {"function":"list_ext_v1_store"}
  replace_next_prev_written:u64 = call(replace_arena,replace_next_prev_at,replace_new) {"function":"list_ext_v1_store"}
  replace_prev_next_written:u64 = call(replace_arena,replace_prev,replace_new) {"function":"list_ext_v1_store"}
  replace_old_next_written:u64 = call(replace_arena,replace_old,replace_old) {"function":"list_ext_v1_store"}
  replace_old_prev_written:u64 = call(replace_arena,replace_old_prev_at,replace_old) {"function":"list_ext_v1_store"}
  replace_zero:u64 = const() {"value":0}
  ret(replace_zero)
block done()
  done_zero:u64 = const() {"value":0}
  ret(done_zero)
block invalid()
  invalid_error:u64 = const() {"value":18446744073709551594}
  ret(invalid_error)
end
fn native_linux_list_rotate_left_v1(arena:mutbuf,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,head:u64)
  start_head_linked:bool = call(arena,head) {"function":"list_ext_v1_links"}
  branch start_head_linked first(arena,head) invalid()
block first(first_arena:mutbuf,first_head:u64)
  first_first:u64 = call(first_arena,first_head) {"function":"list_ext_v1_load"}
  first_empty:bool = compare.eq(first_first,first_head)
  branch first_empty done() check_first(first_arena,first_head,first_first)
block check_first(check_arena:mutbuf,check_head:u64,check_node:u64)
  check_first_first_linked:bool = call(check_arena,check_node) {"function":"list_ext_v1_links"}
  branch check_first_first_linked inspect(check_arena,check_head,check_node) invalid()
block inspect(inspect_arena:mutbuf,inspect_head:u64,inspect_first:u64)
  inspect_eight:u64 = const() {"value":8}
  inspect_head_prev_at:u64 = int.add.wrap(inspect_head,inspect_eight)
  inspect_next:u64 = call(inspect_arena,inspect_first) {"function":"list_ext_v1_load"}
  inspect_tail:u64 = call(inspect_arena,inspect_head_prev_at) {"function":"list_ext_v1_load"}
  inspect_single:bool = compare.eq(inspect_next,inspect_head)
  branch inspect_single done() rotate(inspect_arena,inspect_head,inspect_first,inspect_next,inspect_tail)
block rotate(rotate_arena:mutbuf,rotate_head:u64,rotate_first:u64,rotate_second:u64,rotate_tail:u64)
  rotate_eight:u64 = const() {"value":8}
  rotate_second_prev_at:u64 = int.add.wrap(rotate_second,rotate_eight)
  rotate_first_prev_at:u64 = int.add.wrap(rotate_first,rotate_eight)
  rotate_head_prev_at:u64 = int.add.wrap(rotate_head,rotate_eight)
  rotate_head_next_written:u64 = call(rotate_arena,rotate_head,rotate_second) {"function":"list_ext_v1_store"}
  rotate_second_prev_written:u64 = call(rotate_arena,rotate_second_prev_at,rotate_head) {"function":"list_ext_v1_store"}
  rotate_tail_next_written:u64 = call(rotate_arena,rotate_tail,rotate_first) {"function":"list_ext_v1_store"}
  rotate_first_prev_written:u64 = call(rotate_arena,rotate_first_prev_at,rotate_tail) {"function":"list_ext_v1_store"}
  rotate_first_next_written:u64 = call(rotate_arena,rotate_first,rotate_head) {"function":"list_ext_v1_store"}
  rotate_head_prev_written:u64 = call(rotate_arena,rotate_head_prev_at,rotate_first) {"function":"list_ext_v1_store"}
  rotate_zero:u64 = const() {"value":0}
  ret(rotate_zero)
block done()
  done_zero:u64 = const() {"value":0}
  ret(done_zero)
block invalid()
  invalid_error:u64 = const() {"value":18446744073709551594}
  ret(invalid_error)
end
'''


def source():
    raw = HELPER_SOURCE.read_bytes()
    git_object = b"blob " + str(len(raw)).encode() + b"\0" + raw
    if hashlib.sha1(git_object).hexdigest() != HELPER_BLOB:
        raise ValueError("Frozen original list source differs")
    text = raw.decode("utf-8")
    first = text.index("fn list_v1_valid(")
    last = text.index("fn list_v1_insert(")
    helpers = text[first:last]
    if helpers.count("\nend\n") != 4:
        raise ValueError("Expected exactly four frozen leaf helpers")
    return HEADER + helpers.replace("list_v1_", "list_ext_v1_") + BODIES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    target = args.output or ROOT / "src/linux_list_extended_v1.hepta"
    raw = source().encode()
    if args.check:
        if target.read_bytes() != raw:
            raise SystemExit("Generated HIA source differs")
        print("PASS: generated extended-list source matches")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


if __name__ == "__main__":
    main()
