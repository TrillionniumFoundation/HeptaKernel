#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author checked full-ring partition and rotation operations using the frozen v1 helpers."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER_SOURCE = ROOT / "src/linux_list_v1.hepta"
HELPER_BLOB = "c08e21eada41e8e56217b1c36d881dcb853754f0"
HEADER = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_list_cut_position_v1,native_linux_list_rotate_to_front_v1)\n"
BODIES = r'''fn list_part_v1_ring(arena:mutbuf,head:u64,target:u64,excluded:u64) -> (bool) effects(read,trap) entry(start)
block start(arena:mutbuf,head:u64,target:u64,excluded:u64)
  start_length:usize = buffer.len(arena)
  start_size:u64 = int.cast(start_length) {"mode":"wrap"}
  start_shift:u64 = const() {"value":4}
  start_capacity:u64 = int.shr.checked(start_size,start_shift)
  start_found:bool = const() {"value":false}
  jump step(arena,head,target,excluded,head,start_capacity,start_found)
block step(s_arena:mutbuf,s_head:u64,s_target:u64,s_excluded:u64,s_node:u64,s_left:u64,s_found:bool)
  s_zero:u64 = const() {"value":0}
  s_available:bool = compare.gt(s_left,s_zero)
  s_distinct:bool = compare.ne(s_node,s_excluded)
  s_admitted:bool = bool.and(s_available,s_distinct)
  branch s_admitted check(s_arena,s_head,s_target,s_excluded,s_node,s_left,s_found) invalid()
block check(c_arena:mutbuf,c_head:u64,c_target:u64,c_excluded:u64,c_node:u64,c_left:u64,c_found:bool)
  c_valid:bool = call(c_arena,c_node) {"function":"list_part_v1_links"}
  branch c_valid advance(c_arena,c_head,c_target,c_excluded,c_node,c_left,c_found) invalid()
block advance(a_arena:mutbuf,a_head:u64,a_target:u64,a_excluded:u64,a_node:u64,a_left:u64,a_found:bool)
  a_match:bool = compare.eq(a_node,a_target)
  a_seen:bool = bool.or(a_found,a_match)
  a_next:u64 = call(a_arena,a_node) {"function":"list_part_v1_load"}
  a_one:u64 = const() {"value":1}
  a_remaining:u64 = int.sub.wrap(a_left,a_one)
  a_closed:bool = compare.eq(a_next,a_head)
  branch a_closed done(a_seen) step(a_arena,a_head,a_target,a_excluded,a_next,a_remaining,a_seen)
block done(done_found:bool)
  ret(done_found)
block invalid()
  invalid_value:bool = const() {"value":false}
  ret(invalid_value)
end
fn native_linux_list_cut_position_v1(arena:mutbuf,destination:u64,source:u64,entry:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,destination:u64,source:u64,entry:u64)
  start_destination_ok:bool = call(arena,destination) {"function":"list_part_v1_valid"}
  start_source_ok:bool = call(arena,source) {"function":"list_part_v1_valid"}
  start_entry_ok:bool = call(arena,entry) {"function":"list_part_v1_valid"}
  start_distinct:bool = compare.ne(destination,source)
  start_heads_ok:bool = bool.and(start_destination_ok,start_source_ok)
  start_offsets_ok:bool = bool.and(start_heads_ok,start_entry_ok)
  start_admitted:bool = bool.and(start_offsets_ok,start_distinct)
  branch start_admitted detached(arena,destination,source,entry) invalid()
block detached(d_arena:mutbuf,d_head:u64,d_source:u64,d_entry:u64)
  d_eight:u64 = const() {"value":8}
  d_prev_at:u64 = int.add.wrap(d_head,d_eight)
  d_next:u64 = call(d_arena,d_head) {"function":"list_part_v1_load"}
  d_prev:u64 = call(d_arena,d_prev_at) {"function":"list_part_v1_load"}
  d_next_self:bool = compare.eq(d_next,d_head)
  d_prev_self:bool = compare.eq(d_prev,d_head)
  d_detached:bool = bool.and(d_next_self,d_prev_self)
  branch d_detached ring(d_arena,d_head,d_source,d_entry) invalid()
block ring(r_arena:mutbuf,r_head:u64,r_source:u64,r_entry:u64)
  r_valid:bool = call(r_arena,r_source,r_entry,r_head) {"function":"list_part_v1_ring"}
  branch r_valid choose(r_arena,r_head,r_source,r_entry) invalid()
block choose(ch_arena:mutbuf,ch_head:u64,ch_source:u64,ch_entry:u64)
  ch_empty_prefix:bool = compare.eq(ch_entry,ch_source)
  branch ch_empty_prefix done() cut(ch_arena,ch_head,ch_source,ch_entry)
block cut(cut_arena:mutbuf,cut_head:u64,cut_source:u64,cut_entry:u64)
  cut_eight:u64 = const() {"value":8}
  cut_first:u64 = call(cut_arena,cut_source) {"function":"list_part_v1_load"}
  cut_after:u64 = call(cut_arena,cut_entry) {"function":"list_part_v1_load"}
  cut_first_prev_at:u64 = int.add.wrap(cut_first,cut_eight)
  cut_head_prev_at:u64 = int.add.wrap(cut_head,cut_eight)
  cut_after_prev_at:u64 = int.add.wrap(cut_after,cut_eight)
  cut_head_next_written:u64 = call(cut_arena,cut_head,cut_first) {"function":"list_part_v1_store"}
  cut_first_prev_written:u64 = call(cut_arena,cut_first_prev_at,cut_head) {"function":"list_part_v1_store"}
  cut_head_prev_written:u64 = call(cut_arena,cut_head_prev_at,cut_entry) {"function":"list_part_v1_store"}
  cut_entry_next_written:u64 = call(cut_arena,cut_entry,cut_head) {"function":"list_part_v1_store"}
  cut_source_next_written:u64 = call(cut_arena,cut_source,cut_after) {"function":"list_part_v1_store"}
  cut_after_prev_written:u64 = call(cut_arena,cut_after_prev_at,cut_source) {"function":"list_part_v1_store"}
  cut_zero:u64 = const() {"value":0}
  ret(cut_zero)
block done()
  done_zero:u64 = const() {"value":0}
  ret(done_zero)
block invalid()
  invalid_error:u64 = const() {"value":18446744073709551594}
  ret(invalid_error)
end
fn native_linux_list_rotate_to_front_v1(arena:mutbuf,entry:u64,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,entry:u64,head:u64)
  start_entry_ok:bool = call(arena,entry) {"function":"list_part_v1_valid"}
  start_head_ok:bool = call(arena,head) {"function":"list_part_v1_valid"}
  start_distinct:bool = compare.ne(entry,head)
  start_offsets_ok:bool = bool.and(start_entry_ok,start_head_ok)
  start_admitted:bool = bool.and(start_offsets_ok,start_distinct)
  branch start_admitted ring(arena,entry,head) invalid()
block ring(r_arena:mutbuf,r_entry:u64,r_head:u64)
  r_excluded:u64 = const() {"value":18446744073709551615}
  r_valid:bool = call(r_arena,r_head,r_entry,r_excluded) {"function":"list_part_v1_ring"}
  branch r_valid choose(r_arena,r_entry,r_head) invalid()
block choose(ch_arena:mutbuf,ch_entry:u64,ch_head:u64)
  ch_first:u64 = call(ch_arena,ch_head) {"function":"list_part_v1_load"}
  ch_already_front:bool = compare.eq(ch_first,ch_entry)
  branch ch_already_front done() rotate(ch_arena,ch_entry,ch_head,ch_first)
block rotate(ro_arena:mutbuf,ro_entry:u64,ro_head:u64,ro_first:u64)
  ro_eight:u64 = const() {"value":8}
  ro_head_prev_at:u64 = int.add.wrap(ro_head,ro_eight)
  ro_entry_prev_at:u64 = int.add.wrap(ro_entry,ro_eight)
  ro_first_prev_at:u64 = int.add.wrap(ro_first,ro_eight)
  ro_tail:u64 = call(ro_arena,ro_head_prev_at) {"function":"list_part_v1_load"}
  ro_previous:u64 = call(ro_arena,ro_entry_prev_at) {"function":"list_part_v1_load"}
  ro_tail_next_written:u64 = call(ro_arena,ro_tail,ro_first) {"function":"list_part_v1_store"}
  ro_first_prev_written:u64 = call(ro_arena,ro_first_prev_at,ro_tail) {"function":"list_part_v1_store"}
  ro_previous_next_written:u64 = call(ro_arena,ro_previous,ro_head) {"function":"list_part_v1_store"}
  ro_head_prev_written:u64 = call(ro_arena,ro_head_prev_at,ro_previous) {"function":"list_part_v1_store"}
  ro_head_next_written:u64 = call(ro_arena,ro_head,ro_entry) {"function":"list_part_v1_store"}
  ro_entry_prev_written:u64 = call(ro_arena,ro_entry_prev_at,ro_head) {"function":"list_part_v1_store"}
  ro_zero:u64 = const() {"value":0}
  ret(ro_zero)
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
    return HEADER + helpers.replace("list_v1_", "list_part_v1_") + BODIES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    target = args.output or ROOT / "src/linux_list_partition_v1.hepta"
    raw = source().encode()
    if args.check:
        if target.read_bytes() != raw:
            raise SystemExit("Generated HIA source differs")
        print("PASS: generated partition-list source matches")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


if __name__ == "__main__":
    main()
