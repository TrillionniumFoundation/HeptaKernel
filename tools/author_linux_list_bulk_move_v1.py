#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the checked complete-ring HIA list_bulk_move_tail operation."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER_SOURCE = ROOT / "src/linux_list_v1.hepta"
HELPER_BLOB = "c08e21eada41e8e56217b1c36d881dcb853754f0"
HEADER = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_list_bulk_move_tail_v1)\n"
BODIES = r'''fn list_bulk_v1_ring(arena:mutbuf,head:u64,first:u64,last:u64) -> (bool) effects(read,trap) entry(start)
block start(arena:mutbuf,head:u64,first:u64,last:u64)
  start_length:usize = buffer.len(arena)
  start_size:u64 = int.cast(start_length) {"mode":"wrap"}
  start_shift:u64 = const() {"value":4}
  start_capacity:u64 = int.shr.checked(start_size,start_shift)
  start_false:bool = const() {"value":false}
  jump step(arena,head,first,last,head,start_capacity,start_false,start_false)
block step(s_arena:mutbuf,s_head:u64,s_first:u64,s_last:u64,s_node:u64,s_left:u64,s_first_seen:bool,s_last_seen:bool)
  s_zero:u64 = const() {"value":0}
  s_available:bool = compare.gt(s_left,s_zero)
  branch s_available check(s_arena,s_head,s_first,s_last,s_node,s_left,s_first_seen,s_last_seen) invalid()
block check(c_arena:mutbuf,c_head:u64,c_first:u64,c_last:u64,c_node:u64,c_left:u64,c_first_seen:bool,c_last_seen:bool)
  c_valid:bool = call(c_arena,c_node) {"function":"list_bulk_v1_links"}
  branch c_valid order(c_arena,c_head,c_first,c_last,c_node,c_left,c_first_seen,c_last_seen) invalid()
block order(o_arena:mutbuf,o_head:u64,o_first:u64,o_last:u64,o_node:u64,o_left:u64,o_first_seen:bool,o_last_seen:bool)
  o_matches_first:bool = compare.eq(o_node,o_first)
  o_saw_first:bool = bool.or(o_first_seen,o_matches_first)
  o_not_last:bool = compare.ne(o_node,o_last)
  o_ordered:bool = bool.or(o_not_last,o_saw_first)
  branch o_ordered advance(o_arena,o_head,o_first,o_last,o_node,o_left,o_saw_first,o_last_seen) invalid()
block advance(a_arena:mutbuf,a_head:u64,a_first:u64,a_last:u64,a_node:u64,a_left:u64,a_first_seen:bool,a_last_seen:bool)
  a_matches_last:bool = compare.eq(a_node,a_last)
  a_saw_last:bool = bool.or(a_last_seen,a_matches_last)
  a_next:u64 = call(a_arena,a_node) {"function":"list_bulk_v1_load"}
  a_one:u64 = const() {"value":1}
  a_remaining:u64 = int.sub.wrap(a_left,a_one)
  a_closed:bool = compare.eq(a_next,a_head)
  branch a_closed done(a_first_seen,a_saw_last) step(a_arena,a_head,a_first,a_last,a_next,a_remaining,a_first_seen,a_saw_last)
block done(done_first:bool,done_last:bool)
  done_both:bool = bool.and(done_first,done_last)
  ret(done_both)
block invalid()
  invalid_value:bool = const() {"value":false}
  ret(invalid_value)
end
fn native_linux_list_bulk_move_tail_v1(arena:mutbuf,head:u64,first:u64,last:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,head:u64,first:u64,last:u64)
  start_head_ok:bool = call(arena,head) {"function":"list_bulk_v1_valid"}
  start_first_ok:bool = call(arena,first) {"function":"list_bulk_v1_valid"}
  start_last_ok:bool = call(arena,last) {"function":"list_bulk_v1_valid"}
  start_first_distinct:bool = compare.ne(first,head)
  start_last_distinct:bool = compare.ne(last,head)
  start_ends_ok:bool = bool.and(start_first_ok,start_last_ok)
  start_offsets_ok:bool = bool.and(start_head_ok,start_ends_ok)
  start_distinct:bool = bool.and(start_first_distinct,start_last_distinct)
  start_admitted:bool = bool.and(start_offsets_ok,start_distinct)
  branch start_admitted ring(arena,head,first,last) invalid()
block ring(r_arena:mutbuf,r_head:u64,r_first:u64,r_last:u64)
  r_valid:bool = call(r_arena,r_head,r_first,r_last) {"function":"list_bulk_v1_ring"}
  branch r_valid choose(r_arena,r_head,r_first,r_last) invalid()
block choose(ch_arena:mutbuf,ch_head:u64,ch_first:u64,ch_last:u64)
  ch_eight:u64 = const() {"value":8}
  ch_head_prev_at:u64 = int.add.wrap(ch_head,ch_eight)
  ch_tail:u64 = call(ch_arena,ch_head_prev_at) {"function":"list_bulk_v1_load"}
  ch_already_tail:bool = compare.eq(ch_last,ch_tail)
  branch ch_already_tail done() move(ch_arena,ch_head,ch_first,ch_last,ch_tail)
block move(m_arena:mutbuf,m_head:u64,m_first:u64,m_last:u64,m_tail:u64)
  m_eight:u64 = const() {"value":8}
  m_first_prev_at:u64 = int.add.wrap(m_first,m_eight)
  m_head_prev_at:u64 = int.add.wrap(m_head,m_eight)
  m_before:u64 = call(m_arena,m_first_prev_at) {"function":"list_bulk_v1_load"}
  m_after:u64 = call(m_arena,m_last) {"function":"list_bulk_v1_load"}
  m_after_prev_at:u64 = int.add.wrap(m_after,m_eight)
  m_source_next_written:u64 = call(m_arena,m_before,m_after) {"function":"list_bulk_v1_store"}
  m_source_prev_written:u64 = call(m_arena,m_after_prev_at,m_before) {"function":"list_bulk_v1_store"}
  m_tail_next_written:u64 = call(m_arena,m_tail,m_first) {"function":"list_bulk_v1_store"}
  m_first_prev_written:u64 = call(m_arena,m_first_prev_at,m_tail) {"function":"list_bulk_v1_store"}
  m_last_next_written:u64 = call(m_arena,m_last,m_head) {"function":"list_bulk_v1_store"}
  m_head_prev_written:u64 = call(m_arena,m_head_prev_at,m_last) {"function":"list_bulk_v1_store"}
  m_zero:u64 = const() {"value":0}
  ret(m_zero)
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
    return HEADER + helpers.replace("list_v1_", "list_bulk_v1_") + BODIES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    target = args.output or ROOT / "src/linux_list_bulk_move_v1.hepta"
    raw = source().encode()
    if args.check:
        if target.read_bytes() != raw:
            raise SystemExit("Generated HIA source differs")
        print("PASS: generated bulk-move source matches")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


if __name__ == "__main__":
    main()
