#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate standalone checked hlist relative insertion from pinned helpers."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER_SOURCE_SHA256 = "c0795f1ae35e51db6fd0c60e29475fa7b0f8957aea6d602e6223aaa7dce9f67f"
EXPORTS = ("native_linux_hlist_add_before_v1", "native_linux_hlist_add_behind_v1")
BODY = r"""
fn hlist_insert_v1_admit(arena:mutbuf,new_node:u64,neighbor:u64,head:u64) -> (bool) effects(read,trap) entry(start)
block start(arena:mutbuf,new_node:u64,neighbor:u64,head:u64)
  new_valid:bool = call(arena,new_node) {"function":"hlist_insert_v1_valid"}
  neighbor_valid:bool = call(arena,neighbor) {"function":"hlist_insert_v1_valid"}
  head_valid:bool = call(arena,head) {"function":"hlist_insert_v1_valid"}
  new_distinct:bool = compare.ne(new_node,neighbor)
  head_distinct:bool = compare.ne(head,neighbor)
  third_distinct:bool = compare.ne(new_node,head)
  first_pair:bool = bool.and(new_valid,neighbor_valid)
  ranges:bool = bool.and(first_pair,head_valid)
  distinct_pair:bool = bool.and(new_distinct,head_distinct)
  distinct:bool = bool.and(distinct_pair,third_distinct)
  valid:bool = bool.and(ranges,distinct)
  branch valid inspect(arena,new_node,neighbor,head) invalid()
block inspect(ins_arena:mutbuf,ins_new:u64,ins_neighbor:u64,ins_head:u64)
  eight:u64 = const() {"value":8}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  pprev_at:u64 = int.add.wrap(ins_new,eight)
  next:u64 = call(ins_arena,ins_new) {"function":"hlist_insert_v1_load"}
  pprev:u64 = call(ins_arena,pprev_at) {"function":"hlist_insert_v1_load"}
  next_null:bool = compare.eq(next,zero)
  pprev_null:bool = compare.eq(pprev,zero)
  detached:bool = bool.and(next_null,pprev_null)
  required:u64 = int.add.wrap(ins_neighbor,one)
  excluded:u64 = int.add.wrap(ins_new,one)
  chain_valid:bool = call(ins_arena,ins_head,required,excluded) {"function":"hlist_insert_v1_chain"}
  admitted:bool = bool.and(detached,chain_valid)
  ret(admitted)
block invalid()
  rejected:bool = const() {"value":false}
  ret(rejected)
end
fn native_linux_hlist_add_before_v1(arena:mutbuf,new_node:u64,next_node:u64,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,new_node:u64,next_node:u64,head:u64)
  admitted:bool = call(arena,new_node,next_node,head) {"function":"hlist_insert_v1_admit"}
  branch admitted splice(arena,new_node,next_node) invalid()
block splice(splice_arena:mutbuf,splice_new:u64,splice_next:u64)
  eight:u64 = const() {"value":8}
  one:u64 = const() {"value":1}
  next_pprev_at:u64 = int.add.wrap(splice_next,eight)
  new_pprev_at:u64 = int.add.wrap(splice_new,eight)
  next_token:u64 = int.add.wrap(splice_next,one)
  new_token:u64 = int.add.wrap(splice_new,one)
  previous_token:u64 = call(splice_arena,next_pprev_at) {"function":"hlist_insert_v1_load"}
  previous_at:u64 = int.sub.wrap(previous_token,one)
  new_pprev_written:u64 = call(splice_arena,new_pprev_at,previous_token) {"function":"hlist_insert_v1_store"}
  new_next_written:u64 = call(splice_arena,splice_new,next_token) {"function":"hlist_insert_v1_store"}
  next_pprev_written:u64 = call(splice_arena,next_pprev_at,new_token) {"function":"hlist_insert_v1_store"}
  previous_written:u64 = call(splice_arena,previous_at,new_token) {"function":"hlist_insert_v1_store"}
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end
fn native_linux_hlist_add_behind_v1(arena:mutbuf,new_node:u64,prev_node:u64,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,new_node:u64,prev_node:u64,head:u64)
  admitted:bool = call(arena,new_node,prev_node,head) {"function":"hlist_insert_v1_admit"}
  branch admitted splice(arena,new_node,prev_node) invalid()
block splice(splice_arena:mutbuf,splice_new:u64,splice_prev:u64)
  eight:u64 = const() {"value":8}
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  new_pprev_at:u64 = int.add.wrap(splice_new,eight)
  new_token:u64 = int.add.wrap(splice_new,one)
  previous_token:u64 = int.add.wrap(splice_prev,one)
  next_token:u64 = call(splice_arena,splice_prev) {"function":"hlist_insert_v1_load"}
  new_next_written:u64 = call(splice_arena,splice_new,next_token) {"function":"hlist_insert_v1_store"}
  previous_written:u64 = call(splice_arena,splice_prev,new_token) {"function":"hlist_insert_v1_store"}
  new_pprev_written:u64 = call(splice_arena,new_pprev_at,previous_token) {"function":"hlist_insert_v1_store"}
  has_next:bool = compare.ne(next_token,zero)
  branch has_next backlink(splice_arena,next_token,new_token,previous_token) done()
block backlink(back_arena:mutbuf,back_next:u64,back_new_token:u64,back_previous_token:u64)
  seven:u64 = const() {"value":7}
  next_pprev_at:u64 = int.add.wrap(back_next,seven)
  next_pprev_written:u64 = call(back_arena,next_pprev_at,back_new_token) {"function":"hlist_insert_v1_store"}
  jump done()
block done()
  result:u64 = const() {"value":0}
  ret(result)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end
"""

def render():
    raw = (ROOT / "src/linux_hlist_v1.hepta").read_bytes()
    if hashlib.sha256(raw).hexdigest() != HELPER_SOURCE_SHA256:
        raise ValueError("Qualified hlist helper source changed")
    text = raw.decode()
    helpers = text[text.index("fn hlist_v1_valid("):text.index("fn native_linux_hlist_init_head_v1(")]
    if helpers.count("\nend\n") != 4:
        raise ValueError("Expected exactly four qualified private helpers")
    helpers = helpers.replace("hlist_v1_", "hlist_insert_v1_")
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
            + "exports(" + ",".join(EXPORTS) + ")\n" + helpers
            + "\n".join(line for line in BODY.splitlines() if line) + "\n")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    output = ROOT / "src/linux_hlist_insert_v1.hepta"
    source = render()
    if args.check:
        if output.read_text() != source:
            raise SystemExit("Generated HIA hlist insertion source differs")
        print("HIA hlist insertion source is reproducible")
    else:
        output.write_text(source)

if __name__ == "__main__":
    main()
