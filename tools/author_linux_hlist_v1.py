#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate the closed ordinary HIA checked-offset hlist component."""
from __future__ import annotations
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPORTS = tuple("native_linux_hlist_" + op + "_v1" for op in
                ("init_head", "init_node", "add_head", "del_init", "move_list", "empty", "unhashed"))
BODY = r'''
fn hlist_v1_chain(arena:mutbuf,head:u64,required:u64,excluded:u64) -> (bool) effects(read,trap) entry(start)
block start(arena:mutbuf,head:u64,required:u64,excluded:u64)
  head_valid:bool = call(arena,head) {"function":"hlist_v1_valid"}
  branch head_valid first(arena,head,required,excluded) invalid()
block first(first_arena:mutbuf,first_head:u64,first_required:u64,first_excluded:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  head_token:u64 = int.add.wrap(first_head,one)
  initial:u64 = call(first_arena,first_head) {"function":"hlist_v1_load"}
  size:usize = buffer.len(first_arena)
  size_word:u64 = int.cast(size) {"mode":"wrap"}
  shift:u64 = const() {"value":4}
  capacity:u64 = int.shr.checked(size_word,shift)
  initial_found:bool = compare.eq(first_required,zero)
  jump loop(first_arena,head_token,first_required,first_excluded,head_token,initial,capacity,initial_found)
block loop(loop_arena:mutbuf,loop_head:u64,loop_required:u64,loop_excluded:u64,loop_prev:u64,loop_current:u64,loop_left:u64,loop_found:bool)
  loop_zero:u64 = const() {"value":0}
  finished:bool = compare.eq(loop_current,loop_zero)
  branch finished done(loop_found) budget(loop_arena,loop_head,loop_required,loop_excluded,loop_prev,loop_current,loop_left,loop_found)
block budget(budget_arena:mutbuf,budget_head:u64,budget_required:u64,budget_excluded:u64,budget_prev:u64,budget_current:u64,budget_left:u64,budget_found:bool)
  budget_zero:u64 = const() {"value":0}
  available:bool = compare.gt(budget_left,budget_zero)
  branch available slot(budget_arena,budget_head,budget_required,budget_excluded,budget_prev,budget_current,budget_left,budget_found) invalid()
block slot(slot_arena:mutbuf,slot_head:u64,slot_required:u64,slot_excluded:u64,slot_prev:u64,slot_current:u64,slot_left:u64,slot_found:bool)
  slot_one:u64 = const() {"value":1}
  node:u64 = int.sub.wrap(slot_current,slot_one)
  node_valid:bool = call(slot_arena,node) {"function":"hlist_v1_valid"}
  not_head:bool = compare.ne(slot_current,slot_head)
  not_excluded:bool = compare.ne(slot_current,slot_excluded)
  distinct:bool = bool.and(not_head,not_excluded)
  admissible:bool = bool.and(node_valid,distinct)
  branch admissible reciprocal(slot_arena,slot_head,slot_required,slot_excluded,slot_prev,slot_current,slot_left,slot_found,node) invalid()
block reciprocal(rec_arena:mutbuf,rec_head:u64,rec_required:u64,rec_excluded:u64,rec_prev:u64,rec_current:u64,rec_left:u64,rec_found:bool,rec_node:u64)
  eight:u64 = const() {"value":8}
  pprev_at:u64 = int.add.wrap(rec_node,eight)
  pprev:u64 = call(rec_arena,pprev_at) {"function":"hlist_v1_load"}
  reciprocal_ok:bool = compare.eq(pprev,rec_prev)
  branch reciprocal_ok advance(rec_arena,rec_head,rec_required,rec_excluded,rec_current,rec_left,rec_found,rec_node) invalid()
block advance(advance_arena:mutbuf,advance_head:u64,advance_required:u64,advance_excluded:u64,advance_current:u64,advance_left:u64,advance_found:bool,advance_node:u64)
  next:u64 = call(advance_arena,advance_node) {"function":"hlist_v1_load"}
  advance_one:u64 = const() {"value":1}
  remaining:u64 = int.sub.wrap(advance_left,advance_one)
  matches:bool = compare.eq(advance_current,advance_required)
  found:bool = bool.or(advance_found,matches)
  jump loop(advance_arena,advance_head,advance_required,advance_excluded,advance_current,next,remaining,found)
block done(done_found:bool)
  ret(done_found)
block invalid()
  rejected:bool = const() {"value":false}
  ret(rejected)
end

fn native_linux_hlist_init_head_v1(arena:mutbuf,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,head:u64)
  valid:bool = call(arena,head) {"function":"hlist_v1_valid"}
  branch valid initialize(arena,head) invalid()
block initialize(init_arena:mutbuf,init_head:u64)
  zero:u64 = const() {"value":0}
  stored:u64 = call(init_arena,init_head,zero) {"function":"hlist_v1_store"}
  ret(zero)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end

fn native_linux_hlist_init_node_v1(arena:mutbuf,node:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,node:u64)
  valid:bool = call(arena,node) {"function":"hlist_v1_valid"}
  branch valid initialize(arena,node) invalid()
block initialize(init_arena:mutbuf,init_node:u64)
  zero:u64 = const() {"value":0}
  eight:u64 = const() {"value":8}
  pprev_at:u64 = int.add.wrap(init_node,eight)
  next_stored:u64 = call(init_arena,init_node,zero) {"function":"hlist_v1_store"}
  pprev_stored:u64 = call(init_arena,pprev_at,zero) {"function":"hlist_v1_store"}
  ret(zero)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end

fn native_linux_hlist_add_head_v1(arena:mutbuf,node:u64,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,node:u64,head:u64)
  node_valid:bool = call(arena,node) {"function":"hlist_v1_valid"}
  head_valid:bool = call(arena,head) {"function":"hlist_v1_valid"}
  distinct:bool = compare.ne(node,head)
  ranges:bool = bool.and(node_valid,head_valid)
  valid:bool = bool.and(ranges,distinct)
  branch valid detached(arena,node,head) invalid()
block detached(det_arena:mutbuf,det_node:u64,det_head:u64)
  eight:u64 = const() {"value":8}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  pprev_at:u64 = int.add.wrap(det_node,eight)
  node_next:u64 = call(det_arena,det_node) {"function":"hlist_v1_load"}
  node_pprev:u64 = call(det_arena,pprev_at) {"function":"hlist_v1_load"}
  next_null:bool = compare.eq(node_next,zero)
  pprev_null:bool = compare.eq(node_pprev,zero)
  is_detached:bool = bool.and(next_null,pprev_null)
  node_token:u64 = int.add.wrap(det_node,one)
  head_token:u64 = int.add.wrap(det_head,one)
  chain_valid:bool = call(det_arena,det_head,zero,node_token) {"function":"hlist_v1_chain"}
  admitted:bool = bool.and(is_detached,chain_valid)
  branch admitted insert(det_arena,det_node,det_head,node_token,head_token) invalid()
block insert(insert_arena:mutbuf,insert_node:u64,insert_head:u64,insert_node_token:u64,insert_head_token:u64)
  first:u64 = call(insert_arena,insert_head) {"function":"hlist_v1_load"}
  next_written:u64 = call(insert_arena,insert_node,first) {"function":"hlist_v1_store"}
  insert_zero:u64 = const() {"value":0}
  has_first:bool = compare.ne(first,insert_zero)
  branch has_first backlink(insert_arena,insert_node,insert_head,insert_node_token,insert_head_token,first) publish(insert_arena,insert_node,insert_head,insert_node_token,insert_head_token)
block backlink(back_arena:mutbuf,back_node:u64,back_head:u64,back_node_token:u64,back_head_token:u64,back_first:u64)
  seven:u64 = const() {"value":7}
  first_pprev_at:u64 = int.add.wrap(back_first,seven)
  first_pprev_written:u64 = call(back_arena,first_pprev_at,back_node_token) {"function":"hlist_v1_store"}
  jump publish(back_arena,back_node,back_head,back_node_token,back_head_token)
block publish(pub_arena:mutbuf,pub_node:u64,pub_head:u64,pub_node_token:u64,pub_head_token:u64)
  pub_eight:u64 = const() {"value":8}
  node_pprev_at:u64 = int.add.wrap(pub_node,pub_eight)
  head_written:u64 = call(pub_arena,pub_head,pub_node_token) {"function":"hlist_v1_store"}
  pprev_written:u64 = call(pub_arena,node_pprev_at,pub_head_token) {"function":"hlist_v1_store"}
  result:u64 = const() {"value":0}
  ret(result)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end

fn native_linux_hlist_del_init_v1(arena:mutbuf,node:u64,head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,node:u64,head:u64)
  node_valid:bool = call(arena,node) {"function":"hlist_v1_valid"}
  head_valid:bool = call(arena,head) {"function":"hlist_v1_valid"}
  distinct:bool = compare.ne(node,head)
  ranges:bool = bool.and(node_valid,head_valid)
  valid:bool = bool.and(ranges,distinct)
  branch valid inspect(arena,node,head) invalid()
block inspect(ins_arena:mutbuf,ins_node:u64,ins_head:u64)
  eight:u64 = const() {"value":8}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  pprev_at:u64 = int.add.wrap(ins_node,eight)
  next:u64 = call(ins_arena,ins_node) {"function":"hlist_v1_load"}
  pprev:u64 = call(ins_arena,pprev_at) {"function":"hlist_v1_load"}
  next_null:bool = compare.eq(next,zero)
  pprev_null:bool = compare.eq(pprev,zero)
  detached:bool = bool.and(next_null,pprev_null)
  node_token:u64 = int.add.wrap(ins_node,one)
  required:u64 = select(detached,zero,node_token)
  excluded:u64 = select(detached,node_token,zero)
  chain_valid:bool = call(ins_arena,ins_head,required,excluded) {"function":"hlist_v1_chain"}
  branch chain_valid admitted(ins_arena,ins_node,next,pprev,detached) invalid()
block admitted(adm_arena:mutbuf,adm_node:u64,adm_next:u64,adm_pprev:u64,adm_detached:bool)
  branch adm_detached done() unlink(adm_arena,adm_node,adm_next,adm_pprev)
block unlink(unlink_arena:mutbuf,unlink_node:u64,unlink_next:u64,unlink_pprev:u64)
  unlink_one:u64 = const() {"value":1}
  previous_at:u64 = int.sub.wrap(unlink_pprev,unlink_one)
  previous_written:u64 = call(unlink_arena,previous_at,unlink_next) {"function":"hlist_v1_store"}
  unlink_zero:u64 = const() {"value":0}
  has_next:bool = compare.ne(unlink_next,unlink_zero)
  branch has_next backlink(unlink_arena,unlink_node,unlink_next,unlink_pprev) initialize(unlink_arena,unlink_node)
block backlink(back_arena:mutbuf,back_node:u64,back_next:u64,back_pprev:u64)
  seven:u64 = const() {"value":7}
  next_pprev_at:u64 = int.add.wrap(back_next,seven)
  next_pprev_written:u64 = call(back_arena,next_pprev_at,back_pprev) {"function":"hlist_v1_store"}
  jump initialize(back_arena,back_node)
block initialize(init_arena:mutbuf,init_node:u64)
  init_zero:u64 = const() {"value":0}
  init_eight:u64 = const() {"value":8}
  node_pprev_at:u64 = int.add.wrap(init_node,init_eight)
  next_zeroed:u64 = call(init_arena,init_node,init_zero) {"function":"hlist_v1_store"}
  pprev_zeroed:u64 = call(init_arena,node_pprev_at,init_zero) {"function":"hlist_v1_store"}
  jump done()
block done()
  result:u64 = const() {"value":0}
  ret(result)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end

fn native_linux_hlist_move_list_v1(arena:mutbuf,old_head:u64,new_head:u64) -> (u64) effects(read,write,trap) entry(start)
block start(arena:mutbuf,old_head:u64,new_head:u64)
  old_valid:bool = call(arena,old_head) {"function":"hlist_v1_valid"}
  new_valid:bool = call(arena,new_head) {"function":"hlist_v1_valid"}
  distinct:bool = compare.ne(old_head,new_head)
  ranges:bool = bool.and(old_valid,new_valid)
  valid:bool = bool.and(ranges,distinct)
  branch valid inspect(arena,old_head,new_head) invalid()
block inspect(ins_arena:mutbuf,ins_old:u64,ins_new:u64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  destination:u64 = call(ins_arena,ins_new) {"function":"hlist_v1_load"}
  destination_empty:bool = compare.eq(destination,zero)
  new_token:u64 = int.add.wrap(ins_new,one)
  chain_valid:bool = call(ins_arena,ins_old,zero,new_token) {"function":"hlist_v1_chain"}
  admitted:bool = bool.and(destination_empty,chain_valid)
  branch admitted move(ins_arena,ins_old,ins_new,new_token) invalid()
block move(move_arena:mutbuf,move_old:u64,move_new:u64,move_new_token:u64)
  first:u64 = call(move_arena,move_old) {"function":"hlist_v1_load"}
  new_written:u64 = call(move_arena,move_new,first) {"function":"hlist_v1_store"}
  move_zero:u64 = const() {"value":0}
  has_first:bool = compare.ne(first,move_zero)
  branch has_first backlink(move_arena,move_old,move_new_token,first) clear(move_arena,move_old)
block backlink(back_arena:mutbuf,back_old:u64,back_new_token:u64,back_first:u64)
  seven:u64 = const() {"value":7}
  first_pprev_at:u64 = int.add.wrap(back_first,seven)
  first_pprev_written:u64 = call(back_arena,first_pprev_at,back_new_token) {"function":"hlist_v1_store"}
  jump clear(back_arena,back_old)
block clear(clear_arena:mutbuf,clear_old:u64)
  clear_zero:u64 = const() {"value":0}
  old_written:u64 = call(clear_arena,clear_old,clear_zero) {"function":"hlist_v1_store"}
  ret(clear_zero)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end

fn native_linux_hlist_empty_v1(arena:mutbuf,head:u64) -> (u64) effects(read,trap) entry(start)
block start(arena:mutbuf,head:u64)
  valid:bool = call(arena,head) {"function":"hlist_v1_valid"}
  branch valid inspect(arena,head) invalid()
block inspect(ins_arena:mutbuf,ins_head:u64)
  first:u64 = call(ins_arena,ins_head) {"function":"hlist_v1_load"}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  is_null:bool = compare.eq(first,zero)
  result:u64 = select(is_null,one,zero)
  ret(result)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end

fn native_linux_hlist_unhashed_v1(arena:mutbuf,node:u64) -> (u64) effects(read,trap) entry(start)
block start(arena:mutbuf,node:u64)
  valid:bool = call(arena,node) {"function":"hlist_v1_valid"}
  branch valid inspect(arena,node) invalid()
block inspect(ins_arena:mutbuf,ins_node:u64)
  eight:u64 = const() {"value":8}
  pprev_at:u64 = int.add.wrap(ins_node,eight)
  pprev:u64 = call(ins_arena,pprev_at) {"function":"hlist_v1_load"}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  is_null:bool = compare.eq(pprev,zero)
  result:u64 = select(is_null,one,zero)
  ret(result)
block invalid()
  error:u64 = const() {"value":18446744073709551594}
  ret(error)
end
'''

def render() -> str:
    parent = (ROOT / "src/linux_list_v1.hepta").read_text()
    start = parent.index("fn list_v1_valid(")
    end = parent.index("fn list_v1_links(")
    helpers = parent[start:end]
    assert helpers.count("\nend\n") == 3
    helpers = helpers.replace("list_v1_", "hlist_v1_")
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
            + "exports(" + ",".join(EXPORTS) + ")\n"
            + helpers + "\n".join(line for line in BODY.splitlines() if line) + "\n")

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    output = ROOT / "src/linux_hlist_v1.hepta"
    source = render()
    if args.check:
        if output.read_text() != source:
            raise SystemExit("Generated HIA hlist source differs")
        print("HIA hlist source is reproducible")
    else:
        output.write_text(source)

if __name__ == "__main__":
    main()
