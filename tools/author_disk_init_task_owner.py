#!/usr/bin/env python3
"""Author the inactive initial-task context owner and its conditional source proof.

Only text/JSON reproduction, frozen-input readback and restricted source/AST
checks are performed. No compiler, HIA interpreter, native object, library,
prelink entry, guest or privileged operation is invoked.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "hepta.hia.program.link-views.v1"
COORDINATOR_PROFILE = "hepta.hia.program.disjoint.v1"
METADATA_EXPORTS = ("native_disk_init_task_owner_preflight", "native_disk_init_task_owner_publish", "native_disk_init_task_owner_retire")
COORDINATOR_EXPORT = "native_disk_init_task_owner_start"
SOURCE_PATH = "src/disk_init_task_owner.hepta"
COORDINATOR_PATH = "src/disk_init_task_owner_start.hepta"
ABI_PATH = "compatibility/disk-init-task-owner-abi.json"
PROOF_PATH = "compatibility/disk-init-task-owner-static-proof.json"
DOC_PATH = "docs/disk-init-task-owner.md"
AUTHOR_PATH = "tools/author_disk_init_task_owner.py"
BASE_COMMIT = "a5565fa78522b6c6a9664196ef91a9d376ded00f"
PINNED = json.loads(r'''{
  "arch/x86_64/disk_init_boot.S": {
    "bytes": 22101,
    "sha256": "6f7a99506b8b09f75a577c0a24078073077e515ff686ba341ab2f99e5a71ea0f",
    "git_blob": "1d47d0f3d0ad61a241a55cf111b840a7236d21a5"
  },
  "compatibility/disk-init-callback-observe-abi.json": {
    "bytes": 2398,
    "sha256": "5038c0aeae0eced90cafd81b15b9ff823a0eb46b70e75febab99248a347713cf",
    "git_blob": "3bdfb0cced9e5ea0268ae9d312409208fda64da8"
  },
  "compatibility/disk-init-context-start-abi.json": {
    "bytes": 1879,
    "sha256": "e23530a47b3565c9b3c5cb0ab48caa5b0f8bb2f2f67a9d82ec8b97fee4a82899",
    "git_blob": "2ab0485d96776538045a60bfb50c7d5ddfcc9502"
  },
  "compatibility/disk-init-exit-publish-abi.json": {
    "bytes": 2040,
    "sha256": "478f19f11d7f58839c66dae26e2e47c1c95928b0ea20fc17ae1ea8b7faf71121",
    "git_blob": "53846bd15d75648c3eaea9d0e3de4e8abd656353"
  },
  "compatibility/disk-init-user-context-abi.json": {
    "bytes": 3203,
    "sha256": "6a7f7b7f97bbec20efa2851737ac8c3f6646f075966c66566a9cfa9afc6820b5",
    "git_blob": "2c000c03318e167ca5d43b0ce44298250f16b912"
  },
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "src/disk_init_callback_observe.hepta": {
    "bytes": 5660,
    "sha256": "492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287",
    "git_blob": "da12aaf08afc353e030d48fc2fdebb13d1dd4b9b"
  },
  "src/disk_init_context_start.hepta": {
    "bytes": 5360,
    "sha256": "a6c42a597a325d8ea8a4a365c7fec35c2e50c3f49ca3b77282ecf838e3d53048",
    "git_blob": "8f7cba8d3a6d1f0301041acc056d7a5f0c64f0d7"
  },
  "src/disk_init_exec_start.hepta": {
    "bytes": 7916,
    "sha256": "6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957",
    "git_blob": "fcc21221e7b030fe9ddcc40eb42027a6b99b18b6"
  },
  "src/disk_init_user_context.hepta": {
    "bytes": 16663,
    "sha256": "6667fdca8812dfa71fdeeb2200d0aee1ddcf7cdd586d7ef84fc2cec9bf995bb3",
    "git_blob": "7f0989ec96c25358a83a5104fb25cdef1fbd599f"
  },
  "src/x86_vfs_frame_bridge.hepta": {
    "bytes": 154519,
    "sha256": "3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778",
    "git_blob": "708348358e4854bbc9d9db8bd04e4dc107337e72"
  },
  "tools/build_disk_init_runtime.py": {
    "bytes": 132238,
    "sha256": "e9e556c9c5028faa12814b818227d9de5391484802adf27ca9c97d59e4cb9032",
    "git_blob": "24d28b92b8632e2453de290613e2b689262e2bad"
  }
}''')

METADATA_PREFIX = r'''hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf
exports(native_disk_init_task_owner_preflight,native_disk_init_task_owner_publish,native_disk_init_task_owner_retire)
fn native_disk_init_task_owner_preflight(request:readbuf,late:readbuf,owner:readbuf) -> (u32) effects(read,trap) entry(start)
block start(request:readbuf,late:readbuf,owner:readbuf)
  rn:usize = buffer.len(request)
  ln:usize = buffer.len(late)
  on:usize = buffer.len(owner)
  rw:usize = const() {"value":80}
  lw:usize = const() {"value":1280}
  ow:usize = const() {"value":128}
  re:bool = compare.eq(rn,rw)
  le:bool = compare.eq(ln,lw)
  oe:bool = compare.eq(on,ow)
  first:bool = bool.and(re,le)
  all:bool = bool.and(first,oe)
  branch all request_check(request,late,owner) bad_shape()
block request_check(r:readbuf,l:readbuf,o:readbuf)
  valid:bool = call(r) {"function":"context_request_valid"}
  branch valid late_binding(r,l,o) bad_request()
block late_binding(r1:readbuf,l1:readbuf,o1:readbuf)
  valid1:bool = call(r1) {"function":"owner_late_binding_valid"}
  branch valid1 startup(r1,l1,o1) bad_late_binding()
block startup(r2:readbuf,l2:readbuf,o2:readbuf)
  valid2:bool = call(l2) {"function":"owner_startup_valid"}
  branch valid2 context_empty(l2,o2) bad_startup()
block context_empty(l3:readbuf,o3:readbuf)
  zero_at:usize = const() {"value":0}
  span:usize = const() {"value":200}
  empty:bool = call(l3,zero_at,span) {"function":"owner_zero"}
  branch empty target_empty(l3,o3) dirty_context()
block target_empty(l4:readbuf,o4:readbuf)
  first4:usize = const() {"value":0}
  size4:usize = const() {"value":128}
  empty4:bool = call(o4,first4,size4) {"function":"owner_zero"}
  branch empty4 observation_empty(l4) busy_owner()
block observation_empty(l5:readbuf)
  first5:usize = const() {"value":1264}
  size5:usize = const() {"value":16}
  empty5:bool = call(l5,first5,size5) {"function":"owner_zero"}
  branch empty5 success() dirty_observations()
block success()
  ok:u32 = const() {"value":0}
  ret(ok)
block bad_shape()
  s1:u32 = const() {"value":1}
  ret(s1)
block bad_request()
  s2:u32 = const() {"value":2}
  ret(s2)
block bad_startup()
  s3:u32 = const() {"value":3}
  ret(s3)
block dirty_context()
  s4:u32 = const() {"value":4}
  ret(s4)
block busy_owner()
  s5:u32 = const() {"value":5}
  ret(s5)
block dirty_observations()
  s6:u32 = const() {"value":6}
  ret(s6)
block bad_late_binding()
  s7:u32 = const() {"value":7}
  ret(s7)
end
fn owner_late_binding_valid(request:readbuf) -> (bool) effects(read,trap) entry(start)
block start(request:readbuf)
  end_at:usize = const() {"value":16}
  context_at:usize = const() {"value":48}
  stack_at:usize = const() {"value":32}
  top_at:usize = const() {"value":40}
  callback_at:usize = const() {"value":24}
  irq_callback_at:usize = const() {"value":64}
  irq_state_at:usize = const() {"value":72}
  end:u64 = call(request,end_at) {"function":"context_read"}
  base:u64 = call(request,context_at) {"function":"context_read"}
  stack:u64 = call(request,stack_at) {"function":"context_read"}
  top:u64 = call(request,top_at) {"function":"context_read"}
  callback:u64 = call(request,callback_at) {"function":"context_read"}
  irq_callback:u64 = call(request,irq_callback_at) {"function":"context_read"}
  irq_state:u64 = call(request,irq_state_at) {"function":"context_read"}
  span:u64 = const() {"value":1280}
  maximum:u64 = int.sub.wrap(end,span)
  fits:bool = compare.le(base,maximum)
  branch fits disjoint(base,stack,top,callback,irq_callback,irq_state) invalid()
block disjoint(b:u64,s:u64,t:u64,c:u64,ic:u64,is:u64)
  span1:u64 = const() {"value":1280}
  last:u64 = int.add.wrap(b,span1)
  irq_span:u64 = const() {"value":256}
  irq_last:u64 = int.add.wrap(is,irq_span)
  stack_before:bool = compare.le(t,b)
  stack_after:bool = compare.ge(s,last)
  stack_clear:bool = bool.or(stack_before,stack_after)
  callback_before:bool = compare.lt(c,b)
  callback_after:bool = compare.ge(c,last)
  callback_clear:bool = bool.or(callback_before,callback_after)
  irq_callback_before:bool = compare.lt(ic,b)
  irq_callback_after:bool = compare.ge(ic,last)
  irq_callback_clear:bool = bool.or(irq_callback_before,irq_callback_after)
  irq_before:bool = compare.le(irq_last,b)
  irq_after:bool = compare.ge(is,last)
  irq_clear:bool = bool.or(irq_before,irq_after)
  a:bool = bool.and(stack_clear,callback_clear)
  b1:bool = bool.and(irq_callback_clear,irq_clear)
  good:bool = bool.and(a,b1)
  ret(good)
block invalid()
  no:bool = const() {"value":false}
  ret(no)
end
fn owner_startup_word(late:readbuf,offset:usize) -> (u64) effects(read,trap) entry(start)
block start(late:readbuf,offset:usize)
  base:usize = const() {"value":464}
  at:usize = int.add.wrap(base,offset)
  value:u64 = call(late,at) {"function":"context_read"}
  ret(value)
end
fn owner_zero(root:readbuf,first:usize,count:usize) -> (bool) effects(read,trap) entry(start)
block start(root:readbuf,first:usize,count:usize)
  z:usize = const() {"value":0}
  jump loop(root,first,count,z)
block loop(r:readbuf,f:usize,n:usize,i:usize)
  more:bool = compare.lt(i,n)
  branch more byte(r,f,n,i) valid()
block byte(r1:readbuf,f1:usize,n1:usize,i1:usize)
  at:usize = int.add.wrap(f1,i1)
  b:u8 = buffer.load(r1,at)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(b,zero)
  branch empty advance(r1,f1,n1,i1) invalid()
block advance(r2:readbuf,f2:usize,n2:usize,i2:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(i2,one)
  jump loop(r2,f2,n2,next)
block valid()
  yes:bool = const() {"value":true}
  ret(yes)
block invalid()
  no:bool = const() {"value":false}
  ret(no)
end
fn native_disk_init_task_owner_publish(request:readbuf,late:readbuf,owner:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(request:readbuf,late:readbuf,owner:mutbuf)
  context_at:usize = const() {"value":48}
  stack_at:usize = const() {"value":32}
  top_at:usize = const() {"value":40}
  callback_at:usize = const() {"value":24}
  entry_at:usize = const() {"value":464}
  rsp_at:usize = const() {"value":536}
  context:u64 = call(request,context_at) {"function":"context_read"}
  stack:u64 = call(request,stack_at) {"function":"context_read"}
  top:u64 = call(request,top_at) {"function":"context_read"}
  callback:u64 = call(request,callback_at) {"function":"context_read"}
  entry:u64 = call(late,entry_at) {"function":"context_read"}
  rsp:u64 = call(late,rsp_at) {"function":"context_read"}
  frame_offset:u64 = const() {"value":32}
  slot_offset:u64 = const() {"value":192}
  frame:u64 = int.add.wrap(context,frame_offset)
  slot:u64 = int.add.wrap(context,slot_offset)
  jump commit(owner,context,stack,top,slot,callback,frame,entry,rsp)
block commit(o:mutbuf,c:u64,s:u64,t:u64,cs:u64,cb:u64,f:u64,ip:u64,sp:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  at8:usize = const() {"value":8}
  wrote8:u32 = call(o,at8,one) {"function":"owner_write"}
  at16:usize = const() {"value":16}
  wrote16:u32 = call(o,at16,one) {"function":"owner_write"}
  at24:usize = const() {"value":24}
  wrote24:u32 = call(o,at24,one) {"function":"owner_write"}
  at32:usize = const() {"value":32}
  wrote32:u32 = call(o,at32,one) {"function":"owner_write"}
  at40:usize = const() {"value":40}
  wrote40:u32 = call(o,at40,one) {"function":"owner_write"}
  at48:usize = const() {"value":48}
  wrote48:u32 = call(o,at48,zero) {"function":"owner_write"}
  at56:usize = const() {"value":56}
  wrote56:u32 = call(o,at56,zero) {"function":"owner_write"}
  at64:usize = const() {"value":64}
  wrote64:u32 = call(o,at64,c) {"function":"owner_write"}
  at72:usize = const() {"value":72}
  wrote72:u32 = call(o,at72,s) {"function":"owner_write"}
  at80:usize = const() {"value":80}
  wrote80:u32 = call(o,at80,t) {"function":"owner_write"}
  at88:usize = const() {"value":88}
  wrote88:u32 = call(o,at88,cs) {"function":"owner_write"}
  at96:usize = const() {"value":96}
  wrote96:u32 = call(o,at96,cb) {"function":"owner_write"}
  at104:usize = const() {"value":104}
  wrote104:u32 = call(o,at104,f) {"function":"owner_write"}
  at112:usize = const() {"value":112}
  wrote112:u32 = call(o,at112,ip) {"function":"owner_write"}
  at120:usize = const() {"value":120}
  wrote120:u32 = call(o,at120,sp) {"function":"owner_write"}
  magic:u64 = const() {"value":3544428904968177992}
  at0:usize = const() {"value":0}
  wrote0:u32 = call(o,at0,magic) {"function":"owner_write"}
  ok:u32 = const() {"value":0}
  ret(ok)
end
fn owner_write(root:mutbuf,offset:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(root:mutbuf,offset:usize,value:u64)
  z:usize = const() {"value":0}
  jump loop(root,offset,value,z)
block loop(r:mutbuf,o:usize,v:u64,i:usize)
  bound:usize = const() {"value":8}
  more:bool = compare.lt(i,bound)
  branch more byte(r,o,v,i) done()
block byte(r1:mutbuf,o1:usize,v1:u64,i1:usize)
  at:usize = int.add.wrap(o1,i1)
  eight:usize = const() {"value":8}
  bits:usize = int.mul.wrap(i1,eight)
  shift:u64 = int.cast(bits) {"mode":"wrap"}
  part:u64 = int.shr.checked(v1,shift)
  octet:u8 = int.cast(part) {"mode":"wrap"}
  _ = buffer.store(r1,at,octet)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(i1,one)
  jump loop(r1,o1,v1,next)
block done()
  ok:u32 = const() {"value":0}
  ret(ok)
end
fn native_disk_init_task_owner_retire(expected:readbuf,terminal:readbuf,current:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(expected:readbuf,terminal:readbuf,current:mutbuf)
  en:usize = buffer.len(expected)
  tn:usize = buffer.len(terminal)
  cn:usize = buffer.len(current)
  owner_size:usize = const() {"value":128}
  terminal_size:usize = const() {"value":32}
  ee:bool = compare.eq(en,owner_size)
  te:bool = compare.eq(tn,terminal_size)
  ce:bool = compare.eq(cn,owner_size)
  pair:bool = bool.and(ee,te)
  shape:bool = bool.and(pair,ce)
  branch shape expected_check(expected,terminal,current) bad_shape()
block expected_check(e:readbuf,t:readbuf,c:mutbuf)
  valid:bool = call(e) {"function":"owner_bound_record_valid"}
  branch valid compare_current(e,t,c) invalid_expected()
block compare_current(e1:readbuf,t1:readbuf,c1:mutbuf)
  same:bool = call(e1,c1) {"function":"owner_expected_matches"}
  branch same terminal_check(t1,c1) stale()
block terminal_check(t2:readbuf,c2:mutbuf)
  stopped:bool = call(t2) {"function":"owner_terminal_valid"}
  branch stopped commit(c2) invalid_terminal()
block commit(c3:mutbuf)
  state_at:usize = const() {"value":16}
  terminal_state:u64 = const() {"value":2}
  written:u32 = call(c3,state_at,terminal_state) {"function":"owner_write"}
  ok:u32 = const() {"value":0}
  ret(ok)
block bad_shape()
  s1:u32 = const() {"value":1}
  ret(s1)
block invalid_expected()
  s8:u32 = const() {"value":8}
  ret(s8)
block stale()
  s9:u32 = const() {"value":9}
  ret(s9)
block invalid_terminal()
  s10:u32 = const() {"value":10}
  ret(s10)
end
fn owner_expected_matches(expected:readbuf,current:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(expected:readbuf,current:mutbuf)
  z:usize = const() {"value":0}
  jump loop(expected,current,z)
block loop(e:readbuf,c:mutbuf,i:usize)
  bound:usize = const() {"value":128}
  more:bool = compare.lt(i,bound)
  branch more byte(e,c,i) valid()
block byte(e1:readbuf,c1:mutbuf,i1:usize)
  a:u8 = buffer.load(e1,i1)
  b:u8 = buffer.load(c1,i1)
  same:bool = compare.eq(a,b)
  branch same advance(e1,c1,i1) invalid()
block advance(e2:readbuf,c2:mutbuf,i2:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(i2,one)
  jump loop(e2,c2,next)
block valid()
  yes:bool = const() {"value":true}
  ret(yes)
block invalid()
  no:bool = const() {"value":false}
  ret(no)
end
fn owner_terminal_valid(terminal:readbuf) -> (bool) effects(read,trap) entry(start)
block start(terminal:readbuf)
  p0:usize = const() {"value":0}
  p8:usize = const() {"value":8}
  p16:usize = const() {"value":16}
  p24:usize = const() {"value":24}
  state:u64 = call(terminal,p0) {"function":"context_read"}
  status:u64 = call(terminal,p8) {"function":"context_read"}
  number:u64 = call(terminal,p16) {"function":"context_read"}
  cleanup:u64 = call(terminal,p24) {"function":"context_read"}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  byte_max:u64 = const() {"value":255}
  exit_thread:u64 = const() {"value":60}
  exit_group:u64 = const() {"value":231}
  cleaned:bool = compare.eq(cleanup,zero)
  failed:bool = compare.ne(cleanup,zero)
  success_state:bool = compare.eq(state,one)
  failure_state:bool = compare.eq(state,two)
  good_success:bool = bool.and(cleaned,success_state)
  good_failure:bool = bool.and(failed,failure_state)
  terminal_state:bool = bool.or(good_success,good_failure)
  bounded_status:bool = compare.le(status,byte_max)
  thread:bool = compare.eq(number,exit_thread)
  group:bool = compare.eq(number,exit_group)
  recognized:bool = bool.or(thread,group)
  a:bool = bool.and(terminal_state,bounded_status)
  valid:bool = bool.and(a,recognized)
  ret(valid)
end
fn owner_bound_record_valid(record:readbuf) -> (bool) effects(read,trap) entry(start)
block start(record:readbuf)
  p0:usize = const() {"value":0}
  w0:u64 = call(record,p0) {"function":"context_read"}
  p8:usize = const() {"value":8}
  w8:u64 = call(record,p8) {"function":"context_read"}
  p16:usize = const() {"value":16}
  w16:u64 = call(record,p16) {"function":"context_read"}
  p24:usize = const() {"value":24}
  w24:u64 = call(record,p24) {"function":"context_read"}
  p32:usize = const() {"value":32}
  w32:u64 = call(record,p32) {"function":"context_read"}
  p40:usize = const() {"value":40}
  w40:u64 = call(record,p40) {"function":"context_read"}
  p48:usize = const() {"value":48}
  w48:u64 = call(record,p48) {"function":"context_read"}
  p56:usize = const() {"value":56}
  w56:u64 = call(record,p56) {"function":"context_read"}
  p64:usize = const() {"value":64}
  w64:u64 = call(record,p64) {"function":"context_read"}
  p72:usize = const() {"value":72}
  w72:u64 = call(record,p72) {"function":"context_read"}
  p80:usize = const() {"value":80}
  w80:u64 = call(record,p80) {"function":"context_read"}
  p88:usize = const() {"value":88}
  w88:u64 = call(record,p88) {"function":"context_read"}
  p96:usize = const() {"value":96}
  w96:u64 = call(record,p96) {"function":"context_read"}
  p104:usize = const() {"value":104}
  w104:u64 = call(record,p104) {"function":"context_read"}
  p112:usize = const() {"value":112}
  w112:u64 = call(record,p112) {"function":"context_read"}
  p120:usize = const() {"value":120}
  w120:u64 = call(record,p120) {"function":"context_read"}
  magic_word:u64 = const() {"value":3544428904968177992}
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  magic_ok:bool = compare.eq(w0,magic_word)
  version_ok:bool = compare.eq(w8,one)
  state_ok:bool = compare.eq(w16,one)
  incarnation_ok:bool = compare.eq(w24,one)
  tid_ok:bool = compare.eq(w32,one)
  tgid_ok:bool = compare.eq(w40,one)
  ppid_ok:bool = compare.eq(w48,zero)
  parent_ok:bool = compare.eq(w56,zero)
  h0:bool = bool.and(magic_ok,version_ok)
  h1:bool = bool.and(state_ok,incarnation_ok)
  h2:bool = bool.and(tid_ok,tgid_ok)
  h3:bool = bool.and(ppid_ok,parent_ok)
  h4:bool = bool.and(h0,h1)
  h5:bool = bool.and(h2,h3)
  header:bool = bool.and(h4,h5)
  branch header geometry(w64,w72,w80,w88,w96,w104,w112,w120) invalid()
block geometry(context:u64,stack:u64,top:u64,slot:u64,callback:u64,frame:u64,entry:u64,rsp:u64)
  low:u64 = const() {"value":1048576}
  high:u64 = const() {"value":6156288}
  latest:u64 = const() {"value":6155008}
  mask:u64 = const() {"value":15}
  z:u64 = const() {"value":0}
  context_low:bool = compare.ge(context,low)
  context_high:bool = compare.le(context,latest)
  stack_low:bool = compare.ge(stack,low)
  top_high:bool = compare.le(top,high)
  stack_order:bool = compare.gt(top,stack)
  context_bits:u64 = bit.and(context,mask)
  stack_bits:u64 = bit.and(stack,mask)
  top_bits:u64 = bit.and(top,mask)
  context_aligned:bool = compare.eq(context_bits,z)
  stack_aligned:bool = compare.eq(stack_bits,z)
  top_aligned:bool = compare.eq(top_bits,z)
  a0:bool = bool.and(context_low,context_high)
  a1:bool = bool.and(stack_low,top_high)
  a2:bool = bool.and(stack_order,context_aligned)
  a3:bool = bool.and(stack_aligned,top_aligned)
  a4:bool = bool.and(a0,a1)
  a5:bool = bool.and(a2,a3)
  valid:bool = bool.and(a4,a5)
  branch valid relations(context,stack,top,slot,callback,frame,entry,rsp) invalid()
block relations(c:u64,s:u64,t:u64,cs:u64,cb:u64,f:u64,ip:u64,sp:u64)
  context_span:u64 = const() {"value":1280}
  frame_at:u64 = const() {"value":32}
  slot_at:u64 = const() {"value":192}
  stack_span:u64 = const() {"value":262144}
  low1:u64 = const() {"value":1048576}
  high1:u64 = const() {"value":6156288}
  code_first:u64 = const() {"value":1073741824}
  code_last:u64 = const() {"value":1073745920}
  expected_rsp:u64 = const() {"value":1073753920}
  last:u64 = int.add.wrap(c,context_span)
  expected_frame:u64 = int.add.wrap(c,frame_at)
  expected_slot:u64 = int.add.wrap(c,slot_at)
  actual_stack:u64 = int.sub.wrap(t,s)
  frame_ok:bool = compare.eq(f,expected_frame)
  slot_ok:bool = compare.eq(cs,expected_slot)
  stack_ok:bool = compare.eq(actual_stack,stack_span)
  stack_before:bool = compare.le(t,c)
  stack_after:bool = compare.ge(s,last)
  separate:bool = bool.or(stack_before,stack_after)
  callback_low:bool = compare.ge(cb,low1)
  callback_high:bool = compare.lt(cb,high1)
  callback_left:bool = compare.lt(cb,c)
  callback_right:bool = compare.ge(cb,last)
  context_outside:bool = bool.or(callback_left,callback_right)
  callback_stack_left:bool = compare.lt(cb,s)
  callback_stack_right:bool = compare.ge(cb,t)
  stack_outside:bool = bool.or(callback_stack_left,callback_stack_right)
  entry_low:bool = compare.ge(ip,code_first)
  entry_high:bool = compare.lt(ip,code_last)
  rsp_ok:bool = compare.eq(sp,expected_rsp)
  b0:bool = bool.and(frame_ok,slot_ok)
  b1:bool = bool.and(stack_ok,separate)
  b2:bool = bool.and(callback_low,callback_high)
  b3:bool = bool.and(context_outside,stack_outside)
  b4:bool = bool.and(entry_low,entry_high)
  b5:bool = bool.and(b0,b1)
  b6:bool = bool.and(b2,b3)
  b7:bool = bool.and(b4,rsp_ok)
  b8:bool = bool.and(b5,b6)
  good:bool = bool.and(b8,b7)
  ret(good)
block invalid()
  no:bool = const() {"value":false}
  ret(no)
end
'''

COORDINATOR = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_task_owner_start)
import native_disk_init_task_owner_preflight(readbuf,readbuf,readbuf) -> (u32) effects(read,trap)
import native_disk_init_context_start(readbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_disk_init_task_owner_publish(readbuf,readbuf,mutbuf) -> (u32) effects(read,write,trap)
fn native_disk_init_task_owner_start(request:readbuf,late:mutbuf,owner:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(request:readbuf,late:mutbuf,owner:mutbuf)
  read_late:readbuf = borrow.read(late)
  read_owner:readbuf = borrow.read(owner)
  checked:u32 = call(request,read_late,read_owner) {"function":"native_disk_init_task_owner_preflight"}
  _ = loan.end(read_owner)
  _ = loan.end(read_late)
  zero:u32 = const() {"value":0}
  allowed:bool = compare.eq(checked,zero)
  branch allowed invoke(request,late,owner) refused(checked)
block refused(status:u32)
  wide:u64 = int.cast(status) {"mode":"wrap"}
  base:u64 = const() {"value":65536}
  result:u64 = int.add.wrap(wide,base)
  ret(result)
block invoke(r:readbuf,l:mutbuf,o:mutbuf)
  status64:u64 = call(r,l) {"function":"native_disk_init_context_start"}
  zero64:u64 = const() {"value":0}
  okay:bool = compare.eq(status64,zero64)
  branch okay publish(r,l,o) provider_refused(status64)
block provider_refused(diagnostic:u64)
  ret(diagnostic)
block publish(r1:readbuf,l1:mutbuf,o1:mutbuf)
  stable:readbuf = borrow.read(l1)
  done:u32 = call(r1,stable,o1) {"function":"native_disk_init_task_owner_publish"}
  _ = loan.end(stable)
  returned:u64 = int.cast(done) {"mode":"wrap"}
  ret(returned)
end
'''

ABI_TEMPLATE = r'''{
  "schema": "heptakernel.disk-init-task-owner-abi.v1",
  "status": "INACTIVE_SOURCE_ONLY_CONDITIONAL_BOOT_PRODUCER",
  "source": "src/disk_init_task_owner.hepta",
  "coordinator_source": "src/disk_init_task_owner_start.hepta",
  "metadata_profile": "hepta.hia.program.link-views.v1",
  "coordinator_profile": "hepta.hia.program.disjoint.v1",
  "author": "tools/author_disk_init_task_owner.py",
  "basis_commit": "a5565fa78522b6c6a9664196ef91a9d376ded00f",
  "exports": [
    {
      "name": "native_disk_init_task_owner_preflight",
      "parameters": [
        "readbuf",
        "readbuf",
        "readbuf"
      ],
      "root_bytes": [
        80,
        1280,
        128
      ],
      "result": "u32",
      "effects": [
        "read",
        "trap"
      ],
      "machine_argument_words": 6
    },
    {
      "name": "native_disk_init_task_owner_publish",
      "parameters": [
        "readbuf",
        "readbuf",
        "mutbuf"
      ],
      "root_bytes": [
        80,
        1280,
        128
      ],
      "result": "u32",
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "machine_argument_words": 6,
      "conditional_entry": "Only after successful preflight and the unchanged context-start provider returning full u64 zero, with the same stable readonly request/startup and unchanged zero owner; no self-contained admission is claimed."
    },
    {
      "name": "native_disk_init_task_owner_retire",
      "parameters": [
        "readbuf",
        "readbuf",
        "mutbuf"
      ],
      "root_bytes": [
        128,
        32,
        128
      ],
      "result": "u32",
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "machine_argument_words": 6
    },
    {
      "name": "native_disk_init_task_owner_start",
      "parameters": [
        "readbuf",
        "mutbuf",
        "mutbuf"
      ],
      "root_bytes": [
        80,
        1280,
        128
      ],
      "result": "u64",
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "machine_argument_words": 6,
      "imports": [
        "native_disk_init_task_owner_preflight",
        "native_disk_init_context_start",
        "native_disk_init_task_owner_publish"
      ]
    }
  ],
  "record": {
    "bytes": 128,
    "magic_ascii": "HIATOW01",
    "magic_u64_decimal": "3544428904968177992",
    "version": 1,
    "words": [
      {
        "offset": 0,
        "name": "magic",
        "source": "written last"
      },
      {
        "offset": 8,
        "name": "version",
        "fixed": 1
      },
      {
        "offset": 16,
        "name": "state",
        "values": {
          "constructed_context_binding": 1,
          "terminal_metadata": 2
        }
      },
      {
        "offset": 24,
        "name": "task_incarnation",
        "fixed": 1,
        "meaning": "The one unreused boot allocation; the numeric tag does not authenticate its storage."
      },
      {
        "offset": 32,
        "name": "tid",
        "fixed": 1
      },
      {
        "offset": 40,
        "name": "tgid",
        "fixed": 1
      },
      {
        "offset": 48,
        "name": "ppid",
        "fixed": 0
      },
      {
        "offset": 56,
        "name": "parent_incarnation",
        "fixed": 0,
        "meaning": "No represented user-task parent; not an invented positive parent."
      },
      {
        "offset": 64,
        "name": "context_base",
        "source": "request+48"
      },
      {
        "offset": 72,
        "name": "syscall_stack_base",
        "source": "request+32"
      },
      {
        "offset": 80,
        "name": "syscall_stack_top",
        "source": "request+40"
      },
      {
        "offset": 88,
        "name": "captured_frame_slot",
        "source": "request+48+192, conditional on caller's fixed adjacency binding"
      },
      {
        "offset": 96,
        "name": "callback",
        "source": "request+24"
      },
      {
        "offset": 104,
        "name": "initial_frame",
        "source": "request+48+32"
      },
      {
        "offset": 112,
        "name": "initial_user_rip",
        "source": "late+464 (startup+0)"
      },
      {
        "offset": 120,
        "name": "initial_user_rsp",
        "source": "late+536 (startup+72)"
      }
    ],
    "mm_identity_included": false,
    "resource_limits_included": false,
    "capabilities_included": false,
    "reset_or_rebind_exported": false,
    "incarnation_wrap_or_advance": false,
    "storage_must_not_be_cleared_or_reused_until_machine_teardown": true,
    "state_does_not_prove_cpu_execution": true
  },
  "preflight": {
    "order": [
      "exact 80/1280/128 shapes",
      "unchanged context_request_valid",
      "additional whole-late numeric extent/disjointness",
      "unchanged startup predicates via fixed+464 reader",
      "late[0,200) all zero",
      "owner[0,128) all zero",
      "late[1264,1280) all zero"
    ],
    "ordinary_refusal_before_any_store": true,
    "original_context_empty_check_preserved_by_stronger_200_byte_zero_check": true,
    "additional_late_bytes": 1280,
    "late_outside_stack_and_callbacks_and_irq_state": true,
    "actual_pointer_equality_checked": false
  },
  "publication": {
    "all_six_dynamic_u64_values_captured_before_first_store": true,
    "write_word_offsets": [
      8,
      16,
      24,
      32,
      40,
      48,
      56,
      64,
      72,
      80,
      88,
      96,
      104,
      112,
      120,
      0
    ],
    "written_bytes": 128,
    "each_output_byte_written_once": true,
    "magic_written_last": true,
    "bytewise_nonatomic": true,
    "no_failure_status_after_commit_starts": true,
    "conditional_publish_returns": 0
  },
  "coordinator": {
    "provider": "native_disk_init_context_start",
    "provider_root_bytes": [
      80,
      1280
    ],
    "provider_result": "u64 zero/nonzero, no truncation or remapping",
    "all_fallible_metadata_checks_before_provider": true,
    "preflight_error_translation": "65536 + u32 preflight status (1..7)",
    "preflight_failure_preserves_all_roots": true,
    "provider_failure_preserves_owner128": true,
    "provider_failure_may_change_late_context_counter_and_status": true,
    "provider_failure_is_not_rolled_back": true,
    "late_provider_write_regions": [
      [
        0,
        192
      ],
      [
        1264,
        16
      ]
    ],
    "late_provider_preserved_startup": [
      464,
      88
    ],
    "conditional_owner_publication_only_after_full_u64_zero": true,
    "no_runtime_callsite_changed": true
  },
  "terminal": {
    "expected_and_current_full_bytes_compared": 128,
    "expected_must_be_constructed_binding": true,
    "process_root_bytes": 32,
    "process_fields": {
      "state": 0,
      "exit_status": 8,
      "syscall_number": 16,
      "cleanup_result": 24
    },
    "accepted_process_relation": "state1 iff cleanup result0; state2 iff cleanup result nonzero; exit_status<=255; syscall60 or231",
    "write_region": [
      16,
      8
    ],
    "new_state": 2,
    "all_other_owner_bytes_preserved": true,
    "ordinary_refusal_preserves_current": true,
    "readonly_inputs_preserved": true,
    "does_not_perform_descriptor_cleanup_or_mm_teardown": true,
    "component_authenticates_terminal_record_provenance": false
  },
  "statuses": {
    "success": 0,
    "shape_refused": 1,
    "original_request_refused": 2,
    "original_startup_refused": 3,
    "context_or_captured_slot_not_zero": 4,
    "owner_not_zero": 5,
    "context_start_observations_not_zero": 6,
    "whole_late_binding_refused": 7,
    "expected_owner_malformed_or_not_constructed": 8,
    "stale_expected_current_owner": 9,
    "terminal_process_record_malformed": 10
  },
  "transport": {
    "shared_readonly_roots_may_alias": true,
    "mutable_roots_disjoint_from_each_other_and_all_live_readonly_views": true,
    "root_stability_and_exclusive_mutable_ownership_required": true,
    "public_alias_runtime_check_added": false,
    "borrowed_views_do_not_escape": true
  },
  "caller_obligations": [
    "Bind owner128 to one new, supervisor-writable and nonexecutable, statically allocated kernel root. Do not accept a user-chosen pointer, buffer, PID, token, ready flag or capability value.",
    "Bind request80 and late1280 to the actual user_context_request and user_context-linked late aggregate; numeric fields are descriptive and cannot establish pointer identity by themselves.",
    "Use the same accepted ELF/startup/stack receipts produced on the existing successful boot path. This component preserves the existing context admission; it does not authenticate an ELF independently.",
    "Prove owner/request/late are disjoint from active stacks and reserved DMA/device/snapshot spans in the final linked image.",
    "Hold the existing one-BSP, no-concurrent-owner-writer boot/callback assumptions. Byte stores and expected/current comparisons are not atomic operations.",
    "Keep this allocation resident and unreused for the whole bounded boot task lifetime; no memset/reset or alternate identity setter is provided or authorized.",
    "Only resolve current task from the actual admitted frame and fixed kernel owner root. Callback observation counters and pointer equality alone are not task/MM generations.",
    "Treat task identity and MM/policy association separately. The existing live-child ledger and lifecycle v1 are unchanged and cannot be used as PID1 ownership."
  ],
  "future_hooks": {
    "boot": "Wrap the exact native_disk_init_context_start call after stack initialization and before GS/setup/timer/user entry; current source only, no callsite change.",
    "callback": "Require constructed owner state through a common outer dispatcher/current-frame resolver before every owned and fallback path; original callback_observe only records its scalar inputs.",
    "exit": "Consume the exact original process32 for both cleanup-success16 and cleanup-failure18 before handoff; do not hook only the success-only process_exit observer.",
    "exec": "No syscall59 replacement route exists. New accepted image/MM allocation and return-frame commit need a separate producer; do not alter this fixed initial-image descriptor.",
    "reuse": "No PID/task-slot reuse, scheduler rebinding or reset. A later generic identity/lifetime version must mint a new allocation incarnation from a real owner."
  },
  "scope": {
    "runtime_activation": false,
    "default_runtime_integrated": false,
    "actual_owner_allocation_bound": false,
    "task_authority_established": false,
    "current_task_resolution_implemented": false,
    "mm_authority_established": false,
    "rlimit_or_locked_vm_owner_established": false,
    "privileged_operations": false,
    "native_compiler_invocations": 0,
    "linker_invocations": 0,
    "native_subject_calls": 0,
    "native_libraries_loaded": 0,
    "prelink_entries_executed": 0,
    "guest_executions": 0,
    "source_model_calls": 0,
    "full_linux_acceptance": "HOLD"
  },
  "expected_metadata": {
    "status": "SOURCE_ABI_EXPECTATION_ONLY_NOT_NATIVE_OBSERVATION",
    "magic": "HIALVW01",
    "version": 1,
    "contract": 1,
    "metadata_component": {
      "records": 3,
      "bytes": 992,
      "ordered_exports": [
        {
          "name": "native_disk_init_task_owner_preflight",
          "parameters": [
            6,
            6,
            6
          ],
          "result": 3,
          "effects": 10
        },
        {
          "name": "native_disk_init_task_owner_publish",
          "parameters": [
            6,
            6,
            7
          ],
          "result": 3,
          "effects": 14
        },
        {
          "name": "native_disk_init_task_owner_retire",
          "parameters": [
            6,
            6,
            7
          ],
          "result": 3,
          "effects": 14
        }
      ]
    },
    "coordinator_component": {
      "exports": 1,
      "imports": 3,
      "records": 4,
      "bytes": 1312,
      "external_call_sites": 3,
      "result_type": 1,
      "effects": 14
    }
  }
}'''

DOCUMENT = r'''# Inactive initial-task context owner

This component adds a concrete source-level producer sequence for the one fixed
boot task. It does not change the runtime call graph. It does not establish
kernel authority merely because an input buffer contains a pointer, an integer
identity, or a valid record.

The two new HIA sources have separate roles:

* `src/disk_init_task_owner.hepta` contains a readonly preflight, a conditional
  publisher, and a checked metadata retirement operation.
* `src/disk_init_task_owner_start.hepta` calls that preflight, then the unchanged
  `native_disk_init_context_start`, and publishes the owner only after the
  provider returns a full 64-bit zero.

All new source operations are ordinary bounded data operations. The author
checks source identities, types, call edges and publication boundaries. No
compiler, native subject, prelink entry, library or guest is invoked by the
author. No callback return, privileged transition or VM transaction is added.

## Why a separate initial-task contract is necessary

The frozen terminal/wait ledger is a live-child relationship: it requires a
positive parent PID and a distinct positive child PID. The default frame bridge
instead returns PID/TGID 1 and PPID 0. Its existing 32-byte process record has
four words for terminal state, exit status, syscall number and cleanup result;
it contains neither a task incarnation nor an MM identity. The existing
live-child ledger and `task_mm_policy_lifetime` source remain unchanged.

This producer has no caller-supplied PID, parent PID, incarnation, capability,
ready flag or selected-task scalar. It produces TID/TGID 1, PPID and parent
incarnation 0, and the descriptive incarnation 1 for one unreused boot
allocation. The incarnation value alone has no authority. The allocation must
be bound by the actual trusted boot caller and remain resident and unreused.

Other task-view, task-lifecycle and active-task publications exist in the
repository. They have their own bounded fixture and caller-provenance
contracts. They are not automatically the owner of the default disk-init task.

## Exact public interfaces

| Export | Root shapes | Return | Purpose |
|---|---|---|---|
| `native_disk_init_task_owner_preflight` | readonly request 80, readonly late 1280, readonly owner 128 | u32 | Check all refusible metadata before the original provider |
| `native_disk_init_task_owner_publish` | readonly request 80, readonly late 1280, mutable owner 128 | u32 | Conditional, non-refusing publication after the proved source sequence |
| `native_disk_init_task_owner_retire` | readonly expected owner 128, readonly process terminal 32, mutable current owner 128 | u32 | Full-byte stale check and one-way terminal metadata |
| `native_disk_init_task_owner_start` | readonly request 80, mutable late 1280, mutable owner 128 | u64 | Preflight, actual original provider call, then conditional publication |

Every public entry uses six machine argument words. The metadata source uses
the released link-views profile; the coordinator uses the released disjoint
profile. These are source ABI declarations, not observed native metadata or
compiler qualification. The three metadata exports have effects masks 10, 14,
14 respectively; the coordinator and original context provider have mask 14.

The publisher is deliberately conditional. It is not an alternative admission
API: a caller must prove successful preflight, the same stable readonly request
and startup, the unchanged zero owner, and an actual zero result from the
original context provider. Its body has no ordinary refusal branch. Under
those preconditions it reads all six dynamic input words before its first
store, writes all 128 output bytes exactly once, and returns zero. Bounds traps
remain part of the HIA semantics; this conditional source derivation is not a
proof for arbitrary malformed direct publisher calls.

## Owner128 fields

The record is 16 little-endian u64 words. Its magic is `HIATOW01`, version 1.

| Offset | Field | Producer |
|---:|---|---|
| 0 | magic | Written last |
| 8 | version | 1 |
| 16 | state | 1 = constructed context binding; 2 = terminal metadata |
| 24 | task incarnation | 1, for this single unreused boot allocation |
| 32 | TID | 1 |
| 40 | TGID | 1 |
| 48 | PPID | 0 |
| 56 | parent incarnation | 0; no represented user-task parent |
| 64 | context base | request + 48 |
| 72 | syscall stack base | request + 32 |
| 80 | syscall stack top | request + 40 |
| 88 | captured-frame slot | context base + 192 |
| 96 | callback entry | request + 24 |
| 104 | initial frame | context base + 32 |
| 112 | initial user RIP | late + 464, the original startup entry |
| 120 | initial user RSP | late + 536, the original stack receipt |

State 1 describes a successfully constructed context binding. It does not
assert that a CPU has entered the task, that the task is currently running, or
that an MM, credential or resource-limit owner has been established.

The record contains no MM identity, DATA/MEMLOCK limits, locked-page count,
default-lock flag or capability state. Those must come from the separate
actual producer and ownership work. A future MM association must bind this
real allocation and an independently owned MM generation; the record must not
be relabelled as the old live-child ledger.

There is no replacement, task-switch, reset or rebind export. The constructor
requires an all-zero target. External clearing and reuse of the target are
forbidden caller actions; a zero test cannot detect an external erase or
authenticate a new lifetime. The task incarnation never wraps or advances in
this bounded profile. Normal retirement changes only the state word, and a
second retirement using a retired expected record is refused.

## Original provider preserved and checks before its writes

The original source is
`src/disk_init_context_start.hepta`, whose two roots are request80 and
late1280. It increments the call counter at late+1264 before calling
`native_disk_init_user_context` with request80, startup88 at late+464, and
context192 at late+0. It then saves the provider status at late+1272 and returns
the u32 status zero-extended to u64. The request and startup remain readonly.

The new preflight checks, in order:

1. Exact root lengths 80, 1280 and 128.
2. The original `context_request_valid` body, copied byte-for-byte.
3. The whole 1280-byte late numeric extent, disjoint from the declared syscall
   stack, callback addresses and IRQ-state extent.
4. The original startup predicates, with only the reader changed to add the
   fixed 464-byte base. Reversing that adaptation recovers the exact original
   `context_startup_valid` function.
5. All bytes in late[0,200) are zero, covering the original 192-byte output
   context and the existing adjacent captured-frame slot.
6. All 128 owner bytes are zero.
7. The original context-start call/status observation words at late[1264,1280)
   are zero, making this a one-attempt initial-boot producer.

The original readonly word reader and request validator are copied exactly.
The original context-zero requirement is retained by the stronger 200-byte
check. The additional whole-late check uses the already validated kernel-end,
stack and IRQ bounds; subtraction and pointer-offset addition have explicit
non-wrapping preconditions. These remain numeric consistency checks, not
actual pointer authentication.

A preflight failure preserves all roots and prevents the imported provider
call. Its private component statuses 1..7 become 65536+status in the
coordinator. The original provider's full u64 nonzero result is returned
unchanged. On provider failure, owner128 is unchanged, but late may already
contain the original updated counter and status. No outer zeroing or rollback
is performed. It would be incorrect to claim that every provider failure
preserves the full late root.

After actual provider success there is no additional ordinary metadata
validator that can refuse. The coordinator borrows the same late root
readonly and invokes the conditional publisher. The provider leaves startup88
unchanged, so the initial RIP/RSP publication uses the same admitted startup
words.

## Retirement and exact exit hook

The retirement operation first checks root shapes, then the expected
constructed-owner format, the complete 128-byte expected/current equality,
and the existing process32 terminal relation. It accepts only:

* syscall number 60 or 231;
* exit status in 0..255;
* state 1 together with cleanup result zero, or state 2 together with cleanup
  result nonzero.

Those predicates match the existing frame bridge's `exit_cleanup` publication.
All checks precede the only store operation. Success writes state 2 at
owner[16,24) and leaves the remaining 120 bytes unchanged. All ordinary
refusals preserve the whole current owner; readonly roots remain unchanged.

This is metadata retirement. It does not close descriptors, free an MM,
reclaim physical pages, publish a wait event, or prove the authenticity of a
supplied process record. The future caller must bind process32 to the actual
`system_context+79280` allocation and the owner to its unique kernel root.

The actual hook must cover both frame-bridge results: 16 for successful
descriptor cleanup and 18 for failed cleanup. Adding a hook only in assembly
`process_exit` would miss the latter, because the current callback sends 18
to the fatal path. The existing `native_disk_init_exit_publish` is an observer
that copies selected process fields; it neither revalidates the record nor
performs task/MM revocation.

A future dispatcher must validate current-owner selection before descriptor
cleanup and keep exclusive ownership through the terminal result and metadata
retirement. No concurrent publication or atomic transaction is supplied here.
Fatal exceptions before this ordinary terminal path still need a separate
safe owner/lifetime policy; the current machine-wide fail-stop is not general
Linux teardown.

## Actual allocation and entry binding still required

The current source component has no instruction that can discover the address
of a borrowed buffer. The caller's request contains numeric addresses, but
supplying those numbers with a buffer does not prove they refer to it.

A runtime integration therefore still has to establish all of the following
from the exact linked image and actual call sequence:

1. Allocate one new supervisor-writable, nonexecutable owner128 root with a
   fixed linker symbol; account for it in the runtime root inventory,
   reservation geometry, disjointness and stack proofs.
2. Bind request80 to the actual `user_context_request` and late1280 to the
   actual `user_context` late aggregate. Preserve the actual adjacent
   `captured_frame = user_context+192` and `initial_frame = user_context+32`
   relations. The existing reserved request word at +56 stays zero.
3. Preserve the complete accepted ELF/startup/physical-page/stack preparation
   route before the original context constructor. The complete image is the
   actual-size prefix at `startup+1256`, with size in runtime+160. A numeric
   entry or an ELF accounting record cannot substitute for that producer.
4. Bind the new owner-start call to the one initial-boot context call before
   GS, SYSCALL setup, timer activation and first user entry. Preserve the
   original provider and full-width status guard.
5. Resolve current task from the fixed kernel owner root and actual admitted
   entry frame before every owned usercopy and legacy fallback path. In the
   present first-entry callback prefix, captured frame and callback RSP are
   derived from syscall_top-160 and syscall_top-224. The existing observer
   records scalars without revalidation; its wrapping counter is not a task
   incarnation or MM generation.
6. Keep the one-BSP, non-nested, no-other-owner-writer assumptions explicit.
   This source provides neither synchronization nor a general scheduler.

The existing outer usercopy route already consumes three views. Adding a
fourth owner view would exceed the released six-word public transport. A
future outer owner-aware aggregate or separately bound guard call is needed;
the existing 122880-byte system root must not be silently reinterpreted or
extended into unproved padding. No such route or assembly change is included.

## Exec, reuse and policy boundaries

The current default dispatcher has no syscall59 image-replacement route.
`native_disk_init_exec_start` is the initial boot fetch/prepare sequence,
and the separate exec-image plan is still private preparation. A future
successful exec must keep task identity, establish a new real MM/image
allocation and generation, stage coherent policy/FD/frame state, then switch
the selected association in the actual commit path. This fixed initial-image
record cannot be edited to simulate that operation.

PID reuse, task-slot reuse and external clearing are outside this protocol.
They require a real allocator/lifetime producer and a new non-wrapping
incarnation, with old references retired before reuse. Comparing a pointer or
a constant tag is not an ABA or lifetime proof.

The default VM producer remains v1 until the separate migration is
integrated. Its publication words at 360/368/376 are reserved zero, so they
cannot be read or overwritten as if v2 global-epoch/heap fields were already
live. This owner source neither initializes that state nor activates syscall12.

No capability is inferred from PID1, numeric UID0 returns, or the Linux
resource-limit defaults. No DATA/MEMLOCK or locked_vm ownership is added.

## Evidence and claim boundary

The ABI and conditional proof record all frozen source dependencies, exact
helper derivation, typed source graph and write boundaries. Running the author
only reproduces text/JSON and performs static checks.

A source model may interpret the closed metadata entries with fully allocated
ordinary buffers. Calls to the conditional publisher model only its data
postcondition under stated assumptions. Substituting a provider double must
not be counted as execution of the original context provider or as runtime
qualification. The coordinator itself remains a source-level composition
until separately compiled, statically linked/bound and admitted through the
actual caller.

All source-only, model-only, compile-only and runtime claims must remain
separate. Full Linux acceptance remains HOLD.

## Pinned producer references

The investigation uses commit
[a5565fa78522b6c6a9664196ef91a9d376ded00f](https://github.com/TrillionniumFoundation/HeptaKernel/tree/a5565fa78522b6c6a9664196ef91a9d376ded00f).
The exact input bytes and Git blobs are recorded in the generated ABI/proof.

* [Initial boot call order and physical roots](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/arch/x86_64/disk_init_boot.S).
* [Original context coordinator](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/src/disk_init_context_start.hepta) and [context admission](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/src/disk_init_user_context.hepta).
* [Default PID constants, process record and exit cleanup](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/src/x86_vfs_frame_bridge.hepta).
* [Exact runtime image/root binding](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/tools/build_disk_init_runtime.py).
'''

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))

def frozen_inputs():
    result = {}
    for name, pin in sorted(PINNED.items()):
        path = ROOT / name
        require(path.is_file() and not path.is_symlink(), "missing regular source " + name)
        raw = path.read_bytes()
        require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
                and git_blob(raw) == pin["git_blob"], "frozen source differs: " + name)
        result[name] = raw
    return result

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")

def functions(source):
    text = source.decode("ascii") if isinstance(source, bytes) else source
    result = {}
    for match in re.finditer(r"(?ms)^fn (\w+)\(.*?^end\n", text):
        name, body = match[1], match[0]
        require(name not in result, "duplicate function " + name)
        result[name] = body
    require(result and text.count("\nfn ") + int(text.startswith("fn ")) == len(result),
            "incomplete function parsing")
    return result

def parameters(text):
    if not text:
        return []
    parsed = []
    for item in text.split(","):
        match = re.fullmatch(r"(\w+):(readbuf|mutbuf|usize|u64|u32|u8|bool)", item)
        require(match is not None, "invalid typed parameter: " + item)
        parsed.append(match.groups())
    require(len({name for name, _ in parsed}) == len(parsed), "duplicate parameter")
    return parsed

def arguments(text):
    return text.split(",") if text else []

def source_paths():
    return sorted(set(PINNED) | {AUTHOR_PATH, SOURCE_PATH, COORDINATOR_PATH, ABI_PATH, PROOF_PATH, DOC_PATH})

def static_graph(source, profile, exports, imports):
    """Resolve types and graph edges only; this is not a HIA interpreter."""
    bodies = functions(source)
    signatures = {name:dict(parameters=[('arg'+str(i),ty) for i,ty in enumerate(row[0])], result=row[1], effects=set(row[2]), external=True) for name,row in imports.items()}
    blocks_by_function = {}
    for name, body in bodies.items():
        header = re.fullmatch(r"fn (\w+)\((.*?)\) -> \((u64|u32|u8|bool|usize)\) effects\((.*?)\) entry\((\w+)\)",
                              body.splitlines()[0])
        require(header is not None and header[1] == name, "function signature " + name)
        require(name not in signatures, "function collides with an import " + name)
        signatures[name] = dict(parameters=parameters(header[2]), result=header[3],
                                effects=set(header[4].split(",")) if header[4] else set(),
                                entry=header[5])
        blocks = {}
        label = None
        for line in body.splitlines()[1:-1]:
            block = re.fullmatch(r"block (\w+)\((.*?)\)", line)
            if block:
                label = block[1]
                require(label not in blocks, "duplicate block " + name + "/" + label)
                blocks[label] = dict(parameters=parameters(block[2]), lines=[])
            else:
                require(label is not None and line.startswith("  "),
                        "instruction outside block " + name)
                blocks[label]["lines"].append(line)
        entry = signatures[name]["entry"]
        require(entry in blocks and blocks[entry]["parameters"] == signatures[name]["parameters"],
                "entry signature mismatch " + name)
        require(signatures[name]["effects"] <= {"read","write","trap"}, "unexpected source effect")
        blocks_by_function[name] = blocks

    calls, edges = [], []
    typed_instructions = 0
    for name, blocks in blocks_by_function.items():
        sig = signatures[name]
        for label, block in blocks.items():
            env = dict(block["parameters"])
            terminated = False
            loans = {}
            expired = set()

            def argtypes(text):
                names = arguments(text)
                require(all(value in env and value not in expired for value in names),
                        "undefined operand " + name + "/" + label + ": " + text)
                return [env[value] for value in names]

            def bind_edge(target, text):
                require(target in blocks, "unknown control-flow target " + target)
                require(argtypes(text) == [kind for _, kind in blocks[target]["parameters"]],
                        "control-flow types changed " + name + "/" + target)
                edges.append(dict(function=name, source=label, target=target))

            for line in block["lines"]:
                require(not terminated, "instruction after terminator " + name + "/" + label)
                jump = re.fullmatch(r"  jump (\w+)\((.*?)\)", line)
                branch = re.fullmatch(r"  branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)", line)
                ret = re.fullmatch(r"  ret\((.*?)\)", line)
                if jump:
                    bind_edge(jump[1], jump[2])
                    terminated = True
                    continue
                if branch:
                    require(branch[1] in env and env[branch[1]] == "bool", "non-bool branch")
                    bind_edge(branch[2], branch[3])
                    bind_edge(branch[4], branch[5])
                    terminated = True
                    continue
                if ret:
                    require(argtypes(ret[1]) == [sig["result"]], "return type changed")
                    terminated = True
                    continue
                instruction = re.fullmatch(
                    r"  (?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?", line)
                require(instruction is not None, "unknown instruction " + line)
                dst, kind, ignored, op, args, attrs_text = instruction.groups()
                attrs = json.loads(attrs_text) if attrs_text else {}
                types = argtypes(args)
                require(not any(value in loans.values() for value in arguments(args)), 'mutable parent access while borrowed')
                needed_effects = set()
                if op == "const":
                    require(not types and set(attrs) == {"value"}, "constant shape")
                    limits = dict(u64=2**64, usize=2**64, u32=2**32, u8=2**8, bool=2)
                    require(kind in limits and ((kind == "bool" and type(attrs["value"]) in (bool, int)
                            and attrs["value"] in (0, 1)) or (kind != "bool"
                            and type(attrs["value"]) is int and 0 <= attrs["value"] < limits[kind])), "constant bounds")
                    inferred = kind
                elif op == "call":
                    require(set(attrs) == {"function"} and attrs["function"] in signatures,
                            "unresolved or external call")
                    target = signatures[attrs["function"]]
                    require(types == [ty for _, ty in target["parameters"]], "call argument types")
                    inferred = target["result"]
                    needed_effects = target["effects"]
                    calls.append(dict(caller=name, block=label, callee=attrs["function"],external=attrs["function"] in imports))
                elif op == "borrow.read":
                    require(types == ["mutbuf"] and not attrs, "whole readonly borrow types")
                    require(dst not in loans, "duplicate active loan")
                    loans[dst] = arguments(args)[0]
                    inferred = "readbuf"
                    needed_effects = {"read"}
                elif op == "loan.end":
                    require(types == ["readbuf"] and not attrs and arguments(args)[0] in loans, "loan.end types/lifetime")
                    expired.add(arguments(args)[0])
                    del loans[arguments(args)[0]]
                    inferred = None
                elif op == "buffer.len":
                    require(types in (["readbuf"], ["mutbuf"]) and not attrs, "buffer.len types")
                    inferred = "usize"
                elif op == "buffer.load":
                    require(types in (["readbuf", "usize"], ["mutbuf", "usize"]) and not attrs, "buffer.load types")
                    inferred = "u8"
                    needed_effects = {"read", "trap"}
                elif op == "buffer.store":
                    require(types == ["mutbuf", "usize", "u8"] and not attrs, "buffer.store types")
                    inferred = None
                    needed_effects = {"write", "trap"}
                elif op.startswith("compare."):
                    require(op in {"compare.eq", "compare.ne", "compare.lt", "compare.le",
                                   "compare.gt", "compare.ge"}
                            and len(types) == 2 and types[0] == types[1]
                            and types[0] in {"u64", "u32", "u8", "usize", "bool"}
                            and not attrs, "comparison types")
                    inferred = "bool"
                elif op in {"bool.and", "bool.or"}:
                    require(types == ["bool", "bool"] and not attrs, "binary boolean types")
                    inferred = "bool"
                elif op == "bool.not":
                    require(types == ["bool"] and not attrs, "bool.not types")
                    inferred = "bool"
                elif op == "select":
                    require(len(types) == 3 and types[0] == "bool" and types[1] == types[2]
                            and types[1] in {"u64", "u32", "u8", "usize", "bool"} and not attrs,
                            "select types")
                    inferred = types[1]
                elif op in {"int.add.wrap", "int.sub.wrap", "int.mul.wrap",
                            "int.shl.checked", "int.shr.checked", "bit.and", "bit.or"}:
                    require(len(types) == 2 and types[0] == types[1]
                            and types[0] in {"u64", "u32", "u8", "usize"} and not attrs,
                            "integer operation types")
                    inferred = types[0]
                    if op.endswith(".checked"):
                        needed_effects = {"trap"}
                elif op == "int.cast":
                    require(len(types) == 1 and types[0] in {"u64", "u32", "u8", "usize"}
                            and kind in {"u64", "u32", "u8", "usize"}
                            and attrs == {"mode": "wrap"}, "cast types")
                    inferred = kind
                else:
                    raise ValueError("operation outside the bounded source contract: " + op)
                require(needed_effects <= sig["effects"], "undeclared effect " + name)
                if ignored:
                    require(inferred is None, "unexpected ignored scalar result")
                else:
                    require(inferred == kind and dst not in env, "result type or SSA name")
                    env[dst] = kind
                typed_instructions += 1
            require(terminated, "unterminated block " + name + "/" + label)
            require(not loans, "borrowed views must end inside their source block")
        reachable = {sig["entry"]}
        while True:
            expanded = reachable | {edge["target"] for edge in edges
                                    if edge["function"] == name and edge["source"] in reachable}
            if expanded == reachable:
                break
            reachable = expanded
        require(reachable == set(blocks), "unreachable block " + name)

    adjacency = {name: {row["callee"] for row in calls if row["caller"] == name and not row["external"]}
                 for name in bodies}
    def visit(name, active, finished):
        require(name not in active, "recursive source call graph")
        if name in finished:
            return
        for child in adjacency[name]:
            visit(child, active | {name}, finished)
        finished.add(name)
    completed = set()
    for name in bodies:
        visit(name, set(), completed)
    text = source.decode("ascii")
    declared = tuple(re.findall(r"(?m)^import (\w+)\(", text))
    require(declared == tuple(imports), "fixed import order")
    for name, row in imports.items():
        wanted = "import " + name + "(" + ",".join(row[0]) + ") -> (" + row[1] + ") effects(" + ",".join(row[2]) + ")"
        require(text.splitlines().count(wanted) == 1, "complete import declaration: " + name)
    require(text.startswith("hia-asm.v1 " + profile + " selfhost_elf\nexports(" + ",".join(exports) + ")\n"), "exact source profile/export header")
    require(b"\r" not in source and b"\n\n" not in source and source.endswith(b"\n"), "canonical source text")
    require(not any(op in text for op in ("x86.", "memory.", "atomic.", "addr.")), "no privileged or address operations")
    by_export = {}
    for exported in exports:
        require(exported in bodies, "export source missing")
        public = signatures[exported]["parameters"]
        words = sum(2 if kind in {"readbuf","mutbuf"} else 1 for _,kind in public)
        require(words <= 6, "public transport exceeds released registers")
        reachable = {exported}
        while True:
            expanded = reachable | {child for name in reachable for child in adjacency[name]}
            if expanded == reachable: break
            reachable = expanded
        by_export[exported] = dict(machine_argument_words=words,parameters=[kind for _,kind in public],result=signatures[exported]["result"],effects=sorted(signatures[exported]["effects"]),local_reachable_functions=sorted(reachable))
    return dict(functions=len(bodies),blocks=sum(map(len,blocks_by_function.values())),
                indented_statement_lines=sum(line.startswith("  ") for line in text.splitlines()),
                typed_instructions=typed_instructions,call_sites=len(calls),
                local_call_sites=sum(not row["external"] for row in calls),
                external_call_sites=sum(row["external"] for row in calls),control_flow_edges=len(edges),
                import_declarations=len(imports),all_calls_and_edges_type_checked=True,
                all_blocks_reachable=True,recursive_source_calls=False,block_local_loans_checked=True,
                function_names=list(bodies),exports=by_export,calls=calls,edges=edges)


def signature(body):
    header = re.fullmatch(r"fn (\w+)\((.*?)\) -> \((u64|u32|bool)\) effects\((.*?)\) entry\((\w+)\)",
                          body.splitlines()[0])
    require(header is not None, "provider signature")
    return ([kind for _, kind in parameters(header[2])],
            header[3], header[4].split(",") if header[4] else [])


def block_bodies(body):
    result = {}
    label = None
    for line in body.splitlines()[1:-1]:
        found = re.fullmatch(r"block (\w+)\((.*?)\)", line)
        if found:
            label = found[1]
            result[label] = []
        else:
            require(label is not None, "instruction without block")
            result[label].append(line)
    return {name:"\n".join(lines)+"\n" for name,lines in result.items()}


def lines_in_order(body, lines, label):
    cursor = 0
    for line in lines:
        at = body.find(line, cursor)
        require(at >= 0, label + ": missing or reordered " + line)
        cursor = at + len(line)


def graph_counts(graph):
    return {name:graph[name] for name in (
        "functions","blocks","typed_instructions","indented_statement_lines",
        "call_sites","local_call_sites","external_call_sites","control_flow_edges")}


def compose(frozen):
    original = functions(frozen["src/disk_init_user_context.hepta"])
    provider_functions = functions(frozen["src/disk_init_context_start.hepta"])
    startup_original = original["context_startup_valid"]
    startup = startup_original.replace("fn context_startup_valid(", "fn owner_startup_valid(").replace(
        '"function":"context_read"', '"function":"owner_startup_word"')
    inverse = startup.replace("fn owner_startup_valid(", "fn context_startup_valid(").replace(
        '"function":"owner_startup_word"', '"function":"context_read"')
    require(inverse == startup_original and startup.count('"function":"owner_startup_word"') == 11,
            "startup adaptation changed a predicate or call")
    source = (METADATA_PREFIX + original["context_read"] + original["context_request_valid"]
              + startup).encode("ascii")
    coordinator = COORDINATOR.encode("ascii")
    bodies = functions(source)
    require(bodies["context_read"] == original["context_read"]
            and bodies["context_request_valid"] == original["context_request_valid"],
            "original context helper changed")
    require(int.from_bytes(b"HIATOW01","little") == 3544428904968177992,
            "owner magic encoding")
    imports = {
        "native_disk_init_task_owner_preflight": (["readbuf","readbuf","readbuf"],"u32",["read","trap"]),
        "native_disk_init_context_start": (["readbuf","mutbuf"],"u64",["read","write","trap"]),
        "native_disk_init_task_owner_publish": (["readbuf","readbuf","mutbuf"],"u32",["read","write","trap"]),
    }
    for name, wanted in imports.items():
        actual = signature(provider_functions[name] if name == "native_disk_init_context_start" else bodies[name])
        require(actual == wanted, "actual provider/import signature changed: " + name)
    graphs = {
        SOURCE_PATH:static_graph(source,PROFILE,METADATA_EXPORTS,{}),
        COORDINATOR_PATH:static_graph(coordinator,COORDINATOR_PROFILE,(COORDINATOR_EXPORT,),imports),
    }
    views = json.loads(frozen["compatibility/hia-link-views-toolchain-lock.json"])
    disjoint = json.loads(frozen["compatibility/hia-link-disjoint-toolchain-lock.json"])
    for name, profile, lock in ((SOURCE_PATH,PROFILE,views),(COORDINATOR_PATH,COORDINATOR_PROFILE,disjoint)):
        require(lock["profile"] == profile and lock["metadata_contract"] == 1
                and lock["metadata_section"] == ".hia.abi HIALVW01 version 1"
                and lock["public_view_runtime_alias_check"] is False,
                "released source/metadata contract changed")
        counts = graphs[name]
        capacity = lock["link_payload_limits"]
        require(counts["functions"] <= capacity["functions"] and counts["blocks"] <= capacity["blocks"]
                and counts["indented_statement_lines"] <= capacity["instructions"],
                "source exceeds the unchanged released capacity")
    require(views["compiler_sha256"] == "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
            and disjoint["compiler_sha256"] == "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07",
            "frozen compiler identity changed")

    # Structural checks of the exact bounded source, not execution of its operations.
    preflight = bodies[METADATA_EXPORTS[0]]
    preflight_calls = [(row["block"],row["callee"]) for row in graphs[SOURCE_PATH]["calls"]
                       if row["caller"] == METADATA_EXPORTS[0]]
    require(preflight_calls == [
        ("request_check","context_request_valid"),("late_binding","owner_late_binding_valid"),
        ("startup","owner_startup_valid"),("context_empty","owner_zero"),
        ("target_empty","owner_zero"),("observation_empty","owner_zero")],
        "preflight validation order")
    for name in graphs[SOURCE_PATH]["exports"][METADATA_EXPORTS[0]]["local_reachable_functions"]:
        require(signature(bodies[name])[2] == ["read","trap"]
                and "buffer.store(" not in bodies[name], "preflight gained a writer")
    preflight_blocks = block_bodies(preflight)
    for name,status in (("bad_shape",1),("bad_request",2),("bad_startup",3),
                        ("dirty_context",4),("busy_owner",5),("dirty_observations",6),
                        ("bad_late_binding",7)):
        require(re.fullmatch(r'  s'+str(status)+r':u32 = const\(\) \{"value":'+str(status)+r'\}\n  ret\(s'+str(status)+r'\)\n',
                             preflight_blocks[name]) is not None,
                "preflight refusal changed")
    expected_preflight_edges = [
        ("start","request_check"),("start","bad_shape"),
        ("request_check","late_binding"),("request_check","bad_request"),
        ("late_binding","startup"),("late_binding","bad_late_binding"),
        ("startup","context_empty"),("startup","bad_startup"),
        ("context_empty","target_empty"),("context_empty","dirty_context"),
        ("target_empty","observation_empty"),("target_empty","busy_owner"),
        ("observation_empty","success"),("observation_empty","dirty_observations")]
    require([(row["source"],row["target"]) for row in graphs[SOURCE_PATH]["edges"]
             if row["function"] == METADATA_EXPORTS[0]] == expected_preflight_edges,
            "preflight source CFG changed")

    publisher = bodies[METADATA_EXPORTS[1]]
    publish_blocks = block_bodies(publisher)
    require(set(publish_blocks) == {"start","commit"} and publisher.count("  branch ") == 0,
            "conditional publisher gained an ordinary refusal")
    require(publish_blocks["start"].count('"function":"context_read"') == 6
            and '"function":"owner_write"' not in publish_blocks["start"]
            and "buffer.store(" not in publish_blocks["start"],
            "publication inputs not captured before commit")
    commits = []
    constants = {}
    for line in publish_blocks["commit"].splitlines():
        const = re.fullmatch(r'  (\w+):(usize|u64) = const\(\) \{"value":(\d+)\}',line)
        if const:
            constants[const[1]] = int(const[3])
        call = re.fullmatch(r'  wrote(\d+):u32 = call\(o,(\w+),(\w+)\) \{"function":"owner_write"\}',line)
        if call:
            require(call[2] in constants and int(call[1]) == constants[call[2]],
                    "publication word offset")
            commits.append((constants[call[2]],call[3]))
    require(commits == [(8,"one"),(16,"one"),(24,"one"),(32,"one"),(40,"one"),
                        (48,"zero"),(56,"zero"),(64,"c"),(72,"s"),(80,"t"),
                        (88,"cs"),(96,"cb"),(104,"f"),(112,"ip"),(120,"sp"),(0,"magic")],
            "complete publication word/value order")
    require(constants["one"] == 1 and constants["zero"] == 0
            and constants["magic"] == 3544428904968177992, "publication constants")
    covered = [offset+i for offset,_ in commits for i in range(8)]
    require(len(covered) == 128 and sorted(covered) == list(range(128)),
            "publication must write every owner byte exactly once")
    writer = bodies["owner_write"]
    lines_in_order(writer,[
        '  z:usize = const() {"value":0}',
        '  bound:usize = const() {"value":8}',
        '  more:bool = compare.lt(i,bound)',
        '  branch more byte(r,o,v,i) done()',
        '  at:usize = int.add.wrap(o1,i1)',
        '  eight:usize = const() {"value":8}',
        '  bits:usize = int.mul.wrap(i1,eight)',
        '  part:u64 = int.shr.checked(v1,shift)',
        '  _ = buffer.store(r1,at,octet)',
        '  one:usize = const() {"value":1}',
        '  next:usize = int.add.wrap(i1,one)',
        '  jump loop(r1,o1,v1,next)'], "bounded writer")
    require(writer.count("buffer.store(") == 1, "single byte store site")
    require(all("buffer.store(" not in body for name,body in bodies.items() if name != "owner_write"),
            "unexpected direct store outside bounded writer")

    retirement = bodies[METADATA_EXPORTS[2]]
    retirement_calls = [(row["block"],row["callee"]) for row in graphs[SOURCE_PATH]["calls"]
                        if row["caller"] == METADATA_EXPORTS[2]]
    require(retirement_calls == [
        ("expected_check","owner_bound_record_valid"),("compare_current","owner_expected_matches"),
        ("terminal_check","owner_terminal_valid"),("commit","owner_write")],
        "retirement validation precedes mutation")
    retire_blocks = block_bodies(retirement)
    require(retire_blocks["commit"] ==
        '  state_at:usize = const() {"value":16}\n'
        '  terminal_state:u64 = const() {"value":2}\n'
        '  written:u32 = call(c3,state_at,terminal_state) {"function":"owner_write"}\n'
        '  ok:u32 = const() {"value":0}\n  ret(ok)\n',
        "retirement write set")
    matcher = bodies["owner_expected_matches"]
    lines_in_order(matcher,[
        '  z:usize = const() {"value":0}',
        '  bound:usize = const() {"value":128}',
        '  more:bool = compare.lt(i,bound)',
        '  a:u8 = buffer.load(e1,i1)',
        '  b:u8 = buffer.load(c1,i1)',
        '  same:bool = compare.eq(a,b)',
        '  branch same advance(e1,c1,i1) invalid()',
        '  one:usize = const() {"value":1}',
        '  next:usize = int.add.wrap(i2,one)',
        '  jump loop(e2,c2,next)'], "full owner snapshot comparison")
    for block in ("bad_shape","invalid_expected","stale","invalid_terminal"):
        require("call(" not in retire_blocks[block] and "buffer.store(" not in retire_blocks[block],
                "retirement refusal gained side effect")

    coordinated = functions(coordinator)[COORDINATOR_EXPORT]
    coordinator_blocks = block_bodies(coordinated)
    require([(row["block"],row["callee"]) for row in graphs[COORDINATOR_PATH]["calls"]] == [
        ("start",METADATA_EXPORTS[0]),("invoke","native_disk_init_context_start"),
        ("publish",METADATA_EXPORTS[1])], "actual coordinator provider call order")
    require(coordinator_blocks["provider_refused"] == "  ret(diagnostic)\n",
            "provider diagnostic must be returned unchanged")
    lines_in_order(coordinator_blocks["invoke"],[
        '  status64:u64 = call(r,l) {"function":"native_disk_init_context_start"}',
        '  zero64:u64 = const() {"value":0}',
        '  okay:bool = compare.eq(status64,zero64)',
        '  branch okay publish(r,l,o) provider_refused(status64)'], "full-width provider guard")
    require([(row["source"],row["target"]) for row in graphs[COORDINATOR_PATH]["edges"]] ==
            [("start","invoke"),("start","refused"),("invoke","publish"),("invoke","provider_refused")],
            "coordinator CFG changed")
    lines_in_order(coordinator_blocks["refused"],[
        '  wide:u64 = int.cast(status) {"mode":"wrap"}',
        '  base:u64 = const() {"value":65536}',
        '  result:u64 = int.add.wrap(wide,base)',
        '  ret(result)'], "preflight status translation")

    original_provider = provider_functions["native_disk_init_context_start"]
    lines_in_order(original_provider,[
        '  count_at:usize = const() {"value":1264}',
        '  next:u64 = int.add.wrap(count,one)',
        '  counted:u32 = call(begin_late,count_at,next) {"function":"context_start_write_word"}',
        '  startup_at:usize = const() {"value":464}',
        '  startup_bytes:usize = const() {"value":88}',
        '  context_at:usize = const() {"value":0}',
        '  context_bytes:usize = const() {"value":192}',
        '  status:u32 = call(init_request,startup,context) {"function":"native_disk_init_user_context"}',
        '  status_at:usize = const() {"value":1272}',
        '  stored:u32 = call(init_late,status_at,full_status) {"function":"context_start_write_word"}',
        '  ret(full_status)'], "original context-start write sequence")
    require('  _ = loan.end(context)' in original_provider and '  _ = loan.end(startup)' in original_provider,
            "original borrowed views must end")
    dependency_functions = {
        "context_read":dict(source="src/disk_init_user_context.hepta",identical=True,
                            bytes=len(original["context_read"].encode()),sha256=sha(original["context_read"].encode())),
        "context_request_valid":dict(source="src/disk_init_user_context.hepta",identical=True,
                            bytes=len(original["context_request_valid"].encode()),sha256=sha(original["context_request_valid"].encode())),
        "owner_startup_valid":dict(source="src/disk_init_user_context.hepta",original="context_startup_valid",
                            original_sha256=sha(startup_original.encode()),adapted_sha256=sha(startup.encode()),
                            reader_calls=11,reader_base=464,inverse_recovers_exact_original=True),
        "native_disk_init_context_start":dict(source="src/disk_init_context_start.hepta",not_modified=True,
                            sha256=sha(original_provider.encode()),imports_original_user_context=True),
    }
    source_rows = {path:dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
                   for path,raw in ((SOURCE_PATH,source),(COORDINATOR_PATH,coordinator))}
    abi = json.loads(ABI_TEMPLATE)
    abi["source_sha256"] = sha(source)
    abi["coordinator_source_sha256"] = sha(coordinator)
    abi["source_identities"] = source_rows
    abi["source_inputs"] = PINNED
    abi["retained_helpers"] = dependency_functions
    abi["source_graph_counts"] = {name:graph_counts(graph) for name,graph in graphs.items()}
    abi["compiler_source_contracts"] = {
        SOURCE_PATH:dict(lock="compatibility/hia-link-views-toolchain-lock.json",
                        compiler_sha256=views["compiler_sha256"],capacity=views["link_payload_limits"],
                        native_compilation_performed=False),
        COORDINATOR_PATH:dict(lock="compatibility/hia-link-disjoint-toolchain-lock.json",
                        compiler_sha256=disjoint["compiler_sha256"],capacity=disjoint["link_payload_limits"],
                        native_compilation_performed=False)}
    abi_raw = json_bytes(abi)
    proof = dict(
        schema="heptakernel.disk-init-task-owner-static-proof.v1",
        status="CONDITIONAL_SOURCE_DERIVATION_ONLY",
        basis_commit=BASE_COMMIT,source_inputs=PINNED,source_identities=source_rows,
        abi_sha256=sha(abi_raw),retained_helpers=dependency_functions,
        source_graphs=graphs,
        structural_checks=dict(
            frozen_dependencies_exact=True,original_request_and_reader_byte_identical=True,
            startup_adapter_inverse_exact=True,all_source_calls_and_edges_type_checked=True,
            declared_effects_checked=True,all_blocks_structurally_reachable=True,
            recursive_source_calls=False,public_transport_within_six_machine_words=True,
            coordinator_whole_borrows_block_local=True,used_after_loan_end_refused=True,
            no_subview_or_address_operations_added=True,unchanged_compiler_capacity=True,
            preflight_reachable_functions_readonly=True,
            conditional_publisher_inputs_captured_before_commit=True,
            conditional_publisher_exactly_128_unique_byte_writes=True,
            conditional_publisher_has_no_ordinary_refusal=True,
            retire_full_snapshot_comparison_bytes=128,retire_only_write=[16,8],
            all_retire_ordinary_refusals_before_write=True,
            coordinator_calls_original_provider_after_preflight=True,
            provider_full_u64_result_branch=True,provider_nonzero_returned_unchanged=True,
            no_extra_validation_after_provider_zero=True),
        interval_derivation=[
            dict(name="preflight fixed roots",bytes=[80,1280,128],
                 check_before_reads=True,
                 word_reads=dict(request_max=72,startup_max=464+80),
                 maximum_read_byte=dict(request=79,startup=551),
                 zero_ranges=[[0,200],[0,128],[1264,16]]),
            dict(name="whole late numeric envelope",
                 predecessor="original context_request_valid returns true",
                 premises=["kernel_start=1048576","kernel_end>kernel_start",
                           "kernel_end<=6156288","context>=kernel_start","context<kernel_end",
                           "irq_state>=kernel_start","irq_state+256<=kernel_end"],
                 added_test="context <= kernel_end - 1280",
                 consequence="kernel_end-1280 is nonnegative; context+1280 and irq_state+256 do not wrap",
                 disjoint_numeric_intervals=["syscall stack","callback scalar","IRQ callback scalar","IRQ state256"],
                 actual_pointer_provenance_established=False),
            dict(name="conditional record publication",owner_bytes=128,
                 offsets_in_order=[offset for offset,_ in commits],
                 writer_loop=dict(initial=0,limit_exclusive=8,increment=1,shift_multiplier=8,max_shift=56),
                 byte_indices=[0,127],unique_byte_count=128,magic_last=True,
                 input_capture_before_first_store=True),
            dict(name="retirement",owner_bytes=128,terminal_bytes=32,
                 compare_loop=dict(initial=0,limit_exclusive=128,increment=1),
                 written_range=[16,24],preserved_bytes=120,ordinary_refusal_stores=0),
        ],
        provider_composition=dict(
            provider_source_sha256=sha(frozen["src/disk_init_context_start.hepta"]),
            original_user_context_sha256=sha(frozen["src/disk_init_user_context.hepta"]),
            preflight_failure_preserves_all_roots=True,
            provider_failure_preserves_new_owner=True,
            provider_failure_preserves_entire_late=False,
            original_provider_may_write_counter_before_child_admission=True,
            original_provider_preserves_startup88=True,
            proof_preconditions=abi["caller_obligations"],
            post_provider_publication="Conditional data postcondition; actual provider call has not been executed here.",
            metadata_checks_are_not_pointer_or_task_authority=True),
        hook_dependencies=abi["future_hooks"],
        scope=abi["scope"],
        proof_limits=[
            "This is a bounded source/type/CFG/write-set derivation, not an interpreter or formal compiler proof.",
            "Whole borrowed-view tracking is block local; it does not authenticate external allocation identities.",
            "The conditional publisher requires the real original provider success; a data double cannot discharge it.",
            "No final image root, actual callsite, entry frame, synchronization, lifecycle reuse or privileged return is bound.",
            "Retirement validates bytes and changes metadata only; it does not prove terminal-record provenance or perform cleanup.",
            "No MM, limit, locked_vm, capability or Linux syscall qualification is granted."])
    outputs = {SOURCE_PATH:source,COORDINATOR_PATH:coordinator,ABI_PATH:abi_raw,
               PROOF_PATH:json_bytes(proof),DOC_PATH:DOCUMENT.encode("ascii")}
    return outputs,graphs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--check", action="store_true")
    choice.add_argument("--output-root", type=Path)
    args = parser.parse_args()
    author_path = Path(__file__).resolve()
    author_before = author_path.read_bytes()
    try:
        frozen_before = frozen_inputs()
        outputs, graphs = compose(frozen_before)
        destination = ROOT if args.check else args.output_root.resolve()
        if not args.check:
            require(not destination.exists(), "--output-root must be a fresh directory")
            destination.mkdir(parents=True)
            for name, raw in sorted(outputs.items()):
                path = destination / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
        rows = {}
        for name, raw in sorted(outputs.items()):
            path = destination / name
            require(path.is_file() and not path.is_symlink(), "missing regular output " + name)
            require(path.read_bytes() == raw, "generated output differs: " + name)
            rows[name] = identity(path)
        require(frozen_inputs() == frozen_before, "input changed during source reproduction")
        require(author_path.read_bytes() == author_before, "author changed during reproduction")
        for name, raw in sorted(outputs.items()):
            require((destination / name).read_bytes() == raw, "final output changed: " + name)
        result = dict(
            schema="heptakernel.disk-init-task-owner-author.v1",
            status="PASS", operation="check" if args.check else "write-fresh",
            root=str(ROOT), output_root=str(destination),
            author=dict(path=str(author_path),bytes=len(author_before),
                        sha256=sha(author_before),git_blob=git_blob(author_before)),
            source_inputs=PINNED,
            output_files=rows,
            source_graph_counts={name:graph_counts(graph) for name,graph in graphs.items()},
            source_static_checks=True,
            complete_input_readback=True,complete_generated_output_readback=True,
            author_reread_unchanged=True,
            source_interpreter_invocations=0, compiler_invocations=0, linker_invocations=0,
            subject_native_calls=0,native_prelink_calls=0,native_libraries_loaded=0,
            privileged_executions=0,guest_executions=0,
            runtime_activation=False,full_linux_acceptance="HOLD")
        print(json.dumps(result, sort_keys=True, separators=(",",":")))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps(dict(
            schema="heptakernel.disk-init-task-owner-author.v1",
            status="FAILED", error=str(error),
            source_interpreter_invocations=0,compiler_invocations=0,linker_invocations=0,
            subject_native_calls=0,native_prelink_calls=0,native_libraries_loaded=0,
            privileged_executions=0,guest_executions=0,runtime_activation=False),
            sort_keys=True,separators=(",",":")))
        return 1

if __name__ == "__main__":
    raise SystemExit(main())

