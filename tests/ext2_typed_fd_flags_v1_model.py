#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent descriptor-bit expectations over the retained typed FD state."""
from __future__ import annotations
import struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_read_dispatch_v1_reference as previous
import ext2_regular_read_owner_v1_cases as read_cases
owner=previous.owner
MASK,CONTEXT,OUTPUT=previous.MASK,previous.CONTEXT,previous.OUTPUT
INIT,OPEN,DISPATCH,REGULAR_OPEN=previous.EXPORTS
EXPORTS=previous.EXPORTS
STATE,MIRROR,REPLY,ROWS=704,9696,18688,192
OUTPUT_POISON=bytes((i*73+211)&255 for i in range(OUTPUT))
def word(raw,at=0):return struct.unpack_from("<Q",raw,at)[0]
def put(raw,at,value):struct.pack_into("<Q",raw,at,value&MASK)
def request(raw,*,nr=72,fd=0,command=2,argument=0,offset=0):
 result=bytearray(raw)
 for at,value in ((0,nr),(24,fd),(32,command),(40,argument),(48,offset)):put(result,at,value)
 return bytes(result)
def oracle(exported,image,context,output,**provider):
 # Preserve the independent old models for every unchanged entry and operation.
 if (exported!=DISPATCH or len(context)!=CONTEXT or len(output)!=OUTPUT
     or not previous.bound(context) or word(context)!=72 or word(context,32)&0xffffffff!=2):
  return previous.oracle(exported,image,context,output,**provider)
 fd=word(context,24)&0xffffffff
 if fd>=8 or word(context,STATE+fd*32+8)==0:
  return -9&MASK,context,output
 after=bytearray(context);flag=word(context,40)&1
 # This is descriptor state; neither the shared OFD nor typed sidecar changes.
 put(after,STATE+256+16*fd+8,flag)
 put(after,MIRROR+256+16*fd+8,flag)
 after[REPLY:REPLY+96]=bytes(96)
 return 0,bytes(after),output
def kind_context(kind,fd=0,*,generation=20,ofd_generation=100,cloexec=0):
 assert kind in (1,2,3) and 0<=fd<8
 alias=1 if fd==0 else 0
 packed=owner.canonical([dict(fd=fd,object=0,fd_generation=generation,
  ofd_generation=ofd_generation,cloexec=cloexec),dict(fd=alias,object=0,
  ofd_generation=ofd_generation,cloexec=1-cloexec)])
 raw=bytearray(owner.initialized(packed))
 if kind!=1:
  put(raw,ROWS,kind);put(raw,ROWS+24,2);put(raw,ROWS+32,1024 if kind==2 else 17)
 assert previous.bound(raw)
 return bytes(raw),alias
def row(name,image,context,output=OUTPUT_POISON,*,entry=DISPATCH,category="flags"):
 return dict(name=name,entry=entry,inputs=(image,context,output),category=category)
def isolated_cases():
 for kind in (1,2,3):
  for fd in (0,3,7):
   context,alias=kind_context(kind,fd,cloexec=fd&1)
   for cmd in (1,2,0x1234567800000001,0xffffffff00000002):
    for arg in (0,1,2,3,1<<32,(1<<32)|1,1<<63,MASK):
     yield row(f"kind{kind}-fd{fd}-cmd{cmd:x}-arg{arg:x}",b"",
      request(context,fd=fd,command=cmd,argument=arg))
   for cmd in (0,3,4,0xffffffff,MASK):
    yield row(f"unsupported-kind{kind}-fd{fd}-cmd{cmd:x}",b"",
     request(context,fd=fd,command=cmd,argument=MASK),category="retained-unsupported")
  context,_=kind_context(kind)
  for fd in (8,0xffffffff,0x80000000,MASK):
   for cmd in (0,2,MASK):
    yield row(f"invalid-fd-kind{kind}-{fd:x}-{cmd:x}",b"",
     request(context,fd=fd,command=cmd,argument=MASK),category="fd-precedence")
  yield row(f"fd-low32-kind{kind}",b"",request(context,fd=1<<32,argument=1),category="normalization")
  maximal,_=kind_context(kind,generation=MASK,ofd_generation=MASK)
  for arg in (0,1):
   yield row(f"max-generation-kind{kind}-{arg}",b"",request(maximal,argument=arg),category="generation")
 context,_=kind_context(3)
 valid=request(context,argument=1)
 for length in (0,1,127,CONTEXT-1,CONTEXT+1):
  raw=valid[:length] if length<CONTEXT else valid+b"\x5a"
  yield row(f"context-size-{length}",b"",raw,category="shape")
 for length in (0,1,OUTPUT-1,OUTPUT+1):
  out=OUTPUT_POISON[:length] if length<OUTPUT else OUTPUT_POISON+b"\x5a"
  yield row(f"output-size-{length}",b"",valid,out,category="shape")
 for name,at,value in (("header-version",136,2),("header-reserved",144,1),
  ("typed-reserved",ROWS+40,1),("typed-generation",ROWS+8,0),
  ("mirror-mismatch",MIRROR+256+8,1),("fd-object",STATE+8,9),
  ("flag-generation",STATE+256,0),("bad-flag",STATE+256+8,2)):
  raw=bytearray(valid);put(raw,at,value)
  assert not previous.bound(raw)
  yield row("corrupt-"+name,b"",bytes(raw),category="owner-refusal")
 for nr in (0x100000048,0x40000048,MASK):
  yield row(f"full-number-{nr:x}",b"",request(context,nr=nr,argument=1),category="number")
def lifecycle(block_size):
 fix=read_cases.fixture(block_size);image=fix["image"];inode=fix["inode"]
 init=owner.context()
 # Each next call starts from the actual preceding return. Only request words change.
 steps=[
  ("init",INIT,None),
  ("open",REGULAR_OPEN,dict(nr=MASK,fd=inode,command=0)),
  ("get-zero",DISPATCH,dict(command=1)),
  ("set-first",DISPATCH,dict(argument=1)),
  ("get-first",DISPATCH,dict(command=1)),
  ("dup",DISPATCH,dict(nr=32)),
  ("get-dup-cleared",DISPATCH,dict(fd=1,command=1)),
  ("set-dup-high",DISPATCH,dict(fd=1,argument=MASK)),
  ("get-first-independent",DISPATCH,dict(command=1)),
  ("clear-dup",DISPATCH,dict(fd=1,argument=2)),
  ("get-dup-zero",DISPATCH,dict(fd=1,command=1)),
  ("read-first",DISPATCH,dict(nr=0,argument=3)),
  ("seek-alias",DISPATCH,dict(nr=8,fd=1,command=5,argument=0)),
  ("read-alias",DISPATCH,dict(nr=0,fd=1,argument=7)),
  ("pread-preserves-position",DISPATCH,dict(nr=17,argument=4,offset=0)),
  ("independent-open",REGULAR_OPEN,dict(nr=MASK,fd=inode,command=0)),
  ("set-independent",DISPATCH,dict(fd=2,argument=1)),
  ("dup2-replaces",DISPATCH,dict(nr=33,fd=0,command=2)),
  ("get-replaced-cleared",DISPATCH,dict(fd=2,command=1)),
  ("dup3-cloexec",DISPATCH,dict(nr=292,fd=1,command=3,argument=524288)),
  ("get-dup3",DISPATCH,dict(fd=3,command=1)),
  ("dup3-self-refuses",DISPATCH,dict(nr=292,fd=3,command=3,argument=524288)),
  ("dup2-self-preserves",DISPATCH,dict(nr=33,fd=3,command=3)),
  ("get-self-preserved",DISPATCH,dict(fd=3,command=1)),
  ("clear-high-arg",DISPATCH,dict(fd=3,argument=1<<63)),
  ("get-high-cleared",DISPATCH,dict(fd=3,command=1)),
  ("close-dup",DISPATCH,dict(nr=3,fd=1)),
  ("get-closed",DISPATCH,dict(fd=1,command=1)),
  ("set-closed",DISPATCH,dict(fd=1,argument=1)),
  ("reuse-open",REGULAR_OPEN,dict(nr=MASK,fd=inode,command=0)),
  ("get-reuse-cleared",DISPATCH,dict(fd=1,command=1)),
  ("set-reuse",DISPATCH,dict(fd=1,argument=1)),
  ("close-first",DISPATCH,dict(nr=3,fd=0)),
  ("close-replaced",DISPATCH,dict(nr=3,fd=2)),
  ("close-last-shared",DISPATCH,dict(nr=3,fd=3)),
  ("read-independent",DISPATCH,dict(nr=0,fd=1,argument=2)),
  ("close-final",DISPATCH,dict(nr=3,fd=1)),
 ]
 return image,init,OUTPUT_POISON,steps
def apply_request(context,patch):
 return context if patch is None else request(context,**patch)
def assert_fd_local(before,after,fd,flag):
 assert before[ROWS:STATE]==after[ROWS:STATE]
 assert before[STATE+384:STATE+8992]==after[STATE+384:STATE+8992]
 assert before[STATE:STATE+256]==after[STATE:STATE+256]
 for other in range(8):
  at=STATE+256+16*other
  assert before[at:at+8]==after[at:at+8]
  assert word(after,at+8)==(flag if other==fd else word(before,at+8))
 assert after[STATE:STATE+8992]==after[MIRROR:MIRROR+8992]
