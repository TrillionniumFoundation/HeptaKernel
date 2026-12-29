#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded neutral i386 if/else codegen prototype, unsigned threshold plus two chains."""
import argparse,hashlib,struct
from pathlib import Path
from author_hia_neutral_i386_chain_object_v1 import author as chain
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_branch_object_v1.hepta'
def structure():
 strings=b'\0native_hia_neutral_i386_branch_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=196;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+3)&~3;b=bytearray(shoff+6*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,6,4)
 b[64:79]=bytes.fromhex('8b4424043d000000000f8329000000')
 b[79:119]=bytes([0x90])*40;b[119]=0xc3;b[120:160]=bytes([0x90])*40;b[160]=0xc3
 struct.pack_into('<IIIBBH',b,180,1,0,97,0x12,0,1)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,97,0,0,16,0),(7,2,0,0,164,32,3,1,4,16),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 b=structure();total=len(b);b+=bytes((-total)%8);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')];assert not any(i+8>total for i,_ in words)
 groups=[words[i:i+10] for i in range(0,len(words),10)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_branch_object_v1)
fn native_hia_neutral_i386_branch_object_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  need:usize = const() {{"value":{total}}}
  olen:usize = buffer.len(out)
  ok:bool = compare.eq(olen,need)
  branch ok validate(input,out) bad()
block validate(vi:readbuf,vo:mutbuf)
  p:u64 = call(vi) {{"function":"validate_input"}}
  max:u64 = const() {{"value":65536}}
  valid:bool = compare.lt(p,max)
  branch valid generate(vi,vo,p) bad()
block generate(gi:readbuf,go:mutbuf,gp:u64)
  done:u64 = call(gi,go,gp) {{"function":"write_object"}}
  ret(done)
block bad()
  err:u64 = const() {{"value":9223372036854775808}}
  ret(err)
end
fn validate_input(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  len0:usize = buffer.len(input)
  len:u64 = int.cast(len0) {{"mode":"wrap"}}
  six:u64 = const() {{"value":6}}
  max:u64 = const() {{"value":87}}
  short:bool = compare.lt(len,six)
  fit:bool = compare.lt(len,max)
  branch short bad() checklen(input,len,fit)
block checklen(ci:readbuf,cn:u64,cf:bool)
  branch cf counts(ci,cn) bad()
block counts(ii:readbuf,inlen:u64)
  i0:usize = const() {{"value":0}}
  i1:usize = const() {{"value":1}}
  l8:u8 = const() {{"value":9}}
  lb:u8 = buffer.load(ii,i0)
  rb:u8 = buffer.load(ii,i1)
  lok:bool = compare.lt(lb,l8)
  rok:bool = compare.lt(rb,l8)
  bok:bool = bool.and(lok,rok)
  branch bok exact(ii,inlen,lb,rb) bad()
block exact(ei:readbuf,en:u64,el:u8,er:u8)
  l:u64 = int.cast(el) {{"mode":"wrap"}}
  r:u64 = int.cast(er) {{"mode":"wrap"}}
  e5:u64 = const() {{"value":5}}
  e6:u64 = const() {{"value":6}}
  e8:u64 = const() {{"value":8}}
  n:u64 = int.add.wrap(l,r)
  rowbytes:u64 = int.mul.wrap(n,e5)
  all:u64 = int.add.wrap(rowbytes,e6)
  shifted:u64 = int.shl.checked(r,e8)
  plan:u64 = bit.or(l,shifted)
  equal:bool = compare.eq(all,en)
  branch equal startscan(ei,en,plan) bad()
block startscan(si:readbuf,sn:u64,sp:u64)
  s6:u64 = const() {{"value":6}}
  empty:bool = compare.eq(sn,s6)
  branch empty good(sp) scan(si,sn,sp,s6)
block scan(ri:readbuf,rn:u64,rp:u64,rj:u64)
  ix:usize = int.cast(rj) {{"mode":"wrap"}}
  tag:u8 = buffer.load(ri,ix)
  five:u8 = const() {{"value":5}}
  ok:bool = compare.lt(tag,five)
  branch ok advance(ri,rn,rp,rj) bad()
block advance(ai:readbuf,an:u64,ap:u64,aj:u64)
  a5:u64 = const() {{"value":5}}
  nxt:u64 = int.add.wrap(aj,a5)
  more:bool = compare.lt(nxt,an)
  branch more scan(ai,an,ap,nxt) good(ap)
block good(g:u64)
  ret(g)
block bad()
  error:u64 = const() {{"value":9223372036854775808}}
  ret(error)
end
fn write_object(input:readbuf,out:mutbuf,plan:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,plan:u64)
  z:u64 = const() {{"value":0}}
  jump clear(input,out,plan,z)
block clear(ci:readbuf,co:mutbuf,cp:u64,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  pos:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,pos,c0)
  cn:u64 = int.add.wrap(cj,c1)
  cm:bool = compare.lt(cn,ct)
  branch cm clear(ci,co,cp,cn) heads(ci,co,cp)
block heads(hi:readbuf,ho:mutbuf,hp:u64)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  ht:u64 = call(hi,ho) {{"function":"threshold"}}
  hs:u64 = call(hi,ho,hp) {{"function":"streams"}}
  done:u64 = const() {{"value":{total}}}
  ret(done)
end
fn threshold(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  z:u64 = const() {{"value":0}}
  jump loop(input,out,z)
block loop(li:readbuf,lo:mutbuf,lj:u64)
  l1:u64 = const() {{"value":1}}
  l2:u64 = const() {{"value":2}}
  l4:u64 = const() {{"value":4}}
  l69:u64 = const() {{"value":69}}
  lp:u64 = int.add.wrap(lj,l2)
  ls:usize = int.cast(lp) {{"mode":"wrap"}}
  b:u8 = buffer.load(li,ls)
  op:u64 = int.add.wrap(lj,l69)
  od:usize = int.cast(op) {{"mode":"wrap"}}
  _ = buffer.store(lo,od,b)
  nxt:u64 = int.add.wrap(lj,l1)
  more:bool = compare.lt(nxt,l4)
  branch more loop(li,lo,nxt) done()
block done()
  v:u64 = const() {{"value":0}}
  ret(v)
end
fn streams(input:readbuf,out:mutbuf,plan:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,plan:u64)
  mask:u64 = const() {{"value":255}}
  eight:u64 = const() {{"value":8}}
  sixteen:u64 = const() {{"value":16}}
  five:u64 = const() {{"value":5}}
  six:u64 = const() {{"value":6}}
  left:u64 = bit.and(plan,mask)
  right:u64 = int.shr.checked(plan,eight)
  lbytes:u64 = int.mul.wrap(left,five)
  rbytes:u64 = int.mul.wrap(right,five)
  lbase:u64 = const() {{"value":79}}
  rbase:u64 = const() {{"value":120}}
  lpacked:u64 = int.shl.checked(lbase,eight)
  rpacked:u64 = int.shl.checked(rbase,eight)
  lall:u64 = bit.or(lpacked,six)
  rstart:u64 = int.add.wrap(six,lbytes)
  rall:u64 = bit.or(rpacked,rstart)
  lcount:u64 = int.shl.checked(lbytes,sixteen)
  rcount:u64 = int.shl.checked(rbytes,sixteen)
  lplan:u64 = bit.or(lall,lcount)
  rplan:u64 = bit.or(rall,rcount)
  a:u64 = call(input,out,lplan) {{"function":"emit_stream"}}
  b:u64 = call(input,out,rplan) {{"function":"emit_stream"}}
  done:u64 = const() {{"value":0}}
  ret(done)
end
fn emit_stream(input:readbuf,out:mutbuf,plan:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,plan:u64)
  mask:u64 = const() {{"value":255}}
  eight:u64 = const() {{"value":8}}
  sixteen:u64 = const() {{"value":16}}
  src:u64 = bit.and(plan,mask)
  shift:u64 = int.shr.checked(plan,eight)
  dst:u64 = bit.and(shift,mask)
  count:u64 = int.shr.checked(plan,sixteen)
  z:u64 = const() {{"value":0}}
  empty:bool = compare.eq(count,z)
  branch empty done() write(input,out,src,dst,count,z)
block write(wi:readbuf,wo:mutbuf,ws:u64,wd:u64,wn:u64,wj:u64)
  rp:u64 = int.add.wrap(ws,wj)
  ri:usize = int.cast(rp) {{"mode":"wrap"}}
  tag:u8 = buffer.load(wi,ri)
  op:u8 = call(tag) {{"function":"opcode"}}
  dp:u64 = int.add.wrap(wd,wj)
  di:usize = int.cast(dp) {{"mode":"wrap"}}
  _ = buffer.store(wo,di,op)
  one:u64 = const() {{"value":1}}
  jump imm(wi,wo,ws,wd,wn,wj,one)
block imm(ii:readbuf,io:mutbuf,is:u64,id:u64,ilen:u64,ij:u64,ik:u64)
  i1:u64 = const() {{"value":1}}
  i5:u64 = const() {{"value":5}}
  ip:u64 = int.add.wrap(ij,ik)
  isp:u64 = int.add.wrap(is,ip)
  idp:u64 = int.add.wrap(id,ip)
  ix:usize = int.cast(isp) {{"mode":"wrap"}}
  dx:usize = int.cast(idp) {{"mode":"wrap"}}
  b:u8 = buffer.load(ii,ix)
  _ = buffer.store(io,dx,b)
  nxt:u64 = int.add.wrap(ik,i1)
  more:bool = compare.lt(nxt,i5)
  branch more imm(ii,io,is,id,ilen,ij,nxt) advance(ii,io,is,id,ilen,ij)
block advance(ai:readbuf,ao:mutbuf,asrc:u64,ad:u64,an:u64,aj:u64)
  five:u64 = const() {{"value":5}}
  nxt2:u64 = int.add.wrap(aj,five)
  more2:bool = compare.lt(nxt2,an)
  branch more2 write(ai,ao,asrc,ad,an,nxt2) done()
block done()
  zval:u64 = const() {{"value":0}}
  ret(zval)
end
'''
 old=chain().decode();s+=old[old.index('fn opcode('):old.index('fn header0(')]
 for k,items in enumerate(groups):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for j,(off,val) in enumerate(items):s+=f'  at{j}:u64 = const() {{"value":{off}}}\n  v{j}:u64 = const() {{"value":{val}}}\n  r{j}:u64 = call(out,at{j},v{j}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 s+=old[old.index('fn write8('):]
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
