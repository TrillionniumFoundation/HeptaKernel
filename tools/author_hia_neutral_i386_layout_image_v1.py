#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded ordinary i386 layout-driven image writer; three text slices with validated placement."""
import argparse,hashlib,struct
from pathlib import Path
from author_hia_neutral_i386_image_v1 import author as fixed_author
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_layout_image_v1.hepta'
def author():
 # Reuse exact fixed trusted neutral start and data image structure, change only documented RX span.
 old=fixed_author().decode();s=old.replace('native_hia_neutral_i386_image_v1','native_hia_neutral_i386_layout_image_v1')
 # Header code remains same except one fixed 64-bit p_filesz/p_memsz word at offset 68 (actually unaligned across 64-bit words).
 # Regenerate only header constant words by the byte schema.
 from author_hia_neutral_i386_image_v1 import structure
 template=structure();struct.pack_into('<II',template,68,1024,1024)
 words=[(i,int.from_bytes(template[i:i+8],'little')) for i in range(0,len(template),8) if int.from_bytes(template[i:i+8],'little')]
 groups=[words[i:i+9] for i in range(0,len(words),9)]
 start=s.index('block start(base:u64');end=s.index('fn clear(',start)
 s=s[:start]+'''block start(base:u64,input:readbuf,out:mutbuf)
  b1:u64 = const() {"value":134512640}
  b2:u64 = const() {"value":268435456}
  a:bool = compare.eq(base,b1)
  b:bool = compare.eq(base,b2)
  bb:bool = bool.or(a,b)
  inlen:usize = buffer.len(input)
  outlen:usize = buffer.len(out)
  needin:usize = const() {"value":408}
  needout:usize = const() {"value":4352}
  inok:bool = compare.eq(inlen,needin)
  outok:bool = compare.eq(outlen,needout)
  lens:bool = bool.and(inok,outok)
  ok:bool = bool.and(bb,lens)
  branch ok layout(base,input,out) bad()
block layout(lbase:u64,li:readbuf,lo:mutbuf)
  plan:u64 = call(li) {"function":"validate_layout"}
  limit:u64 = const() {"value":281474976710656}
  valid:bool = compare.lt(plan,limit)
  branch valid build(lbase,li,lo,plan) bad()
block build(bbase:u64,bi:readbuf,bo:mutbuf,bp:u64)
  cleared:u64 = call(bo) {"function":"clear"}
'''+''.join(f'  h{k}:u64 = call(bo) {{"function":"header{k}"}}\n' for k in range(len(groups)))+'''  cp:u64 = call(bi,bo,bp) {"function":"copy_layout"}
  hd:u64 = call(bo,bbase) {"function":"patch_header"}
  rel:u64 = call(bo,bbase,bp) {"function":"patch_dynamic"}
  retv:u64 = const() {"value":4352}
  ret(retv)
block bad()
  err:u64 = const() {"value":9223372036854775808}
  ret(err)
end
fn read4(input:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64)
  z:u64 = const() {"value":0}
  jump loop(input,at,z,z)
block loop(li:readbuf,la:u64,lj:u64,lv:u64)
  one:u64 = const() {"value":1}
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  pos:u64 = int.add.wrap(la,lj)
  idx:usize = int.cast(pos) {"mode":"wrap"}
  b:u8 = buffer.load(li,idx)
  wide:u64 = int.cast(b) {"mode":"wrap"}
  sh:u64 = int.mul.wrap(lj,eight)
  w:u64 = int.shl.checked(wide,sh)
  val:u64 = bit.or(lv,w)
  nxt:u64 = int.add.wrap(lj,one)
  more:bool = compare.lt(nxt,four)
  branch more loop(li,la,nxt,val) done(val)
block done(v:u64)
  ret(v)
end
fn validate_layout(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  zero:u64 = const() {"value":0}
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  c:u64 = call(input,zero) {"function":"read4"}
  h:u64 = call(input,four) {"function":"read4"}
  d:u64 = call(input,eight) {"function":"read4"}
  low:u64 = const() {"value":192}
  max:u64 = const() {"value":1025}
  mask:u64 = const() {"value":15}
  c21:u64 = const() {"value":21}
  h85:u64 = const() {"value":85}
  d26:u64 = const() {"value":26}
  ce:u64 = int.add.wrap(c,c21)
  he:u64 = int.add.wrap(h,h85)
  de:u64 = int.add.wrap(d,d26)
  cl:bool = compare.lt(c,low)
  hl:bool = compare.lt(h,low)
  dl:bool = compare.lt(d,low)
  x1:bool = bool.or(cl,hl)
  lowbad:bool = bool.or(x1,dl)
  cf:bool = compare.lt(ce,max)
  hf:bool = compare.lt(he,max)
  df:bool = compare.lt(de,max)
  x2:bool = bool.and(cf,hf)
  fits:bool = bool.and(x2,df)
  ca:u64 = bit.and(c,mask)
  ha:u64 = bit.and(h,mask)
  da:u64 = bit.and(d,mask)
  aa:u64 = bit.or(ca,ha)
  all:u64 = bit.or(aa,da)
  aligned:bool = compare.eq(all,zero)
  good:bool = bool.and(fits,aligned)
  branch lowbad bad() check(c,h,d,ce,he,de,good)
block check(cc:u64,ch:u64,cd:u64,cce:u64,che:u64,cde:u64,cgood:bool)
  branch cgood disjoint(cc,ch,cd,cce,che,cde) bad()
block disjoint(dc:u64,dh:u64,dd:u64,dce:u64,dhe:u64,dde:u64)
  one:u64 = const() {"value":1}
  cplus:u64 = int.add.wrap(dc,one)
  hplus:u64 = int.add.wrap(dh,one)
  dplus:u64 = int.add.wrap(dd,one)
  ch1:bool = compare.lt(dce,hplus)
  ch2:bool = compare.lt(dhe,cplus)
  okch:bool = bool.or(ch1,ch2)
  cd1:bool = compare.lt(dce,dplus)
  cd2:bool = compare.lt(dde,cplus)
  okcd:bool = bool.or(cd1,cd2)
  hd1:bool = compare.lt(dhe,dplus)
  hd2:bool = compare.lt(dde,hplus)
  okhd:bool = bool.or(hd1,hd2)
  first:bool = bool.and(okch,okcd)
  valid:bool = bool.and(first,okhd)
  branch valid pack(dc,dh,dd) bad()
block pack(pc:u64,ph:u64,pd:u64)
  s16:u64 = const() {"value":16}
  s32:u64 = const() {"value":32}
  hshift:u64 = int.shl.checked(ph,s16)
  dshift:u64 = int.shl.checked(pd,s32)
  onepart:u64 = bit.or(pc,hshift)
  result:u64 = bit.or(onepart,dshift)
  ret(result)
block bad()
  error:u64 = const() {"value":9223372036854775808}
  ret(error)
end
fn copy_layout(input:readbuf,out:mutbuf,plan:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,plan:u64)
  mask:u64 = const() {"value":65535}
  s16:u64 = const() {"value":16}
  s32:u64 = const() {"value":32}
  c:u64 = bit.and(plan,mask)
  h0:u64 = int.shr.checked(plan,s16)
  h:u64 = bit.and(h0,mask)
  d:u64 = int.shr.checked(plan,s32)
  cshift:u64 = int.shl.checked(c,s16)
  hshift:u64 = int.shl.checked(h,s16)
  dshift:u64 = int.shl.checked(d,s16)
'''
 def pack(src,dst,n):return src+(dst<<16)+(n<<32)
 for j,(src,dst,n) in enumerate([(20,None,21),(41,None,85),(126,None,26),(152,4096,256),(12,142,4),(16,165,4)]):
  s+=f'  plan{j}:u64 = const() {{"value":{pack(src,dst or 0,n)}}}\n'
  if dst is None:s+=f'  p{j}:u64 = bit.or(plan{j},{["cshift","hshift","dshift"][j]})\n'
  if dst is None:arg=f'p{j}'
  else:arg=f'plan{j}'
  s+=f'  cp{j}:u64 = call(input,out,{arg}) {{"function":"copy_range"}}\n'
 s+='''  result:u64 = const() {"value":0}
  ret(result)
end
'''+old[old.index('fn clear('):old.index('fn patch_relocs(')]
 s+='''fn patch_dynamic(out:mutbuf,base:u64,plan:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,base:u64,plan:u64)
  mask:u64 = const() {"value":65535}
  s16:u64 = const() {"value":16}
  s32:u64 = const() {"value":32}
  c:u64 = bit.and(plan,mask)
  h0:u64 = int.shr.checked(plan,s16)
  h:u64 = bit.and(h0,mask)
  d:u64 = int.shr.checked(plan,s32)
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  fifteen:u64 = const() {"value":15}
  s134:u64 = const() {"value":134}
  s157:u64 = const() {"value":157}
  p1:u64 = int.add.wrap(base,s134)
  s1:u64 = int.add.wrap(base,c)
  d1:u64 = int.sub.wrap(s1,p1)
  v1:u64 = int.sub.wrap(d1,four)
  r1:u64 = call(out,s134,v1) {"function":"write4"}
  p2:u64 = int.add.wrap(base,s157)
  s2:u64 = int.add.wrap(base,d)
  d2:u64 = int.sub.wrap(s2,p2)
  v2:u64 = int.sub.wrap(d2,four)
  r2:u64 = call(out,s157,v2) {"function":"write4"}
  cpos:u64 = int.add.wrap(c,eight)
  p3:u64 = int.add.wrap(base,cpos)
  s3:u64 = int.add.wrap(base,h)
  d3:u64 = int.sub.wrap(s3,p3)
  v3:u64 = int.sub.wrap(d3,four)
  r3:u64 = call(out,cpos,v3) {"function":"write4"}
  dpos:u64 = int.add.wrap(d,fifteen)
  s4096:u64 = const() {"value":4096}
  v4:u64 = int.add.wrap(base,s4096)
  r4:u64 = call(out,dpos,v4) {"function":"write4"}
  result:u64 = const() {"value":0}
  ret(result)
end
'''
 for k,items in enumerate(groups):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for j,(off,val) in enumerate(items):s+=f'  at{j}:u64 = const() {{"value":{off}}}\n  v{j}:u64 = const() {{"value":{val}}}\n  r{j}:u64 = call(out,at{j},v{j}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 s+=old[old.index('fn write4('):]
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
