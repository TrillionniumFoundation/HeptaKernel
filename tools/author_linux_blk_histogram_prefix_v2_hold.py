#!/usr/bin/env python3
"""Exactly the existing eight anonymous supplied counts, cached as four pairs."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"validation/native-linux-blk-histogram-prefix-v2-20261224/candidate.HOLD.hepta.txt";OLD="a04d2a278aa73e3bc6c90840e6f7c4c7bf05f26f84c187d1332168b24dba960f"
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 old=raw.decode();head=old[:old.index("block initial(")].replace("import native_linux_get_unaligned_le32_v1","import native_linux_get_unaligned_le64_v1(readbuf,u64) -> (u64) effects(read,trap)\nimport native_linux_get_unaligned_le32_v1").replace("branch good initial(","branch good counts(")
 tail=old[old.index("block write("):]
 s=head+'''block counts(ci:readbuf,co:mutbuf,cp:u32)
  mask:u64 = const() {"value":4294967295}
  shift:u64 = const() {"value":32}
'''
 for j in range(4):
  s+=f'  off{j}:u64 = const() {{"value":{8*j}}}\n  pair{j}:u64 = call(ci,off{j}) {{"function":"native_linux_get_unaligned_le64_v1"}}\n  val{2*j}:u64 = bit.and(pair{j},mask)\n  val{2*j+1}:u64 = int.shr.checked(pair{j},shift)\n'
 s+='  pre1:u64 = int.add.wrap(val0,val1)\n'
 for i in range(2,8):s+=f'  pre{i}:u64 = int.add.wrap(pre{i-1},val{i})\n'
 s+='''  samples:u32 = int.cast(pre7) {"mode":"wrap"}
  zero:u32 = const() {"value":0}
  empty:bool = compare.eq(samples,zero)
  branch empty no_samples(co) rank(co,cp,samples,val0,pre1,pre2,pre3,pre4,pre5,pre6)
block no_samples(no:mutbuf)
  empty_n:u32 = const() {"value":0}
  empty_rank:u32 = const() {"value":0}
  minus_one:u32 = const() {"value":4294967295}
  jump write(no,empty_n,empty_rank,minus_one)
block rank(ro:mutbuf,rp:u32,rs:u32,r0:u64,r1:u64,r2:u64,r3:u64,r4:u64,r5:u64,r6:u64)
  product:u32 = int.mul.wrap(rs,rp)
  add:u32 = const() {"value":99}
  rounded:u32 = int.add.wrap(product,add)
  hundred:u64 = const() {"value":100}
  wide_round:u64 = int.cast(rounded) {"mode":"wrap"}
  wide_rank:u64 = int.div.checked(wide_round,hundred)
  rn:u32 = int.cast(wide_rank) {"mode":"wrap"}
  bif:bool = compare.le(wide_rank,r3)
  branch bif left(ro,rs,rn,wide_rank,r0,r1,r2) right(ro,rs,rn,wide_rank,r4,r5,r6)
block left(lo:mutbuf,ls:u32,ln:u32,lw:u64,l0:u64,l1:u64,l2:u64)
  lh:bool = compare.le(lw,l1)
  branch lh pair01(lo,ls,ln,lw,l0) pair23(lo,ls,ln,lw,l2)
block right(qo:mutbuf,qs:u32,qn:u32,qw:u64,q4:u64,q5:u64,q6:u64)
  qh:bool = compare.le(qw,q5)
  branch qh pair45(qo,qs,qn,qw,q4) pair67(qo,qs,qn,qw,q6)
'''
 for j in range(4):
  i=2*j;n=f"k{j}"
  s+=f'''block pair{i}{i+1}({n}o:mutbuf,{n}s:u32,{n}n:u32,{n}w:u64,{n}p:u64)
  {n}hit:bool = compare.le({n}w,{n}p)
  {n}a:u32 = const() {{"value":{i}}}
  {n}b:u32 = const() {{"value":{i+1}}}
  {n}bucket:u32 = select({n}hit,{n}a,{n}b)
  jump write({n}o,{n}s,{n}n,{n}bucket)
'''
 return (s+tail).encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
