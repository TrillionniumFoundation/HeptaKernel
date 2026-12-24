#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed copied numerical Dhrystone benchmark array projection. Not kernel data structures."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_dhry_supplied_proc8_v1.hepta'
def make():
 z=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_dhry_proc8_supplied_v1)']
 def l(s):z.append('  '+s)
 def c(n,v,t='u64'):l(f'{n}:{t} = const() {{"value":{v}}}')
 z.append('fn native_linux_dhry_proc8_supplied_v1(output:mutbuf,a:i64,b:i64) -> (u64) effects(read,write,trap) entry(start)')
 z.append('block start(output:mutbuf,a:i64,b:i64)')
 c('size',10200,'usize');c('aminraw',18446744073709551612);c('amax',14,'i64');c('bminraw',18446744071562067968);c('bmax',2147483647,'i64')
 l('amin:i64 = int.cast(aminraw) {"mode":"wrap"}');l('bmin:i64 = int.cast(bminraw) {"mode":"wrap"}');l('n:usize = buffer.len(output)');l('sizeok:bool = compare.eq(n,size)');l('alo:bool = compare.ge(a,amin)');l('ahi:bool = compare.le(a,amax)');l('blo:bool = compare.ge(b,bmin)');l('bhi:bool = compare.le(b,bmax)');l('aok:bool = bool.and(alo,ahi)');l('bok:bool = bool.and(blo,bhi)');l('abok:bool = bool.and(aok,bok)');l('ok:bool = bool.and(abok,sizeok)');l('branch ok project(output,a,b) invalid()')
 z.append('block project(p_out:mutbuf,p_a:i64,p_b:i64)')
 c('five',5,'i64');c('one',1,'usize');c('twenty',20,'usize');c('thirty',30,'usize');c('four',4,'usize');c('fifty',50,'usize');c('twohundred',200,'usize');c('one32',1,'u32')
 l('loc_i:i64 = int.add.wrap(p_a,five)');l('loc:usize = int.cast(loc_i) {"mode":"wrap"}');l('loc32:u32 = int.cast(loc) {"mode":"wrap"}');l('bv:u32 = int.cast(p_b) {"mode":"wrap"}')
 l('idx1:usize = int.mul.wrap(loc,four)');l('locplus:usize = int.add.wrap(loc,one)');l('idx2:usize = int.mul.wrap(locplus,four)');l('loc30:usize = int.add.wrap(loc,thirty)');l('idx3:usize = int.mul.wrap(loc30,four)')
 l('row:usize = int.mul.wrap(loc,fifty)');l('d0:usize = int.add.wrap(row,loc)');l('d1:usize = int.add.wrap(d0,one)');l('dm:usize = int.sub.wrap(d0,one)')
 for name in ('d0','d1','dm'):
  l(f'{name}byte0:usize = int.mul.wrap({name},four)');l(f'{name}byte:usize = int.add.wrap({name}byte0,twohundred)')
 l('other:usize = int.add.wrap(loc,twenty)');l('orow:usize = int.mul.wrap(other,fifty)');l('oidx:usize = int.add.wrap(orow,loc)');l('obyte0:usize = int.mul.wrap(oidx,four)');l('obyte:usize = int.add.wrap(obyte0,twohundred)')
 l('read:readbuf = borrow.read(p_out)');l('old:u32 = call(read,dmbyte) {"function":"read32"}');l('_ = loan.end(read)');l('inc:u32 = int.add.wrap(old,one32)')
 for at,v in [('idx1','bv'),('idx2','bv'),('idx3','loc32'),('d0byte','loc32'),('d1byte','loc32'),('dmbyte','inc'),('obyte','bv')]:l(f'_ = call(p_out,{at},{v}) {{"function":"store32"}}')
 c('done',5);l('ret(done)');z.append('block invalid()');c('bad',1<<63);l('ret(bad)');z.append('end')
 z.append('fn read32(input:readbuf,offset:usize) -> (u32) effects(read,trap) entry(start)');z.append('block start(input:readbuf,offset:usize)')
 for i in range(4):
  c(f'i{i}',i,'usize');c(f's{i}',8*i,'u32');l(f'at{i}:usize = int.add.wrap(offset,i{i})');l(f'b{i}:u8 = buffer.load(input,at{i})');l(f'u{i}:u32 = int.cast(b{i}) {{"mode":"wrap"}}');l(f'p{i}:u32 = int.shl.checked(u{i},s{i})')
 l('lo:u32 = bit.or(p0,p1)');l('hi:u32 = bit.or(p2,p3)');l('word:u32 = bit.or(lo,hi)');l('ret(word)');z.append('end')
 z.append('fn store32(output:mutbuf,offset:usize,word:u32) -> () effects(write,trap) entry(start)');z.append('block start(output:mutbuf,offset:usize,word:u32)')
 for i in range(4):
  c(f'i{i}',i,'usize');c(f's{i}',8*i,'u32');l(f'word{i}:u32 = int.shr.checked(word,s{i})');l(f'b{i}:u8 = int.cast(word{i}) {{"mode":"wrap"}}');l(f'at{i}:usize = int.add.wrap(offset,i{i})');l(f'_ = buffer.store(output,at{i},b{i})')
 l('ret()');z.append('end')
 return ('\n'.join(z)+'\n').encode()
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args();b=make()
 if a.check:assert b==OUT.read_bytes()
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
