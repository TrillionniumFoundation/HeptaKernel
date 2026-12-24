#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate fixed literal word selection from exact retained original boolean choices."""
from pathlib import Path
import argparse,re,hashlib
ROOT=Path(__file__).resolve().parents[1];HEADER=ROOT/'tests/linux_reference/string_choices_locked/include/linux/string_choices.h';OUT=ROOT/'src/linux_string_choices_literal_v1.hepta'
def generate():
    raw=HEADER.read_bytes();assert hashlib.sha256(raw).hexdigest()=='057c043cfc1ed90beaab10874e239d4b994d34d850c8a960be1857da31ad20eb' and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='ee84087d4b26bca214cb288f0251af0ed97b253d'
    s=raw.decode();pairs=re.findall(r'static inline const char \*(str_\w+)\(bool v\)\s*\{\s*return v \? "([a-z]+)" : "([a-z]+)";\s*\}',s)
    assert len(pairs)==11 and all(len(a)<=8 and len(b)<=8 for _,a,b in pairs)
    for fn,a,b in pairs:assert re.search(r'#define str_'+b+'_'+a+r'\(v\)\s+'+fn+r'\(!\(v\)\)',s)
    assert 'return num == 1 ? "" : "s";' in s
    head='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_string_choices_literal_v1)
fn native_linux_string_choices_literal_v1(output:mutbuf,selector:u64,value:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,selector:u64,value:u64)
  n:usize = buffer.len(output)
  cap:usize = const() {"value":4096}
  last:u64 = const() {"value":22}
  a:bool = compare.le(n,cap)
  b:bool = compare.le(selector,last)
  fit:bool = bool.and(a,b)
  branch fit determine(output,selector,value,n) invalid()
block determine(do_:mutbuf,ds:u64,dv:u64,dn:usize)
  word:u64 = call(ds,dv) {"function":"label"}
  length:u64 = call(word) {"function":"length"}
  one:u64 = const() {"value":1}
  needed:u64 = int.add.wrap(length,one)
  ext:u64 = int.cast(dn) {"mode":"wrap"}
  fits:bool = compare.le(needed,ext)
  branch fits setup(do_,word,length) invalid()
block setup(so:mutbuf,sw:u64,sl:u64)
  zero:u64 = const() {"value":0}
  jump emit(so,sw,sl,zero)
block emit(eo:mutbuf,ew:u64,el:u64,ei:u64)
  x:u8 = int.cast(ew) {"mode":"wrap"}
  addr:usize = int.cast(ei) {"mode":"wrap"}
  _ = buffer.store(eo,addr,x)
  more:bool = compare.lt(ei,el)
  branch more advance(eo,ew,el,ei) done(el)
block advance(ao:mutbuf,aw:u64,al:u64,ai:u64)
  eight:u64 = const() {"value":8}
  one_a:u64 = const() {"value":1}
  shifted:u64 = int.shr.checked(aw,eight)
  next:u64 = int.add.wrap(ai,one_a)
  jump emit(ao,shifted,al,next)
block done(dl:u64)
  ret(dl)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn length(word:u64) -> (u64) effects(trap) entry(start)
block start(word:u64)
  zero:u64 = const() {"value":0}
  jump scan(word,zero)
block scan(sw:u64,sn:u64)
  z:u64 = const() {"value":0}
  more:bool = compare.ne(sw,z)
  branch more next(sw,sn) done(sn)
block next(nw:u64,nn:u64)
  one:u64 = const() {"value":1}
  eight:u64 = const() {"value":8}
  nv:u64 = int.shr.checked(nw,eight)
  ni:u64 = int.add.wrap(nn,one)
  jump scan(nv,ni)
block done(dn:u64)
  ret(dn)
end
fn label(selector:u64,value:u64) -> (u64) effects(trap) entry(start)
block start(selector:u64,value:u64)
  plural:u64 = const() {"value":22}
  is_plural:bool = compare.eq(selector,plural)
  branch is_plural plural_word(value) pair(selector,value)
block plural_word(pv:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  s:u64 = const() {"value":115}
  singular:bool = compare.eq(pv,one)
  word:u64 = select(singular,zero,s)
  ret(word)
block pair(ps:u64,pv2:u64)
  one_p:u64 = const() {"value":1}
  zero_p:u64 = const() {"value":0}
  inv:u64 = bit.and(ps,one_p)
  truth:bool = compare.ne(pv2,zero_p)
  inverse:bool = compare.ne(inv,zero_p)
  actual:bool = compare.ne(truth,inverse)
  idx:u64 = int.shr.checked(ps,one_p)
  jump select0(idx,actual)
'''
    for i,(_,a,b) in enumerate(pairs):
        if i<len(pairs)-1:head+=f'''block select{i}(q{i}:u64,t{i}:bool)
  k{i}:u64 = const() {{"value":{i}}}
  hit{i}:bool = compare.eq(q{i},k{i})
  branch hit{i} value{i}(t{i}) select{i+1}(q{i},t{i})
'''
        else:head+=f'''block select{i}(q{i}:u64,t{i}:bool)
  jump value{i}(t{i})
'''
        av=int.from_bytes(a.encode(),'little');bv=int.from_bytes(b.encode(),'little')
        head+=f'''block value{i}(truth{i}:bool)
  pos{i}:u64 = const() {{"value":{av}}}
  neg{i}:u64 = const() {{"value":{bv}}}
  chosen{i}:u64 = select(truth{i},pos{i},neg{i})
  ret(chosen{i})
'''
    return head+'end\n'
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();s=generate()
    if a.write:OUT.write_text(s)
    assert OUT.read_text()==s;print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
