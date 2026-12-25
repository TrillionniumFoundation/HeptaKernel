#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import argparse,hashlib
ROOT=Path(__file__).resolve().parents[1]
def gen(old):
 assert hashlib.sha256(old).hexdigest()=='029e836f8211fd0985cb2612fa25bc7ab46b2255f6864989cfdd89976add9d66'
 s=old.decode();a=s.index("  ok_l:bool");b=s.index("block inspect(",a)
 new='''  left_l:usize = int.sub.wrap(lpn,li)
  four_l:usize = const() {"value":4}
  fast_l:bool = compare.ge(left_l,four_l)
  branch fast_l lane0(lt,lp,lb,ltn,lpn,li) tail(lt,lp,lb,ltn,lpn,li)
block tail(tt:readbuf,tp:readbuf,tb:bool,ttn:usize,tpn:usize,ti:usize)
  ok_t:bool = compare.lt(ti,tpn)
  branch ok_t inspect(tt,tp,tb,ttn,tpn,ti) invalid()
'''
 for i in range(4):
  name=f"lane{i}";nextname=f"lane{i+1}" if i<3 else "lens"
  new+=f'''block {name}(t{i}:readbuf,p{i}:readbuf,b{i}:bool,tn{i}:usize,pn{i}:usize,i{i}:usize)
  ch{i}:u8 = buffer.load(p{i},i{i})
  z{i}:u8 = const() {{"value":0}}
  stop{i}:bool = compare.eq(ch{i},z{i})
  one{i}:usize = const() {{"value":1}}
  next{i}:usize = int.add.wrap(i{i},one{i})
  zero{i}:usize = const() {{"value":0}}
  branch stop{i} scan(t{i},p{i},b{i},tn{i},i{i},zero{i}) {nextname}(t{i},p{i},b{i},tn{i},pn{i},next{i})
'''
 q=(s[:a]+new+s[b:]).encode();assert q.split(b"block inspect(")[1]==old.split(b"block inspect(")[1];return q
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_strprefix_stack_alt_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_strprefix_chunk4_v1.hepta");p.add_argument("--check",action="store_true");a=p.parse_args();b=gen(a.old.read_bytes())
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
