#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate flattened orchestration variant of bounded neutral i386 branch object writer."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_branch_object_v1 import author as original
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_branch_object_compact_v1.hepta'
def author():
 s=original().decode().replace('native_hia_neutral_i386_branch_object_v1','native_hia_neutral_i386_branch_object_compact_v1')
 a=s.index('block generate(');b=s.index('block bad()',a)
 x=s.index('fn streams(');y=s.index('fn emit_stream(',x);body=s[s.index('block start(input:readbuf,out:mutbuf,plan:u64)',x):y]
 body=body[body.index('  mask:'):body.index('  done:')]
 body=body.replace('bit.and(plan,mask)','bit.and(gp,mask)').replace('int.shr.checked(plan,eight)','int.shr.checked(gp,eight)').replace('call(input,out,lplan)','call(gi,go,lplan)').replace('call(input,out,rplan)','call(gi,go,rplan)')
 body=body.replace('  p:u64','  q:u64')
 total=520
 s=s[:a]+'''block generate(gi:readbuf,go:mutbuf,gp:u64)
  gz:u64 = call(go) {"function":"zero_output"}
  gh:u64 = call(go) {"function":"write_headers"}
  gt:u64 = call(gi,go) {"function":"threshold"}
'''+body+f'  done:u64 = const() {{"value":{total}}}\n  ret(done)\n'+s[b:]
 a=s.index('fn write_object(');b=s.index('fn threshold(',a);old=s[a:b]
 headers=old[old.index('  h0:'):old.index('  ht:')].replace('call(ho)','call(out)')
 s=s[:a]+f'''fn zero_output(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
  z:u64 = const() {{"value":0}}
  jump clear(out,z)
block clear(co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  pos:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,pos,c0)
  cn:u64 = int.add.wrap(cj,c1)
  cm:bool = compare.lt(cn,ct)
  branch cm clear(co,cn) done()
block done()
  v:u64 = const() {{"value":0}}
  ret(v)
end
fn write_headers(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
'''+headers+'  z:u64 = const() {"value":0}\n  ret(z)\nend\n'+s[b:]
 x=s.index('fn streams(');y=s.index('fn emit_stream(',x);s=s[:x]+s[y:]
 # avoid SSA collisions in outer function's first blocks (max/valid etc).
 s=s.replace('  a:u64 = call(gi,go,lplan)','  ga:u64 = call(gi,go,lplan)').replace('  b:u64 = call(gi,go,rplan)','  gb:u64 = call(gi,go,rplan)')
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
