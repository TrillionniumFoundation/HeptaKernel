#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original statfs value projections, no filesystem lookup or user pointer."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-statfs-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    return lock
PROFILES=[('native64',120,120,'copy'),('native64_statfs64',120,120,'copy'),('compat32',120,64,'compat32'),('compat64',120,84,'compat64'),('native32',84,64,'native32'),('native32_statfs64',84,84,'copy')]
def author():
    names=['native_linux_statfs_'+p[0]+'_v1' for p in PROFILES]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,a,b,kind) in zip(names,PROFILES):
      fn=[f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{a}}}
  so:usize = const() {{"value":{b}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid parse(input,output) invalid()''']
      if kind=='copy':
        fn += [f'''block parse(pi:readbuf,po:mutbuf)
  size:u64 = const() {{"value":{a}}}
  retv:u64 = call(pi,po,size) {{"function":"sf_copy"}}
  ret(retv)''']
      else:
        # Fixed input offsets and widths of original kstatfs (LP64 or i386).
        offsets=[0,8,16,24,32,40,48,56,64,72,80] if a==120 else [0,4,8,16,24,32,40,48,56,60,64]
        widths=[8]*11 if a==120 else [4,4,8,8,8,8,8,8,4,4,4]
        outoffs=[0,4,8,12,16,20,24,28,36,40,44] if b==64 else [0,4,8,16,24,32,40,48,56,60,64]
        outwidth=[4,4,4,4,4,4,4,8,4,4,4] if b==64 else [4,4,8,8,8,8,8,8,4,4,4]
        fn += ['block parse(pi:readbuf,po:mutbuf)']
        for k,(off,w) in enumerate(zip(offsets,widths)):fn += [f'  i{k}:u64 = const() {{"value":{off}}}',f'  w{k}:u64 = const() {{"value":{w}}}',f'  x{k}:u64 = call(pi,i{k},w{k}) {{"function":"sf_read"}}']
        # Guard only original fields. For native32 long bsize/frsize, C
        # unsigned-u64 promotion sign-extends negatives => high32 set.
        cap=2147483647 if kind=='native32' else 4294967295
        fn += [f'  sizecap:u64 = const() {{"value":{cap}}}','  bsz:bool = compare.le(x1,sizecap)','  fsz:bool = compare.le(x9,sizecap)','  sizes:bool = bool.and(bsz,fsz)']
        if b==64:
          fn += ['  cap:u64 = const() {"value":4294967295}','  b0:bool = compare.le(x2,cap)','  b1:bool = compare.le(x3,cap)','  b2:bool = compare.le(x4,cap)','  bb:bool = bool.and(b0,b1)','  bbb:bool = bool.and(bb,b2)','  ff:bool = call(x5) {"function":"sf_files_ok"}','  fe:bool = call(x6) {"function":"sf_files_ok"}','  files:bool = bool.and(ff,fe)','  blk:bool = bool.and(sizes,bbb)','  good:bool = bool.and(blk,files)']
        else:fn += ['  good:bool = bool.and(sizes,sizes)']
        # Avoid a many-parameter block (source disjoint call/branch profile):
        # guard before writing, then reload immutable readbuf numeric values
        # in the success block. Never reread live kernel memory.
        fn += ['  branch good project(pi,po) overflow()','block project(ri:readbuf,ro:mutbuf)']
        for k,(off,w,oo,ow) in enumerate(zip(offsets,widths,outoffs,outwidth)):
          fn += [f'  pi{k}:u64 = const() {{"value":{off}}}',f'  pw{k}:u64 = const() {{"value":{w}}}',f'  v{k}:u64 = call(ri,pi{k},pw{k}) {{"function":"sf_read"}}',f'  oo{k}:u64 = const() {{"value":{oo}}}',f'  ow{k}:u64 = const() {{"value":{ow}}}',f'  q{k}:u32 = call(ro,oo{k},v{k},ow{k}) {{"function":"sf_write"}}']
        fn += [f'''  zero:u64 = const() {{"value":0}}
  pad0:u64 = const() {{"value":{b-16}}}
  pad1:u64 = const() {{"value":{b-8}}}
  eight:u64 = const() {{"value":8}}
  qpad0:u32 = call(ro,pad0,zero,eight) {{"function":"sf_write"}}
  qpad1:u32 = call(ro,pad1,zero,eight) {{"function":"sf_write"}}
  ret(zero)
block overflow()
  err_over:u64 = const() {{"value":18446744073709551541}}
  ret(err_over)''']
      fn += ['''block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
      s+=fn
    s+=['''fn sf_files_ok(x:u64) -> (bool) effects() entry(start)
block start(x:u64)
  cap:u64 = const() {"value":4294967295}
  inf:u64 = const() {"value":18446744073709551615}
  narrow:bool = compare.le(x,cap)
  sentinel:bool = compare.eq(x,inf)
  ok:bool = bool.or(narrow,sentinel)
  ret(ok)
end
fn sf_copy(input:readbuf,output:mutbuf,count:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf,count:u64)
  first:u64 = const() {"value":0}
  jump loop(input,output,count,first)
block loop(li:readbuf,lo:mutbuf,lc:u64,ln:u64)
  more:bool = compare.lt(ln,lc)
  branch more copy_byte(li,lo,lc,ln) done()
block copy_byte(bi:readbuf,bo:mutbuf,bc:u64,bn:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  octet:u8 = buffer.load(bi,address)
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,bc,advanced)
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
end
fn sf_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64,count:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,count,first,first)
block loop(li:readbuf,lo:u64,lc:u64,ln:u64,lv:u64)
  more:bool = compare.lt(ln,lc)
  branch more read_byte(li,lo,lc,ln,lv) done(lv)
block read_byte(bi:readbuf,bo:u64,bc:u64,bn:u64,bv:u64)
  pos:u64 = int.add.wrap(bo,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  octet:u8 = buffer.load(bi,address)
  widened:u64 = int.cast(octet) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shl.checked(widened,shift)
  combined:u64 = bit.or(bv,shifted)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,bc,advanced,combined)
block done(word:u64)
  ret(word)
end
fn sf_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64,count:u64)
  first:u64 = const() {"value":0}
  jump loop(output,offset,value,count,first)
block loop(lo:mutbuf,lf:u64,lv:u64,lc:u64,ln:u64)
  more:bool = compare.lt(ln,lc)
  branch more write_byte(lo,lf,lv,lc,ln) done()
block write_byte(bo:mutbuf,bf:u64,bv:u64,bc:u64,bn:u64)
  pos:u64 = int.add.wrap(bf,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bf,bv,bc,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end''']
    return '\n'.join(s)+'\n'
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
