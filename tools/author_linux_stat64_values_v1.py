#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native i386 vs compat IA32 stat64 copied value fields; exact untouched padding."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-stat64-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    for p,v in lock['related_helpers'].items():
        if ident((ROOT/p).read_bytes())!=v:raise ValueError('wrong helper source: '+p)
    return lock
def author():
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_stat64_ilp32_values_v1,native_linux_stat64_ia32_values_v1)']
    for bits in (32,64):
      native=172 if bits==32 else 192;name='native_linux_stat64_'+('ilp32' if bits==32 else 'ia32')+'_values_v1'
      w=4 if bits==32 else 8
      times=(64,76,88) if bits==32 else (64,80,96)
      # Native i386 initializes exactly both explicit pad words; the IA32
      # emulation path never writes them. In both paths named fields all write.
      rows=[(40,4,0,8,'dev'),(32,8,12,4,'id'),(4,2,16,4,'id'),(8,4,20,4,'id'),
        (native,4,24,4,'id'),(native+4,4,28,4,'id'),(44,4,32,8,'dev'),(56,8,44,8,'id'),
        (12,4,52,4,'id'),(112 if bits==32 else 128,8,56,8,'id')]
      for t,o in zip(times,(64,72,80)):rows.extend([(t,8,o,4,'id'),(t+8,w,o+4,4,'id')])
      rows.append((32,8,88,8,'id'))
      s+=[f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{native+8}}}
  so:usize = const() {{"value":96}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)''']
      for k,(a,iw,b,ow,tr) in enumerate(rows):
        s += [f'  i{k}:u64 = const() {{"value":{a}}}',f'  iw{k}:u64 = const() {{"value":{iw}}}',f'  x{k}:u64 = call(pi,i{k},iw{k}) {{"function":"s64_read"}}']
        v=f'x{k}'
        if tr=='dev':s += [f'  v{k}:u64 = call(x{k}) {{"function":"s64_dev"}}'];v=f'v{k}'
        s += [f'  o{k}:u64 = const() {{"value":{b}}}',f'  ow{k}:u64 = const() {{"value":{ow}}}',f'  q{k}:u32 = call(po,o{k},{v},ow{k}) {{"function":"s64_write"}}']
      s += ['  zero:u64 = const() {"value":0}']
      if bits==32:
        s += ['''  pad0:u64 = const() {"value":8}
  pad3:u64 = const() {"value":40}
  four:u64 = const() {"value":4}
  p0:u32 = call(po,pad0,zero,four) {"function":"s64_write"}
  p3:u32 = call(po,pad3,zero,four) {"function":"s64_write"}''']
      s += ['''  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
    s += ['''fn s64_dev(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  maj:u64 = int.shr.checked(x,twenty)
  minmask:u64 = const() {"value":1048575}
  minor:u64 = bit.and(x,minmask)
  lowmask:u64 = const() {"value":255}
  low:u64 = bit.and(minor,lowmask)
  uppermask:u64 = const() {"value":1048320}
  upper:u64 = bit.and(minor,uppermask)
  eight:u64 = const() {"value":8}
  twelve:u64 = const() {"value":12}
  mp:u64 = int.shl.checked(maj,eight)
  up:u64 = int.shl.checked(upper,twelve)
  first:u64 = bit.or(low,mp)
  encoded:u64 = bit.or(first,up)
  ret(encoded)
end''']
    prev=(ROOT/'src/linux_time_abi_values_v1.hepta').read_text()
    return '\n'.join(s)+'\n'+prev[prev.index('fn ta_read('):].replace('ta_read','s64_read').replace('ta_write','s64_write')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
