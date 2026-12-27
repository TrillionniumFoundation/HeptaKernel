#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original statx copied projection with explicit already mapped UID/GID values."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-statx-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    for p,v in lock['related_helpers'].items():
        if ident((ROOT/p).read_bytes())!=v:raise ValueError('wrong helper source: '+p)
    return lock
# input offset / input width / output offset / output width / transform
def fields(bits):
    native=192 if bits==64 else 172
    longw=8 if bits==64 else 4
    times=[64,80,96,112] if bits==64 else [64,76,88,100]
    blocks=128 if bits==64 else 112
    dio=160 if bits==64 else 144
    rows=[(0,4,0,4,'mask'),(12,4,4,4,'id'),(16,8,8,8,'attr'),(8,4,16,4,'id'),
          (native,4,20,4,'id'),(native+4,4,24,4,'id'),(4,2,28,2,'id'),(32,8,32,8,'id'),
          (56,8,40,8,'id'),(blocks,8,48,8,'id'),(24,8,56,8,'id')]
    for t,o in zip((times[0],times[3],times[2],times[1]),(64,80,96,112)):
      rows.extend([(t,8,o,8,'id'),(t+8,longw,o+8,4,'id')])
    rows.extend([(44,4,128,4,'major'),(44,4,132,4,'minor'),(40,4,136,4,'major'),(40,4,140,4,'minor'),
        (blocks+8,8,144,8,'id'),(dio,4,152,4,'id'),(dio+4,4,156,4,'id'),(blocks+24,8,160,8,'id'),
        (dio+12,4,168,4,'id'),(dio+16,4,172,4,'id'),(dio+24,4,176,4,'id'),(dio+8,4,180,4,'id'),(dio+20,4,184,4,'id')])
    return native,rows
def author():
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_statx_lp64_values_v1,native_linux_statx_ilp32_values_v1,native_linux_statx_request_values_v1)']
    for bits in (64,32):
      native,rows=fields(bits);name='native_linux_statx_'+('lp64' if bits==64 else 'ilp32')+'_values_v1'
      s+=[f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{native+8}}}
  so:usize = const() {{"value":256}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid clear_init(input,output) invalid()
block clear_init(ci:readbuf,co:mutbuf)
  z:u64 = const() {{"value":0}}
  jump clear(ci,co,z)
block clear(zi:readbuf,zo:mutbuf,zn:u64)
  cap:u64 = const() {{"value":256}}
  more:bool = compare.lt(zn,cap)
  branch more clear_byte(zi,zo,zn) project(zi,zo)
block clear_byte(bi:readbuf,bo:mutbuf,bn:u64)
  addr:usize = int.cast(bn) {{"mode":"wrap"}}
  zero_byte:u8 = const() {{"value":0}}
  _ = buffer.store(bo,addr,zero_byte)
  one:u64 = const() {{"value":1}}
  advanced:u64 = int.add.wrap(bn,one)
  jump clear(bi,bo,advanced)
block project(pi:readbuf,po:mutbuf)''']
      for k,(a,w,b,ow,tr) in enumerate(rows):
        s += [f'  i{k}:u64 = const() {{"value":{a}}}',f'  iw{k}:u64 = const() {{"value":{w}}}',f'  x{k}:u64 = call(pi,i{k},iw{k}) {{"function":"sx_read"}}']
        v=f'x{k}'
        if tr in ('mask','attr','minor'):
          m={'mask':0xbfffffff,'attr':0x7fffffffffffffff,'minor':0xfffff}[tr]
          s += [f'  mask{k}:u64 = const() {{"value":{m}}}',f'  v{k}:u64 = bit.and(x{k},mask{k})'];v=f'v{k}'
        elif tr=='major':
          s += [f'  shift{k}:u64 = const() {{"value":20}}',f'  v{k}:u64 = int.shr.checked(x{k},shift{k})'];v=f'v{k}'
        s += [f'  o{k}:u64 = const() {{"value":{b}}}',f'  ow{k}:u64 = const() {{"value":{ow}}}',f'  q{k}:u32 = call(po,o{k},{v},ow{k}) {{"function":"sx_write"}}']
      s += ['''  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
    s += ['''fn native_linux_statx_request_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":8}
  so:usize = const() {"value":4}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid parse(input,output) invalid()
block parse(pi:readbuf,po:mutbuf)
  z:u64 = const() {"value":0}
  four:u64 = const() {"value":4}
  mask:u64 = call(pi,four,four) {"function":"sx_read"}
  reserved:u64 = const() {"value":2147483648}
  bit:u64 = bit.and(mask,reserved)
  isbad:bool = compare.ne(bit,z)
  branch isbad invalid() check_flags(pi,po,mask)
block check_flags(fi:readbuf,fo:mutbuf,fm:u64)
  fz:u64 = const() {"value":0}
  fw:u64 = const() {"value":4}
  flags:u64 = call(fi,fz,fw) {"function":"sx_read"}
  sync:u64 = const() {"value":24576}
  bits:u64 = bit.and(flags,sync)
  both:bool = compare.eq(bits,sync)
  branch both invalid() project(fo,fm)
block project(po_:mutbuf,pm:u64)
  pz:u64 = const() {"value":0}
  pw:u64 = const() {"value":4}
  keep:u64 = const() {"value":3221225471}
  v:u64 = bit.and(pm,keep)
  q:u32 = call(po_,pz,v,pw) {"function":"sx_write"}
  ret(pz)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
    prev=(ROOT/'src/linux_time_abi_values_v1.hepta').read_text()
    return '\n'.join(s)+'\n'+prev[prev.index('fn ta_read('):].replace('ta_read','sx_read').replace('ta_write','sx_write')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
