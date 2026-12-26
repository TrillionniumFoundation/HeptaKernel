#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original old stat and native i386 new stat copied record values."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-legacy-stat-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    for p,v in lock['related_helpers'].items():
        if ident((ROOT/p).read_bytes())!=v:raise ValueError('wrong helper source: '+p)
    return lock
PROFILES=[('old_lp64',192,32,64,'old'),('old_ilp32',172,32,32,'old'),('new_ilp32',172,64,32,'new')]
def author():
    names=['native_linux_legacy_stat_'+p[0]+'_values_v1' for p in PROFILES]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,native,outsize,bits,kind) in zip(names,PROFILES):
      s += [f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{native+24}}}
  so:usize = const() {{"value":{outsize}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check_flag(input,output) invalid()
block check_flag(fi:readbuf,fo:mutbuf)
  fp:u64 = const() {{"value":{native+16}}}
  fw:u64 = const() {{"value":8}}
  flag:u64 = call(fi,fp,fw) {{"function":"ls_read"}}
  one:u64 = const() {{"value":1}}
  ok:bool = compare.le(flag,one)
  branch ok {'check_size' if kind=='new' else 'check_ino'}(fi,fo,flag) invalid()
block check_ino(ii:readbuf,io:mutbuf,iflag:u64)
  ip:u64 = const() {{"value":32}}
  iw:u64 = const() {{"value":8}}
  ino:u64 = call(ii,ip,iw) {{"function":"ls_read"}}
  cap:u64 = const() {{"value":{65535 if kind=='old' else 4294967295}}}
  fits:bool = compare.le(ino,cap)
  branch fits check_nlink(ii,io,iflag) overflow()
block check_nlink(ni:readbuf,no:mutbuf,nflag:u64)
  np:u64 = const() {{"value":8}}
  nw:u64 = const() {{"value":4}}
  nlink:u64 = call(ni,np,nw) {{"function":"ls_read"}}
  ncap:u64 = const() {{"value":65535}}
  nfits:bool = compare.le(nlink,ncap)
  branch nfits {'check_size' if kind=='old' and bits==32 else 'project'}(ni,no,nflag) overflow()''']
      if bits==32:
        s += [f'''block check_size(si_:readbuf,so_:mutbuf,sflag:u64)
  sp:u64 = const() {{"value":56}}
  sw:u64 = const() {{"value":8}}
  size:u64 = call(si_,sp,sw) {{"function":"ls_read"}}
  scap:u64 = const() {{"value":2147483647}}
  sign:u64 = const() {{"value":9223372036854775808}}
  nonover:bool = compare.le(size,scap)
  negative:bool = compare.ge(size,sign)
  sfits:bool = bool.or(nonover,negative)
  branch sfits {'check_ino' if kind=='new' else 'project'}(si_,so_,sflag) overflow()''']
      s += ['block project(pi:readbuf,po:mutbuf,pflag:u64)']
      if kind=='old':
        tt=(64,80,96) if bits==64 else (64,76,88)
        rows=[(40,4,0,2,'olddev'),(32,8,2,2,'id'),(4,2,4,2,'id'),(8,4,6,2,'id'),(native,4,8,2,'uid'),(native+4,4,10,2,'gid'),(44,4,12,2,'olddev'),(56,8,16,4,'id')]+[(t,8,o,4,'id') for t,o in zip(tt,(20,24,28))]
      else:
        rows=[(40,4,0,4,'newdev'),(32,8,4,4,'id'),(4,2,8,2,'id'),(8,4,10,2,'id'),(native,4,12,2,'uid'),(native+4,4,14,2,'gid'),(44,4,16,4,'newdev'),(56,8,20,4,'id'),(12,4,24,4,'id'),(112,8,28,4,'id')]
        for t,o in zip((64,76,88),(32,40,48)):rows.extend([(t,8,o,4,'id'),(t+8,4,o+4,4,'id')])
      for k,(a,w,b,ow,tr) in enumerate(rows):
        s += [f'  i{k}:u64 = const() {{"value":{a}}}',f'  iw{k}:u64 = const() {{"value":{w}}}',f'  x{k}:u64 = call(pi,i{k},iw{k}) {{"function":"ls_read"}}'];v=f'x{k}'
        if tr in ('olddev','newdev'):
          fn='ls_olddev' if tr=='olddev' else 'ls_dev';s += [f'  v{k}:u64 = call(x{k}) {{"function":"{fn}"}}'];v=f'v{k}'
        elif tr in ('uid','gid'):
          off=native+(8 if tr=='uid' else 12)
          s += [f'  fallp{k}:u64 = const() {{"value":{off}}}',f'  fall{k}:u64 = call(pi,fallp{k},iw{k}) {{"function":"ls_read"}}',f'  v{k}:u64 = call(x{k},fall{k},pflag) {{"function":"ls_uid"}}'];v=f'v{k}'
        s += [f'  o{k}:u64 = const() {{"value":{b}}}',f'  ow{k}:u64 = const() {{"value":{ow}}}',f'  q{k}:u32 = call(po,o{k},{v},ow{k}) {{"function":"ls_write"}}']
      pad,pw=(14,2) if kind=='old' else (56,8)
      s += [f'''  zero:u64 = const() {{"value":0}}
  pad:u64 = const() {{"value":{pad}}}
  padw:u64 = const() {{"value":{pw}}}
  qpad:u32 = call(po,pad,zero,padw) {{"function":"ls_write"}}
  ret(zero)
block overflow()
  over:u64 = const() {{"value":18446744073709551541}}
  ret(over)
block invalid()
  err:u64 = const() {{"value":18446744073709551594}}
  ret(err)
end''']
    s += ['''fn ls_olddev(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  major:u64 = int.shr.checked(x,twenty)
  minmask:u64 = const() {"value":1048575}
  minor:u64 = bit.and(x,minmask)
  eight:u64 = const() {"value":8}
  m:u64 = int.shl.checked(major,eight)
  v:u64 = bit.or(m,minor)
  ret(v)
end''']
    prev=(ROOT/'src/linux_compat_stat_values_v1.hepta').read_text()
    return '\n'.join(s)+'\n'+prev[prev.index('fn cs_dev('):].replace('cs_dev','ls_dev').replace('cs_uid','ls_uid').replace('cs_read','ls_read').replace('cs_write','ls_write')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
