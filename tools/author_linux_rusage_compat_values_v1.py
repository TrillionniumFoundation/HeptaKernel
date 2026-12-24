#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original copied rusage compat narrowing and explicit who value guard."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-rusage-compat-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    for p,v in lock['related_helpers'].items():
        if ident((ROOT/p).read_bytes())!=v:raise ValueError('wrong helper source: '+p)
    return lock
def author():
    s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_compat_rusage_values_v1,native_linux_compat_rusage_checked_values_v1,native_linux_rusage_ilp32_copied_values_v1,native_linux_rusage_who_value_v1)
fn native_linux_compat_rusage_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":144}
  so:usize = const() {"value":72}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  zero:u64 = const() {"value":0}
  jump loop(pi,po,zero)
block loop(li:readbuf,lo:mutbuf,ln:u64)
  cap:u64 = const() {"value":72}
  more:bool = compare.lt(ln,cap)
  branch more project_field(li,lo,ln) done()
block project_field(fi:readbuf,fo:mutbuf,findex:u64)
  two:u64 = const() {"value":2}
  eight:u64 = const() {"value":8}
  three:u64 = const() {"value":3}
  base:u64 = const() {"value":0}
  field_index:u64 = int.shr.checked(findex,two)
  byte_index:u64 = bit.and(findex,three)
  inpos:u64 = int.mul.wrap(field_index,eight)
  offp:u64 = int.add.wrap(inpos,base)
  full:u64 = int.add.wrap(offp,byte_index)
  ia:usize = int.cast(full) {"mode":"wrap"}
  oa:usize = int.cast(findex) {"mode":"wrap"}
  v:u8 = buffer.load(fi,ia)
  _ = buffer.store(fo,oa,v)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(findex,one)
  jump loop(fi,fo,advanced)
block done()
  result:u64 = const() {"value":0}
  ret(result)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn native_linux_compat_rusage_checked_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":148}
  so:usize = const() {"value":72}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check_who(input,output) invalid()
block check_who(ci:readbuf,co:mutbuf)
  wrc:u64 = call(ci) {"function":"ru_who"}
  wz:u64 = const() {"value":0}
  ok:bool = compare.eq(wrc,wz)
  branch ok project(ci,co) invalid()
block project(pi:readbuf,po:mutbuf)
  zero:u64 = const() {"value":0}
  jump loop(pi,po,zero)
block loop(li:readbuf,lo:mutbuf,ln:u64)
  cap:u64 = const() {"value":72}
  more:bool = compare.lt(ln,cap)
  branch more project_field(li,lo,ln) done()
block project_field(fi:readbuf,fo:mutbuf,findex:u64)
  two:u64 = const() {"value":2}
  eight:u64 = const() {"value":8}
  three:u64 = const() {"value":3}
  base:u64 = const() {"value":4}
  field_index:u64 = int.shr.checked(findex,two)
  byte_index:u64 = bit.and(findex,three)
  inpos:u64 = int.mul.wrap(field_index,eight)
  offp:u64 = int.add.wrap(inpos,base)
  full:u64 = int.add.wrap(offp,byte_index)
  ia:usize = int.cast(full) {"mode":"wrap"}
  oa:usize = int.cast(findex) {"mode":"wrap"}
  v:u8 = buffer.load(fi,ia)
  _ = buffer.store(fo,oa,v)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(findex,one)
  jump loop(fi,fo,advanced)
block done()
  result:u64 = const() {"value":0}
  ret(result)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn native_linux_rusage_ilp32_copied_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":76}
  so:usize = const() {"value":72}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check_who(input,output) invalid()
block check_who(ci:readbuf,co:mutbuf)
  wrc:u64 = call(ci) {"function":"ru_who"}
  wz:u64 = const() {"value":0}
  ok:bool = compare.eq(wrc,wz)
  branch ok project(ci,co) invalid()
block project(pi:readbuf,po:mutbuf)
  z:u64 = const() {"value":0}
  jump loop(pi,po,z)
block loop(li:readbuf,lo:mutbuf,ln:u64)
  cap:u64 = const() {"value":72}
  more:bool = compare.lt(ln,cap)
  branch more byte_copy(li,lo,ln) done()
block byte_copy(bi:readbuf,bo:mutbuf,bn:u64)
  base:u64 = const() {"value":4}
  ip:u64 = int.add.wrap(bn,base)
  ia:usize = int.cast(ip) {"mode":"wrap"}
  oa:usize = int.cast(bn) {"mode":"wrap"}
  v:u8 = buffer.load(bi,ia)
  _ = buffer.store(bo,oa,v)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,advanced)
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn native_linux_rusage_who_value_v1(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  il:usize = buffer.len(input)
  si:usize = const() {"value":4}
  valid:bool = compare.eq(il,si)
  branch valid check(input) invalid()
block check(ci:readbuf)
  wrc:u64 = call(ci) {"function":"ru_who"}
  wz:u64 = const() {"value":0}
  ok:bool = compare.eq(wrc,wz)
  branch ok success() invalid()
block success()
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn ru_who(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  z:u64 = const() {"value":0}
  four:u64 = const() {"value":4}
  who:u64 = call(input,z,four) {"function":"ru_read"}
  child:u64 = const() {"value":4294967295}
  thread:u64 = const() {"value":1}
  selfok:bool = compare.eq(who,z)
  childok:bool = compare.eq(who,child)
  threadok:bool = compare.eq(who,thread)
  first:bool = bool.or(selfok,childok)
  all:bool = bool.or(first,threadok)
  branch all good() bad()
block good()
  g:u64 = const() {"value":0}
  ret(g)
block bad()
  b:u64 = const() {"value":18446744073709551594}
  ret(b)
end

'''
    previous=(ROOT/'src/linux_time_abi_values_v1.hepta').read_text()
    return '\n'.join(v for v in (s+previous[previous.index('fn ta_read('):previous.index('fn ta_write(')].replace('ta_read','ru_read')).splitlines() if v)+'\n'
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
