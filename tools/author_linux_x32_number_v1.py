#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author pure x32 number classification from exact upstream table, not live dispatch."""
import argparse
from pathlib import Path
import json, hashlib
ROOT=Path(__file__).resolve().parents[1]
def ident(b): return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-x32-number-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d': raise ValueError('wrong pin')
    for p,i in lock['source'].items():
        if ident((root/p).read_bytes())!=i: raise ValueError('wrong source: '+p)
    return root/'arch/x86/entry/syscalls/syscall_64.tbl'
def author(table):
    rows={}
    for l in table.read_text().splitlines():
        p=l.split()
        if p and p[0].isdigit() and p[1] in ('common','x32'):
            n=int(p[0]); assert n not in rows
            rows[n]=4 if len(p)<4 else (2 if p[1]=='common' else 3)
    assert max(rows)==547 and [sum(x==k for x in rows.values()) for k in (2,3,4)]==[333,36,6]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_x32_number_v1)',
'''fn native_linux_x32_number_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":16}
  so:usize = const() {"value":8}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid parse(input,output) invalid()
block parse(pi:readbuf,po:mutbuf)
  z:u64 = const() {"value":0}
  p8:u64 = const() {"value":8}
  raw:u64 = call(pi,z) {"function":"x32_read"}
  enabled:u64 = call(pi,p8) {"function":"x32_read"}
  one:u64 = const() {"value":1}
  eok:bool = compare.le(enabled,one)
  branch eok check_range(po,raw,enabled) invalid()
block check_range(ro:mutbuf,rr:u64,re:u64)
  lowmask:u64 = const() {"value":4294967295}
  low:u64 = bit.and(rr,lowmask)
  tag:u64 = const() {"value":1073741824}
  ix:u64 = int.sub.wrap(low,tag)
  cap:u64 = const() {"value":548}
  inrange:bool = compare.lt(ix,cap)
  branch inrange flag(ro,ix,re) emit(ro,lowmask)
block flag(fo:mutbuf,fi:u64,fe:u64)
  zf:u64 = const() {"value":0}
  off:bool = compare.eq(fe,zf)
  branch off disabled(fo,fi) classify(fo,fi)
block disabled(do:mutbuf,di:u64)
  dc:u64 = const() {"value":4294967296}
  dv:u64 = bit.or(di,dc)
  jump emit(do,dv)
block classify(co:mutbuf,ci:u64)
  six:u64 = const() {"value":6}
  chunk:u64 = int.shr.checked(ci,six)
  mask:u64 = const() {"value":63}
  shift:u64 = bit.and(ci,mask)
  jump test0(co,ci,chunk,shift)''']
    for i in range(9):
        masks=[sum(1<<(n%64) for n,c in rows.items() if n//64==i and c==k) for k in (2,3,4)]
        if i<8:
            s+= [f'block test{i}(o:mutbuf,n:u64,ch:u64,bit:u64)', f'  expected:u64 = const() {{"value":{i}}}', '  yes:bool = compare.eq(ch,expected)', f'  branch yes masks{i}(o,n,bit) test{i+1}(o,n,ch,bit)']
        else:
            s+=['block test8(o:mutbuf,n:u64,ch:u64,bit:u64)', '  jump masks8(o,n,bit)']
        s += [f'block masks{i}(mo:mutbuf,mn:u64,mb:u64)']+[f'  m{k}:u64 = const() {{"value":{m}}}' for k,m in zip((2,3,4),masks)]+['  jump categories(mo,mn,mb,m2,m3,m4)']
    s+=['''block categories(cao:mutbuf,can:u64,cab:u64,ca2:u64,ca3:u64,ca4:u64)
  one:u64 = const() {"value":1}
  aa:u64 = int.shr.checked(ca2,cab)
  bb:u64 = int.shr.checked(ca3,cab)
  cc:u64 = int.shr.checked(ca4,cab)
  a:u64 = bit.and(aa,one)
  b:u64 = bit.and(bb,one)
  c:u64 = bit.and(cc,one)
  isa:bool = compare.eq(a,one)
  isb:bool = compare.eq(b,one)
  isc:bool = compare.eq(c,one)
  branch isa common(cao,can) check_special(cao,can,isb,isc)
block check_special(so:mutbuf,sn:u64,sb:bool,sc:bool)
  branch sb special(so,sn) check_named(so,sn,sc)
block check_named(no:mutbuf,nn:u64,nc:bool)
  branch nc named(no,nn) hole(no,nn)
block common(o2:mutbuf,n2:u64)
  cat2:u64 = const() {"value":8589934592}
  val2:u64 = bit.or(n2,cat2)
  jump emit(o2,val2)
block special(o3:mutbuf,n3:u64)
  cat3:u64 = const() {"value":12884901888}
  val3:u64 = bit.or(n3,cat3)
  jump emit(o3,val3)
block named(o4:mutbuf,n4:u64)
  cat4:u64 = const() {"value":17179869184}
  val4:u64 = bit.or(n4,cat4)
  jump emit(o4,val4)
block hole(o5:mutbuf,n5:u64)
  cat5:u64 = const() {"value":21474836480}
  val5:u64 = bit.or(n5,cat5)
  jump emit(o5,val5)
block emit(eo:mutbuf,ev:u64)
  rc:u32 = call(eo,ev) {"function":"x32_write"}
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn x32_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,first,first)
block loop(li:readbuf,lo:u64,ln:u64,lv:u64)
  width:u64 = const() {"value":8}
  more:bool = compare.lt(ln,width)
  branch more read_byte(li,lo,ln,lv) done(lv)
block read_byte(bi:readbuf,bo:u64,bn:u64,bv:u64)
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
  jump loop(bi,bo,advanced,combined)
block done(word:u64)
  ret(word)
end
fn x32_write(output:mutbuf,value:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,value:u64)
  first:u64 = const() {"value":0}
  jump loop(output,value,first)
block loop(lo:mutbuf,lv:u64,ln:u64)
  width:u64 = const() {"value":8}
  more:bool = compare.lt(ln,width)
  branch more write_byte(lo,lv,ln) done()
block write_byte(bo:mutbuf,bv:u64,bn:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bv,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end''']
    # SSA identifiers are unique across the enclosing function.
    import re
    result=[]; mapping={}
    for line in ('\n'.join(s)+'\n').splitlines():
        if line.startswith('block '):
            label=line.split()[1].split('(')[0]
            mapping={k:(k if label=='start' else label+'_'+k) for k in re.findall(r'([A-Za-z_]\w*):[A-Za-z_]\w*',line)}
            line=re.sub(r'(?<![A-Za-z_0-9])([A-Za-z_]\w*)(?=:)',lambda m:mapping.get(m[0],m[0]),line)
        elif line.startswith('  '):
            if (m:=re.match(r'  ([A-Za-z_]\w*):',line)):
                mapping[m[1]]=label+'_'+m[1]
            # Preserve operation, block labels, function names and JSON.
            base,sep,meta=line.partition(' {')
            base=re.sub(r'\b[A-Za-z_]\w*\b(?!\s*\()',lambda m:mapping.get(m[0],m[0]),base)
            line=base+sep+meta
        result.append(line)
    return '\n'.join(result)+'\n'

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    a.output.write_text(author(load(a.linux_root)))
