#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure x64/IA32 raw number classification from pinned original tables."""
import hashlib,json,pathlib,re
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-x86-number-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('bad pin')
    for p,want in lock['source'].items():
        if ident((root/p).read_bytes())!=want:raise ValueError('bad source: '+p)
    return lock
def rows(root):
    out=[]
    for file,abis in [('syscall_64.tbl',('common','64')),('syscall_32.tbl',('i386',)),('syscall_32.tbl',('i386',))]:
      compat=len(out)==2;data={}
      for line in (root/'arch/x86/entry/syscalls'/file).read_text().splitlines():
        p=line.split()
        if not p or not p[0].isdigit() or p[1] not in abis:continue
        n=int(p[0]);assert n not in data
        override=compat and len(p)>4 and p[4]!='-'
        selected=p[4] if override else p[3] if len(p)>3 else 'sys_ni_syscall'
        data[n]=4 if selected=='sys_ni_syscall' else 3 if override or p[1]=='64' else 2
      assert max(data)==472;out.append(data)
    assert [[sum(x==k for x in d.values()) for k in (2,3,4)] for d in out]==[[333,36,17],[441,0,21],[340,99,23]]
    return out
def author(root):
    profiles=rows(root)
    s=['''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_x86_number_values_v1)
fn native_linux_x86_number_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":24}
  so:usize = const() {"value":8}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid parse(input,output) invalid()
block parse(pi:readbuf,po:mutbuf)
  z:u64 = const() {"value":0}
  p8:u64 = const() {"value":8}
  p16:u64 = const() {"value":16}
  raw:u64 = call(pi,z) {"function":"x86num_read"}
  mode:u64 = call(pi,p8) {"function":"x86num_read"}
  enabled:u64 = call(pi,p16) {"function":"x86num_read"}
  two:u64 = const() {"value":2}
  one:u64 = const() {"value":1}
  mok:bool = compare.le(mode,two)
  eok:bool = compare.le(enabled,one)
  both:bool = bool.and(mok,eok)
  is_emu:bool = compare.eq(mode,two)
  is_enabled:bool = compare.eq(enabled,one)
  validflag:bool = bool.or(is_emu,is_enabled)
  validall:bool = bool.and(both,validflag)
  branch validall check_range(po,raw,mode,enabled) invalid()
block check_range(ro:mutbuf,rr:u64,rm:u64,re:u64)
  lowmask:u64 = const() {"value":4294967295}
  low:u64 = bit.and(rr,lowmask)
  cap:u64 = const() {"value":473}
  inrange:bool = compare.lt(low,cap)
  branch inrange flag(ro,low,rm,re) emit(ro,lowmask)
block flag(fo:mutbuf,fi:u64,fm:u64,fe:u64)
  zf:u64 = const() {"value":0}
  off:bool = compare.eq(fe,zf)
  branch off disabled(fo,fi) classify(fo,fi,fm)
block disabled(do_:mutbuf,di:u64)
  dc:u64 = const() {"value":4294967296}
  dv:u64 = bit.or(di,dc)
  jump emit(do_,dv)
block classify(co:mutbuf,ci:u64,cm:u64)
  six:u64 = const() {"value":6}
  chunk:u64 = int.shr.checked(ci,six)
  mask:u64 = const() {"value":63}
  shift:u64 = bit.and(ci,mask)
  pz:u64 = const() {"value":0}
  px:bool = compare.eq(cm,pz)
  branch px test0_0(co,ci,chunk,shift) pick32(co,ci,chunk,shift,cm)
block pick32(po_:mutbuf,pn:u64,pc:u64,pb:u64,pm:u64)
  pon:u64 = const() {"value":1}
  is_native:bool = compare.eq(pm,pon)
  branch is_native test1_0(po_,pn,pc,pb) test2_0(po_,pn,pc,pb)''']
    for j,data in enumerate(profiles):
      for i in range(8):
        masks=[sum(1<<(n%64) for n,c in data.items() if n//64==i and c==k) for k in (2,3,4)]
        label=f'test{j}_{i}';dest=f'masks{j}_{i}'
        s+=[f'block {label}(o:mutbuf,n:u64,ch:u64,bit:u64)']
        if i<7:s += [f'  expected:u64 = const() {{"value":{i}}}','  yes:bool = compare.eq(ch,expected)',f'  branch yes {dest}(o,n,bit) test{j}_{i+1}(o,n,ch,bit)']
        else:s += [f'  jump {dest}(o,n,bit)']
        s += [f'block {dest}(mo:mutbuf,mn:u64,mb:u64)']+[f'  m{k}:u64 = const() {{"value":{m}}}' for k,m in zip((2,3,4),masks)]+['  jump categories(mo,mn,mb,m2,m3,m4)']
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
  rc:u32 = call(eo,ev) {"function":"x86num_write"}
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
    # The previous verified x32 byte helper source is bound at author time,
    # with unique local function names. No live dispatch connection.
    x32=(ROOT/'src/linux_x32_number_v1.hepta').read_text()
    helpers=x32[x32.index('fn x32_read('):].replace('x32_read','x86num_read').replace('x32_write','x86num_write')
    # Only the new entry function needs block-unique SSA identifiers;
    # the helper source already has valid unique SSA names.
    result=[];mapping={}
    for line in ('\n'.join(s)+'\n').splitlines():
        if line.startswith('block '):
            label=line.split()[1].split('(')[0]
            mapping={k:(k if label=='start' else label+'_'+k) for k in re.findall(r'([A-Za-z_]\w*):[A-Za-z_]\w*',line)}
            line=re.sub(r'(?<![A-Za-z_0-9])([A-Za-z_]\w*)(?=:)',lambda m:mapping.get(m[0],m[0]),line)
        elif line.startswith('  '):
            if (m:=re.match(r'  ([A-Za-z_]\w*):',line)):mapping[m[1]]=label+'_'+m[1]
            base,sep,meta=line.partition(' {')
            base=re.sub(r'\b[A-Za-z_]\w*\b(?!\s*\()',lambda m:mapping.get(m[0],m[0]),base)
            line=base+sep+meta
        result.append(line)
    return '\n'.join(result)+'\n'+helpers
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
    load(a.linux_root);a.output.write_text(author(a.linux_root))
