#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native sysinfo observable scalar stage + post-native compat value stage."""
from author_linux_compat_sysinfo_v1 import load, author as combined
def author():
    base=combined()
    initial=base[base.index('fn native_linux_compat_sysinfo_v1'):base.index('block native_scale(')]
    initial=initial.replace('native_linux_compat_sysinfo_v1','native_linux_sysinfo_scale_v1').replace('so:usize = const() {"value":64}','so:usize = const() {"value":112}').replace('unchanged(ii,io)','unchanged(ii,io)').replace('native_scale(ci,co,cr,cs)','native_scale(ci,co)')
    native=[initial,'''block native_scale(ni:readbuf,no:mutbuf)
  ns:u64 = const() {"value":12}
  nu:u64 = const() {"value":1}
  jump project(ni,no,ns,nu)
block unchanged(ai:readbuf,ao:mutbuf)
  az:u64 = const() {"value":0}
  au:u64 = const() {"value":4096}
  jump project(ai,ao,az,au)
block project(pi:readbuf,po:mutbuf,pl:u64,pu:u64)''']
    # Native struct offsets, canonicalized original pre-sample zero padding.
    fields=[(0,8,False),(8,8,False),(16,8,False),(24,8,False),
      (32,8,True),(40,8,True),(48,8,True),(56,8,True),(64,8,True),
      (72,8,True),(80,2,False),(88,8,True),(96,8,True)]
    for k,(a,w,mem) in enumerate(fields):
        native += [f'  i{k}:u64 = const() {{"value":{a}}}',f'  x{k}:u64 = call(pi,i{k}) {{"function":"si_read"}}']
        if mem:native += [f'  v{k}:u64 = int.shl.checked(x{k},pl)']
    for k,(a,w,mem) in enumerate(fields):
        native += [f'  w{k}:u64 = const() {{"value":{w}}}',f'  q{k}:u32 = call(po,i{k},{"v" if mem else "x"}{k},w{k}) {{"function":"si_write"}}']
    native += ['''  zout:u64 = const() {"value":0}
  pado:u64 = const() {"value":82}
  six:u64 = const() {"value":6}
  p1:u32 = call(po,pado,zout,six) {"function":"si_write"}
  uout:u64 = const() {"value":104}
  four:u64 = const() {"value":4}
  p2:u32 = call(po,uout,pu,four) {"function":"si_write"}
  tailo:u64 = const() {"value":108}
  p3:u32 = call(po,tailo,zout,four) {"function":"si_write"}
  ret(zout)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
    # New post-native compat accepts only original output units 1/4096.
    compat=['''fn native_linux_compat_sysinfo_project_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":112}
  so:usize = const() {"value":64}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check_unit(input,output) invalid()
block check_unit(ui:readbuf,uo:mutbuf)
  unitoff:u64 = const() {"value":104}
  unitraw:u64 = call(ui,unitoff) {"function":"si_read"}
  u32max:u64 = const() {"value":4294967295}
  unit:u64 = bit.and(unitraw,u32max)
  pagesize:u64 = const() {"value":4096}
  page:bool = compare.eq(unit,pagesize)
  branch page page_unit(ui,uo) check_one(ui,uo,unit)
block check_one(ci:readbuf,co:mutbuf,cu:u64)
  one:u64 = const() {"value":1}
  ok:bool = compare.eq(cu,one)
  branch ok upper(ci,co) invalid()
block upper(vi:readbuf,vo:mutbuf)
  roff:u64 = const() {"value":32}
  soff:u64 = const() {"value":64}
  ram:u64 = call(vi,roff) {"function":"si_read"}
  swap:u64 = call(vi,soff) {"function":"si_read"}
  bound:u64 = const() {"value":4294967295}
  rtoo:bool = compare.gt(ram,bound)
  stoo:bool = compare.gt(swap,bound)
  down:bool = bool.or(rtoo,stoo)
  branch down down_unit(vi,vo) one_unit(vi,vo)
block page_unit(ai:readbuf,ao:mutbuf)
  az:u64 = const() {"value":0}
  au:u64 = const() {"value":4096}
  jump project(ai,ao,az,az,au)
block one_unit(bi:readbuf,bo:mutbuf)
  bz:u64 = const() {"value":0}
  bu:u64 = const() {"value":1}
  jump project(bi,bo,bz,bz,bu)
block down_unit(di:readbuf,do_:mutbuf)
  dz:u64 = const() {"value":0}
  ds:u64 = const() {"value":12}
  du:u64 = const() {"value":4096}
  jump project(di,do_,dz,ds,du)''']
    # Reuse already reviewed pure narrow/padding block and buffer helpers as
    # author-time source only. The linked objects have independent exports.
    compat += [base[base.index('block project('):]]
    return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_sysinfo_scale_v1,native_linux_compat_sysinfo_project_v1)\n'+'\n'.join(v for v in '\n'.join(native+compat).splitlines() if v)+'\n'
if __name__=='__main__':
    import argparse,pathlib
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
    load(a.linux_root);a.output.write_text(author())
