#!/usr/bin/env python3
"""One shared-width supplied-value scale for the remaining original pages."""
def author():
    lines=['''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_sysinfo_remaining_pages_values_v1)
fn native_linux_sysinfo_remaining_pages_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  a:usize = const() {"value":64}
  b:usize = const() {"value":112}
  a_i:bool = compare.eq(il,a)
  a_o:bool = compare.eq(ol,a)
  b_i:bool = compare.eq(il,b)
  b_o:bool = compare.eq(ol,b)
  is32:bool = bool.and(a_i,a_o)
  is64:bool = bool.and(b_i,b_o)
  branch is32 setup32(input,output) check64(input,output,is64)
block check64(ci:readbuf,co:mutbuf,ck:bool)
  branch ck setup64(ci,co) invalid()
block setup32(ai:readbuf,ao:mutbuf)
  aw:u64 = const() {"value":4}
  an:u64 = const() {"value":64}
  am:u64 = const() {"value":4294967295}
  jump page(ai,ao,aw,an,am)
block setup64(bi:readbuf,bo:mutbuf)
  bw:u64 = const() {"value":8}
  bn:u64 = const() {"value":112}
  bm:u64 = const() {"value":18446744073709551615}
  jump page(bi,bo,bw,bn,bm)
block page(pi:readbuf,po:mutbuf,pw:u64,pn:u64,pm:u64)
  t:u64 = const() {"value":13}
  off:u64 = int.mul.wrap(pw,t)
  four:u64 = const() {"value":4}
  unit:u64 = call(pi,off,four) {"function":"sp_read"}
  p8:u64 = const() {"value":8192}
  p32:u64 = const() {"value":32768}
  p256:u64 = const() {"value":262144}
  sh8:u64 = const() {"value":13}
  sh32:u64 = const() {"value":15}
  sh256:u64 = const() {"value":18}
  eq8:bool = compare.eq(unit,p8)
  eq32:bool = compare.eq(unit,p32)
  eq256:bool = compare.eq(unit,p256)
  width32:bool = compare.eq(pw,four)
  ok8:bool = bool.and(eq8,width32)
  branch ok8 bounds(pi,po,pw,pn,pm,sh8) check32(pi,po,pw,pn,pm,eq32,eq256,sh32,sh256)
block check32(di:readbuf,do_:mutbuf,dw:u64,dn:u64,dm:u64,d32:bool,d256:bool,ds32:u64,ds256:u64)
  branch d32 bounds(di,do_,dw,dn,dm,ds32) check256(di,do_,dw,dn,dm,d256,ds256)
block check256(ei:readbuf,eo:mutbuf,ew:u64,en:u64,em:u64,ek:bool,es:u64)
  branch ek bounds(ei,eo,ew,en,em,es) invalid()
block bounds(fi:readbuf,fo:mutbuf,fw:u64,fn_:u64,fm:u64,fs:u64)
  rpidx:u64 = const() {"value":4}
  spidx:u64 = const() {"value":8}
  rp:u64 = int.mul.wrap(fw,rpidx)
  sp:u64 = int.mul.wrap(fw,spidx)
  ram:u64 = call(fi,rp,fw) {"function":"sp_read"}
  swap:u64 = call(fi,sp,fw) {"function":"sp_read"}
  sum_wide:u64 = int.add.wrap(ram,swap)
  sum:u64 = bit.and(sum_wide,fm)
  wr:bool = compare.lt(sum,ram)
  ws:bool = compare.lt(sum,swap)
  wraps:bool = bool.or(wr,ws)
  cap:u64 = int.shr.checked(fm,fs)
  fits:bool = compare.le(sum,cap)
  branch wraps unchanged(fi,fo,fn_) check_scale(fi,fo,fw,fn_,fs,fits)
block check_scale(gi:readbuf,go:mutbuf,gw:u64,gn:u64,gs:u64,gfits:bool)
  branch gfits scale(gi,go,gw,gn,gs) unchanged(gi,go,gn)
block unchanged(hi:readbuf,ho:mutbuf,hn:u64)
  q:u32 = call(hi,ho,hn) {"function":"sp_copy"}
  zero:u64 = const() {"value":0}
  ret(zero)
block scale(si:readbuf,so:mutbuf,sw:u64,sn:u64,ss:u64)''']
    for j,i in enumerate((4,5,6,7,8,9,11,12)):
        lines += [f'  idx{j}:u64 = const() {{"value":{i}}}',f'  off{j}:u64 = int.mul.wrap(sw,idx{j})',f'  raw{j}:u64 = call(si,off{j},sw) {{"function":"sp_read"}}',f'  val{j}:u64 = int.shl.checked(raw{j},ss)']
    lines+=['  copied:u32 = call(si,so,sn) {"function":"sp_copy"}']
    for j in range(8):lines += [f'  write{j}:u32 = call(so,off{j},val{j},sw) {{"function":"sp_write"}}']
    lines.append('''  uidx:u64 = const() {"value":13}
  uoff:u64 = int.mul.wrap(sw,uidx)
  one:u64 = const() {"value":1}
  width4:u64 = const() {"value":4}
  wu:u32 = call(so,uoff,one,width4) {"function":"sp_write"}
  z:u64 = const() {"value":0}
  ret(z)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn sp_read(input:readbuf,offset:u64,width:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64,width:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,width,first,first)
block loop(li:readbuf,lo:u64,lw:u64,ln:u64,lv:u64)
  more:bool = compare.lt(ln,lw)
  branch more read_byte(li,lo,lw,ln,lv) done(lv)
block read_byte(bi:readbuf,bo:u64,bw:u64,bn:u64,bv:u64)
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
  jump loop(bi,bo,bw,advanced,combined)
block done(word:u64)
  ret(word)
end
fn sp_write(output:mutbuf,offset:u64,value:u64,width:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64,width:u64)
  first:u64 = const() {"value":0}
  jump loop(output,offset,value,width,first)
block loop(lo:mutbuf,lf:u64,lv:u64,lw:u64,ln:u64)
  more:bool = compare.lt(ln,lw)
  branch more write_byte(lo,lf,lv,lw,ln) done()
block write_byte(bo:mutbuf,bf:u64,bv:u64,bw:u64,bn:u64)
  pos:u64 = int.add.wrap(bf,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bf,bv,bw,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end
fn sp_copy(input:readbuf,output:mutbuf,length:u64) -> (u32) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf,length:u64)
  first:u64 = const() {"value":0}
  jump loop(input,output,length,first)
block loop(li:readbuf,lo:mutbuf,ll:u64,ln:u64)
  more:bool = compare.lt(ln,ll)
  branch more copy_byte(li,lo,ll,ln) done()
block copy_byte(bi:readbuf,bo:mutbuf,bl:u64,bn:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  octet:u8 = buffer.load(bi,address)
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,bl,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end''')
    return '\n'.join(lines)+'\n'
if __name__=='__main__':print(author(),end='')
