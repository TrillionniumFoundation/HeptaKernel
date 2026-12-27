# SPDX-License-Identifier: GPL-2.0-only
PROFILES=(('get32',16,32),('get64',24,32),('put32',32,16),('put64',32,24),('fixed_put32',32,16))
LAYOUT={16:((0,2),(2,2),(4,4),(8,4),(12,4)),24:((0,2),(2,2),(4,8),(12,8),(20,4)),32:((0,2),(2,2),(8,8),(16,8),(24,4))}
def author():
    names=['native_linux_compat_flock_'+p[0]+'_values_v1' for p in PROFILES];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for (mode,si,so),name in zip(PROFILES,names):
        l+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{si}}}
  so:usize = const() {{"value":{so}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  two:u64 = const() {{"value":2}}
  four:u64 = const() {{"value":4}}
  eight:u64 = const() {{"value":8}}'''.splitlines()
        for i,((ino,iw),(out,ow)) in enumerate(zip(LAYOUT[si],LAYOUT[so])):
            l += [f'  in{i}:u64 = const() {{"value":{ino}}}',f'  word{i}:u64 = call(pi,in{i},{ {2:"two",4:"four",8:"eight"}[iw]}) {{"function":"fl_read"}}']
            if iw==4 and ow==8:l.append(f'  sign{i}:u64 = call(word{i}) {{"function":"fl_sign32"}}')
        if mode=='fixed_put32':
            l += ['  overflow_start:bool = call(word2) {"function":"fl_above_max"}','  branch overflow_start overflow() check_len(po,word0,word1,word2,word3,word4)','block check_len(co:mutbuf,c0:u64,c1:u64,c2:u64,c3:u64,c4:u64)','  big_len:bool = call(c3) {"function":"fl_above_max"}','  maximum:u64 = const() {"value":2147483647}','  branch big_len clipped(co,c0,c1,c2,maximum,c4) exact(co,c0,c1,c2,c3,c4)','block clipped(lo:mutbuf,l0:u64,l1:u64,l2:u64,l3:u64,l4:u64)','  jump finish(lo,l0,l1,l2,l3,l4)','block exact(eo:mutbuf,e0:u64,e1:u64,e2:u64,e3:u64,e4:u64)','  jump finish(eo,e0,e1,e2,e3,e4)','block finish(fo:mutbuf,f0:u64,f1:u64,f2:u64,f3:u64,f4:u64)','  w2:u64 = const() {"value":2}','  w4:u64 = const() {"value":4}']
        for i,((ino,iw),(out,ow)) in enumerate(zip(LAYOUT[si],LAYOUT[so])):
            v=(f'f{i}' if mode=='fixed_put32' else f'sign{i}' if iw==4 and ow==8 else f'word{i}');o='fo' if mode=='fixed_put32' else 'po';width={2:'w2',4:'w4'}[ow] if mode=='fixed_put32' else {2:'two',4:'four',8:'eight'}[ow]
            l += [f'  out{i}:u64 = const() {{"value":{out}}}',f'  wr{i}:u32 = call({o},out{i},{v},{width}) {{"function":"fl_write"}}']
        l+=['  zero:u64 = const() {"value":0}','  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)']
        if mode=='fixed_put32':l+=['block overflow()','  ov:u64 = const() {"value":18446744073709551541}','  ret(ov)']
        l+=['end']
    l += '''fn fl_above_max(x:u64) -> (bool) effects() entry(start)
block start(x:u64)
  sign:u64 = const() {"value":9223372036854775808}
  limit:u64 = const() {"value":2147483648}
  nonnegative:bool = compare.lt(x,sign)
  above:bool = compare.ge(x,limit)
  yes:bool = bool.and(nonnegative,above)
  ret(yes)
end
fn fl_sign32(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  sign:u64 = const() {"value":2147483648}
  neg:bool = compare.ge(x,sign)
  branch neg extend(x) finite(x)
block extend(e:u64)
  high:u64 = const() {"value":18446744069414584320}
  v:u64 = bit.or(e,high)
  ret(v)
block finite(f:u64)
  ret(f)
end
fn fl_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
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
fn fl_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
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
end'''.splitlines()
    return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
