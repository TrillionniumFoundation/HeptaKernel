# SPDX-License-Identifier: GPL-2.0-only
# Explicit offsets of the original two little-endian UAPI records.
FIELDS=((0,4),(8,8),(16,8),(24,8),(32,8),(40,4),(48,8),(56,8),(64,8),(72,8),(80,8),(88,8),(96,8),(104,8),(112,4),(120,8),(128,8),(136,8),(144,8),(152,8),(160,4))
def author():
    exports=['native_linux_timex32_get_values_v1','native_linux_timex32_put_values_v1'];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(exports)+')']
    for kind,name in enumerate(exports):
        sizei,sizeo=(128,208) if kind==0 else (208,128)
        l+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{sizei}}}
  so:usize = const() {{"value":{sizeo}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  zero:u64 = const() {{"value":0}}
  four:u64 = const() {{"value":4}}
  eight:u64 = const() {{"value":8}}'''.splitlines()
        fields=[]
        for i,(off,w) in enumerate(FIELDS):
            if kind==0 and i==20:break # get never copies tai
            a,b=(i*4,off) if kind==0 else (off,i*4);width=w if kind==0 else 4
            l += [f'  in{i}:u64 = const() {{"value":{a}}}',f'  word{i}:u64 = call(pi,in{i},four) {{"function":"tx_read"}}']
            if kind==0 and w==8:l.append(f'  value{i}:u64 = call(word{i}) {{"function":"tx_sign32"}}');v=f'value{i}'
            else:v=f'word{i}'
            fields.append((i,b,width,v))
        l += [f'  total:u64 = const() {{"value":{sizeo}}}','  cleared:u32 = call(po,total) {"function":"tx_clear"}']
        for i,b,width,v in fields:l += [f'  out{i}:u64 = const() {{"value":{b}}}',f'  wr{i}:u32 = call(po,out{i},{v},{"eight" if width==8 else "four"}) {{"function":"tx_write"}}']
        l += ['  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
    l += '''fn tx_clear(output:mutbuf,count:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,count:u64)
  first:u64 = const() {"value":0}
  jump loop(output,count,first)
block loop(lo:mutbuf,lc:u64,ln:u64)
  more:bool = compare.lt(ln,lc)
  branch more clear(lo,lc,ln) done()
block clear(bo:mutbuf,bc:u64,bn:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  octet:u8 = const() {"value":0}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bc,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end
fn tx_sign32(x:u64) -> (u64) effects() entry(start)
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
fn tx_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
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
fn tx_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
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
