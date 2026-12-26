# SPDX-License-Identifier: GPL-2.0-only
PROFILES=(("x64_native",32,False,False),("i386_native",20,False,False),("x64_compat",20,False,False),("alpha_native",20,True,False),("s390x_native",20,True,True))
def author():
    names=['native_linux_ustat_'+p[0]+'_values_v1' for p in PROFILES]
    lines=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,n,sat,be) in zip(names,PROFILES):
        lines+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":16}}
  so:usize = const() {{"value":{n}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  zero:u64 = const() {{"value":0}}
  eight:u64 = const() {{"value":8}}
  free:u64 = call(pi,zero) {{"function":"ustat_read"}}
  ino:u64 = call(pi,eight) {{"function":"ustat_read"}}'''.splitlines()
        if sat:lines+=['  selected:u64 = call(ino) {"function":"ustat_saturate"}']
        lines+=['  empty:u8 = const() {"value":0}']
        for i in range(n):
            v=None;off=(8 if n==32 else 4);w=(8 if n==32 else 4)
            if i<4:v='free';k=i;sz=4
            elif off<=i<off+w:v='selected' if sat else 'ino';k=i-off;sz=w
            lines.append(f'  addr{i}:usize = const() {{"value":{i}}}')
            if v:
                lines.extend([f'  shift{i}:u64 = const() {{"value":{(sz-1-k if be else k)*8}}}',f'  part{i}:u64 = int.shr.checked({v},shift{i})',f'  oct{i}:u8 = int.cast(part{i}) {{"mode":"wrap"}}',f'  _ = buffer.store(po,addr{i},oct{i})'])
            else:lines.append(f'  _ = buffer.store(po,addr{i},empty)')
        lines+=['  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
    lines += '''fn ustat_saturate(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  maximum:u64 = const() {"value":4294967295}
  small:bool = compare.lt(x,maximum)
  branch small keep(x) clamp(maximum)
block keep(v:u64)
  ret(v)
block clamp(vmax:u64)
  ret(vmax)
end
fn ustat_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,first,first)
block loop(li:readbuf,lo:u64,ln:u64,lv:u64)
  limit:u64 = const() {"value":8}
  more:bool = compare.lt(ln,limit)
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
end'''.splitlines()
    return '\n'.join(lines)+'\n'
if __name__=='__main__':print(author(),end='')
