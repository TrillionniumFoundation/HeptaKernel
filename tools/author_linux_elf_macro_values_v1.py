#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed supplied integer bit fields only; no ELF object consumption."""
PROFILES = (("st",1,2),("r32",4,8),("r64",8,8))
EXPORTS = tuple("native_linux_elf_"+name+"_macro_values_v1" for name,_,_ in PROFILES)


def author():
    lines = ["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
             "exports("+",".join(EXPORTS)+")"]
    for (name,ni,no),symbol in zip(PROFILES,EXPORTS):
        lines.extend(f'''fn {symbol}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  iwidth:usize = const() {{"value":{ni}}}
  owidth:usize = const() {{"value":{no}}}
  iok:bool = compare.eq(il,iwidth)
  ook:bool = compare.eq(ol,owidth)
  ok:bool = bool.and(iok,ook)
  branch ok project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)'''.splitlines())
        for i in range(ni):
            lines.extend((f'  ii{i}:usize = const() {{"value":{i}}}',
                          f'  b{i}:u8 = buffer.load(pi,ii{i})'))
        if name=="st":
            lines.extend(('  x:u64 = int.cast(b0) {"mode":"wrap"}',
                          '  shift:u64 = const() {"value":4}',
                          '  nibble:u64 = const() {"value":15}',
                          '  bind64:u64 = int.shr.checked(x,shift)',
                          '  type64:u64 = bit.and(x,nibble)',
                          '  bind:u8 = int.cast(bind64) {"mode":"wrap"}',
                          '  typ:u8 = int.cast(type64) {"mode":"wrap"}'))
            out = ("bind","typ")
        elif name=="r32":
            lines.append('  z:u8 = const() {"value":0}')
            out = ("b1","b2","b3","z","b0","z","z","z")
        else:
            out = ("b4","b5","b6","b7","b0","b1","b2","b3")
        for i,v in enumerate(out):
            lines.extend((f'  oi{i}:usize = const() {{"value":{i}}}',
                          f'  _ = buffer.store(po,oi{i},{v})'))
        lines.extend(('  status:u64 = const() {"value":0}', '  ret(status)',
                      'block invalid()', '  error:u64 = const() {"value":18446744073709551594}',
                      '  ret(error)', 'end'))
    return "\n".join(lines)+"\n"


if __name__=="__main__":
    print(author(),end="")
