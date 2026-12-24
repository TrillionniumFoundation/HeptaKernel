#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically author native HIA for the pinned immutable Linux ctype table."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/"tests/linux_reference/string_locked"
HEADER=BASE/"include/linux/ctype.h"
TABLE=BASE/"lib/ctype.c"
HEADER_SHA="eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
TABLE_SHA="1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
MASKS={"isalnum":7,"isalpha":3,"iscntrl":8,"isgraph":23,"islower":2,
       "isprint":151,"ispunct":16,"isspace":32,"isupper":1,"isxdigit":68}
OPS=("ctype_mask",*MASKS.keys(),"isascii","toascii","isdigit","isodigit","tolower","toupper","tolower_fast_byte")

def data_table():
    header=HEADER.read_bytes()
    table=TABLE.read_bytes()
    assert hashlib.sha256(header).hexdigest()==HEADER_SHA
    assert hashlib.sha256(table).hexdigest()==TABLE_SHA
    macros={name:int(value,16) for name,value in re.findall(r"^#define\s+(_[A-Z]+)\s+(0x[0-9a-fA-F]+)",header.decode(),re.M)}
    assert macros=={"_U":1,"_L":2,"_D":4,"_C":8,"_P":16,"_S":32,"_X":64,"_SP":128}
    text=table.decode()
    start=text.index("const unsigned char _ctype[] = {")+len("const unsigned char _ctype[] = {")
    end=text.index("};",start)
    body=re.sub(r"/\*.*?\*/","",text[start:end],flags=re.S)
    values=[]
    for item in body.split(","):
        item=item.strip()
        if not item:continue
        v=0
        for token in item.split("|"):
            token=token.strip()
            v|=0 if token=="0" else macros[token]
        values.append(v)
    assert len(values)==256
    return bytes(values)

def generate():
    data=data_table()
    words=[int.from_bytes(data[i:i+8],"little") for i in range(0,256,8)]
    lines=["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
           "exports("+",".join("native_linux_"+name+"_v1" for name in OPS)+")"]
    lines.extend('''fn native_linux_ctype_mask_v1(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  byte_mask:u64 = const() {"value":255}
  pos_mask:u64 = const() {"value":7}
  three:u64 = const() {"value":3}
  eight:u64 = const() {"value":8}
  byte:u64 = bit.and(raw,byte_mask)
  word_index:u64 = int.shr.checked(byte,three)
  position:u64 = bit.and(byte,pos_mask)
  shift:u64 = int.mul.wrap(position,eight)
  jump tree_0_32(word_index,shift)'''.splitlines())
    def tree(lo,hi):
        label=f"tree_{lo}_{hi}"
        prefix=f"t{lo}_{hi}"
        lines.append(f"block {label}({prefix}_index:u64,{prefix}_shift:u64)")
        if hi-lo==1:
            lines.append(f'  {prefix}_word:u64 = const() {{"value":{words[lo]}}}')
            lines.append(f"  jump finish({prefix}_word,{prefix}_shift)")
        else:
            mid=(lo+hi)//2
            lines.append(f'  {prefix}_middle:u64 = const() {{"value":{mid}}}')
            lines.append(f"  {prefix}_left:bool = compare.lt({prefix}_index,{prefix}_middle)")
            lines.append(f"  branch {prefix}_left tree_{lo}_{mid}({prefix}_index,{prefix}_shift) tree_{mid}_{hi}({prefix}_index,{prefix}_shift)")
            tree(lo,mid);tree(mid,hi)
    tree(0,32)
    lines.extend('''block finish(word:u64,offset:u64)
  extracted:u64 = int.shr.checked(word,offset)
  finish_mask:u64 = const() {"value":255}
  result:u64 = bit.and(extracted,finish_mask)
  ret(result)
end'''.splitlines())
    for name,mask in MASKS.items():
        lines.extend(f'''fn native_linux_{name}_v1(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  value:u64 = call(raw) {{"function":"native_linux_ctype_mask_v1"}}
  mask:u64 = const() {{"value":{mask}}}
  bits:u64 = bit.and(value,mask)
  zero:u64 = const() {{"value":0}}
  match:bool = compare.ne(bits,zero)
  one:u64 = const() {{"value":1}}
  answer:u64 = select(match,one,zero)
  ret(answer)
end'''.splitlines())
    for name,mask,lo,hi in (("isascii",255,0,127),("isdigit",4294967295,48,57),("isodigit",255,48,55)):
        lines.extend(f'''fn native_linux_{name}_v1(raw:u64) -> (u64) effects() entry(start)
block start(raw:u64)
  mask:u64 = const() {{"value":{mask}}}
  value:u64 = bit.and(raw,mask)
  lo:u64 = const() {{"value":{lo}}}
  hi:u64 = const() {{"value":{hi}}}
  lo_ok:bool = compare.ge(value,lo)
  hi_ok:bool = compare.le(value,hi)
  valid:bool = bool.and(lo_ok,hi_ok)
  one:u64 = const() {{"value":1}}
  zero:u64 = const() {{"value":0}}
  answer:u64 = select(valid,one,zero)
  ret(answer)
end'''.splitlines())
    lines.extend('''fn native_linux_toascii_v1(raw:u64) -> (u64) effects() entry(start)
block start(raw:u64)
  mask:u64 = const() {"value":127}
  answer:u64 = bit.and(raw,mask)
  ret(answer)
end
fn native_linux_tolower_v1(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  mask:u64 = const() {"value":255}
  value:u64 = bit.and(raw,mask)
  classes:u64 = call(value) {"function":"native_linux_ctype_mask_v1"}
  upper_mask:u64 = const() {"value":1}
  upper:u64 = bit.and(classes,upper_mask)
  zero:u64 = const() {"value":0}
  is_upper:bool = compare.ne(upper,zero)
  delta:u64 = const() {"value":32}
  lower:u64 = int.add.wrap(value,delta)
  answer:u64 = select(is_upper,lower,value)
  ret(answer)
end
fn native_linux_toupper_v1(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  mask:u64 = const() {"value":255}
  value:u64 = bit.and(raw,mask)
  classes:u64 = call(value) {"function":"native_linux_ctype_mask_v1"}
  lower_mask:u64 = const() {"value":2}
  lower:u64 = bit.and(classes,lower_mask)
  zero:u64 = const() {"value":0}
  is_lower:bool = compare.ne(lower,zero)
  delta:u64 = const() {"value":32}
  upper:u64 = int.sub.wrap(value,delta)
  answer:u64 = select(is_lower,upper,value)
  ret(answer)
end
fn native_linux_tolower_fast_byte_v1(raw:u64) -> (u64) effects() entry(start)
block start(raw:u64)
  mask:u64 = const() {"value":255}
  value:u64 = bit.and(raw,mask)
  bit32:u64 = const() {"value":32}
  answer:u64 = bit.or(value,bit32)
  ret(answer)
end'''.splitlines())
    return "\n".join(lines)+"\n"

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--output",type=Path,required=True)
    args=ap.parse_args()
    args.output.write_text(generate())
