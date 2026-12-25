#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary deterministic supplied-word recurrence, not entropy or security randomness."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_taus113_supplied_values_v1.hepta'
N='native_linux_taus113_supplied_step_v1'
S='native_linux_taus113_supplied_seed_v1'
def generate():
    z=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf',f'exports({N},{S})']
    def line(x):z.append('  '+x)
    def const(n,v,ty='u64'):line(f'{n}:{ty} = const() {{"value":{v}}}')
    def common(name,args,branch):
        z.append(f'fn {name}({args}) -> (u64) effects(write,trap) entry(start)')
        z.append(f'block start({args})')
        const('sixteen',16,'usize');line('extent:usize = buffer.len(output)');line('valid:bool = compare.eq(extent,sixteen)');line(f'branch valid {branch} bad()')
    def bad():
        z.append('block bad()');const('invalid',1<<63);line('ret(invalid)');z.append('end')
    common(N,'ab:u64,cd:u64,output:mutbuf','project(ab,cd,output)')
    z.append('block project(p_ab:u64,p_cd:u64,p_out:mutbuf)')
    const('thirtytwo',32);line('lo1:u32 = int.cast(p_ab) {"mode":"wrap"}');line('hi1:u64 = int.shr.checked(p_ab,thirtytwo)');line('lo2:u32 = int.cast(hi1) {"mode":"wrap"}')
    line('lo3:u32 = int.cast(p_cd) {"mode":"wrap"}');line('hi2:u64 = int.shr.checked(p_cd,thirtytwo)');line('lo4:u32 = int.cast(hi2) {"mode":"wrap"}')
    for i,a,b,c,d in [(1,6,13,4294967294,18),(2,2,27,4294967288,2),(3,13,21,4294967280,7),(4,3,12,4294967168,13)]:
        for name,v in [('a',a),('b',b),('c',c),('d',d)]:const(f'{name}{i}',v,'u32')
        line(f'm{i}:u32 = bit.and(lo{i},c{i})');line(f'l{i}:u32 = int.shl.checked(m{i},d{i})');line(f'ahead{i}:u32 = int.shl.checked(lo{i},a{i})');line(f'delta{i}:u32 = bit.xor(ahead{i},lo{i})');line(f'r{i}:u32 = int.shr.checked(delta{i},b{i})');line(f'v{i}:u32 = bit.xor(l{i},r{i})')
    line('x12:u32 = bit.xor(v1,v2)');line('x34:u32 = bit.xor(v3,v4)');line('word:u32 = bit.xor(x12,x34)');line('result:u64 = int.cast(word) {"mode":"wrap"}')
    for i in range(1,5):
        const(f'offset{i}',4*(i-1),'usize');line(f'_ = call(p_out,offset{i},v{i}) {{"function":"store32"}}')
    line('ret(result)');bad()
    common(S,'seed:u64,output:mutbuf','project(seed,output)')
    z.append('block project(p_seed:u64,p_out:mutbuf)')
    const('sh32',32);const('sh10',10);line('high:u64 = int.shr.checked(p_seed,sh32)');line('left:u64 = int.shl.checked(p_seed,sh10)');line('mix:u64 = bit.xor(high,left)');line('raw:u64 = bit.xor(mix,p_seed)');line('word:u32 = int.cast(raw) {"mode":"wrap"}')
    for j,m in enumerate([2,8,16,128],1):
        const(f'min{j}',m,'u32');line(f'low{j}:bool = compare.lt(word,min{j})');line(f'plus{j}:u32 = int.add.wrap(word,min{j})');line(f'v{j}:u32 = select(low{j},plus{j},word)');const(f'offset{j}',4*(j-1),'usize');line(f'_ = call(p_out,offset{j},v{j}) {{"function":"store32"}}')
    const('zero',0);line('ret(zero)');bad()
    z.append('fn store32(output:mutbuf,offset:usize,word:u32) -> () effects(write,trap) entry(start)')
    z.append('block start(output:mutbuf,offset:usize,word:u32)')
    for j in range(4):
        const(f'shift{j}',8*j,'u32');const(f'index{j}',j,'usize');line(f'byteword{j}:u32 = int.shr.checked(word,shift{j})');line(f'byte{j}:u8 = int.cast(byteword{j}) {{"mode":"wrap"}}');line(f'at{j}:usize = int.add.wrap(offset,index{j})');line(f'_ = buffer.store(output,at{j},byte{j})')
    line('ret()');z.append('end')
    return ('\n'.join(z)+'\n').encode()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
    if a.check:assert OUT.read_bytes()==b
    else:OUT.write_bytes(b)
    print(hashlib.sha256(b).hexdigest())
