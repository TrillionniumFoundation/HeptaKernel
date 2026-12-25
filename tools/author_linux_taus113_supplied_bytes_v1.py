#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic public simulation byte projection of explicit supplied words, not entropy."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_taus113_supplied_bytes_v1.hepta'
N='native_linux_taus113_supplied_bytes_v1'
def generate():
    z=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf',f'exports({N})']
    def line(x):z.append('  '+x)
    def c(n,v,t='u64'):line(f'{n}:{t} = const() {{"value":{v}}}')
    z.append(f'fn {N}(ab:u64,cd:u64,output:mutbuf,order:u64) -> (u64) effects(write,trap) entry(start)')
    z.append('block start(ab:u64,cd:u64,output:mutbuf,order:u64)')
    c('sixteen',16,'usize');c('cap',4112,'usize');c('one',1);line('extent:usize = buffer.len(output)');line('minok:bool = compare.ge(extent,sixteen)');line('maxok:bool = compare.le(extent,cap)');line('orderok:bool = compare.le(order,one)');line('sizeok:bool = bool.and(minok,maxok)');line('ok:bool = bool.and(sizeok,orderok)');line('branch ok setup(ab,cd,output,order,extent) invalid()')
    z.append('block setup(s_ab:u64,s_cd:u64,s_out:mutbuf,s_order:u64,s_extent:usize)')
    c('sh',32);c('first',16,'usize');line('s1:u32 = int.cast(s_ab) {"mode":"wrap"}');line('ab_hi:u64 = int.shr.checked(s_ab,sh)');line('s2:u32 = int.cast(ab_hi) {"mode":"wrap"}');line('s3:u32 = int.cast(s_cd) {"mode":"wrap"}');line('cd_hi:u64 = int.shr.checked(s_cd,sh)');line('s4:u32 = int.cast(cd_hi) {"mode":"wrap"}');line('jump loop(s_out,s_order,s_extent,first,s1,s2,s3,s4)')
    z.append('block loop(l_out:mutbuf,l_order:u64,l_extent:usize,l_at:usize,l_s1:u32,l_s2:u32,l_s3:u32,l_s4:u32)')
    line('more:bool = compare.lt(l_at,l_extent)');line('branch more next(l_out,l_order,l_extent,l_at,l_s1,l_s2,l_s3,l_s4) finish(l_out,l_s1,l_s2,l_s3,l_s4)')
    z.append('block next(n_out:mutbuf,n_order:u64,n_extent:usize,n_at:usize,n_s1:u32,n_s2:u32,n_s3:u32,n_s4:u32)')
    for i,a,b,c0,d in [(1,6,13,4294967294,18),(2,2,27,4294967288,2),(3,13,21,4294967280,7),(4,3,12,4294967168,13)]:
        for nm,v in [('a',a),('b',b),('c',c0),('d',d)]:c(f'{nm}{i}',v,'u32')
        line(f'v{i}:u32 = call(n_s{i},a{i},b{i},c{i},d{i}) {{"function":"component"}}')
    line('x:u32 = bit.xor(v1,v2)');line('y:u32 = bit.xor(v3,v4)');line('word:u32 = bit.xor(x,y)');c('four',4,'usize');c('zero',0);line('remain:usize = int.sub.wrap(n_extent,n_at)');line('full:bool = compare.ge(remain,four)');line('n:usize = select(full,four,remain)');line('effective_order:u64 = select(full,n_order,zero)')
    line('_ = call(n_out,n_at,word,n,effective_order) {"function":"word_bytes"}')
    line('end:usize = int.add.wrap(n_at,n)');line('jump loop(n_out,n_order,n_extent,end,v1,v2,v3,v4)')
    z.append('block finish(f_out:mutbuf,f_s1:u32,f_s2:u32,f_s3:u32,f_s4:u32)')
    c('four2',4,'usize');c('le',0)
    for i in range(1,5):
        c(f'off{i}',4*(i-1),'usize');line(f'_ = call(f_out,off{i},f_s{i},four2,le) {{"function":"word_bytes"}}')
    line('ret(le)');z.append('block invalid()');c('bad',1<<63);line('ret(bad)');z.append('end')
    z.append('fn component(s:u32,a:u32,b:u32,c:u32,d:u32) -> (u32) effects(trap) entry(start)')
    z.append('block start(s:u32,a:u32,b:u32,c:u32,d:u32)')
    line('mask:u32 = bit.and(s,c)');line('left:u32 = int.shl.checked(mask,d)');line('ahead:u32 = int.shl.checked(s,a)');line('delta:u32 = bit.xor(ahead,s)');line('right:u32 = int.shr.checked(delta,b)');line('out:u32 = bit.xor(left,right)');line('ret(out)');z.append('end')
    z.append('fn word_bytes(output:mutbuf,offset:usize,word:u32,n:usize,order:u64) -> () effects(write,trap) entry(start)')
    z.append('block start(output:mutbuf,offset:usize,word:u32,n:usize,order:u64)');c('zero',0,'usize');line('jump loop(output,offset,word,n,order,zero)')
    z.append('block loop(l_output:mutbuf,l_offset:usize,l_word:u32,l_n:usize,l_order:u64,l_i:usize)');line('more:bool = compare.lt(l_i,l_n)');line('branch more store(l_output,l_offset,l_word,l_n,l_order,l_i) done()')
    z.append('block store(s_output:mutbuf,s_offset:usize,s_word:u32,s_n:usize,s_order:u64,s_i:usize)');c('three',3,'usize');c('one',1,'usize');c('eight',8,'u32');c('be',1);line('reverse:usize = int.sub.wrap(three,s_i)');line('big:bool = compare.eq(s_order,be)');line('selected:usize = select(big,reverse,s_i)');line('index:u32 = int.cast(selected) {"mode":"wrap"}');line('shift:u32 = int.mul.wrap(index,eight)');line('part:u32 = int.shr.checked(s_word,shift)');line('byte:u8 = int.cast(part) {"mode":"wrap"}');line('at:usize = int.add.wrap(s_offset,s_i)');line('_ = buffer.store(s_output,at,byte)');line('next:usize = int.add.wrap(s_i,one)');line('jump loop(s_output,s_offset,s_word,s_n,s_order,next)');z.append('block done()');line('ret()');z.append('end')
    return ('\n'.join(z)+'\n').encode()
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args();b=generate()
    if a.check:assert OUT.read_bytes()==b
    else:OUT.write_bytes(b)
    print(hashlib.sha256(b).hexdigest())
