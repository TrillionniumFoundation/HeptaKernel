#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Packed 4-bit population table for exact anonymous unsigned 8/16-bit values."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
BASE='b770fb4fa9a9cc6bf5dcbf8694e3ec30ede3d9dfb69126f1aee9265177512506'
def generate():
    b=(R/'src/linux_hweight_sum_product_v2.hepta').read_bytes();assert hashlib.sha256(b).hexdigest()==BASE;s=b.decode()
    table=sum(i.bit_count()<<(4*i) for i in range(16))
    for width in (8,16):
        start=s.index(f'fn native_linux_hweight{width}_value_v1(');end=s.index('end\n',start);k=s.index('block start(x:u64)\n',start)+len('block start(x:u64)\n');lines=[f'  table:u64 = const() {{"value":{table}}}', '  nibble:u64 = const() {"value":15}', '  two:u64 = const() {"value":2}', '  low:u64 = const() {"value":7}']
        for i in range(width//4):
            v='x'
            if i:
                lines+=[f'  pos{i}:u64 = const() {{"value":{4*i}}}',f'  shifted{i}:u64 = int.shr.checked(x,pos{i})'];v=f'shifted{i}'
            lines += [f'  n{i}:u64 = bit.and({v},nibble)',f'  offset{i}:u64 = int.shl.checked(n{i},two)',f'  lookup{i}:u64 = int.shr.checked(table,offset{i})',f'  count{i}:u64 = bit.and(lookup{i},low)']
        result='count0'
        for i in range(1,width//4):lines += [f'  total{i}:u64 = int.add.wrap({result},count{i})'];result=f'total{i}'
        lines += [f'  ret({result})'];s=s[:k]+'\n'.join(lines)+'\n'+s[end:]
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_hweight_nibble_v3.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
