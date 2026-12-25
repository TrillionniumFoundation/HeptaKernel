#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two exact algebraic identities for already admitted anonymous words."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OLD='19e98979a8912129cf9ffe3e097607db8fa804b59a360141cee8d5d32b7614b9'
def generate():
    b=(R/'src/linux_wordpart_values_v1.hepta').read_bytes();assert hashlib.sha256(b).hexdigest()==OLD
    s=b.decode();i=s.index('fn native_linux_upper32_value_v1(');e=s.index('end\n',i);region=s[i:e];before='  mask:u64 = const() {"value":4294967295}\n  out:u64 = bit.and(x,mask)\n  ret(out)\n';assert region.count(before)==1;s=s[:i]+region.replace(before,'  ret(x)\n')+s[e:]
    i=s.index('fn native_linux_repeat_byte_value_v1(');e=s.index('end\n',i);region=s[i:e];before='  out:u64 = bit.or(product,product)\n  ret(out)\n';assert region.count(before)==1;s=s[:i]+region.replace(before,'  ret(product)\n')+s[e:];return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_wordpart_identities_v2.hepta';
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
