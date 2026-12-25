#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed unsigned sign extension within the original numeric index domain."""
import argparse, hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OLD_SHA='7c0f1f77166ca779db764a05ba45920033a7d50ee6218fda7ecdeb5ddc6c7af9'
def generate():
    b=(R/'src/linux_sign_extend_values_v1.hepta').read_bytes();assert hashlib.sha256(b).hexdigest()==OLD_SHA
    s=b.decode()
    for width in (32,64):
        i=s.index(f'fn native_linux_sign_extend{width}_value_v1(');j=s.index('  all:u64',i);e=s.index('end\n',j)
        s=s[:j]+'''  sign:u64 = int.shl.checked(one3,i)
  lowmask:u64 = int.sub.wrap(sign,one3)
  fullmask:u64 = bit.or(lowmask,sign)
  masked:u64 = bit.and(v,fullmask)
  toggled:u64 = bit.xor(masked,sign)
  result:u64 = int.sub.wrap(toggled,sign)
  ret(result)
'''+s[e:]
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_sign_extend_xor_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
