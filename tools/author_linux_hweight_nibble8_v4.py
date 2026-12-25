#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolate the independently useful 8-bit packed-nibble candidate only."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def generate():
    mid=(R/'src/linux_hweight_sum_product_v2.hepta').read_bytes();both=(R/'src/linux_hweight_nibble_v3.hepta').read_bytes()
    assert hashlib.sha256(mid).hexdigest()=='b770fb4fa9a9cc6bf5dcbf8694e3ec30ede3d9dfb69126f1aee9265177512506' and hashlib.sha256(both).hexdigest()=='4c9af576f574697fc1dc26e57626ec72966398640e85bdb872aad49138100760'
    start=b'fn native_linux_hweight8_value_v1(';end=b'fn native_linux_hweight16_value_v1(';i=mid.index(start);j=mid.index(end);k=both.index(start);l=both.index(end)
    assert mid[:i]==both[:k];return (mid[:i]+both[k:l]+mid[j:]).decode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_hweight_nibble8_v4.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
