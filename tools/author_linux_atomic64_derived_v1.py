#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit six HIA atomic64 helpers missing from the existing 23+3+3 interfaces."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Linux atomic64 derived author requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2,f3,f4,f5)\nfn f0(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  previous:u64 = call(slot) {\"function\":\"f2\"}\n  one:u64 = const() {\"value\":1}\n  result:u64 = int.add.wrap(previous,one)\n  ret(result)\nend\nfn f1(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  previous:u64 = call(slot) {\"function\":\"f3\"}\n  one:u64 = const() {\"value\":1}\n  result:u64 = int.sub.wrap(previous,one)\n  ret(result)\nend\nfn f2(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(slot,zero,zero)\n  jump retry(slot,initial)\nblock retry(address:u64,current:u64)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(current,one)\n  observed:u64 = x86.atomic.cmpxchg64(address,current,next)\n  matched:bool = compare.eq(observed,current)\n  branch matched done(current) retry(address,observed)\nblock done(previous:u64)\n  ret(previous)\nend\nfn f3(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(slot,zero,zero)\n  jump retry(slot,initial)\nblock retry(address:u64,current:u64)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.sub.wrap(current,one)\n  observed:u64 = x86.atomic.cmpxchg64(address,current,next)\n  matched:bool = compare.eq(observed,current)\n  branch matched done(current) retry(address,observed)\nblock done(previous:u64)\n  ret(previous)\nend\nfn f4(mask:u64,slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(mask:u64,slot:u64)\n  previous:u64 = call(mask,slot) {\"function\":\"f5\"}\n  zero_result:u64 = const() {\"value\":0}\n  ret(zero_result)\nend\nfn f5(mask:u64,slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(mask:u64,slot:u64)\n  zero:u64 = const() {\"value\":0}\n  all_bits:u64 = const() {\"value\":18446744073709551615}\n  complement:u64 = bit.xor(mask,all_bits)\n  initial:u64 = x86.atomic.cmpxchg64(slot,zero,zero)\n  jump retry(slot,complement,initial)\nblock retry(address:u64,keep:u64,current:u64)\n  next:u64 = bit.and(current,keep)\n  observed:u64 = x86.atomic.cmpxchg64(address,current,next)\n  matched:bool = compare.eq(observed,current)\n  branch matched done(current) retry(address,keep,observed)\nblock done(previous:u64)\n  ret(previous)\nend\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = ROOT / 'src/linux_atomic64_derived_v1.hepta'
    raw = SOURCE.encode('utf-8')
    if args.check:
        assert path.read_bytes() == raw, 'Linux atomic64 derived source differs from its author'
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
    print('linux-atomic64-derived-source-bytes=' + str(len(raw)))


if __name__ == '__main__':
    main()
