#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit six 32-bit HIA conditional helpers; this entry does not compile or execute."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 conditional source author requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = "hia-asm.v1 hepta.hia.program.kcas32.v1 selfhost_elf\nexports(f0,f1,f2,f3,f4,f5)\nfn f0(slot:u64,addend:u64,unless_value:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64,addend:u64,unless_value:u64)\n  word_mask:u64 = const() {\"value\":4294967295}\n  operand:u64 = bit.and(addend,word_mask)\n  excluded:u64 = bit.and(unless_value,word_mask)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg32(slot,zero,zero)\n  jump retry(slot,operand,excluded,initial)\nblock retry(address:u64,amount:u64,unless:u64,current:u64)\n  blocked:bool = compare.eq(current,unless)\n  branch blocked done(current) attempt(address,amount,unless,current)\nblock attempt(destination:u64,increment:u64,sentinel:u64,previous:u64)\n  wide_next:u64 = int.add.wrap(previous,increment)\n  update_mask:u64 = const() {\"value\":4294967295}\n  next:u64 = bit.and(wide_next,update_mask)\n  observed:u64 = x86.atomic.cmpxchg32(destination,previous,next)\n  matched:bool = compare.eq(observed,previous)\n  branch matched done(previous) retry(destination,increment,sentinel,observed)\nblock done(original:u64)\n  ret(original)\nend\nfn f1(slot:u64,addend:u64,unless_value:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64,addend:u64,unless_value:u64)\n  previous:u64 = call(slot,addend,unless_value) {\"function\":\"f0\"}\n  word_mask:u64 = const() {\"value\":4294967295}\n  excluded:u64 = bit.and(unless_value,word_mask)\n  blocked:bool = compare.eq(previous,excluded)\n  branch blocked no() yes()\nblock yes()\n  true_result:u64 = const() {\"value\":1}\n  ret(true_result)\nblock no()\n  false_result:u64 = const() {\"value\":0}\n  ret(false_result)\nend\nfn f2(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  one:u64 = const() {\"value\":1}\n  zero:u64 = const() {\"value\":0}\n  result:u64 = call(slot,one,zero) {\"function\":\"f1\"}\n  ret(result)\nend\nfn f3(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg32(slot,zero,zero)\n  jump retry(slot,initial)\nblock retry(address:u64,current:u64)\n  one:u64 = const() {\"value\":1}\n  wide_next:u64 = int.sub.wrap(current,one)\n  word_mask:u64 = const() {\"value\":4294967295}\n  next:u64 = bit.and(wide_next,word_mask)\n  sign_bit:u64 = const() {\"value\":2147483648}\n  negative:bool = compare.ge(next,sign_bit)\n  branch negative done(next) attempt(address,current,next)\nblock attempt(destination:u64,previous:u64,candidate:u64)\n  observed:u64 = x86.atomic.cmpxchg32(destination,previous,candidate)\n  matched:bool = compare.eq(observed,previous)\n  branch matched done(candidate) retry(destination,observed)\nblock done(decremented:u64)\n  ret(decremented)\nend\nfn f4(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg32(slot,zero,zero)\n  jump retry(slot,initial)\nblock retry(address:u64,current:u64)\n  sign_bit:u64 = const() {\"value\":2147483648}\n  negative:bool = compare.ge(current,sign_bit)\n  branch negative no() attempt(address,current)\nblock attempt(destination:u64,previous:u64)\n  one:u64 = const() {\"value\":1}\n  wide_next:u64 = int.add.wrap(previous,one)\n  word_mask:u64 = const() {\"value\":4294967295}\n  next:u64 = bit.and(wide_next,word_mask)\n  observed:u64 = x86.atomic.cmpxchg32(destination,previous,next)\n  matched:bool = compare.eq(observed,previous)\n  branch matched yes() retry(destination,observed)\nblock yes()\n  true_result:u64 = const() {\"value\":1}\n  ret(true_result)\nblock no()\n  false_result:u64 = const() {\"value\":0}\n  ret(false_result)\nend\nfn f5(slot:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg32(slot,zero,zero)\n  jump retry(slot,initial)\nblock retry(address:u64,current:u64)\n  sign_bit:u64 = const() {\"value\":2147483648}\n  negative:bool = compare.ge(current,sign_bit)\n  branch negative attempt(address,current) check_zero(address,current)\nblock check_zero(zero_address:u64,zero_current:u64)\n  zero_value:u64 = const() {\"value\":0}\n  is_zero:bool = compare.eq(zero_current,zero_value)\n  branch is_zero attempt(zero_address,zero_current) no()\nblock attempt(destination:u64,previous:u64)\n  one:u64 = const() {\"value\":1}\n  wide_next:u64 = int.sub.wrap(previous,one)\n  word_mask:u64 = const() {\"value\":4294967295}\n  next:u64 = bit.and(wide_next,word_mask)\n  observed:u64 = x86.atomic.cmpxchg32(destination,previous,next)\n  matched:bool = compare.eq(observed,previous)\n  branch matched yes() retry(destination,observed)\nblock yes()\n  true_result:u64 = const() {\"value\":1}\n  ret(true_result)\nblock no()\n  false_result:u64 = const() {\"value\":0}\n  ret(false_result)\nend\n"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = ROOT / 'src/linux_atomic32_conditional_v1.hepta'
    raw = SOURCE.encode()
    if args.check:
        assert path.read_bytes() == raw, 'Atomic32 conditional source differs from its author'
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
    assert raw.count(b'x86.atomic.cmpxchg32(') == 8
    assert b'x86.atomic.cmpxchg64(' not in raw
    print('linux-atomic32-conditional-source-bytes=' + str(len(raw)))

if __name__ == '__main__':
    main()
