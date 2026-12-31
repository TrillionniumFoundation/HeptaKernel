#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the HIA Linux llist pointer primitives at the pinned Linux baseline."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Linux llist author requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2,f3,f4,f5,f6,f7)\nfn f0(first:u64,last:u64,head:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(first:u64,last:u64,head:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(head,zero,zero)\n  jump retry(first,last,head,initial)\nblock retry(new_first:u64,new_last:u64,head_slot:u64,current:u64)\n  wrote:u64 = call(new_last,current) {\"function\":\"f8\"}\n  observed:u64 = x86.atomic.cmpxchg64(head_slot,current,new_first)\n  matched:bool = compare.eq(observed,current)\n  branch matched result(current) retry(new_first,new_last,head_slot,observed)\nblock result(previous:u64)\n  null:u64 = const() {\"value\":0}\n  was_empty:bool = compare.eq(previous,null)\n  branch was_empty empty() nonempty()\nblock empty()\n  true_value:u64 = const() {\"value\":1}\n  ret(true_value)\nblock nonempty()\n  false_value:u64 = const() {\"value\":0}\n  ret(false_value)\nend\nfn f1(node:u64,head:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(node:u64,head:u64)\n  result:u64 = call(node,node,head) {\"function\":\"f0\"}\n  ret(result)\nend\nfn f2(head:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(head:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(head,zero,zero)\n  jump retry(head,initial)\nblock retry(head_slot:u64,current:u64)\n  null:u64 = const() {\"value\":0}\n  observed:u64 = x86.atomic.cmpxchg64(head_slot,current,null)\n  matched:bool = compare.eq(observed,current)\n  branch matched done(current) retry(head_slot,observed)\nblock done(previous:u64)\n  ret(previous)\nend\nfn f3(head:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(head:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(head,zero,zero)\n  jump retry(head,initial)\nblock retry(head_slot:u64,current:u64)\n  null:u64 = const() {\"value\":0}\n  empty:bool = compare.eq(current,null)\n  branch empty done(current) remove(head_slot,current)\nblock remove(remove_head:u64,entry:u64)\n  read_zero:u64 = const() {\"value\":0}\n  next:u64 = x86.atomic.cmpxchg64(entry,read_zero,read_zero)\n  observed:u64 = x86.atomic.cmpxchg64(remove_head,entry,next)\n  matched:bool = compare.eq(observed,entry)\n  branch matched done(entry) retry(remove_head,observed)\nblock done(previous:u64)\n  ret(previous)\nend\nfn f4(head:u64,node:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(head:u64,node:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(head,zero,zero)\n  jump retry(head,node,initial)\nblock retry(head_slot:u64,wanted:u64,current:u64)\n  matches:bool = compare.eq(current,wanted)\n  branch matches remove(head_slot,wanted,current) absent()\nblock remove(remove_head:u64,remove_wanted:u64,entry:u64)\n  read_zero:u64 = const() {\"value\":0}\n  next:u64 = x86.atomic.cmpxchg64(entry,read_zero,read_zero)\n  observed:u64 = x86.atomic.cmpxchg64(remove_head,entry,next)\n  matched:bool = compare.eq(observed,entry)\n  branch matched removed() retry(remove_head,remove_wanted,observed)\nblock removed()\n  true_value:u64 = const() {\"value\":1}\n  ret(true_value)\nblock absent()\n  false_value:u64 = const() {\"value\":0}\n  ret(false_value)\nend\nfn f5(first:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(first:u64)\n  zero:u64 = const() {\"value\":0}\n  jump loop(first,zero)\nblock loop(current:u64,previous:u64)\n  null:u64 = const() {\"value\":0}\n  finished:bool = compare.eq(current,null)\n  branch finished done(previous) reverse(current,previous)\nblock reverse(entry:u64,reverse_previous:u64)\n  read_zero:u64 = const() {\"value\":0}\n  next:u64 = x86.atomic.cmpxchg64(entry,read_zero,read_zero)\n  wrote:u64 = call(entry,reverse_previous) {\"function\":\"f8\"}\n  jump loop(next,entry)\nblock done(result:u64)\n  ret(result)\nend\nfn f6(node:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(node:u64)\n  wrote:u64 = call(node,node) {\"function\":\"f8\"}\n  zero:u64 = const() {\"value\":0}\n  ret(zero)\nend\nfn f7(head:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(head:u64)\n  entry:u64 = call(head) {\"function\":\"f3\"}\n  zero:u64 = const() {\"value\":0}\n  empty:bool = compare.eq(entry,zero)\n  branch empty done(entry) initialize(entry)\nblock initialize(node:u64)\n  wrote:u64 = call(node) {\"function\":\"f6\"}\n  jump done(node)\nblock done(result:u64)\n  ret(result)\nend\nfn f8(slot:u64,value:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\nblock start(slot:u64,value:u64)\n  zero:u64 = const() {\"value\":0}\n  initial:u64 = x86.atomic.cmpxchg64(slot,zero,zero)\n  jump retry(slot,value,initial)\nblock retry(address:u64,replacement:u64,current:u64)\n  observed:u64 = x86.atomic.cmpxchg64(address,current,replacement)\n  matched:bool = compare.eq(observed,current)\n  branch matched done() retry(address,replacement,observed)\nblock done()\n  zero_result:u64 = const() {\"value\":0}\n  ret(zero_result)\nend\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = ROOT / 'src/linux_llist_v1.hepta'
    raw = SOURCE.encode('utf-8')
    if args.check:
        assert path.read_bytes() == raw, 'Linux llist source differs from its author'
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
    print('linux-llist-source-bytes=' + str(len(raw)))


if __name__ == '__main__':
    main()
