#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit Linux x86-64 atomic bit operations using the admitted HIA CAS64."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic bitops author requires assertions')
ROOT = Path(__file__).resolve().parents[1]


def source():
    parts = ['hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n',
             'exports(f0,f1,f2,f3,f4,f5,f6,f7)\n']
    effects = 'effects(privilege,atomic,read,write,trap)'
    for number, operation in enumerate(('or', 'and', 'xor')):
        mask_setup = ('  change_mask:u64 = bit.not(bit_mask)\n' if operation == 'and'
                      else '  change_mask:u64 = bit.or(bit_mask,initial_zero)\n')
        parts.append(f'''fn f{number}(nr:u64,base:u64) -> (u64) {effects} entry(start)
block start(nr:u64,base:u64)
  slot:u64 = call(nr,base) {{"function":"f8"}}
  bit_mask:u64 = call(nr) {{"function":"f9"}}
  initial_zero:u64 = const() {{"value":0}}
{mask_setup}  initial:u64 = x86.atomic.cmpxchg64(slot,initial_zero,initial_zero)
  jump retry(slot,bit_mask,change_mask,initial)
block retry(address:u64,selected_bit:u64,mask:u64,current:u64)
  replacement:u64 = bit.{operation}(current,mask)
  observed:u64 = x86.atomic.cmpxchg64(address,current,replacement)
  matched:bool = compare.eq(observed,current)
  branch matched result(current,selected_bit) retry(address,selected_bit,mask,observed)
block result(previous:u64,selected:u64)
  prior_bit:u64 = bit.and(previous,selected)
  result_zero:u64 = const() {{"value":0}}
  was_clear:bool = compare.eq(prior_bit,result_zero)
  branch was_clear cleared() set()
block cleared()
  clear_result:u64 = const() {{"value":0}}
  ret(clear_result)
block set()
  set_result:u64 = const() {{"value":1}}
  ret(set_result)
end
''')
    for number, target, returned in ((3,0,False),(4,1,False),(5,2,False),
                                      (6,0,True),(7,1,False)):
        ending = ('  ret(previous)\n' if returned else
                  '  ignored_result:u64 = const() {"value":0}\n  ret(ignored_result)\n')
        parts.append(f'''fn f{number}(nr:u64,base:u64) -> (u64) {effects} entry(start)
block start(nr:u64,base:u64)
  previous:u64 = call(nr,base) {{"function":"f{target}"}}
{ending}end
''')
    parts.append('''fn f8(nr:u64,base:u64) -> (u64) effects(trap) entry(start)
block start(nr:u64,base:u64)
  sign_bit:u64 = const() {"value":9223372036854775808}
  word_shift:u64 = const() {"value":6}
  unsigned_word:u64 = int.shr.checked(nr,word_shift)
  signed_negative:bool = compare.ge(nr,sign_bit)
  branch signed_negative negative(base,unsigned_word) address(base,unsigned_word)
block negative(negative_base:u64,negative_word:u64)
  sign_extension:u64 = const() {"value":18158513697557839872}
  signed_word:u64 = bit.or(negative_word,sign_extension)
  jump address(negative_base,signed_word)
block address(base_address:u64,word_number:u64)
  word_bytes:u64 = const() {"value":8}
  displacement:u64 = int.mul.wrap(word_number,word_bytes)
  destination:u64 = int.add.wrap(base_address,displacement)
  ret(destination)
end
fn f9(nr:u64) -> (u64) effects(trap) entry(start)
block start(nr:u64)
  bit_index_mask:u64 = const() {"value":63}
  bit_index:u64 = bit.and(nr,bit_index_mask)
  one:u64 = const() {"value":1}
  mask:u64 = int.shl.checked(one,bit_index)
  ret(mask)
end
''')
    return ''.join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = ROOT / 'src/linux_atomic_bitops_v1.hepta'
    raw = source().encode()
    if args.check:
        assert path.read_bytes() == raw, 'Atomic bitops source differs from its author'
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
    print('atomic-bitops-source-bytes=' + str(len(raw)))


if __name__ == '__main__':
    main()
