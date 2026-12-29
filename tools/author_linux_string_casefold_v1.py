#!/usr/bin/env python3
"""Author bounded native Linux case-insensitive byte comparisons."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_string_casefold_v1.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-string-casefold-v1-abi.json'
MASK = (1 << 64) - 1
MAXIMUM = (1 << 63) - 1
INVALID = (-256) & MASK
NAMES = ('strcasecmp', 'strncasecmp')
EXPORTS = {'native_linux_' + name + '_v1': dict(
    parameters=[6, 6] + ([1] if name == 'strncasecmp' else []), effects=10)
    for name in NAMES}


def fold_byte(prefix):
    return f'''  {prefix}_ascii_lo:u64 = const() {{"value":65}}
  {prefix}_ascii_hi:u64 = const() {{"value":90}}
  {prefix}_latin_lo:u64 = const() {{"value":192}}
  {prefix}_latin_hi:u64 = const() {{"value":222}}
  {prefix}_exception:u64 = const() {{"value":215}}
  {prefix}_delta:u64 = const() {{"value":32}}
  {prefix}_ascii_above:bool = compare.ge({prefix},{prefix}_ascii_lo)
  {prefix}_ascii_below:bool = compare.le({prefix},{prefix}_ascii_hi)
  {prefix}_ascii:bool = bool.and({prefix}_ascii_above,{prefix}_ascii_below)
  {prefix}_latin_above:bool = compare.ge({prefix},{prefix}_latin_lo)
  {prefix}_latin_below:bool = compare.le({prefix},{prefix}_latin_hi)
  {prefix}_latin:bool = bool.and({prefix}_latin_above,{prefix}_latin_below)
  {prefix}_not_exception:bool = compare.ne({prefix},{prefix}_exception)
  {prefix}_extended:bool = bool.and({prefix}_latin,{prefix}_not_exception)
  {prefix}_upper:bool = bool.or({prefix}_ascii,{prefix}_extended)
  {prefix}_lower:u64 = int.add.wrap({prefix},{prefix}_delta)
  {prefix}_folded:u64 = select({prefix}_upper,{prefix}_lower,{prefix})
'''


def comparison(name):
    bounded = name == 'strncasecmp'
    params = 'left:readbuf,right:readbuf' + (',count:u64' if bounded else '')
    count_setup = '' if bounded else f'  count:u64 = const() {{"value":{MASK}}}\n'
    observe_end = '''  raw_zero:u64 = const() {"value":0}
  left_nul:bool = compare.eq(left_raw,raw_zero)
  right_nul:bool = compare.eq(right_raw,raw_zero)
  either_nul:bool = bool.or(left_nul,right_nul)
  branch either_nul different(left_raw,right_raw) fold(observed_left,observed_right,observed_count,observed_index,left_raw,right_raw)
''' if bounded else '  jump fold(observed_left,observed_right,observed_count,observed_index,left_raw,right_raw)\n'
    return f'''fn native_linux_{name}_v1({params}) -> (u64) effects(read,trap) entry(start)
block start({params})
  left_extent:usize = buffer.len(left)
  right_extent:usize = buffer.len(right)
  left_length:u64 = int.cast(left_extent) {{"mode":"wrap"}}
  right_length:u64 = int.cast(right_extent) {{"mode":"wrap"}}
  maximum:u64 = const() {{"value":{MAXIMUM}}}
  left_ok:bool = compare.le(left_length,maximum)
  right_ok:bool = compare.le(right_length,maximum)
  valid:bool = bool.and(left_ok,right_ok)
  initial:u64 = const() {{"value":0}}
{count_setup}  branch valid loop(left,right,count,initial) invalid()
block loop(loop_left:readbuf,loop_right:readbuf,loop_count:u64,loop_index:u64)
  more:bool = compare.lt(loop_index,loop_count)
  branch more bounds(loop_left,loop_right,loop_count,loop_index) equal()
block bounds(bounded_left:readbuf,bounded_right:readbuf,bounded_count:u64,bounded_index:u64)
  bounded_left_extent:usize = buffer.len(bounded_left)
  bounded_right_extent:usize = buffer.len(bounded_right)
  bounded_left_length:u64 = int.cast(bounded_left_extent) {{"mode":"wrap"}}
  bounded_right_length:u64 = int.cast(bounded_right_extent) {{"mode":"wrap"}}
  inside_left:bool = compare.lt(bounded_index,bounded_left_length)
  inside_right:bool = compare.lt(bounded_index,bounded_right_length)
  inside_both:bool = bool.and(inside_left,inside_right)
  branch inside_both observe(bounded_left,bounded_right,bounded_count,bounded_index) invalid()
block observe(observed_left:readbuf,observed_right:readbuf,observed_count:u64,observed_index:u64)
  observed_offset:usize = int.cast(observed_index) {{"mode":"wrap"}}
  left_byte:u8 = buffer.load(observed_left,observed_offset)
  right_byte:u8 = buffer.load(observed_right,observed_offset)
  left_raw:u64 = int.cast(left_byte) {{"mode":"wrap"}}
  right_raw:u64 = int.cast(right_byte) {{"mode":"wrap"}}
{observe_end}block fold(fold_left:readbuf,fold_right:readbuf,fold_count:u64,fold_index:u64,fold_left_byte:u64,fold_right_byte:u64)
{fold_byte('fold_left_byte')}{fold_byte('fold_right_byte')}  same:bool = compare.eq(fold_left_byte_folded,fold_right_byte_folded)
  branch same terminator(fold_left,fold_right,fold_count,fold_index,fold_left_byte_folded) different(fold_left_byte_folded,fold_right_byte_folded)
block terminator(terminator_left:readbuf,terminator_right:readbuf,terminator_count:u64,terminator_index:u64,terminator_byte:u64)
  zero:u64 = const() {{"value":0}}
  ended:bool = compare.eq(terminator_byte,zero)
  one:u64 = const() {{"value":1}}
  next_index:u64 = int.add.wrap(terminator_index,one)
  branch ended equal() loop(terminator_left,terminator_right,terminator_count,next_index)
block different(difference_left:u64,difference_right:u64)
  result:u64 = int.sub.wrap(difference_left,difference_right)
  ret(result)
block equal()
  equal_result:u64 = const() {{"value":0}}
  ret(equal_result)
block invalid()
  invalid_result:u64 = const() {{"value":{INVALID}}}
  ret(invalid_result)
end
'''


def source():
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' +
            ','.join(EXPORTS) + ')\n' + ''.join(comparison(name) for name in NAMES))


def contract():
    return dict(schema='heptakernel.native-linux-string-casefold-v1-abi.v1',
        profile='hepta.hia.program.disjoint.v1', source=str(SOURCE.relative_to(ROOT)),
        exports=EXPORTS, word_bits=64, maximum_root_bytes=MAXIMUM,
        invalid_result=INVALID, invalid_result_signed=-256,
        compare_result='exact Linux byte difference in [-255,255], negative sign extended to u64',
        folding='pinned Linux _ctype: add 32 to 65..90, 192..214 and 216..222; other bytes unchanged',
        strcasecmp_order='fold both unsigned bytes before testing difference or NUL',
        strncasecmp_order='test either raw byte for NUL before folding; return raw difference at NUL',
        strncasecmp_count='complete u64; zero touches no payload after both root shapes are admitted',
        root_access='stable accessible read-only borrowed buffers; roots may alias or overlap',
        admission='reject either extent above INT64_MAX before access; check both required byte bounds before either load',
        early_return='first folded mismatch or NUL, or exhausted count; no unused suffix or terminator required',
        unterminated='-256 only when a required next byte escapes its view',
        null_pointers='allowed only on paths that require no payload access; accessible storage is a caller obligation',
        linux_reference='tests/linux_reference/bitmap_replace_locked/lib/string.c',
        linux_reference_lock='compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json',
        linux_ctype_header='tests/linux_reference/kstrtoull_locked/include/linux/ctype.h',
        linux_ctype_table='tests/linux_reference/kstrtoull_locked/lib/ctype.c',
        linux_ctype_lock='compatibility/native-linux-kstrtoull-v1-linux-source-lock.json',
        ordinary_memory_only=True, mmio_supported=False, default_runtime_integrated=False,
        guest_executions=0, full_linux_acceptance='HOLD')


def check():
    if SOURCE.read_text() != source():
        raise ValueError('HIA source differs from author')
    if CONTRACT.read_text() != json.dumps(contract(), sort_keys=True, indent=2) + '\n':
        raise ValueError('ABI contract differs from author')
    if any(token in source() for token in ('buffer.store', 'buffer.fill', 'buffer.copy', 'import ', ' = call(')):
        raise ValueError('Casefold component must be closed and read-only')
    return dict(status='PASS', exports=len(EXPORTS), source_bytes=len(source().encode()),
                subject_calls=0, subject_compiler_invocations=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    if parser.parse_args().check:
        print(json.dumps(check()))
    else:
        SOURCE.write_text(source())
        CONTRACT.write_text(json.dumps(contract(), sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
