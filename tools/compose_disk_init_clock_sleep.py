#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Thread relative clock_nanosleep through the typed sleep adapter."""
from compose_disk_init_nanosleep import SRC, once


def route(adapter):
    old = (SRC / 'disk_init_nanosleep_route_v1.inc.hepta').read_bytes()
    prefix = old[:old.index(b'block timespec(')]
    new = (SRC / 'disk_init_clock_sleep_route_v1.inc.hepta').read_bytes()
    adapter = once(adapter, prefix, new)
    return once(adapter, b'  arg_at:u64 = const() {"value":72}',
                b'''  first_arg:u64 = const() {"value":72}
  third_arg:u64 = const() {"value":88}
  clock_sys:u64 = const() {"value":230}
  by_clock:bool = compare.eq(sleep_id,clock_sys)
  arg_at:u64 = select(by_clock,third_arg,first_arg)''')


def compose(program):
    start = program.index(b'fn f31(')
    end = program.index(b'fn f32(', start)
    body = program[start:end]
    body = once(body, b'  sleeping:bool = compare.eq(number,sleep_nr)',
                b'''  clock_nr:u64 = const() {"value":230}
  plain:bool = compare.eq(number,sleep_nr)
  via_clock:bool = compare.eq(number,clock_nr)
  sleeping:bool = bool.or(plain,via_clock)''')
    body = once(body, b'  lower:bool = compare.ge(fd,low)\n  upper:bool = compare.le(fd,last)',
                b'''  nr_at:u64 = const() {"value":112}
  clock_call:u64 = const() {"value":230}
  actual:u64 = call(fp,nr_at) {"function":"load64"}
  by_id:bool = compare.eq(actual,clock_call)
  indirect:u64 = call(fp) {"function":"f65"}
  requested:u64 = select(by_id,indirect,fd)
  lower:bool = compare.ge(requested,low)
  upper:bool = compare.le(requested,last)''')
    body = once(body, b'check(frame,length,nanosleep,status)',
                b'check(frame,length,nanosleep,status,number)')
    body = once(body, b'relative:bool,arg:u64)', b'relative:bool,arg:u64,expected:u64)')
    body = once(body, b'  branch right decode(ptr,relative,arg) fail()',
                b'''  branch right number_check(ptr,relative,arg,expected) fail()
block number_check(view:u64,waiting:bool,raw_arg:u64,original:u64)
  at:u64 = const() {"value":112}
  syscall:u64 = call(view,at) {"function":"load64"}
  matches:bool = compare.eq(syscall,original)
  branch matches decode(view,waiting,raw_arg) fail()''')
    body = once(body, b'  known:bool = bool.or(malformed,beyond)',
                b'''  unsupported:u64 = const() {"value":18446744073709551521}
  clock_error:bool = compare.eq(encoded,unsupported)
  nr_idx:u64 = const() {"value":112}
  sys_clock:u64 = const() {"value":230}
  actual_call:u64 = call(addressed,nr_idx) {"function":"load64"}
  is_clock:bool = compare.eq(actual_call,sys_clock)
  rejection:bool = bool.and(is_clock,clock_error)
  too_long:bool = bool.or(rejection,beyond)
  known:bool = bool.or(malformed,too_long)''')
    body = once(body, b'  mark:u64 = call(table,width,ticket,unit)',
                b'''  _ = call(packet) {"function":"f66"}
  mark:u64 = call(table,width,ticket,unit)''')
    program = program[:start]+body+program[end:]
    start = program.index(b'fn f64(')
    tail = once(program[start:], b'  pointer:u64 = call(queue,arg_at) {"function":"load64"}',
                b'''  first:u64 = call(queue,arg_at) {"function":"load64"}
  saved_at:u64 = const() {"value":512}
  frame:u64 = int.add.wrap(queue,saved_at)
  pointer:u64 = call(frame,first) {"function":"f67"}''')
    return program[:start]+tail+(SRC / 'disk_init_clock_sleep_v1.inc.hepta').read_bytes()
