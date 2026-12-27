#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add one bounded nanosleep to the HPET claim and typed yield adapters."""
from pathlib import Path
from compose_disk_init_timed_pair import once

SRC = Path(__file__).resolve().parents[1] / 'src'


def route(adapter):
    old = b'''  futex:u64 = const() {"value":202}
  needed:bool = compare.eq(nr,futex)
  branch needed word(entry_frame,mapping,storage,nr,preflight) request(entry_frame,mapping,storage,nr,preflight,preflight)
'''
    return once(adapter, old, (SRC / 'disk_init_nanosleep_route_v1.inc.hepta').read_bytes())


def compose(program):
    start = program.index(b'fn f31(')
    end = program.index(b'fn f32(', start)
    body = program[start:end]
    body = once(body, b'  branch match check(frame,length) prior(frame,length,number,status)',
                b'''  sleep_nr:u64 = const() {"value":35}
  high:u64 = const() {"value":9223372036854775808}
  sleeping:bool = compare.eq(number,sleep_nr)
  flagged:bool = compare.ge(status,high)
  nanosleep:bool = bool.and(sleeping,flagged)
  supported:bool = bool.or(match,nanosleep)
  branch supported check(frame,length,nanosleep,status) prior(frame,length,number,status)''')
    body = once(body, b'block check(ptr:u64,len:u64)',
                b'block check(ptr:u64,len:u64,relative:bool,arg:u64)')
    body = once(body, b'  branch right inspect(ptr) fail()\nblock inspect(fp:u64)',
                b'''  branch right decode(ptr,relative,arg) fail()
block decode(addressed:u64,is_sleep:bool,encoded:u64)
  tag_bit:u64 = const() {"value":9223372036854775808}
  empty:u64 = const() {"value":0}
  maximum:u64 = const() {"value":60000000}
  efault:u64 = const() {"value":18446744073709551602}
  einval:u64 = const() {"value":18446744073709551594}
  enosys:u64 = const() {"value":18446744073709551578}
  payload:u64 = int.sub.wrap(encoded,tag_bit)
  nanos:u64 = select(is_sleep,payload,empty)
  inside:bool = compare.le(nanos,maximum)
  pointer:bool = compare.eq(encoded,efault)
  invalid:bool = compare.eq(encoded,einval)
  beyond:bool = compare.eq(encoded,enosys)
  malformed:bool = bool.or(pointer,invalid)
  known:bool = bool.or(malformed,beyond)
  branch inside inspect(addressed,is_sleep,nanos) error(addressed,encoded,known,empty)
block error(out:u64,negative:u64,recognized:bool,done:u64)
  branch recognized report(out,negative,done) fail()
block report(output:u64,errno:u64,success:u64)
  result:u64 = const() {"value":112}
  _ = call(output,result,errno) {"function":"store64"}
  ret(success)
block inspect(fp:u64,relative_wait:bool,ns:u64)''')
    body = once(body, b'  delay:u64 = call(fp,ms_at) {"function":"load64"}',
                b'''  supplied:u64 = call(fp,ms_at) {"function":"load64"}
  rounded_ms:u64 = call(ns) {"function":"f61"}
  delay:u64 = select(relative_wait,rounded_ms,supplied)''')
    body = once(body, b'  jk:bool = bool.and(j,k)',
                b'''  poll_inputs:bool = bool.and(j,k)
  low:u64 = const() {"value":6291456}
  last:u64 = const() {"value":6295536}
  counter_at:u64 = const() {"value":24}
  counter:u64 = call(fp,counter_at) {"function":"load64"}
  lower:bool = compare.ge(fd,low)
  upper:bool = compare.le(fd,last)
  accessible:bool = bool.and(lower,upper)
  first:bool = compare.eq(turn,zero)
  single:bool = compare.eq(counter,zero)
  fresh:bool = bool.and(first,single)
  sleep_inputs:bool = bool.and(accessible,fresh)
  sleep_ok:bool = bool.and(relative_wait,sleep_inputs)
  poll_flag:u64 = select(relative_wait,one,zero)
  ordinary:bool = compare.eq(poll_flag,zero)
  only_poll:bool = bool.and(ordinary,poll_inputs)
  jk:bool = bool.or(sleep_ok,only_poll)''')
    body = once(body, b'choose(fp,base,ticket,delay,zero)', b'choose(fp,base,ticket,delay,zero,ns)')
    body = once(body, b'key:u64,ms:u64,nil:u64)', b'key:u64,ms:u64,nil:u64,precise:u64)')
    body = once(body, b'arm(src,table,key,ms)', b'arm(src,table,key,ms,precise)')
    body = once(body, b'current:u64,timeout:u64)', b'current:u64,timeout:u64,exact_ns:u64)')
    body = once(body, b'call(raw,queue,current,timeout)', b'call(raw,queue,current,timeout,exact_ns)')
    for prefix in (b'fn f33(', b'block start('):
        body = once(body, prefix+b'frame:u64,base:u64,held:u64,ms:u64)',
                    prefix+b'frame:u64,base:u64,held:u64,ms:u64,request_ns:u64)')
    body = once(body, b'held,ms,ticks,span,one,zero)', b'held,ms,ticks,span,one,zero,request_ns)')
    body = once(body, b'inc:u64,nil_word:u64)', b'inc:u64,nil_word:u64,interval:u64)')
    body = once(body, b'call(wait_ms,first_tick) {"function":"f55"}',
                b'call(wait_ms,interval,first_tick) {"function":"f62"}')
    program = program[:start] + body + program[end:]
    program = once(program, b'call(tasks,step) {"function":"f39"}',
                   b'call(tasks,step) {"function":"f64"}')
    program = once(program, b'  million:u64 = const() {"value":1000000}\n  ns:u64 = int.mul.wrap(ms,million)',
                   b'  ns:u64 = call(ms) {"function":"f63"}')
    start = program.index(b'fn f58(')
    tail = once(program[start:], b'  scale:u64 = const() {"value":100000}',
                b'''  scale:u64 = const() {"value":10}
  bias:u64 = const() {"value":9}''')
    tail = once(tail, b'  delta:u64 = int.mul.wrap(ms,scale)',
                b'''  requested:u64 = call(ms) {"function":"f63"}
  padded:u64 = int.add.wrap(requested,bias)
  delta:u64 = call(padded,scale) {"function":"f52"}''')
    return program[:start] + tail + (SRC / 'disk_init_nanosleep_v1.inc.hepta').read_bytes()
