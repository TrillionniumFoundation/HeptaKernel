#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Undo an unsuccessful first HPET arm on this single-CPU disk profile."""
from pathlib import Path
from compose_disk_init_timed_pair import once

SRC = Path(__file__).resolve().parents[1] / 'src'


def compose(program):
    # f50 returns a separate value for failures after the enable write.
    # When the device is already running, leave its configuration alone.
    program = once(program, b'  branch ready sample(descriptor) missing()',
                   b'  branch ready sample(descriptor) written()')
    program = once(program, b'  branch unavailable missing() record(base,origin)',
                   b'''  branch unavailable written() record(base,origin)
block written()
  acquired_failure:u64 = const() {"value":18446744073709551611}
  ret(acquired_failure)''')
    program = once(program, b'  branch unused map(ns,tick,top,third,empty) fail()',
                   b'''  local:bool = call() {"function":"f59"}
  free:bool = bool.and(local,unused)
  branch free map(ns,tick,top,third,empty) fail()''')
    program = once(program, b'  branch ready schedule(clock,duration,begin,nil) fail()',
                   b'''  wrote:u64 = const() {"value":18446744073709551611}
  mine:bool = compare.eq(status,wrote)
  branch ready schedule(clock,duration,begin,nil) unmap(mine)
block unmap(enabled:bool)
  refused:u64 = call(enabled) {"function":"f60"}
  ret(refused)''')
    program = once(program, b'  branch grows arm(base,request,first,zero,origin,deadline) fail()',
                   b'''  claimed:bool = compare.eq(zero,zero)
  branch grows arm(base,request,first,zero,origin,deadline) unmap(claimed)''')
    return program + (SRC / 'disk_init_hpet_claim_v1.inc.hepta').read_bytes()
