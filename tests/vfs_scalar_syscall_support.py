#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact source binding for the small native VFS register adapters."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_scalar_syscalls.hepta'
MARKER = 'fn vo_state_valid('


def bodies(text):
    return {name: body for body, name in re.findall(r'^(fn ([A-Za-z_][A-Za-z_0-9]*)\(.*?^end\n)', text, re.M | re.S)}


def exact(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def namespace(body, prefix, names):
    for name in sorted(names, key=len, reverse=True):
        body = body.replace('fn ' + name + '(', 'fn ' + prefix + name + '(')
        body = body.replace('"function":"' + name + '"', '"function":"' + prefix + name + '"')
    return body


def owner_adapters():
    owner = (ROOT / 'src/vfs_open_owner.hepta').read_text()
    available = bodies(owner)
    selected = {'seek_owner'}
    while True:
        needed = {name for old in selected for name in re.findall(r'"function":"([A-Za-z_0-9]+)"', available[old])}
        if needed <= selected:
            break
        selected |= needed
    adapted = available['seek_owner']
    replacements = (
        ('shape_qwant:usize = const() {"value":48}', 'shape_qwant:usize = const() {"value":128}'),
        ('decode_o16:u64 = const() {"value":16}', 'decode_o16:u64 = const() {"value":24}'),
        ('decode_o24:u64 = const() {"value":24}', 'decode_o24:u64 = const() {"value":32}'),
        ('decode_o32:u64 = const() {"value":32}', 'decode_o32:u64 = const() {"value":40}'),
        ('decode_op:u64 = call(decode_q,decode_o8) {"function":"request_at"}', 'decode_op:u64 = const() {"value":7}'),
        ('decode_reserved:u64 = call(decode_q,decode_o40) {"function":"request_at"}', 'decode_reserved:u64 = const() {"value":0}'),
    )
    for old, new in replacements:
        adapted = exact(adapted, old, new)
    seek_parts = [namespace(adapted if name == 'seek_owner' else body, 'vo_', available)
                  for name, body in available.items() if name in selected]

    flags_source = (ROOT / 'src/vfs_fd_flags_sidecar.hepta').read_text()
    flag_bodies = bodies(flags_source)
    flags = flag_bodies['fd_flags']
    flags = exact(flags, 'forty:usize = const() {"value":40}', 'forty:usize = const() {"value":128}')
    first = flags.index('block decode(')
    last = flags.index('block extent(')
    flags = flags[:first] + '''block decode(dq:readbuf,dr:mutbuf,dt:mutbuf)
  saved_d24:usize = const() {"value":24}
  saved_rawfd:u64 = call(dq,saved_d24) {"function":"read_request_u64"}
  saved_mask:u64 = const() {"value":4294967295}
  saved_fd:u64 = bit.and(saved_rawfd,saved_mask)
  saved_op:u64 = const() {"value":0}
  saved_arg:u64 = const() {"value":0}
  saved_n:u64 = const() {"value":8}
  saved_covered:bool = compare.lt(saved_fd,saved_n)
  branch saved_covered generation(dr,dt,saved_op,saved_fd,saved_arg,saved_n) absent_generation(dr,dt,saved_op,saved_fd,saved_arg,saved_n)
block generation(gr:mutbuf,gt:mutbuf,go:u64,gf:u64,ga:u64,gn:u64)
  saved_width:u64 = const() {"value":32}
  saved_address:u64 = int.mul.wrap(gf,saved_width)
  saved_offset:usize = int.cast(saved_address) {"mode":"wrap"}
  saved_gen:u64 = call(gt,saved_offset) {"function":"read_table_u64"}
  jump extent(gr,gt,go,gf,saved_gen,ga,gn)
block absent_generation(absent_r:mutbuf,absent_t:mutbuf,absent_o:u64,absent_f:u64,absent_a:u64,absent_n:u64)
  absent_gen:u64 = const() {"value":0}
  jump extent(absent_r,absent_t,absent_o,absent_f,absent_gen,absent_a,absent_n)
''' + flags[last:]
    flags = exact(flags,
        '  equal:bool = compare.eq(au,bytes)\n  branch equal command(er,et,eo,ef,eg,ea,en) malformed(er)',
        '  whole:u64 = const() {"value":8992}\n'
        '  prefix:u64 = const() {"value":384}\n'
        '  complete:bool = compare.eq(au,whole)\n'
        '  prefix_ok:bool = compare.eq(bytes,prefix)\n'
        '  equal:bool = bool.and(complete,prefix_ok)\n'
        '  branch equal command(er,et,eo,ef,eg,ea,en) malformed(er)')
    flag_parts = [namespace(flags if name == 'fd_flags' else body, 'vf_', flag_bodies)
                  for name, body in flag_bodies.items()]
    result = ''.join(seek_parts + flag_parts)
    binding = dict(
        owner_source_sha256=hashlib.sha256(owner.encode()).hexdigest(),
        flags_source_sha256=hashlib.sha256(flags_source.encode()).hexdigest(),
        owner_functions=sorted(selected), flags_functions=list(flag_bodies),
        seek_entry_replacements=[dict(old=old, new=new) for old, new in replacements],
        flags_entry_changes=['request length 40 -> saved registers 128',
                             'decode current low-u32 FD and its generation in HIA',
                             'require complete state 8992 and fixed descriptor prefix 384'],
        adapters_sha256=hashlib.sha256(result.encode()).hexdigest())
    return result, binding


def binding():
    source = SOURCE.read_text()
    assert source.count(MARKER) == 1
    adapters, record = owner_adapters()
    assert source[source.index(MARKER):] == adapters, 'closed owner body changed outside the declared adapters'
    record.update(source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  function_count=len(bodies(source)), blocks=len(re.findall(r'^block ',source,re.M)),
                  instructions=len(re.findall(r'^  ',source,re.M)), source_bytes=len(source.encode()))
    assert record['function_count'] < 128 and record['blocks'] < 1536 and record['instructions'] < 8192
    assert record['source_bytes'] < 1048576
    return record
