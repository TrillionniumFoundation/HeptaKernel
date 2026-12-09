#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded fixtures for static sibling loans and native transport."""
from __future__ import annotations

import hia_link_subviews_support as previous
from hia_link_views_support import module as view_module

PROFILE = b"hepta.hia.program.disjoint.v1"
MAX = previous.MAX
constant = previous.constant
ExactGuardedView = previous.ExactGuardedView
isolated_call = previous.isolated_call


def module(*args, **kwargs):
    return view_module(*args, **kwargs).replace(b"hepta.hia.program.link-views.v1", PROFILE)


def provider_three():
    return view_module("disjoint_three_provider", ["readbuf", "mutbuf", "mutbuf"], "u64", '''  first_marker:u8 = const() {"value":167}
  second_marker:u8 = const() {"value":60}
  _ = buffer.fill(a1,first_marker)
  _ = buffer.fill(a2,second_marker)
  n0:usize = buffer.len(a0)
  n1:usize = buffer.len(a1)
  n2:usize = buffer.len(a2)
  zero:usize = const() {"value":0}
  empty:bool = compare.eq(n0,zero)
  branch empty empty_case(n0,n1,n2) content(a0,n0,n1,n2)
block empty_case(e0:usize,e1:usize,e2:usize)
  efirst:u8 = const() {"value":0}
  elast:u8 = const() {"value":0}
  jump answer(e0,e1,e2,efirst,elast)
block content(view:readbuf,c0:usize,c1:usize,c2:usize)
  at:usize = const() {"value":0}
  one:usize = const() {"value":1}
  last_at:usize = int.sub.wrap(c0,one)
  first:u8 = buffer.load(view,at)
  last:u8 = buffer.load(view,last_at)
  jump answer(c0,c1,c2,first,last)
block answer(z0:usize,z1:usize,z2:usize,zfirst:u8,zlast:u8)
  v0:u64 = int.cast(z0) {"mode":"wrap"}
  v1:u64 = int.cast(z1) {"mode":"wrap"}
  v2:u64 = int.cast(z2) {"mode":"wrap"}
  vf:u64 = int.cast(zfirst) {"mode":"wrap"}
  vl:u64 = int.cast(zlast) {"mode":"wrap"}
  s16:u64 = const() {"value":16}
  s32:u64 = const() {"value":32}
  s48:u64 = const() {"value":48}
  s56:u64 = const() {"value":56}
  t1:u64 = int.shl.checked(v1,s16)
  t2:u64 = int.shl.checked(v2,s32)
  tf:u64 = int.shl.checked(vf,s48)
  tl:u64 = int.shl.checked(vl,s56)
  x1:u64 = bit.xor(v0,t1)
  x2:u64 = bit.xor(x1,t2)
  x3:u64 = bit.xor(x2,tf)
  result:u64 = bit.xor(x3,tl)
  ret(result)
''', effects="read,write,trap")


def provider_mut_pair():
    return view_module("disjoint_mut_provider", ["mutbuf", "mutbuf"], "u64", '''  left:u8 = const() {"value":167}
  right:u8 = const() {"value":60}
  _ = buffer.fill(a0,left)
  _ = buffer.fill(a1,right)
  n0:usize = buffer.len(a0)
  n1:usize = buffer.len(a1)
  v0:u64 = int.cast(n0) {"mode":"wrap"}
  v1:u64 = int.cast(n1) {"mode":"wrap"}
  shift:u64 = const() {"value":32}
  high:u64 = int.shl.checked(v1,shift)
  result:u64 = bit.xor(v0,high)
  ret(result)
''', effects="write,trap")


def caller(name, ranges, *, mutable_first=False, nested=None, dynamic_helper=False,
           after_end_branch=False):
    assert len(ranges) in (2, 3)
    kinds = (["mutbuf"] if mutable_first else ["readbuf"]) + ["mutbuf"] * (len(ranges) - 1)
    target = ("disjoint_three_provider" if len(ranges) == 3 else
              "disjoint_mut_provider" if mutable_first else "subview_copy_provider")
    body = ""
    parent = "a0"
    if nested:
        body += constant("outer_at", nested[0]) + constant("outer_size", nested[1])
        body += "  outer:mutbuf = borrow.mut_range(a0,outer_at,outer_size)\n"
        parent = "outer"
    for i, ((offset, size), typ) in enumerate(zip(ranges, kinds)):
        body += constant("at" + str(i), offset) + constant("size" + str(i), size)
        body += f"  child{i}:{typ} = borrow.{'read' if typ == 'readbuf' else 'mut'}_range({parent},at{i},size{i})\n"
    arguments = ",".join("child" + str(i) for i in range(len(ranges)))
    if dynamic_helper:
        assert kinds == ["readbuf", "mutbuf", "mutbuf"]
        body += constant("dynamic_size", ranges[0][1])
        body += f'  result:u64 = call({arguments},dynamic_size) {{"function":"dynamic_helper"}}\n'
    else:
        body += f'  result:u64 = call({arguments}) {{"function":"{target}"}}\n'
    for i in reversed(range(len(ranges))):
        body += f"  _ = loan.end(child{i})\n"
    if nested:
        body += "  _ = loan.end(outer)\n"
    if after_end_branch:
        body += "  jump done(a0,result)\nblock done(parent_after:mutbuf,value_after:u64)\n"
        body += "  parent_length:usize = buffer.len(parent_after)\n  ret(value_after)\n"
    else:
        body += "  parent_length:usize = buffer.len(a0)\n  ret(result)\n"
    source = module(name, ["mutbuf"], "u64", body, effects="read,write,trap",
                    imports=f"import {target}({','.join(kinds)}) -> (u64) effects(read,write,trap)\n")
    if mutable_first:
        source = source.replace(b"import disjoint_mut_provider(mutbuf,mutbuf) -> (u64) effects(read,write,trap)",
                                b"import disjoint_mut_provider(mutbuf,mutbuf) -> (u64) effects(write,trap)")
    if dynamic_helper:
        source += b'''fn dynamic_helper(source:readbuf,left:mutbuf,right:mutbuf,count:usize) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,left:mutbuf,right:mutbuf,count:usize)
  zero:usize = const() {"value":0}
  child:readbuf = borrow.read_range(source,zero,count)
  answer:u64 = call(child,left,right) {"function":"disjoint_three_provider"}
  _ = loan.end(child)
  ret(answer)
end
'''
    return source


def expected(payload, ranges, *, mutable_first=False, nested=None):
    absolute = [(offset + (nested[0] if nested else 0), size) for offset, size in ranges]
    data = bytearray(payload)
    if mutable_first:
        for (offset, size), marker in zip(absolute, (167, 60)):
            data[offset:offset + size] = bytes([marker]) * size
        value = absolute[0][1] ^ (absolute[1][1] << 32)
    elif len(ranges) == 2:
        (left, nl), (right, nr) = absolute
        n = min(nl, nr)
        data[right:right + n] = payload[left:left + n]
        value = nl + 3 * nr
    else:
        (source, ns), (left, nl), (right, nr) = absolute
        first, last = (payload[source], payload[source + ns - 1]) if ns else (0, 0)
        data[left:left + nl] = bytes([167]) * nl
        data[right:right + nr] = bytes([60]) * nr
        value = ns ^ (nl << 16) ^ (nr << 32) ^ (first << 48) ^ (last << 56)
    return value, bytes(data)


def refusals():
    rows = {}
    for first in (False, True):
        for a, b in ((0, 0), (0, 7), (7, 0), (8, 7)):
            rows[f"overlap-{'mut' if first else 'read'}-{a}-{b}"] = caller("overlap", [(a, 8), (b, 8)], mutable_first=first)
    base = caller("pair", [(0, 8), (8, 8)])
    for name, old, new in (
        ("parent-with-both-live", b'  result:u64 = call(child0,child1)', b'  illegal:u8 = buffer.load(a0,at0)\n  result:u64 = call(child0,child1)'),
        ("parent-with-one-live", b'  _ = loan.end(child1)\n', b'  _ = loan.end(child1)\n  illegal:u8 = buffer.load(a0,at0)\n'),
        ("end-twice", b'  _ = loan.end(child1)\n', b'  _ = loan.end(child1)\n  _ = loan.end(child1)\n'),
        ("use-ended-sibling", b'  _ = loan.end(child1)\n', b'  _ = loan.end(child1)\n  illegal:usize = buffer.len(child1)\n'),
        ("unclosed-sibling", b'  _ = loan.end(child0)\n', b''),
        ("constant-cast-unproven", constant("at1", 8).encode(), constant("at1_raw", 8, "u64").encode() + b'  at1:usize = int.cast(at1_raw) {"mode":"wrap"}\n'),
        ("constant-arithmetic-unproven", constant("at1", 8).encode(), constant("part_a", 4).encode() + constant("part_b", 4).encode() + b'  at1:usize = int.add.wrap(part_a,part_b)\n'),
    ):
        assert base.count(old) == 1
        rows[name] = base.replace(old, new, 1)
    rows["static-overflow"] = caller("overflow", [(MAX - 3, 8), (0, 8)])
    rows["dynamic-sibling"] = module("dynamic_pair", ["mutbuf", "usize", "usize"], "u64", '''  zero:usize = const() {"value":0}
  first:readbuf = borrow.read_range(a0,zero,a2)
  second:mutbuf = borrow.mut_range(a0,a1,a2)
  result:u64 = call(first,second) {"function":"subview_copy_provider"}
  _ = loan.end(second)
  _ = loan.end(first)
  ret(result)
''', effects="read,write,trap", imports="import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n")
    rows["nested-parent-mismatch"] = module("nested_mismatch", ["mutbuf"], "u64", '''  zero:usize = const() {"value":0}
  eight:usize = const() {"value":8}
  sixteen:usize = const() {"value":16}
  outer:readbuf = borrow.read_range(a0,zero,sixteen)
  inner:readbuf = borrow.read_range(outer,zero,eight)
  sibling:mutbuf = borrow.mut_range(a0,sixteen,eight)
  answer:u64 = call(inner,sibling) {"function":"subview_copy_provider"}
  _ = loan.end(sibling)
  _ = loan.end(inner)
  _ = loan.end(outer)
  ret(answer)
''', effects="read,write,trap", imports="import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n")
    for name, raw in previous.refusals().items():
        if not name.startswith("same-root-") and not name.startswith("old-header-"):
            rows["inherited-" + name] = raw.replace(previous.PROFILE, PROFILE)
    _, _, cfg = previous.slice_caller("mut", cfg=True)
    rows["derived-loan-across-cfg"] = cfg.replace(previous.PROFILE, PROFILE)
    rows["returned-derived-loan"] = module("returns_view", ["mutbuf"], "u64", '''  zero:usize = const() {"value":0}
  count:usize = const() {"value":8}
  child:readbuf = call(a0,zero,count) {"function":"escaping"}
  size:usize = buffer.len(child)
  result:u64 = int.cast(size) {"mode":"wrap"}
  _ = loan.end(child)
  ret(result)
''', effects="trap") + b'''fn escaping(parent:mutbuf,at:usize,count:usize) -> (readbuf) effects(trap) entry(start) return_loans([0])
block start(parent:mutbuf,at:usize,count:usize)
  child:readbuf = borrow.read_range(parent,at,count)
  ret(child)
end
'''
    # A prior function fills the same SSA proof indices with literal ranges;
    # the later function uses unknown parameters at those identical indices.
    dynamic = rows["dynamic-sibling"]
    prefix = module("literal_first", ["mutbuf"], "u64", '''  first_at:usize = const() {"value":8}
  first_size:usize = const() {"value":8}
  zero:usize = const() {"value":0}
  first:readbuf = borrow.read_range(a0,zero,first_size)
  second:mutbuf = borrow.mut_range(a0,first_at,first_size)
  answer:u64 = call(first,second) {"function":"subview_copy_provider"}
  _ = loan.end(second)
  _ = loan.end(first)
  ret(answer)
''', effects="read,write,trap", imports="import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n")
    rows["two-functions-dynamic-reuse"] = prefix + dynamic[dynamic.index(b"fn dynamic_pair("):]
    return rows
