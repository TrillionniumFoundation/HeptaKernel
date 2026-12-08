#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source fixtures and real guarded host transport for checked subviews."""
from __future__ import annotations

import ctypes as C
import mmap
import os
import signal
import struct

from hia_link_scalar_support import sha
from hia_link_views_support import module as view_module

PROFILE = b"hepta.hia.program.subviews.v1"
MAX = (1 << 64) - 1


def module(*args, **kwargs):
    return view_module(*args, **kwargs).replace(b"hepta.hia.program.link-views.v1", PROFILE)


def constant(name, value, typ="usize"):
    return f'  {name}:{typ} = const() {{"value":{value}}}\n'


def read_provider():
    return view_module("subview_read_provider", ["readbuf"], "u64", '''  n:usize = buffer.len(a0)
  zero:usize = const() {"value":0}
  empty:bool = compare.eq(n,zero)
  branch empty empty_case(n) content(a0,n)
block empty_case(empty_n:usize)
  empty_result:u64 = int.cast(empty_n) {"mode":"wrap"}
  ret(empty_result)
block content(content_view:readbuf,content_n:usize)
  first_at:usize = const() {"value":0}
  one:usize = const() {"value":1}
  last_at:usize = int.sub.wrap(content_n,one)
  first_byte:u8 = buffer.load(content_view,first_at)
  last_byte:u8 = buffer.load(content_view,last_at)
  first:u64 = int.cast(first_byte) {"mode":"wrap"}
  last:u64 = int.cast(last_byte) {"mode":"wrap"}
  length:u64 = int.cast(content_n) {"mode":"wrap"}
  first_shift:u64 = const() {"value":32}
  last_shift:u64 = const() {"value":40}
  first_bits:u64 = int.shl.checked(first,first_shift)
  last_bits:u64 = int.shl.checked(last,last_shift)
  bytes_bits:u64 = bit.or(first_bits,last_bits)
  result:u64 = bit.xor(length,bytes_bits)
  ret(result)
''', effects="read,trap")


def fill_provider():
    return view_module("subview_fill_provider", ["mutbuf"], "u64", '''  marker:u8 = const() {"value":167}
  _ = buffer.fill(a0,marker)
  n:usize = buffer.len(a0)
  result:u64 = int.cast(n) {"mode":"wrap"}
  ret(result)
''', effects="write")


def copy_provider():
    return view_module("subview_copy_provider", ["readbuf", "mutbuf"], "u64", '''  source_n:usize = buffer.len(a0)
  destination_n:usize = buffer.len(a1)
  less:bool = compare.lt(source_n,destination_n)
  count:usize = select(less,source_n,destination_n)
  _ = buffer.copy(a1,a0,count)
  source_value:u64 = int.cast(source_n) {"mode":"wrap"}
  destination_value:u64 = int.cast(destination_n) {"mode":"wrap"}
  weight:u64 = const() {"value":3}
  term:u64 = int.mul.wrap(destination_value,weight)
  result:u64 = int.add.wrap(source_value,term)
  ret(result)
''', effects="read,write,trap")


def slice_caller(mode="read", nested=False, cfg=False):
    typ = "readbuf" if mode == "read" else "mutbuf"
    provider = "subview_read_provider" if mode == "read" else "subview_fill_provider"
    effects = "read,trap" if mode == "read" else "write,trap"
    provider_effects = "read,trap" if mode == "read" else "write"
    name = "subview_" + mode + ("_nested" if nested else "_cfg" if cfg else "")
    params = [typ, "usize", "usize"] + (["usize", "usize"] if nested else [])
    body = f"  child:{typ} = borrow.{mode}_range(a0,a1,a2)\n"
    argument = "child"
    if nested:
        body += f"  inner:{typ} = borrow.{mode}_range(child,a3,a4)\n"
        argument = "inner"
    if cfg:
        body += f"  jump next(a0,child)\nblock next(next_parent:{typ},next_child:{typ})\n"
        argument = "next_child"
    body += f'  result:u64 = call({argument}) {{"function":"{provider}"}}\n'
    if nested:
        body += "  _ = loan.end(inner)\n"
    body += "  _ = loan.end(" + ("next_child" if cfg else "child") + ")\n  ret(result)\n"
    return name, params, module(name, params, "u64", body, effects=effects,
                               imports=f"import {provider}({typ}) -> (u64) effects({provider_effects})\n")


def copy_caller():
    return module("subview_copy", ["readbuf", "mutbuf", "usize", "usize"], "u64", '''  source:readbuf = borrow.read_range(a0,a2,a3)
  destination:mutbuf = borrow.mut_range(a1,a2,a3)
  result:u64 = call(source,destination) {"function":"subview_copy_provider"}
  _ = loan.end(destination)
  _ = loan.end(source)
  ret(result)
''', effects="read,write,trap",
                  imports="import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n")


def range_length():
    return module("subview_length", ["readbuf", "usize", "usize"], "u64", '''  child:readbuf = borrow.read_range(a0,a1,a2)
  n:usize = buffer.len(child)
  result:u64 = int.cast(n) {"mode":"wrap"}
  _ = loan.end(child)
  ret(result)
''', effects="trap")


def refusals():
    base = range_length()
    _, _, mut = slice_caller("mut")
    result = {
        "arity-zero": base.replace(b"borrow.read_range(a0,a1,a2)", b"borrow.read_range()"),
        "arity-one": base.replace(b"borrow.read_range(a0,a1,a2)", b"borrow.read_range(a0)"),
        "arity-two": base.replace(b"borrow.read_range(a0,a1,a2)", b"borrow.read_range(a0,a1)"),
        "arity-four": base.replace(b"borrow.read_range(a0,a1,a2)", b"borrow.read_range(a0,a1,a2,a2)"),
        "offset-u64": base.replace(b"a1:usize", b"a1:u64"),
        "size-u64": base.replace(b"a2:usize", b"a2:u64"),
        "scalar-source": base.replace(b"a0:readbuf", b"a0:usize"),
        "read-result-mut": base.replace(b"child:readbuf", b"child:mutbuf"),
        "read-result-scalar": base.replace(b"child:readbuf", b"child:usize"),
        "mut-result-read": mut.replace(b"child:mutbuf", b"child:readbuf"),
        "readonly-to-mut": mut.replace(b"a0:mutbuf", b"a0:readbuf"),
        "missing-trap": base.replace(b"effects(trap)", b"effects()"),
        "ended-child": base.replace(b"  n:usize = buffer.len(child)\n", b"  _ = loan.end(child)\n  n:usize = buffer.len(child)\n"),
        "unclosed-child": base.replace(b"  _ = loan.end(child)\n", b""),
        "parent-access": mut.replace(b"call(child)", b"call(a0)"),
        "child-use-after-end": mut.replace(b"  result:u64 = call(child)", b"  _ = loan.end(child)\n  result:u64 = call(child)"),
    }
    for header in (b"hepta.hia.program.link-views.v1", b"hepta.hia.program.link-scalar.v1", b"hepta.hia.program.v8"):
        result["old-header-" + header.decode().split(".")[-2]] = base.replace(PROFILE, header)
    prefix = constant("zero", 0) + constant("eight", 8)
    for mode in ("read", "mut"):
        typ = "readbuf" if mode == "read" else "mutbuf"
        for offset in ("zero", "eight"):
            result[f"same-root-{mode}-mut-{offset}"] = module("alias", ["mutbuf"], "u64", prefix +
                f"  first:{typ} = borrow.{mode}_range(a0,zero,eight)\n"
                f"  second:mutbuf = borrow.mut_range(a0,{offset},eight)\n"
                '  answer:u64 = call(first,second) {"function":"pair"}\n'
                "  _ = loan.end(second)\n  _ = loan.end(first)\n  ret(answer)\n", effects="trap",
                imports=f"import pair({typ},mutbuf) -> (u64) effects()\n")
    result["duplicate-mut-argument"] = module("duplicate", ["mutbuf"], "u64", prefix +
        "  child:mutbuf = borrow.mut_range(a0,zero,eight)\n"
        '  answer:u64 = call(child,child) {"function":"pair"}\n'
        "  _ = loan.end(child)\n  ret(answer)\n", effects="trap",
        imports="import pair(mutbuf,mutbuf) -> (u64) effects()\n")
    _, _, cfg = slice_caller("mut", cfg=True)
    result["cfg-parent-dropped"] = cfg.replace(b"jump next(a0,child)", b"jump next(child)").replace(
        b"block next(next_parent:mutbuf,next_child:mutbuf)", b"block next(next_child:mutbuf)")
    result["cfg-root-join-mismatch"] = module("join_roots", ["mutbuf", "mutbuf", "bool"], "u64", '''  branch a2 left(a0,a1) right(a0,a1)
block left(left_a:mutbuf,left_b:mutbuf)
  left_zero:usize = const() {"value":0}
  left_size:usize = const() {"value":8}
  left_child:mutbuf = borrow.mut_range(left_a,left_zero,left_size)
  jump joined(left_a,left_b,left_child)
block right(right_a:mutbuf,right_b:mutbuf)
  right_zero:usize = const() {"value":0}
  right_size:usize = const() {"value":8}
  right_child:mutbuf = borrow.mut_range(right_b,right_zero,right_size)
  jump joined(right_a,right_b,right_child)
block joined(join_a:mutbuf,join_b:mutbuf,join_child:mutbuf)
  result:u64 = const() {"value":0}
  _ = loan.end(join_child)
  ret(result)
''', effects="trap")
    return result


def read_expected(payload):
    return len(payload) ^ ((payload[0] << 32) | (payload[-1] << 40)) if payload else 0


class ExactGuardedView:
    """Logical start or end touches PROT_NONE; every accessible byte is checked."""
    def __init__(self, payload, *, readonly=False, side="end", salt=0x5A):
        self.length = len(payload)
        self.size = max(mmap.PAGESIZE, (self.length + mmap.PAGESIZE - 1) // mmap.PAGESIZE * mmap.PAGESIZE)
        self.mapping = mmap.mmap(-1, self.size + 2 * mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.base = C.addressof(C.c_ubyte.from_buffer(self.mapping))
        self.accessible = self.base + mmap.PAGESIZE
        self.offset = 0 if side == "start" else self.size - self.length
        self.address = self.accessible + self.offset
        self.side, self.readonly = side, readonly
        self.system = C.CDLL(None, use_errno=True)
        self.system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.system.mprotect.restype = C.c_int
        self.mapping[mmap.PAGESIZE:mmap.PAGESIZE+self.size] = bytes([salt]) * self.size
        self.mapping[mmap.PAGESIZE+self.offset:mmap.PAGESIZE+self.offset+self.length] = payload
        self.initial = self.observed()
        assert self.system.mprotect(self.base, mmap.PAGESIZE, 0) == 0
        assert self.system.mprotect(self.accessible+self.size, mmap.PAGESIZE, 0) == 0
        if readonly:
            assert self.system.mprotect(self.accessible, self.size, mmap.PROT_READ) == 0

    def observed(self):
        return self.mapping[mmap.PAGESIZE:mmap.PAGESIZE+self.size]

    def check(self, payload):
        expected = bytearray(self.initial)
        expected[self.offset:self.offset+self.length] = payload
        actual = self.observed()
        assert actual == expected, (self.side, self.length, [i for i,(a,b) in enumerate(zip(actual,expected)) if a != b][:24])
        return dict(length=self.length, complete_accessible_bytes=self.size, exact_guard_side=self.side,
                    readonly=self.readonly, initial_sha256=sha(self.initial), expected_sha256=sha(bytes(expected)),
                    actual_sha256=sha(actual), all_bytes_and_canaries_match=True)

    def close(self):
        assert self.system.mprotect(self.base, len(self.mapping), mmap.PROT_READ | mmap.PROT_WRITE) == 0
        self.mapping.close()


def isolated_call(function, arguments):
    """A bad native candidate cannot kill the reporting parent process."""
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        signal.alarm(5)
        try:
            value = function(*arguments)
            os.write(write_fd, struct.pack("<Q", value))
            os._exit(0)
        except BaseException:
            os._exit(120)
    os.close(write_fd)
    _, status = os.waitpid(pid, 0)
    raw = os.read(read_fd, 64)
    os.close(read_fd)
    if os.WIFSIGNALED(status):
        assert not raw
        return dict(signal=os.WTERMSIG(status), exit=None, value=None)
    code = os.WEXITSTATUS(status)
    assert code == 0 and len(raw) == 8, (status, raw)
    return dict(signal=None, exit=code, value=struct.unpack("<Q", raw)[0])
