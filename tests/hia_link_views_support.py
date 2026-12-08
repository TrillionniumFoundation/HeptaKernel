#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary borrowed-view sources and read-only/canary host transport."""
from __future__ import annotations
import ctypes as C
import mmap
from pathlib import Path
import struct

from hia_link_scalar_support import elf, sha
from test_hia_link_scalar import observe_generic

HEADER = "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"


def module(name, parameters, result, body, *, imports="", effects="", suffix=""):
    signature = ",".join(f"a{i}:{typ}" for i, typ in enumerate(parameters))
    return (HEADER + f"exports({name})\n" + imports +
            f"fn {name}({signature}) -> ({result}) effects({effects}) entry(start){suffix}\n"
            f"block start({signature})\n" + body + "end\n").encode()


def call_module(name, target, parameters, result="u64", *, effects="", reborrow=False, twice=False):
    arguments = ",".join(f"a{i}" for i in range(len(parameters)))
    before = ""
    after = ""
    call_arguments = arguments
    if reborrow:
        call_arguments = ",".join(f"child{i}" for i in range(len(parameters)))
        for i, typ in enumerate(parameters):
            assert typ in ("readbuf", "mutbuf")
            mode = "read" if typ == "readbuf" else "mut"
            before += f"  child{i}:{typ} = borrow.{mode}(a{i})\n"
            after += f"  _ = loan.end(child{i})\n"
    body = before + f'  result:{result} = call({call_arguments}) {{"function":"{target}"}}\n' + after
    if twice:
        body += f'  second:{result} = call({arguments}) {{"function":"{target}"}}\n  answer:{result} = int.add.wrap(result,second)\n  ret(answer)\n'
    else:
        body += "  ret(result)\n"
    return module(name, parameters, result, body, effects=effects,
                  imports=f"import {target}({','.join(parameters)}) -> ({result}) effects({effects})\n")


VIEWS = ["readbuf", "mutbuf", "mutbuf"]
WEIGHTS = (1, 3, 7, 11, 13, 17)


def weighted_lengths(name, parameters, *, mutate=False, effects=""):
    body = ""
    if mutate:
        assert parameters == VIEWS
        body += '''  n:usize = buffer.len(a0)
  m:usize = buffer.len(a1)
  lower:bool = compare.lt(n,m)
  take:usize = select(lower,n,m)
  _ = buffer.copy(a1,a0,take)
  marker:u8 = const() {"value":91}
  _ = buffer.fill(a2,marker)
'''
    for i, typ in enumerate(parameters):
        if typ in ("readbuf", "mutbuf"):
            body += f"  len{i}:usize = buffer.len(a{i})\n"
            body += f'  val{i}:u64 = int.cast(len{i}) {{"mode":"wrap"}}\n'
        else:
            body += f'  val{i}:u64 = int.cast(a{i}) {{"mode":"wrap"}}\n'
        body += f'  weight{i}:u64 = const() {{"value":{WEIGHTS[i]}}}\n'
        body += f"  term{i}:u64 = int.mul.wrap(val{i},weight{i})\n"
        if i:
            body += f"  sum{i}:u64 = int.add.wrap({'term0' if i == 1 else 'sum'+str(i-1)},term{i})\n"
    body += "  ret(" + ("term0" if len(parameters) == 1 else "sum" + str(len(parameters) - 1)) + ")\n"
    return module(name, parameters, "u64", body, effects=effects)


def register_shapes(remaining=6):
    """Every sequence of one-word scalars and two-word views filling six lanes."""
    if remaining == 0:
        return [()]
    result = [("u64",) + rest for rest in register_shapes(remaining - 1)]
    if remaining >= 2:
        result += [("readbuf",) + rest for rest in register_shapes(remaining - 2)]
    return result


def bundle(raws):
    offset = 16 + 16 * len(raws)
    result = bytearray(b"HIALVS01" + struct.pack("<Q", len(raws)))
    for raw in raws:
        result.extend(struct.pack("<QQ", offset, len(raw)))
        offset += len(raw)
    return bytes(result) + b"".join(raws)


class GuardedView:
    """Real accessible memory, bounded logical view, complete mapping observer."""
    def __init__(self, payload, *, readonly=False, salt=0xA5, guard_end=False):
        self.length = len(payload)
        size = ((len(payload) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
        self.guard_end = guard_end
        self.prefix = mmap.PAGESIZE if guard_end else 0
        total = size + (2 * mmap.PAGESIZE if guard_end else 0)
        self.offset = size - len(payload) if guard_end else 32
        self.mapping = mmap.mmap(-1, total, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping[:] = bytes([salt]) * total
        self.mapping[self.prefix + self.offset:self.prefix + self.offset + len(payload)] = payload
        self.base = C.addressof(C.c_ubyte.from_buffer(self.mapping))
        self.accessible_base = self.base + self.prefix
        self.accessible_size = size
        self.address = self.accessible_base + self.offset
        self.initial = self.mapping[self.prefix:self.prefix + size]
        self.readonly = readonly
        self.system = C.CDLL(None, use_errno=True)
        self.system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.system.mprotect.restype = C.c_int
        if guard_end:
            assert self.system.mprotect(self.base, mmap.PAGESIZE, 0) == 0
            assert self.system.mprotect(self.accessible_base + size, mmap.PAGESIZE, 0) == 0
        if readonly:
            assert self.system.mprotect(self.accessible_base, size, mmap.PROT_READ) == 0

    def check(self, expected):
        assert len(expected) == self.length
        whole = bytearray(self.initial)
        whole[self.offset:self.offset + self.length] = expected
        observed = self.mapping[self.prefix:self.prefix + self.accessible_size]
        assert observed == bytes(whole), (self.length, expected.hex(), observed[self.offset:self.offset + self.length].hex())
        return dict(logical_bytes=self.length, mapped_bytes=len(observed), readonly_mapping=self.readonly,
                    initial_complete_mapping_sha256=sha(self.initial), observed_complete_mapping_sha256=sha(observed),
                    expected_complete_mapping_sha256=sha(bytes(whole)), complete_mapping_matches=True,
                    payload_hex=observed[self.offset:self.offset + self.length].hex(), canaries_unchanged=True,
                    exact_logical_end_has_prot_none_page=self.guard_end)

    def close(self):
        if self.readonly or self.guard_end:
            assert self.system.mprotect(self.base, len(self.mapping), mmap.PROT_READ | mmap.PROT_WRITE) == 0
        self.mapping.close()


def parameter_ffi(parameters):
    result = []
    scalars = {"u64": C.c_uint64, "usize": C.c_uint64, "u32": C.c_uint32, "u8": C.c_uint8,
               "u16": C.c_uint16, "i64": C.c_int64, "isize": C.c_int64, "i32": C.c_int32,
               "i8": C.c_int8, "i16": C.c_int16, "bool": C.c_uint8}
    for typ in parameters:
        result.extend([C.c_void_p, C.c_uint64] if typ in ("readbuf", "mutbuf") else [scalars[typ]])
    return result


def linked(directory, objects, exported, parameters, result_type=C.c_uint64):
    directory.mkdir(parents=True, exist_ok=False)
    ffi = parameter_ffi(parameters)
    receipt = observe_generic(directory, objects, exported, ffi, result_type, [])
    shared = directory / (exported + ".so")
    library = C.CDLL(str(shared.resolve()))
    function = getattr(library, exported)
    function.argtypes = ffi
    function.restype = result_type
    return library, function, receipt


def observe_views(function, parameters, values, expected_result, *, expected_payloads=None, expect_match=True, guard_end=False):
    buffers = []
    arguments = []
    logical = []
    try:
        for i, (typ, value) in enumerate(zip(parameters, values)):
            if typ in ("readbuf", "mutbuf"):
                view = GuardedView(value, readonly=typ == "readbuf", salt=(0xA5 + i * 11) & 255, guard_end=guard_end)
                buffers.append((i, view))
                arguments.extend((view.address, view.length))
                logical.append(dict(type=typ, bytes=len(value), payload_hex=value.hex()))
            else:
                arguments.append(value)
                logical.append(dict(type=typ, value=value))
        actual = function(*arguments)
        assert (actual == expected_result) == expect_match, (expected_result, actual, expect_match)
        observations = []
        for i, view in buffers:
            expected = values[i] if expected_payloads is None else expected_payloads.get(i, values[i])
            observations.append(dict(parameter=i, **view.check(expected)))
        return dict(arguments=logical, expected=expected_result, actual=actual, expected_result_matched=actual == expected_result,
                    buffers=observations, real_typed_views=True)
    finally:
        for _, view in buffers:
            view.close()


def abi_records(path):
    data = elf(Path(path).read_bytes())["sections"][".hia.abi"]["data"]
    assert data[:8] == b"HIALVW01" and struct.unpack_from("<Q", data, 8)[0] == 1
    count = struct.unpack_from("<Q", data, 16)[0]
    assert struct.unpack_from("<Q", data, 24)[0] == 320
    result = []
    for i in range(count):
        at = 32 + 320 * i
        kind, length, arity, typ, effects = struct.unpack_from("<QQQQQ", data, at)
        params = struct.unpack_from("<" + "Q" * arity, data, at + 40)
        result.append(dict(kind=kind, name=data[at + 168:at + 168 + length].decode(), parameters=list(params),
                           result=typ, effects=effects, register_words=sum(2 if x in (6, 7) else 1 for x in params),
                           symbol=struct.unpack_from("<Q", data, at + 296)[0],
                           calls=struct.unpack_from("<Q", data, at + 304)[0],
                           contract=struct.unpack_from("<Q", data, at + 312)[0]))
    return result


def gate_call_guarded(function, raw, *, output_size=256, scratch_size=65536):
    """Native parser call with every logical view ending at an inaccessible page."""
    source = GuardedView(raw, readonly=True, guard_end=True)
    output = GuardedView(b"\xa5" * output_size, guard_end=True)
    scratch = GuardedView(b"\x5a" * scratch_size, guard_end=True)
    try:
        code = function(source.address, source.length, output.address, output.length,
                        scratch.address, scratch.length)
        observed_output = C.string_at(output.address, output_size)
        observed_scratch = C.string_at(scratch.address, scratch_size)
        memory = dict(input=source.check(raw), output=output.check(observed_output),
                      scratch=scratch.check(observed_scratch))
        return code, observed_output, observed_scratch, memory
    finally:
        source.close()
        output.close()
        scratch.close()
