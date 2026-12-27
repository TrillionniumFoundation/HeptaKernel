#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the one-page clone3 descriptor extension and its error order."""
import argparse
from collections import Counter
import ctypes
import errno
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_disk_init_clone3_args import (
    BASE, CHILD, CLEAR, COMPILER, HEADER, PAGE, PARENT, PREFIX, ROOT, STACKS,
    digest, model, vectors,
)

PROGRAM = 'c8ed1f73ec343b7472f453e349c43cfdd5168142353b1147df1718591a79320b'
OBJECT = '741d178a135efc840327774390ba630ec383c751c594cdcc5270de4acce3d59c'


def reference(raw, size, extent):
    if extent != 4096:
        return errno.EFAULT
    if size < 64:
        return errno.EINVAL
    if size > 4096:
        return errno.E2BIG
    if size > extent-64:
        return errno.EFAULT
    descriptor = raw[64:64+size]
    if any(descriptor[88:]):
        return errno.E2BIG
    if any(descriptor[64:88]):
        return errno.EINVAL
    return model(raw, 64, extent) or errno.EINVAL


def inputs():
    for fields, size, extent in vectors():
        raw = bytearray(4097)
        struct.pack_into('<11Q', raw, 64, *fields)
        yield raw, size, extent
    for stack in STACKS:
        raw = bytearray(4097)
        raw[:64] = bytes(range(64))
        flags = BASE | PARENT | CHILD | CLEAR
        struct.pack_into('<8Q', raw, 64, flags, 0, PAGE+28, PAGE, 0, stack, 2032, 0)
        for size in (*range(4098), 2**32, 2**64-1):
            yield raw, size, 4096
            if 64 <= size <= 4032:
                # The first undeclared byte must have no observable effect.
                raw[64+size] = 0xff
                yield raw, size, 4096
                raw[64+size] = 0
            if 65 <= size <= 4032:
                raw[63+size] = 1
                yield raw, size, 4096
                raw[63+size] = 0
        # Every possible nonzero byte in an extended record. An unsupported
        # flag in the prefix exercises precedence of unknown-tail errors.
        raw[64] ^= 1
        for i in range(128, 4096):
            raw[i] = 0x80
            yield raw, 4032, 4096
            raw[i] = 0


def check(compiler):
    if digest(compiler.read_bytes()) != COMPILER:
        raise ValueError('yieldcall compiler')
    src = ROOT/'src'
    program = (PREFIX.replace(b'clone3_arguments', b'clone3_extent')
               + (src/'disk_init_clone3_extent_v1.inc.hepta').read_bytes()
               + (src/'disk_init_clone3_args_v1.inc.hepta').read_bytes()
               + (src/'disk_init_futex_read_v1.inc.hepta').read_bytes())
    if digest(program) != PROGRAM:
        raise ValueError('clone3 program')
    with TemporaryDirectory(prefix='clone3-extent-') as tmp:
        work = Path(tmp)
        native = [subprocess.check_output([compiler], cwd=work, input=program, env={'PATH': ''})
                  for _ in range(2)]
        if native[0] != native[1] or digest(native[0]) != OBJECT:
            raise ValueError('clone3 native object')
        (work/'args.o').write_bytes(native[0])
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-x', 'c',
                        '-fsyntax-only', '-'], input=HEADER.encode(), cwd=work, check=True)
        subprocess.run(['cc', '-shared', '-Wl,-z,noexecstack', '-Wl,-z,defs',
                        'args.o', '-o', 'args.so'], cwd=work, check=True)
        decode = ctypes.CDLL(str(work/'args.so')).native_disk_init_yield_adapter
        decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
        decode.restype = ctypes.c_uint32
        errors = Counter()
        received = [0, 0]
        for raw, size, extent in inputs():
            expected = reference(raw, size, extent)
            page = ctypes.create_string_buffer(bytes(raw), len(raw))
            width = ctypes.c_uint64(size)
            guard = ctypes.c_uint64(0x8765432101234567)
            actual = decode(ctypes.byref(width), 8, page, extent, ctypes.byref(guard), 8)
            if actual != expected:
                raise ValueError((raw[64:152].hex(), size, extent, expected, actual))
            if page.raw != raw or width.value != size or guard.value != 0x8765432101234567:
                raise ValueError('argument read modified an input')
            if expected in (errno.EINVAL, errno.E2BIG, errno.EFAULT):
                errors[errno.errorcode[expected]] += 1
            else:
                received[expected >> 31] += 1
        return dict(compiler_sha256=COMPILER, object_sha256=OBJECT, program_sha256=PROGRAM,
                    trials=sum(received)+sum(errors.values()), accepted_by_stack=received,
                    errors=errors, guest_test=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.compiler.resolve()), sort_keys=True))
