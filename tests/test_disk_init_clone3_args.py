#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the typed clone3 argument reader against Linux headers and a byte model."""
import argparse
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
COMPILER = 'c2a074099817e154ef2f708fe5c7bc76623edc7c4028e440f283fbe00e7cd3ab'
PROGRAM = '62819e071f944336821328773e44eb23dd12c8d396d56753825870d5e889b748'
OBJECT = 'e94fab0a041bbdc8908214f10c3b2cce6a0fceaebcdc68da0a90978162311cb4'
PREFIX = b"""hia-asm.v1 hepta.hia.program.yieldcall.v1 selfhost_elf
exports(native_disk_init_yield_adapter)
fn native_disk_init_yield_adapter(frame:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(read,trap) entry(start)
block start(frame:mutbuf,user:mutbuf,context:mutbuf)
  at:u64 = const() {"value":0}
  size:u64 = call(frame,at) {"function":"read_value"}
  packed:u64 = call(user,size) {"function":"clone3_arguments"}
  word:u32 = int.cast(packed) {"mode":"wrap"}
  ret(word)
end
"""
BASE = 0x50f00
PARENT, CHILD, CLEAR = 0x100000, 0x1000000, 0x200000
PAGE = 0x600000
STACKS = 0x40005800, 0x40004800
SIZES = 64, 80, 88
SLOTS = list(range(PAGE, PAGE+32, 4))
HEADER = r"""
#include <linux/sched.h>
#include <stddef.h>
_Static_assert(CLONE_ARGS_SIZE_VER0 == 64 && CLONE_ARGS_SIZE_VER1 == 80 &&
               CLONE_ARGS_SIZE_VER2 == 88, "native sizes");
_Static_assert((CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                CLONE_THREAD | CLONE_SYSVSEM) == 0x50f00, "thread flags");
_Static_assert(CLONE_PARENT_SETTID == 0x100000 && CLONE_CHILD_SETTID == 0x1000000 &&
               CLONE_CHILD_CLEARTID == 0x200000, "publication flags");
#define FIELD(member, word) _Static_assert(offsetof(struct clone_args, member) == 8 * word, #member)
FIELD(flags, 0); FIELD(pidfd, 1); FIELD(child_tid, 2); FIELD(parent_tid, 3);
FIELD(exit_signal, 4); FIELD(stack, 5); FIELD(stack_size, 6); FIELD(tls, 7);
FIELD(set_tid, 8); FIELD(set_tid_size, 9); FIELD(cgroup, 10);
"""


def model(raw, size, extent):
    if extent != 4096 or size not in SIZES:
        return 0
    fields = struct.unpack('<11Q', raw[64:64+size].ljust(88, b'\0'))
    flags, pidfd, child, parent, sig, stack, count, tls, *rest = fields
    if flags & ~(PARENT | CHILD | CLEAR) != BASE or any([pidfd, sig, tls, *rest]):
        return 0
    if stack not in STACKS or count != 2032:
        return 0
    if parent not in (SLOTS if flags & PARENT else [0]):
        return 0
    if child not in (SLOTS if flags & (CHILD | CLEAR) else [0]):
        return 0
    pi = SLOTS.index(parent) if parent else 0
    ci = SLOTS.index(child) if child else 0
    return flags + pi * 2**25 + ci * 2**28 + STACKS.index(stack) * 2**31


def vectors():
    for size, stack, mask, p, c in product(SIZES, STACKS, range(8), [0]+SLOTS, [0]+SLOTS):
        flags = BASE + sum(b for i, b in enumerate((PARENT, CHILD, CLEAR)) if mask & (1 << i))
        yield [flags, 0, c, p, 0, stack, 2032, 0, 0, 0, 0], size, 4096
    for size in SIZES:
        for stack in STACKS:
            fields = [BASE | PARENT | CHILD | CLEAR, 0, SLOTS[-1], PAGE, 0, stack, 2032, 0, 0, 0, 0]
            for bit in range(11*64):
                changed = fields.copy()
                changed[bit//64] ^= 1 << (bit % 64)
                yield changed, size, 4096
            for length in (*range(100), 4096, 4097, 2**64-1):
                yield fields, length, 4096
            for extent in (0, 63, 64, 127, 128, 143, 144, 151, 152, 4095, 4097):
                yield fields, size, extent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(compiler):
    if digest(compiler.read_bytes()) != COMPILER:
        raise ValueError('yieldcall compiler')
    src = ROOT/'src'
    program = (PREFIX + (src/'disk_init_clone3_args_v1.inc.hepta').read_bytes()
               + (src/'disk_init_futex_read_v1.inc.hepta').read_bytes())
    if digest(program) != PROGRAM:
        raise ValueError('clone3 program')
    with TemporaryDirectory(prefix='clone3-args-') as tmp:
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
        received, rejected = [0, 0], 0
        for fields, size, extent in vectors():
            raw = bytearray(b'\xa5'*4097)
            struct.pack_into('<11Q', raw, 64, *fields)
            expected = model(raw, size, extent)
            page = ctypes.create_string_buffer(bytes(raw), len(raw))
            width = ctypes.c_uint64(size)
            guard = ctypes.c_uint64(0x8765432101234567)
            actual = decode(ctypes.byref(width), 8, page, extent, ctypes.byref(guard), 8)
            if actual != expected:
                raise ValueError((fields, size, extent, expected, actual))
            if page.raw != raw or width.value != size or guard.value != 0x8765432101234567:
                raise ValueError('argument read modified an input')
            if expected:
                received[expected >> 31] += 1
            else:
                rejected += 1
        return dict(compiler_sha256=COMPILER, object_sha256=OBJECT, program_sha256=PROGRAM,
                    trials=sum(received)+rejected, accepted_by_stack=received,
                    unsupported=rejected, guest_test=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.compiler.resolve()), sort_keys=True))
