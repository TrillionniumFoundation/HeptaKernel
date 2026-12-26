#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise both file transfers through the linked usercopy/VM/frame bridge."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_transfer_queries import build
from build_disk_init_credential_queries import require
import test_x86_vfs_sendfile as stream
import test_x86_vfs_copy_file_range as ranges
import test_disk_init_credential_queries as frames
import test_disk_init_uname as uname

STATE = 65600 + 4512
SAVED = frames.SAVED
REGISTERS = [14, 13, 8, 9, 10, 11, 7, 6, 5, 3, 2, 1, 0, 12, 4, 18]


def exercise(path, *, personality=False):
    fn = C.CDLL(str(path.resolve())).native_disk_init_usercopy_frame
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    counts = {}
    for nr, factory in ((40, stream.cases), (326, ranges.cases)):
        count = 0
        for case in factory():
            request, user, state = case.buffers()
            (rc, _, new_user, new_state), _ = case.expected()
            words = struct.unpack("<16Q", request)
            require(words[0] == nr, "case identity")
            for high in (0, 0xa55abcde00000000):
                frame = frames.registers(nr | high, words[3:6])
                frame[7], frame[6], frame[5] = words[6:9]
                context = bytearray(frames.CONTEXT)
                context[STATE:SAVED] = state
                expected = bytearray(context)
                expected[STATE:SAVED] = new_state
                struct.pack_into("<18Q", expected, SAVED,
                                 *(frame[i] for i in REGISTERS), 1, rc & frames.MASK)
                roots = [struct.pack("<20Q", *frame), bytes(user), bytes(context)]
                buffers = [C.create_string_buffer(frames.CANARY + root + frames.CANARY,
                                                  len(root) + 128) for root in roots]
                args = [v for buf, root in zip(buffers, roots, strict=True)
                        for v in (C.byref(buf, 64), len(root))]
                status = fn(*args)
                frame[14] = rc & frames.MASK
                require(status == 0, "unexpected bridge failure")
                for buf, wanted in zip(buffers, (struct.pack("<20Q", *frame),
                                                new_user, expected), strict=True):
                    require(buf.raw == frames.CANARY + wanted + frames.CANARY,
                            f"syscall {nr} case {count}, expected {rc}: {case}")
                count += 1
        counts[nr] = count
    require(counts == {40: 2302, 326: 2412}, "unexpected case count")
    return dict(transfer_calls=counts, retained=uname.host_checks(path, direct=personality))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    hashes = build(options.compiler, options.output)
    result = exercise(options.output / "providers.so")
    print(json.dumps({"sha256": hashes, "host": result}, sort_keys=True))
