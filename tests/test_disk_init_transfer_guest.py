#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check transfers, descriptors, credentials and uname within a single CPL3 task."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
from build_disk_init_credential_queries import require
from build_disk_init_transfer_queries import build
from test_disk_init_credential_guest import check
from test_disk_init_uname import SNAPSHOT

BASE = 0x600000
HIGH = 0xa55abcde00000000


def workload():
    # Read alpha and beta from ext2, then use the bounded RAM descriptors.
    page = bytearray(b"\xa5" * 4096)
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al", "rep stosb"]
    for offset, value in [(0, int.from_bytes(b"alpha", "little")),
                          (16, int.from_bytes(b"beta", "little")), (32, 3), (48, 18), (64, 23)]:
        code.extend([f"movabs ${value:#x},%rax", f"movq %rax,{BASE + offset:#x}"])
        struct.pack_into("<Q", page, offset, value)
    calls = [
        (0, 2, BASE, 0),
        (1, 2, BASE + 16, 2),
        (7, 40, 1, 0, 0, 7),
        (5, HIGH | 40, HIGH | 1, HIGH, BASE + 32, 5),
        (5, HIGH | 326, HIGH, BASE + 48, HIGH | 1, BASE + 64, 5, HIGH),
        (6, 326, 0, 0, 1, 0, 6, 0),
        (13, 8, 0, 0, 1),
        (18, 8, 1, 0, 1),
        (40, 17, 1, BASE + 128, 40, 0),
        (-14, 40, 1, 0, BASE + 4092, 3),
        (-22, 326, 0, 0, 1, 0, 8, 1),
        (-14, 326, 0, 0, 1, BASE + 4095, 1, 0),
        (0, 118, BASE + 176, BASE + 180, BASE + 184),
        (-14, 120, BASE + 188, BASE + 192, BASE + 4094),
        (0, 115, 0, 0),
        (0, 63, BASE + 256),
        (13, 8, 0, 0, 1),
        (18, 8, 1, 0, 1),
        (40, 17, 1, BASE + 720, 40, 0),
        (0, 3, 0),
        (0, 3, 1),
        (-9, 40, 1, 0, 0, 7),
        (-9, 326, 0, 0, 1, 0, 7, 0),
    ]
    for index, (answer, *params) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), params):
            code.append(f"movabs ${value:#x},%{reg}")
        offset = 2048 + index * 8
        code.extend(["syscall", f"movq %rax,{BASE + offset:#x}"])
        struct.pack_into("<q", page, offset, answer)
    code.extend(["movl $60,%eax", "movl $42,%edi", "syscall", "ud2"])
    alpha, beta = b"Alpha\n" * 37, bytearray(b"Beta\n" * 41)
    beta[0:7] = alpha[0:7]
    beta[7:12] = alpha[3:8]
    beta[23:28] = alpha[18:23]
    beta[12:18] = alpha[7:13]
    for offset, position in [(32, 8), (48, 23), (64, 28)]:
        struct.pack_into("<Q", page, offset, position)
    page[128:168] = page[720:760] = beta[:40]
    page[176:196] = bytes(20)
    page[256:646] = SNAPSHOT
    return "\n".join(code) + "\n", page, len(calls)


def run_pair(output, wrapper):
    code, expected, count = workload()

    def execute(board):
        snapshot = guest.boot(output, board, wrapper, code)
        item = check(snapshot, expected, count)
        require(guest.observe(output, board, wrapper) == snapshot, "inconsistent saved observations")
        return board, item

    with ThreadPoolExecutor(max_workers=2) as pool:
        return dict(pool.map(execute, ("pc", "q35")))


def campaign(args):
    output = args.output.resolve()
    hashes = build(args.compiler, output)
    result = dict(sha256=hashes, boards=run_pair(output, args.qemu.resolve(strict=True)))
    (output / "transfer-guest.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    print(json.dumps(campaign(parser.parse_args()), sort_keys=True))
