#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the credential profile in two full BSP guests, including error cases."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_query_guest as guest
from build_disk_init_credential_queries import build, require

BASE = 0x600000
MASK = (1 << 64) - 1


def workload():
    cases = [
        (118, [1, 10, 4092], 0, 3),
        (120, [21, 23, 23], 0, 3),
        (118, [4093, 35, 42], -14, 0),
        (120, [51, -1, 61], -14, 1),
        (118, [71, 76, 4095], -14, 2),
        (120, [85, 91, 1 << 32], -14, 2),
        ((1 << 32) + 118, [105, 111, 119], 0, 3),
        ((1 << 63) + 120, [129, 132, 136], 0, 3),
    ]
    calls = [(nr, [BASE + x for x in pointers], result)
             for nr, pointers, result, _ in cases]
    calls += [(115, [size, MASK, MASK], value) for size, value in
              ((0, 0), (1, 0), (1 << 32, 0), (0x7fffffff, 0), (0x80000000, -22), (MASK, -22))]
    calls += [(nr, [0, 0, 0], result) for nr, result in
              ((39, 1), (186, 1), (102, 0), (104, 0), (107, 0), (108, 0), (110, 0))]
    page = bytearray(b"\xa5" * 4096)
    for _, offsets, _, stores in cases:
        for offset in offsets[:stores]:
            page[offset:offset + 4] = bytes(4)
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al", "rep stosb"]
    for index, (nr, args, result) in enumerate(calls):
        for reg, val in zip(["rax", "rdi", "rsi", "rdx"], [nr, *args], strict=True):
            code.append(f"movabs ${val:#x}, %{reg}")
        offset = 2048 + index * 8
        code.extend(["syscall", f"movq %rax, {BASE + offset:#x}"])
        struct.pack_into("<q", page, offset, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def check(snapshot, expected, count):
    state, task, page, requests = snapshot
    require(state[:6] == [0x3154494e494b4448, 1, 16, 0, count + 1, count], "runtime counts")
    require(task == [1, 42, 60, 0] and state[27:29] == [42, 60], "process exit")
    if expected != page:
        offset = next(i for i in range(4096) if expected[i] != page[i])
        raise ValueError(f"page byte {offset}: wanted {expected[offset]}, got {page[offset]}")
    return dict(returns=count, syscalls=count + 1, exit_status=42, user_bytes=len(page),
                page_sha256=guest.digest(page), qmp_requests=requests)


def campaign(args):
    output, wrapper = args.output.resolve(), args.qemu.resolve(strict=True)
    result = build(args.compiler, output)
    program, expected, count = workload()

    def execute(board):
        snapshot = guest.boot(output, board, wrapper, program)
        observed = check(snapshot, expected, count)
        require(snapshot == guest.observe(output, board, wrapper), "saved replay differs")
        return board, observed

    with ThreadPoolExecutor(max_workers=2) as pool:
        result["boards"] = dict(pool.map(execute, ("pc", "q35")))
    (output / "credential-guest.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    print(json.dumps(campaign(parser.parse_args()), sort_keys=True))
