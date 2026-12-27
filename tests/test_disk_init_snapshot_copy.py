#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check every HIA sector word and its transfer order, including failure edges."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_snapshot_copy as copy
from disk_init_boot_observe import require
import test_disk_init_snapshot_start as model

PAYLOAD = 6193664
DISK = 8388608
BAD = (-22) & model.MASK
TIMEOUT = (-110) & model.MASK


class Drive:
    def __init__(self, capacity=8192, pending=0, failure=None):
        self.capacity, self.pending, self.failure = capacity, pending, failure
        self.events = []
        self.reads = []
        self.sector = self.polls = 0

    def event(self, name, args):
        self.events.append((name, args))
        if name == "ctx_read":
            require(args == (80,), "wrong capacity offset")
            return self.capacity
        if name == "snapshot_submit":
            self.sector, self.polls = args[0], 0
        if self.failure and self.failure[:2] == (name, self.sector):
            return self.failure[2]
        if name in ("snapshot_begin", "snapshot_submit"):
            return 0
        if name == "snapshot_poll":
            self.polls += 1
            return int(self.polls > self.pending)
        if name == "x86.mmio.read32":
            self.reads.append(args[0])
            return word(self.sector, args[0] - PAYLOAD)
        require(name == "x86.mmio.write32", "unexpected reader call")
        return 0


def word(lba, offset):
    return ((lba * 65537) ^ (offset * 0x13579) ^ 0x3b5a97e1) & 0xffffffff


def check_words(events, lba, index):
    require(len(events) == 256, "wrong DMA word count")
    for i in range(128):
        off = i * 4
        require(events[2*i] == ("x86.mmio.read32", (PAYLOAD + off,)) and
                events[2*i+1] == ("x86.mmio.write32", (DISK + 512 * index + off, word(lba, off))),
                "wrong transfer address, data or order")


def check():
    original = model.parse(copy.direct.source(), (copy.READER,))
    current = model.parse(copy.source(), (copy.READER, copy.LOOP))
    cases = words = 0

    def run(first, count, budget, status, completed, *, disk=DISK, length=None, **opts):
        nonlocal cases, words
        a, b = Drive(**opts), Drive(**opts)
        args = (disk, count * 512 if length is None else length, first, count, budget)
        before = model.run(original, a, copy.READER, args)
        after = model.run(current, b, copy.READER, args)
        require(before == after == status and vars(a) == vars(b), "changed snapshot effects or result")
        require(len(b.reads) == completed * 128, "wrong completed sector count")
        positions = [i for i, event in enumerate(b.events) if event == ("x86.mmio.read32", (PAYLOAD,))]
        require(len(positions) == completed, "copy missing or repeated")
        for index, position in enumerate(positions):
            check_words(b.events[position:position + 256], first + index, index)
        cases += 1
        words += len(b.reads)

    for first in (0, 17, 8191):
        for count in (1, 2, 5, 16):
            for pending in (0, 1, 7):
                run(first, count, pending + 1, 0, count, capacity=first + count, pending=pending)
                run(first, count, 3, BAD, 0, capacity=first + count - 1, pending=pending)
            run(first, count, 4, TIMEOUT, 0, pending=4, capacity=first + count)
    for code in (0xffffffff, 1 << 32, model.MASK, (-5) & model.MASK):
        run(10, 3, 4, code, 0, failure=("snapshot_begin", 0, code))
        for at in range(3):
            for operation in ("snapshot_submit", "snapshot_poll"):
                run(10, 3, 4, code, at, failure=(operation, 10 + at, code))
    for start, count, budget in ((0, 0, 1), (0, 16385, 1), (0, 1, 0), (0, 1, 1000001), (model.MASK, 1, 1)):
        run(start, count, budget, BAD, 0)
    run(0, 1, 2, BAD, 0, length=511)
    run(0, 1, 2, BAD, 0, disk=DISK + 4)
    run(model.MASK - 1, 1, 1000000, 0, 1, capacity=model.MASK)
    for index in (0, 1, 7, 8, 255, 256, 8191, 8192, 16383):
        drive = Drive()
        drive.sector = index + 100
        require(model.run(current, drive, copy.LOOP, (index,)) == index + 1, "wrong sector progress")
        check_words(drive.events, drive.sector, index)
        cases += 1
        words += 128
    return cases, words


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True, help="build with direct snapshot operations")
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    cases, words = check()
    refusals = 0
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp)
        data, _ = copy.direct.verified(args.build, copy.direct.evidence())
        old = output / "snapshot-direct.o"
        old.write_bytes(data)
        copy.compile_owner(output, args.compiler, old)
        _, proof = copy.verified(output, copy.evidence())
        for name in copy.FILES:
            path = output / name
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            try:
                copy.verified(output, copy.evidence())
            except ValueError:
                refusals += 1
            else:
                raise ValueError("changed " + name + " accepted")
            path.write_bytes(data)
    print(json.dumps(dict(status="PASS", cases=cases, words=words, refusals=refusals, **proof), sort_keys=True))


if __name__ == "__main__":
    main()
