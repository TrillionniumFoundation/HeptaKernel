#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify specialized virtio calls against the complete prior HIA dispatcher."""
import argparse
from itertools import product
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require
import disk_init_snapshot_direct as direct
import test_disk_init_snapshot_start as model


class Device:
    def __init__(self, flags, saved, status, tag):
        self.flags, self.saved, self.status = flags, saved, status
        self.ctx = {0: tag}
        self.effects = []

    def event(self, name, args):
        self.effects.append((name, args))
        if name == "x86.rflags.read":
            return self.flags
        if name == "x86.io.in32":
            require(args == (3320,), "wrong PCI address port")
            return self.saved
        if name == "x86.io.out32":
            require(args == (3320, self.saved), "PCI address not restored")
        elif name == "ctx_read":
            return self.ctx[args[0]]
        elif name == "ctx_write":
            self.ctx[args[0]] = args[1]
        else:
            require(name in direct.OPERATIONS, "unexpected operation " + name)
            return self.status
        return 0


def compare():
    before = model.parse(direct.stages.source(), (direct.DRIVER,))
    after = model.parse(direct.source(), (*direct.STEPS, direct.RESTORE))
    magic = 3688501078796288598
    count = 0
    for idx, op in enumerate((0, 1, 3)):
        sectors = (0, 1, 8191, 8192, model.MASK) if op == 1 else (0,)
        for sector, flags, saved, status, tag in product(
                sectors, (0, 2, 0x200, 0x400, 0x600, 0x8000000000000000),
                (0, 0x80002010, 0xffffffff), (0, 1, 0xfffffffb, model.MASK - 4, model.MASK - 15),
                (0, magic, magic ^ 1)):
            a, b = (Device(flags, saved, status, tag) for _ in range(2))
            args = (op, 6225920, 256, 6160384, 36864, sector)
            prior = model.run(before, a, direct.DRIVER, args)
            observed = model.run(after, b, direct.STEPS[idx], (sector,) if op == 1 else ())
            require(prior == observed and vars(a) == vars(b), "changed direct dispatch effects")
            expected = [("x86.rflags.read", ())]
            if flags & 1536:
                require(observed == model.MASK - 15, "dispatch despite busy flags")
            else:
                expected.extend([("x86.io.in32", (3320,)),
                                 (direct.OPERATIONS[idx], (op, sector) if op == 1 else ()),
                                 ("x86.io.out32", (3320, saved)), ("ctx_read", (0,))])
                if tag == magic:
                    expected.extend([("ctx_write", (168, status)), ("ctx_write", (184, saved))])
                require(observed == status, "lost full-width return")
            require(b.effects == expected, "unexpected device operation sequence")
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True, help="build with staged snapshot")
    args = parser.parse_args()
    cases = compare()
    refused = 0
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp)
        source, _ = direct.stages.verified(args.build, direct.stages.evidence())
        predecessor = output / "snapshot-start.o"
        predecessor.write_bytes(source)
        direct.compile_owner(output, args.compiler, predecessor)
        evidence = direct.evidence()
        _, proof = direct.verified(output, evidence)
        for name in direct.FILES:
            path = output / name
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            try:
                direct.verified(output, evidence)
            except ValueError:
                refused += 1
            else:
                raise ValueError("accepted altered driver " + name)
            path.write_bytes(data)
        for key in evidence:
            try:
                direct.verified(output, {**evidence, key: "0" * 64})
            except ValueError:
                refused += 1
            else:
                raise ValueError("accepted altered driver evidence " + key)
        print(json.dumps(dict(status="PASS", cases=cases, refused=refused, **proof), sort_keys=True))


if __name__ == "__main__":
    main()
