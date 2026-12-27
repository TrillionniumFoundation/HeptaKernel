#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise kernel-tlb slot allocation without issuing privileged host IO."""
import argparse
import ctypes
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import disk_init_slot_snapshot as m
from disk_init_boot_observe import require, run


def refused(function, *args, **kwargs):
    try:
        function(*args, **kwargs)
    except ValueError:
        return 1
    raise AssertionError("accepted mutated snapshot")


def test(build, compiler, output, prior=m.baseline):
    output = output.resolve()
    prior.verified(build, prior.evidence())
    for name in prior.FILES:
        shutil.copyfile(build / name, output / name)
    previous = output / (m.PINS[prior][0] + ".o")
    obj = m.compile_owner(output, compiler, previous, prior=prior)
    counted = 0
    # Only invalid public tuples may execute on the host. The accepted
    # tuple reaches PCI, DMA and the disk, and is exercised inside QEMU.
    original = (4194416, 512, 6225920, 256)
    for source in (previous, obj):
        so = source.with_suffix(".so")
        run("ld", "-shared", "-z", "noexecstack", "-o", so, source)
        entry = getattr(ctypes.CDLL(str(so)), m.baseline.reader.VIEWS)
        entry.argtypes = [ctypes.c_uint64] * 4
        entry.restype = ctypes.c_int64
        for mask in range(1, 16):
            for bit in range(64):
                args = tuple(x ^ ((mask >> i & 1) << bit) for i, x in enumerate(original))
                require(args != original and entry(*args) == -22, "invalid public input accepted")
                counted += 1
    errors = 0
    for other in m.PINS:
        if prior is not other:
            errors += refused(m.verified, output, m.evidence(other), prior)
            errors += refused(m.verified, output, m.evidence(prior), other)
    for field in m.evidence(prior):
        errors += refused(m.verified, output, dict(m.evidence(prior), **{field: None}), prior)
    for name in (*prior.FILES, *m.FILES):
        path = output / name
        valid = path.read_bytes()
        path.write_bytes(valid[:-1] + bytes([valid[-1] ^ 1]))
        errors += refused(m.verified, output, m.evidence(prior), prior)
        path.write_bytes(valid)
    m.verified(output, m.evidence(prior), prior)
    before = previous.with_suffix(".raw.o").read_bytes()
    after = (output / "slot-snapshot.raw.o").read_bytes()
    code = m.slots.short.frames.elf(after)["sections"][".text"]
    rows = m.slots.short.frames.decode(code["data"], 0, shutil.which("objdump"))
    for op, change in (("call", 1), ("jmp", 1), ("ret", 0)):
        at = next(pc for pc, row in rows.items() if row.operation == op)
        index = code["offset"] + at + change
        changed = after[:index] + bytes([after[index] ^ 1]) + after[index+1:]
        errors += refused(m.slots.compare, before, changed, abi=None)
    for op in (0x8b, 0x89):
        at = next(pc for pc, row in rows.items() if (word := m.slots.frame_access(row.raw))
                  and word[0] == op and -160 <= word[2] <= -32)
        index = code["offset"] + at + 3
        for shift in (1, 8, 16):
            changed = after[:index] + bytes([after[index] ^ shift]) + after[index+1:]
            errors += refused(m.slots.compare, before, changed, abi=None)
    return dict(status="PASS", invalid_host_calls=counted, rejected_mutations=errors,
                **json.loads((output / "slot-snapshot.json").read_bytes())["slots"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True, help="existing --snapshot-start image directory")
    parser.add_argument("--slot-tlb-compiler", type=Path, required=True)
    choices = {value[0]: module for module, value in m.PINS.items()}
    parser.add_argument("--prior", choices=tuple(choices), default="snapshot-start")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(test(args.build, args.slot_tlb_compiler, Path(temp), choices[args.prior]), sort_keys=True))
