#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent resident stat cases retained across the bounded-strnchr migration."""
from __future__ import annotations
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_x86_vfs_path_stat_root as root_model
old = root_model.old
BASE, PAGE, MASK = old.BASE, old.PAGE_BYTES, old.MASK


def boundaries():
    for nr in (4, 6):
        for offset in (0, 1, *range(PAGE - 66, PAGE)):
            for length in range(67):
                name = b"/" * length + b"\0"
                yield old.fixture("capture-cartesian", f"{nr}-{offset}-{length}", nr=nr,
                    offset=offset, name=name, output=BASE + offset % (PAGE - 143))
            yield old.fixture("capture-cartesian", f"{nr}-{offset}-absent", nr=nr,
                offset=offset, name=b"/" * 68, output=BASE + offset % (PAGE - 143))


def cases():
    for case in old.cases():
        # Retain every byte of the prior owner's matrix. Its / and // behavior
        # predates root resolution, so root_model independently computes results.
        yield old.Case("retained/" + case.group, case.label, case.before)
    for case in root_model.fixtures():
        yield old.Case("root/" + case.group, case.label, case.before,
                       case.known_status, case.known_inode)
    yield from boundaries()


def protected_cases():
    for case in root_model.fixtures():
        if case.group in ("capture-edge", "path-pointer", "output-pointer", "overlap",
                          "graph-precedence", "namespace", "capture-before-namespace"):
            yield case
    for nr in (4, 6):
        for offset in (0, PAGE - 65, PAGE - 64, PAGE - 63, PAGE - 1):
            for length in (0, 1, 5, 62, 63, 64, 65):
                yield old.fixture("protected-scan", f"{nr}-{offset}-{length}", nr=nr,
                    offset=offset, name=b"/" * length + b"\0", output=BASE + 17)


def malformed_lengths():
    normal = (224, PAGE, 9024)
    for index, length in enumerate(normal):
        for bad in (0, 1, length - 1, length + 1, 1 << 32, (1 << 32) + length,
                    1 << 63, (1 << 63) + length, MASK):
            values = list(normal); values[index] = bad
            yield tuple(values)
    yield (0, 0, 0)
    yield (MASK, MASK, MASK)
    yield tuple((1 << 32) + length for length in normal)


def prediction(case):
    wanted = root_model.expected(*case.before)
    root_model.require_known(case, wanted)
    return wanted


def control_case(name):
    if name == "count-63":
        return old.fixture("control", name, offset=PAGE - 64, name=b"/" * 63 + b"\0")
    if name == "count-65":
        return old.fixture("control", name, offset=PAGE - 65, name=b"/" * 64 + b"\0")
    if name == "fault-as-long":
        return old.fixture("control", name, offset=PAGE - 63, name=b"/" * 63)
    if name == "long-as-fault":
        return old.fixture("control", name, offset=PAGE - 64, name=b"/" * 64)
    raise ValueError("Unknown control")
