#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep the real snapshot loop and import publication, substitute only device I/O."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run, digest
import disk_init_snapshot_import as snapshot
from virtio_blk_legacy_support import elf

FIXTURES = ROOT / "tests/fixtures"
STUB = FIXTURES / "disk_init_snapshot_import_driver.hepta"
HOST = FIXTURES / "disk_init_snapshot_import_host.c"
MASK = 2**64 - 1


def suite(compiler, output, *, views=False):
    _, objects, _ = inputs(output)
    obj, info = snapshot.compile_snapshot(output, compiler, objects, views=views)
    test_source = snapshot.source(views).split(b"fn snapshot_block_driver(", 1)[0] + STUB.read_bytes()
    raw = run(compiler.resolve(), input=test_source, cwd=output, env={"PATH": ""})
    host_obj = snapshot.alias(output, raw, "host-snapshot", snapshot.VIEWS if views else snapshot.SYMBOL)
    production = elf(obj.read_bytes())["sections"][".text"]["data"]
    test = elf(raw)["sections"][".text"]["data"]
    prefix = info["snapshot_offset"]
    require(test[:prefix] == production[:prefix], "recording driver changed the HIA caller")
    host = output / "host"
    run("cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
        "-Wl,-z,noexecstack", "-o", host, HOST, host_obj, "-DVIEWS=" + str(int(views)))
    cases = []
    for count in (0, 1, (1 << 32) - 1, MASK - 1, MASK):
        cases.append((count, 0, 0, 1, 8192, 0, 1))
        cases.append((count, 0, 0, 1, 8191, -22 & MASK, 0))
        for failure in (2, 1 << 32, 1 << 63, MASK):
            cases.extend(((count, failure, 0, 1, 8192, failure, 0),
                          (count, 0, failure, 1, 8192, failure, 0),
                          (count, 0, 0, failure, 8192, failure, 0)))
    cases.append((MASK, 0, 0, 0, 8192, -110 & MASK, 0))
    actual = run(host, input=b"".join(struct.pack("<7Q", *row) for row in cases))
    require(actual == b"".join(struct.pack("<Q", row[5]) for row in cases), "driver outcomes differ")
    invalid = 256 if views else 128
    return dict(status="PASS", object_sha256=digest(obj), invalid=invalid, complete=5,
                device_refusals=len(cases) - 5, total=invalid + len(cases), privileged_device_operations=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-compiler", type=Path, required=True)
    parser.add_argument("--snapshot-views", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.snapshot_compiler, Path(tmp), views=args.snapshot_views), sort_keys=True))
