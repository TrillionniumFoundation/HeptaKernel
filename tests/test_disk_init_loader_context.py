#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real transfer and admission caller with a recording retirement terminal."""
import argparse
from itertools import product
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
import disk_init_loader_context as loader
import test_disk_init_loader_alias_retire_start as reference
from virtio_blk_legacy_support import elf

HOST = ROOT / "tests/fixtures/disk_init_loader_context_host.c"
MASK = 2**64 - 1


def suite(compiler, output):
    _, objects, _ = inputs(output)
    obj, info = loader.compile_loader(output, compiler, objects)
    production = loader.source()
    prefix = production.split(b"fn las_provider(", 1)[0]
    helpers = b"fn las_retire_load64(" + production.split(b"fn las_retire_load64(", 1)[1]
    test = prefix + reference.OBSERVED.encode() + helpers
    require(not any(op in test for op in (b"x86.cr", b"x86.msr", b"x86.rflags")), "privileged host source")
    raw = run(compiler.resolve(), input=test, cwd=output, env={"PATH": ""})
    host_obj = loader.alias(output, raw, "loader-host", loader.SYMBOL)
    real_code = elf(obj.read_bytes())["sections"][".text"]["data"]
    test_code = elf(raw)["sections"][".text"]["data"]
    start = info["retire_offset"]
    require(real_code[:start] == test_code[:start], "recording provider changed the transfer caller")
    host = output / "host"
    run("cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
        "-Wl,-z,noexecstack", "-o", host, HOST, host_obj)
    cases = list(product((0, 1, 2**32 - 1, MASK - 1, MASK), (0, 6, 9, 10, 16, 17, 1 << 32, 1 << 63, MASK),
                         (0, 8, 4096 - 80)))
    observed = run(host, input=b"".join(struct.pack("<3Q", *row) for row in cases))
    require(observed == b"".join(struct.pack("<Q", row[1]) for row in cases), "retirement statuses differ")
    return dict(status="PASS", object_sha256=info["object_sha256"], invalid=74,
                copies=sum(row[1] == 0 for row in cases), refused=sum(row[1] != 0 for row in cases),
                total=len(cases) + 74, retained_bytes=info["retire_bytes"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loader-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.loader_compiler, Path(tmp)), sort_keys=True))
