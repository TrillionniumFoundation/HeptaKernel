#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guard page publication, exact terminal calls and success-only alias retirement."""
import argparse
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
import disk_init_pages_loader as pages
import disk_init_loader_context as loader
import test_disk_init_loader_alias_retire_start as reference
from virtio_blk_legacy_support import elf

HOST = ROOT / "tests/fixtures/disk_init_pages_loader_host.c"
MASK = 2**64 - 1


def negative_controls(compiler, output, raw):
    source = pages.SOURCE.read_bytes()
    name = pages.VIEWS.encode()
    declaration = b"import " + name + b"(mutbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)"
    require(source.count(declaration) == 1, "missing Load-call terminal")
    changes = [
        source.replace(name, b"native_disk_init_loader_other"),
        source.replace(name, b"native_disk_init_anon_init"),
        source.replace(declaration, declaration.replace(b"privilege,", b"")),
        source.replace(declaration, declaration.replace(b"write,", b"")),
        source.replace(declaration, declaration.replace(b"mutbuf,mutbuf", b"readbuf,mutbuf")),
        source.replace(declaration, declaration.replace(b"(u64)", b"(u32)")),
        source.replace(b".loadcall.v1", b".bootcall.v1"),
        source.replace(b".loadcall.v1", b".disjoint.v1"),
    ]
    for data in changes:
        result = subprocess.run([compiler.resolve()], cwd=output, env={"PATH": ""}, input=data,
                                capture_output=True, timeout=60)
        require(data != source and result.returncode > 0 and not result.stdout, "forbidden compiler input accepted")
    metadata = pages.contract.metadata()
    require(raw.count(metadata) == 1, "ambiguous metadata")
    start = raw.index(metadata)
    for byte in range(len(metadata)):
        changed = bytearray(raw)
        changed[start + byte] ^= 1
        try:
            pages.contract.inspect_object(bytes(changed))
        except ValueError:
            continue
        raise ValueError("altered metadata accepted")
    return len(changes), len(metadata)


def suite(compiler, kernel, output):
    _, objects, _ = inputs(output)
    terminal, info = loader.compile_loader(output, kernel, objects, views=True)
    obj, record = pages.compile_owner(output, compiler, objects, terminal)
    refused, corrupted = negative_controls(compiler, output, obj.read_bytes())
    production = loader.source(True)
    prefix = production.split(b"fn las_provider(", 1)[0]
    helpers = b"fn las_retire_load64(" + production.split(b"fn las_retire_load64(", 1)[1]
    test = prefix + reference.OBSERVED.encode() + helpers
    require(not any(op in test for op in (b"x86.cr", b"x86.msr", b"x86.rflags")), "privileged host source")
    raw = run(kernel.resolve(), input=test, cwd=output, env={"PATH": ""})
    host_terminal = loader.alias(output, raw, "views-host", loader.VIEWS)
    end = info["retire_offset"]
    # The view entry calls a shared load64 helper beyond the substituted
    # terminal. Only the displacement to that helper may change.
    real = elf(terminal.read_bytes())["sections"][".text"]["data"][:end]
    observed = elf(raw)["sections"][".text"]["data"][:end]
    require(real[463] == observed[463] == 0xe8 and real[:464] == observed[:464] and
            real[468:] == observed[468:], "recording provider changed the view entry")
    host = output / "host"
    run("cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
        "-Wl,-z,noexecstack", "-o", host, HOST, obj, host_terminal)
    statuses = (0, 6, 10, 1 << 32, 1 << 63, MASK)
    cases = list(product((0, 1, 2**32 - 1, MASK - 1, MASK), statuses, statuses, (0, 8, 4096 - 80)))
    result = run(host, input=b"".join(struct.pack("<4Q", *row) for row in cases))
    require(result == b"".join(struct.pack("<Q", row[1] or row[2]) for row in cases),
            "page or loader statuses differ")
    return dict(status="PASS", object_sha256=record["object_sha256"], compiler_rejections=refused,
                metadata_rejections=corrupted, malformed=458, total=len(cases) + 458,
                published=sum(row[1] == 0 for row in cases),
                copied=sum(row[1] == row[2] == 0 for row in cases))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pages-compiler", type=Path, required=True)
    parser.add_argument("--loader-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.pages_compiler, args.loader_compiler, Path(tmp)), sort_keys=True))
