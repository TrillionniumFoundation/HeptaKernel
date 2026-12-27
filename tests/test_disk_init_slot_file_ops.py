#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test the selected split file providers with block-local private frames."""
import argparse
import importlib
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import digest, require, run
from virtio_blk_legacy_support import elf
import disk_init_slot_file_ops as local
import test_disk_init_compat_matrix as matrix


def exercise(build, short_compiler, compiler, output):
    report = matrix.verify(build)
    info = report["link"]["file_operations"]
    profile = info.get("profile", "mknod")
    image = build / "image"
    rows = local.files.inputs(image, info)
    native = output / "native"
    native.mkdir()
    objects = sorted((image / "native").glob("*.o"))
    for i, (kind, original, source, _) in enumerate(rows):
        (output / (kind + "-ops.hepta")).write_bytes(source)
        index = local.files.START+i
        objects[index] = native / original.name
        objects[index].write_bytes(original.read_bytes())
    (native / objects[75].name).write_bytes(objects[75].read_bytes())
    selected = local.files.providers(output, objects, short_compiler, info)
    local.compile_group(output, objects, short_compiler, compiler, info)
    changed = {p.name: p for p in selected}
    providers = []
    for name, pin in report["providers"].items():
        if name in changed:
            providers.append(changed.pop(name))
        else:
            choices = [p for p in image.rglob(name) if p.name == name and digest(p) == pin]
            require(choices, "missing provider")
            providers.append(choices[0])
    require(not changed, "missing file slot")
    shared = output / "providers.so"
    run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared, *providers)
    host = elf(shared.read_bytes())
    receipt = local.files.metadata(output, [host, host], info)
    rejected = 0
    for path in selected:
        for p in local.paths(output, path.name):
            old = p.read_bytes()
            try:
                data = bytearray(old)
                data[elf(old)["sections"][".hia.abi"]["offset"]] ^= 1
                p.write_bytes(data)
                local.files.metadata(output, [host, host], info)
            except ValueError:
                rejected += 1
            else:
                raise AssertionError("changed ABI accepted")
            finally:
                p.write_bytes(old)
    require(receipt == local.files.metadata(output, [host, host], info), "unstable slot evidence")
    checks = importlib.import_module("test_disk_init_" + profile).host_checks(shared)
    require(checks["frames"] == matrix.FILE_COUNTS[profile][0], "incomplete file operations")
    return dict(status="PASS", profile=profile, frames=checks["frames"], groups=len(rows), rejected=rejected,
                text_savings=receipt["text_savings"], objects=len(providers), full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--short-views-compiler", type=Path, required=True)
    parser.add_argument("--slot-views-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="file-slots-") as tmp:
        print(json.dumps(exercise(args.build.resolve(), args.short_views_compiler.resolve(),
                                  args.slot_views_compiler.resolve(), Path(tmp)), sort_keys=True))
