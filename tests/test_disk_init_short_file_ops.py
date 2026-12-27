#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test the HIA file providers against a verified compatibility build."""
import argparse
import importlib
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_short_file_ops as ops
from disk_init_boot_observe import digest, require, run
from virtio_blk_legacy_support import elf


def refuse(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("short file operation mutation accepted")


def exercise(base, compiler, directory, *, user_compiler=None):
    import test_disk_init_compat_matrix as matrix
    report = matrix.verify(base)
    image = base / "image"
    link = report["link"]
    require("short_file_ops" not in link, "test requires a file-ops predecessor")
    info = link["file_operations"]
    profile = info.get("profile", "mknod")
    rows = ops.inputs(image, info)
    native = directory / "native"
    native.mkdir()
    paths = sorted((image / "native").glob("*.o"))
    old = [*paths]
    for slot in (75, *(ops.START+i for i in range(len(rows)))):
        p = paths[slot]
        paths[slot] = native / p.name
        paths[slot].write_bytes(p.read_bytes())
    for kind, _, source, _ in rows:
        (directory / f"{kind}-ops.hepta").write_bytes(source)
    group = ops.providers(directory, paths, compiler, info)
    require(group == paths[ops.START:ops.START+len(rows)], "wrong short provider slots")
    if user_compiler is not None:
        import disk_init_short_user_views as user
        (directory / "task.hepta").write_bytes((image / "task.hepta").read_bytes())
        user.provider(directory, paths, user_compiler, info)
        group.append(paths[75])
    objects = []
    for name, expected in report["providers"].items():
        choices = [p for p in image.rglob(name) if p.name == name and digest(p) == expected]
        require(bool(choices), "missing predecessor provider")
        objects.append(next((p for p in group if p.name == name), choices[0]))
    require(all(p in objects for p in group), "incomplete file substitution")
    shared = directory / "providers.so"
    run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared, *objects)
    host = elf(shared.read_bytes())
    mutated, saved, changed = 0, 0, 0
    for path in group:
        slot = int(path.name.split("-", 1)[0])
        raw = path.read_bytes()
        prior = old[slot].read_bytes()
        check = user.proof if slot == 75 else ops.proof
        abi = ".hia.uabi" if slot == 75 else ".hia.abi"
        ops.short.bind(host, raw)
        comparison = dict(check(prior, raw))
        saved += comparison["text_before"] - comparison["text_after"]
        changed += comparison["instructions"]
        obj = ops.short.frames.elf(raw)
        for section in (".text", abi, ".rela.text"):
            if obj["sections"][section]["size"]:
                damaged = bytearray(raw)
                damaged[obj["sections"][section]["offset"]] ^= 1
                refuse(check, prior, bytes(damaged))
                mutated += 1
    require(saved > 0, "no savings")
    module = importlib.import_module("test_disk_init_" + profile)
    checks = module.host_checks(shared)
    require(checks["frames"] == matrix.FILE_COUNTS[profile][0], "file operation coverage changed")
    return dict(status="PASS", profile=profile, text_savings=saved, instructions=changed,
                objects=len(objects), replacements=len(group), mutations=mutated, frames=checks["frames"],
                full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--short-user-views-compiler", type=Path, help="also shorten the usercopy frame")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="short-file-ops-") as tmp:
        print(json.dumps(exercise(args.build.resolve(), args.compiler.resolve(), Path(tmp),
                                  user_compiler=args.short_user_views_compiler), sort_keys=True))
