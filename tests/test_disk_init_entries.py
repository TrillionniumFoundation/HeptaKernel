#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild each native entry compiler and export its actual runtime provider."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_native_sources as sources
import rebuild_disk_init_entries as entries
from rebuild_disk_init_base import isolated, require


def exercise(source, output, scratch, image=None):
    source = source.resolve(strict=True)
    output = output.resolve(strict=True)
    result = entries.inventory(source, output)
    require(json.loads((output / "entry-build.json").read_bytes()) == result, "entry build receipt differs")
    providers = {p.profile: p for p in sources.SLOTS.values() if p.profile in sources.ENTRY}
    require(providers.keys() == entries.LOCKS.keys(), "entry profiles differ")
    writer = sources.exports.compile_writer(scratch, source / "disjoint/compiler-rebuilt-2")
    objects = {}
    for name, info in entries.records().items():
        path = output / name
        initial = entries.producer(source) if name == "bridge" else scratch / "bridge"
        program = entries.program(path, info)
        compiler = isolated(scratch, program, initial, info["compiler_sha256"], name)
        require(compiler.read_bytes() == (path / "compiler-rebuilt-2").read_bytes(), "compiler mismatch")
        if name == "bridge":
            continue
        spec = providers[name]
        require(sources.COMPILERS[name] == info["compiler_sha256"], "compiler lock mismatch")
        data = sources.source(spec)
        raw = sources.run(compiler, input=data, cwd=scratch, env={"PATH": ""})
        require(sha256(raw).hexdigest() == spec.raw_sha256, "raw provider mismatch")
        obj = sources.exports.emit(writer, raw, spec.export, 0x65)
        sources.exports.verify_pair(raw, obj, spec.export)
        require(sha256(obj).hexdigest() == spec.object_sha256, "provider mismatch")
        if image:
            require((image / "native" / spec.filename).read_bytes() == obj, "image provider mismatch")
        objects[spec.filename] = len(obj)
    return dict(status="PASS", native_provider_bytes=objects, compared_image=image is not None,
                compiler_bytes=sum(result["compilers"][name]["bytes"] for name in entries.LOCKS))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--image", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(args.base, args.build, Path(tmp).resolve(), args.image), sort_keys=True))
