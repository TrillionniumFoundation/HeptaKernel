#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the native disk-init providers from their HIA programs."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_native_sources as sources
from disk_init_boot_observe import require


def exercise(output, image, paths):
    report = json.loads((image / "report.json").read_bytes())
    linked = report["kernel_link"]
    writer = sources.exports.compile_writer(output, paths["disjoint"])
    bodies = sources.compile_all(output, writer, paths)
    native = output / "native"
    native.mkdir()
    for index, body in bodies.items():
        name = sources.SLOTS[index].filename
        require((image / "native" / name).read_bytes() == body, "provider bytes changed: " + name)
        (native / name).write_bytes(body)
    records = sources.metadata(output, set(paths), linked)
    if "native_sources" in report:
        sources.verify(image, report)
        recorded = report["native_sources"]
        if paths.keys() == recorded["compilers"].keys():
            require(recorded == records, "source reproduction differs")
    return dict(status="PASS", profiles=len(paths), rebuilt=records["rebuilt"], linked=records["linked"],
                named=sum(bool(sources.SLOTS[i].export) for i in bodies), object_bytes=sum(map(len, bodies.values())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--anon-compiler", type=Path)
    parser.add_argument("--resource-compiler", type=Path)
    parser.add_argument("--timer-compiler", type=Path)
    parser.add_argument("--native-entry-compilers", type=Path)
    args = parser.parse_args()
    paths = sources.compiler_inputs(args.kernel_compiler, args.disjoint_compiler, args.anon_compiler,
                                    args.resource_compiler, args.timer_compiler, entries=args.native_entry_compilers)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp), args.image, paths), sort_keys=True))
