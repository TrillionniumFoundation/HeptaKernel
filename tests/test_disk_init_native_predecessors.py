#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild runtime102 from HIA, then compare with the original release archive."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_boot_observe as boot
import disk_init_native_predecessors as original
import disk_init_native_sources as sources
from disk_init_boot_observe import require


def inventory(archive):
    report = json.loads(archive.extractfile("candidate-build/report.json").read())
    rows = report["executable"]["executable_binding"]["images"][0]["native"]
    names = sorted(p for p in archive.getnames() if p.startswith("native-objects/") and p.endswith(".o"))
    pins = report["sealed_inputs"]["object_sha256"]
    require(report["status"] == "BUILT" and len(names) == 102, "wrong reference archive")
    providers = []
    for i, (name, row, pin) in enumerate(zip(names, rows, pins, strict=True)):
        require(name.startswith(f"native-objects/{i:03d}-") and row["object_sha256"] == pin, "provider order")
        providers.append(dict(filename=Path(name).name, object_sha256=pin, exports=row["exports"]))
    direct = report["physical_transport"]["all_actual_direct_calls"]
    return dict(archive_sha256=boot.ARCHIVE_SHA, providers=providers,
                direct_calls={name: row["target"] for name, row in direct.items()},
                resident_roots=report["physical_binding"]["resident_roots"],
                script_sha256=sha256(archive.extractfile("candidate-build/runtime.ld").read()).hexdigest())


def exercise(output, paths, user_views, vm_views, image):
    writer = sources.exports.compile_writer(output, paths["disjoint"])
    unchanged = sources.compile_all(output, writer, paths)
    base, objects, script = original.materialize(output, unchanged, paths, user_views, vm_views)
    result = original.metadata(output)
    reference = boot.ARCHIVE.read_bytes()
    require(sha256(reference).hexdigest() == boot.ARCHIVE_SHA, "reference archive changed")
    with tarfile.open(fileobj=BytesIO(reference), mode="r:gz") as archive:
        info = inventory(archive)
        require(info == original.read_inventory() and base == original.baseline(info), "runtime102 ABI inventory")
        require(script.read_bytes() == archive.extractfile("candidate-build/runtime.ld").read(), "link script")
        for path in objects:
            require(path.read_bytes() == archive.extractfile("native-objects/" + path.name).read(),
                    "different runtime102 provider: " + path.name)
    if image:
        report = json.loads((image / "report.json").read_bytes())
        sources.verify(image, report)
        original.verify(image, report)
        require(report["native_predecessors"] == result and
                report["native_sources"] == sources.metadata(output, set(paths), report["kernel_link"]),
                "runtime102 replay differs")
    return dict(status="PASS", providers=len(objects), unchanged=len(unchanged), predecessors=result["rebuilt"],
                object_bytes=result["object_bytes"], manifest_bytes=original.INVENTORY.stat().st_size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path)
    for flag in ("kernel-compiler", "disjoint-compiler", "anon-compiler", "resource-compiler", "timer-compiler",
                 "native-entry-compilers", "short-user-views-compiler", "short-vm-views-compiler"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    paths = sources.compiler_inputs(args.kernel_compiler, args.disjoint_compiler, args.anon_compiler,
                                    args.resource_compiler, args.timer_compiler, entries=args.native_entry_compilers)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp), paths, args.short_user_views_compiler,
                                  args.short_vm_views_compiler, args.image), sort_keys=True))
