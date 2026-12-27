#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild pinned disk-init admission gates and replay actual prelink inputs."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_gate_link as gate
from disk_init_boot_observe import require
from hia_link_scalar_support import gate_call
import hia_view_prelink32 as large


def exercise(image, scope, compiler, disjoint):
    linker = gate.prepare(scope, disjoint)
    objects = set()
    checks = 0
    count = 0
    for path in sorted(image.rglob("gate.o")):
        original = path.parent
        target = scope / str(count)
        target.mkdir()
        capacity = 32 if gate.digest(path) == large.load_lock()["object_sha256"] else 24
        library, function, evidence = gate.load_profile(linker, target, compiler, capacity)
        raw = path.read_bytes()
        require(raw == (target / "gate.o").read_bytes(), "admission object changed")
        source = (original / "gate.hepta").read_bytes()
        library_bytes = (target / "gate.so").read_bytes()
        receipt = gate.verify_pair(source, raw, library_bytes)
        require(evidence["loaded_complete_text_sha256"] == receipt["text_sha256"], "loaded gate mismatch")
        bundle = (original / "bundle.bin").read_bytes()
        rc, output, workspace = (large.gate_call if capacity == 32 else gate_call)(function, bundle)
        require(rc == 0 and output == (original / "gate-output.bin").read_bytes()
                and workspace == (original / "gate-workspace.bin").read_bytes(), "gate replay changed")
        count += 1
        pin = receipt["object_sha256"]
        objects.add(pin)
        checks += len(workspace) + len(output)
    require(objects and objects <= gate.GATES.keys(), "no known admission gates")
    return dict(status="PASS", gates=count, gate_variants=len(objects), compared_bytes=checks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--disjoint-compiler", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(args.image, Path(tmp), args.core_compiler, args.disjoint_compiler), sort_keys=True))
