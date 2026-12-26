#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link one opt-in disk image with HIA boot, allocation, paging and syscall routes."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_boot_observe as boot
import build_disk_init_credential_queries as base
from build_disk_init_cpu_queries import compose_cpu
from build_disk_init_rlimit import compose_limits
from build_disk_init_transfer_queries import compose_transfer
from build_disk_init_uname import compose_uname


def compose():
    parent = base.BRIDGE.read_bytes()
    source = base.compose(parent, base.QUERY.read_bytes())
    return compose_transfer(compose_cpu(compose_limits(compose_uname(source))))


def build(output, kernel_compiler, disjoint, core, *, activation_compiler=None, task_compiler=None):
    output, disjoint = output.resolve(), disjoint.resolve(strict=True)
    base.require(base.digest(disjoint.read_bytes()) == base.COMPILER, "wrong disjoint compiler")
    output.mkdir(parents=True, exist_ok=False)
    parent = base.BRIDGE.read_bytes()
    original = base.compile_bridge(disjoint, parent)
    base.require(base.digest(original) ==
                 "aea4f2eee60a0702d8cbaa8edee00e0e6be9cb277c62718ecda91f79fda1267d",
                 "original provider mismatch")
    source = compose()
    (output / "bridge.hepta").write_bytes(source)
    bridge = output / "frame.o"
    bridge.write_bytes(base.compile_bridge(disjoint, source))
    bridge_sha = base.digest(bridge.read_bytes())
    image = output / "image"
    report = boot.build(image, kernel_compiler, bridge, bridge_sha,
                        memory_compiler=disjoint, core_compiler=core,
                        activation_compiler=activation_compiler, task_compiler=task_compiler)
    count = 104 + int(activation_compiler is not None)
    base.require(("device_activation" in report) == (activation_compiler is not None)
                 and ("task_controls" in report) == (task_compiler is not None)
                 and report["native_objects"] == count and report["replaced_frame_bridge"]
                 and report["frame_bridge_sha256"] == bridge_sha
                 and report["memory_paging"]["admitted_objects"] == 8, "profile mismatch")
    base.require(parent == base.BRIDGE.read_bytes() and compose() == source, "sources changed")
    # This host library uses the same complete object sequence as the guest.
    objects = [*sorted((image / "native").glob("*.o")), image / "boot-observe.o",
               image / "memory-paging.o"]
    if activation_compiler is not None:
        objects.insert(-1, image / "device-activate.o")
    base.require(len(objects) == count and objects[26].read_bytes() == bridge.read_bytes(),
                 "host and guest provider inventories differ")
    base.run("ld", "-shared", "-z", "noexecstack", "-z", "defs",
             "-o", output / "providers.so", *objects)
    result = dict(link=report, functions=source.count(b"\nfn "), source=base.digest(source),
                  host_sha256=base.digest((output / "providers.so").read_bytes()),
                  providers={p.name: base.digest(p.read_bytes()) for p in objects})
    (output / "integrated.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--activation-compiler", type=Path, help="also compose CR3, PIC, device startup")
    parser.add_argument("--task-compiler", type=Path, help="also rebuild task controls at slot 075")
    return parser


if __name__ == "__main__":
    args = arguments().parse_args()
    result = build(args.output, args.kernel_compiler, args.disjoint_compiler, args.core_compiler,
                   activation_compiler=args.activation_compiler, task_compiler=args.task_compiler)
    print(json.dumps(result["link"], sort_keys=True))
