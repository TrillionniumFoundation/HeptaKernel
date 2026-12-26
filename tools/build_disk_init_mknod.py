#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create regular files by name without allocating an open file description."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_file_ops_split as split
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change

FRAME_SHA = "815e2be06a800eed1679508e3f28da564d5aa0c64a0927a31a18f4bec90d2e25"
FILES_SHA = "1022ba783708c4c9cf22f48a5f341a0bc1f8844dafe284542c46186736379844"
SOURCE = ROOT / "src/disk_init_mknod.inc.hepta"


def augment(frame, files):
    extra = SOURCE.read_bytes()
    markers = [b"block node_select(", b"  nm_node:u64 =", b"block node_dispatch("]
    require(all(extra.count(m) == 1 for m in markers), "missing mknod fragments")
    a, b, c = [extra.index(m) for m in markers]
    require(0 < a < b < c, "mknod fragment order")
    route, select, mode, publish = extra[:a], extra[a:b], extra[b:c], extra[c:]
    frame = change(frame, b"  branch own claim() previous(r,u,c,n)\n", route)
    files = change(files, b" create_legacy(u,c,co_nr,raw,name,ptr,fd)",
                   b" node_select(u,c,co_nr,raw,name,ptr,fd)")
    files = change(files, b"block create_legacy(", select + b"block create_legacy(")
    files = change(files, b"  field:usize = select(plain,rsi,standard)\n", mode)
    # Slot and mode checks precede publication. Only the open family requires a free fd.
    files = change(files, b"  branch free open(cu,cc,cf,cm,slot) error(slot)\n",
                   b"  branch free node_dispatch(cu,cc,cf,cm,slot) error(slot)\n" + publish)
    return frame, files


def compose():
    return augment(*split.compose())


def compile_pair(compiler, disjoint):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    (frame, _), (files, _) = split.compile_pair(compiler, disjoint)
    user, ordinary = augment(frame, files)
    pair = ((user, base.compile_bridge(compiler, user)),
            (ordinary, base.compile_bridge(disjoint, ordinary)))
    require((user, ordinary) == compose() and digest(pair[0][1]) == FRAME_SHA
            and digest(pair[1][1]) == FILES_SHA, "mknod inputs or providers changed")
    return pair


def build(compiler, disjoint, output):
    (frame, user), (files, ordinary) = compile_pair(compiler, disjoint)
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    disjoint = disjoint.resolve(strict=True)
    require(digest(objects[75].read_bytes()) == split.task.PARENT and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "unexpected baseline providers")
    bridge = split.compat.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    (output / "usercopy.hepta").write_bytes(frame)
    (output / "file-ops.hepta").write_bytes(files)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects[75].write_bytes(user)
    objects.append(objects[75].with_name("102-file-ops.o"))
    objects[-1].write_bytes(ordinary)
    base.link(output, objects)
    return dict(profile="mknod", native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], objects[-1], output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
