#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add anonymous RAM files and per-inode sealing to the split HIA providers."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_file_ops_split as split
import build_disk_init_mknod as nodes
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change

FRAME_SHA = "67a2da87f2d81867aeeb29d84460d16e6e6faec6fc7aafdaa250efcd64df3e5f"
FILES_SHA = "dae2f207bd912bf70cb37201addeda86d3793e4e6c0f852f5cccc0dc31d0e8cf"
SOURCE = ROOT / "src/disk_init_memfd.inc.hepta"
OPEN = ROOT / "src/x86_vfs_open_syscalls.hepta"
IMPORT = b"import memfd_dispatch(mutbuf,mutbuf,u64) -> (u64) effects(read,write,trap)\n"


def open_helpers():
    source = OPEN.read_bytes()
    require(digest(source) == "fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635",
            "unexpected open syscall definitions")
    functions = {body.split(b"(", 1)[0]: b"fn " + body for body in source.split(b"fn ")[1:]}
    needed = {b"op_allocate", b"op_publish", b"op_directory_valid"}
    selected = set()
    while needed:
        name = needed.pop()
        selected.add(name)
        targets = re.findall(rb'\{"function":"(\w+)"\}', functions[name])
        needed.update(set(targets) - selected)
    return b"".join(body for name, body in functions.items() if name in selected)


def augment(frame, files):
    extra = SOURCE.read_bytes()
    a, b = extra.index(b"fn lock_route("), extra.index(b"fn memfd_dispatch(")
    require(0 < a < b, "memfd fragment order")
    route, select, ordinary = extra[:a], extra[a:b], extra[b:]
    at = frame.index(b"fn ")
    frame = frame[:at] + IMPORT + frame[at:]
    frame = change(frame, b"block lock_select(", route + b"block previous_lock_select(")
    frame = change(frame, b"fn lock_route(", select + b"fn previous_lock_route(")
    files = change(files, b"exports(dir_rename,", b"exports(memfd_dispatch,dir_rename,")
    # Reuse the same extent and mode initialization as named creation. An
    # anonymous file keeps its detached namespace row throughout its lifetime.
    start = files.index(b"fn create_commit(")
    body = files.index(b"  id:u64 =", start)
    stop = files.index(b"  row:usize = call(slot)", body)
    reset = files[start:stop].replace(b"fn create_commit(", b"fn create_reset(") + b"  ret(none)\nend\n"
    files = (files[:start] + reset + files[start:body] +
             b'  initialized:u64 = call(c,slot,mode) {"function":"create_reset"}\n' + files[stop:])
    files = change(files, b"  branch more check(sc,ss,sd) done(ss)\n",
                   b"  branch more check(sc,ss,sd) retire_memfd(sc,ss)\n"
                   b"block retire_memfd(mc:mutbuf,ms:u32)\n"
                   b'  released_count:u64 = call(mc) {"function":"memfd_retire"}\n'
                   b"  ret(ms)\n")
    return frame, files + ordinary + open_helpers()


def compose():
    return augment(*nodes.compose())


def build(compiler, disjoint, output):
    nodes.build(compiler, disjoint, output)
    objects = sorted((output / "native-objects").glob("*.o"))
    require(len(objects) == 103 and digest(objects[75].read_bytes()) == nodes.FRAME_SHA
            and digest(objects[102].read_bytes()) == nodes.FILES_SHA, "unexpected mknod providers")
    frame_path = output / "usercopy.hepta"
    files_path = output / "file-ops.hepta"
    frame, files = augment(frame_path.read_bytes(), files_path.read_bytes())
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    user = base.compile_bridge(compiler, frame)
    ordinary = base.compile_bridge(disjoint, files)
    require((frame, files) == compose() and digest(compiler.read_bytes()) == split.task.COMPILER
            and digest(disjoint.read_bytes()) == base.COMPILER, "memfd inputs changed")
    require(digest(user) == FRAME_SHA and digest(ordinary) == FILES_SHA, "memfd providers changed")
    frame_path.write_bytes(frame)
    files_path.write_bytes(files)
    objects[75].write_bytes(user)
    objects[102].write_bytes(ordinary)
    base.link(output, objects)
    return dict(profile="memfd", native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], objects[102], output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
