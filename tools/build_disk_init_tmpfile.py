#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create anonymous, permission-checked temporary files through the open family."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_file_ops_split as split
import build_disk_init_memfd as memfd
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change

FRAME_SHA = "1cbf3b4fd327c407dd62825861e1346ab6aae5ec6801085ae1e29ea8cb280546"
FILES_SHA = "b166bd9eb058183a43b1be0e3aa18de1843be9747b9c82310f62743ec069fc52"
SOURCE = ROOT / "src/disk_init_tmpfile.inc.hepta"
PARENT = ("f0a6712c1119f33b15187bc52d3d1515420b6b99a19fbc776f955fb33e976d5c",
          "cdcb9cdb1d0f98960b25755a0ef5a7e74214c7233745315ba9bc55660d47ff4f")


def augment(frame, files):
    extra = SOURCE.read_bytes()
    markers = (b"  tmp_flag:u64 =", b"block tmp_select(", b"  tmp_mask:u64 =",
               b"  tmp_memfd:u64 =", b"  tf_fcntl:u64 =", b"fn tmp_open(")
    require(all(extra.count(m) == 1 for m in markers), "missing temporary file fragments")
    offsets = [0, *(extra.index(m) for m in markers), len(extra)]
    require(offsets == sorted(offsets), "unexpected temporary file fragment order")
    route, scope, choose, mark, flags, getfl, helper = (
        extra[a:b] for a, b in zip(offsets, offsets[1:]))
    frame = change(frame, b"  wanted:bool = compare.eq(selected,create)\n", route)
    files = change(files, b'  support:u64 = const() {"value":624579}',
                   b'  support:u64 = const() {"value":4818883}')
    files = change(files, b"  branch empty missing() directory(su,sc,sf,sn,sg,escaped,check_fd)\n",
                   scope)
    files = change(files, b"  branch safe length(ku,kc,kf,kn,kg,pos) error(begin)\n",
                   b"  branch safe tmp_select(ku,kc,kf,kn,kg,pos) error(begin)\n" + choose)
    # Both families use the same descriptor allocator. Propagate the requested
    # effective mode alongside the flags, keeping memfd at its fixed 0777.
    files = change(files, b'  result:u64 = call(ac,af) {"function":"memfd_create"}',
                   b'  default_mode:u64 = const() {"value":33279}\n'
                   b'  result:u64 = call(ac,af,default_mode) {"function":"memfd_create"}')
    begin = files.index(b"fn memfd_create(")
    end = files.index(b"\nend\n", begin)
    body = files[begin:end]
    for old, new in (
        (b"fn memfd_create(c:mutbuf,flags:u64)", b"fn memfd_create(c:mutbuf,flags:u64,mode:u64)"),
        (b"block start(c:mutbuf,flags:u64)", b"block start(c:mutbuf,flags:u64,mode:u64)"),
        (b"reserve(c,flags,a,b)", b"reserve(c,flags,a,b,mode)"),
        (b"ra:u64,rb:u64)", b"ra:u64,rb:u64,rm:u64)"),
        (b"admit(rc,rf,slot,plan)", b"admit(rc,rf,slot,plan,rm)"),
        (b"aslot:u64,ap:u64)", b"aslot:u64,ap:u64,am:u64)"),
        (b"publish(ac,af,aslot,ap,inode,index)", b"publish(ac,af,aslot,ap,inode,index,am)"),
        (b'px:usize)\n  mode:u64 = const() {"value":33279}', b"px:usize,pm:u64)"),
        (b"call(pc,ps,mode)", b"call(pc,ps,pm)"),
        (b'  stored:u32 = call(pc,px,seal) {"function":"uc_frame_write_word"}\n', mark),
        (b"  open_flags:u64 = select(close,with_clo,readwrite)\n", flags),
    ):
        body = change(body, old, new)
    files = files[:begin] + body + files[end:]
    files = change(files, b"  branch inspect response(raw,c,status) done(status)\n", getfl)
    files = change(files, b"  regular:bool = compare.eq(state,zero)\n",
                   b'  tmp_marker:u64 = const() {"value":4259840}\n'
                   b"  tmp_anon:bool = compare.eq(state,tmp_marker)\n"
                   b"  ordinary:bool = compare.eq(state,zero)\n"
                   b"  regular:bool = bool.or(ordinary,tmp_anon)\n")
    return frame, files + helper


def compose():
    pair = memfd.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed memfd parent")
    return augment(*pair)


def build(compiler, disjoint, output):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong split compilers")
    frame, files = compose()
    user = base.compile_bridge(compiler, frame)
    ordinary = base.compile_bridge(disjoint, files)
    require((frame, files) == compose() and digest(user) == FRAME_SHA
            and digest(ordinary) == FILES_SHA, "changed temporary file inputs or providers")
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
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
    return dict(profile="tmpfile", native_objects=len(objects),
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
