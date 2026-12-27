#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create and inspect symbolic links in live RAM inode slots."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_ioctl_cloexec as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_symlink.inc.hepta"
PINS = ("2580b9e2aca2fb6e42e969b7ef02749208653709a446f3481a8de7a2e9fdf223",
        "b80d1ccf47312acf4f3e402dda92d0fe01d096ff60513708b9f180a08912be71",
        "662673951e60727481b24dc4337d37db84ec98e57f1eb9140bb243ce43bdca0c",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "05e79d49d92aebc90aa78d9c46efac4759b6b5acb4b6705271e55a7453f9ef27",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "961147f7dbfa4f38527458c8e570a51528cd1f6f217d5883dd3711ab1ba64053")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "7a1197d8a9680c7d06f489ac482c1a1c2bbd4a610279a9191ca10474dde4b39e",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "46660565ac94bcb53b02ded7ca9ab4898b02a2a291099e4ebd890a92a0b77691")


def permit_modes(source, mode, access, *, frame=False, accounting=False):
    """Recognize exactly S_IFLNK|0777 and preserve invalid-mode errors."""
    source = change(source, b"  valid:bool = bool.or(regular,stream)", mode)
    if not accounting:
        source = change(source, b"  rc:u64 = select(regular,result,mode)", access)
        source = change(source, b'  max:u64 = const() {"value":33791}\n'
                        b"  valid:bool = compare.le(mode,max)",
                        b'  max:u64 = const() {"value":41471}\n'
                        b"  valid:bool = compare.le(mode,max)")
    if frame:
        return change(source, b'  ceiling:u64 = const() {"value":33791}\n'
                      b"  lvalid:bool = compare.le(x,ceiling)",
                      b'  ceiling:u64 = const() {"value":41471}\n'
                      b"  lvalid:bool = compare.le(x,ceiling)")
    return change(source, b'  max:u64 = const() {"value":33791}\n'
                  b"  a:bool = compare.le(left,max)",
                  b'  max:u64 = const() {"value":41471}\n'
                  b"  a:bool = compare.le(left,max)")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 8 and all(parts), "symbolic link fragments")
    mode, access, claim, dispatch, dtype, target, output, impl = parts
    frame = permit_modes(frame, mode, access, frame=True)
    files = permit_modes(files, mode, access)
    attrs = permit_modes(attrs, mode, access, accounting=True)
    directories = change(directories, b"  selected:bool = bool.or(old_group,link)", claim)
    directories = change(directories,
                         b'  link_call:bool = call(n) {"function":"proc_link_call"}\n'
                         b"  branch link_call link_result(u,c,n) old_request(u,c,n,fd)", dispatch)
    directories = change(directories, b'  file_type:u8 = const() {"value":8}', dtype)
    directories = change(directories,
                         b"  result:u64 = select(exists,einval,slot)\n  ret(result)", target)
    directories = change(directories,
                         b'  written:u64 = call(wu,wc,wr,wo,wn) {"function":"proc_link_emit"}',
                         output)
    helpers = {
        b"create_candidate", b"create_reset", b"dir_clear", b"dir_create", b"dir_length",
        b"dir_start", b"eio_pin_valid", b"eio_writable", b"file_get", b"file_id",
        b"file_rename_ready", b"file_row_at", b"file_unlinked", b"file_word",
        b"hardlink_layout", b"io_inode_base", b"lc_count_refs", b"lc_fd_valid",
        b"lc_ofd_valid", b"lc_state_valid", b"mq_vacant", b"op_field", b"op_ofd_base",
        b"op_read_table_u64", b"op_state_at",
    }
    shared = [b"fn " + body for body in files.split(b"fn ")[1:]
              if body.split(b"(", 1)[0] in helpers]
    require(len(shared) == len(helpers), "namespace helper set")
    return frame, files, metadata, processes, attrs, events, directories + b"".join(shared) + impl


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed ioctl_cloexec parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "symlink", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
