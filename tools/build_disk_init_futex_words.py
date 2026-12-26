#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Handle futex word operations on the single-task native user page."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_thread_addresses as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_futex_words.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "9f124db0b27a7c30a7abf0f4bddf7efd7b88a3754e838e0edf3ac0cb16250802")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "5b75a97aa72b8309fd31a22cb45b029a473267090a4e2fae120130da7661898c")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  word_request:bool =", b"fn futex_word_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "futex word fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_threads,thread_ops)\n", selector)
    attrs = change(attrs, b"""  thread_arg_at:usize = const() {"value":79160}
  thread_arg:u64 = call(dc,thread_arg_at) {"function":"uc_frame_read_frame"}
  thread_mask:u64 = const() {"value":4294967295}
  thread_cmd:u64 = bit.and(thread_arg,thread_mask)
  thread_request:bool = call(dn,thread_cmd) {"function":"thread_address_call"}
  branch thread_request addresses(du,dc,dn,thread_arg) cpu_test(du,dc,dn)
""", delegate)
    return frame, files, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed thread address parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "futex-words", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
