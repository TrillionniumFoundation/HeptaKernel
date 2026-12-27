#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Open the live namespace root as a read-only directory."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pidfd_getfd as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_root_open.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "701fae3c70eb8374bd2574490d5a5179794c0ad8f76f6d62bdb4d9efdc5e2005",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "806715c44e95e45237736bbff365873349ed7b03950b55428a8947136de4fce5",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "886aba1132b081ed1dc3a21c5be169510696e0ee3f9adc8549b6324d2c026f94")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 11 and all(parts), "root descriptor fragments")
    (guard, dispatch, flags, scalar, position, marker, stat, number, branch, fields, vector) = parts
    metadata = change(metadata, b"fn seal_guard(r:mutbuf,u:mutbuf,c:mutbuf) -> (u64) "
                      b"effects(read,trap) entry(start)\nblock start(r:mutbuf,u:mutbuf,c:mutbuf)", guard)
    metadata = change(metadata, b'  mq_call:bool = call(n) {"function":"mq_name_nr"}\n'
                      b"  branch mq_call queue_action(u,c,n) pre_socket(u,c,n,cmd,ram,take)", dispatch)
    metadata = change(metadata, b"  result:u64 = select(thread,with_thread,old_result)", flags)
    metadata = change(metadata, b"  mq_found:bool = compare.le(mq_delta,mq_bound)", scalar)
    metadata = change(metadata, b"  branch position seek(c,at,cursor,value,third) "
                      b"access(u,c,n,inode,at,cursor,value,third)", position)
    events = change(events, b"  special:bool = bool.or(prior_special,pidfd)", marker)
    events = change(events, b"  branch s_socket apply() pass()", stat)
    events = change(events, b"  ino:u64 = int.add.wrap(first,side)", number)
    events = change(events, b"  branch mapped write(u,pos,ino) fault()\n"
                    b"block write(wu:mutbuf,wp:usize,wi:u64)", branch)
    events = change(events, b'  dev:u64 = const() {"value":10}\n'
                    b'  one:u64 = const() {"value":1}\n'
                    b'  mode:u64 = const() {"value":49663}', fields)
    events = change(events, b"  branch mq mq_bytes(q_w) old_io(q_u,q_c,q_n,q_d,q_i,q_t,q_a,q_r)\n",
                    vector)
    return frame, files, metadata, processes, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pidfd_getfd parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "root_open", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
