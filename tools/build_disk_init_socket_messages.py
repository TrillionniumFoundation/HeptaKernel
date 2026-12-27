#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exchange anonymous stream bytes with sendto and recvfrom."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_shutdown as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_messages.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "ab20235fd90b2db0c9229a5ef74c8f0397401301655327e29def35a06c9a982a")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "80bb2bdbb48fbcdd6da4fb99f0925a277be8daa4b1714cd4c00a84e5f49ec332")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 9 and all(parts), "socket messages")
    operation, dispatch, kind, size, options, ready, copy, commit, impl = parts
    events = change(events, b"""  ret(operation)
""", operation + b"\n")
    events = change(events, b"""  branch shutdown stop(ctx,rf,ri) describe(ru,ctx)
""", dispatch + b"\n")
    events = change(events, b"""  reading:bool = compare.eq(op,zero)
  ordinary:bool = bool.or(direct,vector)
  branch ordinary size(u,c,fd,inode,reading,vector) seek()
block size(su:mutbuf,sc:mutbuf,sd:u64,si:u64,sr:bool,sv:bool)
""", kind + b"\n")
    events = change(events, b"""  active:bool = bool.and(success,positive)
  branch active check(su,sc,sd,si,sr,sv,count) done(count)
block check(ku:mutbuf,kc:mutbuf,kd:u64,ki:u64,kr:bool,kv:bool,kn:u64)
""", size + b"\n")
    events = change(events, b"""  fast:bool = call(kc,kd) {"function":"pipe_nonblock"}
  eagain:u64 = const() {"value":18446744073709551605}
  eopnotsupp:u64 = const() {"value":18446744073709551521}
  blocked:u64 = select(fast,eagain,eopnotsupp)
  closed:u64 = select(kr,none,eopnotsupp)
  refusal:u64 = select(live,blocked,closed)
""", options + b"\n")
    events = change(events, b"""  branch sound ready(ku,kc,kr,kv,amount,data,at,used,can_copy,refusal) corrupt()
block ready(ru:mutbuf,rc:mutbuf,rr:bool,rv:bool,rn:u64,rs:usize,ra:usize,rd:u64,rok:bool,re:u64)
  branch rok span(ru,rc,rr,rv,rn,rs,ra,rd) done(re)
block span(pu:mutbuf,pc:mutbuf,pr:bool,pv:bool,pn:u64,ps:usize,pa:usize,pd:u64)
""", ready + b"\n")
    events = change(events, b"""  branch mapped copy(pu,pc,pr,pv,pn,ps,pa,pd,pos) fault()
block copy(cu:mutbuf,cc:mutbuf,cr:bool,cv:bool,cn:u64,cs:usize,ca:usize,cd:u64,cp:usize)
""", copy + b"\n")
    events = change(events, b"""  branch complete commit(cc,cr,cn,cs,ca,cd) done(copied)
""", commit + b"\n")
    return frame, files, metadata, processes, attrs, events + impl

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_shutdown parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_messages", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
