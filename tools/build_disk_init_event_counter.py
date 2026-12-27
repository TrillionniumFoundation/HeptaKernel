#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create and operate anonymous eventfd counters through the native file graph."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_keep_caps as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_counter.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "7a3a71b7368aee797e76be50baef37d48fb390b5f2c44da0db9d1485d7d1311d",
        "9282bffd37fb9349c3842c2af5248dd7580fdf3553966ca64c4b51df1e4da92c",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "03a7bd3c98eee1347050e5bd450815c7cdef85b764df5bd0150a13cdf3a70615",
          "ce8425e604fd43bcd13502d5114412cbd65f0e1363162ccd84653dbce41a3532",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    split = SOURCE.read_bytes().split(b"\n\n")
    require(len(split) == 7 and all(split), "event counter fragments")
    claim, delegate, guard, status, reserve, allocation, counter = split
    metadata = change(metadata, b"  claim:bool = bool.or(before_keep_caps,keep_caps_ops)\n",
                      claim + b"\n")
    metadata = change(metadata, b"""  branch keep_caps_request keep_caps(kct_c,kct_opt) previous_call(kct_u,kct_c,kct_n)
""", delegate + b"\n")
    metadata = change(metadata, b"""  branch check lookup(r,u,c,n,range,extent,transfer,vector) pass()
""", guard + b"\n")
    metadata = change(metadata, b"  result:u64 = select(anonymous,temporary,current)\n",
                      status + b"\n")
    files = change(files, b"""  branch time_request stamps(u,c,n) link_select(u,c,h_fd,h_path,fd,first,arg,seals,link_call)
""", reserve + b"\n")
    return frame, files + allocation + b"\n", metadata + counter, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed keep_caps parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_counter", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
