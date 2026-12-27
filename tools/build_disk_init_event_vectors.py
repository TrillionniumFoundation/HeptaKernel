#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transfer eventfd counts through checked readv and writev vectors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_counter as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_vectors.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "7a3a71b7368aee797e76be50baef37d48fb390b5f2c44da0db9d1485d7d1311d",
        "52083ff671026d4cb38ecfd1b3a287cc3f1ed69796b0834bc38f6e3697db887a",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "5c03ad2c18a56ed95af0fa780282ed184989925d13914b579eea37fe29cf892a",
          "b36da4484bc56d9b21cd54d8bf6f5a4a9ad3e2419d1e0bd9a70bd60d6603ea3e",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    split = SOURCE.read_bytes().split(b"\n\n")
    require(len(split) == 3 and all(split), "event vector fragments")
    selector, delegate, helpers = split
    metadata = change(metadata, b"  positional:bool = compare.le(offset,one)\n",
                      selector + b"\n")
    metadata = change(metadata, b"""  branch io size(ou,oc,on,ofd,oi,ot) seek_result(oc,position)
""", delegate + b"\n")
    return frame, files, metadata + helpers, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_counter parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_vectors", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
