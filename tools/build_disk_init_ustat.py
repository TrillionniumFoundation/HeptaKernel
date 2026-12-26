#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read free RAM file and inode slots by Linux device number."""
import argparse
import json
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_file_handle as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_ustat.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "fad408c9fcd1478758d7ad557ca5b3602c6b1e9921624a7a2ed26ded0d0649a5")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "03a7bd3c98eee1347050e5bd450815c7cdef85b764df5bd0150a13cdf3a70615",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "17a3f831f98905cf8001dd5830ab3d3ae09f35514bd2fe7dd70c2afc77a68a94")


def counters(files, attrs):
    """Keep the exact statfs allocation logic, including open and unlinked inodes."""
    def definitions(unit):
        _, *parts = re.split(rb"(?m)(?=^fn )", unit)
        table = {fn[3:fn.index(b"(")]: fn for fn in parts}
        require(len(parts) == len(table), "duplicate counter function")
        return table

    table, earlier = definitions(files), definitions(attrs)
    selected = set()
    todo = {b"fs_free_blocks", b"fs_free_dirs"}
    while todo:
        name = todo.pop()
        require(name in table, f"unresolved counter function {name!r}")
        body = table[name]
        selected.add(name)
        calls = re.findall(rb'\{"function":"(\w+)"\}', body)
        require(len(calls) == body.count(b" = call("), "unrecognized counter call")
        todo.update(set(calls) - selected)
    shared = selected & earlier.keys()
    require(shared == {b"uc_frame_read_frame"} and all(table[k] == earlier[k] for k in shared),
            "incompatible counter dependencies")
    return b"".join(body for name, body in table.items() if name in selected - shared)


def augment(frame, files, metadata, processes, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  branch handle_request ", b"fn ustat_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "ustat fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_handle,handle_ops)\n", selector)
    attrs = change(attrs, b"""  branch handle_request handle(ht_u,ht_c,ht_o) unknown()
""", delegate)
    return frame, files, metadata, processes, attrs + extra[extra.index(impl):] + counters(files, attrs)


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed file_handle parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "ustat", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
