#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Track transactional semaphore adjustments until the private list is released."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_semop as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_sem_undo.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "82ede802e68f1dacbe0ce57e579652a9b52b2617d3cf415c6cfc5db1378edc5f")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "03a7bd3c98eee1347050e5bd450815c7cdef85b764df5bd0150a13cdf3a70615",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "b43dab81f9b70ae5e0a1670ddb2e0836d4a5eebcd2fb8322419cad1647288045")


def augment(frame, files, metadata, processes, attrs):
    extra = SOURCE.read_bytes()
    prepare, release, reset, impl = (
        b"  branch ad apply(", b"  reset_undo:", b"  stored_value:", b"fn sem_adjusted(")
    require(all(extra.count(mark) == 1 for mark in (prepare, release, reset, impl)),
            "sem_undo fragments")
    attrs = change(attrs, b"  branch ad apply(au,ac,ab,ae,aw,initial) unsupported()\n",
                   extra[:extra.index(release)])
    attrs = change(attrs, b"  ret(cleared)\nblock operation(ou:mutbuf,oc:mutbuf",
                   extra[extra.index(release):extra.index(reset)] +
                   b"  ret(cleared)\nblock operation(ou:mutbuf,oc:mutbuf")
    attrs = change(attrs, b'  stored_value:u64 = call(wc,wv) {"function":"sem_set"}\n',
                   extra[extra.index(reset):extra.index(impl)])
    attrs = change(attrs, b'call(pv_c,pv_n,pv_o,pv_a) {"function":"private_apply"}',
                   b'call(pv_c,pv_n,pv_o,pv_a) {"function":"sem_private"}')
    return frame, files, metadata, processes, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed semop parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "sem_undo", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
