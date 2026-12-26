#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the HIA supervisor table constructor against both page guards."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_boot_tables as tables
from disk_init_boot_observe import require
from hia_link_views_support import GuardedView


def suite(output, compiler):
    fn = tables.materialize(output, compiler)
    expected = (output / "boot-tables.bin").read_bytes()
    fields = tables.metadata(output)
    require(sha256(expected).hexdigest() == fields["data_sha256"], "wrong table bytes")
    valid, invalid, mutations = 0, 0, 0
    for guard_end in (False, True):
        for value in (0, 0x73, 0xff):
            initial = bytes([value]) * tables.EXTENT
            view = GuardedView(initial, guard_end=guard_end)
            try:
                for i in range(64):
                    for n, root in ((tables.EXTENT ^ (1 << i), tables.BASE),
                                    (tables.EXTENT, tables.BASE ^ (1 << i))):
                        require(fn(view.address, n, root) == (1 << 64) - 22, "invalid geometry accepted")
                        view.check(initial)
                        invalid += 1
                require(fn(view.address, tables.EXTENT, tables.BASE) == tables.EXTENT,
                        "exact geometry refused")
                view.check(expected)
                valid += 1
            finally:
                view.close()
    # Alter a flag, physical address or reserved bit in every entry.
    data = bytearray(expected)
    for word in range(1536):
        for byte, mask in ((0, 4), (2, 16), (7, 128)):
            offset = word * 8 + byte
            data[offset] ^= mask
            try:
                tables.check_tables(data)
            except ValueError:
                mutations += 1
            else:
                raise ValueError("accepted a changed page entry")
            data[offset] ^= mask
    require(bytes(data) == expected, "mutation control leaked")
    return dict(status="PASS", valid=valid, rejected_geometry=invalid, rejected_entries=mutations,
                total=valid + invalid + mutations, privileged_host_executions=0, **fields)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(suite(Path(directory), parser.parse_args().bootstrap_compiler), sort_keys=True))
