#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the HIA symbol list against the disk-init export and executable inventories."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require
import disk_init_symbol_list as symbols


def exercise(directory, compiler, image):
    report = json.loads((image / "report.json").read_bytes())
    symbols.compile_reader(directory, compiler)
    observed = symbols.metadata(directory, image)
    rows = observed["objects"]
    require(rows["guest.elf"]["symbols"] == report["kernel_link"]["symbols"]
            and rows["guest.elf"]["table_sha256"] == rows["boot-record-layout.elf"]["table_sha256"],
            "final symbol placement changed")
    if "native_symbols" in report:
        symbols.verify(image, report)
        require(observed == report["native_symbols"], "reader output changed")
    return dict(status="PASS", files=len(rows), records=sum(row["symbols"] for row in rows.values()),
                guest_symbols=rows["guest.elf"]["symbols"], guest_table_sha256=rows["guest.elf"]["table_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(exercise(Path(folder), args.disjoint_compiler, args.image), sort_keys=True))
