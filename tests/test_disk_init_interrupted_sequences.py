#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct every Linux oracle and disk for the interrupted PC/Q35 sequence run."""
import argparse
from concurrent.futures import ProcessPoolExecutor
import json
import lzma
import math
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_disk_init_file_sequences as seq
from build_disk_init_credential_queries import digest, require

SOURCE = "bd9d4288d9e86dd601fd96d6c2b4860eb7c64efc83b90f537a799ce49f2dccf8"
IMAGE = "07a9d5d4f81d1bf3e654236384309b2179f0dac8f5f020bb046f84db549498a1"
RECEIPTS = "85c85e1cfb0be913ef51f8fd85e10a25fdd6c86ac38bb318534588e88888911c"
START, COUNT, REQUESTED = 1105, 5227, 145800
ARCHIVE = ROOT / "validation/disk-init-file-sequences-interrupted-20261226/pairs.jsonl.xz"


SECOND = ROOT / "validation/disk-init-file-sequences-interrupted-20261227/pairs.jsonl.xz"
SECOND_HASH = "09ebe73faa1a54805a24db9c595314df9e484d3680a71f2b63d0fe0be2373d2d"


THIRD = ROOT / "validation/disk-init-file-sequences-interrupted-20261227-0545/pairs.jsonl.xz"
THIRD_HASH = "e8dffbb113dbb6156d0c556667c4494e03f9493fb3755ac56b0a8528a7a6cd07"


def journal(raw, *, start=START, count=COUNT, receipts=RECEIPTS):
    require(digest(raw) == receipts and raw.endswith(b"\n"), "receipt bytes differ")
    rows = [json.loads(line) for line in raw.splitlines()]
    require(len(rows) == count, "receipt count")
    previous = 0
    for seed, row in enumerate(rows, start):
        seconds = row["elapsed_seconds"]
        require(row["seed"] == seed and row["image_sha256"] == IMAGE and
                row["calls_per_board"] == 41 and len(row["qmp_requests"]) == 2 and
                all(type(n) is int and n > 0 for n in row["qmp_requests"]) and
                math.isfinite(seconds) and previous < seconds < REQUESTED, "invalid pair record")
        previous = seconds
    for field in ("page_sha256", "disk_sha256"):
        require(len({row[field] for row in rows}) == count, "duplicate " + field)
    return rows


def reconstruct(args):
    row, volume = args
    seed = row["seed"]
    code, page, calls = seq.workload(seed, volume)
    require(len(calls) + 1 == row["calls_per_board"] and len(page) == 4096 and
            digest(page) == row["page_sha256"], f"Linux page differs at {seed}")
    with tempfile.TemporaryDirectory() as scratch:
        disk = seq.guest.assemble(Path(scratch), code)
        require(len(disk) == 4194304 and digest(disk) == row["disk_sha256"], f"disk differs at {seed}")
    return seed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux-volume", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--run", choices=("20261226", "20261227", "20261227-0545"), default="20261226",
                        help="Check exactly one interrupted interval, identified by its UTC date or date and time")
    args = parser.parse_args()
    require(1 <= args.workers <= 16, "worker count")
    require(digest(Path(seq.__file__).read_bytes()) == SOURCE, "workload generator changed")
    volume = args.linux_volume.resolve(strict=True)
    if args.run == "20261227-0545":
        start, count, path, receipt = 13172, 783, THIRD, THIRD_HASH
    elif args.run == "20261227":
        start, count, path, receipt = 6332, 6840, SECOND, SECOND_HASH
    else:
        start, count, path, receipt = START, COUNT, ARCHIVE, RECEIPTS
    rows = journal(lzma.decompress(path.read_bytes()), start=start, count=count, receipts=receipt)
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        jobs = ((row, volume) for row in rows)
        for expected, seed in enumerate(pool.map(reconstruct, jobs, chunksize=8), start):
            require(seed == expected, "workload ordering")
    print(json.dumps(dict(oracle_reconstruction="PASS", full_linux_acceptance="HOLD",
                          run_status="INTERRUPTED", continuous_target_met=False,
                          seconds_requested=REQUESTED, seconds_recorded=rows[-1]["elapsed_seconds"],
                          pairs=count, first_seed=start, last_seed=rows[-1]["seed"],
                          guest_calls_recorded=2 * sum(r["calls_per_board"] for r in rows),
                          guest_boots_recorded=count * 2, fresh_boots=0, image_sha256=IMAGE)))


if __name__ == "__main__":
    main()
