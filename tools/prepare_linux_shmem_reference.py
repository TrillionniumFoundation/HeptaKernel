#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extract and validate the retained upstream Linux shmem reference build."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_linux_shmem_reference as builder

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz'


def prepare(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    with tarfile.open(ARCHIVE, 'r:xz') as archive:
        members = archive.getmembers()
        expected = {*builder.RETAINED_ARTIFACTS, 'reference-build-report.json'}
        assert len(members) == len(expected) and {row.name for row in members} == expected
        assert all(row.isfile() for row in members)
        archive.extractall(output, filter='data')
    return builder.validate_reference(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.output), sort_keys=True))


if __name__ == '__main__':
    main()
