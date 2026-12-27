#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the initialized HIA objects against the two final guest executables."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_native_transport as transport
from disk_init_boot_observe import require


def exercise(image):
    report = json.loads((image / "report.json").read_bytes())
    result = transport.metadata(image, report)
    if "native_transport" in report:
        require(result == report["native_transport"], "transport replay differs")
    return dict(status="PASS", **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(exercise(args.image), sort_keys=True))
