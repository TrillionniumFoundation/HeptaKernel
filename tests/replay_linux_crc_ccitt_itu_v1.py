#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back the original CCITT/ITU-T native observations without subject calls."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_linux_crc_ccitt_itu_v1_native import strict, verify_report

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify_report(strict(args.report.read_bytes())), sort_keys=True))
