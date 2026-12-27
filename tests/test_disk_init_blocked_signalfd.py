#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot signalfd with the pinned signal-mask frame and queue two self notifications."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import disk_init_signal_files as signals
from build_disk_init_accounting_ops import build_five
from build_disk_init_credential_queries import require
from test_disk_init_credential_guest import check
import build_disk_init_signalfd as builder
import test_disk_init_signalfd as tests


def campaign(compiler, disjoint, qemu, output):
    def compose():
        front = signals.source("accounting_ops")[0]
        return (front, *builder.compose()[1:])

    pins = (signals.OBJECTS["accounting_ops"][0], *builder.PINS[1:])
    output = output.resolve()
    result = build_five(compiler, disjoint, output, "signalfd", compose, pins)
    result["abi"] = tests.abi_checks(output)
    wrapper = qemu.resolve(strict=True)
    code, expected, count = tests.workload(blocked=True)
    result["boards"] = {}
    for board in ("pc", "q35"):
        observed = guest.boot(output, board, wrapper, code)
        result["boards"][board] = check(observed, expected, count)
        require(guest.observe(output, board, wrapper) == observed, "blocked signal replay")
        require(tests.workload(blocked=True) == (code, expected, count), "changed signal program")
    (output / "blocked-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    print(json.dumps(campaign(**vars(parser.parse_args())), sort_keys=True))
