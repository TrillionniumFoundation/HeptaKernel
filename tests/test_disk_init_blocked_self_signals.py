#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify blocked self notifications using the pinned signal-wait and file providers."""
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


def campaign(compiler, disjoint, qemu, output, profile):
    if profile == "pidfd_signal":
        import build_disk_init_pidfd_signal as builder
        import test_disk_init_pidfd_signal as tests
    elif profile == "queued_signals":
        import build_disk_init_queued_signals as builder
        import test_disk_init_queued_signals as tests
    else:
        raise ValueError("unknown blocked signal profile")

    def compose():
        front = signals.source("accounting_ops")[:2]
        return (*front, *builder.compose()[2:])

    pins = (*signals.OBJECTS["accounting_ops"][:2], *builder.PINS[2:])
    output = output.resolve()
    result = build_five(compiler, disjoint, output, profile, compose, pins)
    result["abi"] = tests.abi_checks(output)
    wrapper = qemu.resolve(strict=True)
    code, expected, count = tests.blocked_workload()
    result["boards"] = {}
    for board in ("pc", "q35"):
        observed = guest.boot(output, board, wrapper, code)
        result["boards"][board] = check(observed, expected, count)
        require(guest.observe(output, board, wrapper) == observed, "blocked signal replay")
        require(tests.blocked_workload() == (code, expected, count), "changed signal program")
    (output / "blocked-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=("pidfd_signal", "queued_signals"), default="pidfd_signal")
    print(json.dumps(campaign(**vars(parser.parse_args())), sort_keys=True))
