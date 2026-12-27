#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Measure the seven-unit provider path from the linked usercopy frame."""
import argparse
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import check_disk_init_boot_stack as stack
from build_disk_init_credential_queries import require


def check(executable):
    raw = executable.read_bytes()
    image = stack.elf(raw)
    symbols = {name: row["value"] for name, row in image["symbols"].items()}
    text = image["sections"][".text"]
    decoder = Path(shutil.which("objdump")).resolve(strict=True)
    budget = stack.load_policy()["separate_stack_bytes"]["syscall"]
    instructions = stack.decode(text["data"], text["address"], decoder)
    analyzer = stack.Analyzer(instructions, [(text["address"], text["address"] + text["size"])],
                              symbols, -1, budget)
    depths = {}
    for name in ("directory_route", "directory_dispatch", "process_route", "process_dispatch",
                 "event_special", "event_guard", "event_route", "event_dispatch",
                 "memfd_dispatch", "metadata_route", "native_disk_init_usercopy_frame"):
        result = analyzer.function(symbols[name])
        require(result["return_sites"] > 0, f"no return from {name}")
        depths[name] = result["bytes"]
    peak = depths["native_disk_init_usercopy_frame"] + 8
    required = 3 * peak + 4096
    require(not analyzer.handoff_sites and required <= budget, "directory provider stack limit")
    require(executable.read_bytes() == raw, "linked input changed")
    return dict(executable=stack.sha(raw), depths=depths, functions=len(analyzer.functions),
                pre_call_peak=peak, required=required, configured=budget, handoffs=0,
                integrated_stack_proof=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    print(json.dumps(check(parser.parse_args().executable), sort_keys=True))
