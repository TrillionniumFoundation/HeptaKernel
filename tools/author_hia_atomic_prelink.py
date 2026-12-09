#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the distinct contract-2 atomic-view prelink gate as ordinary HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_hia_view_prelink as previous
from hia_link_scalar_overlay import once

CONTROLS = ("permit-ordinary-view", "skip-contract", "one-word-atomic", "permit-privilege")


def source(control=None):
    assert control is None or control in CONTROLS
    text = previous.source()
    text = once(text, "    if parameter == 1 and (typ == 6 or typ == 7):", "    if parameter == 1 and typ == 17:")
    text = once(text, "            if value == 6 or value == 7:", "            if value == 17:")
    text = once(text, "uint(s, r + 312, 8) != 1", "uint(s, r + 312, 8) != 2")
    # Only read/write/trap/atomic bits are permitted. Allocation and privilege
    # remain refused, and the exact declaration is matched across each edge.
    text = once(text, "(uint(s, r + 32, 8) & 18446744073709551601)", "(uint(s, r + 32, 8) & 18446744073709551569)")
    for old, new in ((b"HIALVS01", b"HIALAS01"), (b"HIALVO01", b"HIALAO01"), (b"HIALVW01", b"HIALAV01")):
        text = once(text, str(int.from_bytes(old, "little")), str(int.from_bytes(new, "little")))
    if control == "permit-ordinary-view":
        text = once(text, "    if parameter == 1 and typ == 17:", "    if parameter == 1 and (typ == 17 or typ == 7):")
    if control == "skip-contract":
        text = once(text, " or uint(s, r + 312, 8) != 2", "")
    if control == "one-word-atomic":
        text = once(text, "            if value == 17:\n                words = words + 1\n", "")
    if control == "permit-privilege":
        text = once(text, "18446744073709551569", "18446744073709551553")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", choices=CONTROLS)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    args.output.mkdir(parents=True, exist_ok=False)
    text = source(args.control)
    doc, mapping = previous.scalar.build_document(text, gen)
    wire = render_assembly(doc).encode()
    shape = dict(functions=len(doc["functions"]), blocks=sum(len(f["blocks"]) for f in doc["functions"]),
                 instructions=sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
                 maximum_block_parameters=max(len(b["params"]) for f in doc["functions"] for b in f["blocks"]),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(), function_names=mapping,
                 machine_code_authored_by_python=False, compiled_control=args.control,
                 object_capacity=16, abi_contract=2, atomic_type=17)
    (args.output / "prelink.hepta").write_bytes(wire)
    (args.output / "authoring-source.txt").write_text(text)
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    assert shape["functions"] <= 128 and shape["blocks"] <= 1536 and shape["instructions"] <= 8192
    assert shape["maximum_block_parameters"] <= 16, shape
    print(json.dumps({key:shape[key] for key in ("functions", "blocks", "instructions", "source_bytes", "source_sha256")}))


if __name__ == "__main__":
    main()
