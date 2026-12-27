#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply the HIA disjoint-edge lowering to the exact-import user-view compiler."""
import argparse
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_edge_overlay as edges
import hia_user_views_overlay as views

PROFILE = "hepta.hia.program.viewedge.v1"
COMPILER_PROFILE = "hepta.hia.viewedge-compiler.v1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    # Use the parent's exact import checks, privilege rules and instruction budget.
    with patch.multiple(edges, parent=views, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE):
        text, words, mapping = edges.source(gen, _bytes)
    with patch.multiple(gen, SOURCE=text, W=words, **mapping):
        doc, _ = gen.document()
    wire = render_assembly(doc).encode()
    head, tail = wire.split(b"\n", 1)
    assert head == b"hia-asm.v1 hepta.hia.program.v8 selfhost"
    assert len(doc["functions"]) <= 192
    assert sum(len(f["blocks"]) for f in doc["functions"]) <= 2048
    operations = sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"])
    if operations > views.COMPILER_INSTRUCTIONS:
        raise ValueError(f"{operations} operations exceed user view compiler capacity")
    args.output.mkdir(parents=True, exist_ok=False)
    for name, token in (("seed", views.COMPILER_PROFILE), ("self", COMPILER_PROFILE)):
        result = f"hia-asm.v1 {token} selfhost_exec\n".encode() + tail
        assert len(result) <= 1048576
        (args.output / f"candidate-{name}.hepta").write_bytes(result)


if __name__ == "__main__":
    main()
