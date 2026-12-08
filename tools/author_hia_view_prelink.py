#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the separate bounded typed borrowed-view HIA prelink gate."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_hia_scalar_prelink as scalar
from hia_link_scalar_overlay import once


def source():
    text = scalar.SOURCE
    text = once(text, "def scalar(typ:u64, parameter:u64) -> u64:\n", "def scalar(typ:u64, parameter:u64) -> u64:\n    if parameter == 1 and (typ == 6 or typ == 7):\n        return 1\n")
    text = once(text, "uint(s, r + 312, 8) != 0", "uint(s, r + 312, 8) != 1")
    text = once(text, "    i = 0\n    value = 0\n    while i < 16:", "    i = 0\n    value = 0\n    words = 0\n    while i < 16:")
    text = once(text, "            if scalar(value, 1) == 0:\n                return 5", "            if scalar(value, 1) == 0:\n                return 5\n            words = words + 1\n            if value == 6 or value == 7:\n                words = words + 1\n            if words > 6:\n                return 5")
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
    checks = "\n    ".join(f"if uint(s, at + {i}, {len(names[i:i+8])}) != {int.from_bytes(names[i:i+8], 'little')}:\n        return 0"
                             for i in range(0, len(names), 8))
    text = text.replace("SECTION_NAMES", checks)
    blocked = ('abort','calloc','malloc','free','memset','memcpy','memmove','_init','_fini','__gmon_start__','__cxa_finalize','__dso_handle',
               '_ITM_registerTMCloneTable','_ITM_deregisterTMCloneTable')
    checks = []
    for name in blocked:
        raw = name.encode()
        compare = [f"uint(s, r + 8, 8) == {len(raw)}"]
        compare += [f"uint(s, r + {168+i}, {len(raw[i:i+8])}) == {int.from_bytes(raw[i:i+8], 'little')}" for i in range(0, len(raw), 8)]
        checks.append("if " + " and ".join(compare) + ":\n        return 1")
    text = text.replace("LOADER_NAMES", "\n    ".join(checks))
    for key, magic in (("LIST_MAGIC", b"HIALVS01"), ("OK_MAGIC", b"HIALVO01"), ("ABI_MAGIC", b"HIALVW01")):
        text = text.replace(key, str(int.from_bytes(magic, "little")))
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    args.output.mkdir(exist_ok=False)
    text = source()
    doc, mapping = scalar.build_document(text, gen)
    wire = render_assembly(doc).encode()
    shape = dict(functions=len(doc["functions"]), blocks=sum(len(f["blocks"]) for f in doc["functions"]),
                 instructions=sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
                 maximum_block_parameters=max(len(b["params"]) for f in doc["functions"] for b in f["blocks"]),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(), function_names=mapping,
                 machine_code_authored_by_python=False)
    (args.output / "prelink.hepta").write_bytes(wire)
    (args.output / "authoring-source.txt").write_text(text)
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    assert shape["functions"] <= 128 and shape["blocks"] <= 1536 and shape["instructions"] <= 8192
    assert shape["maximum_block_parameters"] <= 16, shape
    print(json.dumps(shape))


if __name__ == "__main__":
    main()
