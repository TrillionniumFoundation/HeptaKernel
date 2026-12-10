#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the separate 32-object borrowed-view gate as ordinary Core HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_hia_view_prelink24 as previous

# The 24-object author and its inputs remain immutable.  The order-address
# replacement deliberately precedes moving finished flags to the old address.
REPLACEMENTS = (
    ('count > 24', 'count > 32', 1),
    ('length(o) != 256', 'length(o) != 320', 1),
    ('fill_range(o, 0, 256, 0)', 'fill_range(o, 0, 320, 0)', 1),
    ('40960 + j * 24 + found', '40960 + j * 32 + found', 1),
    ('40960 + i * 24 + j', '40960 + i * 32 + j', 1),
    ('42000 +', '42112 +', 2),
    ('41900 +', '42000 +', 3),
)
LAYOUT = {
    'header': [0, 256],
    'object_rows': [256, 256 + 32 * 192],
    'abi_records': [8192, 8192 + 1024 * 32],
    'dependencies': [40960, 40960 + 32 * 32],
    'finished': [42000, 42000 + 32],
    'order': [42112, 42112 + 32 * 8],
}
CONTROLS = (
    'original-capacity', 'original-output-shape', 'overlapping-record-pool',
    'short-dependency-stride', 'overlapping-finished', 'overlapping-order',
    'short-output-clear', 'over-capacity-bound', 'skip-signature',
    'wrong-call-opcode',
)


def validate_layout():
    spans = sorted((lo, hi, name) for name, (lo, hi) in LAYOUT.items())
    assert all(0 <= lo < hi <= 65536 for lo, hi, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert 32 + 32 * 8 <= 320
    return LAYOUT


def source(control=None):
    text = previous.source()
    once = previous.original.once
    for old, new, expected in REPLACEMENTS:
        assert text.count(old) == expected, (old, text.count(old), expected)
        text = text.replace(old, new)
    validate_layout()
    if control == 'original-capacity':
        text = once(text, 'count > 32', 'count > 24')
    elif control == 'original-output-shape':
        text = once(text, 'length(o) != 320', 'length(o) != 256')
    elif control == 'overlapping-record-pool':
        for old, new in (('8192 +', '4096 +'), ('8200 +', '4104 +'), ('8208 +', '4112 +')):
            text = text.replace(old, new)
    elif control == 'short-dependency-stride':
        text = once(text, '40960 + j * 32 + found', '40960 + j * 24 + found')
        text = once(text, '40960 + i * 32 + j', '40960 + i * 24 + j')
    elif control == 'overlapping-finished':
        assert text.count('42000 +') == 3
        text = text.replace('42000 +', '41900 +')
    elif control == 'overlapping-order':
        assert text.count('42112 +') == 2
        text = text.replace('42112 +', '42000 +')
    elif control == 'short-output-clear':
        text = once(text, 'fill_range(o, 0, 320, 0)', 'fill_range(o, 0, 256, 0)')
    elif control == 'over-capacity-bound':
        text = once(text, 'count > 32', 'count > 33')
    elif control == 'skip-signature':
        text = once(text, 'if same_signature(s, first, second) == 0:',
                    'if same_signature(s, first, second) == 2:')
    elif control == 'wrong-call-opcode':
        text = once(text, 'byte(s, get(w, row + 16) + offset - 1) != 232',
                    'byte(s, get(w, row + 16) + offset - 1) != 144')
    else:
        assert control is None
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--control', choices=CONTROLS)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    args.output.mkdir(parents=True, exist_ok=False)
    text = source(args.control)
    document, mapping = previous.original.scalar.build_document(text, gen)
    wire = render_assembly(document).encode()
    shape = dict(functions=len(document['functions']),
        blocks=sum(len(f['blocks']) for f in document['functions']),
        instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
        maximum_block_parameters=max(len(b['params']) for f in document['functions'] for b in f['blocks']),
        source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(), function_names=mapping,
        machine_code_authored_by_python=False, object_capacity=32, output_bytes=320,
        workspace_bytes=65536, layout=validate_layout(), explicit_replacements=REPLACEMENTS,
        negative_control=args.control)
    assert shape['functions'] <= 128 and shape['blocks'] <= 1536 and shape['instructions'] <= 8192
    assert shape['maximum_block_parameters'] <= 16
    (args.output / 'prelink.hepta').write_bytes(wire)
    (args.output / 'authoring-source.txt').write_text(text)
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: shape[key] for key in ('source_bytes', 'source_sha256', 'functions', 'blocks', 'instructions')}))


if __name__ == '__main__':
    main()
