#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate 24-object view gate with disjoint bounded work areas."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_hia_view_prelink as original

# The immutable original authoring program is changed only at these exact sites.
# Object rows [256,4864) no longer overlap the 1024-record pool [8192,40960).
# A 24x24 byte matrix fits [40960,41536); flags [41900,41924), order [42000,42192).
REPLACEMENTS = (
    ('count > 16', 'count > 24', 1),
    ('4096 +', '8192 +', 6),
    ('4104 +', '8200 +', 3),
    ('4112 +', '8208 +', 1),
    ('40960 + j * 16 + found', '40960 + j * 24 + found', 1),
    ('40960 + i * 16 + j', '40960 + i * 24 + j', 1),
)
LAYOUT = {
    'header': [0, 256],
    'object_rows': [256, 256 + 24 * 192],
    'abi_records': [8192, 8192 + 1024 * 32],
    'dependencies': [40960, 40960 + 24 * 24],
    'finished': [41900, 41900 + 24],
    'order': [42000, 42000 + 24 * 8],
}


def validate_layout():
    spans = sorted((lo, hi, name) for name, (lo, hi) in LAYOUT.items())
    assert all(0 <= lo < hi <= 65536 for lo, hi, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert 32 + 24 * 8 <= 256
    return LAYOUT


CONTROLS = ('original-capacity', 'overlapping-record-pool', 'short-dependency-stride',
            'skip-signature', 'wrong-call-opcode')


def source(control=None):
    text = original.source()
    for old, new, expected in REPLACEMENTS:
        assert text.count(old) == expected, (old, text.count(old), expected)
        text = text.replace(old, new)
    validate_layout()
    if control == 'original-capacity':
        text = original.once(text, 'count > 24', 'count > 16')
    elif control == 'overlapping-record-pool':
        for old, new in (('8192 +', '4096 +'), ('8200 +', '4104 +'), ('8208 +', '4112 +')):
            text = text.replace(old, new)
    elif control == 'short-dependency-stride':
        text = original.once(text, '40960 + j * 24 + found', '40960 + j * 16 + found')
        text = original.once(text, '40960 + i * 24 + j', '40960 + i * 16 + j')
    elif control == 'skip-signature':
        text = original.once(text, 'if same_signature(s, first, second) == 0:',
                             'if same_signature(s, first, second) == 2:')
    elif control == 'wrong-call-opcode':
        text = original.once(text, 'byte(s, get(w, row + 16) + offset - 1) != 232',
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
    document, mapping = original.scalar.build_document(text, gen)
    wire = render_assembly(document).encode()
    shape = dict(functions=len(document['functions']), blocks=sum(len(f['blocks']) for f in document['functions']),
                 instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
                 maximum_block_parameters=max(len(b['params']) for f in document['functions'] for b in f['blocks']),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(), function_names=mapping,
                 machine_code_authored_by_python=False, object_capacity=24, output_bytes=256,
                 workspace_bytes=65536, layout=validate_layout(), explicit_replacements=REPLACEMENTS)
    shape['negative_control'] = args.control
    assert shape['functions'] <= 128 and shape['blocks'] <= 1536 and shape['instructions'] <= 8192
    assert shape['maximum_block_parameters'] <= 16
    (args.output / 'prelink.hepta').write_bytes(wire)
    (args.output / 'authoring-source.txt').write_text(text)
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: shape[key] for key in ('source_bytes','source_sha256','functions','blocks','instructions')}))


if __name__ == '__main__': main()
