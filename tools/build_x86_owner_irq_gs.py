#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover the owner from the raw interrupt frame and live GS base in HIA."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_irq_dispatch as dispatch
from build_x86_owner_deferred_observe import ROOT, require

SOURCE = ROOT / 'src/x86_owner_irq_gs_v1.hepta.in'
ADMITTED = '6b2fcb029c31bc14d15b1b1047fe2c41f3a5570693c94fda9c1849cb22fccf9f'
RAW = '1caa8901ba267dde31544a8e6eaaa4e3676e06ccf0abc00bd78a4362512ab820'
EXPORTS = {key: value for key, value in dispatch.EXPORTS.items() if key != 0}
EXPORTS.update({51: 'hia_owner_irq_dispatch', 52: 'hia_owner_gs_frame'})
OLD = """\
    movq %rdi,%rsi
    leaq task0_frame(%rip),%rdi
    movq saved_apic_msr(%rip),%rdx
    leaq owner_frame_contracts(%rip),%rcx
"""


def compose():
    original = dispatch.compose().decode()
    exports = 'exports(f0,f21,f23,f29,f32,f48)'
    require(original.count(exports) == 1, 'original dispatch exports')
    source = original.replace(exports, 'exports(f21,f23,f29,f32,f48,f51,f52)') + SOURCE.read_text()
    normalized, _ = dispatch.normalize(source)
    return normalized.encode()


FAULTS = {
    'misaligned': '    leaq 8(%rdi),%rdi\n',
    'peer': '    leaq 16400(%rdi),%rdi\n',
    'second': '    orq $16,%rdi\n',
}


def caller(mode='normal'):
    require(mode == 'normal' or mode in FAULTS, 'unexpected GS caller mode')
    text = dispatch.caller()
    table = 'owner_frame_contracts:\n'
    require(text.count(OLD) == text.count(table) == 1, 'IRQ bridge or table shape')
    # Place the two contracts at the start of the last page before .bss.
    return text.replace(OLD, FAULTS.get(mode, '')).replace(table, '.balign 4096\n' + table)


def layout(names):
    dispatch.layout(names)
    slots = names['task0_frame']
    require(names['irq_dispatch_slot'] == slots+128 and names['saved_apic_msr'] == slots-33112 and
            names['owner_frame_contracts'] == slots-69976 and names['irq_dispatch'] % 16 == 0 and
            names['irq_dispatch'] < names['owner_frame_contracts'], 'GS context offsets')


def link(compiler, base, output, mode='normal'):
    return dispatch.link_provider(compiler, base, output, mode, compose(), ADMITTED, RAW, EXPORTS,
                                  caller(mode), layout, page_rodata=True)


def build(compiler, core, output):
    return dispatch.build(compiler, core, output, link_fn=link)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.core, args.output), indent=2))
