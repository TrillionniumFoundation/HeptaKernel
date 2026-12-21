#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the fixed disk-init GS/SYSCALL coordinator from retained HIA bodies."""
from __future__ import annotations

import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
HEADER = 'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
RETAINED = (
    ('src/disk_init_syscall_gs.hepta', {'f0': 'ss_gs', 'word': 'ss_word'}),
    ('src/disk_init_syscall_setup.hepta',
     {'f0': 'ss_setup', 'gdt_valid': 'ss_gdt', 'descriptor': 'ss_descriptor'}),
)
COORDINATOR = '''fn f0(descriptor:u64,callback:u64,stack:u64,gdt:u64,capture:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(descriptor:u64,callback:u64,stack:u64,gdt:u64,capture:u64)
  gs_status:u64 = call(descriptor,callback,stack) {"function":"ss_gs"}
  zero:u64 = const() {"value":0}
  gs_ok:bool = compare.eq(gs_status,zero)
  branch gs_ok setup(gdt,capture) refused(gs_status)
block setup(setup_gdt:u64,setup_capture:u64)
  alias:u64 = const() {"value":18446603336221196288}
  target:u64 = int.add.wrap(setup_capture,alias)
  old_star:u64 = const() {"value":0}
  old_fmask:u64 = const() {"value":0}
  old_lstar:u64 = const() {"value":0}
  old_efer:u64 = const() {"value":3328}
  setup_status:u64 = call(setup_gdt,target,old_star,old_fmask,old_lstar,old_efer) {"function":"ss_setup"}
  ret(setup_status)
block refused(status:u64)
  ret(status)
end
'''


def retained_source(root=ROOT):
    rows = []
    for relative, mapping in RETAINED:
        original = (root / relative).read_text()
        assert original.startswith(HEADER)
        body = original[len(HEADER):]
        pattern = r'\b(' + '|'.join(map(re.escape, mapping)) + r')\b'
        renamed = re.sub(pattern, lambda match: mapping[match[0]], body)
        reverse = {value: key for key, value in mapping.items()}
        undo = r'\b(' + '|'.join(map(re.escape, reverse)) + r')\b'
        assert re.sub(undo, lambda match: reverse[match[0]], renamed) == body
        rows.append((relative, body, renamed, mapping))
    return rows


def source(root=ROOT):
    return (HEADER + COORDINATOR + ''.join(row[2] for row in retained_source(root))).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    target = args.output or ROOT / 'src/disk_init_syscall_start.hepta'
    expected = source()
    if args.check:
        assert target.read_bytes() == expected
    else:
        target.write_bytes(expected)
    print('PASS: exact retained GS/SYSCALL source derivation')


if __name__ == '__main__':
    main()
