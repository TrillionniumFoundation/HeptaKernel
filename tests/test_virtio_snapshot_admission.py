#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise scalar refusals before the snapshot owner performs privileged I/O."""
from __future__ import annotations
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_hia_virtio_snapshot as builder

def main() -> int:
    if sys.flags.optimize:
        raise SystemExit("Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    report = builder.build(args.compiler_dir, out)
    shared = out / 'snapshot.so'
    subprocess.run(['ld', '-shared', '-z', 'noexecstack', '-o', str(shared),
                    str(out / 'native.o')], check=True)
    library = ctypes.CDLL(str(shared))
    call = library.f0
    call.argtypes = [ctypes.c_uint64] * 5
    call.restype = ctypes.c_uint64
    valid = [0x800000, 4096, 0, 8, 1000000]
    cases = []
    for slot, values in ((0, (0, 0x400000, 0x500000, 0x800001, (1 << 64) - 1)),
                         (1, (0, 1, 4095, 4097, (1 << 64) - 1)),
                         (3, (0, 1, 7, 9, 16385, (1 << 64) - 1)),
                         (4, (0, 1000001, (1 << 64) - 1))):
        for value in values:
            args_ = valid.copy()
            args_[slot] = value
            cases.append(tuple(args_))
    cases.extend(((0x800000, 512, (1 << 64) - 1, 1, 1),
                  (0x800000, 4096, (1 << 64) - 8, 8, 1)))
    expected = ((1 << 64) - 22)
    for args_ in cases:
        got = call(*args_)
        assert got == expected, (args_, got, expected)
    report.update(status='PASS', admission_calls=len(cases),
                  privileged_execution_tested=False, device_runtime_qualified=False,
                  shared_sha256=builder.sha(shared.read_bytes()),
                  cases=[list(value) for value in cases],
                  scope='Scalar shape and overflow refusals before any privileged instruction')
    (out / 'admission-report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
