#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the native snapshot owner with the versioned read-only-capable legacy block driver."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import bootstrap_hia_kernel as bootstrap

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_virtio_blk_snapshot.hepta'
DRIVER = ROOT / 'src/x86_virtio_blk_legacy_access.hepta'
HEADER = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def compose_source(snapshot: bytes | None = None, driver: bytes | None = None) -> bytes:
    snapshot = SOURCE.read_bytes() if snapshot is None else snapshot
    driver = DRIVER.read_bytes() if driver is None else driver
    if not snapshot.startswith(HEADER) or not driver.startswith(HEADER):
        raise ValueError('Both owners must use the locked kernel-tlb profile and f0 export')
    if snapshot.count(b'fn f0(') != 1 or driver.count(b'fn f0(') != 1:
        raise ValueError('Each input must contain exactly one f0 definition')
    if b'"function":"f0"' in driver:
        raise ValueError('Unexpected recursive driver entry')
    body = driver[len(HEADER):].replace(b'fn f0(', b'fn snapshot_block_driver(', 1)
    return snapshot.rstrip() + b'\n' + body

def build(compiler_dir: Path, output: Path) -> dict:
    compiler_dir, output = compiler_dir.resolve(), output.resolve()
    qualification = bootstrap.validate_compiler(compiler_dir)
    output.mkdir(parents=True, exist_ok=False)
    originals = {str(path.relative_to(ROOT)): path.read_bytes() for path in (SOURCE, DRIVER)}
    source = compose_source(originals[str(SOURCE.relative_to(ROOT))],
                            originals[str(DRIVER.relative_to(ROOT))])
    (output / 'compiler-input.hepta').write_bytes(source)
    outputs = []
    for index in range(2):
        result = subprocess.run([str(compiler_dir / 'compiler')], input=source,
                                env={'PATH': ''}, capture_output=True, timeout=120)
        (output / f'compile-{index}.stderr').write_bytes(result.stderr)
        if result.returncode or not result.stdout.startswith(b'\x7fELF'):
            raise RuntimeError(f'Native compiler failed: {result.returncode}; {result.stderr!r}')
        outputs.append(result.stdout)
    if outputs[0] != outputs[1]:
        raise RuntimeError('Native compiler outputs differ')
    native = output / 'native.o'
    native.write_bytes(outputs[0])
    undefined = subprocess.check_output(['nm', '-u', str(native)])
    if undefined.strip():
        raise RuntimeError(f'Native composition has unresolved symbols: {undefined!r}')
    for relative, content in originals.items():
        if (ROOT / relative).read_bytes() != content:
            raise RuntimeError('Source changed during compilation: ' + relative)
        retained = output / 'source-inputs' / relative
        retained.parent.mkdir(parents=True, exist_ok=True)
        retained.write_bytes(content)
    report = dict(schema='heptakernel.native-virtio-snapshot-build.v1',
                  status='COMPILED', runtime_qualified=False,
                  compiler=qualification,
                  sources={name: sha(data) for name, data in originals.items()},
                  compiler_input_sha256=sha(source), native_sha256=sha(outputs[0]),
                  empty_path_compiles=2, compiler_outputs_identical=True,
                  unresolved_symbols=0, native=str(native),
                  driver_transform='remove repeated header; rename entry definition only')
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler_dir, args.output), sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
