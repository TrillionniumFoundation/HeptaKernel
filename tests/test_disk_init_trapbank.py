#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link the native vector object and compare every entry with the independent HIA constructor."""
import argparse
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_trapbank as bank
import disk_init_trap_direct as direct
from disk_init_boot_observe import require, run


def suite(compiler, bootstrap, output):
    compiler = compiler.resolve(strict=True)
    obj = bank.compile_owner(output, compiler)
    generator = direct.compile_owner(output, bootstrap)
    raw = obj.read_bytes()
    source = bank.SOURCE.read_bytes()
    bad = [source[:i] + b"?" + source[i+1:] for i in range(len(source))]
    for line in source.splitlines(keepends=True)[1:]:
        bad.append(source.replace(line, b""))
        bad.append(source.replace(line, line * 2))
    for token in (direct.MARKER, direct.END, direct.STOP, "hardware_errors"):
        word = token.encode()
        bad.append(source.replace(word, b'"' + word + b'"'))
    bad.extend([source.replace(b"56)", b"48)"), source.replace(b"256)", b"128)"),
                source.replace(b"29,30", b"30,29"), source.replace(b"8,10", b"8,9,10")])
    for index, candidate in enumerate(bad):
        result = subprocess.run([compiler], cwd=output, input=candidate, env={"PATH": ""},
                                capture_output=True, timeout=30)
        require(result.returncode and not result.stdout, f"invalid vector input accepted at {index}")
    layouts = ((0x100070, 0x320010), (0x20007b, 0x3fffff), (0x100000, 0x100000 + direct.CODE))
    changes = 0
    for base, target in layouts:
        linked, text = output / "vectors.elf", output / "code.bin"
        run("ld", "-nostdlib", "-z", "noexecstack", f"--defsym={direct.STOP}={target:#x}",
            f"-Ttext={base:#x}", "-e", f"{base:#x}", "-o", linked, obj)
        run("objcopy", "-O", "binary", "--only-section=.text", linked, text)
        data = bank.relocate(raw, base, target)
        require(text.read_bytes() == data[:direct.CODE] and data == direct.render(generator, base, target),
                "linked code or offsets disagree with independent native HIA constructor")
        for end in direct.offsets(data)[1:]:
            changed = bytearray(data)
            changed[end-4] ^= 1
            try:
                direct.verify(changed, base, target)
            except ValueError:
                changes += 1
            else:
                raise AssertionError(f"altered jump at {end - 5} accepted")
    for i in range(len(raw)):
        try:
            bank.inspect_object(raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:])
        except ValueError:
            pass
        else:
            raise AssertionError(f"changed object byte {i} accepted")
    return dict(status="PASS", compiler_sha256=bank.COMPILER, object_sha256=bank.OBJECT,
                linked_layouts=len(layouts), pc_relative_relocations=256, source_refusals=len(bad),
                changed_object_bytes=len(raw), changed_targets=changes, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trapbank-compiler", type=Path, required=True)
    parser.add_argument("--bootstrap-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(suite(args.trapbank_compiler, args.bootstrap_compiler, Path(temp)), sort_keys=True))
