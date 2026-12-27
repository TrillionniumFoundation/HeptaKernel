#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the native start32 compiler and genuine ELF relocations on the host."""
import argparse
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_start32 as startup
import check_disk_init_boot_stack as stack
from disk_init_boot_observe import require, run


def suite(compiler, output):
    compiler = compiler.resolve(strict=True)
    obj = startup.compile_owner(output, compiler)
    raw = obj.read_bytes()
    source = startup.SOURCE.read_bytes()
    bad = [source[:i] + b"?" + source[i+1:] for i in range(len(source))]
    for line in source.splitlines(keepends=True)[1:]:
        bad.append(source.replace(line, b""))
        bad.append(source.replace(line, line * 2))
    for token in (*startup.EXTERNAL, startup.ENTRY, "protected32", "start32"):
        word = token.encode()
        require(word in source, "absent startup name")
        bad.append(source.replace(word, b'"' + word + b'"'))
    bad.extend([source.replace(b"24)", b"4294967320)"), source.replace(b"24)", b"8)"),
                source.replace(b"16,", b"0,"), source + b"farjump(native_disk_init_bootflow,24)\n"])
    for i, candidate in enumerate(bad):
        result = subprocess.run([compiler], cwd=output, input=candidate, env={"PATH": ""},
                                capture_output=True, timeout=30)
        require(result.returncode and not result.stdout, f"invalid start32 declaration accepted at {i}")
    changed = 0
    for i in range(len(raw)):
        try:
            startup.inspect_object(raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:])
        except ValueError:
            changed += 1
        else:
            raise AssertionError(f"changed startup object byte {i} accepted")
    for index, base in enumerate((0x100010, 0x180000, 0x200020)):
        s = dict(zip(startup.EXTERNAL, (0x400050, 0x34ea80, 0x43d000, 0x41f000, 0x34cf5d), strict=True))
        s = {name: value + 4096 * index for name, value in s.items()}
        defs = [f"--defsym={name}={address:#x}" for name, address in s.items()]
        s.update(_start=base, trap_0=base + startup.EXTENT, boot_flow_end=base + startup.EXTENT)
        s.update({name: base + offset for name, offset in startup.LOCAL.items()})
        linked, text = output / "linked.elf", output / "code.bin"
        run("ld", "-nostdlib", "-z", "noexecstack", *defs, f"-Ttext={base:#x}", "-o", linked, obj)
        run("objcopy", "-O", "binary", "--only-section=.text", linked, text)
        require(text.read_bytes() == startup.relocate(raw, s) == stack.bootstrap_prefix(s, bootstrap=True),
                "linked i386 prefix disagrees with decoder or relocation proof")
        for name in startup.EXTERNAL:
            try:
                startup.relocate(raw, {**s, name: 1 << 32})
            except ValueError:
                pass
            else:
                raise AssertionError(f"relocation lost high bits of {name}")
    return dict(status="PASS", compiler_sha256=startup.COMPILER, object_sha256=startup.OBJECT,
                linked_layouts=3, relocations=7, source_refusals=len(bad), changed_object_bytes=changed,
                overflow_refusals=15, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start32-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        print(json.dumps(suite(args.start32_compiler, Path(temporary)), sort_keys=True))
