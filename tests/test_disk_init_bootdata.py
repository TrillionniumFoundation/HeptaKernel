#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the native data-only layout compiler with unrelated input patterns."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_bootdata as layout
from disk_init_boot_observe import require, run


def invalid_sources():
    src = layout.SOURCE.read_bytes()
    for line in src.splitlines(keepends=True):
        yield src.replace(line, b"")
        yield src.replace(line, line * 2)
        if line.startswith((b"writable", b"reserve", b"handoff", b"readonly", b"absolute")):
            yield src.replace(line, re.sub(rb",\d+\)", b",18446744073709551616)", line))
            yield src.replace(line, re.sub(rb'"[^"]+"', b'""', line))
            if b"USER_CODE" not in line:
                yield src.replace(line, re.sub(rb'"[^"]+"', b'"USER_CODE"', line))
    limits = {b"writable": 139264, b"reserve": 718520, b"handoff": 0, b"readonly": 2560}
    for kind, limit in limits.items():
        key = kind + rb'\("[^"]+",'
        yield re.sub(rb"(" + key + rb")\d+", lambda m: m[1] + str(limit+1).encode(), src, 1)
    yield src.replace(b'publish\nwritable("boot_request",80)', b'publish\nabsolute("boot_request",80)')
    yield src.replace(b'"USER_CODE"', b'"' + b"X" * 65 + b'"')
    filled = layout.source({k: bytes(v) for k, v in layout.SIZES.items()})
    for line in filled.splitlines(keepends=True)[-5:]:
        for changed in (b"", line * 2, line.replace(b"0,", b"", 1), line.replace(b"0,", b"0,1,", 1),
                        line.replace(b"0,", b"18446744073709551616,", 1)):
            yield filled.replace(line, changed)
        if line.startswith(b"arguments"):
            yield filled.replace(line, line[:-3] + b"16777216)\n")


def suite(compiler, output):
    compiler = compiler.resolve(strict=True)
    blank = run(compiler, input=layout.SOURCE.read_bytes(), cwd=output, env={"PATH": ""})
    for pattern in (0, 1, 2):
        payload = {key: bytes((pattern * (i * 29 + n * 17 + 1)) & 255 for i in range(size))
                   for n, (key, size) in enumerate(layout.SIZES.items())}
        raw = layout.compile_owner(output, compiler, payload).read_bytes()
        if not pattern:
            require(blank == raw, "nonzero blank storage")
        require((output / "runtime.hepta").read_bytes() == layout.source(payload), "expanded source differs")
    obj = layout.inspect_object(raw, payload)
    offsets = {0, len(raw)-1}
    for section in obj["sections"].values():
        if section["type"] != 8 and section["size"]:
            offsets.update(section["offset"] + n for n in (0, section["size"] // 2, section["size"]-1))
    for _, ranges in layout.FIELDS.values():
        for dest, size in ranges:
            offsets.update((dest-1, dest, dest+size//2, dest+size-1, dest+size))
    table = obj["sections"][".symtab"]["offset"]
    offsets.update(table + i * 24 + delta for i in range(169) for delta in (0, 4, 6, 8, 16))
    for offset in offsets:
        changed = bytearray(raw)
        changed[offset] ^= 1
        try:
            layout.inspect_object(changed, payload)
        except ValueError:
            pass
        else:
            raise AssertionError(f"altered layout at {offset} accepted")
    for index, candidate in enumerate(invalid_sources(), 1):
        result = subprocess.run([compiler], cwd=output, input=candidate, env={"PATH": ""},
                                capture_output=True, timeout=30)
        require(result.returncode > 0 and not result.stdout,
                f"invalid data layout input {index} not refused cleanly, return={result.returncode}")
    return dict(status="PASS", compiler_sha256=layout.COMPILER, blank_sha256=layout.BLANK,
                symbols=168, patterns=3, source_refusals=index, object_refusals=len(offsets),
                payload_bytes=sum(layout.SIZES.values()), executable_bytes=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootdata-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(suite(args.bootdata_compiler, Path(temp)), sort_keys=True))
