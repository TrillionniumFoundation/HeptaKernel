#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the isolated twelve- and fourteen-value private calls, block edges and public limits."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import digest, require, run
import compact_frames as frames
import rebuild_disk_init_compact as rebuild

MASK = (1 << 64) - 1
HEADER = "hia-asm.v1 hepta.hia.program.compact{slots}.v1 selfhost_elf"


def program(n, slots=12):
    args = ",".join(["x"] + [f"v{i}" for i in range(1, n)])
    params = ",".join(f"p{i}:u64" for i in range(n))
    moved = ",".join(f"p{i}" for i in reversed(range(n)))
    block_params = ",".join(f"s{i}:u64" for i in range(n))
    lines = [HEADER.format(slots=slots), "exports(caller)",
             "fn caller(x:u64) -> (u64) effects(read,write,trap) entry(start)", "block start(x:u64)"]
    for i in range(1, n):
        lines.append(f'  v{i}:u64 = const() {{"value":{i}}}')
    lines += [f'  output:u64 = call({args}) {{"function":"worker"}}', "  ret(output)", "end",
              f"fn worker({params}) -> (u64) effects(read,write,trap) entry(start)",
              f"block start({params})", f"  jump fold({moved})", f"block fold({block_params})",
              '  scale:u64 = const() {"value":257}']
    value = "s0"
    for i in range(1, n):
        lines.extend([f"  product{i}:u64 = int.mul.wrap({value},scale)",
                      f"  sum{i}:u64 = int.add.wrap(product{i},s{i})"])
        value = f"sum{i}"
    lines.extend([f"  ret({value})", "end", ""])
    return "\n".join(lines).encode()


def check(compiler, output, slots=12):
    require(slots in (12, 14), "unknown private frame layout")
    path, inputs = (rebuild.LOCK14, rebuild.EXTRA14) if slots == 14 else (rebuild.LOCK12, rebuild.EXTRA12)
    lock = json.loads(rebuild.checked(ROOT / path, inputs[path]))
    require(digest(compiler) == lock["compiler_sha256"], "unexpected compact compiler")
    header = HEADER.format(slots=slots)
    count = 0
    for n in range(1, slots + 1):
        data = program(n, slots)
        raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
        previous = run(compiler, input=data.replace(f".compact{slots}.v1".encode(), b".disjoint.v1"), cwd=output, env={"PATH": ""})
        comparison = frames.compare(raw, previous, data, slots=slots)
        require(comparison["ordinary_metadata_identical"] and comparison["private_frame_reduction_bytes"] == 576 - (slots + 1) * 16
                and comparison["current"]["private_result_offset"] == slots * 16, "unexpected compact frame layout")
        obj = output / f"test-{n}.o"
        library = output / f"test-{n}.so"
        obj.write_bytes(raw)
        run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-z,noexecstack", obj, "-o", library)
        fn = C.CDLL(str(library)).caller
        fn.argtypes, fn.restype = [C.c_uint64], C.c_uint64
        for x in (0, 1, 2**32 - 1, 2**32, 2**63, MASK):
            expected = 0
            for value in [*reversed(range(1, n)), x]:
                expected = (expected * 257 + value) & MASK
            require(fn(x) == expected, "wrong private argument, block edge or result")
            count += 1
    # Each change is a distinct compiler rejection, including a public five-scalar
    # signature that would otherwise fit in the existing SysV register limit.
    public = "a:u64,b:u64,c:u64,d:u64,e:u64"
    bad = [program(slots + 1, slots), program(16, slots), program(1, slots).replace(b"exports(caller)", b"exports(caller,worker)")
           .replace(b"worker(p0:u64)", b"worker(p0:u64,extra:u64)"),
           (f"{header}\nexports(test)\nfn test({public}) -> (u64) effects(read,write,trap) entry(start)\n"
            f"block start({public})\n  ret(a)\nend\n").encode(),
           (f"{header}\nexports(test)\nfn test(x:u64) -> (u64,u64) effects(read,write,trap) entry(start)\n"
            "block start(x:u64)\n  ret(x,x)\nend\n").encode()]
    for index, body in enumerate(bad):
        proc = subprocess.run([compiler], input=body, capture_output=True, env={"PATH": ""}, cwd=output, timeout=60)
        require(proc.returncode and not proc.stdout, f"accepted invalid compact{slots} case {index}")
    return dict(status="PASS", native_calls=count, compiler_refusals=len(bad), compiler_sha256=digest(compiler))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--compact14", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(check(args.compiler.resolve(strict=True), Path(tmp), 14 if args.compact14 else 12), sort_keys=True))
