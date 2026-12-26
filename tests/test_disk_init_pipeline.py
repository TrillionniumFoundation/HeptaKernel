#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the two nested HIA coordinators with four host-only provider probes."""
import argparse
import ctypes as C
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import digest, require, run
import disk_init_pipeline as owner
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_pipeline_host.c"
LENGTHS = (4194304, 0x5df000 - 0x4d2000, 184320, 66792, 256, 4194304, 20480)
MASK = (1 << 64) - 1


def check(module, views, results, sizes=LENGTHS):
    fn = getattr(module, owner.contract.SYMBOL)
    calls = C.c_uint64.in_dll(module, "startup_calls")
    trace = ((C.c_uint64 * 7) * 4).in_dll(module, "startup_trace")
    statuses = (C.c_uint64 * 4).in_dll(module, "startup_status")
    calls.value = 0
    statuses[:] = results
    low, high, storage, output, control, disk, pages = [v.address for v in views]
    expected = []
    if sizes[2:] != LENGTHS[2:]:
        result = -22 & MASK
    else:
        pipeline = [
            [0, low, sizes[0], high, sizes[1], storage, 184320],
            [1, storage + 80, 184240, output + 656, 464, control, 256],
            [2, disk, 4194304, storage + 112, 83120, output, 66792],
            [3, storage + 112, 600, output, 66792, pages, 20480],
        ]
        for row, result in zip(pipeline, results, strict=True):
            expected.append(row)
            if result:
                break
    actual = fn(*(word for view, n in zip(views, sizes, strict=True) for word in (view.address, n)))
    require(actual == result and calls.value == len(expected) and
            [list(row) for row in trace[:calls.value]] == expected, "wrong pipeline status, order or arguments")


def compiler_controls(compiler, output):
    data = owner.SOURCE.read_bytes()
    changes = []
    for terminal in (owner.contract.EARLY, owner.contract.IMAGE):
        name = terminal.encode()
        changes += [(name, name[:i] + b"x" + name[i+1:]) for i in range(len(name))]
        changes += [(name, name[:-1]), (name, name + b"x")]
    changes += [(b"effects(privilege,read,write,trap)", b"effects(privilege,atomic,read,write,trap)"),
                (b"effects(privilege,atomic,read,write,trap)", b"effects(privilege,read,write,trap)"),
                (b"readbuf,readbuf,mutbuf", b"readbuf,mutbuf,mutbuf"),
                (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf")]
    controls = []
    for old, new in changes:
        require(old in data and old != new, "unchanged compiler control")
        controls.append(data.replace(old, new))
    template = """hia-asm.v1 hepta.hia.program.pipeline.v1 selfhost_elf
exports(check)
fn check({params}) -> (u64) effects(read,write,trap) entry(start)
block start({params})
  zero:u64 = const() {{"value":0}}
  ret(zero)
end
"""
    allowed = ("readbuf", "readbuf") + ("mutbuf",) * 5
    for types in product(("mutbuf", "readbuf"), repeat=7):
        if types != allowed:
            params = ",".join(f"p{i}:{typ}" for i, typ in enumerate(types))
            controls.append(template.format(params=params).encode())
    params = "a:readbuf,b:readbuf,c:mutbuf,d:mutbuf,e:mutbuf,f:mutbuf,g:mutbuf"
    for invalid in (params.rsplit(",", 1)[0], params + ",h:u64", params.replace("e:mutbuf", "e:u64")):
        controls.append(template.format(params=invalid).encode())
    minimal = template.format(params=params).encode()
    require(run(compiler.resolve(), input=minimal, cwd=output, env={"PATH": ""}), "missing valid seven-view ABI")
    for types, values in ((b"readbuf,mutbuf,mutbuf,mutbuf", b"a,c,d,e"),
                          (b"readbuf,readbuf,mutbuf,mutbuf,mutbuf", b"a,b,c,d,e")):
        controls.append(minimal.replace(b"fn check(", b"import helper(" + types + b") -> (u64) "
                        b"effects(read,write,trap)\nfn check(").replace(
                        b'const() {"value":0}', b'call(' + values + b') {"function":"helper"}'))
    for index, modified in enumerate(controls):
        proc = subprocess.run([compiler.resolve()], input=modified, cwd=output,
                              env={"PATH": ""}, capture_output=True, timeout=60)
        require(proc.returncode and not proc.stdout, f"unexpected compiler acceptance {index}")
    return len(controls)


def suite(output, args):
    objects = []
    for name, compiler, expected, source in (
            ("early", args.early_compiler, owner.initial.contract.COMPILER, owner.initial.SOURCE.read_bytes()),
            ("image", args.image_compiler, owner.prepare.contract.COMPILER, owner.prepare.SOURCE.read_bytes())):
        require(digest(compiler) == expected, "provider compiler changed")
        path = output / (name + ".o")
        path.write_bytes(run(compiler.resolve(), input=source, cwd=output, env={"PATH": ""}))
        objects.append(path)
    obj = owner.compile_owner(output, args.pipeline_compiler, *objects)
    library = output / "pipeline.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, *objects)
    lib = C.CDLL(str(library))
    fn = getattr(lib, owner.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 7
    fn.restype = C.c_uint64
    cases = dict(early_refusal=0, image_refusal=0, success=0, extents=0)
    words = (0, 1, 16, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    roots = [bytes([i + 1]) * n for i, n in enumerate(LENGTHS)]
    for guard_end in (True, False):
        views = [GuardedView(data, readonly=i < 2, guard_end=guard_end) for i, data in enumerate(roots)]
        try:
            for result in product(words, repeat=4):
                check(lib, views, result)
                cases["early_refusal" if any(result[:2]) else "image_refusal" if any(result[2:]) else "success"] += 1
            for i in range(2, 7):
                for bit in range(64):
                    changed = list(LENGTHS)
                    changed[i] ^= 1 << bit
                    check(lib, views, (0, 0, 0, 0), tuple(changed))
                    cases["extents"] += 1
            for low, high in product((1050711, 1050712, 1050713, LENGTHS[0]), (0, 1, 4096, LENGTHS[1])):
                check(lib, views, (0, 0, 0, 0), (low, high, *LENGTHS[2:]))
                cases["extents"] += 1
            for view, data in zip(views, roots, strict=True):
                view.check(data)
        finally:
            for view in views:
                view.close()
    cases["compiler_refusals"] = compiler_controls(args.pipeline_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("pipeline", "early", "image"):
        parser.add_argument(f"--{name}-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
