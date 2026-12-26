#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise disjoint early roots and the exact 33-byte admission terminal check."""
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
import disk_init_early_start as owner
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_early_start_host.c"
LENGTHS = (4194304, 0x5df000 - 0x4d2000, 184320, 464, 256)
MASK = (1 << 64) - 1


def check(module, views, results, sizes=LENGTHS):
    fn = getattr(module, owner.contract.SYMBOL)
    calls = C.c_uint64.in_dll(module, "startup_calls")
    trace = ((C.c_uint64 * 7) * 3).in_dll(module, "startup_trace")
    statuses = (C.c_uint64 * 3).in_dll(module, "startup_status")
    calls.value = 0
    statuses[:] = results
    low, high, storage, log, device = [v.address for v in views]
    expected = []
    if not 1050712 <= sizes[0] <= LENGTHS[0] or sizes[2:] != LENGTHS[2:]:
        result = -22 & MASK
    else:
        expected.append([0, low + sizes[0] - 2136, 2136, storage + 151552, 4248, storage, 72])
        if not results[0]:
            expected.append([1, low, 1048576, high, sizes[1], storage + 80, 184240])
            if not results[1]:
                expected.append([2, storage + 80, 184240, log, 464, device, 256])
        result = results[0] or results[1] or results[2]
    actual = fn(*(word for view, n in zip(views, sizes, strict=True) for word in (view.address, n)))
    require(actual == result and calls.value == len(expected) and
            [list(row) for row in trace[:calls.value]] == expected, "wrong early status, order or arguments")


def compiler_controls(compiler, output):
    data = owner.SOURCE.read_bytes()
    name = owner.contract.ADMIT.encode()
    changes = [(name, name[:i] + b"x" + name[i+1:]) for i in range(len(name))]
    changes += [(name, name[:-1]), (name, name + b"x"), (owner.contract.RESOURCES.encode(), b"other"),
                (b"effects(privilege,read,write,trap)", b"effects(privilege,atomic,read,write,trap)"),
                (b"effects(privilege,atomic,read,write,trap)", b"effects(privilege,read,write,trap)"),
                (b"readbuf,readbuf,mutbuf", b"readbuf,mutbuf,mutbuf"),
                (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf")]
    controls = []
    for old, new in changes:
        require(old in data and old != new, "unchanged compiler control")
        controls.append(data.replace(old, new))
    template = """hia-asm.v1 hepta.hia.program.earlycall.v1 selfhost_elf
exports(check)
fn check({params}) -> (u64) effects(read,write,trap) entry(start)
block start({params})
  zero:u64 = const() {{"value":0}}
  ret(zero)
end
"""
    allowed = ("readbuf", "readbuf", "mutbuf", "mutbuf", "mutbuf")
    for types in product(("mutbuf", "readbuf"), repeat=5):
        if types != allowed:
            params = ",".join(f"p{i}:{typ}" for i, typ in enumerate(types))
            controls.append(template.format(params=params).encode())
    params = "a:readbuf,b:readbuf,c:mutbuf,d:mutbuf,e:mutbuf"
    for invalid in (params.rsplit(",", 1)[0], params + ",f:u64", params.replace("e:mutbuf", "e:u64")):
        controls.append(template.format(params=invalid).encode())
    minimal = template.format(params=params).encode()
    require(run(compiler.resolve(), input=minimal, cwd=output, env={"PATH": ""}), "missing valid five-view ABI")
    controls.append(minimal.replace(b"fn check(", b"import helper(readbuf,readbuf,mutbuf,mutbuf) -> (u64) "
                                    b"effects(read,write,trap)\nfn check(").replace(
                                    b'const() {"value":0}', b'call(a,b,c,d) {"function":"helper"}'))
    for index, modified in enumerate(controls):
        proc = subprocess.run([compiler.resolve()], input=modified, cwd=output,
                              env={"PATH": ""}, capture_output=True, timeout=60)
        require(proc.returncode and not proc.stdout, f"unexpected compiler acceptance {index}")
    return len(controls)


def suite(output, args):
    objects = []
    for name, compiler, expected, source in (
            ("admit", args.admit_compiler, owner.admit.contract.COMPILER, owner.admit.SOURCE.read_bytes()),
            ("snapcall", args.snapcall_compiler, owner.snapshot.contract.COMPILER, owner.snapshot.source(True))):
        require(digest(compiler) == expected, "provider compiler changed")
        path = output / (name + ".o")
        path.write_bytes(run(compiler.resolve(), input=source, cwd=output, env={"PATH": ""}))
        objects.append(path)
    obj = owner.compile_owner(output, args.early_compiler, *objects)
    library = output / "early.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, objects[0])
    lib = C.CDLL(str(library))
    fn = getattr(lib, owner.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 5
    fn.restype = C.c_uint64
    cases = dict(descriptor_refused=0, admission_refused=0, resources=0, extents=0)
    words = (0, 1, 16, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    roots = [bytes([i + 1]) * n for i, n in enumerate(LENGTHS)]
    for guard_end in (True, False):
        views = [GuardedView(data, readonly=i < 2, guard_end=guard_end) for i, data in enumerate(roots)]
        try:
            for result in product(words, repeat=3):
                check(lib, views, result)
                cases["descriptor_refused" if result[0] else "admission_refused" if result[1] else "resources"] += 1
            for i in (0, 2, 3, 4):
                for bit in range(64):
                    changed = list(LENGTHS)
                    changed[i] ^= 1 << bit
                    check(lib, views, (0, 0, 0), tuple(changed))
                    cases["extents"] += 1
            for low, high in product((1050711, 1050712, 1050713, LENGTHS[0]), (0, 1, 4096, LENGTHS[1])):
                check(lib, views, (0, 0, 0), (low, high, *LENGTHS[2:]))
                cases["extents"] += 1
            for view, data in zip(views, roots, strict=True):
                view.check(data)
        finally:
            for view in views:
                view.close()
    cases["compiler_refusals"] = compiler_controls(args.early_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("early", "admit", "snapcall"):
        parser.add_argument(f"--{name}-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
