#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the four-view image wrapper, real page coordinator and short-circuit behavior."""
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
import disk_init_image_prepare as prepare
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_image_prepare_host.c"
LENGTHS = (4194304, 83120, 66792, 20480)
MASK = (1 << 64) - 1


def check(lib, views, execute, load, retire, sizes=LENGTHS):
    trace = (C.c_uint64 * 19).in_dll(lib, "image_trace")
    values = (C.c_uint64 * 3).in_dll(lib, "image_results")
    values[:] = execute, load, retire
    trace[:] = [0] * 19
    fn = getattr(lib, prepare.contract.SYMBOL)
    disk, early, late, pages = [view.address for view in views]
    expected = [0] * 19
    result = -22 & MASK
    if sizes[3] == LENGTHS[3]:
        expected[:7] = [1, disk, sizes[0], early, sizes[1], late, sizes[2]]
        if sizes == LENGTHS:
            result = execute
            if not execute:
                expected[7:14] = [1, early, 512, late, 66792, pages, 20480]
                result = load
                if not load:
                    expected[14:] = [1, early, 600, late, 66792]
                    result = retire
    actual = fn(disk, sizes[0], early, sizes[1], late, sizes[2], pages, sizes[3])
    require(actual == result and list(trace) == expected, "stack argument or provider ordering differs")


def compiler_controls(compiler, directory):
    data = prepare.SOURCE.read_bytes()
    changes = [(b"native_disk_init_pages_loader", b"native_disk_init_wrong"),
               (b"effects(privilege,read,write,trap)", b"effects(read,write,trap)"),
               (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
               (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf"),
               (b"pages_loader(mutbuf,mutbuf,mutbuf) -> (u64)", b"pages_loader(mutbuf,mutbuf,mutbuf) -> (u32)"),
               (b"exec_result(readbuf,mutbuf,mutbuf)", b"exec_result(readbuf,mutbuf,mutbuf,mutbuf)"),
               (b"effects(read,write,trap)", b"effects(privilege,read,write,trap)")]
    controls = []
    for old, new in changes:
        require(old in data, "missing compiler control")
        controls.append(data.replace(old, new, -1 if old.startswith(b"native_") else 1))
    # Minimal exports isolate the signature test from block/loan matching.
    template = """hia-asm.v1 hepta.hia.program.imagecall.v1 selfhost_elf
exports(check)
fn check({params}) -> (u64) effects(read,write,trap) entry(start)
block start({params})
  zero:u64 = const() {{"value":0}}
  ret(zero)
end
"""
    for types in product(("mutbuf", "readbuf"), repeat=4):
        if types != ("readbuf", "mutbuf", "mutbuf", "mutbuf"):
            params = ",".join(f"p{i}:{typ}" for i, typ in enumerate(types))
            controls.append(template.format(params=params).encode())
    for params in ("a:readbuf,b:mutbuf,c:mutbuf", "a:readbuf,b:mutbuf,c:mutbuf,d:u64",
                   "a:readbuf,b:mutbuf,c:mutbuf,d:mutbuf,e:u64"):
        controls.append(template.format(params=params).encode())
    params = "a:readbuf,b:mutbuf,c:mutbuf,d:mutbuf"
    minimal = template.format(params=params).encode()
    require(run(compiler.resolve(), input=minimal, cwd=directory, env={"PATH": ""}), "missing valid signature")
    controls.append(minimal.replace(b"fn check(", b"import helper(readbuf,mutbuf,mutbuf,mutbuf) -> (u64) "
                                    b"effects(read,write,trap)\nfn check(").replace(
                                    b'const() {"value":0}', b'call(a,b,c,d) {"function":"helper"}'))
    for index, modified in enumerate(controls):
        result = subprocess.run([compiler.resolve()], input=modified, cwd=directory,
                                env={"PATH": ""}, capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, f"unexpected image compiler acceptance {index}")
    return len(controls)


def suite(output, args):
    objects = []
    for name, compiler, expected, source in (
            ("import", args.import_compiler, prepare.execute.COMPILER, prepare.execute.source(True)),
            ("pages", args.pages_compiler, prepare.pages.contract.COMPILER, prepare.pages.SOURCE.read_bytes())):
        require(digest(compiler) == expected, "provider compiler changed")
        path = output / (name + ".o")
        path.write_bytes(run(compiler.resolve(), input=source, cwd=output, env={"PATH": ""}))
        objects.append(path)
    owner = prepare.compile_owner(output, args.image_compiler, *objects)
    library = output / "image.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, owner, objects[1])
    lib = C.CDLL(str(library))
    fn = getattr(lib, prepare.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 4
    fn.restype = C.c_uint64
    cases = dict(exec_refused=0, pages_refused=0, retired=0, invalid=0)
    words = (0, 1, 16, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    roots = [bytes([i + 1]) * n for i, n in enumerate(LENGTHS)]
    for guard_end in (True, False):
        views = [GuardedView(data, readonly=i == 0, guard_end=guard_end) for i, data in enumerate(roots)]
        try:
            for first, second, third in product(words, repeat=3):
                check(lib, views, first, second, third)
                cases["exec_refused" if first else "pages_refused" if second else "retired"] += 1
            for i, size in enumerate(LENGTHS):
                for bit in range(64):
                    changed = list(LENGTHS)
                    changed[i] = size ^ (1 << bit)
                    check(lib, views, 0, 0, 0, tuple(changed))
                    cases["invalid"] += 1
            for view, data in zip(views, roots, strict=True):
                view.check(data)
        finally:
            for view in views:
                view.close()
    cases["compiler_refusals"] = compiler_controls(args.image_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(owner),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "import", "pages"):
        parser.add_argument(f"--{name}-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
