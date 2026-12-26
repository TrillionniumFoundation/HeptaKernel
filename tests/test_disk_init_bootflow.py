#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the three HIA coordinators with six host-only provider probes."""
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
import disk_init_bootflow as owner
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_bootflow_host.c"
LENGTHS = (4194304, 0x5df000 - 0x4d2000, 184320, 67256, 256, 4194304, 20480, 54521856)
LOW, HIGH = 0xc01000, 0x4000000
MASK = (1 << 64) - 1


class Pair(C.Structure):
    _fields_ = [("status", C.c_uint64), ("tag", C.c_uint64)]


def check(module, views, results, sizes=LENGTHS, page=LOW, guard=None):
    fn = getattr(module, owner.contract.SYMBOL)
    calls = C.c_uint64.in_dll(module, "startup_calls")
    trace = ((C.c_uint64 * 7) * 6).in_dll(module, "startup_trace")
    statuses = (C.c_uint64 * 6).in_dll(module, "startup_status")
    calls.value = 0
    statuses[:] = results
    low, high, storage, output, control, disk, pages, arena = [v.address for v in views]
    C.c_uint64.from_address(storage + 57536).value = page
    expected = []
    if sizes[2:] != LENGTHS[2:]:
        result = -22 & MASK
    else:
        bootflow = [
            [0, low, sizes[0], high, sizes[1], storage, 184320],
            [1, storage + 80, 184240, output + 1120, 464, control, 256],
            [2, disk, 4194304, storage + 112, 83120, output + 464, 66792],
            [3, storage + 112, 600, output + 464, 66792, pages, 20480],
        ]
        for row, result in zip(bootflow, results[:4], strict=True):
            expected.append(row)
            if result:
                break
        else:
            if not (LOW <= page < HIGH and page % 4096 == 0):
                result = -22 & MASK
            else:
                expected.append([4, storage + 112, 69584, output, 1680, arena + page - LOW, 4096])
                result = results[4]
                if not result:
                    expected.append([5, 0, 0x4c1020, 0, 0, 0, 0])
                    result = results[5] & 0xffffffff
    lanes = [word for view, n in zip(views, sizes, strict=True) for word in (view.address, n)]
    if len(fn.argtypes) == 1:
        table = (C.c_uint64 * 16)(*lanes)
        if guard is None:
            actual = fn(table)
            require(list(table) == lanes, "boot vector changed")
        else:
            probe = GuardedView(bytes(table), readonly=True, guard_end=guard)
            try:
                actual = fn(probe.address)
                probe.check(bytes(table))
            finally:
                probe.close()
    else:
        actual = fn(*lanes)
    if isinstance(actual, Pair):
        require(actual.tag == int(result == 0), "wrong boot return tag")
        actual = actual.status
    require(actual == result and calls.value == len(expected) and
            [list(row) for row in trace[:calls.value]] == expected, "wrong bootflow status, order or arguments")


def compiler_controls(compiler, output, vector, pair):
    data = owner.source(vector, pair)
    changes = []
    for terminal in (owner.contract.EARLY, owner.contract.IMAGE, owner.contract.ENTRY):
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
    template = """hia-asm.v1 hepta.hia.program.bootflow.v1 selfhost_elf
exports(check)
fn check({params}) -> (u64) effects(read,write,trap) entry(start)
block start({params})
  zero:u64 = const() {{"value":0}}
  ret(zero)
end
"""
    if vector:
        controls.append(owner.source())
        template = template.replace("hepta.hia.program.bootflow.v1", "hepta.hia.program.bootvector.v1")
    if pair:
        controls.append(owner.source(True))
        template = template.replace("program.bootvector", "program.bootpair")
        controls.append(template.format(params="a:readbuf,b:readbuf,c:mutbuf,d:mutbuf,e:mutbuf,f:mutbuf,g:mutbuf,h:mutbuf").encode())
        template = template.replace("-> (u64)", "-> (u64,u64)").replace("ret(zero)", "ret(zero,zero)")
        controls += [data.replace(b"ret(reason,tag)", b"ret(reason)"),
                     data.replace(b"-> (u64,u64)", b"-> (u64,u32)"),
                     data.replace(b"-> (u64,u64)", b"-> (u32,u64)")]
    allowed = ("readbuf", "readbuf") + ("mutbuf",) * 6
    for types in product(("mutbuf", "readbuf"), repeat=8):
        if types != allowed:
            params = ",".join(f"p{i}:{typ}" for i, typ in enumerate(types))
            controls.append(template.format(params=params).encode())
    params = "a:readbuf,b:readbuf,c:mutbuf,d:mutbuf,e:mutbuf,f:mutbuf,g:mutbuf,h:mutbuf"
    for invalid in (params.rsplit(",", 1)[0], params + ",i:u64", params.replace("e:mutbuf", "e:u64")):
        controls.append(template.format(params=invalid).encode())
    minimal = template.format(params=params).encode()
    require(run(compiler.resolve(), input=minimal, cwd=output, env={"PATH": ""}), "missing valid eight-view ABI")
    for types, values in ((b"readbuf,mutbuf,mutbuf,mutbuf", b"a,c,d,e"),
                          (b"readbuf,readbuf,mutbuf,mutbuf,mutbuf", b"a,b,c,d,e")):
        controls.append(minimal.replace(b"fn check(", b"import helper(" + types + b") -> (u64) "
                        b"effects(read,write,trap)\nfn check(").replace(
                        b'const() {"value":0}', b'call(' + values + b') {"function":"helper"}'))
    if pair:
        # Eight inputs and eight locals occupy all sixteen entry slots.
        # The next local would overwrite an existing live block variable.
        extra = [f'  x{i}:u64 = const() {{"value":{i}}}\n'.encode() for i in range(8)]
        full = minimal.replace(b"  ret(", b"".join(extra[:7]) + b"  ret(")
        require(run(compiler.resolve(), input=full, cwd=output, env={"PATH": ""}), "valid slot limit refused")
        controls.append(full.replace(b"  ret(", extra[7] + b"  ret("))
    for index, modified in enumerate(controls):
        proc = subprocess.run([compiler.resolve()], input=modified, cwd=output,
                              env={"PATH": ""}, capture_output=True, timeout=60)
        require(proc.returncode and not proc.stdout, f"unexpected compiler acceptance {index}")
    return len(controls)


def suite(output, args):
    objects = []
    for name, compiler, expected, source in (
            ("early", args.early_compiler, owner.initial.contract.COMPILER, owner.initial.SOURCE.read_bytes()),
            ("image", args.image_compiler, owner.prepare.contract.COMPILER, owner.prepare.SOURCE.read_bytes()),
            ("entry", args.entry_compiler, owner.entry.contract.COMPILER, owner.entry.SOURCE.read_bytes())):
        require(digest(compiler) == expected, "provider compiler changed")
        path = output / (name + ".o")
        path.write_bytes(run(compiler.resolve(), input=source, cwd=output, env={"PATH": ""}))
        objects.append(path)
    pair = args.bootpair_compiler is not None
    vector = args.bootvector_compiler is not None or pair
    compiler = args.bootpair_compiler or args.bootvector_compiler or args.bootflow_compiler
    obj = owner.compile_owner(output, compiler, *objects, vector=vector, pair=pair)
    if vector:
        require((output / ("bootpair.hepta" if pair else "bootvector.hepta")).read_bytes() == owner.source(True, pair),
                "compiled vector source differs")
        try:
            owner.contract.inspect_object(obj.read_bytes())
        except ValueError:
            pass
        else:
            raise AssertionError("boot vector accepted as stack ABI")
    library = output / "bootflow.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, *objects)
    lib = C.CDLL(str(library))
    fn = getattr(lib, owner.contract.SYMBOL)
    fn.argtypes = [C.c_void_p] if vector else [C.c_void_p, C.c_size_t] * 8
    fn.restype = Pair if pair else C.c_uint64
    cases = dict(early_refusal=0, image_refusal=0, entry=0, extents=0, page_selection=0)
    words = (0, 1, 16, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    roots = [bytes([i + 1]) * n for i, n in enumerate(LENGTHS)]
    for guard_end in (True, False):
        views = [GuardedView(data, readonly=i < 2, guard_end=guard_end) for i, data in enumerate(roots)]
        try:
            if vector:
                check(lib, views, (0,) * 6, guard=guard_end)
                cases["vector_guards"] = cases.get("vector_guards", 0) + 1
            for result in product(words, repeat=5):
                check(lib, views, (*result, 0))
                cases["early_refusal" if any(result[:2]) else "image_refusal" if any(result[2:4]) else "entry"] += 1
            for i in range(2, 8):
                for bit in range(64):
                    changed = list(LENGTHS)
                    changed[i] ^= 1 << bit
                    check(lib, views, (0,) * 6, tuple(changed))
                    cases["extents"] += 1
            for low, high in product((1050711, 1050712, 1050713, LENGTHS[0]), (0, 1, 4096, LENGTHS[1])):
                check(lib, views, (0,) * 6, (low, high, *LENGTHS[2:]))
                cases["extents"] += 1
            for page in (LOW, LOW + 4096, HIGH - 4096, 0, LOW - 4096, LOW + 1, HIGH - 1, HIGH,
                         LOW + (1 << 32), LOW + (1 << 63), MASK, *(LOW ^ (1 << i) for i in range(64))):
                for image in (0, MASK):
                    for returned in words:
                        check(lib, views, (0, 0, 0, image, 0, returned), page=page)
                        cases["page_selection"] += 1
            C.c_uint64.from_address(views[2].address + 57536).value = int.from_bytes(roots[2][57536:57544], "little")
            for view, data in zip(views, roots, strict=True):
                view.check(data)
        finally:
            for view in views:
                view.close()
    cases["compiler_refusals"] = compiler_controls(compiler, output, vector, pair)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    entry = parser.add_mutually_exclusive_group(required=True)
    entry.add_argument("--bootflow-compiler", type=Path)
    entry.add_argument("--bootvector-compiler", type=Path)
    entry.add_argument("--bootpair-compiler", type=Path)
    for name in ("early", "image", "entry"):
        parser.add_argument(f"--{name}-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
