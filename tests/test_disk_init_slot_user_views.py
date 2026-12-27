#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise both overlap directions, then the selected file profile with slot 75."""
import argparse
import ctypes as C
import importlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import digest, require, run
import disk_init_slot_user_views as slot
import test_disk_init_compat_matrix as matrix
from virtio_blk_legacy_support import elf

# First edge swaps two complete views. The second transfers the same
# views in order. A logical-ID disjointness check would corrupt the swap.
PROGRAM = b"""hia-asm.v1 hepta.hia.program.slotuedge.v1 selfhost_elf
exports(test_slots)
fn test_slots(v0:readbuf,v1:readbuf) -> (u64) effects(read,trap) entry(b0)
block b0(v0:readbuf,v1:readbuf)
  jump b1(v1,v0)
block b1(v2:readbuf,v3:readbuf)
  jump b2(v2,v3)
block b2(v4:readbuf,v5:readbuf)
  v6:usize = buffer.len(v4)
  v7:usize = buffer.len(v5)
  v8:u64 = int.cast(v6) {"mode":"wrap"}
  v9:u64 = int.cast(v7) {"mode":"wrap"}
  v10:u64 = int.sub.wrap(v8,v9)
  ret(v10)
end
"""


def reject(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError:
        return 1
    raise AssertionError("unsafe slot remapping accepted")


def probe(directory, short_compiler, compiler):
    def compile_with(mode, tool):
        return run(tool, input=PROGRAM.replace(b".slotuedge.", b"." + mode + b"."),
                   cwd=directory, env={"PATH": ""})
    previous = compile_with(b"shortuser", short_compiler)
    staged = compile_with(b"slotuser", compiler)
    active = compile_with(b"slotuedge", compiler)
    proof = dict(slot.slots.compare(previous, staged))
    change = dict(slot.edges.compare(staged, active, abi=".hia.uabi", forward=True))
    require(proof["loads"] and change["edges"] == 1 and change["words"] == 4,
            "expected one staged swap and one direct edge")
    count = reject(slot.edges.compare, staged, active, abi=".hia.uabi")
    section = slot.short.frames.elf(staged)["sections"][".text"]
    code = list(slot.short.frames.decode(section["data"], 0, shutil.which("objdump")).values())
    size = slot.edges.frame_size([row.raw for row in code], 0)
    pos = next(i-1 for i, row in enumerate(code) if slot.edges.displacement(row.raw, 0x89) == -size)
    # Use the same ordered stores for a deliberately unsafe direct swap.
    raw = [row.raw for row in code[pos:pos+17]]
    unsafe = [word for i in range(4) for word in (raw[2*i], raw[9+2*i])] + [raw[-1]]
    count += reject(slot.edges.copy_words, raw, unsafe, 0, 0, size, forward=True)
    # Change only one source displacement to an adjacent, allocated word.
    # The aligned instructions still decode, but the reaching store differs.
    source = code[pos]
    require(slot.edges.displacement(source.raw, 0x8b) == -48, "swap source")
    wrong = bytearray(staged)
    wrong[section["offset"] + source.following - 1] = 0xe0
    count += reject(slot.slots.compare, previous, bytes(wrong))
    path = directory / "probe.o"
    path.write_bytes(active)
    shared = directory / "probe.so"
    run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared, path)
    probe_fn = C.CDLL(str(shared)).test_slots
    probe_fn.argtypes = [C.c_void_p, C.c_uint64] * 2
    probe_fn.restype = C.c_uint64
    x, y = C.create_string_buffer(64), C.create_string_buffer(64)
    for i in range(64):
        for j in range(64):
            require(probe_fn(x, i, y, j) == (j-i) % (1 << 64), "swapped view lengths changed")
    return count


def exercise(base, short_compiler, compiler, directory):
    require(digest(compiler) == slot.COMPILER and digest(short_compiler) == slot.user.COMPILER,
            "wrong slot compiler pair")
    rejected = probe(directory, short_compiler, compiler)
    report = matrix.verify(base)
    image = base / "image"
    info = report["link"]["file_operations"]
    profile = info.get("profile", "mknod")
    native = directory / "native"
    native.mkdir()
    paths = sorted((image / "native").glob("*.o"))
    original = paths[75].read_bytes()
    paths[75] = native / slot.user.NAME
    paths[75].write_bytes(original)
    (directory / "task.hepta").write_bytes((image / "task.hepta").read_bytes())
    slot.user.provider(directory, paths, short_compiler, info)
    rejected += reject(slot.provider, directory, paths, short_compiler, short_compiler, info)
    selected = slot.provider(directory, paths, short_compiler, compiler, info)
    objects = []
    for name, expected in report["providers"].items():
        candidates = [p for p in image.rglob(name) if p.name == name and digest(p) == expected]
        require(candidates, "missing linked provider")
        objects.append(paths[75] if name == slot.user.NAME else candidates[0])
    require(objects.count(paths[75]) == 1, "slot 75 substitution")
    shared = directory / "providers.so"
    run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared, *objects)
    host = elf(shared.read_bytes())
    details = slot.metadata(directory, [host, host], info)
    require(details["object_sha256"] == selected, "selected slot object")
    for path in sorted((paths[75].parent / "slots").iterdir()):
        old = path.read_bytes()
        try:
            wrong = bytearray(old)
            index = elf(old)["sections"][".text"]["offset"] if path.suffix == ".o" else 0
            wrong[index] ^= 1
            path.write_bytes(wrong)
            rejected += reject(slot.metadata, directory, [host, host], info)
        finally:
            path.write_bytes(old)
    program = paths[75].with_suffix(".hepta").read_bytes()
    for old, new in ((b"native_disk_init_usercopy(", b"native_disk_init_unknown("),
                     (b"native_disk_init_vm_frame(mutbuf,", b"native_disk_init_vm_frame(readbuf,")):
        require(old in program, "terminal not found")
        result = subprocess.run([compiler], input=program.replace(old, new, 1), capture_output=True,
                                cwd=directory, env={"PATH": ""}, timeout=30)
        require(result.returncode == 2 and not result.stdout, "privileged signature admitted")
        rejected += 1
    module = importlib.import_module("test_disk_init_" + profile)
    checks = module.host_checks(shared)
    require(checks["frames"] == matrix.FILE_COUNTS[profile][0], "file profile coverage")
    return dict(status="PASS", profile=profile, frames=checks["frames"], swapped_view_calls=4096,
                objects=len(objects), rejected=rejected, text_savings=details["text_savings"],
                proof=details["slots"]["assignment"], full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--short-user-views-compiler", type=Path, required=True)
    parser.add_argument("--slot-user-views-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="slot-user-") as tmp:
        print(json.dumps(exercise(args.build.resolve(), args.short_user_views_compiler.resolve(),
                                  args.slot_user_views_compiler.resolve(), Path(tmp)), sort_keys=True))
