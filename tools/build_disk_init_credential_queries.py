#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile an alternate frame bridge and link the 102-object disk-init guest."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "validation/fault-controls-runtime-20261226/runtime102-build-evidence.tar.gz"
BRIDGE = ROOT / "src/x86_vfs_frame_bridge.hepta"
QUERY = ROOT / "src/disk_init_credential_queries.inc.hepta"
PARENT = b"  branch zero_identity identity_zero(zero_raw,zero_context) exit_number(zero_raw,zero_user,zero_context,zero_number)\n"
COMPILER = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=90, **kwargs)
    require(result.returncode == 0 and not result.stderr, f"{args[0]}: {result.stderr!r}")
    return result.stdout


def providers(output):
    raw = ARCHIVE.read_bytes()
    require(digest(raw) == "200d4aafa4416abf11fa23fe520169a89977a1d2a08c184f8b307e36bd5c895e",
            "runtime102 capsule mismatch")
    directory = output / "native-objects"
    directory.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        def read(name):
            member = archive.getmember(name)
            require(member.isfile(), "expected regular file")
            return archive.extractfile(member).read()
        names = sorted(n for n in archive.getnames()
                       if n.startswith("native-objects/") and n.endswith(".o"))
        require(len(names) == 102 and names[26] == "native-objects/026-frame-bridge.o",
                "unexpected provider set")
        for i, name in enumerate(names):
            require(name.startswith(f"native-objects/{i:03d}-"), "provider order")
            (directory / Path(name).name).write_bytes(read(name))
        for name in ("runtime.S", "runtime.ld"):
            (output / name).write_bytes(read("candidate-build/" + name))
        require(read("candidate-build/inputs/0217-x86_vfs_frame_bridge.hepta") ==
                BRIDGE.read_bytes(), "frozen source mismatch")
    return sorted(directory.glob("*.o"))


def compose(parent, addition):
    require(parent.count(PARENT) == 1, "unexpected frame bridge")
    return parent.replace(PARENT, addition)


def compile_bridge(compiler, source):
    obj = run(compiler, input=source, env={"PATH": ""})
    require(obj.startswith(b"\x7fELF") and obj == run(compiler, input=source, env={"PATH": ""}),
            "failed reproducibility")
    return obj


def link(output, objects):
    run("cc", "-m64", "-c", "-nostdlib", "-fno-pie", output / "runtime.S",
        "-o", output / "runtime.o")
    elf = output / "guest.elf"
    image = output / "guest32.elf"
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", output / "runtime.ld", "-o", elf, output / "runtime.o", *objects)
    require(not run("nm", "-u", elf), "unresolved guest symbols")
    run("objcopy", "-O", "elf32-i386", elf, image)
    for section in (".multiboot", ".text", ".rodata", ".data"):
        for path in (elf, image):
            run("objcopy", "-O", "binary", "-j", section, path, str(path) + section)
        data = Path(str(elf) + section).read_bytes()
        require(data and data == Path(str(image) + section).read_bytes(), "guest section mismatch")
    run("ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o",
        output / "providers.so", *objects)


def build(compiler, output):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler.read_bytes()) == COMPILER, "disjoint compiler identity")
    output.mkdir(parents=True, exist_ok=False)
    objects = providers(output)
    parent = BRIDGE.read_bytes()
    require(compile_bridge(compiler, parent) == objects[26].read_bytes(),
            "cannot reproduce original frame bridge")
    source = compose(parent, QUERY.read_bytes())
    (output / "bridge.hepta").write_bytes(source)
    objects[26].write_bytes(compile_bridge(compiler, source))
    link(output, objects)
    return {"native_objects": len(objects), "original_bridge_reproduced": True,
            "full_linux_acceptance": "HOLD", "default_changed": False,
            "sha256": {p.name: digest(p.read_bytes()) for p in (
                objects[26], output / "bridge.hepta", output / "guest.elf", output / "guest32.elf")}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), sort_keys=True))
