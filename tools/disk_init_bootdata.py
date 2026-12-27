# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the data-only HIA layout used by disk init."""
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_bootdata.hepta"
SOURCE_SHA = "906c064586068d056b042c2f192b839fcb4527abc67434659d63c0f5943ed1e3"
LOCK = ROOT / "compatibility/hia-bootdata/toolchain-lock.json"
LOCK_SHA = "cba1b442d073e501873fadf0f45f1ab609035a1de87f584e79f19a2bffd6d4c7"
COMPILER = "b281dbd31b4b4b2df03f44f9590a5a9ee15c8e8d4038f3589bc055293f7afe24"
BLANK = "a92dc2a2d84ef0fbc41b53af7ad1504395f2eac9355d1f40f2a8c8dad69c7222"
ABI = ".hia.Dabi"
CONTRACT = struct.pack("<8s7Q", b"HIADAT01", 38, 168, 157, 139264, 718520, 2560, 12)
DATA, MULTIBOOT, RO = 4096, 143360, 143376
# Object destinations in input byte order. Exclude the five high padding
# bytes of the last arguments word from both the source and the extent.
FIELDS = {
    "records": ("boot-records.bin", ((MULTIBOOT, 12), (DATA, 72), (RO, 10), (RO+16, 10),
                                     (RO+32, 2216), (DATA+80, 32))),
    "arguments": ("boot-arguments.bin", ((RO+2360, 128), (DATA+704, 8), (DATA+856, 16), (RO+2248, 107))),
    "framewords": ("entry-vectors.bin", ((RO+2488, 40),)),
    "stopwords": ("stop-vector.bin", ((RO+2528, 32),)),
    "pagetables": ("boot-tables.bin", ((DATA+126976, 12288),)),
}
SIZES = {name: sum(size for _, size in ranges) for name, (_, ranges) in FIELDS.items()}


def source_paths():
    return {Path(__file__).resolve(), SOURCE, LOCK}


def inputs(output):
    return {key: (output / name).read_bytes() for key, (name, _) in FIELDS.items()}


def validate(payload):
    require(set(payload) == set(SIZES) and all(type(payload[k]) is bytes and len(payload[k]) == size
                                               for k, size in SIZES.items()), "wrong layout buffers")


def source(payload):
    validate(payload)
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "wrong data layout inputs")
    data = data.removesuffix(b"blank\n")
    for field in FIELDS:
        raw = payload[field]
        words = struct.iter_unpack("<Q", raw + bytes(-len(raw) % 8))
        data += field.encode() + b"(" + ",".join(str(w[0]) for w in words).encode() + b")\n"
    return data


def inspect_object(raw, payload):
    validate(payload)
    blank = bytearray(raw)
    for name, (_, ranges) in FIELDS.items():
        pos = 0
        for dest, size in ranges:
            require(raw[dest:dest+size] == payload[name][pos:pos+size], f"wrong {name} at {dest}")
            blank[dest:dest+size] = bytes(size)
            pos += size
    # Pins every other byte including the section table, symbol values,
    # alignments, unused storage and zero-length handoff boundary.
    require(sha256(blank).hexdigest() == BLANK, "unexpected data layout outside the five buffers")
    obj = elf(raw)
    sections = obj["sections"]
    require(sections[ABI]["data"] == CONTRACT and not any(sec["flags"] & 4 and sec["size"]
            for sec in sections.values()) and not any(sec["type"] in (4, 9) for sec in sections.values())
            and len(obj["symbols"]) == 168 and sections[".symtab"]["info"] == 158
            and sections[".bss"]["type"] == 8 and sections[".bss"]["size"] == 718520,
            "layout contributes code, relocations or unknown symbols")
    return obj


def compile_owner(output, compiler, payload):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER, "wrong layout compiler")
    data = source(payload)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    inspect_object(raw, payload)
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and digest(compiler) == COMPILER
            and source(payload) == data, "unstable data layout compilation")
    (output / "runtime.hepta").write_bytes(data)
    obj = output / "runtime.o"
    obj.write_bytes(raw)
    return obj


def bind(image, symbols):
    sections = image["sections"]
    require(ABI in sections and "boot_flow_end" in symbols and "trap_0" in symbols and
            symbols["boot_flow_end"] == symbols["trap_0"], "data layout without native startup")
    meta = sections[ABI]
    require((meta["type"], meta["flags"], meta["alignment"], meta["data"]) ==
            (1, 0, 8, CONTRACT), "data layout ABI differs")
    for name, n, flags, alignment, address in (
            (".multiboot", 12, 2, 4, 0x100000),
            (".rodata", 2560, 2, 16, (sections[".text"]["address"] + sections[".text"]["size"] + 15) & -16),
            (".data", 139264, 3, 4096, 0x400000),
            (".bss", 720896, 3, 4096, 0x422000)):
        require(name in sections, "missing data region")
        row = sections[name]
        require((row["type"], row["size"], row["flags"], row["alignment"], row["address"]) ==
                (8 if name == ".bss" else 1, n, flags, alignment, address), f"changed {name} region")


def linked(image, symbols, obj):
    bind(image, symbols)
    for name in (".multiboot", ".data", ".rodata"):
        require(image["sections"][name]["data"] == obj["sections"][name]["data"],
                f"linked layout {name} differs")
    section_name = {2: ".data", 3: ".bss", 5: ".text", 6: ".rodata"}
    for name, row in obj["symbols"].items():
        require(name in image["symbols"] and name in symbols, f"missing layout symbol {name}")
        index, value = row["section"], row["value"]
        if index != 65521:
            target = image["sections"][section_name[index]]
            value += symbols["boot_flow_end"] if index == 5 else target["address"]
            index = target["index"]
        actual = image["symbols"][name]
        narrow = value & ((1 << image["bits"]) - 1)
        require(actual["section"] == index and actual["value"] == narrow and symbols[name] in (value, narrow)
                and actual["info"] == row["info"] and actual["other"] == actual["size"] == 0,
                f"wrong linked layout symbol {name}")


def proof_inputs(output):
    return source_paths() | {output / n for n, _ in FIELDS.values()} | {
        output / "runtime.hepta", output / "runtime.o"}


def metadata(output, images, symbols):
    require(not (output / "runtime.S").exists() and len(images) == 2 and
            {image["bits"] for image in images} == {32, 64}, "layout requires both ELF images and no assembly")
    payload = inputs(output)
    data = source(payload)
    require((output / "runtime.hepta").read_bytes() == data, "data layout source changed")
    raw = (output / "runtime.o").read_bytes()
    obj = inspect_object(raw, payload)
    for image in images:
        linked(image, symbols, obj)
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, object_sha256=sha256(raw).hexdigest(),
                blank_sha256=BLANK, expanded_sha256=sha256(data).hexdigest(),
                metadata_sha256=sha256(CONTRACT).hexdigest(), layout_symbols=len(obj["symbols"]),
                executable_bytes=sum(s["size"] for s in obj["sections"].values() if s["flags"] & 4),
                buffers={k: sha256(v).hexdigest() for k, v in payload.items()})
