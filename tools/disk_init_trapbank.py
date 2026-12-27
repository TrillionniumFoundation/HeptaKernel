# SPDX-License-Identifier: GPL-2.0-only
"""Bind a relocatable HIA table of 256 x86-64 exception vectors."""
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_trap_direct as direct
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_trapbank.hepta"
SOURCE_SHA = "37b0ed09680c8eeed8400d486adead11e126b267f30d33c8e9f1bfccf4850fc7"
LOCK = ROOT / "compatibility/hia-trapbank/toolchain-lock.json"
LOCK_SHA = "ecdd635e595f9b3046eae17f79c7f415bcd7396b25b292e4c761253a3da028e0"
COMPILER = "19a126947fb2bbfe4f0fbdbf39a6388307c327af9423fb7dd7377955495e63d9"
OBJECT = "d1d3a7203400f551ddd0e9f8691cdfc722244d6cc47dd4384a96e9ed1e9e7b00"
ABI = ".hia.Cabi"
CONTRACT = struct.pack("<8s7Q", b"HIATBK01", 37, direct.CODE, 256,
                       sum(1 << i for i in direct.fault.ERROR_VECTORS), 56, 259, 2)
LABELS = (direct.MARKER, *direct.VECTORS, direct.END)


def source_paths():
    return {Path(__file__).resolve(), SOURCE, LOCK, *direct.source_paths()}


def inspect_object(raw):
    require(sha256(raw).hexdigest() == OBJECT and struct.unpack_from("<HH", raw, 16) == (1, 62),
            "changed or non-relocatable vector object")
    parsed = elf(raw)
    sections = parsed["sections"]
    require(tuple(sections) == ("", ".text.boot", ".symtab", ".strtab", ".shstrtab",
                                ".note.GNU-stack", ".rela.text.boot", ABI), "vector section inventory changed")
    code, meta = sections[".text.boot"], sections[ABI]
    require((code["type"], code["flags"], code["alignment"], code["size"]) == (1, 6, 1, direct.CODE)
            and (meta["type"], meta["flags"], meta["alignment"], meta["data"]) == (1, 0, 8, CONTRACT),
            "vector metadata or executable span changed")
    rows = parsed["records"]
    require(sections[".symtab"]["info"] == 259 and sections[".symtab"]["link"] == 3 and
            [row["name"] for row in rows] == ["", *LABELS, direct.STOP] and
            all(row["info"] == row["other"] == 0 and row["section"] == 1 for row in rows[1:259]) and
            rows[1]["value"] == 0 and rows[258]["value"] == direct.CODE and
            rows[259]["info"] == 16 and rows[259]["value"] == rows[259]["section"] == rows[259]["size"] == 0,
            "vector symbols differ")
    rel = sections[".rela.text.boot"]
    require((rel["type"], rel["link"], rel["info"], rel["stride"], rel["size"]) == (4, 2, 1, 24, 6144),
            "vector relocation table differs")
    directory = direct.DIRECTORY.pack(*(row["value"] for row in rows[2:259]))
    data = code["data"] + directory
    positions = direct.offsets(data)
    for i, (at, info, extra) in enumerate(struct.iter_unpack("<QQq", rel["data"])):
        end = positions[i+1]
        require(rows[i+2]["size"] == end - positions[i] and at == end - 4
                and info == 259 << 32 | 2 and extra == -4 and code["data"][at-1:end] == b"\xe9" + bytes(4),
                "expected a direct PC-relative jump to the IST1 gate")
    return data


def relocate(raw, base, target):
    data = bytearray(inspect_object(raw))
    require(0x100000 <= base and base + direct.CODE <= target < 0x400000, "invalid vector links")
    for end in direct.offsets(data)[1:]:
        struct.pack_into("<i", data, end - 4, target - (base + end))
    direct.verify(data, base, target)
    return bytes(data)


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA and digest(LOCK) == LOCK_SHA,
            "wrong vector inputs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    inspect_object(raw)
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and digest(compiler) == COMPILER
            and digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "unstable vector compilation")
    obj = output / "trapbank.o"
    obj.write_bytes(raw)
    return obj
