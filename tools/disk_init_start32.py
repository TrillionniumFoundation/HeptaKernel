# SPDX-License-Identifier: GPL-2.0-only
"""Verify the HIA i386 entry object, its seven fixups and resolved bytes."""
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_start32.hepta"
SOURCE_SHA = "c7a4a9a24b39950b2e93571f880b6ff957114af9624775fd59c5fa36a61d861c"
LOCK = ROOT / "compatibility/hia-start32/toolchain-lock.json"
LOCK_SHA = "b30e0c1a133bfe7ad7972e1c140e323a69fc4d06eddae122388be56cebe481fa"
COMPILER = "67e2ba3bf51f7011b61883278a88c426904f0ff2e7e0d70ce9e3b13b839b7bef"
OBJECT = "28854757302c4e9580788a1b2d3d1ef2cadf02abcbfb1383313e49ae22ce667b"
TEXT = "e885d12c4d23710a843d53448316636cb29c240e70f3c8b44b1add115ebf8595"
ABI = ".hia.Babi"
ENTRY = "_start"
EXTENT = 96
LOCAL = {"protected32": 27, "boot_tables_ready": 42, "boot_transfer_site": 89}
EXTERNAL = ("boot_request", "gdt_ptr", "boot_top", "pml4", "native_disk_init_bootflow")
# Offsets point to the four-byte address, not the instruction opcode.
RELOCATIONS = ((3, 5, 0), (9, 5, 8), (16, 6, 0), (21, 1, 0), (38, 7, 0), (57, 8, 0), (90, 9, 0))
CONTRACT = struct.pack("<8s7Q", b"HIAS3201", 36, EXTENT, *LOCAL.values(), len(RELOCATIONS), 24)


def source_paths():
    return {Path(__file__).resolve(), SOURCE, LOCK}


def inspect_object(raw):
    require(sha256(raw).hexdigest() == OBJECT and struct.unpack_from("<HH", raw, 16) == (1, 62),
            "changed or non-relocatable startup object")
    parsed = elf(raw)
    sections = parsed["sections"]
    require(tuple(sections) == ("", ".text.boot", ".symtab", ".strtab", ".shstrtab",
                                ".note.GNU-stack", ".rela.text.boot", ABI),
            "startup section inventory changed")
    code, meta = sections[".text.boot"], sections[ABI]
    require((code["type"], code["flags"], code["alignment"], code["size"]) == (1, 6, 16, EXTENT)
            and sha256(code["data"]).hexdigest() == TEXT and
            (meta["type"], meta["flags"], meta["alignment"], meta["data"]) == (1, 0, 8, CONTRACT),
            "startup section flags, bytes or metadata changed")
    rows = parsed["records"]
    expected = [("", 0, 0, 0, 0), *((name, 0, 1, pos, 0) for name, pos in LOCAL.items()),
                (ENTRY, 18, 1, 0, EXTENT), *((name, 16, 0, 0, 0) for name in EXTERNAL)]
    require(sections[".symtab"]["info"] == 4 and sections[".symtab"]["link"] == 3 and
            [(row["name"], row["info"], row["section"], row["value"], row["size"]) for row in rows] == expected
            and not any(row["other"] for row in rows), "startup symbol binding differs")
    reloc = sections[".rela.text.boot"]
    require((reloc["type"], reloc["link"], reloc["info"], reloc["stride"]) == (4, 2, 1, 24) and
            reloc["size"] == len(RELOCATIONS) * 24, "startup relocation table changed")
    edges = []
    for (at, target, addend), triple in zip(RELOCATIONS, struct.iter_unpack("<QQq", reloc["data"]), strict=True):
        require(triple == (at, target << 32 | 10, addend) and code["data"][at:at+4] == bytes(4),
                "startup relocation changed")
        edges.append(dict(offset=at, symbol=rows[target]["name"], addend=addend))
    return code["data"], edges


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA and digest(LOCK) == LOCK_SHA,
            "wrong startup inputs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    inspect_object(raw)
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA,
            "unstable startup compiler or inputs")
    obj = output / "start32.o"
    obj.write_bytes(raw)
    return obj


def relocate(raw, s):
    text, edges = inspect_object(raw)
    require(all(s[name] == s[ENTRY] + offset for name, offset in LOCAL.items()),
            "local startup symbols moved")
    code = bytearray(text)
    for edge in edges:
        address = s[edge["symbol"]] + edge["addend"]
        require(0 < address < 1 << 32, "startup address out of range")
        struct.pack_into("<I", code, edge["offset"], address)
    return bytes(code)
