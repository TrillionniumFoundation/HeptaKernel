# SPDX-License-Identifier: GPL-2.0-only
"""Bind the exact ELF page + loader call graph and contract 11 metadata."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
from hia_link_scalar_support import elf

SYMBOL = "native_disk_init_pages_loader"
PAGES = "native_disk_init_pages_start"
VIEWS = "native_disk_init_loader_views"
SECTION = ".hia.labi"
COMPILER = "44f831c42b85aa82549b02705f5aab3a9d36311b711c7340697fb190f732f2e6"
OBJECT = "3cbafcfa2e05ac14faa31302d070accbc62601c8ae732f3c87d93f2accb87f8f"
PAGE_OBJECT = "5109d973c39b7b909445aadce23eaf1668242a9f11410e55a216d1eb27a874e3"
VIEW_OBJECT = "50c41ec50b6c21f4a18c672452d61bac6d3a5ee4ae0f24075cfba33ce58d6b62"


def metadata():
    # Each parameter is a borrowed mutable view (type 7) in two registers.
    rows = ((SYMBOL, 3, 30), (PAGES, 3, 14), (VIEWS, 2, 30))
    data = bytearray(struct.pack("<8s3Q", b"HIALDW01", 1, len(rows), 320))
    for index, (name, arity, effects) in enumerate(rows, 2):
        slots = [7] * arity + [0] * (16 - arity)
        data.extend(struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), arity, 1,
                                effects, *slots, name.encode(), index, int(index != 2), 11))
    return bytes(data)


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Load-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Load-call metadata differs")
    symbols = parsed["records"]
    require(len(symbols) == 5 and [row["name"] for row in symbols[2:]] == [SYMBOL, PAGES, VIEWS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Load-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Load-call imports")
    text = sections[".text"]["data"]
    offsets = []
    for n, (at, info, addend) in enumerate(struct.iter_unpack("<QQq", rel["data"]), 3):
        require(info == (n << 32) | 4 and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Load-call relocation")
        offsets.append(at)
    require(offsets[0] < offsets[1] < symbols[2]["value"] and sha256(raw).hexdigest() == OBJECT,
            "Load-call machine implementation differs")
    return dict(pages_return=offsets[0] + 4, loader_return=offsets[1] + 4,
                metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images):
    expected = metadata()
    for image in images:
        section = image["sections"][SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == expected, "linked Load-call metadata differs")
