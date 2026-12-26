# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the image preparation caller and its two fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.jabi"
COMPILER = "c0ca0fa76695d0b3f51181e9cc0cfa4a2abe73c0fc808fa2c7211edac8401453"
OBJECT = "1d3e60f4009f0c25c99be51a1f5404398c9452932b89cb8ecbc79f4e42a0ef99"
SYMBOL = "native_disk_init_image_prepare"
EXEC = "native_disk_init_exec_result"
PAGES = "native_disk_init_pages_loader"
RECORDS = (
    (SYMBOL, [6, 7, 7, 7], 1, 30),
    (EXEC, [6, 7, 7], 1, 14),
    (PAGES, [7, 7, 7], 1, 30),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIAIMW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 18))
    return bytes(data)


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Image-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Image-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Image-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Image-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Image-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "image preparation implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images, symbols, raw):
    observed = inspect_object(raw)
    parsed = elf(raw)
    origin = symbols[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    wanted = bytearray(parsed["sections"][".text"]["data"])
    returns = []
    for relocation in observed["relocations"]:
        offset = relocation["offset"]
        after = origin + offset + 4
        returns.append(after)
        struct.pack_into("<i", wanted, offset, symbols[relocation["target"]] - after)
    for image in images:
        section = image["sections"][SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == metadata(), "linked Image-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked image preparation body differs")
    return returns
