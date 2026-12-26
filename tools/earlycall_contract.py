# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the early startup caller and its two fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.yabi"
COMPILER = "594f8f8a6af00774cce43e43eae4bd039ab4395290c63c62b05a2e5936f8164f"
OBJECT = "d02a6f21a4c9981bcb18e824be56d5e091897dbe50e9494088c38e8affc92670"
INITIALIZED_OBJECT = "c112c026b325631c5e021a0e3f9e8136e35251850f8079162be5aec17513cbfc"
SYMBOL = "native_disk_init_early_start"
ADMIT = "native_disk_init_descriptor_admit"
RESOURCES = "native_disk_init_boot_resources"
RECORDS = (
    (SYMBOL, [6, 6, 7, 7, 7], 1, 62),
    (ADMIT, [6, 6, 7], 1, 30),
    (RESOURCES, [7, 7, 7], 1, 62),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIAERW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 19))
    return bytes(data)


def inspect_object(raw, *, initialized=False):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Early-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Early-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Early-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Early-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Early-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == (INITIALIZED_OBJECT if initialized else OBJECT), "early startup implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images, symbols, raw, *, initialized=False):
    observed = inspect_object(raw, initialized=initialized)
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
                and section["data"] == metadata(), "linked Early-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked early startup body differs")
    return returns
