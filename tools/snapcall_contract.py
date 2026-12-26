# SPDX-License-Identifier: GPL-2.0-only
"""Bind the six resource imports and the one atomic read terminal."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

SECTION = ".hia.sabi"
COMPILER = "27f96925daeb6a4efe8bdb6caf3327e344283d87e8670a3537774d3717c38b66"
OBJECTS = ("c096fd0abc9150c1ad495e757aa6cbe81c2a403b482ace335c1d99c24492dc3b",
           "9e517923de479a78b7851c629a9725e1ae3622ad4d082addf220112e8ed76424")
TERMINAL = "6a8e93fa1a54ef4d53d5938302f2c173974556174769e08a2dbc590d8073cb83"
RECORDS = (
    ("native_disk_init_boot_resources", [7, 7, 7], 62),
    ("native_disk_init_cr3_reload", [1, 1, 1], 24),
    ("native_disk_init_pic_mask_all", [], 16),
    ("native_disk_init_device_prepare", [7, 7], 14),
    ("native_disk_init_memory_start", [6, 7, 7], 14),
    ("native_disk_init_paging_start", [7, 7], 14),
    ("native_disk_init_snapshot_views", [7, 7], 62),
)
ORDER = (6, 7, 5, 8, 3, 4)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIASNW01", 1, len(RECORDS), 320))
    for index, (name, types, effects) in enumerate(RECORDS, 2):
        slots = types + [0] * (16 - len(types))
        data.extend(struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), 1,
                                effects, *slots, name.encode(), index, int(index != 2), 12))
    return bytes(data)


def inspect_object(raw, phase):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Snap-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Snap-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Snap-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 144, 24), "expected six Snap-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Snap-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECTS[phase], "resource + snapshot implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_ordinary(providers):
    exports = [row for obj in providers for row in abi_records(obj) if row["kind"] == 2]
    records = []
    for name, types, effects in RECORDS[3:6]:
        matches = [row for row in exports if row["name"] == name]
        require(len(matches) == 1, "missing or duplicate ordinary Snap-call provider")
        provider = matches[0]
        require(provider["parameters"] == types and provider["effects"] == effects and
                provider["result"] == provider["contract"] == 1 and
                provider["register_words"] == 2 * len(types), "Snap-call provider signature differs")
        records.append(dict(name=name, parameters=types, result=1, effects=effects,
                            caller_contract=12, provider_contract=1))
    return records


def bind_images(images):
    expected = metadata()
    for image in images:
        section = image["sections"][SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == expected, "linked Snap-call metadata differs")
