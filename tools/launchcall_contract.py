# SPDX-License-Identifier: GPL-2.0-only
"""Bind both startup terminals and the complete relocated coordinator text."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.xabi"
COMPILER = "5c0b853cf1bb357b40fdd3dde6af8dc528265762c9f711f2913cb288a35f9975"
OBJECT = "f77c7781c34edb652aaeb439e84add05431168142600bccf275679e653222add"
SYSCALL_OBJECT = "567fb94051c415a506363689e82707ef5430a6895f89b17b854454d2004455d3"
PREVIOUS = "ac9756a1e19f1b8003732951485dcd225427ca80a347d5ef5047faf108b679fe"
SYSCALL = "native_disk_init_syscall_start"
SYMBOL = "native_disk_init_timer_handoff"
TIMER = "native_disk_init_timer_start"
RECORDS = (
    (SYMBOL, [7, 7, 1, 1], 30),
    (SYSCALL, [1, 1, 1, 1, 1], 26),
    (TIMER, [1, 1, 1], 30),
)
ORDER = (3, 4)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIALAW01", 1, len(RECORDS), 320))
    for index, (name, types, effects) in enumerate(RECORDS, 2):
        slots = types + [0] * (16 - len(types))
        data.extend(struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), 1,
                                effects, *slots, name.encode(), index, int(index != 2), 13))
    return bytes(data)


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Launch-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Launch-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Launch-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Launch-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Launch-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "launch implementation differs")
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
                and section["data"] == metadata(), "linked Launch-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked launch body differs")
    return returns
