# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the bootflow caller and its three fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.wabi"
COMPILER = "56c69f87dde3e7adc2c4bef965ce24409f11720b4306a36763cfe5018c66c446"
OBJECT = "f7f42f01b6552a576a992af70c5ca47cb733554363ea98094df0dc28aa155ff9"
SYMBOL = "native_disk_init_bootflow"
EARLY = "native_disk_init_early_start"
IMAGE = "native_disk_init_image_prepare"
ENTRY = "native_disk_init_user_entry"
RECORDS = (
    (SYMBOL, [6, 6, 7, 7, 7, 7, 7, 7], 1, 62),
    (EARLY, [6, 6, 7, 7, 7], 1, 62),
    (IMAGE, [6, 7, 7, 7], 1, 30),
    (ENTRY, [7, 7, 7], 1, 30),
)
ORDER = (3, 5, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIABFW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 21))
    return bytes(data)


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Bootflow section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Bootflow metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Bootflow symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 72, 24), "expected three Bootflow imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Bootflow relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "bootflow implementation differs")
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
                and section["data"] == metadata(), "linked Bootflow metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked bootflow body differs")
    return returns


def private_address(s):
    return s[SYMBOL] - 0x13f1


# Offsets from the private HIA body. Stack lanes are loaded into RAX and
# pushed in reverse order so SysV delivers pointer before byte count.
STACK_EDGES = {
    EARLY: (0x3ef, 0x467, (-232, -240, -328, -336)),
    IMAGE: (0xdeb, 0xe45, (-72, -80)),
}


def bind_nested(image, s):
    origin = private_address(s)
    raw = bytearray(binding.section_bytes(image, origin, 5344))
    for name, (first, call, lanes) in STACK_EDGES.items():
        pushes = b"".join(b"\x48\x8b\x85" + struct.pack("<i", disp) + b"\x50" for disp in lanes)
        require(raw[first:first + len(pushes)] == pushes and raw[call:call + 1] == b"\xe8" and
                raw[call + 5:call + 9] == b"\x48\x83\xc4" + bytes([8 * len(lanes)]) and
                origin + call + 5 + struct.unpack_from("<i", raw, call + 1)[0] == s[name],
                "bootflow spill or release differs")
        raw[call + 1:call + 5] = bytes(4)
    require(raw[0x9a9] == 0xe8 and origin + 0x9ae + struct.unpack_from("<i", raw, 0x9aa)[0] == s[ENTRY],
            "user entry edge differs")
    raw[0x9aa:0x9ae] = bytes(4)
    require(sha256(raw).hexdigest() == "bf0a1896c0e88a6758d3be458bce93f8a8b90cdf042075f80617f5a61269c602" and
            image["sections"][SECTION]["data"] == metadata(), "nested bootflow code or ABI differs")
