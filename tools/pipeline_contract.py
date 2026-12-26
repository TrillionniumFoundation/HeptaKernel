# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the pipeline caller and its two fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.zabi"
COMPILER = "439ab7bce1afef16ad00186eb446050a1d7360e8834ce2cd7b6412c7dacd2991"
OBJECT = "6182e95ef808f68c0a7ca7a4e95f28b055d09a296c693ee5ca48ec1321c1a9d3"
SYMBOL = "native_disk_init_pipeline"
EARLY = "native_disk_init_early_start"
IMAGE = "native_disk_init_image_prepare"
RECORDS = (
    (SYMBOL, [6, 6, 7, 7, 7, 7, 7], 1, 62),
    (EARLY, [6, 6, 7, 7, 7], 1, 62),
    (IMAGE, [6, 7, 7, 7], 1, 30),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIAPIW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 20))
    return bytes(data)


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Pipeline section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Pipeline metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Pipeline symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Pipeline imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Pipeline relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "pipeline implementation differs")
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
                and section["data"] == metadata(), "linked Pipeline metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked pipeline body differs")
    return returns


def private_address(s):
    return s[SYMBOL] - 0x87f


# Offsets from the private HIA body. Stack lanes are loaded into RAX and
# pushed in reverse order so SysV delivers pointer before byte count.
STACK_EDGES = {
    EARLY: (0x37f, 0x3f7, (-216, -224, -296, -304)),
    IMAGE: (0x5da, 0x634, (-408, -416)),
}


def bind_nested(image, s):
    origin = private_address(s)
    raw = bytearray(binding.section_bytes(image, origin, 2386))
    for name, (first, call, lanes) in STACK_EDGES.items():
        pushes = b"".join(b"\x48\x8b\x85" + struct.pack("<i", disp) + b"\x50" for disp in lanes)
        require(raw[first:first + len(pushes)] == pushes and raw[call:call + 1] == b"\xe8" and
                raw[call + 5:call + 9] == b"\x48\x83\xc4" + bytes([8 * len(lanes)]) and
                origin + call + 5 + struct.unpack_from("<i", raw, call + 1)[0] == s[name],
                "pipeline spill or release differs")
        raw[call + 1:call + 5] = bytes(4)
    require(sha256(raw).hexdigest() == "12bbaaa48e4570f0b2694cc3679f65054b72f1485e832658be4df5843df7175a" and
            image["sections"][SECTION]["data"] == metadata(), "nested pipeline code or ABI differs")
