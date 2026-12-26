# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the preparation caller, both provider ABIs and its relocated text."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.rabi"
COMPILER = "600a0e04fff52e07dce654047a7d9a9edf75a53e0000d79c8844e2d5504d2562"
OBJECT = "9dcb406a2d1e0cd71f1cebe883c4d17d0002cf1ee0e0b4c85fc23c4901a5351d"
SYMBOL = "native_disk_init_prepare_user"
ANON = "native_disk_init_anon_stack"
ANON_SHA = "46eae35980970d3a4857c5b83024ba79b62ad97a98802b02f2e189860baa6ef8"
LAUNCH = "native_disk_init_timer_handoff"
RECORDS = (
    (SYMBOL, [7, 7, 7], 1, 30),
    (ANON, [7, 7, 7], 1, 30),
    (LAUNCH, [7, 7, 1, 1], 1, 30),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIARDW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 15))
    return bytes(data)


def providers(anon, launch):
    for raw, shape, name, magic, contract in ((anon, RECORDS[1], ".hia.aabi", b"HIAACW01", 5),
                                              (launch, RECORDS[2], ".hia.xabi", b"HIALAW01", 13)):
        obj = elf(raw)
        section = obj["sections"][name]
        data = section["data"]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
                len(data) >= 352 and len(data) % 320 == 32 and
                struct.unpack_from("<8s3Q", data) == (magic, 1, len(data) // 320, 320) and
                data[32:352] == record(shape, 2, contract), "startup provider ABI changed")
        symbol = obj["records"][2]
        require(symbol["name"] == shape[0] and symbol["section"] == obj["sections"][".text"]["index"] and
                symbol["info"] == 18, "startup provider export differs")


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Ready-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Ready-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Ready-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Ready-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Ready-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "prepare-user implementation differs")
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
                and section["data"] == metadata(), "linked Ready-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked prepare-user body differs")
    return returns
