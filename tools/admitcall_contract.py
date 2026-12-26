# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the admission caller, both provider ABIs and its relocated text."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.dabi"
COMPILER = "6d2cb3f9ad35eda8892c82096b08744b61a117647181bc0c997b7f1a7661b994"
OBJECT = "8c19e9b622cf6bef81fe3436de7e7953f003c93f044242e8b3f456166597dcd5"
SYMBOL = "native_disk_init_descriptor_admit"
DESCRIPTOR = "native_disk_init_descriptor_activate"
DESCRIPTOR_SHA = "bacb21526174bb92c746154b140a4b6b5150c3ee570100d97d5f600caa913a3c"
CAPTURE = "native_disk_init_capture_admit"
CAPTURE_SHA = "e475ef249e3126e97bd5b12568d6f87742fbb55bad1baa1a1affaaa198968347"
RECORDS = (
    (SYMBOL, [6, 6, 7], 1, 30),
    (DESCRIPTOR, [6, 7, 7], 1, 30),
    (CAPTURE, [6, 6, 7], 1, 14),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIAADW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 16))
    return bytes(data)


def providers(descriptor, capture):
    for raw, shape, name, magic, contract in ((descriptor, RECORDS[1], ".hia.babi", b"HIABCW01", 6),
                                              (capture, RECORDS[2], ".hia.abi", b"HIALVW01", 1)):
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
                              ".note.GNU-stack", ".rela.text", SECTION}, "Admit-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Admit-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Admit-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Admit-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Admit-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "descriptor-admit implementation differs")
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
                and section["data"] == metadata(), "linked Admit-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked descriptor-admit body differs")
    return returns
