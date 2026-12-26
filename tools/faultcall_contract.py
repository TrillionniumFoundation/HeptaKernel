# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the fault and stop caller and both fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.qabi"
VECTOR = "stopvector_site"
VECTOR_SECTION = ".hia.habi"
VECTOR_COMPILER = "8ed18ad29e978e0881f889a11b1a8e3a686e9d4d26b9e0cfd74f4452e58ef3df"
VECTOR_OBJECT = "8ea6e0038d4279566722ce9b0f8bd5d2d5f383181cce432f754c298a615f31eb"
COMPILER = "0c763f3fb4f7b2b7ef09e40470917c03eac0e382d756b704e90df3fd803ce942"
OBJECT = "6807d6951f5919f67c802aa766edc4b0f89bcb1870a2408b1507a6572719fa4f"
SYMBOL = "native_disk_init_stop_start"
CAPTURE = "native_disk_init_fault_capture"
REPORT = "native_disk_init_stop_report"
RECORDS = (
    (SYMBOL, [7, 7, 1, 1], 1, 30),
    (CAPTURE, [1, 1, 1], 1, 30),
    (REPORT, [1, 1], 1, 24),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata(vector=False):
    data = bytearray(struct.pack("<8s3Q", b"HIASVW01" if vector else b"HIAFTW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 26 if vector else 22))
    return bytes(data)


def inspect_object(raw, *, vector=False):
    abi = VECTOR_SECTION if vector else SECTION
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", abi}, "Fault-call section set changed")
    section = sections[abi]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(vector), "Fault-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Fault-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Fault-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Fault-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == (VECTOR_OBJECT if vector else OBJECT), "fault-call implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images, symbols, raw):
    vector = VECTOR in symbols
    observed = inspect_object(raw, vector=vector)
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
        abi = VECTOR_SECTION if vector else SECTION
        require(abi in image["sections"] and (VECTOR in image["symbols"]) == vector,
                "wrong linked stop convention")
        section = image["sections"][abi]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == metadata(vector), "linked Fault-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked fault-call body differs")
        if vector:
            code = bytearray(bytes.fromhex("55 48 89 e5 48 81 ec 80 00 00 00"))
            lanes = [b"\x48\x8b\x87" + struct.pack("<i", i * 8) for i in range(4)]
            lanes.extend((bytes.fromhex("48 89 f0"), bytes.fromhex("48 89 d0")))
            for load, slot in zip(lanes, (0, 8, 16, 24, 32, 48), strict=True):
                code += load + b"\x48\x89\x85" + struct.pack("<i", slot - 128)
            code += bytes.fromhex("48 8d bd 80 ff ff ff 48 8d b5 c0 ff ff ff e8")
            code += struct.pack("<i", -0x1288)
            code += bytes.fromhex("48 8b 85 c0 ff ff ff c9 c3")
            require(wanted[0x121e:] == code and origin + 0x121e == symbols[SYMBOL], "stop vector export differs")
    return returns
