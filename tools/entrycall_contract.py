# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the user-entry caller, both provider ABIs and its relocated text."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.eabi"
COMPILER = "7bdee99175a9d03f5f0d46f608c5501b59753837dfd8135056bc2a817bbad634"
OBJECT = "24ed7b6bcff9e04455eb9a44cf12b0d407bddd24f2af68e67db3bbb7db20b03d"
SYMBOL = "native_disk_init_user_entry"
READY = "native_disk_init_prepare_user"
TERMINAL = "native_enter_user"
TERMINAL_SHA = "9a3c87953116a8af6ed92586f37d56be129fcf4e9daae53009ef6896f8c104d4"
RECORDS = (
    (SYMBOL, [7, 7, 7], 1, 30),
    (READY, [7, 7, 7], 1, 30),
    (TERMINAL, [1], 3, 26),
)
ORDER = (3, 4)


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIAENW01", 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        data.extend(record(shape, index, 17))
    return bytes(data)


def terminal(raw):
    # The archived architecture terminal predates HIA import metadata.
    # Pin the full object and account for the wrapper and iretq tail.
    require(sha256(raw).hexdigest() == TERMINAL_SHA, "user-entry terminal differs")
    parsed = elf(raw)
    symbol = parsed["records"][2]
    body = parsed["sections"][".text"]
    require(symbol["name"] == TERMINAL and symbol["section"] == body["index"] and
            symbol["info"] == 18 and symbol["value"] == 290 and len(body["data"]) == 334 and
            ".rela.text" not in parsed["sections"], "architecture entry layout differs")
    return body["data"]


def inspect_object(raw):
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", SECTION}, "Entry-call section set changed")
    section = sections[SECTION]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(), "Entry-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in RECORDS]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Entry-call symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 48, 24), "expected two Entry-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == b"\xe8" + bytes(4), "unexpected Entry-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == OBJECT, "user entry implementation differs")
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
                and section["data"] == metadata(), "linked Entry-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked user entry body differs")
    return returns
