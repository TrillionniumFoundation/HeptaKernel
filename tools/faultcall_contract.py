# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the fault and stop caller and both fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.qabi"
TRANSFER = "stop_transfer_site"
TRANSFER_END = "stop_transfer_end"
GATE_SECTION = ".hia.8abi"
GATE_COMPILER = "a251c7d892a50d8eaa4189f9ff2ef13864fa7e780358a068cec4ff1a38e2a370"
GATE_OBJECT = "baafcea16a912021ef7ecc7d191ef7a856626cf4b261e75bf60a6d2c8368797d"
GATE_SIZE = 62
HALT_SECTION = ".hia.5abi"
HALT_COMPILER = "8d7f245d4f6afa30bb681c3fc3e5ff43667a866f509456976030481adbe3d461"
HALT_OBJECT = "a797f01a13c70b53e58ca0452de21be87b107f8b2f76d13168a9e5e5a6e00e46"
PRIVATE_OFFSET = 0x11e8
JUMP_OFFSET = 0x5f
HALT_OFFSET = 0x496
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


DIRECT_END = "trap_direct_end"


def direct(s):
    return DIRECT_END in s


def terminal_transfer(s):
    return direct(s) or TRANSFER in s


def gated(s):
    return direct(s) or (TRANSFER in s and s[TRANSFER] == s.get("fatal_trap"))


def assembly_end(s):
    return s[DIRECT_END if direct(s) else TRANSFER_END]


def owner_sha(s):
    return GATE_OBJECT if gated(s) else HALT_OBJECT


def private(s):
    require(terminal_transfer(s) and (VECTOR in s or gated(s)) and ("bootpair_site" in s or "boot_transfer_site" in s),
            "stop transfer requires the two-word boot ABI")
    return s[SYMBOL] - PRIVATE_OFFSET


def terminal(s):
    return private(s) + HALT_OFFSET


def metadata(vector=False, *, halt=False, gate=False):
    require(not gate or halt, "IST1 requires a terminal stop export")
    require(not halt or vector, "stop transfer needs the view vector")
    magic = b"HIAFGW01" if gate else b"HIAHSW01" if halt else b"HIASVW01" if vector else b"HIAFTW01"
    data = bytearray(struct.pack("<8s3Q", magic, 1, len(RECORDS), 320))
    for index, shape in enumerate(RECORDS, 2):
        if halt and index == 2:
            shape = (SYMBOL, [7, 7, 1, 1], 0, 30)
        data.extend(record(shape, index, 33 if gate else 30 if halt else 26 if vector else 22))
    return bytes(data)


def inspect_object(raw, *, vector=False, halt=False, gate=False):
    abi = GATE_SECTION if gate else HALT_SECTION if halt else VECTOR_SECTION if vector else SECTION
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", abi}, "Fault-call section set changed")
    section = sections[abi]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(vector, halt=halt, gate=gate), "Fault-call metadata differs")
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
    if gate:
        require(symbols[2]["value"] == PRIVATE_OFFSET and text[PRIVATE_OFFSET:] == transfer_wrapper(gate=True),
                "IST1 classifier, capture or aligned stop changed")
    require(sha256(raw).hexdigest() == (GATE_OBJECT if gate else HALT_OBJECT if halt else VECTOR_OBJECT if vector else OBJECT), "fault-call implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images, symbols, raw):
    gate = gated(symbols)
    vector = gate or VECTOR in symbols
    halt = terminal_transfer(symbols)
    observed = inspect_object(raw, vector=vector, halt=halt, gate=gate)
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
        abi = GATE_SECTION if gate else HALT_SECTION if halt else VECTOR_SECTION if vector else SECTION
        require(abi in image["sections"] and (VECTOR in image["symbols"]) == (vector and not gate) and
                (TRANSFER in image["symbols"]) == (halt and not direct(symbols)) and
                direct(image["symbols"]) == direct(symbols),
                "wrong linked stop convention")
        section = image["sections"][abi]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == metadata(vector, halt=halt, gate=gate), "linked Fault-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked fault-call body differs")
        if halt:
            require(origin == private(symbols) and returns == [origin + 0x392, origin + 0xa7d] and
                    wanted[0x491:0x49a] == bytes.fromhex("e9 00 00 00 00 fa f4 eb fd"),
                    "unexpected stop termination or provider return")
            require(wanted[PRIVATE_OFFSET:] == transfer_wrapper(gate=gate), "stop transfer export changed")
        elif vector:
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


def gate_prefix():
    # Interrupt gates have already saved RFLAGS. CMP changes no GPR.
    # The non-IST branch skips every register save and view push.
    code = bytearray(bytes.fromhex("48 81 fc") + struct.pack("<I", 0x441000 - 56))
    code += bytes.fromhex("75 35 fa fc 50 53 51 52 56 57 55 41 50 41 51 41 52 41 53 41 54 41 55 41 56 41 57")
    for word in (16, 0x4c14a0, 512, 0x400070):
        code += b"\x68" + struct.pack("<I", word)
    code += bytes.fromhex("48 89 e7 48 89 e2 31 c0")
    require(len(code) == GATE_SIZE, "fault gate width changed")
    return bytes(code)


def transfer_wrapper(*, gate=False):
    # This export accepts an aligned stack with no return address. The
    # two live u64 values arrive in RAX and RDX, before RAX is reused.
    code = bytearray(bytes.fromhex("55 48 89 e5 48 81 ec 90 00 00 00"))
    code += bytes.fromhex("48 89 85 98 ff ff ff 48 89 95 a8 ff ff ff")
    for i in range(4):
        code += bytes.fromhex("48 8b 87") + struct.pack("<i", i * 8)
        code += bytes.fromhex("48 89 85") + struct.pack("<i", i * 8 - 136)
    code += bytes.fromhex("48 8d bd 78 ff ff ff 48 8d b5 b8 ff ff ff")
    require(len(code) == JUMP_OFFSET, "tail branch offset changed")
    if gate:
        code = bytearray(gate_prefix()) + code
    code += b"\xe9" + struct.pack("<i", -(PRIVATE_OFFSET + len(code) + 5))
    return bytes(code)
