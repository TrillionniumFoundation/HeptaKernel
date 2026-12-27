# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the frame caller, both provider ABIs and its relocated text."""
from hashlib import sha256
import struct

import disk_init_native_callback as native_callback
from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.fabi"
PAIR = "callback_framepair_site"
HALT = "callback_halt_site"
TAIL = "callback_transfer_site"
TAIL_SECTION = ".hia.7abi"
CAPTURE_SECTION = ".hia.9abi"
CAPTURE_COMPILER = "8996d42ffeb619b21726a4d3bf801cd6f2c3b169b93ecebdd97f8369a91e4ebf"
CAPTURE_OBJECT = "86ef49ef0b1a612ed104d9777f59e49ba2db2b0e3c5431b8c9909d84b7cfd0de"
CAPTURE_WORDS = (160, 0x600000, 4096, 0x400070, 126864)
STOP_WORDS = (0x400070, 512, 0x4c14a0, 16)
TAIL_COMPILER = "e533fe041b7c5688ed7574694a1d0b88e7e484adf208e2f7775f3f6d49d47913"
TAIL_OBJECT = "248f2b08c1a618e6ad3011a273a23bc0437a0ec2d56dbec9e0a4012ce6b4c644"
STOP = "native_disk_init_stop_start"
HALT_SECTION = ".hia.4abi"
HALT_COMPILER = "0d13dc6a1902c363a489df18d6705c0b9b394618cdce84f3db79e820d3bd6c4e"
HALT_OBJECT = "179b7b045470331c4df678e94548ba19f1b423a3af3059f8f78ea9a6fef556a2"
HALT_OFFSET = 0xd74
HALT_INSTRUCTION = 0x962
PAIR_SECTION = ".hia.2abi"
PAIR_OBJECT = "baab7059a886b3544a50d6d36f27874cb2dd853b87a5ef84fe4bfe36c3bcfade"
PAIR_COMPILER = "14fdd89a3f90fbc814a4398a4f77e9600b35c24eb90ecce221e683829066ecae"
VECTOR_SECTION = ".hia.cabi"
VECTOR_COMPILER = "228970db4136c0ca52501bdf601432d6d2271afadd2f65172d0bd4d269c39376"
VECTOR_OBJECT = "b4b29b29f7da134afbcbe556ba55c0d860ba088635068928e30843bbded69f83"
INGRESS_SECTION = ".hia.iabi"
INGRESS_COMPILER = "d5ff0acdb931c391128986a8574b483f552fc15ef14d7f955c0acc737dfac274"
INGRESS_OBJECT = "d45e74df3232c0a78c80d8697a0f2ea4d93323cc01d015ea5c0846ce455dd028"
COMPILER = "c267bff701a9fbab472caba84435d067359c5bb0146e7fff5338ea0266ead6fa"
OBJECT = "aa59d741c152bbcf4a20bf6fc24b16105749e58772e4806a255af671811d73a7"
SYMBOL = "native_disk_init_callback_frame"
BRIDGE = "native_disk_init_usercopy_frame"
EXIT = "native_disk_init_callback_exit"
RECORDS = (
    (SYMBOL, [7, 7, 7], 1, 30),
    (BRIDGE, [7, 7, 7], 3, 30),
    (EXIT, [6, 7, 1, 1], 1, 14),
)
OBSERVER = "native_disk_init_callback_observe"
OBSERVER_SHA = "e95d31d3e2b4c0dc0474e3c1ad1c6ec2d87f56384110a8b204c7593e743ed2c8"
OBSERVED_OBJECT = "1004f09fd356f6ac059fc033db306697b15f0341f44b8394a006c6ba9c7c53a7"
OBSERVED_RECORDS = (RECORDS[0], (OBSERVER, [7, 7, 1, 1], 1, 14), *RECORDS[1:])


def records(observe, ingress=False, *, tail=False):
    if tail:
        require(observe and ingress, "callback transfer requires a live frame")
        return (*records(True, True), (STOP, [7, 7, 1, 1], 0, 30))
    if ingress:
        require(observe, "callback ingress requires observation")
        return ((SYMBOL, [7, 7, 7, 1, 1], 1, 30), *OBSERVED_RECORDS[1:])
    return OBSERVED_RECORDS if observe else RECORDS


def transferred(symbols):
    return TAIL in symbols or native_callback.direct(symbols)


def resident(symbols):
    return transferred(symbols) and "callback_framevector_site" not in symbols


def halt_origin(symbols):
    require(transferred(symbols) or (HALT in symbols and PAIR in symbols and "callback_direct_site" in symbols),
            "halt requires the direct paired callback")
    return symbols[SYMBOL] - HALT_OFFSET


def halt_site(symbols):
    return halt_origin(symbols) + HALT_INSTRUCTION


def object_sha(observe, ingress=False, *, vector=False, pair=False, direct=False, halt=False, tail=False, captureview=False):
    require(not captureview or tail, "resident callback views require frame transfer")
    require(not tail or halt, "callback transfer requires the terminal callback")
    require(not halt or direct, "terminal callback requires direct frame")
    if direct:
        import disk_init_direct_frame as leaf
        require(pair and vector and observe and not ingress, "direct frame requires the paired ABI")
        return CAPTURE_OBJECT if captureview else TAIL_OBJECT if tail else HALT_OBJECT if halt else leaf.OBJECT
    if vector:
        require(observe and not ingress, "vector callback requires the dedicated observation ABI")
        return PAIR_OBJECT if pair else VECTOR_OBJECT
    require(not pair, "pair requires frame vector")
    if ingress:
        require(observe, "callback ingress requires observation")
        return INGRESS_OBJECT
    return OBSERVED_OBJECT if observe else OBJECT


def record(signature, index, contract):
    name, types, result, effects = signature
    slots = types + [0] * (16 - len(types))
    return struct.pack("<21Q128s3Q", 2 if index == 2 else 1, len(name), len(types), result,
                       effects, *slots, name.encode(), index, int(index != 2), contract)


def metadata(*, observe=False, ingress=False, vector=False, pair=False, halt=False, tail=False, captureview=False):
    signatures = records(observe, ingress or vector, tail=tail)
    magic, contract = (b"HIAIGW01", 23) if ingress else (b"HIAFRW01", 14)
    if vector:
        require(not ingress, "mixed callback argument conventions")
        magic, contract = b"HIAFVW01", 25
    if pair:
        require(vector and observe, "pair requires callback observation and frame vector")
        magic, contract = b"HIAFPW01", 27
        name, arguments, result, effects = signatures[0]
        signatures = ((name, arguments, result | (result << 32), effects), *signatures[1:])
    if halt:
        require(pair, "halt requires paired return ABI")
        magic, contract = b"HIAHFW01", 29
    if tail:
        require(halt, "callback transfer requires the halt terminator")
        magic, contract = b"HIAFTW01", 32
    if captureview:
        require(tail, "fixed callback views require terminal transfer")
        magic, contract = b"HIACVW01", 34
    data = bytearray(struct.pack("<8s3Q", magic, 1, len(signatures), 320))
    for index, shape in enumerate(signatures, 2):
        data.extend(record(shape, index, contract))
    return bytes(data)


def providers(bridge, completion, *, observer=None):
    selected = [(bridge, RECORDS[1], ".hia.uabi", b"HIAUVW01", 4),
                (completion, RECORDS[2], ".hia.abi", b"HIALVW01", 1)]
    if observer is not None:
        require(sha256(observer).hexdigest() == OBSERVER_SHA, "callback observer changed")
        selected.append((observer, OBSERVED_RECORDS[1], ".hia.abi", b"HIALVW01", 1))
    for raw, shape, name, magic, contract in selected:
        obj = elf(raw)
        section = obj["sections"][name]
        data = section["data"]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
                len(data) >= 352 and len(data) % 320 == 32 and
                struct.unpack_from("<8s3Q", data) == (magic, 1, len(data) // 320, 320) and
                data[32:352] == record(shape, 2, contract), "callback provider ABI changed")
        symbol = obj["records"][2]
        require(symbol["name"] == shape[0] and symbol["section"] == obj["sections"][".text"]["index"] and
                symbol["info"] == 18, "callback provider export differs")


def abi_section(ingress, vector, pair, halt, *, tail=False, captureview=False):
    if captureview:
        require(tail, "invalid resident view convention")
        return CAPTURE_SECTION
    if tail:
        return TAIL_SECTION
    return HALT_SECTION if halt else PAIR_SECTION if pair else VECTOR_SECTION if vector else INGRESS_SECTION if ingress else SECTION


def tail_wrapper(*, captureview=False):
    wrapper = bytearray(bytes.fromhex("55 48 89 e5 48 81 ec 80 00 00 00"))
    if not captureview:
        wrapper += bytes.fromhex("48 8d 86 28 00 00 00 48 89 85 f8 ff ff ff")
    frame = bytes.fromhex("48 89 f8")
    if captureview:
        views = [bytes.fromhex("48 c7 c0") + struct.pack("<i", value) for value in CAPTURE_WORDS]
    else:
        views = [bytes.fromhex("48 8b 86") + struct.pack("<i", i * 8) for i in range(5)]
    inputs = [frame, *views, frame, bytes.fromhex("48 89 e8")]
    for src, slot in zip(inputs, (0, 8, 16, 24, 32, 40, 48, 64), strict=True):
        wrapper += src + b"\x48\x89\x85" + struct.pack("<i", slot - 128)
    wrapper += bytes.fromhex("48 8d bd 80 ff ff ff 48 8d b5 d0 ff ff ff e8")
    wrapper += struct.pack("<i", -(HALT_OFFSET + (0x82 if captureview else 0x90)))
    wrapper += bytes.fromhex("48 8b 85 d0 ff ff ff 48 8b 95 e0 ff ff ff 48 85 d2 75 02 c9 c3")
    if captureview:
        wrapper += bytes.fromhex("fa 31 d2 c9 48 81 ec 08 00 00 00")
        for word in reversed(STOP_WORDS):
            wrapper += b"\x68" + struct.pack("<i", word)
        wrapper += bytes.fromhex("48 89 e7 e9 00 00 00 00")
    else:
        wrapper += bytes.fromhex("fa 31 d2 48 8b bd f8 ff ff ff c9 48 81 ec 08 00 00 00 e9 00 00 00 00")
    return bytes(wrapper)


def inspect_object(raw, *, observe=False, ingress=False, vector=False, pair=False, direct=False, halt=False, tail=False, captureview=False):
    section_name = abi_section(ingress, vector, pair, halt, tail=tail, captureview=captureview)
    signatures = records(observe, ingress or vector, tail=tail)
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", section_name}, "Frame-call section set changed")
    section = sections[section_name]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(observe=observe, ingress=ingress, vector=vector, pair=pair, halt=halt, tail=tail, captureview=captureview), "Frame-call metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in signatures]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Frame-call symbols differ")
    rel = sections[".rela.text"]
    order = range(3, 2 + len(signatures))
    require((rel["type"], rel["size"], rel["stride"]) == (4, 24 * len(order), 24), "wrong Frame-call imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip(order, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        transfer = tail and n == 6
        opcode = b"\xe9" if transfer else b"\xe8"
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == opcode + bytes(4), "unexpected Frame-call relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
        if transfer:
            require(at == (0xe2e if captureview else 0xe2c) and symbols[n]["name"] == STOP and symbols[2]["value"] == HALT_OFFSET and
                    text[HALT_OFFSET:] == tail_wrapper(captureview=captureview), "callback return or stop branch changed")
            calls[-1]["kind"] = "tail"
    require(sha256(raw).hexdigest() == object_sha(observe, ingress, vector=vector, pair=pair, direct=direct, halt=halt, tail=tail, captureview=captureview), "callback frame implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images, symbols, raw, *, observe=False, ingress=False, vector=False, pair=False):
    tail = transferred(symbols)
    captureview = resident(symbols)
    halt = tail or HALT in symbols
    section_name = abi_section(ingress, vector, pair, halt, tail=tail, captureview=captureview)
    direct = tail or 'callback_direct_site' in symbols
    observed = inspect_object(raw, observe=observe, ingress=ingress, vector=vector, pair=pair,
                              direct=direct, halt=halt, tail=tail, captureview=captureview)
    parsed = elf(raw)
    origin = symbols[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    wanted = bytearray(parsed["sections"][".text"]["data"])
    returns = []
    for relocation in observed["relocations"]:
        offset = relocation["offset"]
        after = origin + offset + 4
        if relocation.get("kind") != "tail":
            returns.append(after)
        struct.pack_into("<i", wanted, offset, symbols[relocation["target"]] - after)
    for image in images:
        require(section_name in image["sections"] and ("callback_framevector_site" in image["symbols"]) == (vector and not captureview)
                and (TAIL in image["symbols"]) == (tail and not native_callback.direct(symbols))
                and (HALT in image["symbols"]) == (halt and not tail)
                and (PAIR in image["symbols"]) == (pair and not tail) == (PAIR in symbols)
                and ('callback_direct_site' in image['symbols']) == (direct and not tail),
                "callback convention mismatch")
        section = image["sections"][section_name]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == metadata(observe=observe, ingress=ingress, vector=vector, pair=pair, halt=halt, tail=tail, captureview=captureview), "linked Frame-call metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked callback frame body differs")
        if halt:
            require(origin == halt_origin(symbols) and returns[-1] == origin + 0x8da and
                    wanted[0x900:0x903] == bytes.fromhex("48 39 c8") and
                    wanted[0x91a:0x925] == bytes.fromhex("0f 84 05 00 00 00 e9 3d 00 00 00") and
                    wanted[0x962:0x966] == bytes.fromhex("fa f4 eb fd"),
                    "native terminal decision or halt differs")
        if tail:
            import disk_init_frame_transfer as transfer
            transfer.bind(image, symbols)
        elif vector:
            wrapper = bytearray(bytes.fromhex("55 48 89 e5 48 81 ec 90 00 00 00"))
            sources = [bytes.fromhex("48 89 f8")]
            sources.extend(b"\x48\x8b\x86" + struct.pack("<i", i * 8) for i in range(5))
            sources.extend((bytes.fromhex("48 89 d0"), bytes.fromhex("48 89 c8")))
            for src, slot in zip(sources, (0, 8, 16, 24, 32, 40, 48, 64), strict=True):
                wrapper += src + b"\x48\x89\x85" + struct.pack("<i", slot - 144)
            wrapper += bytes.fromhex("48 8d bd 70 ff ff ff 48 8d b5 c0 ff ff ff e8")
            offset = HALT_OFFSET if halt else 0xcef if pair else 0xd27
            wrapper += struct.pack("<i", -(offset + 0x82))
            wrapper += bytes.fromhex("48 8b 85 c0 ff ff ff")
            if pair:
                wrapper += bytes.fromhex("48 8b 95 d0 ff ff ff")
            wrapper += bytes.fromhex("c9 c3")
            require(wanted[offset:] == wrapper and origin + offset == symbols[SYMBOL],
                    "frame vector loads, private call or cleanup changed")
    return returns
