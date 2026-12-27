# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the bootflow caller and its three fixed HIA providers."""
from hashlib import sha256
import struct

from disk_init_boot_observe import require
import check_disk_init_fault_stack as binding
from hia_link_scalar_support import elf

SECTION = ".hia.wabi"
TAIL = "boot_transfer_site"
ROOT_SECTION = ".hia.Aabi"
ROOT_COMPILER = "49d7186ee2d27a7aac15007a34255c71ec852a3222918b71dbb8d538d3ba9068"
ROOT_OBJECT = "93c52b600c81bd26f3380c628315454d79315d670a99eb67338e5f983491e3d5"
ROOT_ENTRY = bytes.fromhex("66 b8 10 00 8e d8 8e c0 8e d0 bc 00 d0 43 00 "
                           "48 8b 3c 25 c0 02 40 00 48 81 c7 c0 00 00 00")
TAIL_SECTION = ".hia.6abi"
TAIL_COMPILER = "3e7a1c95b440b84c147d4e0edc399746c59a8fa94641bc6b9b860447489cc236"
TAIL_OBJECT = "ddea621b5e755c9bc027c1949fe6624463ea4ed7a3e09ccfdbc35524373117ec"
STOP = "native_disk_init_stop_start"
PAIR = "bootpair_site"
PAIR_SECTION = ".hia.3abi"
PAIR_COMPILER = "83aec05c76c0d3909592ca7ab14543703e93036c36614d61cbce531967681820"
PAIR_OBJECT = "38f92abadaa4e9e341f2da80839ad4a860571c81135bc7ed0d4f50cb86eaf1ef"
VECTOR = "bootvector_site"
VECTOR_SECTION = ".hia.oabi"
VECTOR_COMPILER = "06829fb1ec86d47be9ff00656f9abdbdea9b06c3d1d1b6b4dbac178304b7001d"
VECTOR_OBJECT = "f138e73eaa78464f58534636345f4e62d70b454e39832ca05247ef048ff51662"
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


def rooted(s):
    return TAIL in s and "long64" not in s


def vectored(s):
    return VECTOR in s or rooted(s)


def prefix(s):
    return len(ROOT_ENTRY) if rooted(s) else 0


def paired(s):
    return PAIR in s or TAIL in s


def records(tail):
    return (*RECORDS, (STOP, [7, 7, 1, 1], 0, 30)) if tail else RECORDS


def metadata(vector=False, pair=False, *, tail=False, root=False):
    require(not root or tail, "direct entry needs terminal boot")
    require(not tail or pair, "tail transfer needs paired outcomes")
    require(not pair or vector, "boot pair requires boot vectors")
    magic = b"HIABRW01" if root else b"HIABTW01" if tail else b"HIABPW01" if pair else b"HIABVW01" if vector else b"HIABFW01"
    data = bytearray(struct.pack("<8s3Q", magic, 1, len(records(tail)), 320))
    for index, shape in enumerate(records(tail), 2):
        if pair and index == 2:
            name, params, result, effects = shape
            shape = (name, params, result | (result << 32), effects)
        data.extend(record(shape, index, 35 if root else 31 if tail else 28 if pair else 24 if vector else 21))
    return bytes(data)


def inspect_object(raw, *, vector=False, pair=False, tail=False, root=False):
    abi = ROOT_SECTION if root else TAIL_SECTION if tail else PAIR_SECTION if pair else VECTOR_SECTION if vector else SECTION
    parsed = elf(raw)
    sections = parsed["sections"]
    require(set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                              ".note.GNU-stack", ".rela.text", abi}, "Bootflow section set changed")
    section = sections[abi]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
            section["data"] == metadata(vector, pair, tail=tail, root=root), "Bootflow metadata differs")
    symbols = parsed["records"]
    require([row["name"] for row in symbols[2:]] == [row[0] for row in records(tail)]
            and all((row["info"], row["other"]) == (18, 0) for row in symbols[2:])
            and symbols[2]["section"] == 1 and
            all(row["section"] == row["value"] == row["size"] == 0 for row in symbols[3:]),
            "Bootflow symbols differ")
    rel = sections[".rela.text"]
    require((rel["type"], rel["size"], rel["stride"]) == (4, 96 if tail else 72, 24), "unexpected Bootflow imports")
    text = sections[".text"]["data"]
    calls = []
    for n, (at, info, addend) in zip((*ORDER, 6) if tail else ORDER, struct.iter_unpack("<QQq", rel["data"]), strict=True):
        require(info == ((n << 32) | 4) and addend == -4 and 1 <= at <= len(text) - 4 and
                text[at - 1:at + 4] == (b"\xe9" if n == 6 else b"\xe8") + bytes(4), "unexpected Bootflow relocation")
        calls.append(dict(target=symbols[n]["name"], offset=at))
    require(sha256(raw).hexdigest() == (ROOT_OBJECT if root else TAIL_OBJECT if tail else PAIR_OBJECT if pair else VECTOR_OBJECT if vector else OBJECT), "bootflow implementation differs")
    return dict(relocations=calls, metadata_sha256=sha256(section["data"]).hexdigest())


def bind_images(images, symbols, raw):
    vector, root = vectored(symbols), rooted(symbols)
    pair, tail = paired(symbols), TAIL in symbols
    observed = inspect_object(raw, vector=vector, pair=pair, tail=tail, root=root)
    parsed = elf(raw)
    origin = symbols[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    wanted = bytearray(parsed["sections"][".text"]["data"])
    returns = []
    for relocation in observed["relocations"]:
        offset = relocation["offset"]
        after = origin + offset + 4
        if relocation["target"] != STOP:
            returns.append(after)
        else:
            require(tail and offset == 0x15a1 + prefix(symbols), "terminal stop jump offset differs")
        struct.pack_into("<i", wanted, offset, symbols[relocation["target"]] - after)
    for image in images:
        require((PAIR in image["symbols"]) == (pair and not tail) and
                (TAIL in image["symbols"]) == tail and rooted(image["symbols"]) == root and
                (VECTOR in image["symbols"]) == (vector and not root), "boot transfer marker differs")
        section = image["sections"][ROOT_SECTION if root else TAIL_SECTION if tail else PAIR_SECTION if pair else VECTOR_SECTION if vector else SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
                and section["data"] == metadata(vector, pair, tail=tail, root=root), "linked Bootflow metadata differs")
        require(binding.section_bytes(image, origin, len(wanted)) == wanted, "linked bootflow body differs")
    return returns


def private_address(s):
    return s[SYMBOL] - (0x147d if paired(s) else 0x13f1)


# Offsets from the private HIA body. Stack lanes are loaded into RAX and
# pushed in reverse order so SysV delivers pointer before byte count.
STACK_EDGES = {
    EARLY: (0x3ef, 0x467, (-232, -240, -328, -336)),
    IMAGE: (0xdeb, 0xe45, (-72, -80)),
}


PAIR_EDGES = {
    EARLY: (0x3ef, 0x467, (-232, -240, -72, -80)),
    IMAGE: (0xe77, 0xed1, (-72, -80)),
}


def bind_nested(image, s):
    origin = private_address(s)
    vector, pair, tail, root = vectored(s), paired(s), TAIL in s, rooted(s)
    abi = ROOT_SECTION if root else TAIL_SECTION if tail else PAIR_SECTION if pair else VECTOR_SECTION if vector else SECTION
    require((VECTOR in image["symbols"]) == (vector and not root) and abi in image["sections"] and
            rooted(image["symbols"]) == root and (VECTOR in s) == (vector and not root) and
            (PAIR in image["symbols"]) == (pair and not tail) and (TAIL in image["symbols"]) == tail and
            {SECTION, VECTOR_SECTION, PAIR_SECTION, TAIL_SECTION, ROOT_SECTION} & set(image["sections"]) == {abi}, "mixed bootflow conventions")
    raw = bytearray(binding.section_bytes(image, origin, 5541 + prefix(s) if tail else 5515 if pair else 5368 if vector else 5344))
    for name, (first, call, lanes) in (PAIR_EDGES if pair else STACK_EDGES).items():
        pushes = b"".join(b"\x48\x8b\x85" + struct.pack("<i", disp) + b"\x50" for disp in lanes)
        require(raw[first:first + len(pushes)] == pushes and raw[call:call + 1] == b"\xe8" and
                raw[call + 5:call + 9] == b"\x48\x83\xc4" + bytes([8 * len(lanes)]) and
                origin + call + 5 + struct.unpack_from("<i", raw, call + 1)[0] == s[name],
                "bootflow spill or release differs")
        raw[call + 1:call + 5] = bytes(4)
    require(raw[0x9a9] == 0xe8 and origin + 0x9ae + struct.unpack_from("<i", raw, 0x9aa)[0] == s[ENTRY],
            "user entry edge differs")
    raw[0x9aa:0x9ae] = bytes(4)
    if tail:
        at = 0x15a1 + prefix(s)
        require(raw[at - 1] == 0xe9 and origin + at + 4 + struct.unpack_from("<i", raw, at)[0] == s[STOP],
                "boot tail lost stop target")
        raw[at:at + 4] = bytes(4)
        require(raw[0x147d:] == tail_wrapper(root=root), "boot transfer wrapper differs")
    expected = ("96a21d3342a0e3ae04fa03ce25834d6f8f22b072f70705cb9d3d318567d9c2d8" if root else
                "2bbd97b290695165bdb51c9e0fc150e1b66250586547fb1826c68b27f664fb7a" if tail else
                "9b789c927805321488bd2f7e149956ef46b500a848d6551933583332a96c7b5f" if pair else
                "6ddd92e471ccf7c1fd86398136da838cabf6ce99fa282b9d3cfe5c993f392ce5" if vector else
                "bf0a1896c0e88a6758d3be458bce93f8a8b90cdf042075f80617f5a61269c602")
    require(sha256(raw).hexdigest() == expected and image["sections"][abi]["data"] == metadata(vector, pair, tail=tail, root=root),
            "nested bootflow code or ABI differs")
    if vector and not tail:
        # RDI must remain the vector base until every input lane is saved.
        wrapper = bytearray(bytes.fromhex("55 48 89 e5 48 81 ec c0 00 00 00"))
        for disp in range(0, 128, 8):
            wrapper += b"\x48\x8b\x87" + struct.pack("<i", disp)
            wrapper += b"\x48\x89\x85" + struct.pack("<i", disp - 192)
        wrapper += bytes.fromhex("48 8d bd 40 ff ff ff 48 8d b5 c0 ff ff ff e8")
        wrapper += struct.pack("<i", -0x157b if pair else -0x14ef)
        wrapper += bytes.fromhex("48 8b 85 c0 ff ff ff")
        if pair:
            wrapper += bytes.fromhex("48 8b 95 d0 ff ff ff")
        wrapper += bytes.fromhex("c9 c3")
        require(raw[s[SYMBOL] - origin:] == wrapper, "boot vector loads or private call differ")


def tail_wrapper(*, root=False):
    code = bytearray(bytes.fromhex("55 48 89 e5 48 81 ec c8 00 00 00"))
    code += bytes.fromhex("48 8d 87 a8 00 00 00 48 89 85 f8 ff ff ff")
    for disp in range(0, 128, 8):
        code += b"\x48\x8b\x87" + struct.pack("<i", disp)
        code += b"\x48\x89\x85" + struct.pack("<i", disp - 200)
    code += bytes.fromhex("48 8d bd 38 ff ff ff 48 8d b5 c0 ff ff ff e8")
    code += struct.pack("<i", -0x1589 - (len(ROOT_ENTRY) if root else 0))
    code += bytes.fromhex("48 8b 85 c0 ff ff ff 48 8b 95 d0 ff ff ff")
    code += bytes.fromhex("fa 48 8b bd f8 ff ff ff c9 e9 00 00 00 00")
    return (ROOT_ENTRY if root else b"") + bytes(code)
