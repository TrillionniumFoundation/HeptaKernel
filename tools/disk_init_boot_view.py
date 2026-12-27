# SPDX-License-Identifier: GPL-2.0-only
"""Keep boot views resident and call image preparation directly from the HIA owner."""
from hashlib import sha256
from pathlib import Path
import struct

import bootflow_contract as boot
from disk_init_boot_observe import ROOT, digest, require, run
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_boot_view.hepta"
SOURCE_SHA = "c8239ab7e5fe58fe710b07ca9eac87b760f542b095eb9c22687a070c95d77089"
LOCK = ROOT / "compatibility/hia-bootview/toolchain-lock.json"
LOCK_SHA = "e631d503468b2364830a1597fc44076989d276fed510e90e26fb5de65b3d4654"
COMPILER = "5dded1f920269f4b8b23a86f4cf2afad19c7e91cea1e451c83267e9281f35ba7"
OBJECT = "085ac36f004335194fd03e4a7a6479330dcc8e9e7e574b254cf337e85d6561f3"
TEXT = "85d70773f48aa35b95ad81ff3c9dab30d0adbf87a6582bff5d7afba71094fd5d"
ABI = ".hia.Eabi"
PUBLIC, EXTENT = 0x1418, 0x1477
PRIVATE_RETURN, CONTINUATION = 0x145b, 0x1472
RESULT_READS = (PRIVATE_RETURN, PRIVATE_RETURN + 7)
USER_CALL = 0xb4b
ORIGINS = {boot.EARLY: 0x467, boot.IMAGE: 0x74e, boot.ENTRY: USER_CALL, boot.STOP: CONTINUATION}
EDGES = {boot.EARLY: boot.PAIR_EDGES[boot.EARLY], boot.IMAGE: (0x6f4, 0x74e, (-184, -192))}
READS = tuple(0x16 + 14*i for i in range(16))


def source_paths():
    return {Path(__file__).resolve(), SOURCE, LOCK}


def source():
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "resident boot inputs changed")
    return data


def metadata():
    data = bytearray(struct.pack("<8s3Q", b"HIABVW02", 1, 5, 320))
    for index, (name, params, result, effects) in enumerate(boot.records(True), 2):
        if index == 2:
            result |= result << 32
        data.extend(boot.record((name, params, result, effects), index, 39))
    return bytes(data)


def wrapper():
    # RDI points at the resident vector throughout the prologue. RSI is
    # the private two-lane output at RBP-48. RBP-8 holds the stop vector.
    return (boot.ROOT_ENTRY + bytes.fromhex(
        "55 48 89 e5 48 81 ec 38 00 00 00 48 8d 87 a8 00 00 00 48 89 85 f8 ff ff ff "
        "48 8d b5 d0 ff ff ff e8") + struct.pack("<i", -PRIVATE_RETURN) +
        bytes.fromhex("48 8b 85 d0 ff ff ff 48 8b 95 e0 ff ff ff fa 48 8b bd f8 ff ff ff c9 e9 00 00 00 00"))


def verify_text(code):
    require(len(code) == EXTENT and code[PUBLIC:] == wrapper(), "wrong boot view transfer")
    for i, pos in enumerate(READS):
        slot = -32 - 16 * (i // 2) + 8 * (i % 2)
        require(code[pos:pos+14] == b"\x48\x8b\x87" + struct.pack("<i", 8*i) +
                b"\x48\x89\x85" + struct.pack("<i", slot), "wrong private boot view load")
    for start, call, lanes in EDGES.values():
        pushes = b"".join(b"\x48\x8b\x85" + struct.pack("<i", disp) + b"\x50" for disp in lanes)
        require(code[start:start+len(pushes)] == pushes and
                code[call+5:call+9] == b"\x48\x83\xc4" + bytes([len(lanes)*8]), "resident stack lanes differ")
    for name, site in ORIGINS.items():
        require(code[site:site+5] == (b"\xe9" if name == boot.STOP else b"\xe8") + bytes(4),
                "wrong boot import transfer")
    require(sha256(code).hexdigest() == TEXT, "changed private boot logic")


def inspect_object(raw):
    require(sha256(raw).hexdigest() == OBJECT, "resident boot object changed")
    parsed = elf(raw)
    sections = parsed["sections"]
    require(sections[ABI]["data"] == metadata() and
            [row["name"] for row in parsed["records"][2:]] == [boot.SYMBOL, *ORIGINS]
            and parsed["symbols"][boot.SYMBOL]["value"] == PUBLIC, "resident boot ABI or export differs")
    verify_text(sections[".text"]["data"])
    relocations = list(struct.iter_unpack("<QQq", sections[".rela.text"]["data"]))
    require(relocations == [(pos+1, (i << 32) | 4, -4) for i, pos in enumerate(ORIGINS.values(), 3)],
            "resident boot relocations differ")
    return dict(metadata_sha256=sha256(metadata()).hexdigest(),
                relocations=[dict(offset=pos+1, target=name) for name, pos in ORIGINS.items()])


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER, "wrong boot view compiler")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    inspect_object(raw)
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and data == source() and
            digest(compiler) == COMPILER, "unstable resident boot compiler")
    (output / "bootview.hepta").write_bytes(data)
    obj = output / "bootflow.o"
    obj.write_bytes(raw)
    return obj


def selected(image):
    return ABI in image["sections"]


def origin(s):
    return s[boot.SYMBOL] - PUBLIC


def bind_nested(image, s):
    require(boot.rooted(s) and boot.rooted(image["symbols"]) and selected(image)
            and not {boot.VECTOR, boot.PAIR}.intersection(s) and not {boot.VECTOR, boot.PAIR}.intersection(image["symbols"])
            and not {boot.SECTION, boot.VECTOR_SECTION, boot.PAIR_SECTION, boot.TAIL_SECTION,
                     boot.ROOT_SECTION}.intersection(image["sections"]), "mixed resident boot profile")
    row = image["sections"][ABI]
    require((row["type"], row["flags"], row["alignment"], row["data"]) == (1, 0, 8, metadata()),
            "linked resident boot ABI changed")
    start = origin(s)
    code = bytearray(boot.binding.section_bytes(image, start, EXTENT))
    text = image["sections"][".text"]["index"]
    for name in (boot.SYMBOL, *ORIGINS):
        target = image["symbols"][name]
        require(target["section"] == text and target["value"] == s[name], "resident provider moved")
    for name, pos in ORIGINS.items():
        require(start + pos + 5 + struct.unpack_from("<i", code, pos+1)[0] == s[name], "wrong resident transfer")
        code[pos+1:pos+5] = bytes(4)
    verify_text(code)


def bind_images(images, s, raw):
    inspect_object(raw)
    for image in images:
        bind_nested(image, s)
    # Preserve the existing API order regardless of source call order.
    return [origin(s) + ORIGINS[name] + 5 for name in (boot.EARLY, boot.ENTRY, boot.IMAGE)]
