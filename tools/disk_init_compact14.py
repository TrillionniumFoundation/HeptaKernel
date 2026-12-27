# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the exact read-only ext2 parser and anonymous ownership checker."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import compact_frames as frames
import disk_init_compact_fetch as fetch

COMPILER = "8074fd9ee91b4a4e0f1c05265b40fb4ce9072aa7c9eeb015dbcb0e49d3c29c12"
VM = "7ae28a6d2a7dafaa9beab69c44d3f5dff0e3ec69dce12dc94d1e0d52823b30c0"
INIT = "native_disk_init_anon_init"
SYMBOLS = {"parser": fetch.PARSER, "ownership": "native_disk_init_anon_ownership"}
FILES = {"parser": "027-parser.o", "ownership": "060-ownership.o"}
PREVIOUS = {"parser": fetch.PARSER_SHA, "ownership": "481c89ebaa45a113911250d4bb5ff00d420bae5f213803cb963b89183237a63b"}
SOURCES = {
    "parser": "4acb32464d2fb8e4cf4f957774a56d421d8ce5c598f8b13255c6411a881ac475",
    "ownership": "5c9ca9127f0cb7392c9b9e10197cde7d22a0e39b6adba410da61c0cac7700dae",
}
OBJECTS = {
    "parser": "95f97fea3e2c9bdb27c6e23618367d65af745c4ecfd6224ec6d8e5e5233a911f",
    "ownership": "10f1ab4a621ec3a624f2895cad955b379cd014c36f205b5eb405d9a11daa7228",
}


def source(kind):
    if kind == "parser":
        original = (ROOT / "src/ext2_readonly.hepta").read_bytes()
        require(sha256(original).hexdigest() == "e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6",
                "ext2 parser source differs")
        original = original.replace(b"exports(f0)", b"exports(native_disk_exec_parser)", 1)
        original = original.replace(b"fn f0(", b"fn native_disk_exec_parser(", 1)
    else:
        original = (ROOT / "src/disk_init_anon_ownership.hepta").read_bytes()
    data = original.replace(b".link-views.v1", b".compact14.v1", 1)
    require(sha256(data).hexdigest() == SOURCES[kind], "compact14 input source differs")
    return original, data


def evidence(kind):
    return dict(source_sha256=SOURCES[kind], object_sha256=OBJECTS[kind], previous_sha256=PREVIOUS[kind],
                compiler_sha256=COMPILER, private_frame_reduction_bytes=336, export_frame_reduction_bytes=48)


def compile_provider(output, compiler, kind, previous):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(previous) == PREVIOUS[kind], "compact14 inputs differ")
    old, data = source(kind)
    legacy = run(compiler, input=old, cwd=output, env={"PATH": ""})
    require(legacy == previous.read_bytes() and sha256(legacy).hexdigest() == PREVIOUS[kind],
            "legacy provider changed")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECTS[kind] and
            raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(kind) == (old, data), "provider rebuild differs")
    checked = frames.compare(raw, legacy, data, slots=14)
    require(checked["ordinary_metadata_identical"] and checked["private_frame_reduction_bytes"] == 336 and
            not checked["current"]["external_calls"], "provider graph changed")
    prefix = output / ("compact14-" + kind)
    prefix.with_suffix(".json").write_text(json.dumps(checked, sort_keys=True, indent=2) + "\n")
    prefix.with_suffix(".hepta").write_bytes(data)
    obj = prefix.with_suffix(".o")
    obj.write_bytes(raw)
    return obj


def bind(output, image, symbols, component, kind):
    prefix = output / ("compact14-" + kind)
    require(digest(output / "native" / FILES[kind]) == PREVIOUS[kind] and
            prefix.with_suffix(".hepta").read_bytes() == source(kind)[1], "compact14 profile differs")
    if kind == "ownership" and "scan_sha256" in component["compact14_ownership"]:
        import disk_init_ownership_spans as spans
        raw = spans.bind_inputs(output, component)
    else:
        require(component["compact14_" + kind] == evidence(kind), "compact14 evidence differs")
        raw = prefix.with_suffix(".o").read_bytes()
        require(sha256(raw).hexdigest() == OBJECTS[kind], "compact14 object differs")
    local = "block14_" + kind in component
    require(local == (output / ("block14-" + kind + ".o")).is_file(), "inconsistent block14 provider")
    if local:
        import disk_init_block14 as blocks
        require(sha256(raw).hexdigest() == blocks.PREVIOUS[kind], "block14 predecessor differs")
        raw = blocks.checked_object(output, component, kind)
    parsed = frames.elf(raw)
    symbol = SYMBOLS[kind]
    site = parsed["symbols"][symbol]["value"]
    origin = symbols[symbol] - site
    body = parsed["sections"][".text"]["data"]
    require(not parsed["sections"][".rela.text"]["data"] and image["symbols"][symbol]["value"] == symbols[symbol]
            and binding.section_bytes(image, origin, len(body)) == body, "compact14 loaded text differs")
    pattern = bytes.fromhex("48 8d bd c0 ff ff ff 48 8d b5 f0 ff ff ff e8")
    require(body.count(pattern, site) == 1 and body[site:site + 11] == bytes.fromhex("55 48 89 e5 48 81 ec 40 00 00 00"),
            "compact14 export frame differs")
    after = body.index(pattern, site) + len(pattern) + 4
    require(after + struct.unpack_from("<i", body, after - 4)[0] == 0, "compact14 private target differs")
    return origin, origin + after


def ownership_returns(output, image, symbols):
    raw = (output / "native/063-vm-frame.o").read_bytes()
    require(sha256(raw).hexdigest() == VM, "anonymous caller changed")
    parsed = frames.elf(raw)
    body = bytearray(parsed["sections"][".text"]["data"])
    origin = symbols[INIT] - parsed["symbols"][INIT]["value"]
    returns = []
    for offset, info, addend in struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]):
        name = parsed["records"][info >> 32]["name"]
        require(info & 0xffffffff == 4 and addend == -4 and body[offset - 1:offset + 4] == b"\xe8" + bytes(4),
                "VM relocation differs")
        after = origin + offset + 4
        struct.pack_into("<i", body, offset, symbols[name] - after)
        if name == SYMBOLS["ownership"]:
            returns.append(after)
    require(returns == [origin + 0x6d40, origin + 0x6e7b] and
            binding.section_bytes(image, origin, len(body)) == body, "VM ownership edges differ")
    return returns
