# SPDX-License-Identifier: GPL-2.0-only
"""Admit only the two specified wider private frame layouts under compact12."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import compact_frames as frames
import disk_init_compact_memory as memory
import disk_init_import_block_size as reader

COMPILER = "126043a5109cad4d84f9ac04fe1e7e652a6404d1cf0569982e30e2080933746f"
CLAIM_SOURCE = ROOT / "src/disk_init_user_memory_claim.hepta"
PAGES_SHA = "e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7"
PAGES = "native_disk_init_pmm_pages"
SYMBOLS = {"import": reader.IMPORT, "claim": memory.PROVIDERS[1]}
PREVIOUS = {"import": reader.OBJECT, "claim": memory.CLAIM_SHA}
OBJECTS = {
    "import": "cdeaac85797ea4496804caa777cbb96026fed26a787aaa9d6db57d609c272d6e",
    "claim": "754964f7f52960d7361a8a64c22ed788d79a6febfdd821fbb5c9f163b24fa0ec",
}
SOURCES = {
    "import": "f478697a749a3bfe4b3961125f1c7bb11419045e809fa1955036820bedc787fd",
    "claim": "dbed82e2b769c05c4da4886777ddb16cc64da863fd806a67fc5e089485e8bbea",
}


def source(kind):
    original = reader.source() if kind == "import" else CLAIM_SOURCE.read_bytes()
    expected = reader.SOURCE if kind == "import" else "5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7"
    require(sha256(original).hexdigest() == expected, "compact12 input source differs")
    mode = b".subviews.v1" if kind == "import" else b".disjoint.v1"
    data = original.replace(mode, b".compact12.v1", 1)
    require(sha256(data).hexdigest() == SOURCES[kind], "compact12 provider source changed")
    return original, data


def evidence(kind):
    return dict(source_sha256=SOURCES[kind], object_sha256=OBJECTS[kind], previous_sha256=PREVIOUS[kind],
                compiler_sha256=COMPILER, private_frame_reduction_bytes=368, export_frame_reduction_bytes=48)


def compile_provider(output, compiler, kind, previous):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(previous) == PREVIOUS[kind], "compact12 inputs differ")
    old, data = source(kind)
    legacy = run(compiler, input=old, cwd=output, env={"PATH": ""})
    require(legacy == previous.read_bytes() and sha256(legacy).hexdigest() == PREVIOUS[kind],
            "legacy provider changed")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECTS[kind] and
            raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(kind) == (old, data), "provider rebuild differs")
    checked = frames.compare(raw, legacy, data, slots=12)
    calls = [(row["caller"], row["target"]) for row in checked["current"]["external_calls"]]
    require(checked["ordinary_metadata_identical"] and checked["private_frame_reduction_bytes"] == 368 and
            calls == ([] if kind == "import" else [("um_invoke", PAGES)]), "provider call graph changed")
    prefix = output / ("compact12-" + kind)
    prefix.with_suffix(".json").write_text(json.dumps(checked, sort_keys=True, indent=2) + "\n")
    prefix.with_suffix(".hepta").write_bytes(data)
    obj = prefix.with_suffix(".o")
    obj.write_bytes(raw)
    return obj


def bind(output, image, symbols, component, kind):
    prefix = output / ("compact12-" + kind)
    previous = output / ("import-block-size.o" if kind == "import" else "native/056-user-memory-claim.o")
    require(component["compact12_" + kind] == evidence(kind) and digest(previous) == PREVIOUS[kind] and
            prefix.with_suffix(".hepta").read_bytes() == source(kind)[1], "compact12 profile differs")
    raw = prefix.with_suffix(".o").read_bytes()
    require(sha256(raw).hexdigest() == OBJECTS[kind], "compact12 object differs")
    local = "block12_" + kind in component
    require(local == (output / ("block12-" + kind + ".o")).is_file(), "inconsistent block provider")
    if local:
        import disk_init_block12 as blocks
        raw = blocks.checked_object(output, component, kind)
    parsed = frames.elf(raw)
    symbol = SYMBOLS[kind]
    origin = symbols[symbol] - parsed["symbols"][symbol]["value"]
    body = bytearray(parsed["sections"][".text"]["data"])
    calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
    if kind == "claim":
        require(len(calls) == 1 and digest(output / "native/055-pages.o") == PAGES_SHA,
                "claim page provider changed")
        offset, info, addend = calls[0]
        require(info & 0xffffffff == 4 and parsed["records"][info >> 32]["name"] == PAGES and
                addend == -4 and body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "claim relocation differs")
        struct.pack_into("<i", body, offset, symbols[PAGES] - (origin + offset + 4))
    else:
        require(not calls, "unexpected boot importer provider")
    require(binding.section_bytes(image, origin, len(body)) == body, "compact12 loaded text differs")
    # Both public roots have three two-lane arguments and one scalar result.
    # Pin the wrapper's frame size, argument/result addresses and direct call.
    site = symbols[symbol] - origin
    pattern = bytes.fromhex("48 8d bd c0 ff ff ff 48 8d b5 f0 ff ff ff e8")
    require(body.count(pattern, site) == 1 and body[site:site + 11] == bytes.fromhex("55 48 89 e5 48 81 ec 40 00 00 00"),
            "compact12 export frame differs")
    after = body.index(pattern, site) + len(pattern) + 4
    require(after + struct.unpack_from("<i", body, after - 4)[0] == 0, "compact12 private target differs")
    return origin, origin + after
