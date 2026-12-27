# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the bounded physical memory manager under the compact12 layout."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import compact_frames as frames
import disk_init_compact12 as wide

KINDS = ("coordinator", "discover", "pages")
SLOTS = (53, 54, 55)
GRAPH = (2, 4, 5)
SYMBOLS = (wide.memory.PROVIDERS[0], "native_disk_init_pmm_discover", wide.PAGES)
FILES = ("disk_init_arena_pmm", "pmm_multi_init", "pmm_multi_arena")
PREVIOUS = (wide.memory.PMM_SHA, "bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d", wide.PAGES_SHA)
SOURCES = (
    "56213c72af557a41dfcaa32cdbd485d8af56e5e167fa60bfe594fa1aeaf9aa5b",
    "fcbd8f4fbd24c2955795241c39e798faaef2ec58149a5a5f607c0df78d790b3d",
    "476d38d34bd4973dcd83744f85126c4ba372fcc1e843d5a826bf5a49af7d7e02",
)
OBJECTS = (
    "3cb0d74e5b9f8773cde680fc78bab2732141d654d8019d9c7ea78bb8c80581fb",
    "6eafcfec78e89351c23e11feeca792cf35cabec4f20e1a51907b378f122a3d0e",
    "bcc9fc944d7de1387019b9a6732467f012eac3068564e720ba8a9c59d40f02e7",
)


def evidence():
    return {kind: dict(source_sha256=SOURCES[i], object_sha256=OBJECTS[i], previous_sha256=PREVIOUS[i],
                       compiler_sha256=wide.COMPILER, private_frame_reduction_bytes=368,
                       export_frame_reduction_bytes=48) for i, kind in enumerate(KINDS)}


def source(i):
    raw = (ROOT / "src" / (FILES[i] + ".hepta")).read_bytes()
    if i:
        header, body = raw.split(b"\n", 1)
        prior = b"fn " + FILES[i].encode() + b"("
        public = SYMBOLS[i].encode()
        require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf" and body.startswith(prior),
                "PMM provider header differs")
        raw = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(" + public + b")\n"
               + body.replace(prior, b"fn " + public + b"(", 1))
    data = raw.replace(b".link-views.v1" if i else b".disjoint.v1", b".compact12.v1", 1)
    require(sha256(data).hexdigest() == SOURCES[i], "PMM provider source differs")
    return raw, data


def compile_providers(output, compiler, previous):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == wide.COMPILER and tuple(map(digest, previous)) == PREVIOUS,
            "compact PMM prerequisites differ")
    objects = []
    for i, kind in enumerate(KINDS):
        original, data = source(i)
        legacy = run(compiler, input=original, cwd=output, env={"PATH": ""})
        require(sha256(legacy).hexdigest() == PREVIOUS[i] and legacy == previous[i].read_bytes(),
                "archived PMM object changed")
        raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
        require(sha256(raw).hexdigest() == OBJECTS[i] and
                raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
                digest(compiler) == wide.COMPILER and source(i) == (original, data), "PMM rebuild differs")
        checked = frames.compare(raw, legacy, data, slots=12)
        calls = [(row["caller"], row["target"]) for row in checked["current"]["external_calls"]]
        require(checked["ordinary_metadata_identical"] and checked["private_frame_reduction_bytes"] == 368 and
                calls == ([] if i else [("pmm_init_invoke", SYMBOLS[1]), ("pmm_count_invoke", SYMBOLS[2])]),
                "unexpected PMM targets")
        prefix = output / ("compact-pmm-" + kind)
        prefix.with_suffix(".hepta").write_bytes(data)
        prefix.with_suffix(".json").write_text(json.dumps(checked, indent=2, sort_keys=True) + "\n")
        obj = prefix.with_suffix(".o")
        obj.write_bytes(raw)
        objects.append(obj)
    return objects


def pins(block_pmm):
    if block_pmm:
        import disk_init_block12 as blocks
        return blocks.pmm_objects()
    return OBJECTS


def bind(output, image, symbols, component):
    require(component.get("compact_pmm") == evidence() and "compact12_claim" in component and
            "compact_memory" in component, "compact PMM profile differs")
    graph = json.loads((output / "boot-resources-admission/graph.json").read_bytes())
    admitted = graph["prelink"]["admitted_object_sha256"]
    local = "block12_pmm" in component
    require(all((output / ("block12-pmm-" + kind + ".o")).is_file() == local for kind in KINDS),
            "inconsistent PMM block objects")
    if local:
        import disk_init_block12 as blocks
        require(component["block12_pmm"] == blocks.pmm_evidence() and
                component.get("block12_claim") == blocks.evidence("claim"), "invalid PMM block profile")
    require(len(admitted) == 8 and tuple(admitted[i] for i in GRAPH) == pins(local),
            "PMM object graph differs")
    sites = {}
    for i, kind in enumerate(KINDS):
        prefix = output / ("compact-pmm-" + kind)
        raw = prefix.with_suffix(".o").read_bytes()
        require(sha256(raw).hexdigest() == OBJECTS[i] and prefix.with_suffix(".hepta").read_bytes() == source(i)[1]
                and digest(output / f"native/{SLOTS[i]:03d}-{kind}.o") == PREVIOUS[i], "PMM artifacts differ")
        if local:
            raw = blocks.checked_object(output, component, blocks.PMM[i])
        parsed = frames.elf(raw)
        body = bytearray(parsed["sections"][".text"]["data"])
        symbol = SYMBOLS[i]
        public = parsed["symbols"][symbol]["value"]
        origin = symbols[symbol] - public
        calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
        require(len(calls) == (0 if i else 2), "unexpected PMM relocation count")
        for target, (offset, info, addend) in enumerate(calls, 1):
            require(info & 0xffffffff == 4 and addend == -4 and
                    parsed["records"][info >> 32]["name"] == SYMBOLS[target] and
                    body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "unexpected PMM call site")
            after = origin + offset + 4
            struct.pack_into("<i", body, offset, symbols[SYMBOLS[target]] - after)
            sites["pmm_" + KINDS[target] + "_return"] = after
        require(image["symbols"][symbol]["value"] == symbols[symbol] and
                binding.section_bytes(image, origin, len(body)) == body, "linked PMM code differs")
        pattern = bytes.fromhex("48 8d bd c0 ff ff ff 48 8d b5 f0 ff ff ff e8")
        require(body.count(pattern, public) == 1 and
                body[public:public + 11] == bytes.fromhex("55 48 89 e5 48 81 ec 40 00 00 00"),
                "PMM export layout differs")
        end = body.index(pattern, public) + len(pattern) + 4
        require(end + struct.unpack_from("<i", body, end - 4)[0] == 0, "PMM private entry differs")
        sites["pmm_" + kind + "_private"] = origin
        sites["pmm_" + kind + "_private_return"] = origin + end
    return sites
