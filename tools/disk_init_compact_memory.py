# SPDX-License-Identifier: GPL-2.0-only
"""Verify the exact resource-profile replacement for memory-start object 079."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import compact_frames

ORIGINAL = ROOT / "src/disk_init_memory_start.hepta"
ORIGINAL_SHA = "a98695c3c5db712cdf4149cd5f3423b5d737c8897ce4e7c2b36cf7a2ee3447a6"
ARCHIVED = "a7ddd3eab2a87cd1b793c4bfc75a847e9205af0a928abc3197d80378dd914be8"
SOURCE = "02992bb545d59e2409730796a6c157c25a723cb10638e9d8b45a7f7f9c89395a"
OBJECT = "8b5dcee8ab9b7e4604a4e08855429eebd9415bc28fd591df6570becc08741ed6"
COMPILER = "cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f"
PMM_SHA = "9f0bac152ccbec4fb16ac9b44a218948db39eb9b3292248380acdef821ed888b"
CLAIM_SHA = "71c9057030b257a59804c52bd19cc8c20f5a511a5f11ff35f06a8a8ec306614e"
SYMBOL = "native_disk_init_memory_start"
PROVIDERS = ("native_disk_init_pmm", "native_disk_init_user_memory_claim")


def source():
    original = ORIGINAL.read_bytes()
    require(sha256(original).hexdigest() == ORIGINAL_SHA, "memory coordinator changed")
    data = original.replace(b".disjoint.v1", b".compact.v1", 1)
    require(sha256(data).hexdigest() == SOURCE, "unexpected compact memory source")
    return data


def compile_memory(output, compiler, archived):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(archived) == ARCHIVED, "wrong memory inputs")
    data = source()
    legacy = run(compiler, input=ORIGINAL.read_bytes(), cwd=output, env={"PATH": ""})
    require(legacy == archived.read_bytes() and sha256(legacy).hexdigest() == ARCHIVED,
            "memory rebuild differs from archive")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == COMPILER and source() == data, "compact memory compilation differs")
    frames = compact_frames.compare(raw, legacy, data)
    calls = [(row["caller"], row["target"]) for row in frames["current"]["external_calls"]]
    require(frames["ordinary_metadata_identical"] and calls == [(SYMBOL, name) for name in PROVIDERS],
            "memory provider graph changed")
    (output / "compact-memory-frames.json").write_text(json.dumps(frames, sort_keys=True, indent=2) + "\n")
    (output / "compact-memory.hepta").write_bytes(data)
    obj = output / "compact-memory.o"
    obj.write_bytes(raw)
    return obj


def evidence():
    return dict(source_sha256=SOURCE, object_sha256=OBJECT, original_sha256=ORIGINAL_SHA,
                archived_sha256=ARCHIVED, compiler_sha256=COMPILER, pmm_sha256=PMM_SHA, claim_sha256=CLAIM_SHA)


def bind(output, image, symbols, component):
    archived = output / "native/079-memory-start.o"
    require(digest(archived) == ARCHIVED and digest(output / "native/053-coordinator.o") == PMM_SHA and
            digest(output / "native/056-user-memory-claim.o") == CLAIM_SHA, "archived memory inputs differ")
    if "compact_memory" in component:
        require(component["compact_memory"] == evidence() and
                (output / "compact-memory.hepta").read_bytes() == source(), "memory profile differs")
        obj, expected = output / "compact-memory.o", OBJECT
    else:
        obj, expected = archived, ARCHIVED
    claim = CLAIM_SHA
    if "compact12_claim" in component:
        import disk_init_compact12 as wide
        require("compact_memory" in component, "claim profile requires compact memory")
        wide.bind(output, image, symbols, component, "claim")
        claim = wide.OBJECTS["claim"]
        if "block12_claim" in component:
            import disk_init_block12 as blocks
            claim = blocks.OBJECTS["claim"]
    block_pmm = "block12_pmm" in component
    require(not block_pmm or "compact_pmm" in component, "PMM block reference missing")
    coordinator = PMM_SHA
    if "compact_pmm" in component:
        import disk_init_compact_pmm as pmm
        pmm.bind(output, image, symbols, component)
        coordinator = pmm.pins(block_pmm)[0]
    raw = obj.read_bytes()
    graph = json.loads((output / "boot-resources-admission/graph.json").read_bytes())
    admitted = graph["prelink"]["admitted_object_sha256"]
    require(len(admitted) == 8 and admitted[0] == expected == sha256(raw).hexdigest() and
            admitted[2:4] == [coordinator, claim], "admitted memory inputs differ")
    parsed = compact_frames.elf(raw)
    origin = symbols[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    body = bytearray(parsed["sections"][".text"]["data"])
    calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
    require(len(calls) == len(PROVIDERS), "memory relocation count differs")
    returns = []
    for (offset, info, addend), provider in zip(calls, PROVIDERS, strict=True):
        require(info & 0xffffffff == 4 and parsed["records"][info >> 32]["name"] == provider and
                addend == -4 and body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "memory relocation differs")
        target = origin + offset + 4
        struct.pack_into("<i", body, offset, symbols[provider] - target)
        returns.append(target)
    require(binding.section_bytes(image, origin, len(body)) == body, "linked memory coordinator differs")
    return returns
