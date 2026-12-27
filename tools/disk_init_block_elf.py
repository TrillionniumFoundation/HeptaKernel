# SPDX-License-Identifier: GPL-2.0-only
"""Compile and prove the HIA ELF admission, metadata and fixed layout providers."""
from hashlib import sha256
import json

import disk_init_block14 as blocks
from disk_init_boot_observe import ROOT, digest, require, run

LOCK = ROOT / "compatibility/hia-block14/exec-elf.json"
LOCK_SHA = "b572f46b59beaf5ca2af73ecb5dad6cac1ca895fd3e322cbebaf1ee9e329e8e3"
KINDS = ("prepare", "load", "layout")
SLOTS = (78, 28, 49)
ARCHIVE = ("078-exec-prepare.o", "028-load.o", "049-elf-layout.o")
FILES = ("disk_init_exec_prepare", "elf64_load_metadata", "disk_init_elf_layout")
SYMBOLS = ("native_disk_init_exec_prepare", "native_disk_exec_load", "native_disk_init_elf_layout")
EDGES = ((1, 2), (), ())


def evidence():
    data = LOCK.read_bytes()
    require(sha256(data).hexdigest() == LOCK_SHA, "ELF provider lock differs")
    return dict(compact14_compiler_sha256=blocks.previous.COMPILER, block14_compiler_sha256=blocks.COMPILER,
                providers=json.loads(data))


def pins(key="object_sha256"):
    rows = evidence()["providers"]
    return tuple(rows[kind][key] for kind in KINDS)


def sources(i):
    raw = (ROOT / "src" / (FILES[i] + ".hepta")).read_bytes()
    if i == 1:
        raw = raw.replace(b"exports(elf64_load_metadata)", b"exports(native_disk_exec_load)", 1)
        raw = raw.replace(b"fn elf64_load_metadata(", b"fn native_disk_exec_load(", 1)
    prior = raw.replace(b".link-views.v1" if i else b".disjoint.v1", b".compact14.v1", 1)
    require(sha256(raw).hexdigest() == pins("original_source_sha256")[i] and
            sha256(prior).hexdigest() == pins("compact_source_sha256")[i], "ELF provider input differs")
    return raw, prior


def compile_group(output, compact, compiler, archived):
    compact = compact.resolve(strict=True)
    require(digest(compact) == blocks.previous.COMPILER and tuple(map(digest, archived)) == pins("archived_sha256"),
            "ELF reference changed")
    results = []
    for i, kind in enumerate(KINDS):
        original, prior = sources(i)
        archived_raw = archived[i].read_bytes()
        require(run(compact, input=original, cwd=output, env={"PATH": ""}) == archived_raw,
                "archived ELF provider rebuild differs")
        reference = run(compact, input=prior, cwd=output, env={"PATH": ""})
        require(sha256(reference).hexdigest() == pins("compact_object_sha256")[i], "compact14 reference differs")
        check = blocks.slots.frames.compare(reference, archived_raw, prior, slots=14)
        require(check["ordinary_metadata_identical"] and
                [call["target"] for call in check["current"]["external_calls"]] ==
                [SYMBOLS[j] for j in EDGES[i]], "ELF provider graph changed")
        prefix = output / ("compact14-" + kind)
        prefix.with_suffix(".hepta").write_bytes(prior)
        prefix.with_suffix(".o").write_bytes(reference)
        results.append(blocks.compile_provider(output, compiler, kind, prefix.with_suffix(".o")))
    require(tuple(map(digest, results)) == pins() and tuple(map(digest, archived)) == pins("archived_sha256") and
            digest(compact) == blocks.previous.COMPILER, "ELF inputs changed during build")
    return results


def checked_object(output, i):
    kind = KINDS[i]
    prefix = output / ("compact14-" + kind)
    require(digest(output / "native" / ARCHIVE[i]) == pins("archived_sha256")[i] and
            digest(prefix.with_suffix(".o")) == pins("compact_object_sha256")[i] and
            prefix.with_suffix(".hepta").read_bytes() == sources(i)[1], "ELF reference artifacts differ")
    record = {"block14_" + kind: blocks.evidence(kind)}
    return blocks.checked_object(output, record, kind)


def bind(output, image, symbols, component):
    graph = json.loads((output / "import-exec-admission/graph.json").read_bytes())["prelink"]
    require(component.get("block14_elf") == evidence() and "block14_parser" in component and
            graph["admitted_object_sha256"] == component["admitted_object_sha256"] and
            component["admitted_object_sha256"][4:] == list(pins()) and
            (graph["code"], graph["objects"], graph["records"], graph["relocations"]) == (0, 7, 13, 7),
            "ELF provider admission differs")
    return blocks.slots.bind_exports(output, image, symbols, KINDS, SYMBOLS, EDGES, checked_object, "elf")
