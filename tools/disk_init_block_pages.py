# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the three HIA providers which plan then populate all five init pages."""
from hashlib import sha256
import json
import struct

import disk_init_block14 as blocks
import disk_init_exec_result as execute
from disk_init_boot_observe import ROOT, digest, require, run

LOCK = ROOT / "compatibility/hia-block14/page-layout.json"
LOCK_SHA = "5276b896cc1d9f33a5a526b0bbbe5ee97e3ea1f47e518b9243787b47d772e46d"
KINDS = ("pages", "plan", "fill")
SLOTS = (84, 29, 30)
ARCHIVE = ("084-pages-start.o", "029-elf-pages.o", "030-fill.o")
FILES = ("disk_init_pages_start", "disk_init_elf_pages", "elf64_page_fill")
SYMBOLS = ("native_disk_init_pages_start", "native_disk_init_elf_pages", "native_disk_exec_fill")
PLAN = "native_disk_exec_plan"
EDGES = ((1,), (2,) * 5, ())


def evidence():
    data = LOCK.read_bytes()
    require(sha256(data).hexdigest() == LOCK_SHA, "page provider lock differs")
    return dict(compact14_compiler_sha256=blocks.previous.COMPILER, block14_compiler_sha256=blocks.COMPILER,
                core_sha256=execute.CORE[1], providers=json.loads(data))


def pins(key="object_sha256"):
    rows = evidence()["providers"]
    return tuple(rows[kind][key] for kind in KINDS)


def sources(i):
    raw = (ROOT / "src" / (FILES[i] + ".hepta")).read_bytes()
    if i == 2:
        raw = raw.replace(b".v8 selfhost_elf", b".link-views.v1 selfhost_elf\nexports(native_disk_exec_fill)", 1)
        raw = raw.replace(b"fn elf64_page_fill(", b"fn native_disk_exec_fill(", 1)
    prior = raw.replace(b".link-views.v1" if i == 2 else b".disjoint.v1", b".compact14.v1", 1)
    require(sha256(raw).hexdigest() == pins("original_source_sha256")[i] and
            sha256(prior).hexdigest() == pins("compact_source_sha256")[i], "page provider input differs")
    return raw, prior


def check_graph(graph):
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 3, 6, 6) and
            gate["admitted_object_sha256"] == list(pins()), "ELF page admission differs")


def compile_group(output, compact, compiler, core, archived, *, admitter=None):
    compact, core = compact.resolve(strict=True), core.resolve(strict=True)
    execute.check_compiler(core, execute.CORE)
    require(digest(compact) == blocks.previous.COMPILER and
            tuple(map(digest, archived)) == pins("archived_sha256"), "ELF page references changed")
    results = []
    for i, kind in enumerate(KINDS):
        original, prior = sources(i)
        archived_raw = archived[i].read_bytes()
        require(run(compact, input=original, cwd=output, env={"PATH": ""}) == archived_raw,
                "archived page rebuild differs")
        reference = run(compact, input=prior, cwd=output, env={"PATH": ""})
        require(sha256(reference).hexdigest() == pins("compact_object_sha256")[i], "compact14 reference differs")
        check = blocks.slots.frames.compare(reference, archived_raw, prior, slots=14)
        require(check["ordinary_metadata_identical"] and
                [call["target"] for call in check["current"]["external_calls"]] ==
                [SYMBOLS[j] for j in EDGES[i]], "page provider graph changed")
        prefix = output / ("compact14-" + kind)
        prefix.with_suffix(".hepta").write_bytes(prior)
        prefix.with_suffix(".o").write_bytes(reference)
        results.append(blocks.compile_provider(output, compiler, kind, prefix.with_suffix(".o")))
    directory = output / "block-pages-admission"
    directory.mkdir()
    graph = (admitter or execute.admission.admit_and_link)(core, directory, results, exported=SYMBOLS[0],
                                            expected_object_sha256=list(pins()))
    check_graph(graph)
    require(tuple(map(digest, results)) == pins() and tuple(map(digest, archived)) == pins("archived_sha256") and
            digest(compact) == blocks.previous.COMPILER and digest(core) == execute.CORE[1], "page inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, sort_keys=True, indent=2) + "\n")
    return results, graph


def checked_object(output, i):
    kind = KINDS[i]
    prefix = output / ("compact14-" + kind)
    require(digest(output / "native" / ARCHIVE[i]) == pins("archived_sha256")[i] and
            digest(prefix.with_suffix(".o")) == pins("compact_object_sha256")[i] and
            prefix.with_suffix(".hepta").read_bytes() == sources(i)[1], "ELF page references differ")
    return blocks.checked_object(output, {"block14_" + kind: blocks.evidence(kind)}, kind)


def bind(output, image, symbols, component):
    import check_disk_init_fault_stack as binding
    require(component.get("block14_pages") == evidence() and component["pages_sha256"] == pins()[0],
            "ELF page metadata differs")
    check_graph(json.loads((output / "block-pages-admission/graph.json").read_bytes()))
    sites = {}
    for i, (name, kind) in enumerate(zip(SYMBOLS, KINDS, strict=True)):
        parsed = blocks.slots.frames.elf(checked_object(output, i))
        body = bytearray(parsed["sections"][".text"]["data"])
        public = parsed["symbols"][name]["value"]
        base = symbols[name] - public
        calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
        require(len(calls) == len(EDGES[i]), "unexpected page provider relocation count")
        for j, (offset, info, addend) in enumerate(calls):
            target = SYMBOLS[EDGES[i][j]]
            require(info & 0xffffffff == 4 and addend == -4 and
                    parsed["records"][info >> 32]["name"] == target and
                    body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "unexpected page relocation")
            after = base + offset + 4
            struct.pack_into("<i", body, offset, symbols[target] - after)
            sites["page_fill_return_" + str(j) if i else "page_plan_return"] = after
        require(image["symbols"][name]["value"] == symbols[name] and
                binding.section_bytes(image, base, len(body)) == body, "page provider text differs")
        # Wrapper calls target the function named by each export. The plan
        # and pages exports share the second object, whose first body is plan.
        def call(after, target):
            require(body[after - 5] == 0xe8 and after + struct.unpack_from("<i", body, after - 4)[0] == target,
                    "ELF page private call differs")

        inner = 12443 if i == 1 else 0
        require(body[public:public + 11] == bytes.fromhex("554889e54881ec40000000"),
                "ELF page wrapper frame differs")
        call(public + 90, inner)
        sites["page_" + kind + "_private"] = base + inner
        sites["page_" + kind + "_private_return"] = base + public + 90
        if i == 0:
            call(1669, 2231)
            sites["page_prefix"] = base + 2231
            sites["page_prefix_return"] = base + 1669
        elif i == 1:
            require(symbols[PLAN] == image["symbols"][PLAN]["value"] == base + 33607, "plan export changed")
            call(33697, 0)
            sites["page_select"] = base
            for j in range(5):
                after = 20996 + 1053 * j
                call(after, 0)
                sites["page_select_return_" + str(j)] = base + after
    require(not symbols.keys() & sites.keys(), "page boundary shadows a public symbol")
    return sites
