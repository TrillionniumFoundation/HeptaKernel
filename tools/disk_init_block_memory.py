# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild five boot-memory providers with HIA block-local slots."""
from hashlib import sha256
import json
import re
import struct

import check_disk_init_fault_stack as binding
import disk_init_block12 as blocks
from disk_init_boot_observe import ROOT, digest, require, run

LOCK = ROOT / "compatibility/hia-block12/boot-memory.json"
LOCK_SHA = "272c3402c53e2c516544ab723854b7a127efa44b30226c996250ce787a106b38"
KINDS = ("admit", "owner", "mmap", "e820", "reservation")
SLOTS = (80, 45, 46, 47, 48)
ARCHIVE = ("080-memory-admit.o", "045-owner.o", "046-mmap.o", "047-e820.o", "048-reservation.o")
FILES = ("disk_init_memory_admit", "disk_boot_memory", "multiboot_mmap", "e820_region", "reservation_gate")
SYMBOLS = ("native_disk_init_memory_admit", "native_disk_boot_memory",
           "boot_native_mmap", "boot_native_e820", "boot_native_reservation")
EDGES = ((1,), (2, 3, 4), (), (), ())


def evidence():
    data = LOCK.read_bytes()
    require(sha256(data).hexdigest() == LOCK_SHA, "boot memory lock differs")
    return dict(compact12_compiler_sha256=blocks.previous.COMPILER, block12_compiler_sha256=blocks.COMPILER,
                providers=json.loads(data))


def pins(key="object_sha256"):
    rows = evidence()["providers"]
    return tuple(rows[kind][key] for kind in KINDS)


def sources(i):
    raw = (ROOT / "src" / (FILES[i] + ".hepta")).read_bytes()
    if i >= 2:
        header, body = raw.split(b"\n", 1)
        match = re.match(rb"fn ([A-Za-z_0-9]+)\(", body)
        require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf" and match and
                not re.search(rb'"function"\s*:\s*"' + match[1] + rb'"', body), "unexpected map provider")
        public = SYMBOLS[i].encode()
        raw = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(" + public + b")\n" +
               body.replace(b"fn " + match[1] + b"(", b"fn " + public + b"(", 1))
    prior = raw.replace(b".link-views.v1" if i >= 2 else b".disjoint.v1", b".compact12.v1", 1)
    current = prior.replace(b".compact12.v1", b".block12.v1", 1)
    inputs = (raw, prior, current)
    row = evidence()["providers"][KINDS[i]]
    for src, field in zip(inputs, ("original", "compact", "block"), strict=True):
        require(sha256(src).hexdigest() == row[field + "_source_sha256"], "memory source differs")
    return inputs


def compare(i, archived, reference, raw):
    row = evidence()["providers"][KINDS[i]]
    require(sha256(archived).hexdigest() == row["archived_sha256"] and
            sha256(reference).hexdigest() == row["compact_object_sha256"], "boot memory reference differs")
    source = sources(i)[1]
    prior = blocks.frames.compare(reference, archived, source, slots=12)
    require(prior["ordinary_metadata_identical"] and
            [call["target"] for call in prior["current"]["external_calls"]] ==
            [SYMBOLS[target] for target in EDGES[i]], "memory call graph differs")
    result = blocks.compare_layout(reference, raw, source, capacity=12)
    return dict(compact=prior, block=result)


def compile_group(output, compact, compiler, archived):
    compact, compiler = compact.resolve(strict=True), compiler.resolve(strict=True)
    require(tuple(map(digest, archived)) == pins("archived_sha256") and
            digest(compact) == blocks.previous.COMPILER and digest(compiler) == blocks.COMPILER,
            "boot memory prerequisites differ")
    results = []
    for i, kind in enumerate(KINDS):
        original, prior, current = sources(i)
        old = archived[i].read_bytes()
        require(old == run(compact, cwd=output, input=original, env={"PATH": ""}), "legacy memory rebuild failed")
        reference = run(compact, cwd=output, input=prior, env={"PATH": ""})
        raw = run(compiler, cwd=output, input=current, env={"PATH": ""})
        require(raw == run(compiler, cwd=output, input=current, env={"PATH": ""}) and
                sha256(raw).hexdigest() == pins()[i], "block memory rebuild differs")
        proof = compare(i, old, reference, raw)
        prefix = output / ("boot-memory-" + kind)
        for suffix, data in ((".compact.hepta", prior), (".compact.o", reference),
                             (".hepta", current), (".o", raw)):
            prefix.with_suffix(suffix).write_bytes(data)
        prefix.with_suffix(".json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
        require(digest(prefix.with_suffix(".json")) == pins("proof_sha256")[i] and
                sources(i) == (original, prior, current), "memory proof or source changed")
        results.append(prefix.with_suffix(".o"))
    require(tuple(map(digest, archived)) == pins("archived_sha256") and
            digest(compact) == blocks.previous.COMPILER and digest(compiler) == blocks.COMPILER,
            "memory compiler or archive changed")
    return results


def checked_object(output, i):
    prefix = output / ("boot-memory-" + KINDS[i])
    _, prior, current = sources(i)
    raw = prefix.with_suffix(".o").read_bytes()
    require(digest(output / "native" / ARCHIVE[i]) == pins("archived_sha256")[i] and
            digest(prefix.with_suffix(".compact.o")) == pins("compact_object_sha256")[i] and
            digest(prefix.with_suffix(".json")) == pins("proof_sha256")[i] and
            prefix.with_suffix(".compact.hepta").read_bytes() == prior and
            prefix.with_suffix(".hepta").read_bytes() == current and
            sha256(raw).hexdigest() == pins()[i], "boot memory artifacts differ")
    return raw


def bind(output, image, symbols, component):
    graph = json.loads((output / "capture-admission/graph.json").read_bytes())["prelink"]
    require(component.get("block12_memory") == evidence() and
            graph["admitted_object_sha256"] == component["admitted_object_sha256"] ==
            [component["object_sha256"], *pins()] and
            (graph["code"], graph["objects"], graph["records"], graph["relocations"]) == (0, 6, 11, 5),
            "boot memory admission differs")
    sites = {}
    for i, name in enumerate(SYMBOLS):
        parsed = blocks.frames.elf(checked_object(output, i))
        body = bytearray(parsed["sections"][".text"]["data"])
        public = parsed["symbols"][name]["value"]
        base = symbols[name] - public
        calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
        require(len(calls) == len(EDGES[i]), "unexpected memory relocation count")
        for j, (offset, info, addend) in zip(EDGES[i], calls, strict=True):
            require(info & 0xffffffff == 4 and addend == -4 and
                    parsed["records"][info >> 32]["name"] == SYMBOLS[j] and
                    body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "memory relocation differs")
            after = base + offset + 4
            struct.pack_into("<i", body, offset, symbols[SYMBOLS[j]] - after)
            sites["memory_" + KINDS[j] + "_return"] = after
        require(image["symbols"][name]["value"] == symbols[name] and
                binding.section_bytes(image, base, len(body)) == body, "linked memory code differs")
        pattern = bytes.fromhex("48 8d bd c0 ff ff ff 48 8d b5 f0 ff ff ff e8")
        require(body.count(pattern, public) == 1 and
                body[public:public + 11] == bytes.fromhex("55 48 89 e5 48 81 ec 40 00 00 00"),
                "memory export layout differs")
        end = body.index(pattern, public) + len(pattern) + 4
        require(end + struct.unpack_from("<i", body, end - 4)[0] == 0, "memory private entry differs")
        sites["memory_" + KINDS[i] + "_private"] = base
        sites["memory_" + KINDS[i] + "_private_return"] = base + end
    return sites
