# SPDX-License-Identifier: GPL-2.0-only
"""Admit the same VFS contracts using HIA native short addressing modes."""
from hashlib import sha256
import json
import shutil
import struct

from disk_init_boot_observe import ROOT, require, run, digest
import compact_frames as frames
import build_hia_vfs_linked_io as io
import build_hia_linux_vfs_dispatch as dispatch
import disk_init_owner_edges as edges
import hia_short_views_overlay as overlay
import rebuild_disk_init_short_views as toolchain

LOCK = ROOT / "compatibility/hia-short-views/vfs.json"
LOCK_SHA = "e391edd6ea91230e39d54073d44d7dcbc844c615547ee4bc8671c6fbab868e00"
COMPILER = "5c75b2721c073c06c70c903185dc7563d3923a7905da01014a04f4c1b4263db1"
CORE = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
GROUP = 25


def sha(raw):
    return sha256(raw).hexdigest()


def relocations(obj):
    return list(struct.iter_unpack("<QQq", obj["sections"][".rela.text"]["data"]))


def encoding(raw):
    """Return the accepted x86 equivalence for a non-branch instruction."""
    if (len(raw) == 7 and raw[:2] in (b"\x48\x89", b"\x48\x8b", b"\x48\x8d")
            and raw[2] & 192 == 128 and raw[2] & 7 != 4):
        disp = int.from_bytes(raw[3:], "little", signed=True)
        if -128 <= disp < 128:
            return "disp8", raw[:2] + bytes([raw[2] - 64, raw[3]])
    if len(raw) == 10 and raw[:2] == b"\x48\xb8":
        x = int.from_bytes(raw[2:], "little")
        if x < 1 << 32:
            return "zero_extend", b"\xb8" + raw[2:6]
        if x >= (1 << 64) - (1 << 31):
            return "sign_extend", b"\x48\xc7\xc0" + raw[2:6]
    return "unchanged", raw


def compare(old, new, *, abi=".hia.abi"):
    """Require one-to-one complete disassembly and the same symbolic target graph."""
    before, after = frames.elf(old), frames.elf(new)
    sections = before["sections"]
    require(abi in (".hia.abi", ".hia.uabi", ".hia.vabi") and abi in sections and
            tuple(sections) == tuple(after["sections"]), "short views changed object sections")
    for name, item in sections.items():
        other = after["sections"][name]
        for key in item:
            if key == "offset" or (key == "size" and name == ".text"):
                continue
            if key == "data" and name in (".text", ".symtab", ".rela.text"):
                continue
            require(item[key] == other[key], f"short views changed section {name} {key}")
    a = sections[".text"]["data"]
    b = after["sections"][".text"]["data"]
    dump = shutil.which("objdump")
    original, linked = frames.decode(a, 0, dump), frames.decode(b, 0, dump)
    require(len(original) == len(linked), "short views changed instruction count")
    moved = dict(zip(original, linked, strict=True))
    moved[len(a)] = len(b)
    for row, other in zip(before["records"], after["records"], strict=True):
        expected = dict(row)
        if row["section"] == sections[".text"]["index"]:
            at = row["value"]
            expected.update(value=moved[at], size=moved[at + row["size"]] - moved[at])
        require(other == expected, "short views changed symbol identity")
    calls = relocations(before)
    external = {at - 1 for at, _, _ in calls}
    require(len(external) == len(calls) and
            [(moved[pc-1]+1, sym, addend) for pc, sym, addend in calls] == relocations(after),
            "short views changed external relocations")
    for at, info, addend in calls:
        require(info & 0xffffffff == 4 and addend == -4 and
                original[at-1].raw == b"\xe8\0\0\0\0", "unexpected external call")
    counts = dict(disp8=0, zero_extend=0, sign_extend=0, unchanged=0, branches=0)
    for at, ins in original.items():
        raw = ins.raw
        other = linked[moved[at]]
        if at not in external and (ins.operation == "call" or ins.operation.startswith("j")):
            width = 1 if len(raw) == 2 else 4
            require((width == 1 and (raw[0] == 0xeb or 0x70 <= raw[0] <= 0x7f)) or
                    (len(raw) == 5 and raw[0] in (0xe8, 0xe9)) or
                    (len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f),
                    "unexpected VFS branch")
            target = ins.following + int.from_bytes(raw[-width:], "little", signed=True)
            require(target in original and moved[target] in linked, "branch target is not an instruction")
            expected = raw[:-width] + (moved[target] - other.following).to_bytes(width, "little", signed=True)
            kind = "branches"
        else:
            kind, expected = encoding(raw)
        require(expected == other.raw, f"unexpected VFS instruction change at {at:#x}")
        counts[kind] += 1
    require(len(a) - len(b) == 3 * (counts["disp8"] + counts["sign_extend"]) + 5 * counts["zero_extend"],
            "short view byte accounting")
    return dict(**counts, instructions=len(original), relocations=len(calls),
                text_before=len(a), text_after=len(b), abi_sha256=sha(sections[abi]["data"]))


def records(edge_count):
    require(edge_count in (0, 2, 6, 14) and digest(LOCK) == LOCK_SHA and
            digest(ROOT / toolchain.LOCK) == toolchain.LOCK_SHA, "bad short view profile")
    doc = json.loads(LOCK.read_bytes())
    rows = doc["providers"]
    for row in doc["owner_edges"][:edge_count]:
        rows[row["slot"]] = row
    require([r["slot"] for r in rows] == list(range(GROUP)), "short view provider order")
    return rows


def source(row):
    index = row["slot"]
    if row["filename"].startswith("edge-"):
        raw = edges.source(edges.DESCRIPTOR_SLOTS.index(index))
    else:
        raw = (ROOT / "src" / row["source"]).read_bytes()
        if b".v8 selfhost_elf" in raw:
            symbol = raw.split(b"\nfn ", 1)[1].split(b"(", 1)[0].decode()
            raw = io.provider_source(raw, symbol, "_positional" if index == 19 else "")
    require(sha(raw) == row["old_source"], "VFS predecessor source changed")
    head, tail = raw.split(b"\n", 1)
    for original, short in overlay.HEADERS.items():
        head = head.replace(b"." + original.encode() + b".v1 ", b"." + short.encode() + b".v1 ", 1)
    data = head + b"\n" + tail
    require(sha(data) == row["source_sha256"], "short view source changed")
    return raw, data


def providers(build, objects, compiler, core, *, edge_count=0, direct_edges=False, admitter=None):
    """Prove, recompile, then seal the entire VFS group before substituting it."""
    if direct_edges:
        import disk_init_direct_providers as direct
        return direct.providers(build, objects, compiler, core, "views", edge_count=edge_count, admitter=admitter)
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    rows = records(edge_count)
    require(digest(compiler) == COMPILER and digest(core) == CORE, "unexpected short view compilers")
    directory = build / "short-views"
    directory.mkdir()
    outputs = []
    for row in rows:
        src, short = source(row)
        original = objects[row["slot"]]
        old = original.read_bytes()
        require(original.name == row["filename"] and sha(old) == row["old_object"] and
                run(compiler, input=src, env={"PATH": ""}, cwd=directory) == old,
                "wrong short view predecessor")
        obj = run(compiler, input=short, env={"PATH": ""}, cwd=directory)
        require(sha(obj) == row["object_sha256"] and
                run(compiler, input=short, env={"PATH": ""}, cwd=directory) == obj,
                "short view build not reproducible")
        require(compare(old, obj) == row["proof"], "short view equivalence proof changed")
        path = directory / row["filename"]
        path.write_bytes(obj)
        path.with_suffix(".hepta").write_bytes(short)
        outputs.append(path)
    graph = directory / "gate"
    graph.mkdir()
    pins = [r["object_sha256"] for r in rows]
    native = (admitter or dispatch.admit_and_link)(core, graph, outputs, expected_object_sha256=pins)
    gate = native["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 25, 56, 36)
            and gate["admitted_object_sha256"] == pins, "short view prelink changed")
    require(digest(compiler) == COMPILER and digest(core) == CORE, "short view compilers changed")
    objects[:GROUP] = outputs
    return native


def bind(image, raw):
    """Bind every public export and resolved call against each actual image."""
    import check_disk_init_fault_stack as fault
    obj = frames.elf(raw)
    text = obj["sections"][".text"]
    body = bytearray(text["data"])
    exports = {image["symbols"][r["name"]]["value"] - r["value"] for r in obj["records"]
               if r["info"] == 18 and r["section"] == text["index"]}
    require(len(exports) == 1, "VFS exports disagree on the provider base")
    start = exports.pop()
    for at, info, addend in relocations(obj):
        require(info & 0xffffffff == 4 and addend == -4 and
                body[at-1:at+4] == b"\xe8\0\0\0\0", "VFS call shape changed")
        symbol = obj["records"][info >> 32]["name"]
        target = image["symbols"][symbol]["value"]
        struct.pack_into("<i", body, at, target - (start + at + 4))
    require(fault.section_bytes(image, start, len(body)) == body, "VFS provider bytes differ")
    return dict(base=start, resolved_sha256=sha(body))


def prior(build, row):
    return (build if row["filename"].startswith("edge-") else build / "native") / row["filename"]


def metadata(build, images, *, edge_count=0, direct_edges=False):
    if direct_edges:
        import disk_init_direct_providers as direct
        return direct.metadata(build, images, "views", edge_count=edge_count)
    rows = records(edge_count)
    directory = build / "short-views"
    bound, proofs, payloads = [], [], []
    for row in rows:
        original = prior(build, row)
        path = directory / row["filename"]
        obj = path.read_bytes()
        require(digest(original) == row["old_object"] and sha(obj) == row["object_sha256"]
                and path.with_suffix(".hepta").read_bytes() == source(row)[1],
                "short view object or source changed")
        views = [bind(img, obj) for img in images]
        require(len(views) == 2 and views[0] == views[1], "VFS image pair differs")
        bound.append(dict(**views[0], slot=row["slot"], object_sha256=row["object_sha256"],
                          previous_sha256=row["old_object"]))
        proofs.append(row["proof"])
        payloads.append(obj)
    data = json.loads(LOCK.read_bytes())
    gate = directory / "gate"
    sealed = {name: digest(gate / name) for name in data["admission"][str(edge_count)]}
    require(sealed == data["admission"][str(edge_count)] and
            (gate / "bundle.bin").read_bytes() == dispatch.bundle(payloads),
            "VFS group admission inputs differ")
    totals = {key: sum(p[key] for p in proofs) for key in proofs[0] if key != "abi_sha256"}
    savings = sum(((p["text_before"] + 15) & ~15) - ((p["text_after"] + 15) & ~15) for p in proofs)
    require(totals["text_before"] - totals["text_after"] == data["text_savings"]
            and savings >= 65536, "insufficient VFS shortening")
    return dict(providers=bound, edge_count=edge_count, compiler_sha256=COMPILER, core_sha256=CORE,
                lock_sha256=LOCK_SHA, code=0, records=56, admitted_objects=GROUP, admission=sealed,
                text_savings=data["text_savings"], aligned_savings=savings, **totals)


def verify(build, images, report):
    """Check the selected profile from the executable, including omission."""
    if "short_views" not in report:
        row = records(0)[0]
        raw = prior(build, row).read_bytes()
        require(sha(raw) == row["old_object"], "unbound original VFS router")
        bind(images[0], raw)
        return
    count = len(report.get("vfs_owner_edges", {}))
    require(type(report["short_views"]) is dict and
            type(report["short_views"].get("edge_count")) is int and
            report["short_views"]["edge_count"] == count,
            "VFS edge predecessor count differs from the short group")
    if count:
        require(report["vfs_owner_edges"] == edges.metadata(scalar=count >= 6, descriptors=count == 14),
                "short views require the exact VFS edge predecessor")
    direct_edges = "direct_edges" in report["short_views"]
    if "slots" in report["short_views"]:
        require(direct_edges and "slots" in report.get("short_select", {}), "missing slot compiler selection")
    require(report["short_views"] == metadata(build, images, edge_count=count, direct_edges=direct_edges),
            "short views evidence differs")


def select(build, objects, report):
    """Restore the exact sealed short group in a compatibility relink."""
    from virtio_blk_legacy_support import elf
    require("short_views" in report and len(objects) >= GROUP, "missing short view metadata")
    rows = records(len(report.get("vfs_owner_edges", {})))
    require(objects[:GROUP] == [prior(build, row) for row in rows],
            "short views require original VFS providers in order")
    images = [elf((build / name).read_bytes()) for name in ("guest.elf", "guest32.elf")]
    verify(build, images, report)
    objects[:GROUP] = [build / "short-views" / row["filename"] for row in rows]
