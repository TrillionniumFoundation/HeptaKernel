# SPDX-License-Identifier: GPL-2.0-only
"""Prove and link shorter HIA read, write, usercopy plan and stat providers."""
from functools import lru_cache
import json

import disk_init_short_views as short
from disk_init_boot_observe import ROOT, digest, require, run

LOCK = ROOT / "compatibility/hia-short-views/io.json"
LOCK_SHA = "176f95bfb291f4615f307f5f594299d5a1c541e8130119a5204f2d6be3afb5e0"
SLOTS = range(64, 75)


def records():
    raw = LOCK.read_bytes()
    require(short.sha(raw) == LOCK_SHA, "wrong short I/O lock")
    data = json.loads(raw)
    require(tuple(r["slot"] for r in data["providers"]) == tuple(SLOTS), "short I/O order")
    return data


def owner(report):
    anon = report.get("anon_stack", {})
    if "block14_ownership" in anon:
        return "block14-ownership.o"
    if "compact14_ownership" in anon:
        if "scan_sha256" in anon["compact14_ownership"]:
            return "ownership-spans.o"
        return "compact14-ownership.o"
    return "native/060-ownership.o"


def dependencies(build, rows, edge_count, ownership):
    require(ownership in rows["owners"], "unknown short I/O owner")
    vfs = short.records(edge_count)[1:3]
    paths = [build / "short-views" / r["filename"] for r in vfs] + [build / ownership]
    pins = [r["object_sha256"] for r in vfs] + [rows["owners"][ownership]]
    require([digest(p) for p in paths] == pins, "short I/O dependency changed")
    return paths, pins


def admission(directory, payloads, rows):
    gate = directory / "gate"
    bundle = short.dispatch.bundle(payloads)
    key = short.sha(bundle)
    require(key in rows["admission"] and (gate / "bundle.bin").read_bytes() == bundle,
            "unrecognized short I/O bundle")
    expected = rows["admission"][key]
    require({k: digest(gate / k) for k in expected} == expected, "short I/O admission changed")
    return dict(expected, **{"bundle.bin": key})


@lru_cache(maxsize=11)
def proof(previous, candidate):
    return tuple(short.compare(previous, candidate).items())


def providers(build, objects, compiler, core, *, edge_count, direct_edges=False, admitter=None):
    if direct_edges:
        import disk_init_direct_providers as direct
        return direct.providers(build, objects, compiler, core, "io", edge_count=edge_count, admitter=admitter)
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    require(digest(compiler) == short.COMPILER and digest(core) == short.CORE, "short I/O compilers")
    rows = records()
    ownership = objects[60].relative_to(build).as_posix()
    paths, pins = dependencies(build, rows, edge_count, ownership)
    require(paths == [objects[i] for i in (1, 2, 60)], "incorrect short I/O dependencies")
    directory = build / "short-io"
    directory.mkdir()
    for r in rows["providers"]:
        original = build / "native" / r["filename"]
        old = original.read_bytes()
        source, data = short.source(r)
        require(objects[r["slot"]] == original and short.sha(old) == r["old_object"] and
                run(compiler, input=source, env={"PATH": ""}, cwd=directory) == old,
                "wrong short I/O predecessor")
        new = run(compiler, input=data, env={"PATH": ""}, cwd=directory)
        require(short.sha(new) == r["object_sha256"] and
                run(compiler, input=data, env={"PATH": ""}, cwd=directory) == new and
                dict(proof(old, new)) == r["proof"], "short I/O compilation differs")
        target = directory / r["filename"]
        target.write_bytes(new)
        target.with_suffix(".hepta").write_bytes(data)
        pins.append(r["object_sha256"])
        paths.append(target)
    gate = directory / "gate"
    gate.mkdir()
    native = (admitter or short.dispatch.admit_and_link)(core, gate, paths, "vfs_pio_commit", expected_object_sha256=pins)
    receipt = native["prelink"]
    require(tuple(receipt[k] for k in ("code", "objects", "records", "relocations")) == (0, 14, 23, 9)
            and receipt["admitted_object_sha256"] == pins, "short I/O prelink differs")
    admission(directory, [p.read_bytes() for p in paths], rows)
    require(digest(compiler) == short.COMPILER and digest(core) == short.CORE, "short I/O compilers changed")
    objects[SLOTS.start:SLOTS.stop] = paths[3:]
    return native


def metadata(build, images, *, edge_count, ownership, direct_edges=False):
    if direct_edges:
        import disk_init_direct_providers as direct
        return direct.metadata(build, images, "io", edge_count=edge_count, ownership=ownership)
    rows = records()
    paths, pins = dependencies(build, rows, edge_count, ownership)
    payloads = [p.read_bytes() for p in paths]
    directory = build / "short-io"
    bound = []
    for r in rows["providers"]:
        old = (build / "native" / r["filename"]).read_bytes()
        target = directory / r["filename"]
        raw = target.read_bytes()
        require(short.sha(old) == r["old_object"] and short.sha(raw) == r["object_sha256"] and
                target.with_suffix(".hepta").read_bytes() == short.source(r)[1] and
                dict(proof(old, raw)) == r["proof"], "short I/O inputs changed")
        bindings = [short.bind(image, raw) for image in images]
        require(len(bindings) == 2 and bindings[0] == bindings[1], "short I/O image pair differs")
        bound.append(dict(**bindings[0], slot=r["slot"], previous_sha256=r["old_object"],
                          object_sha256=r["object_sha256"]))
        payloads.append(raw)
    for raw in payloads[:3]:
        require(short.bind(images[0], raw) == short.bind(images[1], raw), "short I/O import binding")
    sealed = admission(directory, payloads, rows)
    proofs = [r["proof"] for r in rows["providers"]]
    totals = {k: sum(p[k] for p in proofs) for k in proofs[0] if k != "abi_sha256"}
    aligned = sum(((p["text_before"] + 15) & ~15) - ((p["text_after"] + 15) & ~15) for p in proofs)
    return dict(compiler_sha256=short.COMPILER, core_sha256=short.CORE, lock_sha256=LOCK_SHA,
                providers=bound, dependencies=pins, ownership=ownership, edge_count=edge_count,
                code=0, records=23, admitted_objects=14, admission=sealed,
                text_savings=totals["text_before"] - totals["text_after"], aligned_savings=aligned, **totals)


def verify(build, images, report):
    if "short_io" not in report:
        r = records()["providers"][0]
        raw = (build / "native" / r["filename"]).read_bytes()
        require(short.sha(raw) == r["old_object"], "unbound I/O predecessor")
        short.bind(images[0], raw)
        return
    count = len(report.get("vfs_owner_edges", {}))
    require(("slots" in report["short_io"]) == ("slots" in report.get("short_views", {})),
            "provider frame modes disagree")
    require("short_views" in report and report["short_views"]["edge_count"] == count and
            report["short_io"] == metadata(build, images, edge_count=count, ownership=owner(report),
                                            direct_edges="direct_edges" in report["short_views"]),
            "short I/O evidence differs")


def select(build, objects, report):
    from virtio_blk_legacy_support import elf
    require("short_io" in report and objects[60] == build / owner(report), "wrong short I/O owner")
    count = len(report.get("vfs_owner_edges", {}))
    if "direct_edges" in report.get("short_views", {}):
        import disk_init_direct_providers as direct
        deps = direct.dependencies(build, count, owner(report))
    else:
        deps, _ = dependencies(build, records(), count, owner(report))
    require(deps[:2] == objects[1:3], "wrong short I/O dispatchers")
    rows = records()["providers"]
    require(objects[SLOTS.start:SLOTS.stop] == [build / "native" / r["filename"] for r in rows],
            "wrong short I/O predecessors")
    verify(build, [elf((build / name).read_bytes()) for name in ("guest.elf", "guest32.elf")], report)
    objects[SLOTS.start:SLOTS.stop] = [build / "short-io" / r["filename"] for r in rows]
