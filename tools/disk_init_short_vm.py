# SPDX-License-Identifier: GPL-2.0-only
"""Compile and admit short HIA paging, descriptor and anonymous VM routines."""
import json
from functools import lru_cache
import struct

import disk_init_short_views as short
from disk_init_boot_observe import ROOT, digest, require, run

LOCK = ROOT / "compatibility/hia-short-views/vm.json"
LOCK_SHA = "541a6866f155ce64717c81d9d29ead30ecfac30289870b57a699569b3180f521"
SLOTS = (50, 51, 58, 59)


def records():
    data = LOCK.read_bytes()
    require(short.sha(data) == LOCK_SHA, "wrong short VM lock")
    rows = json.loads(data)
    require(tuple(r["slot"] for r in rows["providers"]) == SLOTS, "wrong short VM slots")
    return rows


def paging_pin(build, path, predecessor, *, direct_edges=False):
    row = records()["providers"][0]
    if direct_edges:
        import disk_init_direct_providers as direct
        row = dict(row, object_sha256=direct.active_pin(build, "vm", 50))
    require(path == build / "short-vm" / row["filename"] and
            digest(build / "native" / row["filename"]) == predecessor == row["old_object"] and
            digest(path) == row["object_sha256"], "short VM paging selection")
    return row["object_sha256"]


@lru_cache(maxsize=4)
def proof(old, new):
    return tuple(short.compare(old, new).items())


def providers(build, objects, compiler, core, *, direct_edges=False, admitter=None):
    if direct_edges:
        import disk_init_direct_providers as direct
        return direct.providers(build, objects, compiler, core, "vm", admitter=admitter)
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    rows = records()["providers"]
    require(digest(compiler) == short.COMPILER and digest(core) == short.CORE, "short VM compilers")
    directory = build / "short-vm"
    directory.mkdir()
    paths = []
    for row in rows:
        old_path = build / "native" / row["filename"]
        old = old_path.read_bytes()
        source, data = short.source(row)
        require(objects[row["slot"]] == old_path and short.sha(old) == row["old_object"] and
                run(compiler, input=source, env={"PATH": ""}, cwd=directory) == old, "wrong VM predecessor")
        new = run(compiler, input=data, env={"PATH": ""}, cwd=directory)
        require(short.sha(new) == row["object_sha256"] and
                run(compiler, input=data, env={"PATH": ""}, cwd=directory) == new and
                dict(proof(old, new)) == row["proof"], "short VM compilation differs")
        target = directory / row["filename"]
        target.write_bytes(new)
        target.with_suffix(".hepta").write_bytes(data)
        paths.append(target)
    gate = directory / "gate"
    gate.mkdir()
    pins = [row["object_sha256"] for row in rows]
    native = (admitter or short.dispatch.admit_and_link)(core, gate, paths, "native_disk_init_user_paging",
                                          expected_object_sha256=pins)
    receipt = native["prelink"]
    require(tuple(receipt[k] for k in ("code", "objects", "records", "relocations")) == (0, 4, 4, 0)
            and receipt["admitted_object_sha256"] == pins, "short VM prelink")
    require(digest(compiler) == short.COMPILER and digest(core) == short.CORE, "short VM compilers changed")
    for i, path in zip(SLOTS, paths, strict=True):
        objects[i] = path
    return native


def paging_receipt(build, mode, raw, images):
    if mode is None:
        return None
    require(mode in ("boot-resources", "memory-paging"), "unknown paging admission")
    directory = build / (mode + "-admission")
    report = json.loads((directory / "graph.json").read_bytes())["prelink"]
    data = (directory / "bundle.bin").read_bytes()
    slot = 6 if mode == "boot-resources" else 7
    pins = report["admitted_object_sha256"]
    require(report["code"] == 0 and len(pins) == report["objects"] == 8 and
            pins[slot] == short.sha(raw) and report["input_sha256"] == short.sha(data) and
            len(data) >= 144, "short VM paging graph")
    payloads = [data[start:start+length] for start, length in struct.iter_unpack("<QQ", data[16:144])]
    require(short.dispatch.bundle(payloads) == data and payloads[slot] == raw and
            [short.sha(p) for p in payloads] == pins, "short VM provider order")
    for obj in payloads:
        require(short.bind(images[0], obj) == short.bind(images[1], obj), "short VM startup provider binding")
    return dict(mode=mode, slot=slot, input_sha256=short.sha(data), paging_sha256=short.sha(raw))


def metadata(build, images, *, mode, direct_edges=False):
    if direct_edges:
        import disk_init_direct_providers as direct
        return direct.metadata(build, images, "vm", mode=mode)
    rows = records()
    directory = build / "short-vm"
    payloads, providers = [], []
    for row in rows["providers"]:
        previous = (build / "native" / row["filename"]).read_bytes()
        target = directory / row["filename"]
        raw = target.read_bytes()
        require(short.sha(previous) == row["old_object"] and short.sha(raw) == row["object_sha256"]
                and target.with_suffix(".hepta").read_bytes() == short.source(row)[1]
                and dict(proof(previous, raw)) == row["proof"], "short VM input or proof changed")
        bindings = [short.bind(image, raw) for image in images]
        require(len(bindings) == 2 and bindings[0] == bindings[1], "short VM images differ")
        providers.append(dict(**bindings[0], slot=row["slot"], previous_sha256=row["old_object"],
                              object_sha256=row["object_sha256"]))
        payloads.append(raw)
    gate = directory / "gate"
    admission = {k: digest(gate / k) for k in rows["admission"]}
    require(rows["admission"] == admission and
            (gate / "bundle.bin").read_bytes() == short.dispatch.bundle(payloads), "short VM admission changed")
    proofs = [r["proof"] for r in rows["providers"]]
    totals = {k: sum(p[k] for p in proofs) for k in proofs[0] if k != "abi_sha256"}
    aligned = sum(((p["text_before"] + 15) & ~15) - ((p["text_after"] + 15) & ~15) for p in proofs)
    return dict(compiler_sha256=short.COMPILER, core_sha256=short.CORE, lock_sha256=LOCK_SHA,
                providers=providers, code=0, records=4, admitted_objects=4, admission=admission,
                paging=paging_receipt(build, mode, payloads[0], images), aligned_savings=aligned,
                text_savings=totals["text_before"] - totals["text_after"], **totals)


def verify(build, images, report):
    if "short_vm" not in report:
        row = records()["providers"][0]
        raw = (build / "native" / row["filename"]).read_bytes()
        require(short.sha(raw) == row["old_object"], "wrong paging predecessor")
        short.bind(images[0], raw)
        return
    mode = "boot-resources" if "boot_resources" in report else "memory-paging" if "memory_paging" in report else None
    require(("slots" in report["short_vm"]) == ("slots" in report.get("short_views", {})),
            "provider frame modes disagree")
    require("short_views" in report and report["short_vm"] == metadata(
                build, images, mode=mode, direct_edges="direct_edges" in report["short_views"]),
            "short VM evidence differs")


def select(build, objects, report):
    from virtio_blk_legacy_support import elf
    rows = records()["providers"]
    require("short_vm" in report and
            all(objects[r["slot"]] == build / "native" / r["filename"] for r in rows),
            "wrong VM predecessors")
    verify(build, [elf((build / name).read_bytes()) for name in ("guest.elf", "guest32.elf")], report)
    for row in rows:
        objects[row["slot"]] = build / "short-vm" / row["filename"]
