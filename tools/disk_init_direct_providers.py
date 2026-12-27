# SPDX-License-Identifier: GPL-2.0-only
"""Recompile regular short providers for direct HIA block parameter copies."""
from functools import lru_cache
import json

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_direct_edges as direct
import disk_init_short_views as short

LOCK = ROOT / "compatibility/hia-short-views/direct.json"
LOCK_SHA = "5dc4f5808139854701ac3e7135eb900881a743b8a91ba3925365eb14f1c297cc"
PROFILE = b"hia-asm.v1 hepta.hia.program.shortedge.v1 selfhost_elf"
GATES = {"views": (short.dispatch.EXPORT, 25, 56, 36),
         "io": ("vfs_pio_commit", 14, 23, 9),
         "vm": ("native_disk_init_user_paging", 4, 4, 0)}


def lock():
    raw = LOCK.read_bytes()
    require(short.sha(raw) == LOCK_SHA, "unexpected direct edge lock")
    return json.loads(raw)


def records(group, count=0):
    if group == "views":
        return short.records(count)
    if group == "vm":
        import disk_init_short_vm as vm
        return vm.records()["providers"]
    require(group == "io", "unknown direct edge group")
    import disk_init_short_io as io
    return io.records()["providers"]


def pin(slot):
    return lock()["providers"][str(slot)]["object_sha256"]


def active_pin(build, group, slot):
    if (build / ("short-" + group) / "slots").exists():
        import disk_init_slot_providers as slots
        return slots.pin(slot)
    return pin(slot)


def dependencies(build, count, ownership):
    import disk_init_short_io as io
    owners = io.records()["owners"]
    require(ownership in owners, "wrong direct I/O owner")
    paths = [build / "short-views" / row["filename"] for row in short.records(count)[1:3]] + [build / ownership]
    require([digest(p) for p in paths] == [active_pin(build, "views", 1), active_pin(build, "views", 2), owners[ownership]], "direct I/O dependencies differ")
    return paths


def sources(row, candidate):
    prior, staged = short.source(row)
    data = PROFILE + b"\n" + staged.split(b"\n", 1)[1]
    require(short.sha(data) == candidate["source_sha256"], "direct edge source changed")
    return prior, staged, data


@lru_cache(maxsize=44)
def staged_proof(old, staged):
    return tuple(short.compare(old, staged).items())


def check(row, candidate, old, staged, new):
    require(short.sha(old) == row["old_object"] and short.sha(staged) == row["object_sha256"]
            and short.sha(new) == candidate["object_sha256"] and
            dict(staged_proof(old, staged)) == row["proof"], "direct edge predecessor differs")
    if row["filename"].startswith("edge-"):
        require(staged == new, "already direct owner changed")
        return 0, 0
    proof = dict(direct.compare(staged, new))
    require(proof == candidate["proof"], "parallel copy proof differs")
    return proof["edges"], proof["words"]


def gate_receipt(directory, payloads):
    if (directory / "slots").exists():
        import disk_init_slot_providers as slots
        expected = slots.lock()["admission"]
    else:
        expected = lock()["admission"]
    gate = directory / "gate"
    bundle = short.dispatch.bundle(payloads)
    key = short.sha(bundle)
    require(key in expected and (gate / "bundle.bin").read_bytes() == bundle, "direct edge bundle differs")
    require({k: digest(gate / k) for k in expected[key]} == expected[key], "direct edge admission changed")
    return {"bundle.bin": key, **expected[key]}


def providers(build, objects, compiler, core, group, *, edge_count=0, slot_compiler=None, admitter=None):
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    require(digest(compiler) == short.COMPILER and digest(core) == short.CORE, "direct edge compilers")
    rows, pins = records(group, edge_count), lock()["providers"]
    directory = build / ("short-" + group)
    staged = directory / "staged"
    staged.mkdir(parents=True)
    if slot_compiler is not None:
        import disk_init_slot_providers as slots
        slot_compiler = slots.begin(build, group, slot_compiler)
    paths = []
    if group == "io":
        paths = dependencies(build, edge_count, objects[60].relative_to(build).as_posix())
        require(paths == [objects[k] for k in (1, 2, 60)], "inactive I/O imports")
    hashes = [digest(p) for p in paths]
    for row in rows:
        slot = row["slot"]
        candidate = pins[str(slot)]
        previous = short.prior(build, row)
        old = previous.read_bytes()
        prior, intermediate, data = sources(row, candidate)
        require(objects[slot] == previous and
                run(compiler, input=prior, cwd=directory, env={"PATH": ""}) == old,
                "direct edge input does not reproduce")
        step = run(compiler, input=intermediate, cwd=directory, env={"PATH": ""})
        raw = run(compiler, input=data, cwd=directory, env={"PATH": ""})
        check(row, candidate, old, step, raw)
        require(run(compiler, input=data, cwd=directory, env={"PATH": ""}) == raw and
                run(compiler, input=intermediate, cwd=directory, env={"PATH": ""}) == step,
                "direct edge build is not reproducible")
        if slot_compiler is not None:
            data, raw = slots.provider(build, group, row, compiler, slot_compiler, data, raw)
        for folder, obj, program in ((staged, step, intermediate), (directory, raw, data)):
            path = folder / row["filename"]
            path.write_bytes(obj)
            path.with_suffix(".hepta").write_bytes(program)
        paths.append(directory / row["filename"])
        hashes.append(slots.pin(slot) if slot_compiler is not None else candidate["object_sha256"])
    if slot_compiler is not None:
        require(digest(slot_compiler) == slots.COMPILER, "slot compiler changed during build")
    gate = directory / "gate"
    gate.mkdir()
    symbol, *counts = GATES[group]
    graph = (admitter or short.dispatch.admit_and_link)(core, gate, paths, symbol, expected_object_sha256=hashes)
    receipt = graph["prelink"]
    require([receipt[k] for k in ("code", "objects", "records", "relocations")] == [0, *counts]
            and receipt["admitted_object_sha256"] == hashes, "direct edge prelink differs")
    gate_receipt(directory, [p.read_bytes() for p in paths])
    require(digest(compiler) == short.COMPILER and digest(core) == short.CORE, "direct edge compiler changed")
    for row, path in zip(rows, paths[-len(rows):], strict=True):
        objects[row["slot"]] = path
    return graph


def metadata(build, images, group, *, edge_count=0, mode=None, ownership=None):
    rows, pins = records(group, edge_count), lock()["providers"]
    directory = build / ("short-" + group)
    bound, payloads = [], []
    details = {}
    local = (directory / "slots").exists()
    if local:
        import disk_init_slot_providers as slots
        slot_rows = []
    if group == "io":
        payloads = [p.read_bytes() for p in dependencies(build, edge_count, ownership)]
        for raw in payloads:
            require(short.bind(images[0], raw) == short.bind(images[1], raw), "direct I/O import bytes differ")
        details.update(dependencies=[short.sha(p) for p in payloads], ownership=ownership)
    edges = words = before = after = aligned = instructions = 0
    for row in rows:
        candidate = pins[str(row["slot"])]
        previous = short.prior(build, row).read_bytes()
        staged = directory / "staged" / row["filename"]
        path = directory / row["filename"]
        step, raw = staged.read_bytes(), path.read_bytes()
        _, intermediate, data = sources(row, candidate)
        if local:
            parent, data, record = slots.read(build, group, row, data, raw)
            slot_rows.append(record)
        else:
            parent = raw
        require(staged.with_suffix(".hepta").read_bytes() == intermediate and
                path.with_suffix(".hepta").read_bytes() == data, "direct edge sources changed")
        changed, copied = check(row, candidate, previous, step, parent)
        if local:
            proof = record["outgoing"]
            changed, copied = proof["edges"], proof["words"]
        else:
            proof = candidate["proof"]
        edges += changed
        words += copied
        first, last = row["proof"]["text_before"], proof["text_after"]
        before += first
        after += last
        aligned += ((first + 15) & ~15) - ((last + 15) & ~15)
        instructions += proof["instructions_after"]
        bindings = [short.bind(img, raw) for img in images]
        require(len(bindings) == 2 and bindings[0] == bindings[1], "direct edge images differ")
        bound.append(dict(**bindings[0], slot=row["slot"], previous_sha256=row["old_object"],
                          staged_sha256=row["object_sha256"], object_sha256=short.sha(raw)))
        payloads.append(raw)
    if group == "vm":
        import disk_init_short_vm as vm
        details["paging"] = vm.paging_receipt(build, mode, payloads[0], images)
    if local:
        details["slots"] = slots.receipt(slot_rows)
    admission = gate_receipt(directory, payloads)
    _, objects, records_count, relocations = GATES[group]
    return dict(compiler_sha256=short.COMPILER, core_sha256=short.CORE, lock_sha256=LOCK_SHA,
                direct_edges=dict(edges=edges, words=words, instructions_removed=2*words, bytes_removed=14*words),
                providers=bound, code=0, records=records_count, relocations=relocations, instructions=instructions,
                admitted_objects=objects, admission=admission, edge_count=edge_count, aligned_savings=aligned,
                text_before=before, text_after=after, text_savings=before-after, **details)
