# SPDX-License-Identifier: GPL-2.0-only
"""Compare HIA basic-block slots against the compact12 program and its native instructions."""
from hashlib import sha256
import json
import re
import shutil
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import compact_frames as frames
import disk_init_compact12 as previous

LOCK = ROOT / "compatibility/hia-block12/toolchain-lock.json"
LOCK_SHA = "2bedcb10af68babe83343512cb8e6dfff5bbdc9a4e454d3864ea1d4fd16d0d9e"
COMPILER = "370408cd4e8c59f1e8cbcbafab1762d544c7732a3afcad284b1aa405a9a8329a"
SOURCES = {
    "import": "cddb3fa2e4a7d65991e4c0234bc0d0d55c93eac031ab38f38548dec0c84d05af",
    "claim": "59176d6ea94142f8439769c57a4afc9d7d56dcbc0e2971d9553c85ed4e4ff41b",
}
OBJECTS = {
    "import": "140414a7fa62de42f91b192003b5fefea3aa236a443cae049d268de12c5e8d42",
    "claim": "425785b0672e5eeaa8225abdba2e7a75055d16bf925bd582cf38794b7d9c4c53",
}
SCRATCH = 208


def source(kind):
    _, prior = previous.source(kind)
    data = prior.replace(b".compact12.v1", b".block12.v1", 1)
    require(sha256(data).hexdigest() == SOURCES[kind] and digest(LOCK) == LOCK_SHA, "block provider input changed")
    return data


def slots(prior):
    # All block transfers use parallel copies through separate scratch.
    # Function signature names recur as the first block's parameters.
    result = {}
    for function in prior.decode().split("\nfn ")[1:]:
        name = function.split("(", 1)[0]
        logical, physical = [], []
        for block in function.split("\nblock ")[1:]:
            header, *body = block.splitlines()
            names = [x.split(":")[0] for x in header.split("(", 1)[1][:-1].split(",") if x]
            names.extend(m[1] for line in body if (m := re.match(r"^  (\w+):\w+ = ", line)))
            logical.extend(names)
            physical.extend(range(len(names)))
        require(len(logical) == len(set(logical)) and physical, "invalid source variable map")
        result[name] = physical
    return result


def frame_plan(old, prior):
    info = frames.inspect(old, prior, compact=True, slots=12)
    layout = slots(prior)
    result = []
    for row in info["functions"]:
        indices = layout[row["name"]]
        old_size, size = row["frame_bytes"], SCRATCH + 16 * (max(indices) + 2)
        require(len(indices) == row["variables"] and size <= old_size, "invalid block allocation")
        old_probes = (old_size + 4095) // 4096
        new_probes = (size + 4095) // 4096
        result.append((row, indices, size, old_probes, new_probes))
    return result


def compare(old, raw, kind):
    require(sha256(old).hexdigest() == previous.OBJECTS[kind], "unbound predecessor")
    plan = frame_plan(old, previous.source(kind)[1])
    before, after = frames.elf(old), frames.elf(raw)
    sections = before["sections"]
    require(tuple(sections) == tuple(after["sections"]) and
            sections[".hia.abi"]["data"] == after["sections"][".hia.abi"]["data"],
            "changed block provider sections or public ABI")
    text, candidate = sections[".text"]["data"], after["sections"][".text"]["data"]
    cuts = [(r["start"] + 4 + 11 * n, 11 * (n-m)) for r, _, _, n, m in plan if m < n]

    def shifted(pc):
        return pc - sum(size for point, size in cuts if pc >= point)

    require(len(candidate) == shifted(len(text)), "unexpected code extent")
    for a, b in zip(before["records"], after["records"], strict=True):
        expected = dict(a)
        if a["section"] == sections[".text"]["index"]:
            expected.update(value=shifted(a["value"]), size=shifted(a["value"]+a["size"]) - shifted(a["value"]))
        require(b == expected, "boot provider symbol moved outside probe reduction")
    calls = list(struct.iter_unpack("<QQq", sections[".rela.text"]["data"]))
    require(list(struct.iter_unpack("<QQq", after["sections"][".rela.text"]["data"])) ==
            [(shifted(pc), ident, addend) for pc, ident, addend in calls], "block provider relocation changed")
    external = {offset-1 for offset, _, _ in calls}
    dump = shutil.which("objdump")
    original, linked = frames.decode(text, 0, dump), frames.decode(candidate, 0, dump)
    consumed, changed, branches = set(), 0, 0
    for at, ins in original.items():
        fn = next((item for item in plan if item[0]["start"] <= at < item[0]["end"]), None)
        pos = shifted(at)
        if fn:
            row, indices, size, n, m = fn
            probe = row["start"] + 4
            if probe <= at < probe + 11*n:
                if at == probe:
                    for i in range(m):
                        pc = pos + 11*i
                        amount = min(size - i * 4096, 4096)
                        require(linked[pc].raw == b"\x48\x81\xec" + struct.pack("<I", amount) and
                                linked[pc+7].raw == bytes.fromhex("488b0424"), "wrong page probe")
                        consumed.update((pc, pc+7))
                continue
        require(pos in linked and pos not in consumed, "instruction boundary moved")
        other = linked[pos]
        consumed.add(pos)
        expected = ins.raw
        if fn and "[rbp-" in ins.operands:
            require(len(ins.raw) == 7 and ins.operation in ("mov", "lea"), "unexpected private access")
            disp, = struct.unpack_from("<i", ins.raw, 3)
            require(-row["frame_bytes"] <= disp < 0 and disp % 8 == 0, "access outside old frame")
            if disp < -row["frame_bytes"] + SCRATCH:
                new = disp + row["frame_bytes"] - size
            elif disp <= -24:
                logical = (-disp - 24) // 16
                new = -32 - indices[logical] * 16 + (disp & 8)
                require(-size + SCRATCH <= new <= -24, "slot overlaps scratch or result pointer")
            else:
                new = disp
            changed += int(new != disp)
            expected = ins.raw[:3] + struct.pack("<i", new)
        if at not in external and (ins.operation == "call" or ins.operation.startswith("j")):
            width = 1 if len(ins.raw) == 2 else 4
            require((width == 1 and (ins.raw[0] == 0xeb or 0x70 <= ins.raw[0] <= 0x7f)) or
                    (len(ins.raw) == 5 and ins.raw[0] in (0xe8, 0xe9)) or
                    (len(ins.raw) == 6 and ins.raw[0] == 0x0f and 0x80 <= ins.raw[1] <= 0x8f),
                    f"unexpected branch at {ins}")
            target = ins.following + int.from_bytes(ins.raw[-width:], "little", signed=True)
            require(target in original and shifted(target) in linked, "invalid block target")
            expected = ins.raw[:-width] + (shifted(target) - other.following).to_bytes(width, "little", signed=True)
            branches += 1
        require(other.raw == expected, f"unexpected block instruction change at {at:#x}")
    require(consumed == set(linked) and changed and branches, "incomplete block proof")
    return dict(complete_instructions=len(consumed), remapped_accesses=changed, checked_branches=branches,
                removed_probes=sum(n-m for _, _, _, n, m in plan),
                frames={r["name"]: [r["frame_bytes"], size] for r, _, size, _, _ in plan})


def compile_provider(output, compiler, kind, predecessor):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER, "wrong block compiler")
    data, old = source(kind), predecessor.read_bytes()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECTS[kind] and
            raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(kind) == data, "unstable block compiler output")
    proof = compare(old, raw, kind)
    prefix = output / ("block12-" + kind)
    prefix.with_suffix(".hepta").write_bytes(data)
    prefix.with_suffix(".o").write_bytes(raw)
    prefix.with_suffix(".json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    require(digest(prefix.with_suffix(".json")) == PROOFS[kind], "block comparison differs")
    return prefix.with_suffix(".o")


PROOFS = {
    "import": "7ae33e56454776f83e5fd44f9d9549dd56de6010fd819240831e8f40c1f9a870",
    "claim": "979ee534d261845a85d913816c2630b58d35ceed52d33dcef0f42797f9cf5bb0",
}


def evidence(kind):
    return dict(compiler_sha256=COMPILER, source_sha256=SOURCES[kind], previous_sha256=previous.OBJECTS[kind],
                object_sha256=OBJECTS[kind], proof_sha256=PROOFS[kind], private_scratch_bytes=SCRATCH)


def checked_object(output, component, kind):
    prefix = output / ("block12-" + kind)
    require(component.get("block12_" + kind) == evidence(kind) and
            prefix.with_suffix(".hepta").read_bytes() == source(kind) and
            digest(prefix.with_suffix(".json")) == PROOFS[kind], "block frame proof or source changed")
    raw = prefix.with_suffix(".o").read_bytes()
    require(sha256(raw).hexdigest() == OBJECTS[kind], "block object changed")
    return raw
