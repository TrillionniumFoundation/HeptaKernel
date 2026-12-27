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
import disk_init_compact_pmm as pmm

LOCK = ROOT / "compatibility/hia-block12/toolchain-lock.json"
LOCK_SHA = "2bedcb10af68babe83343512cb8e6dfff5bbdc9a4e454d3864ea1d4fd16d0d9e"
COMPILER = "370408cd4e8c59f1e8cbcbafab1762d544c7732a3afcad284b1aa405a9a8329a"
PMM = tuple("pmm-" + kind for kind in pmm.KINDS)
SOURCES = {
    "pmm-coordinator": "2c2690c7126f0faa83839f5155691a841b3cb482bb188dc2e4fa6ff724860baf",
    "pmm-discover": "3a273ff30b007ec5e84d28b9ba9c5d005157df6c14afe75e11368768a4a506cb",
    "pmm-pages": "d22e789fcb9354a7bce4e151e3752334774ec958e6df1dc5675998897eabf619",
    "import": "cddb3fa2e4a7d65991e4c0234bc0d0d55c93eac031ab38f38548dec0c84d05af",
    "claim": "59176d6ea94142f8439769c57a4afc9d7d56dcbc0e2971d9553c85ed4e4ff41b",
}
OBJECTS = {
    "pmm-coordinator": "01520788d519a0627690211db9f08531f7cf4c63336a40df47b13276dd6ae9f8",
    "pmm-discover": "9a69be9507dcbf364df3b545e33d46b31a2011a6e95a8917f8df3e3426801770",
    "pmm-pages": "628bcca38705774efe391acf13c8bbb828a7abf63f769924235183c72d419aa8",
    "import": "140414a7fa62de42f91b192003b5fefea3aa236a443cae049d268de12c5e8d42",
    "claim": "425785b0672e5eeaa8225abdba2e7a75055d16bf925bd582cf38794b7d9c4c53",
}
SCRATCH = 208


def reference(kind):
    if kind in PMM:
        i = PMM.index(kind)
        return pmm.source(i)[1], pmm.OBJECTS[i]
    return previous.source(kind)[1], previous.OBJECTS[kind]


def source(kind):
    prior, _ = reference(kind)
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


def frame_plan(old, prior, *, capacity=12):
    require(capacity in (12, 14), "unsupported edge capacity")
    scratch = (capacity + 1) * 16
    info = frames.inspect(old, prior, compact=True, slots=capacity)
    layout = slots(prior)
    result = []
    for row in info["functions"]:
        indices = layout[row["name"]]
        old_size, size = row["frame_bytes"], scratch + 16 * (max(indices) + 2)
        require(len(indices) == row["variables"] and size <= old_size, "invalid block allocation")
        old_probes = (old_size + 4095) // 4096
        new_probes = (size + 4095) // 4096
        result.append((row, indices, size, old_probes, new_probes))
    return result


def compare(old, raw, kind):
    require(sha256(old).hexdigest() == reference(kind)[1], "unbound predecessor")
    return compare_layout(old, raw, reference(kind)[0], capacity=12)


def compare_layout(old, raw, prior, *, capacity):
    plan = frame_plan(old, prior, capacity=capacity)
    scratch = (capacity + 1) * 16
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
            if disp < -row["frame_bytes"] + scratch:
                new = disp + row["frame_bytes"] - size
            elif disp <= -24:
                logical = (-disp - 24) // 16
                new = -32 - indices[logical] * 16 + (disp & 8)
                require(-size + scratch <= new <= -24, "slot overlaps scratch or result pointer")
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
    "pmm-coordinator": "1a3e105b121faf8abac4b2bf64889908545ec9f8d66379c76182a6f7c5bcd296",
    "pmm-discover": "fa4e12b71b850233318e960064d880b988c9baa35a535a24bfd0cc2e44be2863",
    "pmm-pages": "a83a4de2b560f3860e4fc0855d5458beca4e5ee992d5ad0bc43ea88f88c1fb51",
    "import": "7ae33e56454776f83e5fd44f9d9549dd56de6010fd819240831e8f40c1f9a870",
    "claim": "979ee534d261845a85d913816c2630b58d35ceed52d33dcef0f42797f9cf5bb0",
}


def evidence(kind):
    return dict(compiler_sha256=COMPILER, source_sha256=SOURCES[kind], previous_sha256=reference(kind)[1],
                object_sha256=OBJECTS[kind], proof_sha256=PROOFS[kind], private_scratch_bytes=SCRATCH)


def checked_object(output, component, kind):
    prefix = output / ("block12-" + kind)
    record = component.get("block12_" + kind)
    if kind in PMM:
        entries = component.get("block12_pmm")
        require(type(entries) is dict and sorted(entries) == sorted(pmm.KINDS), "incomplete PMM group")
        record = entries[pmm.KINDS[PMM.index(kind)]]
    require(record == evidence(kind) and
            prefix.with_suffix(".hepta").read_bytes() == source(kind) and
            digest(prefix.with_suffix(".json")) == PROOFS[kind], "block frame proof or source changed")
    raw = prefix.with_suffix(".o").read_bytes()
    require(sha256(raw).hexdigest() == OBJECTS[kind], "block object changed")
    return raw


def pmm_objects():
    return tuple(OBJECTS[kind] for kind in PMM)


def pmm_evidence():
    return {name: evidence(kind) for name, kind in zip(pmm.KINDS, PMM, strict=True)}


def compile_pmm(output, compiler, references):
    require(tuple(map(digest, references)) == pmm.OBJECTS, "PMM reference order differs")
    return [compile_provider(output, compiler, name, path)
            for name, path in zip(PMM, references, strict=True)]


def bind_exports(output, image, symbols, kinds, names, edges, checked_object, prefix):
    """Validate the ordinary compact export wrappers and their direct calls."""
    import check_disk_init_fault_stack as binding
    require(len(kinds) == len(names) == len(edges), "invalid provider group")
    sites = {}
    for i, name in enumerate(names):
        parsed = frames.elf(checked_object(output, i))
        body = bytearray(parsed["sections"][".text"]["data"])
        public = parsed["symbols"][name]["value"]
        base = symbols[name] - public
        calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
        require(len(calls) == len(edges[i]), "unexpected provider relocation count")
        for j, (offset, info, addend) in zip(edges[i], calls, strict=True):
            require(info & 0xffffffff == 4 and addend == -4 and
                    parsed["records"][info >> 32]["name"] == names[j] and
                    body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "provider relocation differs")
            after = base + offset + 4
            struct.pack_into("<i", body, offset, symbols[names[j]] - after)
            sites[prefix + "_" + kinds[j] + "_return"] = after
        require(image["symbols"][name]["value"] == symbols[name] and
                binding.section_bytes(image, base, len(body)) == body, "linked provider code differs")
        pattern = bytes.fromhex("48 8d bd c0 ff ff ff 48 8d b5 f0 ff ff ff e8")
        require(body.count(pattern, public) == 1 and
                body[public:public + 11] == bytes.fromhex("55 48 89 e5 48 81 ec 40 00 00 00"),
                "provider export layout differs")
        end = body.index(pattern, public) + len(pattern) + 4
        require(end + struct.unpack_from("<i", body, end - 4)[0] == 0, "provider private entry differs")
        sites[prefix + "_" + kinds[i] + "_private"] = base
        sites[prefix + "_" + kinds[i] + "_private_return"] = base + end
    return sites
