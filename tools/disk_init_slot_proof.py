# SPDX-License-Identifier: GPL-2.0-only
"""Compare exact HIA instructions after assigning block-local stack slots."""
from collections import defaultdict
from functools import lru_cache
import shutil

from disk_init_boot_observe import require
import disk_init_direct_edges as edges
import disk_init_short_views as short


def frame_access(raw):
    """Decode the backend's 64-bit [rbp+disp8/disp32] operations."""
    if len(raw) not in (4, 7) or raw[:1] != b"\x48" or raw[1] not in (0x89, 0x8b, 0x8d):
        return None
    if raw[2] & 0xc7 != (0x45 if len(raw) == 4 else 0x85):
        return None
    return raw[1], raw[2] & 0x38, int.from_bytes(raw[3:], "little", signed=True)


def location(before, after, old, new):
    a, b = frame_access(before), frame_access(after)
    require(a and b and a[:2] == b[:2], "frame operand or register changed")
    left, right = a[2], b[2]
    require(left % 8 == right % 8 == 0, "unaligned stack word")
    if left == -8:
        require(right == -8, "result pointer moved")
        return None
    if -old <= left < -old + 576:
        require(left + old == right + new, "scratch argument or result moved")
        return None
    require(-old + 576 <= left <= -24 and -new + 576 <= right <= -24 and
            (right - left) % 16 == 0 and a[0] != 0x8d, "invalid local remapping")
    return a[0], (left, right)


def prove_loads(parents, loads, stores):
    """Match local stores on *every* path to each corresponding load.

    Follow predecessors until either physical slot is written. That store
    must define both slots. Reaching an entry without a definition or a
    write to only one word would make the new aliasing unsafe. Calls do
    not take addresses of locals, only of the separate scratch area.
    """
    visited = set()
    for pc, pair in loads.items():
        todo = [pc]
        while todo:
            pos = todo.pop()
            key = pos, pair
            if key in visited:
                continue
            visited.add(key)
            require(parents.get(pos), "uninitialized local at function entry")
            for pred in parents[pos]:
                write = stores.get(pred)
                if write and (write[0] == pair[0] or write[1] == pair[1]):
                    require(write == pair, f"local overwritten before read at {pc:#x}")
                else:
                    todo.append(pred)
    return len(visited)


def branch(row):
    raw = row.raw
    width = 1 if len(raw) == 2 else 4
    require((len(raw) == 2 and (raw[0] == 0xeb or 0x70 <= raw[0] <= 0x7f)) or
            (len(raw) == 5 and raw[0] in (0xe8, 0xe9)) or
            (len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f),
            "branch format changed")
    return raw[:-width], row.following + int.from_bytes(raw[-width:], "little", signed=True)


@lru_cache(maxsize=2)
def compare(old, new, *, abi=".hia.uabi"):
    """Align instructions, skipping only the removed stack page probes."""
    before, after = short.frames.elf(old), short.frames.elf(new)
    sections = before["sections"]
    require(tuple(sections) == tuple(after["sections"]), "slot section inventory")
    if abi is None:
        require(set(sections) == {"", ".text", ".note.GNU-stack", ".symtab", ".strtab",
                                  ".shstrtab", ".rela.text"} and not short.relocations(before),
                "kernel-tlb slot ABI inventory")
    else:
        require(abi in (".hia.abi", ".hia.uabi", ".hia.vabi") and abi in sections, "slot ABI inventory")
    for name, section in sections.items():
        other = after["sections"][name]
        for field, value in section.items():
            if field == "offset" or (field == "size" and name == ".text"):
                continue
            if field == "data" and name in (".text", ".symtab", ".rela.text"):
                continue
            require(value == other[field], "slot section changed")
    left = sections[".text"]["data"]
    right = after["sections"][".text"]["data"]
    dump = shutil.which("objdump")
    prior = short.frames.decode(left, 0, dump)
    active = short.frames.decode(right, 0, dump)
    pcs, targets = list(prior), list(active)
    a, b = [row.raw for row in prior.values()], [row.raw for row in active.values()]
    relocs = short.relocations(before)
    externals = {at - 1 for at, _, _ in relocs}
    moved, sizes, owners = {}, {}, {}
    loads, stores, branches, parents = {}, {}, {}, defaultdict(set)
    i = j = prev = curr = probes = 0
    start = None
    while i < len(a):
        require(j < len(b), "missing slot instruction")
        pc = pcs[i]
        moved[pc] = targets[j]
        if a[i:i+2] == [b"\x55", b"\x48\x89\xe5"]:
            start = pc
            prev = edges.frame_size(a, i)
            curr = edges.frame_size(b, j)
            sizes[start] = prev, curr
            require(b[j:j+2] == a[i:i+2] and (prev == curr or 608 <= curr < prev),
                    "private frame prologue changed")
            if prev:
                u, v = (prev + 4095)//4096, (curr + 4095)//4096
                for code, index, size, count in ((a, i, prev, u), (b, j, curr, v)):
                    for page in range(count):
                        amount = min(4096, size - page*4096)
                        at = index + 2 + 2*page
                        require(code[at:at+2] == [b"\x48\x81\xec" + amount.to_bytes(4, "little"),
                                                  b"\x48\x8b\x04\x24"], "invalid stack probe")
                owners[pc] = start
                probes += u-v
                i += 2 + 2*u
                j += 2 + 2*v
                parents[pcs[i]].add(pc)
                continue
        require(start is not None, "unframed instructions")
        owners[pc] = start
        op = prior[pc].operation
        if pc not in externals and (op == "call" or op.startswith("j")):
            branches[pc] = branch(prior[pc])
        elif prev >= 608 and frame_access(a[i]):
            action = location(a[i], b[j], prev, curr)
            if action:
                opcode, pair = action
                (stores if opcode == 0x89 else loads)[pc] = pair
        else:
            require(a[i] == b[j], f"non-stack instruction changed at {pc:#x}")
        if op not in ("jmp", "ret", "ud2"):
            parents[prior[pc].following].add(pc)
        i += 1
        j += 1
    require(j == len(b) and len(a) - len(b) == 2 * probes, "probe instruction count")
    for pc, (prefix, target) in branches.items():
        require(target in moved and branch(active[moved[pc]]) == (prefix, moved[target]),
                "slot branch target changed")
        if prior[pc].operation == "call":
            require(target in sizes, "call bypasses function entry")
        else:
            require(owners[pc] == owners[target], "branch crosses frames")
            parents[target].add(pc)
    children = defaultdict(list)
    for pc, preds in parents.items():
        for pred in preds:
            require(owners.get(pc) == owners[pred] and pc not in sizes, "malformed function flow")
            children[pred].append(pc)
    pending, reached = list(sizes), set()
    while pending:
        pc = pending.pop()
        if pc not in reached:
            reached.add(pc)
            pending.extend(children[pc])
    require(reached == set(moved), "unreachable slot instructions")
    checks = prove_loads(parents, loads, stores)
    require(len(externals) == len(relocs) and
            all(at-1 in moved and info & 0xffffffff == 4 and addend == -4 and
                prior[at-1].raw == b"\xe8\0\0\0\0" for at, info, addend in relocs) and
            [(moved[at-1]+1, info, addend) for at, info, addend in relocs] == short.relocations(after),
            "slot external calls changed")
    moved[len(left)] = len(right)
    for row, observed in zip(before["records"], after["records"], strict=True):
        expected = dict(row)
        if row["section"] == sections[".text"]["index"]:
            pc = row["value"]
            end = pc + row["size"]
            require(pc in moved and end in moved, "symbol enters a probe")
            expected.update(value=moved[pc], size=moved[end] - moved[pc])
        require(expected == observed, "slot symbol changed")
    return tuple(dict(frames=len(sizes), smaller_frames=sum(x > y for x, y in sizes.values()),
                      largest_before=max(x for x, _ in sizes.values()), largest_after=max(y for _, y in sizes.values()),
                      loads=len(loads), stores=len(stores), predecessor_states=checks,
                      probes_removed=probes, branches=len(branches), relocations=len(relocs),
                      instructions_before=len(a), instructions_after=len(b),
                      text_before=len(left), text_after=len(right),
                      abi_sha256=short.sha(sections[abi]["data"]) if abi else None).items())
