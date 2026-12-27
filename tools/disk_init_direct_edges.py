# SPDX-License-Identifier: GPL-2.0-only
"""Check native HIA parallel edge copies against their staged predecessors."""
from functools import lru_cache
import shutil

import disk_init_short_views as short
from disk_init_boot_observe import require

# Each local in the original HIA backend has its own 16-byte slot. At
# the bottom of the frame, 576 bytes are reserved for compiler scratch.
# At most 16 edge arguments use the first 256 bytes of that scratch.
LOAD = 0x8b
STORE = 0x89


def displacement(raw, opcode):
    if (len(raw), raw[:3]) not in ((4, bytes((0x48, opcode, 0x45))),
                                   (7, bytes((0x48, opcode, 0x85)))):
        return None
    return int.from_bytes(raw[3:], "little", signed=True)


def frame_size(code, index):
    size = 0
    if code[index:index+2] != [b"\x55", b"\x48\x89\xe5"]:
        return 0
    index += 2
    while index + 1 < len(code) and code[index][:3] == b"\x48\x81\xec" and code[index+1] == b"\x48\x8b\x04\x24":
        amount = int.from_bytes(code[index][3:], "little")
        require(0 < amount <= 4096 and amount % 16 == 0, "unexpected HIA frame probe")
        size += amount
        index += 2
    return size


def copy_words(a, b, i, j, size, *, forward=False):
    """Prove one straight-line sequence ending in the same near jump.

    The old sequence copies locals to temporary slots and then to the
    target block parameters. The new sequence must retain each original
    local load and each parameter store in order. Disjoint source and
    destination words make the direct stores independent. No other
    instructions may occur inside either sequence.
    """
    sources, scratch, destinations = [], [], []
    k = i
    while k + 1 < len(a):
        src = displacement(a[k], LOAD)
        if src == -size:
            break
        temp = displacement(a[k+1], STORE)
        require(src is not None and temp is not None and size >= 608, "invalid staged edge")
        require(-size <= temp < -size + 256 and temp % 8 == 0, "edge scratch outside frame")
        if temp % 16:
            require(scratch and temp == scratch[-1] + 8 and src == sources[-1] + 8,
                    "edge view length differs")
        else:
            require(temp == ((scratch[-1] & ~15) + 16 if scratch else -size) and src % 16 == 0,
                    "edge argument slots out of order")
        require(-size + 576 <= src <= -24, "edge reads outside HIA locals")
        sources.append(src)
        scratch.append(temp)
        k += 2
    n = len(sources)
    require(0 < n <= 32 and i + 4*n < len(a) and j + 2*n < len(b), "truncated edge")
    for m in range(n):
        at = k + 2*m
        dest = displacement(a[at+1], STORE)
        require(displacement(a[at], LOAD) == scratch[m] and dest is not None and
                -size + 576 <= dest <= -24 and dest % 16 == scratch[m] % 16,
                "edge destination or scratch read changed")
        if dest % 16:
            require(destinations and dest == destinations[-1] + 8, "edge view destination changed")
        destinations.append(dest)
        require(b[j+2*m:j+2*m+2] == [a[i+2*m], a[at+1]], "direct edge does not match staged copy")
    require(len(set(destinations)) == n, "repeated edge destination")
    if forward:
        # Slot lowering writes parameters in order. A later source may
        # alias its own slot, but never an already-written destination.
        require(all(src not in destinations[:k] for k, src in enumerate(sources)),
                "earlier direct store overwrites source")
    else:
        require(set(sources).isdisjoint(destinations), "overlapping edge")
    require(a[i+4*n][:1] == b[j+2*n][:1] == b"\xe9", "copy must terminate at a direct block edge")
    return n


@lru_cache(maxsize=40)
def compare(old, new, *, abi=".hia.abi", forward=False):
    require(not forward or abi in (".hia.uabi", ".hia.abi", ".hia.vabi"), "unsupported slot frame ABI")
    before, after = short.frames.elf(old), short.frames.elf(new)
    sections = before["sections"]
    require(abi in (".hia.abi", ".hia.vabi", ".hia.uabi") and abi in sections and tuple(sections) == tuple(after["sections"]), "edge ABI inventory")
    for name, section in sections.items():
        other = after["sections"][name]
        for field, value in section.items():
            if field == "offset" or (field == "size" and name == ".text"):
                continue
            if field == "data" and name in (".text", ".symtab", ".rela.text"):
                continue
            require(value == other[field], "edge section changed")
    left = sections[".text"]["data"]
    right = after["sections"][".text"]["data"]
    dump = shutil.which("objdump")
    prior = short.frames.decode(left, 0, dump)
    active = short.frames.decode(right, 0, dump)
    pcs, targets = list(prior), list(active)
    a, b = [row.raw for row in prior.values()], [row.raw for row in active.values()]
    relocs = short.relocations(before)
    externals = {at - 1 for at, _, _ in relocs}
    moved, branches = {}, []
    i = j = edges = words = size = 0
    while i < len(a):
        require(j < len(b), "shorter than expected")
        pc = pcs[i]
        moved[pc] = targets[j]
        if a[i] == b"\x55":
            size = frame_size(a, i)
        if (size and i+1 < len(a) and j+1 < len(b) and a[i+1] != b[j+1] and
                displacement(a[i], LOAD) is not None and displacement(a[i+1], STORE) == -size):
            n = copy_words(a, b, i, j, size, forward=forward)
            edges += 1
            words += n
            i += 4*n
            j += 2*n
            continue
        op = prior[pc].operation
        if pc not in externals and (op == "call" or op.startswith("j")):
            branches.append(pc)
        else:
            require(a[i] == b[j], f"non-edge instruction changed at {pc:#x}")
        i += 1
        j += 1
    require(j == len(b) and len(a) - len(b) == 2 * words and len(left) - len(right) == 14 * words,
            "edge instruction accounting")
    # Only sequence entries have a mapping. Branches or ABI symbols pointing
    # inside an altered sequence are therefore rejected.
    for pc in branches:
        row, replacement = prior[pc], active[moved[pc]]
        raw = row.raw
        width = 1 if len(raw) == 2 else 4
        require((len(raw) == 2 and (raw[0] == 0xeb or 0x70 <= raw[0] <= 0x7f)) or
                (len(raw) == 5 and raw[0] in (0xe8, 0xe9)) or
                (len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f), "edge branch format")
        target = row.following + int.from_bytes(raw[-width:], "little", signed=True)
        require(target in moved and replacement.raw[:-width] == raw[:-width] and
                replacement.following + int.from_bytes(replacement.raw[-width:], "little", signed=True)
                == moved[target], "branch target changed")
    require(len(externals) == len(relocs) and
            all(at-1 in moved and info & 0xffffffff == 4 and addend == -4 and
                prior[at-1].raw == b"\xe8\0\0\0\0" for at, info, addend in relocs) and
            [(moved[at-1]+1, info, addend) for at, info, addend in relocs] == short.relocations(after),
            "edge external calls changed")
    moved[len(left)] = len(right)
    for row, observed in zip(before["records"], after["records"], strict=True):
        expected = dict(row)
        if row["section"] == sections[".text"]["index"]:
            pc = row["value"]
            end = pc + row["size"]
            require(pc in moved and end in moved, "symbol enters a copy")
            expected.update(value=moved[pc], size=moved[end] - moved[pc])
        require(expected == observed, "edge symbol changed")
    return tuple(dict(edges=edges, words=words, branches=len(branches), relocations=len(relocs),
                      instructions_before=len(a), instructions_after=len(b),
                      text_before=len(left), text_after=len(right),
                      abi_sha256=short.sha(sections[abi]["data"])).items())
