#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authored logical trees and independent ext2 serialization for captured openat.

These are small raw-format fixtures, not mounted/fsck-qualified filesystems.
Normal target facts come from the logical tree, before physical serialization.
Corruption cases carry literal expected errno/stage facts. No new HIA resolver
or producer output supplies a golden expectation. Setup states are model-only.
"""
from __future__ import annotations
import copy
import functools
import struct
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("typed openat cases require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_reference as model

owner = model.owner
MASK = model.MASK
EXPORT = model.EXPORT
LONG = b"x" * 255
BYTE_NAME = b"raw-\xff\xfe"

def nodes_for_tree():
    return {
        2: dict(kind=0x4000, entries=[
            (b".", 2, 2), (b"..", 2, 2), (b"dir", 3, 2),
            (b"empty", 4, 2), (b"file", 5, 2), (BYTE_NAME, 6, 1),
            (b"sym", 7, 7), (b"fifo", 8, 5), (b"false-dot", 9, 2),
            (LONG, 5, 1)]),
        3: dict(kind=0x4000, entries=[
            (b".", 3, 2), (b"..", 2, 2), (b"leaf", 5, 1),
            (b"nested", 4, 2), (BYTE_NAME, 6, 1)]),
        4: dict(kind=0x4000, entries=[(b".", 4, 2), (b"..", 3, 2)]),
        5: dict(kind=0x8000, data=b"independent regular contents\0\xff"),
        6: dict(kind=0x8000, data=b"non-utf8 name payload"),
        7: dict(kind=0xa000, data=b"file"),
        8: dict(kind=0x1000, data=b""),
        # The directory's on-disk dot names deliberately lie. Logical '.' must
        # retain inode 9; only root '..' is admitted by this bounded contract.
        9: dict(kind=0x4000, entries=[(b".", 5, 1), (b"..", 5, 1), (b"child", 6, 1)]),
    }

def record_blocks(entries, block_size, minimum=1):
    """Pack records by arithmetic; padding extends only each last record."""
    blocks, locations = [], []
    raw = bytearray([0x96]) * block_size
    offset = 0
    last = None
    def finish():
        nonlocal raw, offset, last
        if last is None:
            struct.pack_into("<IHBB", raw, 0, 0, block_size, 0, 0)
        else:
            struct.pack_into("<H", raw, last + 4, block_size - last)
        blocks.append(bytes(raw))
        raw = bytearray([0x96]) * block_size
        offset, last = 0, None
    for name, inode, dtype in entries:
        assert isinstance(name, bytes) and len(name) <= 255
        size = max(12, ((8 + len(name) + 3) // 4) * 4)
        if offset + size > block_size:
            finish()
        location = len(blocks) * block_size + offset
        struct.pack_into("<IHBB", raw, offset, inode, size, len(name), dtype)
        raw[offset + 8:offset + 8 + len(name)] = name
        locations.append(dict(name=name, inode=inode, dtype=dtype, logical_offset=location))
        last = offset
        offset += size
        if offset == block_size:
            finish()
    if offset or not blocks:
        finish()
    while len(blocks) < minimum:
        finish()
    return blocks, locations

def serialize(nodes, block_size=1024, *, filetype=True):
    """Construct one ext2 group; physical blocks are independent of tree edges."""
    assert block_size in (1024, 2048, 4096)
    nodes = copy.deepcopy(nodes)
    first = int(block_size == 1024)
    inodes = ipg = 64
    bitmap, inode_bitmap, table = first + 2, first + 3, first + 4
    table_blocks = (ipg * 128 + block_size - 1) // block_size
    next_block = table + table_blocks
    contents, data_blocks, pointer_blocks, inode_words = {}, {}, [], {}
    directory_payloads, record_sites = {}, {}
    def allocate(payload):
        nonlocal next_block
        assert len(payload) == block_size
        number = next_block
        next_block += 1
        contents[number] = payload
        return number
    for inode, node in sorted(nodes.items()):
        if node["kind"] == 0x4000:
            if "block_entries" in node:
                chunks, locations = [], []
                for index, entries in enumerate(node["block_entries"]):
                    one, where = record_blocks(entries, block_size)
                    assert len(one) == 1
                    chunks += one
                    for site in where:
                        locations.append(dict(site, logical_offset=index * block_size + site["logical_offset"]))
            else:
                chunks, locations = record_blocks(node["entries"], block_size,
                                                  node.get("minimum_blocks", 1))
            payload = b"".join(chunks)
            directory_payloads[inode] = payload
            record_sites[inode] = locations
        else:
            payload = node.get("data", b"")
            chunks = [payload[i:i + block_size].ljust(block_size, b"\0")
                      for i in range(0, len(payload), block_size)]
        node["size"] = len(payload)
        # Reverse physical assignment while keeping the original logical bytes.
        physical = [allocate(bytes(block_size)) for _ in chunks]
        physical.reverse()
        for number, chunk in zip(physical, chunks):
            contents[number] = chunk
        data_blocks[inode] = physical
        words = list(physical[:12]) + [0] * (15 - min(12, len(physical)))
        n = block_size // 4
        remaining = physical[12:]
        def pointer(values):
            raw = bytearray(block_size)
            if values:
                struct.pack_into("<" + "I" * len(values), raw, 0, *values)
            number = allocate(bytes(raw)); pointer_blocks.append(number)
            return number
        if remaining:
            words[12] = pointer(remaining[:n])
            remaining = remaining[n:]
        if remaining:
            leaves = [pointer(remaining[i:i + n]) for i in range(0, len(remaining), n)]
            assert len(leaves) <= n
            words[13] = pointer(leaves)
        inode_words[inode] = words
    blocks = max(512, next_block + 16)
    assert blocks - first <= block_size * 8
    image = bytearray(blocks * block_size)
    log = {1024: 0, 2048: 1, 4096: 2}[block_size]
    for off, value in {
        0: inodes, 4: blocks, 20: first, 24: log, 28: log,
        32: block_size * 8, 36: block_size * 8, 40: ipg,
        72: 0, 76: 1, 84: 11, 92: 0, 96: 2 if filetype else 0, 100: 2,
    }.items():
        struct.pack_into("<I", image, 1024 + off, value)
    for off, value in {56: 0xef53, 58: 1, 88: 128}.items():
        struct.pack_into("<H", image, 1024 + off, value)
    gdt = (first + 1) * block_size
    struct.pack_into("<III", image, gdt, bitmap, inode_bitmap, table)
    for number, payload in contents.items():
        image[number * block_size:(number + 1) * block_size] = payload
    inode_sites = {}
    for inode, node in nodes.items():
        at = table * block_size + (inode - 1) * 128
        inode_sites[inode] = at
        struct.pack_into("<H", image, at, node["kind"] | 0o755)
        struct.pack_into("<I", image, at + 4, node["size"])
        struct.pack_into("<H", image, at + 26, 2 if node["kind"] == 0x4000 else 1)
        struct.pack_into("<I", image, at + 28, len(data_blocks[inode]) * (block_size // 512))
        struct.pack_into("<15I", image, at + 40, *inode_words[inode])
        image[inode_bitmap * block_size + (inode - 1) // 8] |= 1 << ((inode - 1) % 8)
    used = set(range(first, table + table_blocks)) | set(contents)
    for physical in used:
        bit = physical - first
        image[bitmap * block_size + bit // 8] |= 1 << (bit % 8)
    free_blocks = blocks - first - len(used)
    struct.pack_into("<II", image, 1036, free_blocks, inodes - len(nodes))
    struct.pack_into("<HHH", image, gdt + 12, free_blocks, inodes - len(nodes),
                     sum(node["kind"] == 0x4000 for node in nodes.values()))
    if not filetype:
        for inode, sites in record_sites.items():
            for site in sites:
                logical, inside = divmod(site["logical_offset"], block_size)
                at = data_blocks[inode][logical] * block_size + inside
                image[at + 7] = 0
        directory_payloads = {inode: b"".join(image[p * block_size:(p + 1) * block_size]
                                             for p in data_blocks[inode])
                              for inode in directory_payloads}
    return dict(image=bytes(image), nodes=nodes, block_size=block_size,
                first=first, bitmap=bitmap, inode_bitmap=inode_bitmap, table=table,
                inode_sites=inode_sites, directory_payloads=directory_payloads,
                record_sites=record_sites, data_blocks=data_blocks,
                pointer_blocks=pointer_blocks, blocks=blocks)

@functools.lru_cache(maxsize=8)
def fixture(block_size=1024, *, large_blocks=0, filetype=True, root_blocks=1):
    nodes = nodes_for_tree()
    nodes[2]["minimum_blocks"] = root_blocks
    if large_blocks:
        per_block = [[] for _ in range(large_blocks)]
        per_block[0] = [(b".", 10, 2), (b"..", 2, 2)]
        per_block[-1].append((b"last", 5, 1))
        nodes[10] = dict(kind=0x4000, block_entries=per_block,
                         entries=[entry for block in per_block for entry in block])
        nodes[2]["entries"].append((b"big", 10, 2))
    return serialize(nodes, block_size, filetype=filetype)

@functools.lru_cache(maxsize=1)
def fresh():
    return owner.initialized()

def changed_image(fixture, offset, value, width=4):
    raw = bytearray(fixture["image"])
    struct.pack_into({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width], raw, offset, value)
    return bytes(raw)

def clear_bit(fixture, which, bit):
    raw = bytearray(fixture["image"])
    at = fixture[which] * fixture["block_size"] + bit // 8
    raw[at] &= ~(1 << (bit % 8))
    return bytes(raw)

def record_at(fixture, directory, name, occurrence=0):
    site = [s for s in fixture["record_sites"][directory] if s["name"] == name][occurrence]
    logical, inside = divmod(site["logical_offset"], fixture["block_size"])
    return fixture["data_blocks"][directory][logical] * fixture["block_size"] + inside

def directory_context(fixture, inode=3):
    return owner.directory_context(fixture["image"], fixture["directory_payloads"][inode],
                                   inode=inode)[0]

def regular_context(fixture):
    return model.regular.regular_context(fixture["image"], 5)[0]

def row(name, fixture, prefix=b"/file", *, before=None, path=None, image=None,
        errno=None, adapter_query=None, start=2, flags=0, dirfd=model.AT_FDCWD,
        nr=257, opaque=MASK, mode=MASK, inode=None, kind=None, payload=None):
    context = model.request(fresh() if before is None else before,
                            nr=nr, dirfd=dirfd, opaque=opaque, flags=flags, mode=mode)
    source = fixture["image"] if image is None else image
    captured = model.captured(prefix) if path is None else path
    if errno is not None:
        fact = dict(errno=errno, adapter_query=adapter_query)
    else:
        if inode is None:
            inode, kind = model.logical_target(fixture["nodes"], prefix, start)
        assert kind in (0x4000, 0x8000)
        if kind == 0x4000 and payload is None:
            payload = fixture["directory_payloads"][inode]
        fd, _ = model.allocation(context)
        fact = dict(errno=None, inode=inode, kind=kind, payload=payload, fd=fd)
    return dict(name=name, exported=EXPORT, image=source, context=context,
                path=captured, fact=fact, origin="authored-logical-tree-and-literal-negative-fact")

def selected_cases():
    """Deterministic cases; each expected target/error is an independent fact."""
    for bs in (1024, 2048, 4096):
        f = fixture(bs)
        tag = str(bs) + "-"
        for name, path in (
            ("root", b"/"), ("slashes", b"////"), ("relative-dot", b"."),
            ("relative-leaf", b"dir/leaf"), ("root-parent", b"/../file"),
            ("mixed-slashes", b"/./dir//leaf"), ("nested", b"/dir/nested"),
            ("directory-trailing", b"/dir///"), ("dot-identity", b"/false-dot/."),
            ("dot-then-child", b"/false-dot/./child"),
            ("long255", b"/" + LONG), ("nonutf8", b"/" + BYTE_NAME),
        ):
            yield row(tag + name, f, path)
        for flags in model.FLAGS:
            yield row(tag + "directory-flags-" + str(flags), f, b"/dir", flags=flags)
            yield row(tag + "regular-flags-" + str(flags), f, flags=flags,
                      errno=20 if flags & model.O_DIRECTORY else None)
        for name, path, error in (
            ("missing", b"/absent", 2), ("regular-trailing", b"/file/", 20),
            ("regular-dot", b"/file/.", 20), ("regular-before-long", b"/file/" + b"x" * 256, 20),
            ("nonroot-parent", b"/dir/..", 95), ("sym", b"/sym", 40),
            ("sym-before-child", b"/sym/child", 40), ("special", b"/fifo", 95),
            ("long256", b"/" + b"x" * 256, 36),
        ):
            yield row(tag + name, f, path, errno=error)
        directory = directory_context(f)
        regular = regular_context(f)
        for name, before, fd, path, error, start in (
            ("relative-directory", directory, 0, b"leaf", None, 3),
            ("relative-directory-high32", directory, 0xfeed00000000, b"leaf", None, 3),
            ("relative-dot-binding", directory, 0, b".", None, 3),
            ("relative-nonroot-parent", directory, 0, b"..", 95, 3),
            ("relative-regular-fd", regular, 0, b"file", 20, 2),
            ("relative-closed-fd", fresh(), 0, b"file", 9, 2),
            ("relative-out-of-range", fresh(), MASK, b"file", 9, 2),
            ("absolute-ignores-dirfd", regular, MASK, b"/file", None, 2),
            ("fixed-root-cwd-high32", fresh(), 0xa5a500000000 | model.AT_FDCWD, b"file", None, 2),
        ):
            yield row(tag + name, f, path, before=before, dirfd=fd, errno=error, start=start)
        duplicate_request = owner.request(directory, nr=32, fd=0)
        duplicate_fd, aliases, _ = model.regular.oracle(
            model.regular.DISPATCH, f["image"], duplicate_request, bytes(4096))
        assert duplicate_fd == 1
        yield row(tag + "relative-dup-alias", f, b"leaf", before=aliases, dirfd=1, start=3)
        opened_request = owner.request(directory, fd=3, argument=0)
        independent_fd, independent, _ = model.regular.oracle(
            model.regular.OPEN, f["image"], opened_request, bytes(4096),
            linear_return=len(f["directory_payloads"][3]), linear_payload=f["directory_payloads"][3])
        assert independent_fd == 1
        yield row(tag + "relative-independent-open", f, b"leaf", before=independent, dirfd=1, start=3)
        code, closed, _ = model.regular.oracle(
            model.regular.DISPATCH, f["image"], owner.request(directory, nr=3, fd=0), bytes(4096))
        assert code == 0
        yield row(tag + "relative-after-final-close", f, b"leaf", before=closed, dirfd=0, errno=9)
        reused = owner.request(closed, fd=5, argument=0)
        code, reused, _ = model.regular.oracle(model.regular.REGULAR_OPEN, f["image"], reused, bytes(4096))
        assert code == 0
        yield row(tag + "relative-after-regular-reuse", f, b"leaf", before=reused, dirfd=0, errno=20)
    f = fixture()
    for length in (0, model.CONTEXT - 1, model.CONTEXT + 1):
        case = row("context-shape-" + str(length), f, errno=22)
        case["context"] = bytes([0x7b]) * length
        yield case
    for length in (0, 4095, 4097):
        yield row("path-shape-" + str(length), f, path=b"p" * length, errno=22)
    for nr in (0, 3, 257 + (1 << 32), MASK):
        yield row("full-number-" + str(nr), f, nr=nr, flags=3, path=bytes(4096), errno=38)
    for flags in (1, 2, 3, 4, 64, 1024, 0xffffffff):
        yield row("unsupported-flags-" + str(flags), f, flags=flags, path=bytes(4096), errno=95)
    for flags in model.FLAGS:
        yield row("high-flags-narrow-" + str(flags), f, b"/dir",
                  flags=(0xfeed << 32) | flags)
    for opaque in (0, 1, 1 << 63, MASK):
        yield row("opaque-pointer-" + str(opaque), f, opaque=opaque, mode=opaque)
    yield row("first-nul-ignores-suffix", f,
              path=model.captured(b"/file", suffix=b"/bad\0" * 900))
    yield row("empty-before-bad-dirfd", f, b"", dirfd=MASK, image=b"", errno=2)
    yield row("no-nul-before-bad-dirfd", f, path=b"x" * 4096, dirfd=MASK, image=b"", errno=36)
    yield row("maximum-4095-slashes", f, b"/" * 4095)
    for name, at, value in (
        ("header", 128, 0), ("mirror", owner.MIRROR, MASK),
        ("free-row", owner.ROWS + 7 * 64, 99),
    ):
        before = owner.changed_word(fresh(), at, value)
        yield row("bound-first-" + name, f, before=before, nr=0, flags=3,
                  path=bytes(4096), errno=5)
    crowded = owner.initialized(owner.canonical([dict(fd=i, object=0) for i in range(8)]))
    crowded_distinct = owner.initialized(owner.canonical([dict(fd=i) for i in range(8)]))
    for label, before in (("all-fds", crowded), ("all-fd-and-ofd", crowded_distinct)):
        for name, path in (("empty", b""), ("missing", b"missing"), ("no-nul", None)):
            yield row(label + "-before-" + name, f, prefix=b"" if path is None else path,
                      path=b"x" * 4096 if path is None else None,
                      before=before, dirfd=MASK, image=b"", errno=24)
    for table in ("fd", "ofd"):
        for value in (MASK, MASK - 1):
            def alter(state, table=table, value=value):
                state[table][0][0] = value
                if table == "fd":
                    state["flags"][0][0] = value
            before = owner.changed_state(fresh(), alter)
            if value == MASK:
                yield row("allocation-" + table + "-max-before-empty", f, b"",
                          before=before, image=b"", errno=75)
                yield row("allocation-" + table + "-max-before-dirfd", f, b"missing",
                          before=before, dirfd=MASK, image=b"", errno=75)
            else:
                yield row("allocation-" + table + "-last-generation", f, before=before)

    for label, source, path, error, query in (
        ("bad-magic", changed_image(f, 1080, 0, 2), b"/file", 5, None),
        ("unsupported-feature", changed_image(f, 1120, 4), b"/file", 95, None),
        ("root-unallocated", clear_bit(f, "inode_bitmap", 1), b"/file", 5, None),
        ("selected-unallocated", clear_bit(f, "inode_bitmap", 4), b"/file", 5, None),
        ("root-size-zero-search", changed_image(f, f["inode_sites"][2] + 4, 0), b"/file", 5, None),
        ("root-size-zero-dot", changed_image(f, f["inode_sites"][2] + 4, 0), b".", 5, 2),
        ("root-size-unaligned", changed_image(f, f["inode_sites"][2] + 4, 1023), b"/file", 5, None),
        ("root-size-too-large-search", changed_image(f, f["inode_sites"][2] + 4, model.LIMIT + 1024), b"/file", 95, None),
        ("root-size-too-large-open", changed_image(f, f["inode_sites"][2] + 4, model.LIMIT + 1024), b"/", 95, 2),
        ("root-hole-search", changed_image(f, f["inode_sites"][2] + 40, 0), b"/file", 5, None),
        ("root-hole-open", changed_image(f, f["inode_sites"][2] + 40, 0), b"/", 5, 2),
        ("child-hole-search", changed_image(f, f["inode_sites"][3] + 40, 0), b"/dir/leaf", 5, None),
        ("child-hole-open", changed_image(f, f["inode_sites"][3] + 40, 0), b"/dir", 5, 3),
        ("child-unallocated-data", clear_bit(f, "bitmap", f["data_blocks"][3][0] - f["first"]), b"/dir", 5, 3),
        ("child-outside-block", changed_image(f, f["inode_sites"][3] + 40, f["blocks"]), b"/dir", 5, 3),
    ):
        yield row(label, f, path, image=source, errno=error, adapter_query=query)
    directory = directory_context(f)
    for label, inode, size, error in (
        ("wrong-size", 3, 2048, 5), ("regular-inode", 5, 1024, 5),
        ("symlink-inode", 7, 1024, 40), ("special-inode", 8, 1024, 95),
        ("unallocated-inode", 31, 1024, 5),
    ):
        before = bytearray(directory)
        owner.put(before, owner.ROWS + 24, inode, size)
        yield row("relative-binding-" + label, f, b".", before=bytes(before), dirfd=0, errno=error)
    badmagic = changed_image(f, 1080, 0, 2)
    yield row("relative-kind-before-super", f, b"file", before=regular_context(f),
              dirfd=0, image=badmagic, errno=20)
    yield row("relative-super-before-size", f, b".",
              before=owner.changed_word(directory, owner.ROWS + 32, 2048),
              dirfd=0, image=badmagic, errno=5)
    yield row("directory-flag-after-resolution", f, b"/absent", flags=model.O_DIRECTORY, errno=2)
    yield row("regular-data-not-mapped", f, image=changed_image(f, f["inode_sites"][5] + 40, f["blocks"]))
    yield row("valid-wrong-dirent-type", f)
    root_file = record_at(f, 2, b"file")
    for label, offset, value, width in (
        ("dtype-out-of-profile", root_file + 7, 8, 1),
        ("reclen-zero", root_file + 4, 0, 2),
        ("reclen-unaligned", root_file + 4, 13, 2),
        ("reclen-crosses-block", root_file + 4, 1024, 2),
        ("name-too-long-for-record", root_file + 6, 255, 1),
        ("inode-outside-range", root_file, 65, 4),
        ("name-nul", root_file + 8, 0, 1),
        ("name-slash", root_file + 8, 47, 1),
    ):
        yield row("record-" + label, f, image=changed_image(f, offset, value, width), errno=5)
    for label, entries, path, error in (
        ("duplicate-selected", [(b"file", 5, 1)], b"/file", 5),
        ("duplicate-nonselected", [(b"other", 5, 1), (b"other", 6, 1)], b"/file", None),
        ("unallocated-nonselected", [(b"unallocated", 31, 1)], b"/file", None),
        ("unallocated-selected", [(b"unallocated", 31, 1)], b"/unallocated", 5),
        ("invalid-nonselected-name", [(b"bad/name", 5, 1)], b"/file", 5),
        ("nul-nonselected-name", [(b"bad\0name", 5, 1)], b"/file", 5),
        ("deleted-invalid-name", [(b"/\0", 0, 1)], b"/file", None),
    ):
        nodes = nodes_for_tree()
        nodes[2]["entries"] += entries
        modified = serialize(nodes)
        yield row(label, modified, path, errno=error)
    two = fixture(root_blocks=2)
    at = two["data_blocks"][2][1] * 1024
    source = changed_image(two, at + 4, 0, 2)
    yield row("late-corruption-after-selected", two, image=source, errno=5)
    payload = bytearray(two["directory_payloads"][2])
    struct.pack_into("<H", payload, 1024 + 4, 0)
    yield row("root-open-does-not-scan-records", two, b"/", image=source, payload=bytes(payload))
    yield row("late-hole-after-selected", two,
              image=changed_image(two, two["inode_sites"][2] + 44, 0), errno=5)
    tombstone = bytearray(1024)
    struct.pack_into("<IHH", tombstone, 0, 0, 8, 0)
    struct.pack_into("<IHBB", tombstone, 8, 5, 1016, 4, 1)
    tombstone[16:20] = b"file"
    source = bytearray(f["image"])
    at = f["data_blocks"][2][0] * 1024
    source[at:at + 1024] = tombstone
    yield row("eight-byte-deleted-record", f, image=bytes(source))
    old_format = fixture(filetype=False)
    yield row("without-filetype-feature", old_format)
    for bs, blocks in ((1024, 13), (2048, 13), (4096, 13), (1024, 1024)):
        large = fixture(bs, large_blocks=blocks)
        yield row("mapped-%d-%d-last" % (bs, blocks), large, b"/big/last")
        yield row("mapped-%d-%d-directory" % (bs, blocks), large, b"/big")
    maximum = fixture(1024, large_blocks=1024)
    image = changed_image(maximum, maximum["inode_sites"][10] + 92, 0)
    yield row("maximum-double-root-hole-search", maximum, b"/big/last", image=image, errno=5)
    yield row("maximum-double-root-hole-open", maximum, b"/big", image=image,
              errno=5, adapter_query=10)

def expected(row):
    return model.expected(row)

def source_paths():
    return model.source_paths()
