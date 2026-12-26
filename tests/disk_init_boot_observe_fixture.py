# SPDX-License-Identifier: GPL-2.0-only
"""Build a tiny single-group ext2 test disk entirely in memory, without mounting."""
import json
import struct

CODE, DATA = 0x40000000, 0x40004000
ENTRY = CODE + 256
BLOCK = 4096


def init_elf(code, data=bytes(256)):
    if not 0 < len(code) <= BLOCK - 256 or len(data) != 256:
        raise ValueError("bad test program or data size")
    image = bytearray(BLOCK + 256)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, 2, 62, 1, ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, CODE, CODE, 256 + len(code), BLOCK, BLOCK)
    struct.pack_into("<IIQQQQQQ", image, 120, 1, 6, BLOCK, DATA, DATA, 256, 4 * BLOCK, BLOCK)
    image[256:256 + len(code)] = code
    image[BLOCK:] = data
    return bytes(image)


def disk(init):
    if len(init) != 4352:
        raise ValueError("expected a two-segment test ELF")
    # Superblock, group descriptor, two bitmaps, four inode table blocks,
    # three directories, two VFS import files and two init blocks.
    raw = bytearray(1024 * BLOCK)
    struct.pack_into("<11I", raw, 1024, 128, 1024, 0, 1024 - 15, 128 - 15, 0, 2, 2, 1024, 1024, 128)
    struct.pack_into("<5H", raw, 1024 + 52, 0, 0xffff, 0xef53, 1, 1)
    struct.pack_into("<I", raw, 1024 + 76, 1)
    struct.pack_into("<IHHIII", raw, 1024 + 84, 11, 128, 0, 0, 2, 0)
    struct.pack_into("<IIIHHH", raw, BLOCK, 2, 3, 4, 1024 - 15, 128 - 15, 3)
    for position, total in ((2 * BLOCK, 1024), (3 * BLOCK, 128)):
        raw[position:position + 2] = b"\xff\x7f"
        raw[position + total // 8:position + BLOCK] = b"\xff" * (BLOCK - total // 8)

    def inode(number, mode, data, start, links=1):
        count = (len(data) + BLOCK - 1) // BLOCK
        pos = 4 * BLOCK + (number - 1) * 128
        struct.pack_into("<HHI", raw, pos, mode, 0, len(data))
        struct.pack_into("<HI", raw, pos + 26, links, count * 8)
        struct.pack_into("<" + "I" * count, raw, pos + 40, *range(start, start + count))
        raw[start * BLOCK:start * BLOCK + len(data)] = data

    def directory(number, entries, start, links=2):
        buf = bytearray(BLOCK)
        offset = 0
        rows = [(number, b".", 2), (2, b"..", 2), *entries]
        for i, (ino, name, kind) in enumerate(rows):
            size = (8 + len(name) + 3) & ~3 if i + 1 < len(rows) else BLOCK - offset
            struct.pack_into("<IHBB", buf, offset, ino, size, len(name), kind)
            buf[offset + 8:offset + 8 + len(name)] = name
            offset += size
        inode(number, 0o40755, buf, start, links)

    directory(2, [(11, b"bin", 2), (12, b"vfs", 2)], 8, 4)
    directory(11, [(15, b"init", 1)], 9)
    directory(12, [(13, b"alpha.bin", 1), (14, b"beta.bin", 1)], 10)
    inode(13, 0o100644, b"Alpha\n" * 37, 11)
    inode(14, 0o100644, b"Beta\n" * 41, 12)
    inode(15, 0o100755, init, 13)
    return bytes(raw)


def qemu_args(qemu, board, kernel, image):
    bus = {"pc": "pci.0", "q35": "pcie.0"}[board]
    readonly = {"read-only": True, "auto-read-only": False}
    return [str(qemu), "-machine", board, "-accel", "tcg", "-cpu", "qemu64", "-smp", "1",
            "-m", "64M", "-nodefaults", "-no-user-config", "-display", "none", "-serial",
            "none", "-no-reboot", "-kernel", str(kernel),
            "-blockdev", json.dumps({"driver": "file", "filename": str(image),
                                     "node-name": "ext2-file", **readonly}),
            "-blockdev", json.dumps({"driver": "raw", "file": "ext2-file",
                                     "node-name": "ext2", **readonly}),
            "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,"
                       "vectors=0,bus=" + bus + ",addr=4"]
