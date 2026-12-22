#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ext2 metadata and x86-64 stat-buffer reference.

Unchanged owner operations and canonical admission are delegated to the original
tuple-state reference.  This module contains no native calls.  Its metadata
parser states the supported filesystem invariants using Python integers and
struct operations; it does not interpret or translate HIA instructions.

The caller supplies a stable complete image.  Device identity 1, UID32 enabled,
the initial identity user namespace and overflow UID/GID 65534 are explicit
resident namespace policies.  No user pointer, mount namespace, directory
block mapping, security hook or atime update is modeled.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("directory fstat reference requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_dir_fd_owner_reference as owner

MASK = (1 << 64) - 1
CONTEXT = owner.CONTEXT
OUTPUT = owner.OUTPUT
STAT_BYTES = 144
INIT, OPEN, DISPATCH = owner.EXPORTS
EXPORTS = owner.EXPORTS
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
DEVICE = 1
OVERFLOW_ID = 65534
STAT_LAYOUT = (
    ("st_dev", 0, 8), ("st_ino", 8, 8), ("st_nlink", 16, 8),
    ("st_mode", 24, 4), ("st_uid", 28, 4), ("st_gid", 32, 4),
    ("__pad0", 36, 4), ("st_rdev", 40, 8), ("st_size", 48, 8),
    ("st_blksize", 56, 8), ("st_blocks", 64, 8),
    ("st_atime", 72, 8), ("st_atime_nsec", 80, 8),
    ("st_mtime", 88, 8), ("st_mtime_nsec", 96, 8),
    ("st_ctime", 104, 8), ("st_ctime_nsec", 112, 8),
    ("__unused", 120, 24),
)

class AdmissionError(ValueError):
    def __init__(self, errno, stage):
        super().__init__(stage)
        self.errno = errno
        self.stage = stage

def require(condition, errno, stage):
    if not condition:
        raise AdmissionError(errno, stage)

def u16(raw, offset):
    return struct.unpack_from("<H", raw, offset)[0]

def u32(raw, offset):
    return struct.unpack_from("<I", raw, offset)[0]

def signed_seconds(raw, offset):
    return struct.unpack_from("<i", raw, offset)[0]

def admit_super(image):
    """Independent complete supported superblock and all-group admission."""
    require(2048 <= len(image) <= 1 << 30, 5, "image-extent")
    require(u16(image, 1080) == 0xEF53, 5, "super-magic")
    revision, log = u32(image, 1100), u32(image, 1048)
    require(revision in (0, 1) and log <= 2 and u16(image, 1082) == 1
            and u32(image, 1096) == 0, 95, "super-profile")
    compat, incompat, readonly = (u32(image, at) for at in (1116, 1120, 1124))
    require(compat & ~56 == 0 and incompat & ~2 == 0 and readonly & ~3 == 0
            and (revision != 0 or not (compat | incompat | readonly)),
            95, "super-features")
    block_size = 1024 << log
    blocks, inodes, first = (u32(image, at) for at in (1028, 1024, 1044))
    blocks_per_group, inodes_per_group = u32(image, 1056), u32(image, 1064)
    inode_size = 128 if revision == 0 else u16(image, 1112)
    require(first == int(block_size == 1024) and blocks > first and inodes >= 2
            and 0 < blocks_per_group <= block_size * 8
            and 0 < inodes_per_group <= block_size * 8
            and blocks_per_group % 8 == 0 and inodes_per_group % 8 == 0
            and 128 <= inode_size <= block_size
            and inode_size & (inode_size - 1) == 0
            and u32(image, 1052) == log and u32(image, 1060) == blocks_per_group,
            5, "super-geometry")
    groups = (blocks - first + blocks_per_group - 1) // blocks_per_group
    inode_groups = (inodes + inodes_per_group - 1) // inodes_per_group
    gdt = (first + 1) * block_size
    require(blocks * block_size <= len(image) and groups == inode_groups
            and gdt + groups * 32 <= min(first + blocks_per_group, blocks) * block_size
            and inodes_per_group * inode_size <= blocks_per_group * block_size,
            5, "super-volume")
    descriptors = []
    table_blocks = (inodes_per_group * inode_size + block_size - 1) // block_size
    for number in range(groups):
        at = gdt + number * 32
        block_bitmap, inode_bitmap, inode_table = struct.unpack_from("<III", image, at)
        low = first + number * blocks_per_group
        high = min(low + blocks_per_group, blocks)
        end = inode_table + table_blocks
        free_blocks, free_inodes, used_dirs = struct.unpack_from("<HHH", image, at + 12)
        require(low <= block_bitmap < high and low <= inode_bitmap < high
                and low <= inode_table and end <= high
                and block_bitmap != inode_bitmap
                and not inode_table <= block_bitmap < end
                and not inode_table <= inode_bitmap < end
                and free_blocks <= high - low
                and free_inodes <= inodes_per_group and used_dirs <= inodes_per_group,
                5, "group-descriptor-" + str(number))
        descriptors.append((block_bitmap, inode_bitmap, inode_table))
    return dict(block_size=block_size, blocks=blocks, inodes=inodes, first=first,
                blocks_per_group=blocks_per_group, inodes_per_group=inodes_per_group,
                inode_size=inode_size, revision=revision, readonly=readonly,
                descriptors=descriptors)

def admit_inode(image, number, superblock):
    """Allocation, live inode and unchanged ext2 helper profile, in its order."""
    require(1 <= number <= superblock["inodes"], 5, "inode-number")
    group, index = divmod(number - 1, superblock["inodes_per_group"])
    _, bitmap, table = superblock["descriptors"][group]
    block_size = superblock["block_size"]
    require(image[bitmap * block_size + index // 8] & (1 << (index % 8)),
            5, "inode-allocation")
    at = table * block_size + index * superblock["inode_size"]
    mode, links, deleted, flags = (u16(image, at), u16(image, at + 26),
                                   u32(image, at + 20), u32(image, at + 32))
    require(links > 0 and deleted == 0, 5, "inode-live")
    kind = mode & 0xF000
    require(kind != 0xA000, 40, "inode-symlink")
    require(kind in (0x4000, 0x8000) and flags & ~131320 == 0,
            95, "inode-profile")
    high, low = u32(image, at + 108), u32(image, at + 4)
    if kind == 0x8000:
        require((high == 0 and low < 1 << 31)
                or (superblock["revision"] == 1 and superblock["readonly"] & 2
                    and high < 1 << 31), 5, "inode-regular-size")
    else:
        require(high == 0, 95, "inode-directory-high-size")
    return at, mode

def metadata(image, inode, bound_size):
    """Return admitted directory metadata, without mapping any data block."""
    superblock = admit_super(image)
    at, mode = admit_inode(image, inode, superblock)
    require(mode & 0xF000 == 0x4000, 20, "directory-type")
    size = u32(image, at + 4)
    require(size <= 1 << 20, 95, "directory-size-limit")
    block_size = superblock["block_size"]
    require(size > 0 and size % block_size == 0
            and size <= superblock["blocks"] * block_size, 5, "directory-geometry")
    require(size == bound_size, 5, "directory-bound-size")
    uid = u16(image, at + 2) | (u16(image, at + 120) << 16)
    gid = u16(image, at + 24) | (u16(image, at + 122) << 16)
    return dict(st_dev=DEVICE, st_ino=inode, st_nlink=u16(image, at + 26),
                st_mode=mode, st_uid=OVERFLOW_ID if uid == 0xFFFFFFFF else uid,
                st_gid=OVERFLOW_ID if gid == 0xFFFFFFFF else gid, st_rdev=0,
                st_size=size, st_blksize=block_size, st_blocks=u32(image, at + 28),
                st_atime=signed_seconds(image, at + 8),
                st_mtime=signed_seconds(image, at + 16),
                st_ctime=signed_seconds(image, at + 12))

def pack_stat(fields):
    """x86-64 struct stat; padding and nanoseconds are deterministically zero."""
    raw = bytearray(STAT_BYTES)
    for name, offset in (("st_dev", 0), ("st_ino", 8), ("st_nlink", 16),
                         ("st_rdev", 40)):
        struct.pack_into("<Q", raw, offset, fields[name])
    for name, offset in (("st_mode", 24), ("st_uid", 28), ("st_gid", 32)):
        struct.pack_into("<I", raw, offset, fields[name])
    for name, offset in (("st_size", 48), ("st_blksize", 56), ("st_blocks", 64),
                         ("st_atime", 72), ("st_mtime", 88), ("st_ctime", 104)):
        struct.pack_into("<q", raw, offset, fields[name])
    return bytes(raw)

def oracle(exported, image, before_context, before_output, *,
           linear_return=None, linear_payload=None):
    """Drop-in owner model, changing only admitted directory dispatch nr 5."""
    original = owner.oracle(exported, image, before_context, before_output,
                            linear_return=linear_return, linear_payload=linear_payload)
    if (exported != DISPATCH or len(before_context) != CONTEXT
            or len(before_output) != OUTPUT or owner.get(before_context) != 5
            or original[0] != (-95 & MASK)):
        return original
    # An original nr5 -EOPNOTSUPP proves its complete bound and FD gates passed.
    fd = owner.get(before_context, 24) & 0xFFFFFFFF
    state = owner.decode(before_context[owner.STATE:owner.STATE + owner.STATE_BYTES])
    row = owner.ROWS + 64 * (state["fd"][fd][1] - 1)
    if owner.get(before_context, row) != 2:
        return original
    try:
        fields = metadata(image, owner.get(before_context, row + 24),
                          owner.get(before_context, row + 32))
    except AdmissionError as error:
        return -error.errno & MASK, before_context, before_output
    return 0, before_context, pack_stat(fields) + before_output[STAT_BYTES:]

def expected(row):
    return oracle(row["exported"], row["image"], row["context"], row["output"],
                  linear_return=row.get("linear_return"), linear_payload=row.get("linear_payload"))
