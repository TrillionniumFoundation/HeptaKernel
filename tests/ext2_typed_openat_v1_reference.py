#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent captured-path open model, with complete resident-buffer results.

There is no HIA interpreter, native library, syscall, user pointer, or guest here.
Path facts are authored as logical nodes by the cases module. A separate integer/
struct image reader checks the raw-format admission and resolution. Unchanged
canonical publication is delegated to the frozen tuple/regular reference using a
PRIVATE Python projection, then restoring the original request in the expected
result. No production request or supplied bytearray is ever changed by this model.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("typed openat model requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_regular_fd_stat_owner_v1_reference as regular
import ext2_regular_read_owner_v1_reference as mapping

metadata = regular.previous
owner = regular.owner
MASK, CONTEXT = regular.MASK, regular.CONTEXT
PATH_BYTES = 4096
EXPORT = "native_ext2_typed_openat_v1"
EXPORTS = (EXPORT,)
AT_FDCWD = (-100) & 0xffffffff
O_DIRECTORY, O_CLOEXEC = 65536, 524288
FLAGS = (0, O_DIRECTORY, O_CLOEXEC, O_DIRECTORY | O_CLOEXEC)
QUERY, DIRECTORY = 23328, 23424
LIMIT = 1 << 20
AdmissionError = metadata.AdmissionError
require = metadata.require
MODEL_INPUTS = (
    "tests/ext2_typed_openat_v1_reference.py",
    "tests/ext2_typed_openat_v1_cases.py",
    "tests/test_ext2_typed_openat_v1_models.py",
    "tests/ext2_regular_fd_stat_owner_v1_reference.py",
    "tests/ext2_dir_fd_stat_owner_v1_reference.py",
    "tests/ext2_dir_fd_owner_reference.py",
    "tests/ext2_regular_read_owner_v1_reference.py",
    "tests/ext2_regular_fd_seek_owner_v1_reference.py",
)

def request(before, *, nr=257, dirfd=AT_FDCWD, opaque=MASK, flags=0, mode=MASK):
    """Caller-side setup only; the callee's first 128 bytes stay unchanged."""
    raw = bytearray(before)
    owner.put(raw, 0, nr)
    owner.put(raw, 24, dirfd, opaque, flags, mode)
    return bytes(raw)

def captured(prefix, *, suffix=None):
    assert isinstance(prefix, bytes) and len(prefix) < PATH_BYTES and b"\0" not in prefix
    tail = bytes([0xa7]) * PATH_BYTES if suffix is None else suffix
    assert isinstance(tail, bytes) and len(tail) >= PATH_BYTES - len(prefix) - 1
    return prefix + b"\0" + tail[:PATH_BYTES - len(prefix) - 1]

def allocation(before):
    """The unchanged read-only lowest-free FD/OFD plan, including error order."""
    state = owner.decode(before[owner.STATE:owner.STATE + owner.STATE_BYTES])
    slot = next((i for i, row in enumerate(state["fd"]) if not row[1]), None)
    index = next((i for i, row in enumerate(state["ofd"]) if not row[1]), None)
    require(slot is not None and index is not None, 24, "allocation-capacity")
    require(state["fd"][slot][0] != MASK and state["ofd"][index][0] != MASK,
            75, "allocation-generation")
    return slot, index

def directory_geometry(superblock, image, at):
    size = metadata.u32(image, at + 4)
    require(size <= LIMIT, 95, "directory-bound")
    require(size > 0 and size % superblock["block_size"] == 0
            and size <= superblock["blocks"] * superblock["block_size"],
            5, "directory-geometry")
    return size

def directory_payload(image, inode):
    """Independently admit all mapped blocks before constructing output bytes."""
    sb = metadata.admit_super(image)
    at, mode = metadata.admit_inode(image, inode, sb)
    require(mode & 0xf000 == 0x4000, 20, "linear-directory-type")
    size = directory_geometry(sb, image, at)
    blocks = [mapping.mapped_block(image, sb, at, i)
              for i in range(size // sb["block_size"])]
    require(all(blocks), 5, "linear-directory-hole")
    bs = sb["block_size"]
    raw = b"".join(image[b * bs:(b + 1) * bs] for b in blocks)
    assert len(raw) == size
    return raw

def find_name(image, sb, at, component, trace):
    """Full raw record scan, independent of the producer's SSA/control flow.

    Nonmatching live names are structurally checked, but their target inodes are
    NOT admitted. Only duplicates of the requested byte name are rejected.
    Deleted records do not need a valid nonempty name. Filetype never determines
    the selected inode's actual type.
    """
    size = directory_geometry(sb, image, at)
    bs = sb["block_size"]
    filetype = bool(metadata.u32(image, 1120) & 2)
    found = None
    records = 0
    for logical in range(size // bs):
        physical = mapping.mapped_block(image, sb, at, logical)
        require(physical != 0, 5, "directory-hole")
        block = image[physical * bs:(physical + 1) * bs]
        position = 0
        while position < bs:
            room = bs - position
            require(room >= 8, 5, "record-header")
            child, record_bytes, raw_name = struct.unpack_from("<IHH", block, position)
            length = raw_name & 255 if filetype else raw_name
            dtype = raw_name >> 8
            require(record_bytes >= 8 and record_bytes % 4 == 0
                    and record_bytes <= room and length <= 255
                    and length <= record_bytes - 8
                    and (not filetype or dtype <= 7)
                    and child <= sb["inodes"], 5, "record-shape")
            records += 1
            if child:
                name = block[position + 8:position + 8 + length]
                require(length > 0 and b"\0" not in name and b"/" not in name,
                        5, "record-live-name")
                if name == component:
                    require(found is None, 5, "duplicate-requested-name")
                    found = child
            position += record_bytes
        assert position == bs
    trace.append({"kind": "full-raw-name-scan", "component_hex": component.hex(),
                  "directory_bytes": size, "records": records,
                  "logical_blocks": size // bs})
    require(found is not None, 2, "missing-component")
    return found

def resolve_image(image, before, prefix, trace):
    """Byte parser, using admitted inode facts rather than dirent dtype."""
    absolute = prefix.startswith(b"/")
    rawfd = owner.get(before, 24) & 0xffffffff
    expected_size = None
    if absolute or rawfd == AT_FDCWD:
        current = 2
    else:
        state = owner.decode(before[owner.STATE:owner.STATE + owner.STATE_BYTES])
        require(rawfd < 8 and state["fd"][rawfd][1] != 0, 9, "relative-fd")
        index = state["fd"][rawfd][1] - 1
        row = owner.ROWS + 64 * index
        require(owner.get(before, row) == 2, 20, "relative-fd-kind")
        current = owner.get(before, row + 24)
        expected_size = owner.get(before, row + 32)
    sb = metadata.admit_super(image)
    if expected_size is not None:
        at, mode = metadata.admit_inode(image, current, sb)
        require(mode & 0xf000 == 0x4000 and metadata.u32(image, at + 4) == expected_size,
                5, "relative-directory-binding")
    position = 0
    while position < len(prefix):
        at, mode = metadata.admit_inode(image, current, sb)
        require(mode & 0xf000 == 0x4000, 20, "component-current-kind")
        if prefix[position:position + 1] == b"/":
            position += 1
            continue
        end = prefix.find(b"/", position)
        if end < 0:
            end = len(prefix)
        component = prefix[position:end]
        require(len(component) <= 255, 36, "component-length")
        if component == b".":
            trace.append({"kind": "logical-dot", "inode": current})
        elif component == b"..":
            require(current == 2, 95, "nonroot-parent-unsupported")
            trace.append({"kind": "mountless-root-parent", "inode": current})
        else:
            current = find_name(image, sb, at, component, trace)
        position = end
    at, mode = metadata.admit_inode(image, current, sb)
    return current, mode & 0xf000

def publish_fact(image, before, inode, kind, payload=None, linear_error=None):
    """Reuse old publication without modifying the caller's request object.

    The private expected-state projection is NOT an implementation technique.
    The new HIA adapter is required to pass explicit scalar inode/flags.
    """
    projected = bytearray(before)
    flags = owner.get(before, 40) & 0xffffffff
    owner.put(projected, 24, inode, flags)
    output = bytes(regular.OUTPUT)
    if kind == 0x4000:
        code = (-linear_error & MASK) if linear_error is not None else len(payload)
        exported = regular.OPEN
        result, after, after_output = regular.oracle(
            exported, image, bytes(projected), output,
            linear_return=code, linear_payload=b"" if linear_error is not None else payload)
    else:
        assert kind == 0x8000 and payload is None and linear_error is None
        result, after, after_output = regular.oracle(
            regular.REGULAR_OPEN, image, bytes(projected), output)
    assert after_output == output
    restored = before[:128] + after[128:]
    assert len(restored) == len(before) and restored[:128] == before[:128]
    if result >= 1 << 63:
        if kind == 0x4000 and linear_error is not None:
            precise = bytearray(before)
            owner.put(precise, QUERY, inode)
            assert restored == bytes(precise)
        else:
            assert restored == before
    return result, restored

def explain(image, before, path):
    """Return an independently computed result plus model-only stage evidence."""
    trace = []
    if len(before) != CONTEXT or len(path) != PATH_BYTES:
        return {"code": -22 & MASK, "context": before, "stage": "shape", "trace": trace}
    def failed(error, stage=None):
        return {"code": -error.errno & MASK, "context": before,
                "stage": stage or error.stage, "trace": trace}
    try:
        require(regular.bound(before), 5, "bound")
        require(owner.get(before) == 257, 38, "syscall-number")
        flags = owner.get(before, 40) & 0xffffffff
        require(flags in FLAGS, 95, "flags-profile")
        allocation(before)
        end = path.find(b"\0")
        require(end >= 0, 36, "capture-no-nul")
        require(end > 0, 2, "capture-empty")
        prefix = path[:end]
        inode, kind = resolve_image(image, before, prefix, trace)
        require(not (flags & O_DIRECTORY) or kind == 0x4000, 20, "directory-flag")
    except AdmissionError as error:
        return failed(error)
    if kind == 0x4000:
        try:
            payload = directory_payload(image, inode)
        except AdmissionError as error:
            code, after = publish_fact(image, before, inode, kind, linear_error=error.errno)
            return {"code": code, "context": after, "stage": "directory-adapter:" + error.stage,
                    "trace": trace, "target_inode": inode, "target_kind": kind}
        code, after = publish_fact(image, before, inode, kind, payload)
    else:
        assert kind == 0x8000
        code, after = publish_fact(image, before, inode, kind)
    return {"code": code, "context": after, "stage": "publication",
            "trace": trace, "target_inode": inode, "target_kind": kind}

def oracle(image, before_context, captured_path):
    result = explain(image, before_context, captured_path)
    return result["code"], result["context"]

def expected(row):
    """Golden expectation from authored tree facts; never call resolve_image."""
    before, fact = row["context"], row["fact"]
    if fact.get("errno") is not None:
        after = bytearray(before)
        if fact.get("adapter_query") is not None:
            assert len(after) == CONTEXT
            owner.put(after, QUERY, fact["adapter_query"])
        code, after = -fact["errno"] & MASK, bytes(after)
    else:
        code, after = publish_fact(row["image"], before, fact["inode"], fact["kind"],
                                   fact.get("payload"))
        assert code == fact["fd"]
    assert after[:min(128, len(before))] == before[:min(128, len(before))]
    return code, (row["image"], after, row["path"])

def logical_target(nodes, prefix, start=2):
    """Separate authored-tree traversal: no serialized image or HIA is read."""
    current = start
    position = 0
    while position < len(prefix):
        node = nodes[current]
        require(node["kind"] != 0xa000, 40, "tree-current-symlink")
        require(node["kind"] in (0x4000, 0x8000), 95, "tree-current-special")
        require(node["kind"] == 0x4000, 20, "tree-current-kind")
        if prefix[position:position + 1] == b"/":
            position += 1
            continue
        end = prefix.find(b"/", position)
        if end < 0:
            end = len(prefix)
        component = prefix[position:end]
        require(len(component) <= 255, 36, "tree-component-length")
        if component == b".":
            pass
        elif component == b"..":
            require(current == 2, 95, "tree-nonroot-parent")
        else:
            children = [inode for name, inode, _ in node["entries"]
                        if inode and name == component]
            require(len(children) <= 1, 5, "tree-duplicate-matching-name")
            require(bool(children), 2, "tree-missing-name")
            current = children[0]
        position = end
    kind = nodes[current]["kind"]
    require(kind != 0xa000, 40, "tree-symlink")
    require(kind in (0x4000, 0x8000), 95, "tree-special")
    return current, kind

def binding():
    assert mapping.owner is owner and mapping.metadata is metadata
    assert regular.oracle.__globals__ is vars(regular)
    assert owner.oracle.__globals__ is vars(owner)
    return {
        "exports": list(EXPORTS), "roots": ["image", "context", "captured_path"],
        "context_bytes": CONTEXT, "captured_path_bytes": PATH_BYTES,
        "request_unchanged_bytes": 128, "negative_directory_query_range": [QUERY, QUERY + 8],
        "flags_low32": list(FLAGS), "dirfd_low32": True, "full_u64_nr": 257,
        "raw_pointer_opaque": True, "current_type_before_component_length": True,
        "root_dot_does_not_scan_directory_records": True,
        "full_name_scan_does_not_admit_unselected_inodes": True,
        "logical_tree_and_raw_parser_are_separate": True,
        "publication_private_expected_projection_only": True,
        "new_compilers": 0, "new_native_calls": 0, "new_guests": 0,
    }

def source_paths():
    return list(MODEL_INPUTS)
