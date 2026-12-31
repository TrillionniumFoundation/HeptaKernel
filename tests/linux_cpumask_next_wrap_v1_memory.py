# SPDX-License-Identifier: GPL-2.0-only
"""Owned cpumask transport and source-only saved-snapshot verification.

The verifier imports no ctypes, native support, decoder, or target.  ctypes
types and the original GuardedView are imported lazily only by allocation.
An Owner is stable across actual-carry steps: snapshots bind allocation_index
and memory geometry, not a changing case ID or raw cursor.

snapshot() captures actual bytes without replacing or discarding a damaged
after-image.  The driver must retain that image and call verify_snapshot on
both before and after observations, in addition to checking actual returns.
No function in this module calls a HIA or original-C target.
"""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.native-linux-cpumask-next-wrap-memory.v1"
U64 = (1 << 64) - 1
MAX_VIEW = (1 << 63) - 1
PAGE_BYTES = 4096
GUARD_BYTES = 64
_MASK_TYPES = {}
_ARENA_TYPES = {}
SNAPSHOT_KEYS = frozenset((
    "schema", "allocation_index", "side", "capacity", "protected", "readonly",
    "readonly_mapping", "allocation_base", "allocation_bytes",
    "accessible_base", "accessible_bytes", "body_address", "body_offset",
    "body_bytes", "mask_bytes", "input_suffix_bytes", "retained_suffix_bytes",
    "source_captured_length", "declared_length", "declared_span_in_body",
    "address_mod8", "page_bytes", "leading_guard_address", "leading_guard_bytes",
    "trailing_guard_address", "trailing_guard_bytes", "prefix_canary_byte",
    "prefix_canary_bytes", "suffix_canary_byte", "suffix_canary_bytes",
    "c_struct", "complete_hex",
))
STRUCTURE_KEYS = frozenset((
    "type", "address", "bytes", "alignment", "bits_offset",
    "word_bytes", "word_count", "placement",
))


def require(value, message):
    if not value:
        raise ValueError(message)


def integer(value, low, high, name):
    require(type(value) is int and low <= value <= high,
            name + " must be an exact integer in range")
    return value


def _hex(text, name):
    require(type(text) is str, name + " must be text")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(name + " is not hexadecimal") from exc
    require(raw.hex() == text, name + " is not canonical lowercase hexadecimal")
    return raw


def _extent(capacity):
    require(type(capacity) is int and capacity in (64, 65), "Unknown capacity")
    return 8 if capacity == 64 else 16


def _context(case, index, side, protected):
    require(type(case) is dict, "Case must be a plain dictionary")
    integer(index, 0, U64, "allocation_index")
    require(type(side) is str and side in ("hia", "c"), "Unknown owner side")
    require(type(protected) is bool, "protected must be Boolean")
    capacity = case["capacity"]
    extent = _extent(capacity)
    mask = _hex(case["mask_hex"], "mask_hex")
    suffix = _hex(case.get("suffix_hex", ""), "suffix_hex")
    require(len(mask) == extent, "Mask must be exactly the original struct")
    captured = integer(case["captured_length"], 0, U64, "captured_length")
    if extent <= captured <= MAX_VIEW:
        require(captured <= len(mask) + len(suffix),
                "An admitted fixture must retain the whole declared HIA owner")
    payload = mask + suffix if side == "hia" else mask
    prefix_salt = (0x83 + 17 * index + (43 if side == "c" else 0)) & 255
    suffix_salt = (0xD7 + 29 * index + (37 if side == "c" else 0)) & 255
    return {
        "capacity": capacity, "extent": extent, "mask": mask, "suffix": suffix,
        "captured": captured, "payload": payload, "prefix_salt": prefix_salt,
        "suffix_salt": suffix_salt,
        "declared": captured if side == "hia" else extent,
    }


def _span(base, length, name):
    integer(base, 1, U64, name + " base")
    integer(length, 1, U64, name + " length")
    require(base + length <= U64, name + " exceeds the u64 address domain")
    return (base, base + length)


def _ordinary_offset(base, index, side):
    if side == "c":
        return GUARD_BYTES + 8 * (index % 8)
    # Account for the actual allocation base, not merely the chosen offset.
    return GUARD_BYTES + ((index % 8 - (base + GUARD_BYTES) % 8) % 8)


def _expected_layout(context, index, side, protected, allocation_base):
    payload = context["payload"]
    length = len(payload)
    if protected:
        accessible_bytes = ((length + GUARD_BYTES + PAGE_BYTES - 1)
                            // PAGE_BYTES) * PAGE_BYTES
        accessible_base = allocation_base + PAGE_BYTES
        offset = accessible_bytes - length
        allocation_bytes = accessible_bytes + 2 * PAGE_BYTES
        tail = 0
    else:
        accessible_base = allocation_base
        offset = _ordinary_offset(allocation_base, index, side)
        accessible_bytes = (GUARD_BYTES + 7 + length + GUARD_BYTES
                            if side == "hia" else offset + length + GUARD_BYTES)
        allocation_bytes = accessible_bytes
        tail = accessible_bytes - offset - length
    return {
        "accessible_base": accessible_base, "accessible_bytes": accessible_bytes,
        "allocation_bytes": allocation_bytes, "offset": offset, "tail": tail,
        "body_address": accessible_base + offset, "body_bytes": length,
    }


def snapshot_address(snapshot):
    """Read the saved body pointer; call verify_snapshot for full verification."""
    require(type(snapshot) is dict and set(snapshot) == SNAPSHOT_KEYS
            and type(snapshot.get("schema")) is str and snapshot["schema"] == SCHEMA,
            "Unknown owner snapshot")
    return integer(snapshot.get("body_address"), 1, U64, "body_address")


def verify_snapshot(snapshot, case, index, side="hia", protected=False):
    """Rebuild every accessible byte and validate every recorded address.

    index is the original allocation_index, including when the driver reuses
    this owner across successive actual-carry calls.  This is entirely a
    saved-data operation; it never dereferences a recorded address.
    """
    context = _context(case, index, side, protected)
    require(type(snapshot) is dict and set(snapshot) == SNAPSHOT_KEYS,
            "Unexpected or missing snapshot fields")
    require(type(snapshot["schema"]) is str and snapshot["schema"] == SCHEMA,
            "Wrong owner schema")
    require(type(snapshot["side"]) is str and snapshot["side"] == side,
            "Owner side changed")
    require(type(snapshot["protected"]) is bool and snapshot["protected"] is protected,
            "Wrong protection metadata")
    require(type(snapshot["readonly"]) is bool and snapshot["readonly"] is True,
            "Owner contract must remain readonly")
    require(type(snapshot["readonly_mapping"]) is bool
            and snapshot["readonly_mapping"] is protected,
            "Wrong mapping write protection")
    for name in (
        "allocation_index", "capacity", "allocation_base", "allocation_bytes",
        "accessible_base", "accessible_bytes", "body_address", "body_offset",
        "body_bytes", "mask_bytes", "input_suffix_bytes", "retained_suffix_bytes",
        "source_captured_length", "declared_length", "address_mod8", "page_bytes",
        "leading_guard_bytes", "trailing_guard_bytes", "prefix_canary_byte",
        "prefix_canary_bytes", "suffix_canary_byte", "suffix_canary_bytes",
    ):
        integer(snapshot[name], 0, U64, name)
    require(snapshot["allocation_index"] == index, "Allocation index changed")
    require(snapshot["capacity"] == context["capacity"], "Capacity changed")
    allocation_base = snapshot["allocation_base"]
    require(allocation_base > 0, "NULL is not an owned allocation")
    layout = _expected_layout(context, index, side, protected, allocation_base)
    expected = {
        "allocation_bytes": layout["allocation_bytes"],
        "accessible_base": layout["accessible_base"],
        "accessible_bytes": layout["accessible_bytes"],
        "body_address": layout["body_address"],
        "body_offset": layout["offset"], "body_bytes": layout["body_bytes"],
        "mask_bytes": context["extent"], "input_suffix_bytes": len(context["suffix"]),
        "retained_suffix_bytes": len(context["suffix"]) if side == "hia" else 0,
        "source_captured_length": context["captured"],
        "declared_length": context["declared"],
        "address_mod8": layout["body_address"] % 8,
        "page_bytes": PAGE_BYTES if protected else 0,
        "leading_guard_bytes": PAGE_BYTES if protected else 0,
        "trailing_guard_bytes": PAGE_BYTES if protected else 0,
        "prefix_canary_byte": context["prefix_salt"],
        "prefix_canary_bytes": layout["offset"],
        "suffix_canary_byte": context["suffix_salt"],
        "suffix_canary_bytes": layout["tail"],
    }
    for name, value in expected.items():
        require(snapshot[name] == value, "Owner geometry differs: " + name)
    allocation_span = _span(allocation_base, layout["allocation_bytes"], "allocation")
    accessible_span = _span(layout["accessible_base"], layout["accessible_bytes"], "accessible")
    body_span = _span(layout["body_address"], layout["body_bytes"], "body")
    mask_span = _span(layout["body_address"], context["extent"], "mask")
    require(allocation_span[0] <= accessible_span[0] <= body_span[0]
            < body_span[1] <= accessible_span[1] <= allocation_span[1],
            "Owner subranges escape their allocation")
    require(mask_span[1] <= body_span[1], "Original mask escapes the body")
    contained = context["declared"] <= layout["body_bytes"]
    require(type(snapshot["declared_span_in_body"]) is bool
            and snapshot["declared_span_in_body"] is contained,
            "Wrong declared-view containment")
    if protected:
        require(allocation_base % PAGE_BYTES == 0
                and layout["accessible_base"] % PAGE_BYTES == 0,
                "Protected owner is not page aligned")
        require(layout["accessible_bytes"] % PAGE_BYTES == 0
                and body_span[1] == accessible_span[1],
                "Protected body must end at the inaccessible tail page")
        integer(snapshot["leading_guard_address"], 1, U64, "leading_guard_address")
        integer(snapshot["trailing_guard_address"], 1, U64, "trailing_guard_address")
        require(snapshot["leading_guard_address"] == allocation_base
                and snapshot["trailing_guard_address"] == accessible_span[1],
                "Protected page addresses differ")
        require(allocation_span[0] + PAGE_BYTES == accessible_span[0]
                and accessible_span[1] + PAGE_BYTES == allocation_span[1],
                "Missing enclosing inaccessible pages")
    else:
        require(snapshot["leading_guard_address"] is None
                and snapshot["trailing_guard_address"] is None,
                "Ordinary owner cannot claim inaccessible pages")
        if side == "hia":
            require(layout["body_address"] % 8 == index % 8,
                    "HIA ordinary actual address residue differs")
    if side == "c":
        require(allocation_base % 8 == 0 and layout["body_address"] % 8 == 0,
                "Original C owner is not eight-byte aligned")
        structure = snapshot["c_struct"]
        require(type(structure) is dict and set(structure) == STRUCTURE_KEYS,
                "Missing actual C structure description")
        for name in ("address", "bytes", "alignment", "bits_offset", "word_bytes", "word_count"):
            integer(structure[name], 0, U64, "c_struct." + name)
        require(type(structure["type"]) is str
                and structure["type"] == "Mask%d" % context["capacity"],
                "Wrong C structure type")
        require(type(structure["placement"]) is str
                and structure["placement"] == ("guarded-owner" if protected else "embedded-owner"),
                "Wrong C structure placement")
        require(structure["address"] == body_span[0]
                and structure["bytes"] == context["extent"]
                and structure["alignment"] == 8 and structure["bits_offset"] == 0
                and structure["word_bytes"] == 8
                and structure["word_count"] == context["extent"] // 8,
                "Original C structure shape differs")
        require(body_span == mask_span and snapshot["retained_suffix_bytes"] == 0,
                "C object was extended with HIA suffix bytes")
    else:
        require(snapshot["c_struct"] is None, "HIA owner cannot claim a typed C structure")

    # Compare against reconstructed guards and input, not just another snapshot.
    require(type(snapshot["complete_hex"]) is str
            and len(snapshot["complete_hex"]) == layout["accessible_bytes"] * 2,
            "Complete accessible snapshot has the wrong length")
    complete = _hex(snapshot["complete_hex"], "complete_hex")
    expected_complete = (
        bytes([context["prefix_salt"]]) * layout["offset"]
        + context["payload"]
        + bytes([context["suffix_salt"]]) * layout["tail"]
    )
    require(len(expected_complete) == layout["accessible_bytes"],
            "Internal complete-owner reconstruction differs")
    require(complete == expected_complete,
            "Complete owner bytes differ from guards and retained input")
    return {
        "allocation_span": list(allocation_span),
        "accessible_span": list(accessible_span),
        "body_span": list(body_span), "mask_span": list(mask_span),
        "complete_bytes": len(complete), "body_address": body_span[0],
    }


def _ctypes_profile(C):
    require(sys.byteorder == "little", "This transport requires little-endian LP64")
    require(C.sizeof(C.c_ulong) == 8 and C.alignment(C.c_ulong) == 8,
            "Original unsigned long ABI differs")
    require(C.sizeof(C.c_int) == 4 and C.sizeof(C.c_uint) == 4,
            "Original signed/unsigned int ABI differs")
    require(C.sizeof(C.c_void_p) == 8 and C.sizeof(C.c_size_t) == 8,
            "Pointer/size_t transport is not LP64")


def mask_type(capacity):
    """Return a stable genuine ctypes.Structure type with c_ulong[1] or [2]."""
    extent = _extent(capacity)
    import ctypes as C
    _ctypes_profile(C)
    if not _MASK_TYPES:
        class Mask64(C.Structure):
            _fields_ = [("bits", C.c_ulong * 1)]

        class Mask65(C.Structure):
            _fields_ = [("bits", C.c_ulong * 2)]

        _MASK_TYPES.update({64: Mask64, 65: Mask65})
    structure = _MASK_TYPES[capacity]
    require(issubclass(structure, C.Structure)
            and C.sizeof(structure) == extent and C.alignment(structure) == 8
            and structure.bits.offset == 0, "C mask type has the wrong layout")
    require(len(structure._fields_) == 1 and structure._fields_[0][0] == "bits"
            and structure._fields_[0][1]._type_ is C.c_ulong
            and structure._fields_[0][1]._length_ == extent // 8,
            "C mask must contain the original unsigned-long array only")
    return structure


def _arena_type(capacity, prefix_bytes):
    import ctypes as C
    original = mask_type(capacity)
    key = (capacity, prefix_bytes)
    if key not in _ARENA_TYPES:
        class Arena(C.Structure):
            _fields_ = [
                ("prefix", C.c_ubyte * prefix_bytes),
                ("mask", original),
                ("suffix", C.c_ubyte * GUARD_BYTES),
            ]
        _ARENA_TYPES[key] = Arena
    arena = _ARENA_TYPES[key]
    require(arena.mask.offset == prefix_bytes
            and arena.suffix.offset == prefix_bytes + C.sizeof(original)
            and C.alignment(arena) == 8
            and C.sizeof(arena) == prefix_bytes + C.sizeof(original) + GUARD_BYTES,
            "C enclosing owner contains unexpected padding")
    return arena


class Owner:
    """One independent owned HIA backing or genuine original C mask object."""

    def __init__(self, case, index, side="hia", protected=False):
        context = _context(case, index, side, protected)
        self.case = {
            "capacity": context["capacity"], "mask_hex": context["mask"].hex(),
            "suffix_hex": context["suffix"].hex(),
            "captured_length": context["captured"],
        }
        self.index = index
        self.side = side
        self.protected = protected
        self.context = context
        self.raw = context["payload"]
        self.length = len(self.raw)
        self.declared_length = context["declared"]
        self.guard = None
        self.storage = None
        self.mask = None
        self._guard_initialized = False
        self._closed = False
        self._address = 0
        import ctypes as C
        self._c = C
        _ctypes_profile(C)
        try:
            if protected:
                import mmap
                require(mmap.PAGESIZE == PAGE_BYTES,
                        "The guarded transport requires 4096-byte base pages")
                sys.path.insert(0, str(ROOT / "tests"))
                from hia_link_views_support import GuardedView
                # Retain even a partially initialized owned mapping so an
                # initialization failure can close it without another launch.
                self.guard = GuardedView.__new__(GuardedView)
                GuardedView.__init__(
                    self.guard, self.raw, readonly=True,
                    salt=context["prefix_salt"], guard_end=True,
                )
                self._guard_initialized = True
                self.base = self.guard.accessible_base
                self.offset = self.guard.offset
                self.size = self.guard.accessible_size
                self._allocation_base = self.guard.base
                self._allocation_bytes = len(self.guard.mapping)
                self._address = self.guard.address
                require(self.guard.readonly is True and self.guard.guard_end is True
                        and self.guard.prefix == PAGE_BYTES,
                        "Original GuardedView protection differs")
                if side == "c":
                    require(self._address % 8 == 0,
                            "Protected original C mask is not aligned")
                    self.mask = mask_type(context["capacity"]).from_address(self._address)
            elif side == "c":
                prefix_bytes = _ordinary_offset(0, index, "c")
                original = mask_type(context["capacity"])
                arena = _arena_type(context["capacity"], prefix_bytes)
                initial = (
                    bytes([context["prefix_salt"]]) * prefix_bytes + self.raw
                    + bytes([context["suffix_salt"]]) * GUARD_BYTES
                )
                self.storage = arena.from_buffer_copy(initial)
                self.mask = self.storage.mask
                require(type(self.mask) is original, "Owner lost the genuine C mask type")
                self.base = C.addressof(self.storage)
                self.offset = arena.mask.offset
                self.size = C.sizeof(self.storage)
                self._allocation_base = self.base
                self._allocation_bytes = self.size
                self._address = C.addressof(self.mask)
                require(self.base % 8 == 0 and self._address % 8 == 0,
                        "Original C enclosing owner is not aligned")
            else:
                self.size = GUARD_BYTES + 7 + self.length + GUARD_BYTES
                self.storage = (C.c_ubyte * self.size)()
                self.base = C.addressof(self.storage)
                self.offset = _ordinary_offset(self.base, index, "hia")
                tail = self.size - self.offset - self.length
                initial = (
                    bytes([context["prefix_salt"]]) * self.offset + self.raw
                    + bytes([context["suffix_salt"]]) * tail
                )
                require(len(initial) == self.size, "HIA complete owner size differs")
                self.storage[:] = initial
                self._allocation_base = self.base
                self._allocation_bytes = self.size
                self._address = self.base + self.offset
                require(self._address % 8 == index % 8,
                        "HIA actual address residue differs")
            self.initial = self.complete()
            verify_snapshot(self.snapshot(), self.case, index, side, protected)
        except BaseException as failure:
            try:
                self.close()
            except BaseException as cleanup:
                raise RuntimeError("Owner construction and owned cleanup both failed: "
                                   + repr(cleanup)) from failure
            raise

    def _open(self):
        require(not self._closed, "Owner is closed")

    @property
    def address(self):
        self._open()
        return self._address

    def complete(self):
        """Read all accessible owner bytes, including every prefix/suffix byte."""
        self._open()
        if self.guard is not None:
            return self.guard.mapping[
                self.guard.prefix:self.guard.prefix + self.guard.accessible_size
            ]
        require(self.storage is not None, "Owner storage is unavailable")
        return bytes(self.storage)

    def body(self):
        whole = self.complete()
        return whole[self.offset:self.offset + self.length]

    def _structure_snapshot(self):
        if self.side != "c":
            return None
        C = self._c
        original = mask_type(self.context["capacity"])
        require(type(self.mask) is original, "C instance type changed")
        return {
            "type": original.__name__, "address": C.addressof(self.mask),
            "bytes": C.sizeof(self.mask), "alignment": C.alignment(original),
            "bits_offset": original.bits.offset, "word_bytes": C.sizeof(C.c_ulong),
            "word_count": original._fields_[0][1]._length_,
            "placement": "guarded-owner" if self.protected else "embedded-owner",
        }

    def snapshot(self):
        """Capture actual bytes; a damaged after-image is returned for retention."""
        self._open()
        C = self._c
        if self.guard is not None:
            allocation_base = self.guard.base
            allocation_bytes = len(self.guard.mapping)
            accessible_base = self.guard.accessible_base
            accessible_bytes = self.guard.accessible_size
            offset = self.guard.offset
            body_address = self.guard.address
            readonly_mapping = self.guard.readonly
            leading = allocation_base
            trailing = accessible_base + accessible_bytes
        else:
            allocation_base = C.addressof(self.storage)
            allocation_bytes = C.sizeof(self.storage)
            accessible_base = allocation_base
            accessible_bytes = allocation_bytes
            offset = self.offset
            body_address = (C.addressof(self.mask) if self.side == "c"
                            else accessible_base + offset)
            readonly_mapping = False
            leading = None
            trailing = None
        body_bytes = self.length
        tail = accessible_bytes - offset - body_bytes
        context = self.context
        return {
            "schema": SCHEMA, "allocation_index": self.index, "side": self.side,
            "capacity": context["capacity"], "protected": self.protected,
            "readonly": True, "readonly_mapping": readonly_mapping,
            "allocation_base": allocation_base, "allocation_bytes": allocation_bytes,
            "accessible_base": accessible_base, "accessible_bytes": accessible_bytes,
            "body_address": body_address, "body_offset": offset, "body_bytes": body_bytes,
            "mask_bytes": context["extent"], "input_suffix_bytes": len(context["suffix"]),
            "retained_suffix_bytes": len(context["suffix"]) if self.side == "hia" else 0,
            "source_captured_length": context["captured"],
            "declared_length": self.declared_length,
            "declared_span_in_body": self.declared_length <= body_bytes,
            "address_mod8": body_address % 8, "page_bytes": PAGE_BYTES if self.protected else 0,
            "leading_guard_address": leading,
            "leading_guard_bytes": PAGE_BYTES if self.protected else 0,
            "trailing_guard_address": trailing,
            "trailing_guard_bytes": PAGE_BYTES if self.protected else 0,
            "prefix_canary_byte": context["prefix_salt"], "prefix_canary_bytes": offset,
            "suffix_canary_byte": context["suffix_salt"], "suffix_canary_bytes": tail,
            "c_struct": self._structure_snapshot(), "complete_hex": self.complete().hex(),
        }

    def close(self):
        """Release only this owner; preserve cleanup failures for the driver."""
        if self._closed:
            return
        self.mask = None
        errors = []
        if self.guard is not None:
            mapping = getattr(self.guard, "mapping", None)
            if self._guard_initialized:
                try:
                    self.guard.close()
                except BaseException as exc:
                    errors.append(exc)
            if mapping is not None and not mapping.closed:
                try:
                    # Unmapping is safe even if an earlier mprotect failed.
                    mapping.close()
                except BaseException as exc:
                    errors.append(exc)
            self._closed = mapping is None or mapping.closed
        else:
            self.storage = None
            self._closed = True
        if errors:
            raise RuntimeError("Owned mapping cleanup failed: "
                               + "; ".join(repr(exc) for exc in errors)) from errors[0]


def source_paths():
    return [Path(__file__).resolve(), ROOT / "tests/hia_link_views_support.py"]
