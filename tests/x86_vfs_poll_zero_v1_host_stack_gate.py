#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One-shot observed host-stack gate for the frozen six-word poll0 router.

GNU/Linux x86-64 LP64 and fixed desktop libc/header identities only.
No target, libc, /proc, file or mapping operation occurs at import.
The original HIA objects, signatures, allocations and case planners are unchanged.
The final tail jump presents exactly the gate's observed RSP to the actual target.
A gate return alone is not a target return: machine marker, six arguments,
stack/TID observations and a normal CFUNCTYPE return must all agree.
The verbatim system headers retain their LGPL-2.1-or-later notices.
The proof scope is the ordinary synchronous, exclusively owned invocation.
No signal/nested-entry, concurrent mapping mutation, new thread or stack switch
is admitted by this helper. The kernel's 262144-byte stack is not a host stack.
"""
from __future__ import annotations
import ctypes as C
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import struct

SCHEMA = "heptakernel.poll-zero-host-stack-gate.v1"
U64 = (1 << 64) - 1
USER_END = 1 << 63
PAGE = 4096
TRACE_BYTES = 96
TRACE_PREFIX = bytes([0x4B]) * 64
TRACE_SUFFIX = bytes([0xD3]) * 64
TRACE_OWNER_BYTES = 224
FAILURE_VALUE = 0xE11FFF00BAD00001
REQUIRED_BYTES = (89824, 90640)
ENTERED, ADMITTED, BAD_TID, BAD_ALIGNMENT, BAD_RANGE, BAD_MARGIN, REUSED = range(1, 8)
SEAL_BITS = 15
LIBC_PATH = "/usr/lib/x86_64-linux-gnu/libc.so.6"
LIBC_BYTES = 2125328
LIBC_SHA256 = "18840a43bdeaf17ca5ff5d8f05c1faf72eba59697d0f272594fd35aa6d3a8e8a"
GATE_MEMFD = "heptakernel-poll0-host-stack-gate"
TARGET_MEMFD = "/memfd:heptakernel-poll0-dispatch"
LINUX_SOURCE = {
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "syscall_table": {"path": "arch/x86/entry/syscalls/syscall_64.tbl",
        "git_blob": "d5b6045b0090cce8f4fe91d113b53d6b814fde45",
        "exact_record": "186\tcommon\tgettid\t\t\tsys_gettid"},
    "entry_source": {"path": "arch/x86/entry/entry_64.S",
        "git_blob": "253f0a585927fe8b18519dd560eb4e702f8c893d",
        "relevant_lines": [48, 85]},
    "abi_reference": "https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/master/x86-64-ABI/low-level-sys-info.tex",
    "pthread_reference": "https://man7.org/linux/man-pages/man3/pthread_getattr_np.3.html",
}
HOST_HEADERS = {
  "/usr/include/x86_64-linux-gnu/bits/pthreadtypes.h": {
    "bytes": 3072,
    "sha256": "c47d28c26504ebda1e15d82b9ae74d288c9d68e757c7f37456dc39b131131035",
    "text": "/* Declaration of common pthread types for all architectures.\n   Copyright (C) 2017-2024 Free Software Foundation, Inc.\n   This file is part of the GNU C Library.\n\n   The GNU C Library is free software; you can redistribute it and/or\n   modify it under the terms of the GNU Lesser General Public\n   License as published by the Free Software Foundation; either\n   version 2.1 of the License, or (at your option) any later version.\n\n   The GNU C Library is distributed in the hope that it will be useful,\n   but WITHOUT ANY WARRANTY; without even the implied warranty of\n   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU\n   Lesser General Public License for more details.\n\n   You should have received a copy of the GNU Lesser General Public\n   License along with the GNU C Library; if not, see\n   <https://www.gnu.org/licenses/>.  */\n\n#ifndef _BITS_PTHREADTYPES_COMMON_H\n# define _BITS_PTHREADTYPES_COMMON_H\t1\n\n/* For internal mutex and condition variable definitions.  */\n#include <bits/thread-shared-types.h>\n\n/* Thread identifiers.  The structure of the attribute type is not\n   exposed on purpose.  */\ntypedef unsigned long int pthread_t;\n\n\n/* Data structures for mutex handling.  The structure of the attribute\n   type is not exposed on purpose.  */\ntypedef union\n{\n  char __size[__SIZEOF_PTHREAD_MUTEXATTR_T];\n  int __align;\n} pthread_mutexattr_t;\n\n\n/* Data structure for condition variable handling.  The structure of\n   the attribute type is not exposed on purpose.  */\ntypedef union\n{\n  char __size[__SIZEOF_PTHREAD_CONDATTR_T];\n  int __align;\n} pthread_condattr_t;\n\n\n/* Keys for thread-specific data */\ntypedef unsigned int pthread_key_t;\n\n\n/* Once-only execution */\ntypedef int __ONCE_ALIGNMENT pthread_once_t;\n\n\nunion pthread_attr_t\n{\n  char __size[__SIZEOF_PTHREAD_ATTR_T];\n  long int __align;\n};\n#ifndef __have_pthread_attr_t\ntypedef union pthread_attr_t pthread_attr_t;\n# define __have_pthread_attr_t 1\n#endif\n\n\ntypedef union\n{\n  struct __pthread_mutex_s __data;\n  char __size[__SIZEOF_PTHREAD_MUTEX_T];\n  long int __align;\n} pthread_mutex_t;\n\n\ntypedef union\n{\n  struct __pthread_cond_s __data;\n  char __size[__SIZEOF_PTHREAD_COND_T];\n  __extension__ long long int __align;\n} pthread_cond_t;\n\n\n#if defined __USE_UNIX98 || defined __USE_XOPEN2K\n/* Data structure for reader-writer lock variable handling.  The\n   structure of the attribute type is deliberately not exposed.  */\ntypedef union\n{\n  struct __pthread_rwlock_arch_t __data;\n  char __size[__SIZEOF_PTHREAD_RWLOCK_T];\n  long int __align;\n} pthread_rwlock_t;\n\ntypedef union\n{\n  char __size[__SIZEOF_PTHREAD_RWLOCKATTR_T];\n  long int __align;\n} pthread_rwlockattr_t;\n#endif\n\n\n#ifdef __USE_XOPEN2K\n/* POSIX spinlock data type.  */\ntypedef volatile int pthread_spinlock_t;\n\n\n/* POSIX barriers data type.  The structure of the type is\n   deliberately not exposed.  */\ntypedef union\n{\n  char __size[__SIZEOF_PTHREAD_BARRIER_T];\n  long int __align;\n} pthread_barrier_t;\n\ntypedef union\n{\n  char __size[__SIZEOF_PTHREAD_BARRIERATTR_T];\n  int __align;\n} pthread_barrierattr_t;\n#endif\n\n#endif\n"
  },
  "/usr/include/x86_64-linux-gnu/bits/pthreadtypes-arch.h": {
    "bytes": 1838,
    "sha256": "adf5a36ccf71cf7252c97627b133285f53d3d66b499838bb717845dcd8d93571",
    "text": "/* Copyright (C) 2002-2024 Free Software Foundation, Inc.\n   This file is part of the GNU C Library.\n\n   The GNU C Library is free software; you can redistribute it and/or\n   modify it under the terms of the GNU Lesser General Public\n   License as published by the Free Software Foundation; either\n   version 2.1 of the License, or (at your option) any later version.\n\n   The GNU C Library is distributed in the hope that it will be useful,\n   but WITHOUT ANY WARRANTY; without even the implied warranty of\n   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU\n   Lesser General Public License for more details.\n\n   You should have received a copy of the GNU Lesser General Public\n   License along with the GNU C Library; if not, see\n   <https://www.gnu.org/licenses/>.  */\n\n#ifndef _BITS_PTHREADTYPES_ARCH_H\n#define _BITS_PTHREADTYPES_ARCH_H\t1\n\n#include <bits/wordsize.h>\n\n#ifdef __x86_64__\n# if __WORDSIZE == 64\n#  define __SIZEOF_PTHREAD_MUTEX_T 40\n#  define __SIZEOF_PTHREAD_ATTR_T 56\n#  define __SIZEOF_PTHREAD_RWLOCK_T 56\n#  define __SIZEOF_PTHREAD_BARRIER_T 32\n# else\n#  define __SIZEOF_PTHREAD_MUTEX_T 32\n#  define __SIZEOF_PTHREAD_ATTR_T 32\n#  define __SIZEOF_PTHREAD_RWLOCK_T 44\n#  define __SIZEOF_PTHREAD_BARRIER_T 20\n# endif\n#else\n# define __SIZEOF_PTHREAD_MUTEX_T 24\n# define __SIZEOF_PTHREAD_ATTR_T 36\n# define __SIZEOF_PTHREAD_RWLOCK_T 32\n# define __SIZEOF_PTHREAD_BARRIER_T 20\n#endif\n#define __SIZEOF_PTHREAD_MUTEXATTR_T 4\n#define __SIZEOF_PTHREAD_COND_T 48\n#define __SIZEOF_PTHREAD_CONDATTR_T 4\n#define __SIZEOF_PTHREAD_RWLOCKATTR_T 8\n#define __SIZEOF_PTHREAD_BARRIERATTR_T 4\n\n#define __LOCK_ALIGNMENT\n#define __ONCE_ALIGNMENT\n\n#ifndef __x86_64__\n/* Extra attributes for the cleanup functions.  */\n# define __cleanup_fct_attribute __attribute__ ((__regparm__ (1)))\n#endif\n\n#endif\t/* bits/pthreadtypes.h */\n"
  },
  "/usr/include/x86_64-linux-gnu/bits/wordsize.h": {
    "bytes": 442,
    "sha256": "716d8459074e2a082d65a28192b32eddbfd7587348372395b1c283a723ae4c18",
    "text": "/* Determine the wordsize from the preprocessor defines.  */\n\n#if defined __x86_64__ && !defined __ILP32__\n# define __WORDSIZE\t64\n#else\n# define __WORDSIZE\t32\n#define __WORDSIZE32_SIZE_ULONG\t\t0\n#define __WORDSIZE32_PTRDIFF_LONG\t0\n#endif\n\n#ifdef __x86_64__\n# define __WORDSIZE_TIME64_COMPAT32\t1\n/* Both x86-64 and x32 use the 64-bit system call interface.  */\n# define __SYSCALL_WORDSIZE\t\t64\n#else\n# define __WORDSIZE_TIME64_COMPAT32\t0\n#endif\n"
  }
}

TRACE_NAMES = ("initial_rsp", "entry_rsp", "actual_tid", "available_bytes",
               "target_address", "decision", "rdi", "rsi", "rdx", "rcx", "r8", "r9")
LIBC_FUNCTIONS = ("pthread_self", "pthread_getattr_np", "pthread_attr_getstack",
                  "pthread_attr_getguardsize", "pthread_attr_destroy", "gettid",
                  "mmap", "munmap")
MAP_RE = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) "
                    r"([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) ([0-9]+)(?: +(.*))?$")

def require(value, message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def json_types(value, path=()):
    """Reject float values and boolean aliases in all non-flag fields."""
    kind = type(value)
    if kind is bool:
        require(bool(path) and path[-1] in {
            "gate_attempted", "gate_returned", "target_entered", "target_returned",
            "cleanup_complete", "writable_executable_mapping_ever_requested",
            "attempted", "returned", "cancelled"},
            "boolean in a non-flag field: " + repr(path))
    elif kind in (str, int) or value is None:
        return
    elif kind is list:
        for index, item in enumerate(value):
            json_types(item, path + (index,))
    elif kind is dict:
        require(all(type(key) is str for key in value), "non-string JSON key")
        for key, item in value.items():
            json_types(item, path + (key,))
    else:
        raise ValueError("non-exact JSON type at " + repr(path))

def keys(value, expected, name):
    require(type(value) is dict and set(value) == set(expected), name + " key inventory changed")

def uint(value, name, *, upper=U64):
    require(type(value) is int and 0 <= value <= upper, name + " must be an exact unsigned integer")
    return value

def address(value, name):
    uint(value, name, upper=USER_END - 1)
    require(value > 0, name + " must be nonzero")
    return value

def span(value, name):
    require(type(value) is list and len(value) == 2, name + " must be [low, high]")
    low, high = value
    address(low, name + " low")
    address(high, name + " high")
    require(low < high, name + " must be nonempty")
    return [low, high]

def overlaps(first, second):
    return first[0] < second[1] and second[0] < first[1]

def inputs(target_address, argv, owner_spans, required_bytes):
    address(target_address, "target_address")
    require(type(argv) is list and len(argv) == 6, "exactly six u64 argument words required")
    for index, word in enumerate(argv):
        uint(word, "argument " + str(index))
    require(type(owner_spans) is list and 3 <= len(owner_spans) <= 5,
            "three complete owners and at most two sealed text spans required")
    copied = [span(item, "owner span " + str(i)) for i, item in enumerate(owner_spans)]
    for i, first in enumerate(copied):
        require(all(not overlaps(first, second) for second in copied[i + 1:]),
                "complete owners/text spans overlap")
    require(type(required_bytes) is int and required_bytes in REQUIRED_BYTES,
            "required_bytes must be the fixed original or candidate bound")
    require(not any(low <= target_address < high for low, high in copied[:3]),
            "target address lies in a mutable complete owner")
    return dict(target_address=target_address, argv=list(argv),
                owner_spans=copied, required_bytes=required_bytes)

def parse_maps(text):
    require(type(text) is str and text.endswith("\n"), "complete maps text required")
    result, previous = [], 0
    for line in text.splitlines():
        match = MAP_RE.fullmatch(line)
        require(match is not None, "malformed /proc/self/maps row")
        a, b, permissions, offset, major, minor, inode, path = match.groups()
        low, high = int(a, 16), int(b, 16)
        require(0 < low < high <= U64 and low >= previous, "unordered/overlapping maps")
        previous = high
        result.append(dict(low=low, high=high, permissions=permissions,
            offset=int(offset, 16), major=int(major, 16), minor=int(minor, 16),
            inode=int(inode), path=path or "", raw_line=line))
    require(result, "empty maps text")
    return result

def map_at(rows, pointer):
    matches = [row for row in rows if row["low"] <= pointer < row["high"]]
    require(len(matches) == 1, "pointer lacks one exact mapping")
    return dict(matches[0])

def check_map(row):
    require(type(row) is dict and type(row.get("raw_line")) is str, "mapping row required")
    for key in ("low", "high", "offset", "major", "minor", "inode"):
        uint(row[key], "mapping " + key)
    require(type(row["permissions"]) is str and type(row["path"]) is str,
            "mapping strings required")
    parsed = parse_maps(row["raw_line"] + "\n")
    require(len(parsed) == 1 and parsed[0] == row, "mapping projection differs from raw row")
    return row

def effective_stack(pthread, mapping):
    require(type(pthread) is dict, "pthread observation required")
    for key in ("tid_before", "tid_after", "handle", "low", "bytes", "guard_bytes"):
        uint(pthread[key], "pthread " + key, upper=USER_END - 1)
    require(0 < pthread["tid_before"] == pthread["tid_after"] < 1 << 31,
            "pthread TID changed")
    require(pthread["handle"] > 0 and pthread["low"] > 0 and pthread["bytes"] >= 8,
            "invalid pthread stack")
    high = pthread["low"] + pthread["bytes"]
    require(high < USER_END and pthread["guard_bytes"] < pthread["bytes"],
            "pthread stack arithmetic overflow")
    require(pthread["attribute_bytes"] == 56 and pthread["attribute_alignment"] == 8,
            "pthread_attr_t ABI changed")
    row = check_map(mapping)
    require(row["permissions"] == "rw-p" and row["low"] <= high - 1 < row["high"],
            "pthread top lacks an actual private RW non-X mapping")
    low = max(pthread["low"], row["low"])
    require(0 < low < high and high <= row["high"], "empty actual stack intersection")
    return [low, high]

def trace_words(raw):
    require(type(raw) is bytes and len(raw) == TRACE_BYTES, "complete 96-byte trace required")
    return dict(zip(TRACE_NAMES, struct.unpack("<12Q", raw), strict=True))

def trace_owner(owner_base, after_hex):
    address(owner_base, "trace owner base")
    require(owner_base % 8 == 0 and owner_base + TRACE_OWNER_BYTES < USER_END,
            "unaligned/overflowed trace owner")
    require(type(after_hex) is str, "trace owner hex required")
    raw = bytes.fromhex(after_hex)
    require(raw.hex() == after_hex and len(raw) == TRACE_OWNER_BYTES,
            "noncanonical or incomplete trace owner")
    require(raw[:64] == TRACE_PREFIX and raw[-64:] == TRACE_SUFFIX,
            "machine gate changed a trace canary")
    return trace_words(raw[64:160])

def emit_gate(*, target_address, trace_address, expected_tid, low, high, required_bytes):
    """Fixed instruction template, not a general assembler.

    Only immediate data and near branch displacements vary. Every executable
    instruction is listed below. RSP is never an instruction destination and no
    CALL/PUSH/POP occurs. SYSCALL preserves user RSP; RCX is restored from R10.
    RAX/R10/R11 and flags are caller-clobbered. The six argument registers and
    all SysV callee-saved registers reach JMP unchanged.
    """
    for name, value in (("target", target_address), ("trace", trace_address),
                        ("low", low), ("high", high)):
        address(value, name)
    require(trace_address % 8 == 0 and trace_address + TRACE_BYTES < USER_END,
            "invalid trace extent")
    require(low + 8 < high and type(expected_tid) is int and 0 < expected_tid < 1 << 31,
            "invalid stack/TID constants")
    require(type(required_bytes) is int and 0 < required_bytes < 1 << 31,
            "margin immediate must be positive signed32")
    code, listing, labels, fixups = bytearray(), [], {}, []
    def put(assembly, raw):
        at = len(code)
        code.extend(raw)
        listing.append(dict(offset=at, bytes=len(raw), assembly=assembly))
    def literal(assembly, raw):
        put(assembly, bytes.fromhex(raw))
    def imm64(assembly, prefix, value):
        put(assembly, bytes.fromhex(prefix) + struct.pack("<Q", value))
    def branch(condition, name):
        prefix = {"jne": "0f85", "jb": "0f82", "ja": "0f87", "jmp": "e9"}[condition]
        start = len(code)
        put(condition + " " + name, bytes.fromhex(prefix) + b"\0" * 4)
        fixups.append((start + len(bytes.fromhex(prefix)), name))
    def label(name):
        require(name not in labels, "duplicate fixed label")
        labels[name] = len(code)
    def decision(value):
        put("mov qword [r11+40], " + str(value),
            bytes.fromhex("49c74328") + struct.pack("<I", value))
    literal("endbr64", "f30f1efa")
    imm64("movabs r11, trace_address", "49bb", trace_address)
    literal("cmp qword [r11+40], 0", "49837b2800")
    branch("jne", "fail_reused")
    literal("mov [r11+0], rsp", "49896300")
    decision(ENTERED)
    literal("mov r10, rcx", "4989ca")
    literal("mov eax, 186", "b8ba000000")
    literal("syscall", "0f05")
    literal("mov rcx, r10", "4c89d1")
    imm64("movabs r11, trace_address", "49bb", trace_address)
    literal("mov [r11+16], rax", "49894310")
    literal("mov [r11+48], rdi", "49897b30")
    literal("mov [r11+56], rsi", "49897338")
    literal("mov [r11+64], rdx", "49895340")
    literal("mov [r11+72], rcx", "49894b48")
    literal("mov [r11+80], r8", "4d894350")
    literal("mov [r11+88], r9", "4d894b58")
    imm64("movabs r10, expected_tid", "49ba", expected_tid)
    literal("cmp rax, r10", "4c39d0")
    branch("jne", "fail_tid")
    literal("mov rax, rsp", "4889e0")
    literal("and eax, 15", "83e00f")
    literal("cmp eax, 8", "83f808")
    branch("jne", "fail_alignment")
    imm64("movabs r10, low", "49ba", low)
    literal("cmp rsp, r10", "4c39d4")
    branch("jb", "fail_range")
    imm64("movabs rax, high_minus_eight", "48b8", high - 8)
    literal("cmp rsp, rax", "4839c4")
    branch("ja", "fail_range")
    literal("mov rax, rsp", "4889e0")
    literal("sub rax, r10", "4c29d0")
    literal("mov [r11+24], rax", "49894318")
    put("cmp rax, required_bytes", bytes.fromhex("483d") + struct.pack("<I", required_bytes))
    branch("jb", "fail_margin")
    imm64("movabs r10, target_address", "49ba", target_address)
    literal("mov [r11+32], r10", "4d895320")
    literal("mov [r11+8], rsp", "49896308")
    decision(ADMITTED)
    literal("jmp r10", "41ffe2")
    for name, value in (("fail_tid", BAD_TID), ("fail_alignment", BAD_ALIGNMENT),
                        ("fail_range", BAD_RANGE), ("fail_margin", BAD_MARGIN),
                        ("fail_reused", REUSED)):
        label(name)
        decision(value)
        branch("jmp", "fail_return")
    label("fail_return")
    literal("mov [r11+8], rsp", "49896308")
    imm64("movabs rax, refusal_value", "48b8", FAILURE_VALUE)
    literal("ret", "c3")
    for offset, name in fixups:
        displacement = labels[name] - (offset + 4)
        code[offset:offset + 4] = struct.pack("<i", displacement)
    for row in listing:
        row["bytes_hex"] = bytes(code[row["offset"]:row["offset"] + row["bytes"]]).hex()
    require(len(code) < PAGE, "fixed gate exceeds its single page")
    return bytes(code), listing

class GateError(RuntimeError):
    def __init__(self, message, receipt):
        super().__init__(message)
        self.receipt = receipt

class GateRefusal(GateError):
    def __init__(self, message, receipt):
        require(receipt.get("target_entered") is False, "refusal must prove no target entry")
        super().__init__(message, receipt)

class GateVerificationError(GateError):
    pass

def verify_saved(receipt, *, target_address, argv, owner_spans, required_bytes):
    """Pure receipt verification: no file, /proc, ctypes call or library load.

    Success certifies consistency of this saved machine observation, never a
    new observation. The outer driver must bind its actual immutable journal.
    Refused/unknown observations cannot pass this success verifier.
    """
    expected = inputs(target_address, argv, owner_spans, required_bytes)
    json_types(receipt)
    keys(receipt, ("schema", "status", "target_address", "argv", "owner_spans", "required_bytes",
        "value", "gate_attempted", "gate_returned", "target_entered", "target_returned",
        "cleanup_complete", "trace", "code", "stack", "target_mapping", "host_sources",
        "libc_bindings", "host_platform", "system_calls", "cancelled", "primary_error",
        "cleanup_errors"), "receipt")
    require(receipt["cancelled"] is False and receipt["primary_error"] is None
            and receipt["cleanup_errors"] == [], "successful call contains an error/cancellation")
    require(type(receipt) is dict and receipt["schema"] == SCHEMA
            and receipt["status"] == "ADMITTED_AND_RETURNED", "not a successful gate observation")
    inputs(receipt["target_address"], receipt["argv"], receipt["owner_spans"], receipt["required_bytes"])
    for name, value in expected.items():
        require(receipt[name] == value, "saved gate " + name + " changed")
    require(receipt["host_platform"] == dict(system="Linux", machine="x86_64",
            pointer_bytes=8, long_bytes=8, page_bytes=PAGE), "host platform changed")
    require(receipt["gate_attempted"] is True and receipt["gate_returned"] is True
            and receipt["target_entered"] is True and receipt["target_returned"] is True,
            "entry marker and actual return are separately required")
    uint(receipt["value"], "full target return")
    stack = receipt["stack"]
    keys(stack, ("pthread", "mapping_before", "mapping_after", "effective_span",
                 "attribute_address", "output_addresses"), "stack")
    keys(stack["pthread"], ("tid_before", "tid_after", "handle", "low", "bytes",
         "guard_bytes", "attribute_bytes", "attribute_alignment"), "pthread")
    low, high = effective_stack(stack["pthread"], stack["mapping_before"])
    require(stack["mapping_after"] == stack["mapping_before"]
            and stack["effective_span"] == [low, high], "stack mapping changed")
    trace = receipt["trace"]
    keys(trace, ("owner_base", "owner_bytes", "address", "before_hex", "after_hex", "words"), "trace")
    base = trace["owner_base"]
    require(trace["owner_bytes"] == TRACE_OWNER_BYTES and trace["address"] == base + 64,
            "trace geometry changed")
    require(trace["before_hex"] == (TRACE_PREFIX + bytes(TRACE_BYTES) + TRACE_SUFFIX).hex(),
            "one-shot trace was not completely zero before entry")
    observed = trace_owner(base, trace["after_hex"])
    require(type(trace["words"]) is dict and set(trace["words"]) == set(TRACE_NAMES),
            "trace word inventory changed")
    for key in TRACE_NAMES:
        uint(trace["words"][key], "trace " + key)
    require(trace["words"] == observed, "saved trace projection differs")
    require(observed["decision"] == ADMITTED, "machine entry marker missing")
    require(observed["initial_rsp"] == observed["entry_rsp"], "gate changed RSP")
    rsp = observed["entry_rsp"]
    require(low <= rsp and rsp + 8 <= high and rsp % 16 == 8,
            "actual target-entry RSP is outside the admitted aligned stack")
    require(observed["available_bytes"] == rsp - low
            and observed["available_bytes"] >= required_bytes, "actual mapped headroom too small")
    require(observed["actual_tid"] == stack["pthread"]["tid_before"],
            "machine gettid differs from the pthread snapshot")
    require(observed["target_address"] == target_address, "machine target changed")
    require([observed[key] for key in TRACE_NAMES[6:]] == argv, "machine six argument words changed")
    target = receipt["target_mapping"]
    keys(target, ("before", "after"), "target mapping")
    require(target["before"] == target["after"], "target mapping changed")
    target_row = check_map(target["before"])
    require(target_row["permissions"] == "r-xp" and target_row["path"] in (TARGET_MEMFD, TARGET_MEMFD + " (deleted)")
            and target_row["low"] <= target_address < target_row["high"],
            "target is not in the expected already-sealed RX library")
    code = receipt["code"]
    keys(code, ("span", "gate_bytes", "gate_hex", "listing", "page_sha256", "mapping_protection",
        "mapping_flags", "writable_executable_mapping_ever_requested", "mapping_before",
        "mapping_after", "file", "seals_before", "seals_after", "file_before_sha256",
        "file_after_sha256", "loaded_before_sha256", "loaded_after_sha256"), "code")
    keys(code["file"], ("bytes", "inode", "descriptor", "device"), "code file")
    code_span = span(code["span"], "RX code span")
    require(code_span[0] % PAGE == 0 and code_span[1] - code_span[0] == PAGE,
            "gate must occupy one complete page")
    trace_span = [base, base + TRACE_OWNER_BYTES]
    target_span = [target_row["low"], target_row["high"]]
    require(not overlaps(trace_span, target_span) and not overlaps(code_span, target_span),
            "gate or trace overlaps the actual target mapping")
    require(not overlaps(trace_span, code_span)
            and all(not overlaps(trace_span, other) and not overlaps(code_span, other)
                    for other in owner_spans), "gate/trace aliases a protected owner")
    for label in ("mapping_before", "mapping_after"):
        mapping = check_map(code[label])
        require(mapping["permissions"] == "r-xs"
                and mapping["low"] <= code_span[0] < code_span[1] <= mapping["high"]
                and mapping["path"] in ("/memfd:" + GATE_MEMFD, "/memfd:" + GATE_MEMFD + " (deleted)")
                and mapping["inode"] == code["file"]["inode"]
                and [mapping["major"], mapping["minor"]] == code["file"]["device"],
                "gate mapping is not its sealed nonwritable executable memfd")
    require(code["mapping_before"] == code["mapping_after"], "gate mapping changed")
    require(code["seals_before"] == code["seals_after"] == SEAL_BITS
            and code["file"]["bytes"] == PAGE, "incomplete gate seals/file")
    raw, listing = emit_gate(target_address=target_address, trace_address=base + 64,
        expected_tid=stack["pthread"]["tid_before"], low=low, high=high,
        required_bytes=required_bytes)
    page = raw + bytes([0xCC]) * (PAGE - len(raw))
    require(code["gate_hex"] == raw.hex() and code["listing"] == listing
            and code["gate_bytes"] == len(raw) and code["page_sha256"] == sha(page),
            "saved complete gate bytes/listing differ")
    require(code["loaded_before_sha256"] == code["loaded_after_sha256"] == sha(page)
            and code["file_before_sha256"] == code["file_after_sha256"] == sha(page),
            "loaded or sealed gate page differs")
    require(code["writable_executable_mapping_ever_requested"] is False
            and code["mapping_protection"] == 5 and code["mapping_flags"] == 1,
            "gate did not use an RX-only shared mapping")
    host_sources = receipt["host_sources"]
    expected_sources = {path: (row["bytes"], row["sha256"]) for path, row in HOST_HEADERS.items()}
    expected_sources[LIBC_PATH] = (LIBC_BYTES, LIBC_SHA256)
    require(set(host_sources) == set(expected_sources), "host source inventory changed")
    for path, (size, digest) in expected_sources.items():
        row = host_sources[path]
        for field in ("bytes", "inode", "mode"):
            uint(row[field], "host file " + field)
        require(type(row["device"]) is list and len(row["device"]) == 2, "host device shape")
        for part in row["device"]:
            uint(part, "host device part")
        keys(row, ("path", "bytes", "sha256", "inode", "device", "mode", "version"), "host source")
        require(type(row["version"]) is str and type(row["device"]) is list and len(row["device"]) == 2,
                "host file metadata shape changed")
        require(row["path"] == path and row["bytes"] == size and row["sha256"] == digest,
                "host source/libc identity changed")
    libc_file = host_sources[LIBC_PATH]
    require(set(receipt["libc_bindings"]) == set(LIBC_FUNCTIONS), "libc binding inventory changed")
    for name, binding in receipt["libc_bindings"].items():
        address(binding["address"], "bound libc function")
        keys(binding, ("address", "mapping"), "libc binding")
        mapping = check_map(binding["mapping"])
        require(mapping["permissions"] == "r-xp"
                and mapping["low"] <= binding["address"] < mapping["high"]
                and mapping["inode"] == libc_file["inode"]
                and [mapping["major"], mapping["minor"]] == libc_file["device"],
                "pthread/system helper not bound to the fixed libc")
    calls = receipt["system_calls"]
    keys(calls, ("kind", "helper_returns", "gate_gettid"), "system calls")
    keys(calls["gate_gettid"], ("number", "returned_tid"), "machine gettid")
    require(calls["kind"] == "bound-libc-return-observations-and-machine-gettid",
            "system helper evidence kind changed")
    events = calls["helper_returns"]
    require(type(events) is list, "helper return list required")
    for event in events:
        keys(event, ("name", "arguments", "attempted", "returned", "value"), "helper event")
    require(type(events) is list and [x["name"] for x in events] == [
        "gettid", "pthread_self", "pthread_getattr_np", "pthread_attr_getstack",
        "pthread_attr_getguardsize", "pthread_attr_destroy", "gettid", "mmap", "munmap"],
        "missing or reordered actual helper returns")
    require(all(x["attempted"] is True and x["returned"] is True for x in events),
            "incomplete helper return")
    require(all(type(x["value"]) is int and type(x.get("arguments")) is list for x in events),
            "helper returns/arguments must be exact integers/lists")
    for event in events:
        for value in event["arguments"]:
            uint(value, "system-helper argument")
    attr = stack["attribute_address"]
    outputs = stack["output_addresses"]
    address(attr, "pthread attribute address")
    require(attr % 8 == 0 and type(outputs) is list and len(outputs) == 3,
            "pthread observation storage changed")
    for value in outputs:
        address(value, "pthread output address")
        require(value % 8 == 0, "pthread output alignment changed")
    descriptor = code["file"]["descriptor"]
    uint(descriptor, "memfd descriptor", upper=(1 << 31) - 1)
    require([x["arguments"] for x in events] == [[], [],
        [stack["pthread"]["handle"], attr], [attr, outputs[0], outputs[1]],
        [attr, outputs[2]], [attr], [], [0, PAGE, 5, 1, descriptor, 0],
        [code_span[0], PAGE]], "actual helper argument words changed")
    values = [x["value"] for x in events]
    require(values[:2] == [observed["actual_tid"], stack["pthread"]["handle"]]
            and values[2:6] == [0, 0, 0, 0] and values[6] == observed["actual_tid"]
            and values[7] == code_span[0] and values[8] == 0,
            "helper return observations disagree")
    require(calls["gate_gettid"] == {"number": 186, "returned_tid": observed["actual_tid"]}
            and receipt["cleanup_complete"] is True, "gate syscall or cleanup incomplete")
    return dict(status="SAVED_GATE_OBSERVATION_CONSISTENT", target_entered=True,
                target_returned=True, entry_rsp=rsp, mapped_headroom=rsp - low,
                required_bytes=required_bytes, value=receipt["value"])

def _read_frozen(path, expected_bytes, expected_sha):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == expected_bytes,
                "host file kind/size changed: " + path)
        pieces = []
        while True:
            raw = os.read(fd, 1 << 20)
            if not raw:
                break
            pieces.append(raw)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    key = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    require(key(before) == key(after), "host file changed while read: " + path)
    raw = b"".join(pieces)
    require(len(raw) == expected_bytes and sha(raw) == expected_sha,
            "host file bytes changed: " + path)
    return dict(path=path, bytes=len(raw), sha256=sha(raw), inode=before.st_ino,
        device=[os.major(before.st_dev), os.minor(before.st_dev)],
        mode=stat.S_IMODE(before.st_mode), version=":".join(map(str, key(before))))

def _read_maps():
    return parse_maps(Path("/proc/self/maps").read_text(encoding="utf-8"))

def _call(functions, name, arguments, receipt):
    actual_arguments = [0 if item is None else item if type(item) is int
                        else C.cast(item, C.c_void_p).value for item in arguments]
    event = dict(name=name, arguments=actual_arguments, attempted=True, returned=False, value=None)
    receipt["system_calls"]["helper_returns"].append(event)
    result = functions[name](*arguments)
    event.update(returned=True, value=result)
    return result

def _load_host(receipt):
    actual = os.uname()
    require(actual.sysname == "Linux" and actual.machine == "x86_64",
            "gate requires GNU/Linux x86-64")
    require(os.sysconf("SC_PAGESIZE") == PAGE and C.sizeof(C.c_void_p) == 8
            and C.sizeof(C.c_long) == 8 and C.sizeof(C.c_ulong) == 8,
            "host is not the frozen 4096-page LP64 ABI")
    receipt["host_platform"] = dict(system=actual.sysname, machine=actual.machine,
                                    pointer_bytes=8, long_bytes=8, page_bytes=PAGE)
    for path, row in HOST_HEADERS.items():
        require(len(row["text"].encode()) == row["bytes"] and sha(row["text"].encode()) == row["sha256"],
                "embedded original header changed")
        receipt["host_sources"][path] = _read_frozen(path, row["bytes"], row["sha256"])
    receipt["host_sources"][LIBC_PATH] = _read_frozen(LIBC_PATH, LIBC_BYTES, LIBC_SHA256)
    library = C.CDLL(LIBC_PATH, use_errno=True)
    class PthreadAttr(C.Union):
        _fields_ = [("size", C.c_char * 56), ("align", C.c_long)]
    require(C.sizeof(PthreadAttr) == 56 and C.alignment(PthreadAttr) == 8,
            "real pthread_attr_t representation differs")
    specs = {
        "pthread_self": ([], C.c_ulong),
        "pthread_getattr_np": ([C.c_ulong, C.c_void_p], C.c_int),
        "pthread_attr_getstack": ([C.c_void_p, C.POINTER(C.c_void_p), C.POINTER(C.c_size_t)], C.c_int),
        "pthread_attr_getguardsize": ([C.c_void_p, C.POINTER(C.c_size_t)], C.c_int),
        "pthread_attr_destroy": ([C.c_void_p], C.c_int),
        "gettid": ([], C.c_int),
        "mmap": ([C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long], C.c_void_p),
        "munmap": ([C.c_void_p, C.c_size_t], C.c_int),
    }
    functions, rows = {}, _read_maps()
    libc_file = receipt["host_sources"][LIBC_PATH]
    for name in LIBC_FUNCTIONS:
        function = getattr(library, name)
        function.argtypes, function.restype = specs[name]
        pointer = C.cast(function, C.c_void_p).value
        address(pointer, "libc helper")
        mapping = map_at(rows, pointer)
        require(mapping["permissions"] == "r-xp"
                and mapping["inode"] == libc_file["inode"]
                and [mapping["major"], mapping["minor"]] == libc_file["device"],
                "libc symbol does not belong to the frozen actual libc mapping")
        functions[name] = function
        receipt["libc_bindings"][name] = dict(address=pointer, mapping=mapping)
    return library, functions, PthreadAttr

def _snapshot_thread(functions, Attr, receipt, error_report=None):
    before_tid = _call(functions, "gettid", [], receipt)
    handle = _call(functions, "pthread_self", [], receipt)
    attr = Attr()
    require(_call(functions, "pthread_getattr_np", [handle, C.byref(attr)], receipt) == 0,
            "pthread_getattr_np refused")
    stack_base, stack_size, guard = C.c_void_p(), C.c_size_t(), C.c_size_t()
    primary = None
    try:
        require(_call(functions, "pthread_attr_getstack",
            [C.byref(attr), C.byref(stack_base), C.byref(stack_size)], receipt) == 0,
            "pthread_attr_getstack refused")
        require(_call(functions, "pthread_attr_getguardsize",
            [C.byref(attr), C.byref(guard)], receipt) == 0, "pthread_attr_getguardsize refused")
    except BaseException as error:
        primary = error
    try:
        require(_call(functions, "pthread_attr_destroy", [C.byref(attr)], receipt) == 0,
                "pthread_attr_destroy refused")
    except BaseException as error:
        destination = receipt if error_report is None else error_report
        destination["cleanup_errors"].append(dict(phase="pthread_attr_destroy",
            type=type(error).__name__, message=str(error)))
        destination["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
        if primary is None:
            primary = error
    if primary is not None:
        raise primary
    after_tid = _call(functions, "gettid", [], receipt)
    pthread = dict(tid_before=before_tid, tid_after=after_tid, handle=handle,
        low=stack_base.value, bytes=stack_size.value, guard_bytes=guard.value,
        attribute_bytes=C.sizeof(Attr), attribute_alignment=C.alignment(Attr))
    require(type(pthread["low"]) is int, "pthread stack base is null")
    mapping = map_at(_read_maps(), pthread["low"] + pthread["bytes"] - 1)
    bounds = effective_stack(pthread, mapping)
    return dict(pthread=pthread, mapping_before=mapping, mapping_after=None,
                effective_span=bounds, attribute_address=C.addressof(attr),
                output_addresses=[C.addressof(stack_base), C.addressof(stack_size), C.addressof(guard)])

def _update_trace(receipt, storage):
    owner = bytes(storage)
    receipt["trace"]["after_hex"] = owner.hex()
    receipt["trace"]["words"] = trace_words(owner[64:160])

class _OneShot:
    def __init__(self, function, receipt):
        self.function, self.receipt, self.used = function, receipt, False
    def call(self, argv):
        if self.used:
            refused = dict(self.receipt)
            refused.update(status="REFUSED_REUSE_BEFORE_GATE", value=None,
                gate_attempted=False, gate_returned=False, target_entered=False,
                target_returned=False, trace_origin="prior-attempt-not-a-new-observation")
            raise GateRefusal("one-shot gate cannot be reused", refused)
        self.used = True
        self.receipt.update(gate_attempted=True, target_entered=None, target_returned=None)
        value = self.function(*argv)
        self.receipt["gate_returned"] = True
        return value

def _capture_page(receipt, fd, pointer, page, suffix):
    require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == SEAL_BITS, "gate seals changed")
    file_raw = os.pread(fd, PAGE + 1, 0)
    loaded = C.string_at(pointer, PAGE)
    require(file_raw == page and loaded == page, "complete sealed/loaded gate page changed")
    receipt["code"]["seals_" + suffix] = SEAL_BITS
    receipt["code"]["file_" + suffix + "_sha256"] = sha(file_raw)
    receipt["code"]["loaded_" + suffix + "_sha256"] = sha(loaded)

def invoke(target_address, argv, owner_spans, required_bytes):
    """Execute one new observed gate and at most one unchanged target call.

    The caller must already bind target_address to the actual SealedLibrary
    export and keep that library and all owners alive. The outer driver owns
    compiler/loader/target-attempt auditing. This helper records its own gate and
    bound libc returns, not fabricated zero counts for other operations.
    """
    expected = inputs(target_address, argv, owner_spans, required_bytes)
    receipt = dict(schema=SCHEMA, status="PREPARING", **expected, value=None,
        gate_attempted=False, gate_returned=False, target_entered=False,
        target_returned=False, cleanup_complete=False, cancelled=False,
        primary_error=None, cleanup_errors=[], trace={}, code={}, stack={},
        target_mapping={}, host_sources={}, libc_bindings={}, host_platform={},
        system_calls=dict(kind="bound-libc-return-observations-and-machine-gettid",
                          helper_returns=[], gate_gettid=None))
    initial = TRACE_PREFIX + bytes(TRACE_BYTES) + TRACE_SUFFIX
    storage = (C.c_uint64 * (TRACE_OWNER_BYTES // 8)).from_buffer_copy(initial)
    trace_base = C.addressof(storage)
    address(trace_base, "owned trace allocation")
    require(trace_base % 8 == 0, "owned trace allocation is unaligned")
    trace_span = [trace_base, trace_base + TRACE_OWNER_BYTES]
    receipt["trace"] = dict(owner_base=trace_base, owner_bytes=TRACE_OWNER_BYTES,
        address=trace_base + 64, before_hex=bytes(storage).hex(),
        after_hex=bytes(storage).hex(), words=trace_words(bytes(TRACE_BYTES)))
    if any(overlaps(trace_span, other) for other in owner_spans):
        receipt.update(status="REFUSED_BEFORE_GATE", cleanup_complete=True)
        raise GateRefusal("owned trace aliases an original owner/text", receipt)
    fd, mapping, functions, library = None, None, None, None
    mapping_created = False
    failure = None
    try:
        library, functions, Attr = _load_host(receipt)
        receipt["stack"] = _snapshot_thread(functions, Attr, receipt)
        low, high = receipt["stack"]["effective_span"]
        raw, listing = emit_gate(target_address=target_address, trace_address=trace_base + 64,
            expected_tid=receipt["stack"]["pthread"]["tid_before"], low=low, high=high,
            required_bytes=required_bytes)
        page = raw + bytes([0xCC]) * (PAGE - len(raw))
        require(sum(getattr(fcntl, name) for name in (
            "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")) == SEAL_BITS,
            "host memfd seal ABI changed")
        fd = os.memfd_create(GATE_MEMFD, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        written = 0
        while written < len(page):
            amount = os.write(fd, page[written:])
            require(amount > 0, "short gate memfd write")
            written += amount
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEAL_BITS)
        file_info = os.fstat(fd)
        require(file_info.st_size == PAGE and stat.S_ISREG(file_info.st_mode), "invalid gate memfd")
        # No writable mapping is created at any point. MAP_SHARED=1, PROT_READ|PROT_EXEC=5.
        mapping = _call(functions, "mmap", [None, PAGE, 5, 1, fd, 0], receipt)
        mapping = 0 if mapping is None else mapping
        mapping_created = type(mapping) is int and mapping != U64
        address(mapping, "gate RX mapping")
        require(mapping % PAGE == 0, "gate RX mapping is unaligned")
        gate_span = [mapping, mapping + PAGE]
        require(not overlaps(gate_span, trace_span)
                and all(not overlaps(gate_span, other) for other in owner_spans),
                "gate RX mapping aliases a retained owner/text")
        rows = _read_maps()
        gate_row, target_row = map_at(rows, mapping), map_at(rows, target_address)
        require(gate_row["permissions"] == "r-xs" and gate_row["inode"] == file_info.st_ino
                and [gate_row["major"], gate_row["minor"]] ==
                    [os.major(file_info.st_dev), os.minor(file_info.st_dev)],
                "actual gate mapping differs from its RX sealed file")
        require(target_row["permissions"] == "r-xp"
                and target_row["path"] in (TARGET_MEMFD, TARGET_MEMFD + " (deleted)"), "target lacks its sealed RX mapping")
        require(not overlaps(trace_span, [target_row["low"], target_row["high"]])
                and not overlaps(gate_span, [target_row["low"], target_row["high"]]),
                "gate or trace overlaps the target mapping")
        require(map_at(rows, high - 1) == receipt["stack"]["mapping_before"],
                "stack mapping changed before the gate")
        receipt["target_mapping"] = dict(before=target_row, after=None)
        receipt["code"] = dict(span=gate_span, gate_bytes=len(raw), gate_hex=raw.hex(),
            listing=listing, page_sha256=sha(page), mapping_protection=5, mapping_flags=1,
            writable_executable_mapping_ever_requested=False,
            mapping_before=gate_row, mapping_after=None,
            file=dict(bytes=PAGE, inode=file_info.st_ino, descriptor=fd,
                      device=[os.major(file_info.st_dev), os.minor(file_info.st_dev)]))
        _capture_page(receipt, fd, mapping, page, "before")
        require(bytes(storage) == initial, "one-shot trace changed before entry")
        signature = C.CFUNCTYPE(C.c_uint64, C.c_void_p, C.c_uint64,
                               C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64)
        gate = _OneShot(signature(mapping), receipt)
        result = gate.call(argv)
        uint(result, "complete gate return")
        receipt["value"] = result
        _update_trace(receipt, storage)
        observed = receipt["trace"]["words"]
        _capture_page(receipt, fd, mapping, page, "after")
        after_rows = _read_maps()
        receipt["code"]["mapping_after"] = map_at(after_rows, mapping)
        receipt["target_mapping"]["after"] = map_at(after_rows, target_address)
        receipt["stack"]["mapping_after"] = map_at(after_rows, high - 1)
        require(receipt["code"]["mapping_after"] == gate_row
                and receipt["target_mapping"]["after"] == target_row
                and receipt["stack"]["mapping_after"] == receipt["stack"]["mapping_before"],
                "selected mappings changed across actual gate call")
        trace_owner(trace_base, receipt["trace"]["after_hex"])
        if observed["decision"] == ADMITTED:
            receipt.update(target_entered=True, target_returned=True,
                           status="ADMITTED_AND_RETURNED")
            receipt["system_calls"]["gate_gettid"] = dict(number=186,
                                                         returned_tid=observed["actual_tid"])
        elif (observed["decision"] in (BAD_TID, BAD_ALIGNMENT, BAD_RANGE, BAD_MARGIN, REUSED)
              and result == FAILURE_VALUE and observed["target_address"] == 0):
            receipt.update(target_entered=False, target_returned=False, status="REFUSED")
            if observed["actual_tid"]:
                receipt["system_calls"]["gate_gettid"] = dict(number=186,
                                                             returned_tid=observed["actual_tid"])
            raise GateRefusal("machine gate refused before target tail jump", receipt)
        else:
            receipt.update(target_entered=None, target_returned=None, status="UNKNOWN_GATE_RETURN")
            raise GateVerificationError("normal gate return lacks a valid machine entry/refusal marker",
                                        receipt)
        # Re-read fixed system source/library identities; this does not execute their code.
        for path, old in receipt["host_sources"].items():
            require(_read_frozen(path, old["bytes"], old["sha256"]) == old,
                    "host source/libc changed across gate")
    except BaseException as error:
        failure = error
        receipt["primary_error"] = dict(type=type(error).__name__, message=str(error))
        receipt["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
        if not receipt["gate_attempted"]:
            receipt.update(status="REFUSED_BEFORE_GATE", target_entered=False, target_returned=False)
        elif not isinstance(error, GateRefusal):
            receipt["status"] = "VERIFICATION_FAILED"
    finally:
        def cleanup_failure(phase, error):
            receipt["cleanup_errors"].append(dict(phase=phase, type=type(error).__name__,
                                                  message=str(error)))
            receipt["cancelled"] = receipt["cancelled"] or isinstance(error, (KeyboardInterrupt, SystemExit))
        if mapping_created and functions:
            try:
                require(_call(functions, "munmap", [mapping, PAGE], receipt) == 0,
                        "gate RX unmap refused")
            except BaseException as error:
                cleanup_failure("munmap", error)
        if fd is not None:
            try:
                os.close(fd)
            except BaseException as error:
                cleanup_failure("close", error)
        try:
            _update_trace(receipt, storage)
            observed = trace_owner(trace_base, receipt["trace"]["after_hex"])
            if receipt["gate_attempted"] and observed["decision"] == ADMITTED:
                if (observed["target_address"] == target_address and
                        [observed[key] for key in TRACE_NAMES[6:]] == argv and
                        observed["initial_rsp"] == observed["entry_rsp"] and
                        observed["entry_rsp"] % 16 == 8):
                    receipt["target_entered"] = True
                    receipt["target_returned"] = (True if receipt["gate_returned"] is True
                        and type(receipt["value"]) is int else None)
        except BaseException as error:
            cleanup_failure("trace_capture", error)
        receipt["cleanup_complete"] = not receipt["cleanup_errors"]
        if receipt["cleanup_errors"] and failure is None:
            receipt["status"] = "CLEANUP_FAILED"
            failure = GateVerificationError("one or more cleanup operations failed", receipt)
    if failure is not None:
        if isinstance(failure, GateError):
            failure.receipt = receipt
            raise failure
        if receipt["target_entered"] is False:
            raise GateRefusal(str(failure), receipt) from failure
        raise GateVerificationError(str(failure), receipt) from failure
    try:
        verify_saved(receipt, **expected)
    except BaseException as error:
        receipt["status"] = "VERIFICATION_FAILED"
        receipt["primary_error"] = dict(type=type(error).__name__, message=str(error))
        receipt["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
        raise GateVerificationError(str(error), receipt) from error
    return receipt

PREFLIGHT_SCHEMA = "heptakernel.poll-zero-host-stack-preflight.v1"
PROBE_WORDS = [0, 1, 0x100000001, 0xFEDCBA9876543210, 0x8000000000000000, U64]

def _negative_page(context, constants, resources):
    """Separate negative-only preparation; never accepts a real HIA target."""
    require(constants["target_address"] == 1, "negative-only poison target must be 1")
    initial = TRACE_PREFIX + bytes(TRACE_BYTES) + TRACE_SUFFIX
    storage = (C.c_uint64 * (TRACE_OWNER_BYTES // 8)).from_buffer_copy(initial)
    base = C.addressof(storage)
    address(base, "negative trace owner")
    require(base % 8 == 0, "negative trace alignment")
    spec = dict(constants, trace_address=base + 64)
    raw, listing = emit_gate(**spec)
    padded = raw + bytes([0xCC]) * (PAGE - len(raw))
    resource = dict(fd=None, pointer=None, mapped=False, storage=storage, page=padded,
                    spec=spec, library=context["library"], functions=context["functions"])
    resources.append(resource)
    fd = os.memfd_create(GATE_MEMFD, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    resource["fd"] = fd
    written = 0
    while written < PAGE:
        amount = os.write(fd, padded[written:])
        require(amount > 0, "negative gate short write")
        written += amount
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEAL_BITS)
    st = os.fstat(fd)
    pointer = _call(context["functions"], "mmap", [None, PAGE, 5, 1, fd, 0], context["record"])
    pointer = 0 if pointer is None else pointer
    resource.update(pointer=pointer, mapped=type(pointer) is int and pointer != U64)
    address(pointer, "negative gate mapping")
    require(pointer % PAGE == 0 and st.st_size == PAGE and stat.S_ISREG(st.st_mode),
            "negative gate page shape")
    spans = [[base, base + TRACE_OWNER_BYTES], [pointer, pointer + PAGE]]
    for old in resources[:-1]:
        if "row" in old:
            old_base = old["row"]["trace"]["owner_base"]
            spans.extend([[old_base, old_base + TRACE_OWNER_BYTES], old["row"]["code"]["span"]])
    require(all(not overlaps(first, second) for index, first in enumerate(spans)
                for second in spans[index + 1:]), "negative code/trace allocations overlap")
    mapping = map_at(_read_maps(), pointer)
    require(mapping["permissions"] == "r-xs" and mapping["inode"] == st.st_ino
            and [mapping["major"], mapping["minor"]] == [os.major(st.st_dev), os.minor(st.st_dev)],
            "negative gate has no exact sealed RX mapping")
    row = dict(constants=spec, trace=dict(owner_base=base, owner_bytes=TRACE_OWNER_BYTES,
        address=base + 64, before_hex=initial.hex(), after_hex=initial.hex(),
        words=trace_words(bytes(TRACE_BYTES))),
        code=dict(span=[pointer, pointer + PAGE], gate_bytes=len(raw), gate_hex=raw.hex(),
            listing=listing, page_sha256=sha(padded), mapping_protection=5, mapping_flags=1,
            writable_executable_mapping_ever_requested=False,
            mapping_before=mapping, mapping_after=None,
            file=dict(bytes=PAGE, inode=st.st_ino, descriptor=fd,
                      device=[os.major(st.st_dev), os.minor(st.st_dev)])))
    resource["row"] = row
    _capture_page(row, fd, pointer, padded, "before")
    signature = C.CFUNCTYPE(C.c_uint64, C.c_void_p, C.c_uint64,
                           C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64)
    resource["function"] = signature(pointer)
    return resource

def _negative_call(resource, label, report, expected_decision):
    """One actual gate call; the retained-A repeat intentionally reaches machine REUSED."""
    import copy
    row = copy.deepcopy(resource["row"])
    row.update(label=label, argv=list(PROBE_WORDS), value=None, gate_attempted=False,
               gate_returned=False, target_entered=None, target_returned=None,
               expected_decision=expected_decision, syscall_observation="this-entry")
    row["trace"]["before_hex"] = bytes(resource["storage"]).hex()
    report["rows"].append(row)
    if expected_decision == REUSED:
        row["syscall_observation"] = "retained-from-A-no-new-gettid"
    row["gate_attempted"] = True
    failure = None
    try:
        value = resource["function"](*PROBE_WORDS)
        row["gate_returned"] = True
        row["value"] = value
    except BaseException as error:
        failure = error
    try:
        # Keep partial trace on cancellation, without replacing the primary error.
        _update_trace(row, resource["storage"])
    except BaseException as error:
        report["cleanup_errors"].append(dict(phase="negative_trace_capture",
            type=type(error).__name__, message=str(error)))
        report["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
        if failure is None:
            failure = error
    if failure is not None:
        raise failure
    _capture_page(row, resource["fd"], resource["pointer"], resource["page"], "after")
    row["code"]["mapping_after"] = map_at(_read_maps(), resource["pointer"])
    observed = trace_owner(row["trace"]["owner_base"], row["trace"]["after_hex"])
    require(type(value) is int and value == FAILURE_VALUE
            and observed["decision"] == expected_decision and observed["target_address"] == 0,
            "negative gate returned admitted, unknown or unexpected decision")
    require(row["code"]["mapping_before"] == row["code"]["mapping_after"], "negative code map changed")
    row.update(target_entered=False, target_returned=False)
    return row

def _run_preflight():
    """Run only the four reviewed refusal gates; no success probe or HIA pointer."""
    report = dict(schema=PREFLIGHT_SCHEMA, status="PREPARING", rows=[],
        context=dict(host_sources={}, libc_bindings={}, host_platform={},
            system_calls=dict(kind="bound-libc-return-observations-and-machine-gettid",
                              helper_returns=[], gate_gettid=None)),
        actual_stack=None, poison_address=1, poison_maps_before=None, poison_maps_after=None,
        source_inputs={}, cancelled=False, primary_error=None, cleanup_errors=[],
        counts=None, cleanup_complete=False)
    context = dict(record=report["context"], library=None, functions=None)
    resources, failure = [], None
    try:
        helper = Path(__file__).resolve()
        raw_source = helper.read_bytes()
        report["source_inputs"] = {str(helper): dict(path=str(helper), bytes=len(raw_source),
                                                    sha256=sha(raw_source))}
        library, functions, Attr = _load_host(report["context"])
        context.update(library=library, functions=functions)
        report["actual_stack"] = _snapshot_thread(functions, Attr, report["context"], report)
        low, high = report["actual_stack"]["effective_span"]
        tid = report["actual_stack"]["pthread"]["tid_before"]
        require(tid + 1 < 1 << 31 and high - low + 1 < 1 << 31,
                "negative-only constants exceed signed32 margin or positive TID")
        before = _read_maps()
        require(not any(row["low"] <= 1 < row["high"] for row in before), "poison target is mapped")
        report["poison_maps_before"] = dict(first_mapping=before[0], address=1,
                                            check="no-mapping-contains-poison")
        common = dict(target_address=1, expected_tid=tid, low=low, high=high, required_bytes=90640)
        a = _negative_page(context, dict(common, expected_tid=tid + 1), resources)
        _negative_call(a, "A-wrong-tid", report, BAD_TID)
        b = _negative_page(context, dict(common, low=1, high=10), resources)
        _negative_call(b, "B-impossible-aligned-span", report, BAD_RANGE)
        c = _negative_page(context, dict(common, required_bytes=high - low + 1), resources)
        _negative_call(c, "C-insufficient-margin", report, BAD_MARGIN)
        _negative_call(a, "D-retained-machine-reuse", report, REUSED)
        after = _read_maps()
        require(not any(row["low"] <= 1 < row["high"] for row in after), "poison became mapped")
        report["poison_maps_after"] = dict(first_mapping=after[0], address=1,
                                           check="no-mapping-contains-poison")
        report["actual_stack"]["mapping_after"] = map_at(after, high - 1)
        for resource in resources:
            before_trace = resource["row"]["trace"]
            trace_owner(before_trace["owner_base"], bytes(resource["storage"]).hex())
        for path, old in report["context"]["host_sources"].items():
            require(_read_frozen(path, old["bytes"], old["sha256"]) == old,
                    "preflight system input changed")
        require(helper.read_bytes() == raw_source, "preflight helper source changed")
    except BaseException as error:
        failure = error
        report["primary_error"] = dict(type=type(error).__name__, message=str(error))
        report["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
    finally:
        for resource in resources:
            if resource["mapped"] and context["functions"]:
                try:
                    require(_call(context["functions"], "munmap", [resource["pointer"], PAGE],
                                  report["context"]) == 0, "negative gate unmap failed")
                except BaseException as error:
                    report["cleanup_errors"].append(dict(phase="munmap", type=type(error).__name__,
                                                         message=str(error)))
                    report["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
            if resource["fd"] is not None:
                try:
                    os.close(resource["fd"])
                except BaseException as error:
                    report["cleanup_errors"].append(dict(phase="close", type=type(error).__name__,
                                                         message=str(error)))
                    report["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
        report["cleanup_complete"] = not report["cleanup_errors"]
    if failure is not None or report["cleanup_errors"]:
        report["status"] = "HOST_GATE_PREFLIGHT_FAIL"
        raise GateVerificationError("host refusal preflight did not complete", report) from failure
    try:
        report["status"] = "HOST_GATE_PREFLIGHT_PASS"
        report["counts"] = _preflight_counts(report["rows"])
        verify_preflight_saved(report)
    except BaseException as error:
        report["status"] = "HOST_GATE_PREFLIGHT_FAIL"
        report["primary_error"] = dict(type=type(error).__name__, message=str(error))
        report["cancelled"] |= isinstance(error, (KeyboardInterrupt, SystemExit))
        raise GateVerificationError("preflight observations failed verification", report) from error
    return report

def _preflight_counts(rows):
    require(type(rows) is list and len(rows) == 4, "four negative observations required")
    require(all(row["gate_attempted"] is True and row["gate_returned"] is True
                and row["target_entered"] is False and row["target_returned"] is False
                for row in rows), "incomplete/unknown preflight cannot assert zero target entries")
    return dict(gate_attempts=sum(row["gate_attempted"] is True for row in rows),
        gate_returns=sum(row["gate_returned"] is True for row in rows),
        machine_gettid_returns=sum(row["syscall_observation"] == "this-entry"
                                  and row["trace"]["words"]["actual_tid"] > 0 for row in rows),
        unique_rx_pages=len({tuple(row["code"]["span"]) for row in rows}),
        hia_entries=sum(row["target_entered"] is True for row in rows),
        hia_returns=sum(row["target_returned"] is True for row in rows))

def _verify_preflight_host(context, stack, rows):
    keys(context, ("host_sources", "libc_bindings", "host_platform", "system_calls"), "preflight host")
    require(context["host_platform"] == dict(system="Linux", machine="x86_64",
        pointer_bytes=8, long_bytes=8, page_bytes=PAGE), "preflight platform changed")
    sources = {path: (row["bytes"], row["sha256"]) for path, row in HOST_HEADERS.items()}
    sources[LIBC_PATH] = (LIBC_BYTES, LIBC_SHA256)
    keys(context["host_sources"], sources, "preflight host source inventory")
    for path, (size, digest) in sources.items():
        item = context["host_sources"][path]
        keys(item, ("path", "bytes", "sha256", "inode", "device", "mode", "version"), "host file")
        for field in ("bytes", "inode", "mode"):
            uint(item[field], "host " + field)
        require(type(item["device"]) is list and len(item["device"]) == 2
                and type(item["version"]) is str, "host metadata shape")
        for value in item["device"]:
            uint(value, "host device")
        require(item["path"] == path and item["bytes"] == size and item["sha256"] == digest,
                "preflight host input changed")
    libc = context["host_sources"][LIBC_PATH]
    keys(context["libc_bindings"], LIBC_FUNCTIONS, "preflight libc symbols")
    for binding in context["libc_bindings"].values():
        keys(binding, ("address", "mapping"), "preflight libc binding")
        address(binding["address"], "preflight bound helper")
        mapping = check_map(binding["mapping"])
        require(mapping["permissions"] == "r-xp"
                and mapping["low"] <= binding["address"] < mapping["high"]
                and mapping["inode"] == libc["inode"]
                and [mapping["major"], mapping["minor"]] == libc["device"],
                "preflight helper is not bound to frozen libc")
    calls = context["system_calls"]
    keys(calls, ("kind", "helper_returns", "gate_gettid"), "preflight helper observations")
    require(calls["kind"] == "bound-libc-return-observations-and-machine-gettid"
            and calls["gate_gettid"] is None, "negative machine gettid must be per row")
    events = calls["helper_returns"]
    names = ["gettid", "pthread_self", "pthread_getattr_np", "pthread_attr_getstack",
             "pthread_attr_getguardsize", "pthread_attr_destroy", "gettid",
             "mmap", "mmap", "mmap", "munmap", "munmap", "munmap"]
    require(type(events) is list and len(events) == len(names), "preflight helper count changed")
    for event in events:
        keys(event, ("name", "arguments", "attempted", "returned", "value"), "preflight helper event")
        require(event["attempted"] is True and event["returned"] is True
                and type(event["value"]) is int and type(event["arguments"]) is list,
                "incomplete/ill-typed preflight helper event")
        for word in event["arguments"]:
            uint(word, "preflight helper word")
    require([event["name"] for event in events] == names, "preflight helper sequence changed")
    attr, out = stack["attribute_address"], stack["output_addresses"]
    address(attr, "pthread attribute")
    require(attr % 8 == 0 and type(out) is list and len(out) == 3, "pthread storage shape")
    for pointer in out:
        address(pointer, "pthread output")
        require(pointer % 8 == 0, "pthread output alignment")
    descriptors = [row["code"]["file"]["descriptor"] for row in rows[:3]]
    pointers = [row["code"]["span"][0] for row in rows[:3]]
    for descriptor in descriptors:
        uint(descriptor, "negative descriptor", upper=(1 << 31) - 1)
    require(len(set(descriptors)) == 3, "negative page descriptors are not distinct")
    args = [[], [], [stack["pthread"]["handle"], attr], [attr, out[0], out[1]],
            [attr, out[2]], [attr], []]
    args += [[0, PAGE, 5, 1, fd, 0] for fd in descriptors]
    args += [[pointer, PAGE] for pointer in pointers]
    tid = stack["pthread"]["tid_before"]
    values = [tid, stack["pthread"]["handle"], 0, 0, 0, 0, tid] + pointers + [0, 0, 0]
    require([event["arguments"] for event in events] == args
            and [event["value"] for event in events] == values,
            "preflight actual helper words/returns differ")

def _verify_negative_code(row):
    constants, trace, code = row["constants"], row["trace"], row["code"]
    keys(constants, ("target_address", "trace_address", "expected_tid", "low", "high",
                     "required_bytes"), "negative machine constants")
    keys(trace, ("owner_base", "owner_bytes", "address", "before_hex", "after_hex", "words"), "negative trace")
    base = trace["owner_base"]
    require(trace["owner_bytes"] == TRACE_OWNER_BYTES and trace["address"] == base + 64
            and constants["trace_address"] == base + 64, "negative trace geometry changed")
    observed = trace_owner(base, trace["after_hex"])
    keys(trace["words"], TRACE_NAMES, "negative trace projection")
    require(trace["words"] == observed, "negative trace projection changed")
    keys(code, ("span", "gate_bytes", "gate_hex", "listing", "page_sha256", "mapping_protection",
        "mapping_flags", "writable_executable_mapping_ever_requested", "mapping_before",
        "mapping_after", "file", "seals_before", "seals_after", "file_before_sha256",
        "file_after_sha256", "loaded_before_sha256", "loaded_after_sha256"), "negative code")
    keys(code["file"], ("bytes", "inode", "descriptor", "device"), "negative code file")
    code_span = span(code["span"], "negative RX span")
    require(code_span[0] % PAGE == 0 and code_span[1] - code_span[0] == PAGE,
            "negative gate must occupy one page")
    raw, listing = emit_gate(**constants)
    padded = raw + bytes([0xCC]) * (PAGE - len(raw))
    require(code["gate_hex"] == raw.hex() and code["listing"] == listing
            and code["gate_bytes"] == len(raw) and code["page_sha256"] == sha(padded),
            "negative machine source/bytes differ")
    require(code["seals_before"] == code["seals_after"] == SEAL_BITS
            and code["file"]["bytes"] == PAGE
            and code["loaded_before_sha256"] == code["loaded_after_sha256"] == sha(padded)
            and code["file_before_sha256"] == code["file_after_sha256"] == sha(padded),
            "negative sealed/loaded page differs")
    require(code["writable_executable_mapping_ever_requested"] is False
            and code["mapping_protection"] == 5 and code["mapping_flags"] == 1,
            "negative gate mapping must be RX-only")
    for key in ("mapping_before", "mapping_after"):
        mapped = check_map(code[key])
        require(mapped["permissions"] == "r-xs"
                and mapped["low"] <= code_span[0] < code_span[1] <= mapped["high"]
                and mapped["path"] in ("/memfd:" + GATE_MEMFD, "/memfd:" + GATE_MEMFD + " (deleted)")
                and mapped["inode"] == code["file"]["inode"]
                and [mapped["major"], mapped["minor"]] == code["file"]["device"],
                "negative gate mapping differs from its sealed memfd")
    require(code["mapping_before"] == code["mapping_after"], "negative code mapping changed")
    return observed

def verify_preflight_saved(report):
    """Pure verification of four already recorded negative machine entries."""
    json_types(report)
    keys(report, ("schema", "status", "rows", "context", "actual_stack", "poison_address",
        "poison_maps_before", "poison_maps_after", "source_inputs", "cancelled",
        "primary_error", "cleanup_errors", "counts", "cleanup_complete"), "preflight")
    require(report["schema"] == PREFLIGHT_SCHEMA and report["status"] == "HOST_GATE_PREFLIGHT_PASS",
            "not a completed host gate preflight")
    require(report["cancelled"] is False and report["primary_error"] is None
            and report["cleanup_errors"] == [] and report["cleanup_complete"] is True,
            "preflight error/cancellation/cleanup failure")
    require(report["poison_address"] == 1, "negative-only poison changed")
    for key in ("poison_maps_before", "poison_maps_after"):
        item = report[key]
        keys(item, ("first_mapping", "address", "check"), "poison map observation")
        require(item["address"] == 1 and item["check"] == "no-mapping-contains-poison",
                "poison observation changed")
        first = check_map(item["first_mapping"])
        require(first["low"] > 1, "poison address is not below the actual first sorted mapping")
    sources = report["source_inputs"]
    require(type(sources) is dict and len(sources) == 1, "one frozen helper source required")
    for path, item in sources.items():
        keys(item, ("path", "bytes", "sha256"), "preflight helper source")
        uint(item["bytes"], "preflight helper bytes")
        require(path.startswith("/") and path.endswith("/x86_vfs_poll_zero_v1_host_stack_gate.py")
                and item["path"] == path and item["bytes"] > 0
                and type(item["sha256"]) is str
                and re.fullmatch("[0-9a-f]{64}", item["sha256"]) is not None,
                "invalid preflight helper identity")
    stack = report["actual_stack"]
    keys(stack, ("pthread", "mapping_before", "mapping_after", "effective_span",
                 "attribute_address", "output_addresses"), "preflight stack")
    keys(stack["pthread"], ("tid_before", "tid_after", "handle", "low", "bytes",
        "guard_bytes", "attribute_bytes", "attribute_alignment"), "preflight pthread")
    low, high = effective_stack(stack["pthread"], stack["mapping_before"])
    require(stack["mapping_after"] == stack["mapping_before"]
            and stack["effective_span"] == [low, high], "preflight actual stack changed")
    tid = stack["pthread"]["tid_before"]
    require(tid + 1 < 1 << 31 and high - low + 1 < 1 << 31, "negative constants overflow")
    rows = report["rows"]
    require(type(rows) is list and len(rows) == 4, "four ordered refusal observations required")
    labels = ["A-wrong-tid", "B-impossible-aligned-span",
              "C-insufficient-margin", "D-retained-machine-reuse"]
    decisions = [BAD_TID, BAD_RANGE, BAD_MARGIN, REUSED]
    constants = [
        dict(target_address=1, expected_tid=tid + 1, low=low, high=high, required_bytes=90640),
        dict(target_address=1, expected_tid=tid, low=1, high=10, required_bytes=90640),
        dict(target_address=1, expected_tid=tid, low=low, high=high, required_bytes=high - low + 1),
    ]
    initial = (TRACE_PREFIX + bytes(TRACE_BYTES) + TRACE_SUFFIX).hex()
    observations, all_spans = [], []
    for index, row in enumerate(rows):
        keys(row, ("constants", "trace", "code", "label", "argv", "value", "gate_attempted",
            "gate_returned", "target_entered", "target_returned", "expected_decision",
            "syscall_observation"), "preflight row")
        require(row["label"] == labels[index] and row["expected_decision"] == decisions[index],
                "negative control order/identity changed")
        require(row["argv"] == PROBE_WORDS and row["value"] == FAILURE_VALUE
                and row["gate_attempted"] is True and row["gate_returned"] is True
                and row["target_entered"] is False and row["target_returned"] is False,
                "negative gate lacks an exact complete refusal")
        observed = _verify_negative_code(row)
        observations.append(observed)
        require(observed["decision"] == decisions[index] and observed["target_address"] == 0,
                "ADMITTED or unknown marker is never a successful negative control")
        require(low <= observed["entry_rsp"] and observed["entry_rsp"] + 8 <= high
                and observed["entry_rsp"] % 16 == 8, "negative return RSP is not in actual stack")
        if index < 3:
            expected = dict(constants[index], trace_address=row["trace"]["address"])
            require(row["constants"] == expected and row["trace"]["before_hex"] == initial,
                    "fresh negative constants/trace changed")
            require(observed["initial_rsp"] == observed["entry_rsp"]
                    and observed["actual_tid"] == tid
                    and [observed[name] for name in TRACE_NAMES[6:]] == PROBE_WORDS,
                    "negative actual RSP/TID/argument observation changed")
            require(row["syscall_observation"] == "this-entry", "missing new gettid observation")
            available = observed["entry_rsp"] - low if index == 2 else 0
            require(observed["available_bytes"] == available, "negative branch order/headroom changed")
            base = row["trace"]["owner_base"]
            all_spans.extend([[base, base + TRACE_OWNER_BYTES], row["code"]["span"]])
        else:
            require(row["constants"] == rows[0]["constants"] and row["code"] == rows[0]["code"]
                    and row["trace"]["owner_base"] == rows[0]["trace"]["owner_base"]
                    and row["trace"]["before_hex"] == rows[0]["trace"]["after_hex"],
                    "machine REUSED did not retain actual A page and complete owner")
            expected = dict(observations[0], decision=REUSED, entry_rsp=observed["entry_rsp"])
            require(observed == expected
                    and row["syscall_observation"] == "retained-from-A-no-new-gettid",
                    "reuse changed retained words or counted old TID as new")
    require(all(not overlaps(first, second) for index, first in enumerate(all_spans)
                for second in all_spans[index + 1:]), "negative page/trace allocations alias")
    _verify_preflight_host(report["context"], stack, rows)
    require(report["counts"] == _preflight_counts(rows)
            and report["counts"] == dict(gate_attempts=4, gate_returns=4,
                machine_gettid_returns=3, unique_rx_pages=3, hia_entries=0, hia_returns=0),
            "preflight counts differ from actual rows")
    return report

def _strict_json(raw):
    import json
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def forbidden(value):
        raise ValueError("floating/nonfinite JSON is not admitted: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_float=forbidden, parse_constant=forbidden)

def verify_preflight(report_path):
    """Read-only JSON/source verification; never opens /proc or calls an FFI."""
    report = _strict_json(Path(report_path).read_bytes())
    verify_preflight_saved(report)
    helper = Path(__file__).resolve()
    raw = helper.read_bytes()
    require(report["source_inputs"] == {str(helper): dict(path=str(helper), bytes=len(raw),
                                                        sha256=sha(raw))},
            "preflight is not bound to this complete frozen helper")
    return report

def preflight(output):
    """Create an absent result directory, save report.json, return the full report."""
    import json
    output = Path(output)
    output.mkdir(parents=False, exist_ok=False)
    with (output / "report.json").open("x", encoding="utf-8") as stream:
        try:
            report = _run_preflight()
        except GateError as error:
            report = error.receipt
            stream.write(json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n")
            stream.flush()
            raise
        stream.write(json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n")
        stream.flush()
    return report

def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True,
                        help="absent result directory; report.json is saved within it")
    args = parser.parse_args(argv)
    preflight(args.output)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
