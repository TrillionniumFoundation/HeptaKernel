#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent raw Linux mmap/munmap observations, with owned extent tracking."""
import ctypes
import os
import platform
import resource
import signal
import struct

from test_pmm_multi_arena import PAGE, U64, sha
from test_pmm_multi_arena_qemu import run

PATTERN = 0x76543210AABBCCDD


def linux_oracle(out):
    assert platform.system() == "Linux" and platform.machine() == "x86_64"
    source, library = out / "linux_raw_syscall.S", out / "linux_raw_syscall.so"
    source.write_text(""".text
.global linux_raw_syscall
.type linux_raw_syscall,@function
linux_raw_syscall:
    movq %rdi,%rax
    movq %rsi,%rdi
    movq %rdx,%rsi
    movq %rcx,%rdx
    movq %r8,%r10
    movq %r9,%r8
    movq 8(%rsp),%r9
    syscall
    ret
.section .note.GNU-stack,\"\",@progbits
""")
    run(["cc", "-shared", "-nostdlib", "-fPIC", source, "-o", library])
    lib = ctypes.CDLL(str(library))
    native = lib.linux_raw_syscall
    native.argtypes, native.restype = [ctypes.c_uint64] * 7, ctypes.c_int64
    rows, differences, owned = [], [], []

    def call(nr, *args):
        return native(nr, *(tuple(args) + (0,) * (6 - len(args))))

    def allocate(pages, protection=3):
        address = call(9, 0, pages * PAGE, protection, 0x22, U64, 0)
        assert address > 0
        end = address + pages * PAGE
        assert all(end <= a or b <= address for a, b in owned)
        owned.append((address, end))
        return address

    def subtract(address, length):
        end = address + ((length + PAGE - 1) // PAGE) * PAGE
        updated = []
        for a, b in owned:
            if b <= address or end <= a:
                updated.append((a, b))
            else:
                if a < address:
                    updated.append((a, address))
                if end < b:
                    updated.append((end, b))
        owned[:] = updated

    def record(index, case, nr, args, expected):
        result = call(nr, *args)
        assert result == expected, (case, result, expected)
        if nr == 11 and result == 0:
            subtract(*args)
        rows.append(dict(guest_index=index, case=case, number=nr, arguments=args,
                         raw_linux_result=result, expected_guest_result=expected))
        return result

    def mapped(index, case):
        rows.append(dict(guest_index=index, case=case, number=9,
                         raw_linux_result="mapping succeeds",
                         expected_guest_result="mapping succeeds"))

    def fault(address, write=False):
        pid = os.fork()
        if pid == 0:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            os.close(2)
            if write:
                ctypes.c_uint64.from_address(address).value = 0x13579BDF
            else:
                ctypes.c_uint64.from_address(address).value
            os._exit(19)
        _, status = os.waitpid(pid, 0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
        return dict(signal="SIGSEGV", address=address, access="write" if write else "read")

    try:
        record(0, "zero mmap length", 9, [0, 0, 3, 0x22, U64, 0], -22)
        record(1, "unaligned mmap offset", 9, [0, PAGE, 3, 0x22, U64, 1], -22)
        allocate(1, 1)
        differences.append(dict(guest_index=2, policy="only PROT_READ|PROT_WRITE is supported",
                                guest_result=-95, linux_result="read-only mapping succeeds"))
        base = allocate(3)
        assert ctypes.string_at(base, 3 * PAGE) == b"\0" * (3 * PAGE)
        mapped(3, "three anonymous zero pages")
        pattern = struct.pack("<Q", PATTERN) * (3 * PAGE // 8)
        ctypes.memmove(base, pattern, len(pattern))
        record(4, "unaligned munmap address", 11, [base + 1, PAGE], -22)
        record(5, "one-byte munmap rounds to one page", 11, [base + PAGE, 1], 0)
        first_fault = fault(base + PAGE)
        reuse = allocate(1)
        assert ctypes.string_at(reuse, PAGE) == b"\0" * PAGE
        assert ctypes.string_at(base, PAGE) == pattern[:PAGE]
        assert ctypes.string_at(base + 2 * PAGE, PAGE) == pattern[:PAGE]
        mapped(6, "anonymous allocation after unmap is zero")
        large = allocate(61)
        assert ctypes.string_at(large, 61 * PAGE) == b"\0" * (61 * PAGE)
        mapped(7, "61 anonymous zero pages")
        allocate(1)
        differences.append(dict(guest_index=8, policy="guest has 64 virtual slots",
                                guest_result=-12, linux_result="additional mapping succeeds"))
        # Independent owned extent prevents unmapping unrelated host VMAs.
        full = allocate(64)
        record(9, "unmap complete owned 64-page extent", 11, [full, 64 * PAGE], 0)
        second_fault = fault(full)
        record(10, "unmap a hole", 11, [full, PAGE], 0)
        last = allocate(1)
        assert ctypes.string_at(last, PAGE) == b"\0" * PAGE
        mapped(11, "fresh anonymous mapping is zero")
        record(12, "unmap final page", 11, [last, PAGE], 0)
        record(13, "zero munmap length", 11, [last, 0], -22)
        record(14, "munmap length overflow", 11, [last, U64], -22)
        record(15, "unknown syscall", 1024, [], -38)
        # Reserve an adjacent fourth page before removing it, so later hole
        # observations cannot inspect or change an unrelated host VMA.
        protected = allocate(4)
        assert call(11, protected + 3 * PAGE, PAGE) == 0
        subtract(protected + 3 * PAGE, PAGE)
        mapped(16, "three pages for protection transitions")
        ctypes.memmove(protected, pattern, len(pattern))
        record(17, "one-byte mprotect revokes one page", 10, [protected + PAGE, 1, 1], 0)
        assert ctypes.string_at(protected, 3 * PAGE) == pattern
        third_fault = fault(protected + PAGE, write=True)
        assert ctypes.c_uint64.from_address(protected + PAGE).value == PATTERN
        record(18, "restore write permission", 10, [protected + PAGE, PAGE, 3], 0)
        ctypes.c_uint64.from_address(protected + PAGE).value = 0x13579BDF
        assert ctypes.c_uint64.from_address(protected + PAGE).value == 0x13579BDF
        record(19, "revoke a three-page range", 10, [protected, 3 * PAGE, 1], 0)
        unrelated = allocate(1)
        mapped(20, "unrelated map preserves permissions")
        record(21, "unrelated unmap preserves permissions", 11, [unrelated, PAGE], 0)
        fourth_fault = fault(protected, write=True)
        record(22, "idempotent read-only protection", 10, [protected + PAGE, 1, 1], 0)
        record(23, "restore three writable pages", 10, [protected, 3 * PAGE, 3], 0)
        changed = struct.pack("<Q", 0x2468ACE0) * (3 * PAGE // 8)
        ctypes.memmove(protected, changed, len(changed))
        assert ctypes.string_at(protected, 3 * PAGE) == changed
        record(24, "unaligned mprotect address", 10, [protected + 1, PAGE, 1], -22)
        record(25, "mprotect on an owned hole", 10, [protected + 3 * PAGE, PAGE, 1], -12)
        record(26, "mprotect range crosses a hole", 10, [protected + 2 * PAGE, 2 * PAGE, 1], -12)
        # Linux may apply a live prefix before discovering a hole. The bounded
        # HIA transaction instead validates all pages before any publication.
        assert call(10, protected, 3 * PAGE, 3) == 0
        record(27, "zero mprotect length", 10, [protected, 0, 1], 0)
        assert call(10, protected, PAGE, 5) == 0
        differences.append(dict(guest_index=28, policy="anonymous user pages remain NX",
                                guest_result=-95, linux_result="read-execute protection succeeds"))
        record(29, "unmap protected extent", 11, [protected, 3 * PAGE], 0)
    finally:
        for address, end in list(owned):
            assert call(11, address, end - address) == 0
    return dict(kernel=platform.release(), machine=platform.machine(),
                raw_syscall_source_sha256=sha(source.read_bytes()),
                raw_syscall_library_sha256=sha(library.read_bytes()),
                comparisons=rows, comparison_count=len(rows),
                hardware_faults=[first_fault, second_fault, third_fault, fourth_fault], explicit_policy_differences=differences,
                mprotect_hole_failure="Guest validates the complete range transactionally; Linux may change a live prefix before ENOMEM.",
                placement="Positive mmap results are compared by success and bytes, not virtual placement.",
                extent_setup="The 64-page unmap uses a separate owned host extent; this is an operation comparison, not identical VMA placement.")
