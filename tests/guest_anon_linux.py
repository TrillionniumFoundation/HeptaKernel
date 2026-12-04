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

    def fault(address):
        pid = os.fork()
        if pid == 0:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            os.close(2)
            ctypes.c_uint64.from_address(address).value
            os._exit(19)
        _, status = os.waitpid(pid, 0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
        return dict(signal="SIGSEGV", address=address)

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
    finally:
        for address, end in list(owned):
            assert call(11, address, end - address) == 0
    return dict(kernel=platform.release(), machine=platform.machine(),
                raw_syscall_source_sha256=sha(source.read_bytes()),
                raw_syscall_library_sha256=sha(library.read_bytes()),
                comparisons=rows, comparison_count=len(rows),
                hardware_faults=[first_fault, second_fault], explicit_policy_differences=differences,
                placement="Positive mmap results are compared by success and bytes, not virtual placement.",
                extent_setup="The 64-page unmap uses a separate owned host extent; this is an operation comparison, not identical VMA placement.")
