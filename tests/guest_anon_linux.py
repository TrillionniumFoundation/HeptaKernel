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
.global linux_exec_template
.global linux_exec_template_end
.type linux_exec_template,@function
linux_exec_template:
    movl $0x13579bdf,%eax
    ret
linux_exec_template_end:
.section .note.GNU-stack,\"\",@progbits
""")
    run(["cc", "-shared", "-nostdlib", "-fPIC", source, "-o", library])
    lib = ctypes.CDLL(str(library))
    native = lib.linux_raw_syscall
    native.argtypes, native.restype = [ctypes.c_uint64] * 7, ctypes.c_int64
    rows, differences, owned = [], [], []
    begin = ctypes.cast(lib.linux_exec_template, ctypes.c_void_p).value
    end = ctypes.cast(lib.linux_exec_template_end, ctypes.c_void_p).value
    assert begin is not None and end is not None and 0 < end - begin <= 16
    executable_bytes = ctypes.string_at(begin, end - begin)
    execute = lambda address: ctypes.CFUNCTYPE(ctypes.c_uint32)(address)()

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

    def fault(address, write=False, required=True, fetch=False):
        pid = os.fork()
        if pid == 0:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            os.close(2)
            if fetch:
                execute(address)
            elif write:
                ctypes.c_uint64.from_address(address).value = 0x13579BDF
            else:
                ctypes.c_uint64.from_address(address).value
            os._exit(19)
        _, status = os.waitpid(pid, 0)
        faulted = os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
        if required:
            assert faulted
        else:
            assert faulted or (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 19)
        return dict(signal="SIGSEGV" if faulted else None, address=address,
                    access="execute" if fetch else "write" if write else "read", faulted=faulted)

    try:
        record(0, "zero mmap length", 9, [0, 0, 3, 0x22, U64, 0], -22)
        record(1, "unaligned mmap offset", 9, [0, PAGE, 3, 0x22, U64, 1], -22)
        allocate(1, 4)
        differences.append(dict(guest_index=2, policy="execute-only and protection keys are outside this profile",
                                guest_result=-95, linux_result="execute-only mapping succeeds"))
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
        # Both native HIA and Linux must publish the live prefix before ENOMEM.
        prefix_failure = fault(protected + 2 * PAGE, write=True)
        assert ctypes.c_uint64.from_address(protected + 2 * PAGE).value == 0x2468ACE0
        record(27, "zero mprotect length", 10, [protected, 0, 1], 0)
        assert call(10, protected, PAGE, 4) == 0
        differences.append(dict(guest_index=28, policy="execute-only and protection keys are outside this profile",
                                guest_result=-95, linux_result="execute-only protection succeeds"))
        record(29, "unmap protected extent", 11, [protected, 3 * PAGE], 0)
        inaccessible = allocate(2)
        mapped(30, "two pages for PROT_NONE lifecycle")
        ctypes.memmove(inaccessible, pattern, 2 * PAGE)
        record(31, "PROT_NONE retains mapping ownership", 10, [inaccessible + PAGE, PAGE, 0], 0)
        fifth_fault = fault(inaccessible + PAGE)
        sixth_fault = fault(inaccessible + PAGE, write=True)
        none_unrelated = allocate(1)
        assert ctypes.string_at(none_unrelated, PAGE) == b"\0" * PAGE
        mapped(32, "another map cannot reuse the inaccessible owned extent")
        record(33, "restore PROT_NONE to read-only", 10, [inaccessible + PAGE, PAGE, 1], 0)
        assert ctypes.string_at(inaccessible, 2 * PAGE) == pattern[:2 * PAGE]
        seventh_fault = fault(inaccessible + PAGE, write=True)
        record(34, "revoke all access to both pages", 10, [inaccessible, 2 * PAGE, 0], 0)
        record(35, "restore PROT_NONE to read-write", 10, [inaccessible, 2 * PAGE, 3], 0)
        assert ctypes.string_at(inaccessible, 2 * PAGE) == pattern[:2 * PAGE]
        ctypes.memmove(inaccessible, changed, 2 * PAGE)
        assert ctypes.string_at(inaccessible, 2 * PAGE) == changed[:2 * PAGE]
        record(36, "make owned pages inaccessible before release", 10, [inaccessible, 2 * PAGE, 0], 0)
        record(37, "unmap inaccessible owned pages", 11, [inaccessible, 2 * PAGE], 0)
        recycled = allocate(2)
        assert ctypes.string_at(recycled, 2 * PAGE) == b"\0" * (2 * PAGE)
        mapped(38, "fresh allocation after PROT_NONE release is zero")
        # Independently owned contiguous extent gives the same unmap length
        # without assuming the host allocator uses the guest's first-fit slot.
        cleanup = allocate(3)
        record(39, "release a complete three-page extent", 11, [cleanup, 3 * PAGE], 0)
        record(40, "PROT_NONE on a released hole", 10, [cleanup + PAGE, PAGE, 0], -12)
        prefix = allocate(4)
        mapped(41, "four pages for a live-hole-live range")
        prefix_pattern = struct.pack("<Q", PATTERN) * (4 * PAGE // 8)
        ctypes.memmove(prefix, prefix_pattern, len(prefix_pattern))
        record(42, "create a middle hole", 11, [prefix + PAGE, PAGE], 0)
        record(43, "PROT_NONE applies only the prefix before a hole", 10, [prefix, 3 * PAGE, 0], -12)
        prefix_none_read = fault(prefix)
        prefix_none_write = fault(prefix, write=True)
        assert ctypes.string_at(prefix + 2 * PAGE, 2 * PAGE) == prefix_pattern[:2 * PAGE]
        ctypes.c_uint64.from_address(prefix + 2 * PAGE).value = PATTERN
        record(44, "restore only the prefix before a hole", 10, [prefix, 3 * PAGE, 3], -12)
        assert ctypes.string_at(prefix, PAGE) == prefix_pattern[:PAGE]
        ctypes.c_uint64.from_address(prefix).value = PATTERN
        record(45, "initial hole leaves later mapped pages unchanged", 10, [prefix + PAGE, 2 * PAGE, 0], -12)
        ctypes.c_uint64.from_address(prefix + 2 * PAGE).value = PATTERN
        executable_prefix = call(10, prefix, 3 * PAGE, 4)
        assert executable_prefix == -12
        differences.append(dict(guest_index=46, policy="execute-only and protection keys are outside this profile",
                                guest_result=-95, linux_result=-12,
                                linux_side_effect="execute-only prefix applied before hole"))
        assert call(10, prefix, PAGE, 3) == 0
        record(47, "unaligned protection refuses before any prefix", 10, [prefix + 1, 3 * PAGE, 0], -22)
        record(48, "overflow protection refuses before any prefix", 10, [prefix, U64, 0], -12)
        ctypes.c_uint64.from_address(prefix).value = 0x2468ACE0
        ctypes.c_uint64.from_address(prefix + 2 * PAGE).value = 0x2468ACE0
        record(49, "release the live-hole-live extent", 11, [prefix, 4 * PAGE], 0)
        # A reserved adjacent page creates a known boundary hole without
        # permitting the comparison to touch unrelated host mappings.
        boundary = allocate(65)
        assert call(11, boundary + 64 * PAGE, PAGE) == 0
        subtract(boundary + 64 * PAGE, PAGE)
        mapped(50, "complete owned 64-page window with a following hole")
        boundary_pattern = struct.pack("<Q", PATTERN) * (64 * PAGE // 8)
        ctypes.memmove(boundary, boundary_pattern, len(boundary_pattern))
        record(51, "PROT_NONE prefix at the window boundary", 10, [boundary + 63 * PAGE, 2 * PAGE, 0], -12)
        boundary_fault = fault(boundary + 63 * PAGE)
        record(52, "restore prefix at the window boundary", 10, [boundary + 63 * PAGE, 2 * PAGE, 3], -12)
        assert ctypes.string_at(boundary + 63 * PAGE, PAGE) == boundary_pattern[:PAGE]
        ctypes.c_uint64.from_address(boundary + 63 * PAGE).value = PATTERN
        record(53, "release all boundary-test pages", 11, [boundary, 64 * PAGE], 0)
        initial_read = allocate(2, 1)
        mapped(54, "initial read-only anonymous pages expose zero")
        assert ctypes.string_at(initial_read, 2 * PAGE) == b"\0" * (2 * PAGE)
        initial_read_fault = fault(initial_read, write=True)
        record(55, "restore initial read-only mapping to RW", 10, [initial_read, 2 * PAGE, 3], 0)
        ctypes.memmove(initial_read, prefix_pattern, 2 * PAGE)
        record(56, "release initially read-only pages", 11, [initial_read, 2 * PAGE], 0)
        initial_none = allocate(2, 0)
        mapped(57, "initial PROT_NONE anonymous pages retain ownership")
        initial_none_read = fault(initial_none)
        initial_none_write = fault(initial_none + PAGE, write=True)
        adjacent = allocate(1)
        mapped(58, "additional mapping cannot overwrite initial PROT_NONE")
        assert not initial_none <= adjacent < initial_none + 2 * PAGE
        record(59, "restore initial PROT_NONE to READ", 10, [initial_none, PAGE, 1], 0)
        assert ctypes.string_at(initial_none, PAGE) == b"\0" * PAGE
        record(60, "restore initially inaccessible page to RW", 10, [initial_none, PAGE, 3], 0)
        ctypes.memmove(initial_none, prefix_pattern, PAGE)
        record(61, "release a page while still initially inaccessible", 11, [initial_none + PAGE, PAGE], 0)
        recycled_read = allocate(1, 1)
        mapped(62, "read-only allocation after NONE release is zero")
        assert ctypes.string_at(recycled_read, PAGE) == b"\0" * PAGE
        # No placement equivalence: own a separate contiguous cleanup extent.
        cleanup_initial = allocate(3)
        record(63, "release a three-page initial-protection extent", 11, [cleanup_initial, 3 * PAGE], 0)
        executable_window = allocate(1, 2)
        mapped(64, "x86 write-only request admits readable writable NX storage")
        assert ctypes.string_at(executable_window, PAGE) == b"\0" * PAGE
        ctypes.memmove(executable_window, executable_bytes, len(executable_bytes))
        initial_nx_fault = fault(executable_window, fetch=True)
        record(65, "enable read-execute on populated storage", 10, [executable_window, PAGE, 5], 0)
        assert execute(executable_window) == 0x13579BDF
        record(66, "read-only protection revokes execution", 10, [executable_window, PAGE, 1], 0)
        revoked_nx_fault = fault(executable_window, fetch=True)
        record(67, "release executable lifecycle page", 11, [executable_window, PAGE], 0)
        initial_rwx = allocate(1, 7)
        mapped(68, "initial RWX mapping is zero and executes written code")
        assert ctypes.string_at(initial_rwx, PAGE) == b"\0" * PAGE
        ctypes.memmove(initial_rwx, executable_bytes, len(executable_bytes))
        assert execute(initial_rwx) == 0x13579BDF
        record(69, "x86 write-execute protection retains readable code", 10, [initial_rwx, PAGE, 6], 0)
        assert execute(initial_rwx) == 0x13579BDF
        record(70, "release initial RWX mapping", 11, [initial_rwx, PAGE], 0)
        initial_rx = allocate(1, 5)
        mapped(71, "initial RX mapping exposes zeros but rejects writes")
        assert ctypes.string_at(initial_rx, PAGE) == b"\0" * PAGE
        initial_rx_write = fault(initial_rx, write=True)
        record(72, "release initial RX mapping", 11, [initial_rx, PAGE], 0)
    finally:
        for address, end in list(owned):
            assert call(11, address, end - address) == 0
    return dict(kernel=platform.release(), machine=platform.machine(),
                raw_syscall_source_sha256=sha(source.read_bytes()),
                raw_syscall_library_sha256=sha(library.read_bytes()),
                comparisons=rows, comparison_count=len(rows),
                hardware_faults=[first_fault, second_fault, third_fault, fourth_fault, prefix_failure,
                                 fifth_fault, sixth_fault, seventh_fault, prefix_none_read,
                                 prefix_none_write, boundary_fault, initial_read_fault, initial_none_read,
                                 initial_none_write, initial_nx_fault, revoked_nx_fault, initial_rx_write], explicit_policy_differences=differences,
                executable_permissions=dict(initial_nx_fault=initial_nx_fault, revoked_nx_fault=revoked_nx_fault,
                                            initial_rx_write_fault=initial_rx_write, rx_execution=True,
                                            initial_rwx_execution=True, write_exec_execution=True,
                                            compiled_template_sha256=sha(executable_bytes)),
                initial_mapping_protections=dict(read_write_fault=initial_read_fault,
                                                none_read_fault=initial_none_read, none_write_fault=initial_none_write,
                                                zero_after_restore=True, zero_after_reallocation=True, ownership_preserved=True),
                mprotect_hole_failure="Native HIA and Linux both publish the contiguous live prefix before ENOMEM; initial-hole and arithmetic refusals have no partial effect.",
                prefix_side_effects_compared=True,
                prefix_effects=dict(read_only=prefix_failure, none_read=prefix_none_read,
                                    none_write=prefix_none_write, boundary_none=boundary_fault,
                                    later_mappings_preserved=True, initial_hole_unchanged=True,
                                    unaligned_and_overflow_unchanged=True),
                linux_live_prefix_after_hole_failure=prefix_failure,
                placement="Positive mmap results are compared by success and bytes, not virtual placement.",
                extent_setup="The 64-page and final three-page unmaps use separately owned contiguous host extents; this is an operation comparison, not identical VMA placement.")
