#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require two real CPL3 IRQ0 handoffs over different live roots on PC/Q35."""
from pathlib import Path
import re
import subprocess
import sys

CASES = (
    ("ok", 53, b"HIA PIT CR3 A B A PRIVATE LEAF PASS"),
    ("skip-root", 55, b"HIA PIT CR3 WRONG LIVE ROOT REFUSED"),
    ("shared-leaf", 55, b"HIA PIT CR3 SHARED LEAF REFUSED"),
    ("bad-root", 55, b"HIA PIT CR3 ROOT POLICY REFUSED"),
)


def verify_trace(path):
    """Parse only CPL3 entries; firmware exceptions do not count."""
    events = []
    event = None
    for line in path.read_bytes().splitlines():
        head = re.match(rb"\s*\d+: v=([0-9a-f]+) .*cpl=(\d) ", line)
        if head:
            event = head[1] if head[2] == b"3" else None
        root = re.search(rb"\bCR3=([0-9a-f]+)\b", line)
        if event is not None and root:
            events.append((event, int(root[1], 16)))
            event = None
    if [vector for vector, _ in events] != [b"20", b"20", b"06"]:
        raise SystemExit(f"{path}: unexpected CPL3 interrupt/exception sequence: {events!r}")
    a, b, restored = (root for _, root in events)
    if not (a and b and a != b and a == restored and (a | b) & 0xfff == 0):
        raise SystemExit(f"{path}: live roots do not switch A -> B -> A: {events!r}")
    return f"CR3 {a:#x} -> {b:#x} -> {restored:#x}"


def verify_rx_trace(path, case):
    """Keep the guest trace independent of the serial marker."""
    events = []
    event = None
    for line in path.read_bytes().splitlines():
        head = re.match(rb"\s*\d+: v=([0-9a-f]+) .*cpl=(\d) ", line)
        if head:
            event = {"vector": head[1]} if head[2] == b"3" else None
        if event is None:
            continue
        for field in (b"R13", b"CR3"):
            value = re.search(rb"\b" + field + rb"=([0-9a-f]+)\b", line)
            if value:
                event[field] = int(value[1], 16)
        if b"CR3" in event:
            events.append((event["vector"], event[b"CR3"], event.get(b"R13")))
            event = None
    a_tag, b_tag = 0x52584131, 0x52584232
    expected = [(b"20", a_tag), (b"20", b_tag), (b"06", a_tag)] if case == "ok" else [
        (b"20", a_tag), (b"20", a_tag)
    ]
    if [(v, tag) for v, _, tag in events] != expected:
        raise SystemExit(f"{path}: wrong fixture IRQ/completion and executed tags: {events!r}")
    roots = [root for _, root, _ in events]
    if not (all(roots) and all(root & 0xfff == 0 for root in roots)
            and roots[0] != roots[1] and (len(roots) == 2 or roots[0] == roots[2])):
        raise SystemExit(f"{path}: wrong address-space switches: {events!r}")
    return f"roots {roots}, executed RX tags {[f'{t:#x}' for _, _, t in events]}"


RX_CASES = (
    ("ok", 53, b"HIA PIT CR3 A B A PRIVATE RX PASS"),
    ("shared-rx", 55, b"HIA PIT CR3 WRONG EXECUTED RX REFUSED"),
    ("same-rx-bytes", 55, b"HIA PIT CR3 WRONG EXECUTED RX REFUSED"),
)


FD_CASES = (
    ("ok", 53, b"HIA PIT CR3 A B A PRIVATE FD PASS"),
    ("shared-table", 55, b"HIA PIT CR3 FD OWNER REFUSED"),
    ("shared-backing", 55, b"HIA PIT CR3 FD OWNER REFUSED"),
)


FD_SYSCALL_CASES = (
    ("ok", 53, b"HIA PIT CR3 A B A PRIVATE FD SYSCALL PASS"),
    *FD_CASES[1:],
)


FD_READ_ABI_CASES = (
    ("ok", 53, b"HIA PIT CR3 A B A PRIVATE READ ABI PASS"),
    *FD_CASES[1:],
)


def verify_syscall_sites(elf, symbols, read_abi, native_admit=False):
    rows = subprocess.check_output(["objdump", "-d", elf]).splitlines()
    instructions = {}
    for row in rows:
        match = re.match(rb"\s*([0-9a-f]+):\s+(0f 05|0f 0b)\s+", row)
        if match:
            instructions[int(match[1], 16)] = match[2]
    prefixes = (b"pit_fd_a_first", b"pit_fd_b_read", b"pit_fd_a_second")
    if read_abi:
        prefixes += (b"pit_fd_abi_unknown", b"pit_fd_abi_zero",
                     b"pit_fd_abi_badfd", b"pit_fd_abi_badbuf")
    if native_admit:
        prefixes += (b"pit_fd_abi_badlen",)
        lo = symbols[b"pit_fd_syscall_entry64"]
        hi = symbols[b"pit_fd_read64"]
        target = symbols[b"pit_fd_read_admit_f0"]
        calls = []
        for row in rows:
            m = re.match(rb"\s*([0-9a-f]+):\s+e8 ((?:[0-9a-f]{2} ?){4})\s+callq?\s+", row)
            if m and lo <= int(m[1], 16) < hi:
                ip = int(m[1], 16)
                dest = ip + 5 + int.from_bytes(bytes.fromhex(m[2].decode()), "little", signed=True)
                if dest == target:
                    calls.append(ip)
        if len(calls) != 1:
            raise SystemExit(f"{elf}: expected one linked native admission call, got {calls}")
    for prefix in prefixes:
        ip = symbols[prefix]
        if instructions.get(ip) != b"0f 05" or symbols[prefix + b"_return"] != ip + 2:
            raise SystemExit(f"{elf}: missing exact SYSCALL/return site {prefix!r}")


def verify_fd_trace(path, elf, case, syscall=False, read_abi=False, native_admit=False, native_copy=False, native_snapshot=False, native_post_snapshot=False):
    symbols = {}
    for line in subprocess.check_output(["nm", elf]).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)
    if native_copy:
        target = symbols[b"pit_fd_read_copy_f0"]
        lo = symbols[b"pit_fd_read64"]
        hi = symbols[b"pit_fd_abi_enosys"]
        calls = []
        for row in subprocess.check_output(["objdump", "-d", elf]).splitlines():
            m = re.match(rb"\s*([0-9a-f]+):\s+e8 ((?:[0-9a-f]{2} ?){4})\s+callq?\s+", row)
            if m and lo <= int(m[1], 16) < hi:
                ip = int(m[1], 16)
                dest = ip + 5 + int.from_bytes(bytes.fromhex(m[2].decode()), "little", signed=True)
                if dest == target:
                    calls.append(ip)
        if len(calls) != 1:
            raise SystemExit(f"{elf}: expected one linked native copy call, got {calls}")
    if native_snapshot:
        target = symbols[b"pit_fd_read_snapshot_f0"]
        lo = symbols[b"pit_fd_read64"]
        hi = symbols[b"pit_fd_abi_enosys"]
        calls = []
        for row in subprocess.check_output(["objdump", "-d", elf]).splitlines():
            m = re.match(rb"\s*([0-9a-f]+):\s+e8 ((?:[0-9a-f]{2} ?){4})\s+callq?\s+", row)
            if m and lo <= int(m[1], 16) < hi:
                ip = int(m[1], 16)
                dest = ip + 5 + int.from_bytes(bytes.fromhex(m[2].decode()), "little", signed=True)
                if dest == target:
                    calls.append(ip)
        if len(calls) != 1:
            raise SystemExit(f"{elf}: expected one linked native snapshot call, got {calls}")
    if native_post_snapshot:
        target = symbols[b"pit_fd_post_snapshot_f0"]
        lo = symbols[b"pit_fd_read64"]
        hi = symbols[b"pit_fd_abi_enosys"]
        calls = []
        for row in subprocess.check_output(["objdump", "-d", elf]).splitlines():
            m = re.match(rb"\s*([0-9a-f]+):\s+e8 ((?:[0-9a-f]{2} ?){4})\s+callq?\s+", row)
            if m and lo <= int(m[1], 16) < hi:
                ip = int(m[1], 16)
                dest = ip + 5 + int.from_bytes(bytes.fromhex(m[2].decode()), "little", signed=True)
                if dest == target:
                    calls.append(ip)
        if len(calls) != 1:
            raise SystemExit(f"{elf}: expected one linked native post snapshot call, got {calls}")
    arena = 0x400000
    copied_base = symbols[b"pit_cpl3_user_a"]
    a_stack, b_stack = 0x602000, 0x603000
    # IRQ0 entries can land anywhere within the task's admitted loop.
    expected = [
        (b"06", 0, a_stack, b"pit_fd_a_first"),
        (b"20", ord("a"), a_stack, None),
        (b"06", 0, b_stack, b"pit_fd_b_read"),
    ]
    if syscall:
        # QEMU -d int observes IRQs and explicit #UD, not the SYSCALL
        # instruction. Bind the three image sites, then require the first
        # two return bytes at independent timer entries and the last at
        # the final observer. No read-site #UD can masquerade as SYSCALL.
        verify_syscall_sites(elf, symbols, read_abi, native_admit)
        expected = [row for row in expected if row[0] == b"20"]
    if case in ("badlen-mutant", "copy-mutant"):
        expected = [(b"06", 0, a_stack, b"pit_cpl3_user_bad")]
    if case == "shared-backing":
        expected.append((b"06", ord("b"), b_stack, b"pit_cpl3_user_bad"))
    if case == "ok":
        expected += [
            (b"20", ord("y"), b_stack, None),
        ]
        if not syscall:
            expected.append((b"06", ord("a"), a_stack, b"pit_fd_a_second"))
        expected.append((b"06", ord("b"), a_stack, b"pit_cpl3_user_ok"))
    if case in ("bad-count", "bad-status", "header-bypass", "bad-position", "bad-generation", "bad-live-size", "bad-live-cursor", "transition-bypass", "bad-payload", "payload-bypass", "bad-pre-size", "snapshot-bypass", "post-check", "post-mutant"):
        expected = []
    events = []
    event = None
    for line in path.read_bytes().splitlines():
        head = re.match(rb"\s*\d+: v=([0-9a-f]+) .*cpl=(\d) IP=0033:([0-9a-f]+) .*SP=003b:([0-9a-f]+) ", line)
        if head:
            event = {"vector": head[1], "rip": int(head[3], 16),
                     "stack": int(head[4], 16)} if head[2] == b"3" else None
        if event is None:
            continue
        for field in (b"R13", b"CR3", b"RDI", b"RAX"):
            match = re.search(rb"\b" + field + rb"=([0-9a-f]+)\b", line)
            if match:
                event[field] = int(match[1], 16)
        if b"CR3" in event:
            events.append(event)
            event = None
    if len(events) != len(expected):
        raise SystemExit(f"{path}: expected exact CPL3 read and IRQ count: {events!r}")
    for event, (vector, tag, stack, site) in zip(events, expected):
        if ((event["vector"], event.get(b"R13"), event["stack"]) != (vector, tag, stack)
                or (site is not None and event["rip"] != arena + symbols[site] - copied_base)
                or (site is not None and site.startswith(b"pit_fd_") and event.get(b"RDI") != 0)):
            raise SystemExit(f"{path}: unexpected CPL3 read result or frame: {events!r}")
    if case == "badlen-mutant" and events[0].get(b"RAX") != 0:
        raise SystemExit(f"{path}: invalid length mutation did not return zero: {events!r}")
    if case == "copy-mutant" and events[0].get(b"RAX") != 1:
        raise SystemExit(f"{path}: copy mutant did not preserve byte-count return: {events!r}")
    if case in ("bad-count", "bad-status", "header-bypass", "bad-position", "bad-generation", "bad-live-size", "bad-live-cursor", "transition-bypass", "bad-payload", "payload-bypass", "bad-pre-size", "snapshot-bypass", "post-check", "post-mutant"):
        return "no CPL3 completion or IRQ after malformed header"
    roots = {stack: {event[b"CR3"] for event in events if event["stack"] == stack}
             for stack in (a_stack, b_stack)}
    # In the shared-table SYSCALL control, B reaches the kernel and stops
    # without an IRQ or exception in B's user code. The positive and the
    # shared-backing control both independently observe B's real root.
    expected_b_roots = int(not (syscall and case in ("shared-table", "badlen-mutant", "copy-mutant")))
    if (len(roots[a_stack]) != 1 or len(roots[b_stack]) != expected_b_roots
            or roots[a_stack] == roots[b_stack]
            or any(root == 0 or root & 0xfff for r in roots.values() for root in r)):
        raise SystemExit(f"{path}: wrong live address-space or stack ownership: {events!r}")
    return f"live roots {[hex(next(iter(r))) for r in roots.values() if r]}, R13 bytes {[event[b'R13'] for event in events]}"


def main(qemu, fixture="cr3"):
    all_cases = {"cr3": CASES, "rx": RX_CASES, "fd": FD_CASES, "fd-syscall": FD_SYSCALL_CASES,
             "fd-read-abi": FD_READ_ABI_CASES, "fd-native-admit": (*FD_READ_ABI_CASES,
                 ("badlen-mutant", 55, b"HIA PIT CR3 FD OWNER REFUSED")),
             "fd-native-copy": (*FD_READ_ABI_CASES,
                 ("copy-mutant", 55, b"HIA PIT CR3 FD OWNER REFUSED")),
             "fd-checked-copy": (*FD_READ_ABI_CASES,
                 ("bad-count", 55, b"HIA PIT CR3 FD HEADER REFUSED"),
                 ("bad-status", 55, b"HIA PIT CR3 FD HEADER REFUSED"),
                 ("header-bypass", 55, b"HIA PIT CR3 FD HEADER BYPASS OBSERVED")),
             "fd-transition-copy": (*FD_READ_ABI_CASES,
                 ("bad-position", 55, b"HIA PIT CR3 FD TRANSITION REFUSED"),
                 ("bad-generation", 55, b"HIA PIT CR3 FD TRANSITION REFUSED"),
                 ("bad-live-size", 55, b"HIA PIT CR3 FD TRANSITION REFUSED"),
                 ("bad-live-cursor", 55, b"HIA PIT CR3 FD TRANSITION REFUSED"),
                 ("transition-bypass", 55, b"HIA PIT CR3 FD TRANSITION BYPASS OBSERVED"),
                 ("bad-payload", 55, b"HIA PIT CR3 FD PAYLOAD REFUSED"),
                 ("payload-bypass", 55, b"HIA PIT CR3 FD PAYLOAD BYPASS OBSERVED"))}
    all_cases["fd-snapshot-copy"] = (*all_cases["fd-transition-copy"],
        ("bad-pre-size", 55, b"HIA PIT CR3 FD SNAPSHOT REFUSED"),
        ("snapshot-bypass", 55, b"HIA PIT CR3 FD SNAPSHOT BYPASS OBSERVED"))
    all_cases["fd-post-snapshot-copy"] = (*all_cases["fd-snapshot-copy"],
        ("post-check", 55, b"HIA PIT CR3 FD POST CAPTURE VERIFIED"),
        ("post-mutant", 55, b"HIA PIT CR3 FD POST CAPTURE MUTANT DETECTED"))
    cases = all_cases[fixture]
    for machine in ("pc", "q35"):
        for case, expected, marker in cases:
            image = Path("build") / f"guest-pit-{fixture}-{case}-multiboot.elf"
            log = Path("build") / f"guest-pit-{fixture}-{machine}-{case}.log"
            if not image.is_file():
                raise SystemExit(f"missing exact guest image: {image}")
            cmd = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max",
                   "-smp", "1", "-m", "128M", "-icount", "shift=3,align=off,sleep=off",
                   "-display", "none", "-monitor", "none", "-serial", f"file:{log}",
                   "-no-reboot",
                   "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image)]
            trace = Path("build") / f"guest-pit-{fixture}-{machine}-{case}.trace"
            if case == "ok" or fixture in ("rx", "fd", "fd-syscall", "fd-read-abi", "fd-native-admit", "fd-native-copy", "fd-checked-copy", "fd-transition-copy", "fd-snapshot-copy", "fd-post-snapshot-copy"):
                trace.unlink(missing_ok=True)
                cmd.extend(["-d", "int", "-D", str(trace)])
            log.unlink(missing_ok=True)
            try:
                result = subprocess.run(cmd, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, timeout=15, check=False)
            except subprocess.TimeoutExpired as exc:
                raise SystemExit(f"{machine}/{case}: timed out; see {log}; QEMU: {exc.output!r}") from exc
            serial = log.read_bytes() if log.is_file() else b""
            markers = [line for line in serial.splitlines() if b"HIA PIT CR3 " in line]
            if result.returncode != expected or markers != [marker]:
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; "
                                 f"serial: {serial!r}; QEMU: {result.stdout!r}")
            if fixture == "rx":
                proof = f"; {verify_rx_trace(trace, case)}"
            elif fixture in ("fd", "fd-syscall", "fd-read-abi", "fd-native-admit", "fd-native-copy", "fd-checked-copy", "fd-transition-copy", "fd-snapshot-copy", "fd-post-snapshot-copy"):
                elf = Path("build") / f"guest-pit-{fixture}-{case}.elf"
                proof = "; " + verify_fd_trace(trace, elf, case, syscall=fixture != "fd",
                                              read_abi=fixture in ("fd-read-abi", "fd-native-admit", "fd-native-copy", "fd-checked-copy", "fd-transition-copy", "fd-snapshot-copy", "fd-post-snapshot-copy"),
                                              native_admit=fixture in ("fd-native-admit", "fd-native-copy", "fd-checked-copy", "fd-transition-copy", "fd-snapshot-copy", "fd-post-snapshot-copy"),
                                              native_copy=fixture in ("fd-native-copy", "fd-checked-copy", "fd-transition-copy", "fd-snapshot-copy", "fd-post-snapshot-copy"),
                                              native_snapshot=fixture in ("fd-snapshot-copy", "fd-post-snapshot-copy"),
                                              native_post_snapshot=fixture == "fd-post-snapshot-copy")
            else:
                proof = f"; {verify_trace(trace)}" if case == "ok" else ""
            print(f"{machine}/{case}: exit {expected}; {marker.decode('ascii')}{proof}")


if __name__ == "__main__":
    main(*sys.argv[1:])
