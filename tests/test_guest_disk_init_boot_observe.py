#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the five-site boot migration with real user entry and exec refusal."""
import argparse
from hashlib import sha256
import concurrent.futures
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_native_callback as native_callback
import bootflow_contract as boot
from disk_init_boot_observe import SOURCE, SYMBOL, digest, require
from disk_init_boot_observe_fixture import ENTRY, disk, init_elf, qemu_args
from disk_init_fault_controls_guest_evidence import TRACE
from disk_init_strict_qmp_transport import QMP, bound_journal, physical_words, strict_json
from virtio_blk_legacy_support import elf

LOW_MEMORY = {"low-admit": "12288K", "low-claim": "12440K"}
ENOMEM = 2**64 - 12
OUTCOME = "stop_outcome_returned"
STOP = "native_disk_init_stop_start"
REPORT = "native_disk_init_stop_report"
EXEC = "native_disk_init_exec_result"
FETCH = "native_disk_init_exec_fetch"
PARSER = "native_disk_exec_parser"
ELF_PREPARE = "native_disk_init_exec_prepare"
MISSING = "missing-init"
MISSING_VFS = "missing-vfs"
IMPORT_COPY = "import_request_copy"
IMPORT_SLOT = "import_request_slot"
ENOENT = 2**64 - 2
ADMIT = "native_disk_init_memory_admit"
CAPTURE = "native_disk_init_capture_admit"
FAULT_CAPTURE = "native_disk_init_fault_capture"
FAULTCALL = "faultcall_arguments_site"
STOPVECTOR = "stopvector_site"
HALTSTOP = "stop_transfer_site"
CALLBACK_EXIT = "native_disk_init_callback_exit"
FRAMECALL = "native_disk_init_callback_frame"
INGRESS = "callback_ingress_arguments_site"
FRAMEVECTOR = "callback_framevector_site"
FRAMEPAIR = "callback_framepair_site"
HALTFRAME = "callback_halt_site"
FRAMETAIL = "callback_transfer_site"
DIRECT_FRAME = "callback_direct_site"
BOOT_TABLES = "boot_tables_ready"
BOOT_RECORDS = "boot_records_verified"
EARLY_RECORDS = "early_records_site"
import disk_init_boot_view as view
BOOTVIEW = "resident_boot_view"
START32 = "start32_bytes"
BOOT_ARGUMENTS = "bootflow_words"
BOOTVECTOR = "bootvector_site"
BOOTPAIR = "bootpair_site"
BOOTTAIL = "boot_transfer_site"
TRAP_STUBS = "trap_stubs_start"
BRIDGE = "native_disk_init_usercopy_frame"
FRAME_OBSERVER = "native_disk_init_callback_observe"
DISPATCH = "native_disk_init_callback_dispatch"
PUBLISH_EXIT = "native_disk_init_exit_publish"
FINISH = "native_disk_init_callback_finish"
RESUME = "getpid-exit"
EXIT_CASES = ("exit", RESUME)
REGISTER_FAULT = "ud2-registers"
FAULT_CASES = ("ud2", REGISTER_FAULT)
USER_CASES = (*EXIT_CASES, *FAULT_CASES)

# MOVABS register numbering and the final memory order are independent
# oracles. RSP stays on the user stack selected by the loader.
GPR_NUMBERS = ("RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
               *(f"R{i}" for i in range(8, 16)))
FAULT_SLOTS = (*(f"R{i}" for i in range(15, 7, -1)), "RBP", "RDI", "RSI", "RDX", "RCX", "RBX", "RAX")


def fault_gprs(case):
    return {name: (0xA180709004030201 | (number << 48)) if case == REGISTER_FAULT else 0
            for number, name in enumerate(GPR_NUMBERS) if name != "RSP"}


def register_stimulus():
    values = fault_gprs(REGISTER_FAULT)
    return b"".join(struct.pack("<BBQ", 0x48 + (i >> 3), 0xb8 + (i & 7), values[name])
                    for i, name in enumerate(GPR_NUMBERS) if name in values) + bytes.fromhex("0f0b")


PHASE = "boot_resources_owns_phase"
HANDOFF = "native_disk_init_timer_handoff"
READY = "native_disk_init_prepare_user"
ENTRYCALL = "native_disk_init_user_entry"
ARCH_ENTER = "native_enter_user"
LAUNCH = "launch_arguments_site"
SYSCALL_SETUP = "native_disk_init_syscall_start"
TIMER = "native_disk_init_timer_start"
DESCRIPTOR = "native_disk_init_descriptor_activate"
EARLY = "native_disk_init_descriptor_admit"
EARLY_START = "native_disk_init_early_start"
PIPELINE = "native_disk_init_pipeline"
BOOTFLOW = "native_disk_init_bootflow"
DESCRIPTOR_START = "native_disk_init_descriptor_start"
TABLES = "native_disk_init_descriptor_tables"
IDT = "native_disk_init_idt_activate"
TSS = "native_disk_init_tss_activate"
SNAPSHOT = "native_disk_init_snapshot_import"
SNAPSHOT_VIEWS = "native_disk_init_snapshot_views"
IMPORT = "ext2_vfs_import"
SHORT = "short-disk"
EINVAL = 2**64 - 22
LOADER = "native_disk_init_loader_context"
PAGES_LOADER = "native_disk_init_pages_loader"
IMAGE_PREPARE = "native_disk_init_image_prepare"
PAGES = "native_disk_init_pages_start"
VIEWS_LOADER = "native_disk_init_loader_views"
CONTEXT_COPY = "context_request_copy"
CONTEXT = "native_disk_init_context_start"
USER_CONTEXT = "native_disk_init_user_context"
ANON = "native_disk_init_anon_stack"
INIT = "native_disk_init_anon_init"
OWNERSHIP = "native_disk_init_anon_ownership"
STACK = "native_disk_init_stack_start"
STACK_PAGE = "native_disk_exec_stack"
USER_RSP = 0x40002F40
RESOURCES = "native_disk_init_boot_resources"
MEMORY = "native_disk_init_memory_paging"
ALLOCATE = "native_disk_init_memory_start"
PMM = "native_disk_init_pmm"
CLAIM = "native_disk_init_user_memory_claim"
PUBLISH = "native_disk_init_paging_start"
ACTIVATE = "native_disk_init_device_activate"
RELOAD = "native_disk_init_cr3_reload"
PIC = "native_disk_init_pic_mask_all"
PREPARE = "native_disk_init_device_prepare"
EVENTS = ("capture", "admitted", "handoff", "returned", "refusal")
EXPECTED = {"exit": (16, 0), "ud2": (15, 6 << 32), "bad-magic": (7, 2), "dynamic": (7, 2**64 - 8)}


def stimulus(case):
    # exit(42), followed by UD2 if the guest ever returns.
    code = bytes.fromhex("0f0b" if case in FAULT_CASES else "bf 2a000000 b8 3c000000 0f05 0f0b")
    if case == RESUME:
        # getpid(), then exit(42) iff the restored userspace frame carries PID 1.
        # Any other result skips the 12-byte exit sequence and reaches UD2.
        code = bytes.fromhex("b8 27000000 0f05 4883f801 750c") + code
    if case == REGISTER_FAULT:
        code = register_stimulus()
    program = bytearray(init_elf(code))
    if case == "bad-magic":
        program[0] = 0
    elif case == "dynamic":
        struct.pack_into("<H", program, 16, 3)
    image = disk(program)
    if case == MISSING:
        require(image.count(b"init") == 1, "init directory entry is ambiguous")
        return image.replace(b"init", b"none", 1)
    if case == MISSING_VFS:
        require(image.count(b"alpha.bin") == 1, "VFS directory entry is ambiguous")
        return image.replace(b"alpha.bin", b"other.bin", 1)
    return image[:-512] if case == SHORT else image


def compact12_trace(s, kind, before, status):
    if "compact12_" + kind not in s:
        return []
    return [
        ("", dict(RIP=s["compact12_" + kind], RSP=before - 88, RBP=before - 16,
                  RDI=before - 80, RSI=before - 32)),
        (CLAIM if kind == "claim" else "ext2_vfs_import",
         dict(RIP=s["compact12_" + kind + "_return"], RSP=before - 80, RBP=before - 16, RAX=status)),
    ]


def compact14_trace(s, kind, before, status):
    if "compact14_" + kind not in s:
        return []
    return [
        ("", dict(RIP=s["compact14_" + kind], RSP=before - 88, RBP=before - 16,
                  RDI=before - 80, RSI=before - 32)),
        *(ownership_span_trace(s, before) if kind == "ownership" else []),
        (PARSER if kind == "parser" else OWNERSHIP,
         dict(RIP=s["compact14_" + kind + "_return"], RSP=before - 80, RBP=before - 16, RAX=status)),
    ]


def ownership_span_trace(s, before):
    if "span_scanner" not in s:
        return []
    # The private checker scans the pristine pool, the initial claim
    # and the staged metadata in order. Each successful scan returns 1.
    import disk_init_ownership_spans as spans
    root, scan = s["compact14_ownership"], s["span_scanner"]
    owner_debt, scan_debt = (400, 384) if "block14_ownership" in s else (3856, 608)
    checker = before - 80 - 16 - owner_debt
    child = checker - 16 - scan_debt
    cpu = dict(CR3=s["pml4"], EFER=0xD00)
    rows = []
    for end in spans.RETURNS:
        rows.extend([
            ("", dict(RIP=scan, RSP=checker - 8, RBP=before - 96, RDI=checker, RSI=checker + 224, **cpu)),
            ("", dict(RIP=root + spans.ENTRIES["span_header"][0], RSP=child - 8,
                      RBP=checker - 16, RDI=child, RSI=child + 224, **cpu)),
            ("", dict(RIP=root + 0x57cf, RSP=child, RBP=checker - 16, RDX=child + 224, RAX=1, **cpu)),
            ("", dict(RIP=root + end, RSP=checker, RBP=before - 96, RDX=checker + 224, RAX=1, **cpu)),
        ])
    return rows


def pmm_private(s, kind, name, before):
    return [
        ("", dict(RIP=s["pmm_" + kind + "_private"], RSP=before - 88, RBP=before - 16,
                  RDI=before - 80, RSI=before - 32)),
        (name, dict(RIP=s["pmm_" + kind + "_private_return"], RSP=before - 80, RBP=before - 16, RAX=0)),
    ]


def pmm_trace(s, before, refusal, *, claim=False, board="pc"):
    if "pmm_coordinator_private" not in s:
        return []
    import disk_init_compact_pmm as pmm
    _, discover, pages = pmm.SYMBOLS
    # One packed arena. Low-memory admission leaves five pages, and
    # the regular map leaves 13,279 pages. Both boards reserve 128 KiB.
    used = 105 if refusal else 1764
    request_bytes = {"pc": 248, "q35": 296}[board]
    rows = []

    def invoke(kind, name, caller, returned, **values):
        rows.extend([
            (name, dict(RIP=s[name], RSP=caller - 8, CR3=s["pml4"], **values)),
            *pmm_private(s, kind, name, caller),
            ("", dict(RIP=returned, RSP=caller, RAX=0)),
        ])

    if claim:
        # Check availability, allocate six pages, then check the final count.
        if not refusal:
            frames = (576, 816, 416, 464) if "block12_claim" in s else (1456, 2192, 416, 768)
            stage = before - 80 - sum(frames)
            root = s["user_memory_work"]
            for _ in range(8):
                invoke("pages", pages, stage, s["compact12_claim"] + 32119, RDI=root + 256,
                       RSI=32, RDX=root + 288, RCX=24, R8=root + 320, R9=used)
        return rows
    entry, leave = pmm_private(s, "coordinator", PMM, before)
    rows.append(entry)
    coordinator, stage_debt = (464, 704) if "block12_pmm" in s else (896, 1600)
    stage = before - (80 + coordinator + stage_debt + 416)
    root = s["pmm_work"]
    # Size the arenas, initialize the measured extent, count free pages.
    for capacity in (4096, used):
        invoke("discover", discover, stage - 752, s["pmm_discover_return"], RDI=root + 128,
               RSI=request_bytes, RDX=root + 4320, RCX=32, R8=root + 4416, R9=capacity)
    invoke("pages", pages, stage - 448, s["pmm_pages_return"], RDI=root + 4352,
           RSI=32, RDX=root + 4384, RCX=24, R8=root + 4416, R9=used)
    rows.append(leave)
    return rows


def allocation_trace(s, before, refusal, *, board="pc"):
    caller = before - (80 + 976)
    claim = compact12_trace(s, "claim", caller, ENOMEM if refusal else 0)
    claim[1:1] = pmm_trace(s, caller, refusal, claim=True, board=board)
    return [
        (PMM, dict(RIP=s[PMM], RSP=caller - 8, RDI=s["boot_work"], RSI=16384,
                   RDX=s["pmm_work"], RCX=12288, R8=s["pmm_metadata"], R9=4096)),
        *pmm_trace(s, caller, refusal, board=board),
        ("", dict(RIP=s["memory_pmm_return"], RSP=caller, RAX=0)),
        (CLAIM, dict(RIP=s[CLAIM], RSP=caller - 8, RDI=s["pmm_work"], RSI=12288,
                     RDX=s["pmm_metadata"], RCX=4096, R8=s["user_memory_work"], R9=12288)),
        *claim,
        ("", dict(RIP=s["memory_claim_return"], RSP=caller, RAX=ENOMEM if refusal else 0)),
    ]


DIRECT_TRAPS = "trap_direct_end"


def terminal_stop(s):
    return DIRECT_TRAPS in s or HALTSTOP in s


def fault_gate(s):
    return DIRECT_TRAPS in s or (HALTSTOP in s and s[HALTSTOP] == s.get("fatal_trap"))


def shared_fault(s):
    return FAULTCALL in s or fault_gate(s)


def stop_vector(s):
    return STOPVECTOR in s or fault_gate(s)


def has_stop(s):
    return OUTCOME in s or BOOTTAIL in s


def bootflow_caller(s):
    return s["boot_top"] - (0 if boot.vectored(s) else 80)


def boot_private_size(s):
    return 416 if BOOTPAIR in s or BOOTTAIL in s else 928


def bootflow_top(s):
    return bootflow_caller(s) - (64 if BOOTVIEW in s else 208) - 16 - boot_private_size(s) if BOOTFLOW in s else s["boot_top"]


def bootflow_trace(s):
    top, end = bootflow_caller(s), s["__kernel_end"]
    incoming = top if BOOTTAIL in s else top - 8
    if boot.rooted(s):
        # The first long-mode block observes the freshly installed CR0
        # in EAX. No caller-supplied vector pointer is consumed.
        arguments = dict(RAX=0x80010011, CS=24, DS=16, ES=16, SS=16)
    elif boot.vectored(s):
        arguments = dict(RDI=s[BOOT_ARGUMENTS])
    else:
        arguments = dict(RDI=0, RSI=s["user_context_request"], RDX=end, RCX=0x5DF000 - end, R8=s["gdt"], R9=184320)
        # The earlier immediate pushes left the first stack argument in R10.
        if BOOT_ARGUMENTS not in s:
            arguments.update(R10=s["user_context"])
    if BOOTVIEW in s:
        return [
            (BOOTFLOW, dict(RIP=s[BOOTFLOW], RSP=incoming, **arguments, CR3=s["pml4"], EFER=0xD00)),
            ("", dict(RIP=s["bootflow_private"], RSP=top - 72, RBP=top - 8, RDI=s[BOOT_ARGUMENTS],
                      RSI=top - 56, RAX=s["stop_words"], CR3=s["pml4"], EFER=0xD00, CS=24, DS=16, ES=16, SS=16)),
        ]
    return [
        (BOOTFLOW, dict(RIP=s[BOOTFLOW], RSP=incoming, **arguments, CR3=s["pml4"], EFER=0xD00)),
        ("", dict(RIP=s["bootflow_private"], RSP=top - 216, RBP=incoming - 8, RDI=top - 208,
                  RSI=incoming - 72, RAX=54521856, CR3=s["pml4"], EFER=0xD00,
                  **(dict(CS=24, DS=16, ES=16, SS=16) if boot.rooted(s) else {}))),
    ]


def bootflow_return(s, status):
    top = bootflow_caller(s)
    pair = BOOTPAIR in s
    tag = int(status == 0)
    if BOOTVIEW in s:
        return [(BOOTFLOW, dict(RIP=s["bootflow_private_return"], RSP=top - 64, RBP=top - 8,
                               CR3=s["pml4"], RAX=tag, RDX=top - 56))]
    if BOOTTAIL in s:
        # The private result is the only return. STOP observes both lanes after LEAVE.
        return [(BOOTFLOW, dict(RIP=s["bootflow_private_return"], RSP=top - 208, RBP=top - 8,
                               CR3=s["pml4"], RAX=tag, RDX=top - 72))]
    private = dict(RAX=tag, RDX=top - 80) if pair else dict(RAX=status)
    public = dict(RAX=status, RDX=tag) if pair else dict(RAX=status)
    return [
        (BOOTFLOW, dict(RIP=s["bootflow_private_return"], RSP=top - 208, RBP=top - 16,
                        CR3=s["pml4"], **private)),
        ("", dict(RIP=s["bootflow_call_return"], RSP=top, CR3=s["pml4"], **public)),
    ]


def pipeline_top(s):
    if BOOTFLOW in s:
        return bootflow_top(s)
    # Eight stack words, a 176-byte public export, a 656-byte private
    # frame and the two return addresses and saved frame pointers.
    return s["boot_top"] - (64 + 192 + 672 if PIPELINE in s else 0)


def pipeline_trace(s):
    top = s["boot_top"] - 64
    end = s["__kernel_end"]
    return [
        (PIPELINE, dict(RIP=s[PIPELINE], RSP=top - 8, RDI=0, RSI=s["user_context_request"],
                        RDX=end, RCX=0x5DF000 - end, R8=s["gdt"], R9=184320, R10=s["startup"],
                        CR3=s["pml4"], EFER=0xD00)),
        ("", dict(RIP=s["pipeline_private"], RSP=top - 200, RBP=top - 16, RDI=top - 192,
                  RSI=top - 80, RAX=20480, CR3=s["pml4"], EFER=0xD00)),
    ]


def pipeline_return(s, status):
    if BOOTFLOW in s:
        return bootflow_return(s, status) if status else []
    top = s["boot_top"] - 64
    return [
        (PIPELINE, dict(RIP=s["pipeline_private_return"], RSP=top - 192, RBP=top - 16,
                        RAX=status, CR3=s["pml4"])),
        ("", dict(RIP=s["pipeline_call_return"], RSP=top, RAX=status, CR3=s["pml4"])),
    ] if PIPELINE in s else []


def early_top(s):
    # Four stack words, a 144-byte export wrapper and a 480-byte HIA frame.
    return pipeline_top(s) - (32 + 160 + 496 if EARLY_START in s else 0)


def early_return(s, status):
    rows = [("", dict(RIP=s["early_start_call_return"], RSP=pipeline_top(s) - 32,
                      RAX=status, CR3=s["pml4"]))] if EARLY_START in s else []
    return rows + (pipeline_return(s, status) if status else [])


def startup_trace(s, *, memory_refusal=False, board="pc"):
    top = early_top(s)
    combined = RESOURCES in s
    owner_bytes = 1552 if PHASE in s else 1504
    rows = []
    if combined:
        rows.append((RESOURCES, dict(RIP=s[RESOURCES], RSP=top - 8, RDI=s["boot_request"], RSI=184240,
                                     RDX=s["paging_receipt"], RCX=464, R8=0x5F0000, R9=256)))
    if MEMORY in s:
        rows.append((MEMORY, dict(RIP=s[MEMORY], RSP=top - 8, RDI=s["boot_request"], RSI=184240,
                                  RDX=s["pmm_init_state"], RCX=32, R8=s["paging_receipt"], R9=32)))
    if MEMORY in s or combined:
        # Include the native export, owner and both return addresses.
        before = top - (owner_bytes if combined else 1232)
        rows.extend([
            (ALLOCATE, dict(RIP=s[ALLOCATE], RSP=before - 8, RDI=s["boot_work"], RSI=16384,
                            RDX=s["pmm_metadata"], RCX=61504, R8=s["pmm_init_state"], R9=32)),
            *(allocation_trace(s, before, memory_refusal, board=board) if "memory_pmm_return" in s else []),
            ("", dict(RIP=s["allocate_return"], RSP=before, RAX=ENOMEM if memory_refusal else 0)),
            (PUBLISH, dict(RIP=s[PUBLISH], RSP=before - 8, RDI=s["boot_request"], RSI=184240,
                           RDX=s["paging_receipt"], RCX=32)),
            ("", dict(RIP=s["publish_return"], RSP=before, RAX=0)),
        ])
    if MEMORY in s:
        rows.append(("", dict(RIP=s["memory_paging_call_return"], RSP=top, RAX=0)))
    if ACTIVATE in s:
        rows.append((ACTIVATE, dict(RIP=s[ACTIVATE], RSP=top - 8, RDI=s["paging_reload_state"],
                                    RSI=32, RDX=s["exec_fetch_context"], RCX=512, R8=0x5F0000, R9=256)))
    if ACTIVATE in s or combined:
        root = s["pml4"]
        # The Snap-call body also holds the two views through the disk read.
        outer = top - (owner_bytes if combined else 128) - (1120 if SNAPSHOT_VIEWS in s else 1040)
        inner = outer - 1120
        returned = "boot_resources_call_return" if combined else "device_activate_call_return"
        rows.extend([
            (RELOAD, dict(RIP=s[RELOAD], RSP=inner - 8, RDI=root, RSI=root, RDX=32, CR3=root)),
            ("", dict(RIP=s["reload_return"], RSP=inner, RAX=0, CR3=root)),
            (PIC, dict(RIP=s[PIC], RSP=inner - 8, CR3=root)),
            ("", dict(RIP=s["pic_return"], RSP=inner, RAX=0, CR3=root)),
            (PREPARE, dict(RIP=s[PREPARE], RSP=outer - 8, RDI=s["exec_fetch_context"],
                           RSI=512, RDX=0x5F0000, RCX=256, CR3=root)),
            ("", dict(RIP=s["prepare_return"], RSP=outer, RAX=0)),
        ])
        if SNAPSHOT_VIEWS not in s or memory_refusal:
            rows.append(("", dict(RIP=s[returned], RSP=top, RAX=0)))
    return rows


def check_ready_slots(s, words):
    require(words == [s[native_callback.name(s)], s["native_syscall_capture"]], "prepared entry points differ")


def handoff_trace(s):
    top = bootflow_top(s) - (2384 if READY in s else 0) - (816 if ENTRYCALL in s else 0)
    fixed = "timer_fixed_roots" in s
    if LAUNCH in s:
        # Include the ABI wrapper and every private frame above each terminal.
        setup, active = top - 1168, top - 3088
        before = dict(CR3=s["pml4"], EFER=0xD00)
        after = dict(CR3=s["pml4"], EFER=0xD01)
        rows = [
            (HANDOFF, dict(RIP=s[HANDOFF], RSP=top - 8, RDI=s["timer_start_state"], RSI=16,
                           RDX=s["runtime_state"], RCX=512, R8=s[native_callback.name(s)],
                           R9=s["native_syscall_capture"], **before)),
            (SYSCALL_SETUP, dict(RIP=s[SYSCALL_SETUP], RSP=setup - 8, RDI=s["gs_descriptor"],
                                 RSI=s[native_callback.name(s)], RDX=s["syscall_top"], RCX=s["gdt"],
                                 R8=s["native_syscall_capture"], **before)),
            ("", dict(RIP=s["launch_syscall_return"], RSP=setup, RAX=0, **after)),
            (TIMER, dict(RIP=s[TIMER], RSP=active - 8, RDI=s["irq_state"],
                         RSI=s["gs_descriptor"], RDX=s["irq_top"], **after)),
            ("", dict(RIP=s["timer_terminal_return"], RSP=active, RAX=0, **after)),
            ("", dict(RIP=s["ready_launch_return" if READY in s else "timer_handoff_call_return"],
                      RSP=top, RAX=0, **after)),
        ]
        if ENTRYCALL in s:
            prepared = bootflow_top(s) - 816
            entry = prepared - 720
            registers = {name: 0 for name in ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP",
                                               "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15")}
            rows.extend([
                ("", dict(RIP=s["entry_prepare_return"], RSP=prepared, RAX=0, **after)),
                (ARCH_ENTER, dict(RIP=s[ARCH_ENTER], RSP=entry - 8, RDI=s["initial_frame"], **after)),
                ("", dict(RIP=s[ARCH_ENTER] - 30, RSP=entry - 720, RAX=s["initial_frame"], **after)),
                ("", dict(RIP=ENTRY, RSP=USER_RSP, RFL=0x202, CPL=3, **registers, **after)),
            ])
        elif READY in s:
            rows.append(("", dict(RIP=s["timer_handoff_call_return"], RSP=s["boot_top"], RAX=0, **after)))
        return rows
    # The fixed caller drops two scalar parameters from two nested frames.
    before = top - (2032 if fixed else 2096)
    inputs = {} if fixed else dict(R8=s["irq_state"], R9=s["gs_descriptor"])
    return [
        (HANDOFF, dict(RIP=s[HANDOFF], RSP=top - 8, RDI=s["timer_start_state"], RSI=16,
                       RDX=s["runtime_state"], RCX=512, **inputs)),
        (TIMER, dict(RIP=s[TIMER], RSP=before - 8, RDI=s["irq_state"],
                     RSI=s["gs_descriptor"], RDX=s["irq_top"])),
        ("", dict(RIP=s["timer_terminal_return"], RSP=before, RAX=0)),
        ("", dict(RIP=s["timer_handoff_call_return"], RSP=top, RAX=0)),
    ]


def early_record_trace(s):
    if EARLY_RECORDS not in s:
        return []
    start = s["early_start_private"]
    parent = early_top(s)
    installer = parent - 896
    initial = dict(CR3=s["pml4"], EFER=0xD00)
    rows = [("", dict(RIP=start + 0x4e6, RSP=parent - 8, RDI=parent, RSI=parent + 80, **initial))]
    for function, returned in ((0xb0e, 0x867), (0xc8a, 0x916), (0x181d, 0x9c5), (0x1c3e, 0xa74)):
        rows.append(("", dict(RIP=start + function, RSP=installer - 8, RDI=installer, RSI=installer + 80,
                              **initial)))
        rows.append(("", dict(RIP=start + returned, RSP=installer, **initial)))
    rows.append(("", dict(RIP=start + 0x141, RSP=parent, **initial)))
    return rows


def descriptor_trace(s):
    top = early_top(s) - (1440 if EARLY in s else 0)
    # Wrapper and owner use 128 + 1168 bytes. The table constructor is
    # reached through two more frames. Activation uses a private body.
    owner = top - 1296
    provider = owner - 1264
    active = owner - 1104
    addresses = dict(RDI=s["descriptor_request"], RDX=s["idt"], R8=s["gdt"], R9=72)
    rows = [
        (DESCRIPTOR, dict(RIP=s[DESCRIPTOR], RSP=top - 8, RSI=2136, RCX=4248, **addresses)),
        (DESCRIPTOR_START, dict(RIP=s[DESCRIPTOR_START], RSP=owner - 8, RSI=2128, RCX=4216, **addresses)),
        (TABLES, dict(RIP=s[TABLES], RSP=provider - 8, RSI=2128, RCX=4200, **addresses)),
        ("", dict(RIP=s["descriptor_tables_return"], RSP=provider, RAX=0)),
        ("", dict(RIP=s["descriptor_start_return"], RSP=owner, RAX=0)),
        (IDT, dict(RIP=s[IDT], RSP=active - 8, RDI=s["idt_ptr"])),
        ("", dict(RIP=s["descriptor_idt_return"], RSP=active, RAX=0)),
        (TSS, dict(RIP=s[TSS], RSP=active - 8, RDI=32)),
        ("", dict(RIP=s["descriptor_tss_return"], RSP=active, RAX=0)),
        ("", dict(RIP=s["early_descriptor_return" if EARLY in s else "descriptor_activate_call_return"],
                  RSP=top, RAX=0)),
    ]
    if EARLY in s:
        end = s["__kernel_end"]
        rows.insert(0, (EARLY, dict(RIP=s[EARLY], RSP=early_top(s) - 8, RDI=0, RSI=s["user_context_request"],
                                    RDX=end, RCX=0x5DF000 - end, R8=s["gdt"], R9=184320,
                                    CR3=s["pml4"], EFER=0xD00)))
    if EARLY_START in s:
        caller = pipeline_top(s) - 32
        end = s["__kernel_end"]
        last = dict(RAX=256, RBP=pipeline_top(s) + 656) if PIPELINE in s else dict(R10=s["paging_receipt"])
        if BOOTFLOW in s:
            last = dict(RAX=256, RBP=bootflow_top(s) + boot_private_size(s))
        rows[:0] = [
            (EARLY_START, dict(RIP=s[EARLY_START], RSP=caller - 8, RDI=0, RSI=s["user_context_request"],
                               RDX=end, RCX=0x5DF000 - end, R8=s["gdt"], R9=184320, **last,
                               CR3=s["pml4"], EFER=0xD00)),
            ("", dict(RIP=s["early_start_private"], RSP=caller - 168, RBP=caller - 16, RDI=caller - 160,
                      RSI=caller - 80, RAX=256, CR3=s["pml4"], EFER=0xD00)),
        ] + early_record_trace(s)
    if BOOTFLOW in s:
        return bootflow_trace(s) + rows
    return pipeline_trace(s) + rows if PIPELINE in s else rows


def check_descriptor_registers(block, symbols, index):
    index -= int(EARLY in symbols) + 2 * (EARLY_START in symbols) + 2 * (PIPELINE in symbols or BOOTFLOW in symbols)
    index -= 10 if EARLY_RECORDS in symbols else 0
    expected_idt = (symbols["idt"], 4095) if index >= 6 else (0, 1023)
    expected_tr = (32, symbols["tss"], 103) if index >= 8 else (0, 0, 65535)
    for name, expected in (("GDT", (symbols["gdt"], 71)), ("IDT", expected_idt), ("TR", expected_tr)):
        rows = re.findall(r"^" + name + r" *= *(.+)$", block, re.M)
        require(len(rows) == 1 and tuple(int(word, 16) for word in rows[0].split()[:len(expected)]) == expected,
                f"unexpected {name} register at boundary {index}")


def startup_driver_trace(s, before):
    if "initialize_entry" not in s:
        return []
    direct = "snapshot_begin_entry" in s
    if s.get("_slot_snapshot"):
        reader = before - 960
        driver = reader - (688 if direct else 928)
        stage = driver - 672
    else:
        reader = before - (2080 if "snapshot_copy_entry" in s else 2464 if direct else 2704)
        driver = reader - (768 if direct else 1792)
        stage = driver - 768

    def enter(name, top, base):
        return ("", dict(RIP=s[name + "_entry"], RSP=top - 8, RBP=base - 16,
                         RDI=top, RSI=top + 512, CR3=s["pml4"]))

    def leave(name, top, base, code=0):
        return ("", dict(RIP=s[name + "_return"], RSP=top, RBP=base - 16,
                         RAX=code, CR3=s["pml4"]))

    rows = [enter("initialize", driver, reader),
            enter("snapshot_probe", stage, driver), leave("snapshot_probe", stage, driver, 0xc000),
            enter("snapshot_negotiate", stage, driver), leave("snapshot_negotiate", stage, driver),
            enter("snapshot_activate", stage, driver), leave("snapshot_activate", stage, driver),
            leave("initialize", driver, reader)]
    if direct:
        return [enter("snapshot_begin", reader, before), *rows, leave("snapshot_begin", reader, before)]
    return rows


def snapshot_trace(s, short=False):
    top = early_top(s)
    # kernel-tlb uses separate argument and result areas for its private calls.
    views = SNAPSHOT_VIEWS in s
    name = SNAPSHOT_VIEWS if views else SNAPSHOT
    root = top - (1552 if PHASE in s else 1504) - 1120 if views else top
    # The pinned wrapper takes 128 bytes. Count both call prologues
    # and the measured f0 frame, 832 or 1152 bytes for the view ABI.
    before = root - (992 if s.get("_slot_snapshot") else 1312 if views else 1152)
    device = dict(RDX=0x5F0000, RCX=256, CR3=s["pml4"]) if views else {}
    result = EINVAL if short else 0
    calls = [
        (name, dict(RIP=s[name], RSP=root - 8, RDI=s["runtime_state"], RSI=512, **device)),
        ("", dict(RIP=s["snapshot_private"], RSP=before - 8, RDI=before, RSI=before + 512)),
        *startup_driver_trace(s, before),
        ("", dict(RIP=s["snapshot_private_return"], RSP=before, RAX=result)),
    ]
    if views:
        calls.append(("", dict(RIP=s["snapshot_views_return"], RSP=root, RAX=result, CR3=s["pml4"])))
    end = "boot_resources_call_return" if views else "snapshot_import_call_return"
    calls.append(("", dict(RIP=s[end], RSP=top, RAX=result)))
    calls.extend(early_return(s, result))
    if not short and IMPORT_COPY not in s:
        top = s["boot_top"]
        calls.extend([
            (IMPORT, dict(RIP=s[IMPORT], RSP=top - 8, RDI=s["DISK"], RSI=4194304,
                          RDX=s["import_request"], RCX=107, R8=s["state"], R9=9024)),
            ("", dict(RIP=s["import_call_return"], RSP=top, RAX=0)),
        ])
    return calls


def image_top(s):
    return pipeline_top(s) - (368 if BOOTFLOW in s and BOOTVIEW not in s else 0)


def image_return(s, status):
    rows = [("", dict(RIP=s["image_prepare_call_return"], RSP=image_top(s) - 16,
                      RAX=status, CR3=s["pml4"]))] if IMAGE_PREPARE in s else []
    if BOOTFLOW in s:
        top = bootflow_top(s)
        if BOOTVIEW not in s:
            rows.append(("", dict(RIP=s["bootflow_image_return"], RSP=top, RBP=top + boot_private_size(s), RAX=status)))
        rows.extend([
            ("", dict(RIP=s["bootflow_offset"], RSP=top - 8, RBP=top + boot_private_size(s), RDI=top, RSI=top + 128)),
            ("", dict(RIP=s["bootflow_offset_return"], RSP=top, RBP=top + boot_private_size(s))),
            ("", dict(RIP=s["bootflow_check_return"], RSP=top, RBP=top + boot_private_size(s), RAX=status)),
        ])
    return rows + pipeline_return(s, status)


def page_provider_trace(s, owner):
    if "page_pages_private" not in s:
        return []
    import disk_init_block_pages as group

    def wrapper(i, top):
        key = "page_" + group.KINDS[i] + "_private"
        return (("", dict(RIP=s[key], RSP=top - 88, RBP=top - 16, RDI=top - 80, RSI=top - 32)),
                (group.SYMBOLS[i], dict(RIP=s[key + "_return"], RSP=top - 80, RBP=top - 16, RAX=0)))

    # Every private call has distinct arguments and one result cell after
    # its fourteen edge slots. The unrolled selectors all precede first fill.
    prefix = owner - 80 - 480
    plan = prefix - 432
    helper = plan - 80 - 544
    select, fill = helper - 656, helper - 752
    pages_first, pages_last = wrapper(0, owner)
    plan_first, plan_last = wrapper(1, plan)
    fill_first, fill_last = wrapper(2, fill)
    args = dict(RDI=s["startup"] + 1216, RSI=4352 + 40, CR3=s["pml4"])
    rows = [
        pages_first,
        ("", dict(RIP=s["page_prefix"], RSP=prefix - 8, RBP=owner - 96, RDI=prefix, RSI=prefix + 224)),
        (group.SYMBOLS[1], dict(RIP=s[group.SYMBOLS[1]], RSP=plan - 8, RDX=s["USER_LOAD"], RCX=20480,
                                R8=s["startup"] + 160, R9=488, **args)),
        plan_first,
    ]
    for i in range(5):
        rows.extend([
            ("", dict(RIP=s["page_select"], RSP=select - 8, RBP=helper - 16, RDI=select, RSI=select + 224)),
            ("", dict(RIP=s["page_select_return_" + str(i)], RSP=select, RBP=helper - 16, RAX=0)),
        ])
    for i in range(5):
        rows.extend([
            (group.SYMBOLS[2], dict(RIP=s[group.SYMBOLS[2]], RSP=fill - 8,
                                    RDX=s["startup"] + 480 + i * 16, RCX=16,
                                    R8=s["USER_LOAD"] + i * 4096, R9=4096, **args)),
            fill_first,
            fill_last,
            ("", dict(RIP=s["page_fill_return_" + str(i)], RSP=fill, RBP=helper - 16, RAX=0)),
        ])
    return [*rows, plan_last,
            ("", dict(RIP=s["page_plan_return"], RSP=plan, RBP=prefix - 16, RAX=0)),
            ("", dict(RIP=s["page_prefix_return"], RSP=prefix, RBP=owner - 96, RAX=0)), pages_last]


def loader_claim_trace(s, before):
    if "las_provider_entry" not in s:
        return []
    import disk_init_loader_claim as checks

    def edges(name, caller, frame, code=1):
        return (("", dict(RIP=s[name + "_entry"], RSP=caller - 8, RBP=frame - 16,
                          RDI=caller, RSI=caller + 512, CR3=s["pml4"])),
                ("", dict(RIP=s[name + "_return"], RSP=caller, RBP=frame - 16, RAX=code, CR3=s["pml4"])))

    provider = before - 864
    request = provider - 1616
    validate = request - 1952
    first, last = edges("las_provider", provider, before, 0)
    begin, end = edges("las_retire_request", request, provider)
    start, done = edges(checks.CHECK, validate, request)
    rows = [first, begin, start]
    for name in checks.GROUPS:
        rows.extend(edges(name, validate - 864, validate))
    return [*rows, done, end, last]


def pages_loader_trace(s):
    top, cr3 = exec_top(s) - (336 if IMAGE_PREPARE in s else 0), s["pml4"]
    owner = top - 1184
    before = owner - 2272
    views = dict(RDI=s["runtime_state"], RDX=s["startup"], RCX=66792, CR3=cr3)
    aliases = dict(R8=s["USER_LOAD"], R9=20480)
    return [
        (PAGES_LOADER, dict(RIP=s[PAGES_LOADER], RSP=top - 8, RSI=600, **views, **aliases)),
        (PAGES, dict(RIP=s[PAGES], RSP=owner - 8, RSI=512, **views, **aliases)),
        *page_provider_trace(s, owner),
        ("", dict(RIP=s["load_pages_return"], RSP=owner, RAX=0, CR3=cr3)),
        (VIEWS_LOADER, dict(RIP=s[VIEWS_LOADER], RSP=owner - 8, RSI=600, **views)),
        ("", dict(RIP=s["loader_private"], RSP=before - 8, RDI=before, RSI=before + 512, CR3=cr3)),
        *loader_claim_trace(s, before),
        ("", dict(RIP=s["loader_private_return"], RSP=before, RAX=0, CR3=cr3)),
        ("", dict(RIP=s["load_views_return"], RSP=owner, RAX=0, CR3=cr3)),
        ("", dict(RIP=s["pages_loader_call_return"], RSP=top, RAX=0, CR3=cr3)),
        *image_return(s, 0),
    ]


def loader_trace(s):
    if PAGES_LOADER in s:
        return pages_loader_trace(s)
    top, cr3 = s["boot_top"], s["pml4"]
    before = top - 1296
    return [
        (LOADER, dict(RIP=s[LOADER], RSP=top - 8, RDI=s["user_context_request"], RSI=80, CR3=cr3)),
        ("", dict(RIP=s["loader_private"], RSP=before - 8, RDI=before, RSI=before + 512, CR3=cr3)),
        *loader_claim_trace(s, before),
        ("", dict(RIP=s["loader_private_return"], RSP=before, RAX=0, CR3=cr3)),
        ("", dict(RIP=s["loader_context_call_return"], RSP=top, RAX=0, CR3=cr3)),
    ]


def loader_observations(read, s, entered):
    cr3 = s["pml4"]
    expected = [1, 0, int.from_bytes(b"HKLDR001", "little"), 1, cr3, 0x610000, 5, cr3, cr3, 0]
    require(read(s["loader_alias_retire_state"], 10) == (expected if entered else [0] * 10),
            "loader retirement state or receipt differs")
    if entered:
        require(read(cr3 + 12416, 5) == [0] * 5, "loader aliases remain mapped")


def anon_trace(s, page):
    top = bootflow_top(s) - (816 if ENTRYCALL in s else 0)
    context = CONTEXT_COPY in s
    if READY in s:
        top -= 816
        vm = top - 1392
        owner = vm - 960
    else:
        owner = top - (1520 if context else 1328)
        vm = owner - 1104
    provider = owner - 1536
    root = s["user_context" if context else "startup"]
    rows = [
        (ANON, dict(RIP=s[ANON], RSP=top - 8, RDI=s["runtime_state"], RSI=69584,
                    RDX=root, RCX=1680 if context else 1216, R8=page, R9=4096)),
        (INIT, dict(RIP=s[INIT], RSP=vm - 8, RDI=s["pmm_work"], RSI=12288,
                    RDX=s["user_memory_work"], RCX=12288, R8=s["system_context"], R9=40960)),
        ("", dict(RIP=s["anon_initializer_return"], RSP=vm, RAX=0)),
        (STACK, dict(RIP=s[STACK], RSP=owner - 8, RDI=s["runtime_state"], RSI=512,
                     RDX=s["startup"], RCX=88, R8=page, R9=4096)),
        (STACK_PAGE, dict(RIP=s[STACK_PAGE], RSP=provider - 8, RDI=s["stack_request"], RSI=40,
                          RDX=page, RCX=4096, R8=s["stack_receipt"], R9=16)),
        ("", dict(RIP=s["stack_page_return"], RSP=provider, RAX=0)),
        ("", dict(RIP=s["anon_stack_provider_return"], RSP=owner, RAX=0)),
    ]
    if "compact14_ownership" in s:
        # VM export, initial setup and staged owner-set check.
        stage = vm - (128 + (864 if s.get("_slot_vm_frame") else 1488) + 720)
        rows[2:2] = [
            (OWNERSHIP, dict(RIP=s[OWNERSHIP], RSP=stage - 8, RDI=s["pmm_work"], RSI=12288,
                             RDX=s["user_memory_work"], RCX=12288, R8=s["system_context"] + 12288, R9=4640)),
            *compact14_trace(s, "ownership", stage, 0),
            ("", dict(RIP=s["staged_ownership_return"], RSP=stage, RAX=0)),
        ]
    if context:
        before = owner - 1184
        rows.extend([
            (CONTEXT, dict(RIP=s[CONTEXT], RSP=owner - 8, RDI=s[CONTEXT_COPY], RSI=80,
                           RDX=root, RCX=1280)),
            (USER_CONTEXT, dict(RIP=s[USER_CONTEXT], RSP=before - 8, RDI=s[CONTEXT_COPY], RSI=80,
                                RDX=s["startup"], RCX=88, R8=root, R9=192)),
            ("", dict(RIP=s["context_constructor_return"], RSP=before, RAX=0)),
            ("", dict(RIP=s["context_provider_return"], RSP=owner, RAX=0)),
        ])
    if READY in s:
        rows.insert(0, (READY, dict(RIP=s[READY], RSP=top + 816 - 8, RDI=s["runtime_state"], RSI=69584,
                                    RDX=root, RCX=1680, R8=page, R9=4096, CR3=s["pml4"], EFER=0xD00)))
    if ENTRYCALL in s:
        rows.insert(0, (ENTRYCALL, dict(RIP=s[ENTRYCALL], RSP=bootflow_top(s) - 8, RDI=s["runtime_state"], RSI=69584,
                                        RDX=root, RCX=1680, R8=page, R9=4096, CR3=s["pml4"], EFER=0xD00)))
        if BOOTFLOW in s:
            rows[0][1].update(RAX=4096, RBP=bootflow_top(s) + boot_private_size(s))
    rows.append(("", dict(RIP=s["ready_anon_return" if READY in s else "anon_stack_call_return"], RSP=top, RAX=0)))
    return rows


def context_observations(read, s, entered):
    request = [2, s["__kernel_start"], s["__kernel_end"], s[native_callback.name(s)], s["syscall_stack"],
               s["syscall_top"], s["user_context"], 0, s["native_disk_init_timer_irq"], s["irq_state"]]
    require(read(s["user_context_request"], 10) == request, "readonly context request changed")
    require(read(s[CONTEXT_COPY], 10) == (request if entered else [0] * 10), "context request copy changed")
    require(read(s["user_context_state"], 2) == [int(entered), 0], "context receipt differs")
    descriptor = [request[i] for i in (3, 5, 8, 9)]
    frame = [0] * 15 + [ENTRY, 67, 514, USER_RSP, 59]
    require(read(s["user_context"], 24) == (descriptor + frame if entered else [0] * 24),
            "GS descriptor or initial user frame differs")


def page_observations(read, symbols, state, entered):
    require(read(symbols["loader_request_address"], 1) == [symbols["user_context_request"]],
            "unexpected request pointer")
    require(read(symbols["elf_pages_state"], 2) == [int(entered), 0], "page publication receipt differs")
    expected = 5 * int(entered)
    require(state[10:12] == [expected, expected] and state[26] == expected,
            "page plans, fills or final index differ")


def anon_observations(read, symbols, state, entered):
    if PAGES_LOADER in symbols:
        page_observations(read, symbols, state, entered)
    if LOADER in symbols or PAGES_LOADER in symbols:
        loader_observations(read, symbols, entered)
    if CONTEXT_COPY in symbols:
        context_observations(read, symbols, entered)
    require(read(symbols["anon_init_state"], 2) == [int(entered), 0], "anonymous initializer receipt differs")
    require(read(symbols["stack_receipt"], 2) == ([USER_RSP, 192] if entered else [0, 0]),
            "stack receipt differs")
    require(state[12] == int(entered) and state[22] == (USER_RSP if entered else 0), "initial stack differs")
    if not entered:
        return None
    page, = read(symbols["user_memory_work"] + 128, 1)
    require(0xC01000 <= page < 0x4000000 and page % 4096 == 0, "stack frame outside allocator window")
    pte, = read(symbols["user_pt"] + 16, 1)
    require(pte & ~0x60 == (1 << 63) | page | 7, "stack frame and user mapping differ")
    expected = [1, 0x40002FC0, 0, 0, 3, 0x40000040, 4, 56, 5, 2, 6, 4096, 9, ENTRY, 0, 0]
    expected += list(struct.unpack("<8Q", b"/bin/init".ljust(64, b"\0")))
    require(read(page + 3904, 24) == expected, "argv or auxiliary vector differs")
    return page


def boot_memory_trace(s, before, status, board):
    if "memory_owner_private" not in s:
        return []
    import disk_init_block_memory as memory
    work, end = s["boot_work"], s["__kernel_end"]
    # The two boards expose seven and nine 24-byte Multiboot records.
    size = {"pc": 168, "q35": 216}[board]

    def private(i, caller, result):
        name = "memory_" + memory.KINDS[i] + "_private"
        return [
            ("", dict(RIP=s[name], RSP=caller - 88, RBP=caller - 16, RDI=caller - 80, RSI=caller - 32)),
            (memory.SYMBOLS[i], dict(RIP=s[name + "_return"], RSP=caller - 80, RBP=caller - 16, RAX=result)),
        ]

    def call(i, caller, result, arguments):
        symbol = memory.SYMBOLS[i]
        first, last = private(i, caller, result)
        regs = dict(zip(("RDI", "RSI", "RDX", "RCX", "R8", "R9"), arguments, strict=True))
        return [(symbol, dict(RIP=s[symbol], RSP=caller - 8, CR3=s["pml4"], **regs)),
                first, last, ("", dict(RIP=s["memory_" + memory.KINDS[i] + "_return"],
                                       RSP=caller, RAX=result))]

    enter, leave = private(0, before, status)
    owner = before - (80 + 528)
    rows = call(1, owner, status, (0, 1048576, end, 0x5DF000 - end, work, 16384))
    stage = owner - (80 + 400)
    body = []
    for output in (3072, size):
        body.extend(call(2, stage - (464 + 496 + 448), 0,
                         (work + 160, size + 32, work + 3776, 24, work + 3800, output)))

    def region(debt, result=0):
        body.extend(call(3, stage - (debt + 608 + 464), result,
                         (work + 6872, size + 24, work + 9968, 16, work + 11072, 16)))

    region(352)  # Extra RAM
    for _ in range(4):
        region(624)  # Loader metadata
    for index in range(4):
        # The 12 MiB map refuses the last critical range before reservation.
        refused = index == 3 and status == ENOMEM
        region(416, 5 if refused else 0)
        if not refused:
            body.extend(call(4, stage - (416 + 720 + 464), 0,
                             (work + 9984, 48, work + 11056, 16, work + 11072, 16)))
    return [enter, *rows[:2], *body, *rows[2:], leave]


def capture_trace(s, low=False, *, board="pc"):
    top, end = early_top(s) - (1440 if EARLY in s else 0), s["__kernel_end"]
    # The public wrapper occupies 128 bytes and the private body 1,232.
    before = top - 1360
    status = ENOMEM if low else 0
    arguments = dict(RDI=0, RSI=1048576, RDX=end, RCX=0x5DF000 - end, R8=s["boot_request"], R9=184240)
    rows = [
        (CAPTURE, dict(RIP=s[CAPTURE], RSP=top - 8, **arguments)),
        (ADMIT, dict(RIP=s[ADMIT], RSP=before - 8, **arguments)),
        *boot_memory_trace(s, before, status, board),
        ("", dict(RIP=s["capture_provider_return"], RSP=before, RAX=status)),
        ("", dict(RIP=s["early_capture_return" if EARLY in s else "memory_call_return"], RSP=top, RAX=status)),
    ]
    if EARLY in s:
        rows.append(("", dict(RIP=s["memory_call_return"], RSP=early_top(s), RAX=status,
                              CR3=s["pml4"], EFER=0xD00)))
        if low:
            rows.extend(early_return(s, status))
    return rows


def import_observations(read, s, case):
    from disk_init_import_exec import request
    copied = struct.pack("<14Q", *read(s[IMPORT_COPY], 14))
    early = case in LOW_MEMORY or case == SHORT
    wanted = bytes(112) if early and IMPORT_SLOT in s else request().ljust(112, b"\0")
    require(copied == wanted, "import request bytes changed")
    success = case not in LOW_MEMORY and case not in (SHORT, MISSING_VFS)
    for offset, content in ((768, b"Alpha\n" * 37), (4880, b"Beta\n" * 41)):
        expected = [1, len(content), int.from_bytes(content[:8], "little")]
        require(read(s["state"] + offset, 3) == (expected if success else [0] * 3),
                "VFS file generation, size or prefix differs")
    require(read(s["state"] + 8992, 2) == ([3544385981132393288, 1] if success else [0, 0]),
            "VFS pin or epoch differs")


def exec_top(s):
    # Two stacked words, a 128-byte public wrapper and a 320-byte HIA frame.
    return image_top(s) - (16 + 144 + 336 if IMAGE_PREPARE in s else 0)


def request_trace(s):
    owner = exec_top(s) - 448
    caller = owner - 272
    records = caller - 592

    def entry(name, before):
        return "", dict(RIP=s[name], RSP=before - 8, RDI=before, RSI=before + 64)

    def returned(name, before):
        return "", dict(RIP=s[name + "_return"], RSP=before)

    return [
        entry("exec_initial_request", owner), entry("import_request_initialize", caller),
        entry("import_request_alpha", records), returned("import_request_alpha", records),
        entry("import_request_beta", records), returned("import_request_beta", records),
        returned("import_request_initialize", caller), returned("exec_initial_request", owner),
    ]


def parser_trace(s, fetch, missing):
    runtime = s["runtime_state"]
    # A compact wrapper, the fetch function, then fetch_stat or fetch_read.
    stat = fetch - (80 + 1776 + 256)
    read = fetch - (80 + 1776 + 224)
    rows = [
        (PARSER, dict(RIP=s[PARSER], RSP=stat - 8, RDI=s["DISK"], RSI=4194304,
                      RDX=runtime + 320, RCX=41, R8=runtime + 416, R9=48)),
        *compact14_trace(s, "parser", stat, ENOENT if missing else 48),
        ("", dict(RIP=s["fetch_stat_return"], RSP=stat, RAX=ENOENT if missing else 48)),
    ]
    if not missing:
        rows.extend([
            (PARSER, dict(RIP=s[PARSER], RSP=read - 8, RDI=s["DISK"], RSI=4194304,
                          RDX=runtime + 368, RCX=41, R8=s["elf_file"], R9=65536)),
            *compact14_trace(s, "parser", read, 4352),
            ("", dict(RIP=s["fetch_read_return"], RSP=read, RAX=4352)),
        ])
    return rows


def image_trace(s):
    entry = s[IMAGE_PREPARE]
    top = image_top(s) - 16
    last = dict(RAX=20480, RBP=pipeline_top(s) + 656) if PIPELINE in s else dict(R10=s["USER_LOAD"])
    if BOOTFLOW in s:
        last = dict(RAX=20480, RBP=image_top(s) + (416 if BOOTVIEW in s else 352))
    # QEMU traces translation-block starts. At the private call boundary
    # RAX still holds the second stacked word, the fourth view's length.
    frame = dict(RSP=top - 152, RBP=top - 16, RDI=top - 144, RSI=top - 80, CR3=s["pml4"])
    return [
        (IMAGE_PREPARE, dict(RIP=entry, RSP=top - 8, RDI=s["DISK"], RSI=4194304, RDX=s["runtime_state"],
                             RCX=83120, R8=s["startup"], R9=66792, **last, CR3=s["pml4"])),
        ("", dict(RIP=s["image_private"], RAX=20480, **frame)),
    ]


def elf_provider_trace(s, before, case, status):
    if "elf_prepare_private" not in s:
        return []
    import disk_init_block_elf as group

    def private(i, caller, result):
        key = "elf_" + group.KINDS[i] + "_private"
        return [
            ("", dict(RIP=s[key], RSP=caller - 88, RBP=caller - 16, RDI=caller - 80, RSI=caller - 32)),
            (group.SYMBOLS[i], dict(RIP=s[key + "_return"], RSP=caller - 80, RBP=caller - 16, RAX=result)),
        ]

    first, last = private(0, before, status)
    # The prepare wrapper and its single active 576-byte private frame.
    caller = before - 80 - 16 - 576
    startup = s["startup"]
    load = 2 if case == "bad-magic" else 0
    layout = 8 if case == "dynamic" else 0
    rows = [first]
    for i, result, offset, size in ((1, load, 88, 64), (2, layout, 32, 40)):
        symbol = group.SYMBOLS[i]
        rows.extend([
            (symbol, dict(RIP=s[symbol], RSP=caller - 8, RDI=s["elf_file"], RSI=4352,
                          RDX=startup, RCX=32, R8=startup + offset, R9=size, CR3=s["pml4"])),
            *private(i, caller, result),
            ("", dict(RIP=s["elf_" + group.KINDS[i] + "_return"], RSP=caller, RAX=result)),
        ])
        if result:
            break
    return [*rows, last]


def exec_trace(s, case=None):
    top, runtime = exec_top(s), s["runtime_state"]
    imported = IMPORT_COPY in s
    owner = top - 448
    fetch = owner - 400 if imported else top - 1040
    prepare = fetch - (272 + 240 + 432 + 240 if imported else 736 + 928 + 736)
    missing = case == MISSING
    status = ENOENT if missing else (EXPECTED[case][1] if case in ("bad-magic", "dynamic") else 0)
    shared = dict(RDX=runtime, RCX=512)
    rows = [(EXEC, dict(RIP=s[EXEC], RSP=top - 8, RDI=s["DISK"], RSI=4194304,
                        RDX=runtime, RCX=83120 if imported else 512, R8=s["startup"], R9=66792))]
    if IMAGE_PREPARE in s:
        rows = image_trace(s) + rows
    if IMPORT_SLOT in s:
        rows.extend(request_trace(s))
    if imported:
        result = ENOENT if case == MISSING_VFS else 0
        rows.extend([
            (IMPORT, dict(RIP=s[IMPORT], RSP=owner - 8, RDI=s["DISK"], RSI=4194304,
                          RDX=s[IMPORT_COPY], RCX=107, R8=s["state"], R9=9024)),
            *compact12_trace(s, "import", owner, result),
            ("", dict(RIP=s["exec_import_return"], RSP=owner, RAX=result)),
        ])
        if result:
            rows.append(("", dict(RIP=s["exec_result_call_return"], RSP=top, RAX=result)))
            return rows + image_return(s, result)
    rows.extend([
        (FETCH, dict(RIP=s[FETCH], RSP=fetch - 8, RDI=s["DISK"], RSI=4194304,
                     R8=s["elf_file"], R9=65536, **shared)),
        *(parser_trace(s, fetch, missing) if "fetch_stat_return" in s else []),
        ("", dict(RIP=s["exec_fetch_return"], RSP=fetch, RAX=3 if missing else 0)),
    ])
    if not missing:
        rows.extend([
            (ELF_PREPARE, dict(RIP=s[ELF_PREPARE], RSP=prepare - 8, RDI=s["elf_file"], RSI=4352,
                               R8=s["startup"], R9=152, **shared)),
            *elf_provider_trace(s, prepare, case, status),
            ("", dict(RIP=s["exec_prepare_return"], RSP=prepare, RAX=status)),
        ])
    rows.append(("", dict(RIP=s["exec_result_call_return"], RSP=top, RAX=status)))
    if status:
        rows.extend(image_return(s, status))
    return rows


def terminal_status(case):
    if case in LOW_MEMORY:
        return (1 if case == "low-admit" else 2), ENOMEM
    if case == SHORT:
        return 3, EINVAL
    if case == MISSING:
        return 5, ENOENT
    if case == MISSING_VFS:
        return 4, ENOENT
    if case == REGISTER_FAULT:
        return EXPECTED["ud2"]
    return EXPECTED["exit" if case == RESUME else case]


def callback_rsp(s):
    return s["syscall_top"] - (176 if DIRECT_FRAME in s or frame_transfer(s) else 224)


def frame_transfer(s):
    return FRAMETAIL in s or native_callback.direct(s)


def capture_views(s):
    return frame_transfer(s) and FRAMEVECTOR not in s


def frame_stack(s):
    if FRAMECALL not in s:
        return 0
    if frame_transfer(s):
        return 128 + 640
    if HALTFRAME in s:
        return 160 + 640
    if FRAMEPAIR in s:
        return 160 + 1152
    if FRAMEVECTOR in s:
        return 160 + 1168
    if INGRESS in s:
        # Two scalar arguments, the public wrapper and the private body.
        return 16 + 160 + 1168
    return 1712 if "callback_recovery_slot" in s else 1408


def early_record_samples(s):
    import disk_init_early_records as contexts
    # The runtime header and changing counters are bound by check_snapshot.
    # Limit these reads to stable words in the other three publications.
    records = contexts.expected()
    for name, words in (("anon_context", 23), ("paging_request", 4), ("namespace", 12)):
        yield s[name], list(struct.unpack_from(f"<{words}Q", records[name]))


def check_early_record_samples(read, s):
    for address, expected in early_record_samples(s):
        actual = read(address, len(expected))
        require(actual == expected, f"physical early record changed at {address:#x} ({actual})")


def boot_record_samples(s, *, entered=False):
    magic = 0x1badb002
    yield s["__kernel_start"], [magic | (3 << 32), -(magic + 3) & 0xffffffff]
    for first in range(0, 256, 32):
        values = [s["native_disk_init_irq_user" if i == 32 else f"trap_{i}"] for i in range(first, first + 32)]
        yield s["trap_table"] + 8 * first, values


    if FRAMEVECTOR in s or frame_transfer(s):
        import disk_init_entry_vectors as vectors
        yield s[vectors.FRAME], vectors.values(s)
        if stop_vector(s):
            yield s[vectors.STOP], vectors.stop_values(s)
    if BOOT_ARGUMENTS in s:
        import disk_init_boot_arguments as arguments
        words = list(struct.unpack_from("<16Q", arguments.expected(s)))
        yield s[BOOT_ARGUMENTS], words
        if boot.rooted(s):
            yield s["loader_request_address"], [s["user_context_request"]]
        # A return to the boot stack can reuse this storage. After user
        # entry only the copy-based wrappers keep sixteen stacked words live.
        if entered and boot.vectored(s):
            if BOOTVIEW not in s:
                yield s["boot_top"] - 208, words
            if BOOTTAIL in s:
                yield s["boot_top"] - 16, [s["stop_words"]]
        elif entered:
            yield s["boot_top"] - 80, words[6:]


def check_boot_record_samples(read, s, *, entered=False):
    for address, expected in boot_record_samples(s, entered=entered):
        require(read(address, len(expected)) == expected, f"physical boot record changed at {address:#x}")


def initial_table_samples(s):
    # The processor can set Accessed in any walked level and Dirty on a leaf.
    return ((s["pml4"], 0x420007, 0x20), (s["pml4"] + 0x800, 0x420003, 0x20),
            (s["pdpt"], 0x421007, 0x20), (s["kernel_pd"], 0x83, 0x60),
            (s["kernel_pd"] + 4088, 0x3fe00083, 0x60))


def check_initial_table_samples(read, s):
    for address, word, dynamic in initial_table_samples(s):
        actual = read(address, 1)
        require(len(actual) == 1 and actual[0] & ~dynamic == word,
                f"boot mapping changed at {address:#x} ({actual})")


def check_frame_inputs(s, case, words):
    frame = s["syscall_top"] - 160
    expected = [frame, callback_rsp(s), frame] if case in EXIT_CASES else [0, 0, 0]
    require(words == expected, "callback input or recovery slot differs")


def callback_argument_samples(s, case):
    if terminal_stop(s) and case not in EXIT_CASES:
        import disk_init_entry_vectors as vectors
        frame = s["fault_top"] - 208 if case in FAULT_CASES else 0
        before = frame or s["boot_top"]
        # Both original input scalars and all four view words stay live.
        yield before - 144, [*vectors.stop_values(s), 0 if frame else terminal_status(case)[1]]
        yield before - 96, [frame]
    if (FRAMEVECTOR in s or frame_transfer(s)) and case in EXIT_CASES:
        import disk_init_entry_vectors as vectors
        if native_callback.direct(s):
            yield s["gs_descriptor"], [s[FRAMECALL], s["syscall_top"]]
        frame = s["syscall_top"] - 160
        saved = callback_rsp(s)
        base = saved - (128 if frame_transfer(s) else 160)
        # The two scalars occupy separate 16-byte compiler slots. Skip the
        # unused padding after the first one.
        yield base, [frame, *vectors.values(s), frame]
        yield base + 64, [saved]
        if frame_transfer(s):
            if not capture_views(s):
                yield saved - 8, [s["stop_words"]]
            yield saved + 8, [0xffff800000000000 + s["native_syscall_capture"] + 0x178]
        if frame_transfer(s) or HALTFRAME in s:
            # The terminal branch never publishes wrapper results. Read
            # the live private comparison slots at its final RBP.
            bp = base - 16
            yield bp - 0x1d0, [16]
            yield bp - 0x1e0, [16]
            yield bp - 0x1f0, [1]
        elif FRAMEPAIR in s:
            # Exit keeps both result words from the final callback live.
            yield base + 80, [16]
            yield base + 96, [16]


def check_callback_arguments(read, s, case):
    for address, words in callback_argument_samples(s, case):
        require(read(address, len(words)) == words, "live callback wrapper words differ")


def frame_trace(s, status, rows):
    if FRAMECALL not in s:
        return rows
    saved = callback_rsp(s)
    caller = saved - (16 if INGRESS in s else 0)
    owner = saved - frame_stack(s)
    cpu = dict(CR3=s["pml4"], EFER=0xD01)
    roots = dict(RDI=s["syscall_top"] - 160, RSI=160, RDX=s["COPY_BASE"], RCX=4096, **cpu)
    observation = []
    if "callback_recovery_slot" in s:
        observation = [
            (FRAME_OBSERVER, dict(RIP=s[FRAME_OBSERVER], RSP=owner - 8, RDI=s["runtime_state"], RSI=512,
                                  RDX=s["callback_recovery_slot"], RCX=8, R8=roots["RDI"], R9=saved, **cpu)),
            ("", dict(RIP=s["frame_observer_return"], RSP=owner, RAX=0, **cpu)),
        ]
    arguments = dict(R8=s["runtime_state"], R9=126864, **roots)
    result = dict(RAX=status)
    resumed = []
    if frame_transfer(s) or FRAMEPAIR in s:
        result = dict(RAX=status or roots["RDI"], RDX=status)
        if not status and not frame_transfer(s):
            resumed = [("", dict(RIP=s["callback_finish_restore_frame_site"], RSP=caller, **result, **cpu))]
    private, returned = [], []
    if frame_transfer(s):
        fixed = capture_views(s)
        arguments = dict(RDI=roots["RDI"], **cpu)
        if not fixed:
            arguments["RSI"] = s["callback_words"]
        private = [("", dict(RIP=s[FRAMECALL] - 0xd74, RSP=saved - 136, RBP=saved,
                             RDI=saved - 128, RSI=saved - 48, RAX=saved, **cpu))]
        returned = [(FRAMECALL, dict(RIP=s[FRAMECALL] + (0x82 if fixed else 0x90), RSP=saved - 128, RBP=saved,
                                     RAX=status, RDX=saved - 48, **cpu))]
    elif FRAMEVECTOR in s:
        arguments = dict(RDI=roots["RDI"], RSI=s["callback_words"], RDX=roots["RDI"], RCX=saved, **cpu)
        offset = 0xd74 if HALTFRAME in s else 0xcef if FRAMEPAIR in s else 0xd27
        private = [("", dict(RIP=s[FRAMECALL] - offset, RSP=caller - 168, RBP=caller - 16,
                             RDI=caller - 160, RSI=caller - 80, RAX=saved, **cpu))]
        returned = [(FRAMECALL, dict(RIP=s[FRAMECALL] + 0x82, RSP=caller - 160, RBP=caller - 16,
                                     RAX=status, **cpu))]
    if DIRECT_FRAME in s or frame_transfer(s):
        # This workload enters the syscall with all six callee saves zero.
        # Their live values are compared before, during and after the callback.
        preserved = dict(RBX=0, RBP=0, R12=0, R13=0, R14=0, R15=0)
        arguments.update(preserved)
        result.update(preserved)
        if not status:
            if frame_transfer(s):
                # The zero-action branch still has its private RBP here.
                resumed.append((FRAMECALL, dict(RIP=s[FRAMECALL] + (0x95 if fixed else 0xa3), RSP=saved - 128,
                                                 **{**result, "RBP": saved}, **cpu)))
            else:
                resumed[0][1].update(preserved)
            high = 0xffff800000000000 + s["native_syscall_capture"] + 0x178
            resumed.append(("", dict(RIP=high, RSP=roots["RDI"], **result, **cpu)))
    if not frame_transfer(s):
        returned.append(("", dict(RIP=s["callback_dispatch_call_return"], RSP=caller, **result, **cpu)))
    if HALTFRAME in s or frame_transfer(s):
        import framecall_contract as contract
        origin = contract.halt_origin(s)
        state = dict(RSP=owner, RBP=owner + 624, RAX=int(status == 16), RCX=16, **cpu)
        if status == 16:
            returned = [("", dict(RIP=origin + offset, **state)) for offset in (0x920, 0x962)]
        else:
            returned[:0] = [("", dict(RIP=origin + offset, **state)) for offset in (0x925, 0x966)]
    capture = []
    if native_callback.direct(s):
        # The last frame guard transfers control to the alignment AND
        # immediately before CALL RAX, in the high syscall mapping.
        capture.append(("", dict(RIP=0xffff800000000000 + s["native_syscall_capture"] + 0x172,
                                 RAX=s[FRAMECALL], RDI=roots["RDI"], RSP=roots["RDI"], **cpu)))
    return [
        *capture,
        (FRAMECALL, dict(RIP=s[FRAMECALL], RSP=saved + 8 if frame_transfer(s) else caller - 8, **arguments)),
        *private,
        *observation,
        (BRIDGE, dict(RIP=s[BRIDGE], RSP=owner - 8, R8=s["system_context"], R9=122880, **roots)),
        ("", dict(RIP=s["frame_bridge_return"], RSP=owner, RAX=status, **cpu)),
        *rows,
        *returned,
        *resumed,
    ]


def callback_resume_trace(s):
    frame = s["syscall_top"] - 160
    caller = callback_rsp(s) - frame_stack(s)
    owner = caller - 1360
    dispatch = owner - 1120
    cpu = dict(CR3=s["pml4"], EFER=0xD01)
    common = dict(RDI=frame, RSI=160, RDX=s["runtime_state"], R8=frame, **cpu)
    return frame_trace(s, 0, [
        (CALLBACK_EXIT, dict(RIP=s[CALLBACK_EXIT], RSP=caller - 8, RCX=83296, R9=0, **common)),
        (DISPATCH, dict(RIP=s[DISPATCH], RSP=owner - 8, RCX=512, R9=0, **common)),
        (FINISH, dict(RIP=s[FINISH], RSP=dispatch - 8, RCX=512, **common)),
        ("", dict(RIP=s["exit_finish_return"], RSP=dispatch, RAX=0, **cpu)),
        ("", dict(RIP=s["exit_dispatch_return"], RSP=owner, RAX=0, **cpu)),
        ("", dict(RIP=s["frame_completion_return" if FRAMECALL in s else "callback_dispatch_call_return"], RSP=caller, RAX=0, **cpu)),
    ])


def callback_exit_trace(s):
    frame = s["syscall_top"] - 160
    caller = callback_rsp(s) - frame_stack(s)
    owner = caller - 1360
    cpu = dict(CR3=s["pml4"], EFER=0xD01)
    common = dict(RDI=frame, RSI=160, RDX=s["runtime_state"], R8=frame, R9=16, **cpu)
    return frame_trace(s, 16, [
        (CALLBACK_EXIT, dict(RIP=s[CALLBACK_EXIT], RSP=caller - 8, RCX=83296, **common)),
        (DISPATCH, dict(RIP=s[DISPATCH], RSP=owner - 8, RCX=512, **common)),
        ("", dict(RIP=s["exit_dispatch_return"], RSP=owner, RAX=16, **cpu)),
        (PUBLISH_EXIT, dict(RIP=s[PUBLISH_EXIT], RSP=owner - 8, RDI=s["process_state"], RSI=32,
                            RDX=s["runtime_state"], RCX=512, **cpu)),
        ("", dict(RIP=s["exit_publication_return"], RSP=owner, RAX=0, **cpu)),
        ("", dict(RIP=s["frame_completion_return" if FRAMECALL in s else "callback_dispatch_call_return"], RSP=caller, RAX=16, **cpu)),
    ])


def trap_trace(s, case="ud2"):
    # UD2 enters IST1 from CPL3. The processor deposits five 64-bit
    # words. The vector stub supplies the missing error and the vector.
    controls = dict(CR0=0x80010011, CR2=0, CR3=s["pml4"], CR4=0x20)
    if case == REGISTER_FAULT:
        controls.update(fault_gprs(case))
    stub, top = s["trap_6"], s["fault_top"]
    rows = [("", dict(RIP=stub, RSP=top - 40, **controls))]
    if case in s.get("_trace_one_instruction", ()):
        # With a contiguous trap filter, single-instruction TCG also
        # reports the second push and the near jump. Verify both stacks.
        rows.extend([("", dict(RIP=stub + 2, RSP=top - 48, **controls)),
                     ("", dict(RIP=stub + 4, RSP=top - 56, **controls))])
    if DIRECT_TRAPS not in s:
        rows.append(("", dict(RIP=s["fatal_trap"], RSP=top - 56, **controls)))
    return rows


def fault_trace(s):
    frame = s["fault_top"] - 208
    before = frame - (608 if terminal_stop(s) else 624 if stop_vector(s) else 640 if shared_fault(s) else 0)
    owner = before - 1376
    origin = s["fault_capture_origin"]
    controls = dict(CR0=0x80010011, CR2=0, CR3=s["pml4"], CR4=0x20)
    private = dict(RSP=owner - 8, RDI=owner, RSI=owner + 512, **controls)
    return [
        (FAULT_CAPTURE, dict(RIP=s[FAULT_CAPTURE], RSP=before - 8, RDI=frame, RSI=s["fault_stack"],
                             RDX=s["fault_top"], **controls)),
        ("", dict(RIP=origin + 0x749, **private)),
        ("", dict(RIP=origin + 0x165, RSP=owner, RAX=0, **controls)),
        ("", dict(RIP=origin + 0x4AC, **private)),
        ("", dict(RIP=origin + 0x27C, RSP=owner, RAX=176, **controls)),
        ("", dict(RIP=origin + 0x4AC, **private)),
        ("", dict(RIP=origin + 0x2DF, RSP=owner, RAX=32, **controls)),
        ("", dict(RIP=s["nested_capture_return" if shared_fault(s) else "fault_capture_call_return"],
                  RSP=before, RAX=6 << 32, **controls)),
    ]


def check_fault_record(s, frame, record, case="ud2"):
    if fault_gate(s):
        values = fault_gprs(case)
        require(frame[:15] == [values[name] for name in FAULT_SLOTS], "fault gate corrupted GPRs before capture")
    require(len(frame) == 22 and record[:22] == frame and
            record[22:] == [0, s["pml4"], 0x80010011, 0x20] + [0] * 6, "fault publication differs")


def stop_trace(s, case):
    phase, diagnostic = terminal_status(case)
    # The shared route retains the 32-byte control prefix until halt.
    # The vector convention has aligned callers and needs no R12 save.
    vector = stop_vector(s)
    shared = shared_fault(s)
    frame = s["fault_top"] - (208 if shared else 176)
    tag = frame if shared and case in FAULT_CASES else 0
    before = (frame if case in FAULT_CASES else s["boot_top"]) - (0 if vector else 16)
    if terminal_stop(s):
        import faultcall_contract as contract
        body = contract.private(s)
        state = dict(RSP=before - 608, RBP=before - 160, RAX=0)
        arguments = dict(RSP=before, RDI=s["stop_words"], RAX=0 if tag else diagnostic, RDX=tag)
        if fault_gate(s) and tag:
            incoming = fault_gprs(case)
            incoming.update(RSP=s["fault_top"] - 56, CR3=s["pml4"])
            public = [(STOP, dict(RIP=s[STOP] + delta, **incoming)) for delta in (0, 9)]
        else:
            public = [(STOP, dict(RIP=s[STOP], **arguments))]
            if fault_gate(s):
                public.append((STOP, dict(RIP=s[STOP] + contract.GATE_SIZE, **arguments)))
        return [
            *public,
            ("", dict(RIP=body, RSP=before - 152, RBP=before - 8,
                      RDI=before - 144, RSI=before - 80, RAX=16, RDX=tag)),
            (REPORT, dict(RIP=s[REPORT], RSP=before - 1016, RDI=phase, RSI=diagnostic)),
            ("", dict(RIP=s["stop_reporter_return"], RSP=before - 1008, RAX=0)),
            ("", dict(RIP=body + 0x483, **state)),
            ("", dict(RIP=contract.terminal(s), **state)),
        ]
    report = before - (1024 if shared else 1216)
    private, returned = [], []
    if vector:
        arguments = dict(RDI=s["stop_words"], RSI=0 if tag else diagnostic, RDX=tag)
        private = [("", dict(RIP=s[STOP] - 0x121e, RSP=before - 152, RBP=before - 16,
                             RDI=before - 144, RSI=before - 80, RAX=tag))]
        returned = [(STOP, dict(RIP=s[STOP] + 0x6a, RSP=before - 144, RBP=before - 16, RAX=0))]
    else:
        arguments = dict(RDI=s["runtime_state"], RSI=512, RDX=s["stop_report_state"], RCX=16,
                         R8=0 if tag else diagnostic, R9=tag)
    return [
        (STOP, dict(RIP=s[STOP], RSP=before - 8, **arguments)),
        *private,
        (REPORT, dict(RIP=s[REPORT], RSP=report - 8, RDI=phase, RSI=diagnostic)),
        ("", dict(RIP=s["stop_reporter_return"], RSP=report, RAX=0)),
        *returned,
        ("", dict(RIP=s["stop_report_call_return"], RSP=before, RAX=0)),
    ]


def start32_trace(s):
    if START32 not in s:
        return []
    # The 32-bit blocks precede the first native long-mode block. Keep
    # the common RIP key for trace consumers and check it against EIP.
    start, protected, ready = s["_start"], s["protected32"], s[BOOT_TABLES]
    positions = (start, protected, protected + 6, protected + 8, protected + 10,
                 ready, ready + 14, ready + 22, ready + 36, s[BOOTTAIL])
    values = (0x2badb002, 0x2badb002, *([0x2bad0010] * 4), 0x20, s["pml4"], 0x900, 0x80010011)
    result = []
    for index, (pc, eax) in enumerate(zip(positions, values, strict=True)):
        row = dict(RIP=pc, EAX=eax, EBX=0x9500, CS=8, DS=16, ES=16, SS=16,
                   CR0=0x80010011 if index == 9 else 0x11, CR3=s["pml4"] if index >= 7 else 0,
                   CR4=0x20 if index >= 6 else 0, EFER=0xd00 if index == 9 else 0x900 if index == 8 else 0,
                   II=int(index == 4))
        if index >= 5:
            row["ESP"] = s["boot_top"]
        if index >= 8:
            row.update(ECX=0xc0000080, EDX=0)
        result.append(("_start", row))
    return result


def trace_points(symbols, case=None):
    points = [symbols[SYMBOL]] if SYMBOL in symbols else []
    for event, owner in zip(EVENTS, (CAPTURE, PHASE, HANDOFF, BOOTTAIL if BOOTTAIL in symbols else OUTCOME, EXEC), strict=True):
        if owner not in symbols:
            points.append(symbols["boot_observe_" + event + "_return"])
    if CALLBACK_EXIT in symbols:
        points.extend(dict.fromkeys(expected["RIP"] for _, expected in
                                    callback_resume_trace(symbols) + callback_exit_trace(symbols)))
    if TRAP_STUBS in symbols:
        points.extend(symbols[f"trap_{i}"] for i in range(256))
        if DIRECT_TRAPS not in symbols:
            points.append(symbols["fatal_trap"])
    if FAULT_CAPTURE in symbols:
        # The frame and control copies use the same private entry.
        points.extend(dict.fromkeys(expected["RIP"] for _, expected in fault_trace(symbols)))
    if has_stop(symbols):
        if BOOTTAIL not in symbols:
            points.append(symbols[OUTCOME])
        points.extend(expected["RIP"] for _, expected in stop_trace(symbols, "dynamic"))
        if fault_gate(symbols):
            points.append(symbols[STOP] + 9)
    startup = [expected["RIP"] for _, expected in startup_trace(symbols)]
    if "pmm_coordinator_private" in symbols:
        # Discovery runs twice and the page provider handles nine operations.
        import disk_init_compact_pmm as pmm
        for i, count in ((1, 2), (2, 9)):
            kind = pmm.KINDS[i]
            for address in (symbols[pmm.SYMBOLS[i]], symbols["pmm_" + kind + "_private"],
                            symbols["pmm_" + kind + "_private_return"]):
                require(startup.count(address) == count, "PMM invocation count differs")
        require(startup.count(symbols["pmm_discover_return"]) == 2 and
                startup.count(symbols["compact12_claim"] + 32119) == 8 and
                len(startup) - len(set(startup)) == 35, "PMM trace sites overlap")
        startup = list(dict.fromkeys(startup))
    points.extend(startup)
    if CAPTURE in symbols:
        capture = [row["RIP"] for _, row in capture_trace(symbols)]
        if "memory_owner_private" in symbols:
            import disk_init_block_memory as memory
            for i, count in ((2, 2), (3, 9), (4, 4)):
                prefix = "memory_" + memory.KINDS[i]
                for name in (memory.SYMBOLS[i], prefix + "_private", prefix + "_private_return", prefix + "_return"):
                    require(capture.count(symbols[name]) == count, "memory admission call count differs")
            require(len(capture) - len(set(capture)) == 48, "memory admission sites overlap")
            capture = list(dict.fromkeys(capture))
        points.extend(capture)
    elif case in LOW_MEMORY or PHASE in symbols:
        points.extend((symbols[ADMIT], symbols["memory_call_return"]))
    if HANDOFF in symbols:
        points.extend(expected["RIP"] for _, expected in handoff_trace(symbols))
    if ENTRYCALL in symbols:
        # Any post-handoff continuation in these successful guests is an error.
        points.append(symbols["entry_terminal_return"])
        if BOOTTAIL not in symbols:
            require(symbols["enter_call_return"] == symbols[OUTCOME], "unexpected user-return boundary")
        if BOOTTAIL in symbols:
            require(OUTCOME not in symbols and "enter_call_return" not in symbols and terminal_stop(symbols),
                    "terminal boot retains returning transport")
        elif BOOTPAIR in symbols:
            # Both labels now denote the same instruction. Its single
            # trace block must carry the actual status and classified tag.
            require(symbols["timer_handoff_call_return"] == symbols[OUTCOME] ==
                    symbols["bootflow_call_return"] == symbols[BOOTPAIR], "boot pair return point differs")
        else:
            points.append(symbols["timer_handoff_call_return"])
        if BOOTFLOW in symbols:
            points.extend((symbols["bootflow_entry_return"], symbols["bootflow_private_return"]))
    if DESCRIPTOR in symbols:
        points.extend(expected["RIP"] for _, expected in descriptor_trace(symbols))
    if (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols):
        points.extend(expected["RIP"] for _, expected in snapshot_trace(symbols))
    if EXEC in symbols:
        parser_sites = {symbols.get(key) for key in (PARSER, "compact14_parser", "compact14_parser_return")}
        parser_seen = set()
        for _, expected in exec_trace(symbols):
            # Both operations visit the same parser wrapper and private body.
            if expected["RIP"] in parser_sites:
                if expected["RIP"] in parser_seen:
                    continue
                parser_seen.add(expected["RIP"])
            points.append(expected["RIP"])
    if LOADER in symbols or PAGES_LOADER in symbols:
        repeated = {}
        if "page_pages_private" in symbols:
            repeated = {symbols[key]: 0 for key in ("page_select", "native_disk_exec_fill",
                                                     "page_fill_private", "page_fill_private_return")}
            require(len(repeated) == 4, "unexpected overlapping page stages")
        for _, expected in loader_trace(symbols):
            address = expected["RIP"]
            if address in repeated:
                repeated[address] += 1
                if repeated[address] > 1:
                    continue
            points.append(address)
        require(all(count == 5 for count in repeated.values()), "page stage multiplicity differs")
    if ANON in symbols:
        # The three metadata scans share the scanner and header code.
        repeat = set()
        if "span_scanner" in symbols:
            repeat = {row["RIP"] for _, row in ownership_span_trace(symbols, 0)[:3]}
        seen = set()
        for _, row in anon_trace(symbols, None):
            address = row["RIP"]
            if address in repeat and address in seen:
                continue
            points.append(address)
            seen.add(address)
        if "live_ownership_return" in symbols:
            points.append(symbols["live_ownership_return"])
    require(len(points) == len(set(points)), "trace points overlap")
    return points


def check_trace(text, symbols, case, *, stack_page=None, board="pc"):
    matches = list(TRACE.finditer(text))
    events = (0, 1, 2 if case in USER_CASES else 4)
    if case in LOW_MEMORY:
        require(RESOURCES in symbols, "low-memory cases require the resource profile")
        events = (0,) if case == "low-admit" else (0, 1)
    if case == SHORT:
        require((SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols), "short disk requires snapshot ownership")
        events = (0, 1)
    points = trace_points(symbols, case)
    top = symbols["boot_top"]
    initial = start32_trace(symbols)
    boundaries = initial + (descriptor_trace(symbols) if DESCRIPTOR in symbols else [])
    for event in events:
        if event == 4 and EXEC in symbols:
            continue
        if event == 0 and CAPTURE in symbols:
            boundaries.extend(capture_trace(symbols, case == "low-admit", board=board))
            continue
        if event == 2 and (LOADER in symbols or PAGES_LOADER in symbols):
            boundaries.extend(loader_trace(symbols))
        if event == 2 and ANON in symbols:
            require(stack_page is not None, "missing physical stack binding")
            boundaries.extend(anon_trace(symbols, stack_page))
        if event == 2 and HANDOFF in symbols:
            boundaries.extend(handoff_trace(symbols))
        elif event != 1 or PHASE not in symbols:
            return_site = symbols["boot_observe_" + EVENTS[event] + "_return"]
            boundaries.append((SYMBOL, dict(RIP=points[0], RSP=top - 8, RDI=symbols["runtime_state"],
                                            RSI=512, RDX=event, RCX=top if event == 0 else 0)))
            boundaries.append(("", dict(RIP=return_site, RSP=top,
                                        RAX=EXPECTED[case][1] if event == 4 else 0)))
        if event == 0 and (case in LOW_MEMORY or PHASE in symbols):
            end = symbols["__kernel_end"]
            boundaries.extend([
                (ADMIT, dict(RIP=symbols[ADMIT], RSP=top - 8, RDI=0, RSI=1048576, RDX=end,
                             RCX=0x5DF000 - end, R8=symbols["boot_request"], R9=184240)),
                ("", dict(RIP=symbols["memory_call_return"], RSP=top,
                          RAX=ENOMEM if case == "low-admit" else 0)),
            ])
        if event == 1:
            startup = startup_trace(symbols, memory_refusal=case in LOW_MEMORY, board=board)
            if case == "low-claim":
                # Return directly from first claim. Keep all subsequent
                # provider entries in the trace filter to detect execution.
                end = next(i for i, row in enumerate(startup) if row[1]["RIP"] == symbols["allocate_return"])
                startup = [*startup[:end + 1], startup[-1]]
                startup[-1][1]["RAX"] = ENOMEM
                startup.extend(early_return(symbols, ENOMEM))
            boundaries.extend(startup)
            if (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols) and case not in LOW_MEMORY:
                boundaries.extend(snapshot_trace(symbols, case == SHORT))
            if EXEC in symbols and case not in LOW_MEMORY and case != SHORT:
                boundaries.extend(exec_trace(symbols, case))
    if CALLBACK_EXIT in symbols and case in EXIT_CASES:
        if case == RESUME:
            boundaries.extend(callback_resume_trace(symbols))
        boundaries.extend(callback_exit_trace(symbols))
    if TRAP_STUBS in symbols and case in FAULT_CASES:
        boundaries.extend(trap_trace(symbols, case))
    if shared_fault(symbols) and case in FAULT_CASES:
        stops = stop_trace(symbols, case)
        split = 3 if fault_gate(symbols) else 2 if stop_vector(symbols) else 1
        boundaries.extend([*stops[:split], *fault_trace(symbols), *stops[split:]])
    else:
        if FAULT_CAPTURE in symbols and case in FAULT_CASES:
            boundaries.extend(fault_trace(symbols))
        if has_stop(symbols) and case not in EXIT_CASES:
            boundaries.extend(stop_trace(symbols, case))
    require(len(matches) == len(boundaries) == len(re.findall(r"^\s*Trace\b", text, re.M | re.I)),
            "trace count")
    observed = []
    for i, (label, expected) in enumerate(boundaries):
        match = matches[i]
        require(match[1] == "0" and int(match[3], 16) == expected["RIP"], "trace point differs")
        require((match[6] or "") == label, "trace label differs")
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        block = text[match.end():end]
        if i < len(initial):
            require(len(re.findall(r"^CS .*\bCS32\b", block, re.M)) == 1, "not a protected-mode block")
            if i:
                check_descriptor_registers(block, symbols, -1)
        elif DESCRIPTOR in symbols:
            check_descriptor_registers(block, symbols, i - len(initial))
        if BOOTFLOW in symbols and expected["RIP"] == symbols["bootflow_offset_return"] and stack_page is not None:
            expected["RAX"] = stack_page - 0xc01000
        if BOOT_TABLES in symbols and i == len(initial):
            expected.update(CR0=0x80010011, CR3=symbols["pml4"], CR4=0x20, EFER=0xD00)
        expected.setdefault("CPL", 0)
        for register, wanted in expected.items():
            key = "EIP" if i < len(initial) and register == "RIP" else register
            actual = re.findall(r"\b" + key + r"\s*=([0-9a-f]+)", block, re.I)
            require(len(actual) == 1 and int(actual[0], 16) == wanted,
                    f"boundary {i} {register} differs: {actual!r} expected {wanted:#x}")
        observed.append(dict(expected))
    return observed


def snapshot_dump(symbols, case):
    return "snapshot_copy_entry" in symbols and case not in LOW_MEMORY


def check_sector_bytes(case, disk, captured):
    expected = bytes(4194304) if case == SHORT else disk
    require(len(captured) == 4194304 and captured == expected, "physical snapshot differs")
    return sha256(captured).hexdigest()


def check_disk_progress(case, board, words):
    require(len(words) == 24, "incomplete disk progress")
    if case in LOW_MEMORY:
        require(words == [0] * 24, "disk started after memory refusal")
        return
    saved = {"pc": 0x8000005c, "q35": 0x80000060}[board]
    require(words[:8] == [3688501078796288598, 1, 0x80002000, 0xc000, 0x107, 0x107, 0x79006e74, 32] and
            words[8:11] == [1024, 1504, 8191 if case == SHORT else 8192] and
            words[22:] == [7, saved], "disk initialization differs")
    if case == SHORT:
        require(words[11:22] == [0] * 9 + [255, 0], "short disk submitted a read")
    else:
        require(words[11:17] == [8192, 8192, 8191, 1, 8192, 8192] and
                8192 <= words[17] <= 8192 * 1000000 and words[18:22] == [0, 513, 0, 1],
                "virtio read progress or completion differs")


def check_snapshot(case, state, cpu, symbols, record):
    require(case != MISSING or EXEC in symbols, "missing-init requires the exec profile")
    require(case != MISSING_VFS or IMPORT_COPY in symbols, "missing-vfs requires import + exec")
    phase, diagnostic = terminal_status(case)
    entered = case in USER_CASES
    require(state[:4] == [int.from_bytes(b"HDKINIT1", "little"), 1, phase, diagnostic],
            f"wrong terminal state {state[:4]}")
    require(state[13] == int(entered) and state[29] == symbols["boot_top"] and
            state[15] == int(case not in EXIT_CASES), "entry count, caller stack or stop differs")
    admission = [1, ENOMEM if case == "low-admit" else 0, int(case not in LOW_MEMORY)]
    require(state[16:19] == admission, "memory admission observations differ")
    if (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols):
        require(state[7] == int(case not in LOW_MEMORY and case != SHORT), "import count differs")
    if EXEC in symbols:
        counts = [0, 0] if case in LOW_MEMORY or case in (SHORT, MISSING_VFS) else [1, 0] if case == MISSING else [2, 1]
        require(state[8:10] == counts and state[20] == (4352 if counts[1] else 0), "exec receipt differs")
    require(state[27:29] == ([42, 60] if case in EXIT_CASES else [0, 0]), "exit record differs")
    if CALLBACK_EXIT in symbols and case in EXIT_CASES:
        resumed = int(case == RESUME)
        require(state[4:6] == [1 + resumed, resumed] and state[14] == resumed and
                state[23:26] == [callback_rsp(symbols), symbols["syscall_top"] - 160,
                                 symbols["syscall_top"] - 160 if resumed else 0], "callback publication differs")
    if case in FAULT_CASES:
        trap_pc = ENTRY + (150 if case == REGISTER_FAULT else 0)
        require(record[15:19] == [6, 0, trap_pc, 0x43], "guest fault was not a CPL3 UD2")
    else:
        require(record == [0] * 32, "unexpected fault record")
    if terminal_stop(symbols):
        import faultcall_contract as stop_contract
        halt = stop_contract.terminal(symbols) + 2
    else:
        halt = symbols["halt_forever"] + 2
    if case in EXIT_CASES:
        if HALTFRAME in symbols or frame_transfer(symbols):
            import framecall_contract as contract
            halt = contract.halt_site(symbols) + 2
        else:
            halt = symbols["process_halt"] + 1
    require("HLT=1" in cpu and "CPL=0" in cpu and "SMM=0" in cpu and
            re.findall(r"\bRIP=([0-9a-f]+)", cpu, re.I) == [f"{halt:016x}"], "unexpected halt")


def trace_filter(symbols, case):
    points = trace_points(symbols, case)
    if TRAP_STUBS not in symbols:
        return ",".join(f"0x{x:x}+1" for x in points)
    # QEMU tests each filter on each translation block. One contiguous
    # range covers all 256 entries and their interiors. Include the
    # shared jump when present. The native IST1 gate has its own filter.
    first = symbols[TRAP_STUBS]
    last = symbols[DIRECT_TRAPS] - 1 if DIRECT_TRAPS in symbols else symbols["fatal_trap"]
    spans = [f"0x{x:x}+1" for x in points if x < first or x > last]
    spans.append(f"0x{first:x}+{last + 1 - first}")
    if START32 in symbols:
        # Cover the whole entry, including any unexpected extra blocks.
        spans.append(f"0x{symbols['_start']:x}+{symbols[START32]}")
    return ",".join(spans)


def command(qemu, board, kernel, folder, symbols, fd, case=None):
    args = qemu_args(qemu, board, kernel, folder / "ext2.img")
    if case in LOW_MEMORY:
        args[args.index("-m") + 1] = LOW_MEMORY[case]
    if case in symbols.get("_trace_one_instruction", ()):
        # TCG logs a block before checking its instruction budget. For
        # these layouts a return can straddle a budget refill. Force
        # a one-instruction block and keep every trace and state check.
        args[args.index("tcg")] = "tcg,one-insn-per-tb=on"
    args += ["-chardev", "socket,id=qmp,fd=" + str(fd), "-mon", "chardev=qmp,mode=control",
             "-d", "exec,cpu,nochain", "-dfilter", trace_filter(symbols, case),
             "-D", str(folder / "trace.log")]
    if any(name in symbols for name in (RESOURCES, DESCRIPTOR, SNAPSHOT, ANON, CAPTURE, EXEC, OUTCOME, TRAP_STUBS)):
        # Keep scheduled timer ticks clear of the disk block on Q35 and
        # the PC page allocator. Trace every recorded translation block,
        # including any repeated one, at a fixed rate for the whole profile.
        shift = 1 if symbols.get("_trace_two_ns") else 0
        if shared_fault(symbols):
            shift = 4 if TRAP_STUBS in symbols else 1
            if case == REGISTER_FAULT:
                shift = symbols.get("_register_shift", shift)
        if "block12_claim" in symbols:
            # At shift 4 the PC timer expires at the new claim's page
            # return. Keep every TB in both board traces at a fixed rate.
            shift = 3
        if symbols.get("_descriptor_clock"):
            # With fourteen VFS providers the PC timer can split the same
            # translated block at shift four. Retain every trace row.
            shift = 3
        if "block14_ownership" in symbols:
            # Preserve all CPU trace rows across the paired block providers.
            # The PC exit path repeats a row at shifts 3 and 4 in the six-object build.
            shift = 2
        if "memory_owner_private" in symbols:
            # At shift 3 the PC clock stops immediately before the second
            # Multiboot map invocation. Pin both boards to the same rate.
            shift = 4
        if symbols.get("_short_vfs_clock") and case in ("dynamic", RESUME):
            # Q35 can refill the TCG budget at ELF parser or callback entry.
            # Use a fixed clock on both boards and keep every raw trace row.
            shift = 5
        shift = symbols.get("_page_clock", shift)
        if case == "dynamic":
            shift = symbols.get("_pair_loader_clock", shift)
        if case == RESUME and "_notify_clock" in symbols:
            shift = symbols["_notify_clock"]
        if symbols.get("_short_user_clock") and case in ("bad-magic", MISSING, "getpid-exit"):
            # The PC can refill its budget before reporting ELF or process status.
            # Keep all raw rows and use one rate for these cases on both boards.
            shift = 5
        if symbols.get("_direct_edges_clock") and case != REGISTER_FAULT:
            # Keep both boards at one fixed rate. Otherwise the PC can
            # refill its budget between recording and executing a block.
            shift = symbols.get("_names_dynamic_clock", symbols["_direct_edges_shift"]) if case == "dynamic" else symbols["_direct_edges_shift"]
            if case == "ud2":
                shift = symbols.get("_shutdown_fault_clock", symbols["_direct_edges_shift"])
            if case == MISSING:
                shift = symbols.get("_slot_missing_clock", symbols["_direct_edges_shift"])
            if case == MISSING_VFS and symbols.get("_provider_missing_vfs_clock"):
                shift = symbols["_provider_missing_vfs_clock"]
        if case in (RESUME, "exit") and symbols.get("_short_pair_resume"):
            # The PC and Q35 refill at different execution boundaries at
            # shifts five and four. Preserve every observed row on both.
            shift = symbols["_short_pair_resume"] if case == RESUME else (4 if symbols["_short_pair_resume"] == 7 else 6)
        args += ["-icount", f"shift={shift},align=off,sleep=on"]
    return args


def replay(row, qemu, kernel, symbols, output, board, case):
    folder = output / (board + "-" + case)
    args = strict_json((folder / "command.json").read_bytes())
    fd = re.fullmatch(r"socket,id=qmp,fd=(\d+)", args[args.index("-chardev") + 1])
    require(fd and args == command(qemu, board, kernel, folder, symbols, int(fd[1]), case), "command differs")
    image = folder / "ext2.img"
    require(image.read_bytes() == stimulus(case), "case disk differs")
    require(not (folder / "qemu.log").read_bytes(), "unexpected emulator diagnostics")
    journal = bound_journal((folder / "qmp.jsonl").read_bytes(), (folder / "qmp-wire.jsonl").read_bytes(),
                            row["started_ns"], row["finished_ns"])
    tx = journal["transactions"]
    terminal_commands = 6 + (ACTIVATE in symbols) + 2 * (RESOURCES in symbols) + (case in LOW_MEMORY)
    terminal_commands += CALLBACK_EXIT in symbols and case in EXIT_CASES
    terminal_commands += "callback_recovery_slot" in symbols
    terminal_commands += len(list(callback_argument_samples(symbols, case)))
    terminal_commands += READY in symbols
    if EARLY_RECORDS in symbols:
        terminal_commands += len(list(early_record_samples(symbols)))
    if BOOT_RECORDS in symbols:
        terminal_commands += len(list(boot_record_samples(symbols, entered=case in USER_CASES)))
    if BOOT_TABLES in symbols:
        terminal_commands += len(initial_table_samples(symbols))
    terminal_commands += FAULT_CAPTURE in symbols and case in FAULT_CASES
    terminal_commands += HANDOFF in symbols
    terminal_commands += 2 * (DESCRIPTOR in symbols)
    terminal_commands += (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols)
    terminal_commands += "snapshot_begin_entry" in symbols
    terminal_commands += snapshot_dump(symbols, case)
    entered = case in USER_CASES
    anon_reads = (5 if entered else 2) if ANON in symbols else 0
    anon_reads += 4 * (CONTEXT_COPY in symbols) + 2 * (PAGES_LOADER in symbols)
    anon_reads += (1 + entered) * (LOADER in symbols or PAGES_LOADER in symbols)
    terminal_commands += anon_reads + (has_stop(symbols)) + 4 * (IMPORT_COPY in symbols)
    require(len(tx) >= terminal_commands + 2 and tx[0]["request"]["execute"] == "qmp_capabilities", "QMP startup differs")
    poll = f"xp /32gx 0x{symbols['runtime_state']:x}"

    def monitor(item, expected):
        require(item["request"]["execute"] == "human-monitor-command" and
                item["request"]["arguments"]["command-line"] == expected, "unexpected monitor command")
        return item["response"]

    # An early poll may observe publication just before HLT. In that case the
    # CPU must be observed stopped, then resumed before any further poll.
    i = 1
    while i < len(tx) - terminal_commands:
        require(tx[i]["paused_epoch"] is None, "poll while stopped")
        values = physical_words(poll, monitor(tx[i], poll))
        terminal = values[2] == 16 or values[15] != 0
        i += 1
        if i == len(tx) - terminal_commands:
            require(terminal, "missing terminal poll")
            break
        if terminal:
            stop, cpu, cont = tx[i:i + 3]
            registers = monitor(cpu, "info registers")
            require(stop["request"]["execute"] == "stop" and cpu["paused_epoch"] is not None and
                    ("HLT=1" not in registers or "SMM=0" not in registers) and
                    cont["request"]["execute"] == "cont", "unexpected observation retry")
            i += 3
            require(i < len(tx) - terminal_commands, "missing retry poll")
    stop, cpu, status, runtime, fault, *activation, quit_command = tx[-terminal_commands:]
    require(stop["request"]["execute"] == "stop" and status["request"]["execute"] == "query-status"
            and status["response"]["status"] == "paused" and quit_command["request"]["execute"] == "quit"
            and cpu["paused_epoch"] is not None and
            all(t["paused_epoch"] == cpu["paused_epoch"] for t in (status, runtime, fault, *activation, quit_command)),
            "unbound terminal snapshot")
    fault_read = f"xp /32gx 0x{symbols['fault_record']:x}"
    state = physical_words(poll, monitor(runtime, poll))
    record = physical_words(fault_read, monitor(fault, fault_read))
    if EARLY_RECORDS in symbols:
        count = len(list(early_record_samples(symbols)))
        live = iter(activation[-count:])

        def early_read(address, words):
            command = f"xp /{words}gx 0x{address:x}"
            return physical_words(command, monitor(next(live), command))

        check_early_record_samples(early_read, symbols)
        activation = activation[:-count]
    if BOOT_RECORDS in symbols:
        count = len(list(boot_record_samples(symbols, entered=case in USER_CASES)))
        samples = iter(activation[-count:])

        def record_read(address, words):
            command = f"xp /{words}gx 0x{address:x}"
            return physical_words(command, monitor(next(samples), command))

        check_boot_record_samples(record_read, symbols, entered=entered)
        activation = activation[:-count]
    if BOOT_TABLES in symbols:
        count = len(initial_table_samples(symbols))
        observations = iter(activation[-count:])

        def table_read(address, words):
            command = f"xp /{words}gx 0x{address:x}"
            return physical_words(command, monitor(next(observations), command))

        check_initial_table_samples(table_read, symbols)
        activation = activation[:-count]
    if READY in symbols:
        read = f"xp /2gx 0x{symbols['prepare_callback']:x}"
        check_ready_slots(symbols, physical_words(read, monitor(activation.pop(), read)))
    count = len(list(callback_argument_samples(symbols, case)))
    if count:
        arguments = iter(activation[-count:])

        def frame_read(address, words):
            command = f"xp /{words}gx 0x{address:x}"
            return physical_words(command, monitor(next(arguments), command))

        check_callback_arguments(frame_read, symbols, case)
        activation = activation[:-count]
    if "callback_recovery_slot" in symbols:
        read = f"xp /3gx 0x{symbols['callback_frame_input']:x}"
        check_frame_inputs(symbols, case, physical_words(read, monitor(activation.pop(), read)))
    if CALLBACK_EXIT in symbols and case in EXIT_CASES:
        read = f"xp /4gx 0x{symbols['process_state']:x}"
        require(physical_words(read, monitor(activation[-1], read))[1:3] == state[27:29] == [42, 60],
                "terminal publication differs from process root")
        activation = activation[:-1]
    if FAULT_CAPTURE in symbols and case in FAULT_CASES:
        read = f"xp /22gx 0x{symbols['fault_top'] - 176:x}"
        check_fault_record(symbols, physical_words(read, monitor(activation[-1], read)), record, case)
        activation = activation[:-1]
    if ACTIVATE in symbols or RESOURCES in symbols:
        reads = f"xp /4gx 0x{symbols['paging_reload_state']:x}"
        wanted = [0] * 4 if case in LOW_MEMORY else [1, 0, 1, 0]
        require(physical_words(reads, monitor(activation[0], reads)) == wanted and
                state[6] == state[18] == int(case not in LOW_MEMORY), "activation or device count differs")
    if RESOURCES in symbols:
        reads = f"xp /4gx 0x{symbols['pmm_init_state']:x}"
        wanted = [0] * 4 if case == "low-admit" else [1, 0, 1, ENOMEM if case == "low-claim" else 0]
        require(physical_words(reads, monitor(activation[1], reads)) == wanted,
                "PMM or first-claim observation differs")
    if case in LOW_MEMORY:
        reads = f"xp /4gx 0x{symbols['paging_receipt']:x}"
        require(physical_words(reads, monitor(activation[2], reads)) == [0] * 4,
                "unexpected paging receipt after memory refusal")
    if has_stop(symbols):
        reads = f"xp /2gx 0x{symbols['stop_report_state']:x}"
        require(physical_words(reads, monitor(activation.pop(), reads)) == [int(case not in EXIT_CASES), 0],
                "stop reporter receipt differs")
    stack_page = None
    if anon_reads:
        anon_tx = iter(activation[-anon_reads:])

        def read(address, count):
            command = f"xp /{count}gx 0x{address:x}"
            return physical_words(command, monitor(next(anon_tx), command))

        stack_page = anon_observations(read, symbols, state, entered)
        require(next(anon_tx, None) is None, "unexpected stack observations")
        activation = activation[:-anon_reads]
    if IMPORT_COPY in symbols:
        imported = iter(activation[-4:])

        def import_read(address, count):
            command = f"xp /{count}gx 0x{address:x}"
            return physical_words(command, monitor(next(imported), command))

        import_observations(import_read, symbols, case)
        require(next(imported, None) is None, "unexpected import observations")
        activation = activation[:-4]
    if snapshot_dump(symbols, case):
        destination = (folder / "snapshot.bin").resolve()
        capture = f'pmemsave 0x{symbols["DISK"]:x} {symbols["DISK_BYTES"]} "{destination}"'
        require(monitor(activation[-1], capture) == "", "unsuccessful disk read-back")
        captured = check_sector_bytes(case, image.read_bytes(), destination.read_bytes())
        activation = activation[:-1]
    if "snapshot_begin_entry" in symbols:
        reads = f"xp /24gx 0x{symbols['CTX']:x}"
        check_disk_progress(case, board, physical_words(reads, monitor(activation[-1], reads)))
        activation = activation[:-1]
    if (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols):
        reads = f"xp /1gx 0x{symbols['CTX'] + 80:x}"
        expected = 0 if case in LOW_MEMORY else (8191 if case == SHORT else 8192)
        require(physical_words(reads, monitor(activation[-1], reads)) == [expected],
                "disk capacity observation differs")
        activation = activation[:-1]
    if DESCRIPTOR in symbols:
        reads = f"xp /6gx 0x{symbols['descriptor_state']:x}"
        require(physical_words(reads, monitor(activation[-2], reads)) == [1, 0] * 3,
                "descriptor construction or activation observation differs")
        reads = f"xp /4gx 0x{symbols['activation_state']:x}"
        require(physical_words(reads, monitor(activation[-1], reads)) == [0] * 4,
                "former activation receipt changed")
        activation = activation[:-2]
    if HANDOFF in symbols:
        reads = f"xp /2gx 0x{symbols['timer_start_state']:x}"
        require(physical_words(reads, monitor(activation[-1], reads)) == [int(case in USER_CASES), 0],
                "unexpected timer activation count or status")
    check_snapshot(case, state, monitor(cpu, "info registers"), symbols, record)
    trace = folder / "trace.log"
    expected = dict(board=board, case=case, started_ns=row["started_ns"], finished_ns=row["finished_ns"],
                    phase=state[2], diagnostic=state[3], entry_count=state[13], stack_pointer=state[29],
                    disk_sha256=digest(image), trace_sha256=digest(trace),
                    boundaries=check_trace(trace.read_text(), symbols, case, stack_page=stack_page, board=board),
                    requests=len(tx), status="PASS")
    if snapshot_dump(symbols, case):
        expected["snapshot_sha256"] = captured
    require(row == expected == strict_json((folder / "result.json").read_bytes()), "saved case differs")
    return expected


def guest(qemu, kernel, symbols, output, board, case):
    folder = output / (board + "-" + case)
    folder.mkdir()
    image, trace = folder / "ext2.img", folder / "trace.log"
    image.write_bytes(stimulus(case))
    initial = digest(image)
    parent, child = socket.socketpair()
    args = command(qemu, board, kernel, folder, symbols, child.fileno(), case)
    (folder / "command.json").write_text(json.dumps(args, indent=2) + "\n")
    started = time.monotonic_ns()
    proc = monitor = None
    try:
        with (folder / "qemu.log").open("wb") as log:
            proc = subprocess.Popen(args, stdout=log, stderr=log, pass_fds=(child.fileno(),))
        child.close()
        monitor = QMP(parent, folder / "qmp.jsonl")
        deadline = time.monotonic() + 120
        final_event = "handoff" if case in USER_CASES else "refusal"
        if BOOTFLOW in symbols and final_event == "refusal":
            last = symbols[STOP if BOOTTAIL in symbols else "bootflow_call_return"]
        elif PIPELINE in symbols and final_event == "refusal":
            last = symbols["pipeline_call_return"]
        elif EARLY_START in symbols and (case in LOW_MEMORY or case == SHORT):
            last = symbols["early_start_call_return"]
        elif case in LOW_MEMORY:
            last = symbols["memory_call_return" if case == "low-admit" else "boot_resources_call_return"]
        elif case == SHORT:
            last = symbols["boot_resources_call_return" if SNAPSHOT_VIEWS in symbols else "snapshot_import_call_return"]
        elif final_event == "handoff" and HANDOFF in symbols:
            last = ENTRY if ENTRYCALL in symbols else symbols["timer_handoff_call_return"]
        elif final_event == "refusal" and EXEC in symbols:
            last = symbols["image_prepare_call_return" if IMAGE_PREPARE in symbols else "exec_result_call_return"]
        else:
            last = symbols["boot_observe_" + final_event + "_return"]
        marker = f"/{last:016x}/".encode()
        # Avoid interrupting a filtered TCG block with a monitor request.
        # The trace is only a scheduling hint. The stopped QMP snapshot and
        # the full ordered CPU record are still mandatory on every launch.
        hint_until = deadline - (20 if case in symbols.get("_trace_one_instruction", ()) else 90)
        while time.monotonic() < hint_until:
            if proc.poll() is not None or (trace.exists() and marker in trace.read_bytes()):
                break
            time.sleep(0.1)
        while time.monotonic() < deadline:
            time.sleep(0.1)
            state = monitor.physical(symbols["runtime_state"], 32)
            if state[2] != 16 and not state[15]:
                continue
            monitor.command("stop")
            cpu = monitor.human("info registers")
            if "HLT=1" in cpu and "SMM=0" in cpu:
                break
            monitor.command("cont")
        else:
            raise TimeoutError("no terminal halt")
        require(monitor.command("query-status")["running"] is False, "guest resumed")
        state = monitor.physical(symbols["runtime_state"], 32)
        record = monitor.physical(symbols["fault_record"], 32)
        if ACTIVATE in symbols or RESOURCES in symbols:
            monitor.physical(symbols["paging_reload_state"], 4)
        if RESOURCES in symbols:
            monitor.physical(symbols["pmm_init_state"], 4)
        if case in LOW_MEMORY:
            monitor.physical(symbols["paging_receipt"], 4)
        if HANDOFF in symbols:
            monitor.physical(symbols["timer_start_state"], 2)
        if DESCRIPTOR in symbols:
            monitor.physical(symbols["descriptor_state"], 6)
            monitor.physical(symbols["activation_state"], 4)
        if (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols):
            monitor.physical(symbols["CTX"] + 80, 1)
            if "snapshot_begin_entry" in symbols:
                monitor.physical(symbols["CTX"], 24)
            if snapshot_dump(symbols, case):
                monitor.dump(symbols["DISK"], symbols["DISK_BYTES"], folder / "snapshot.bin")
        if IMPORT_COPY in symbols:
            import_observations(monitor.physical, symbols, case)
        stack_page = None
        if ANON in symbols:
            stack_page = anon_observations(monitor.physical, symbols, state, case in USER_CASES)
        if has_stop(symbols):
            monitor.physical(symbols["stop_report_state"], 2)
        if CALLBACK_EXIT in symbols and case in EXIT_CASES:
            monitor.physical(symbols["process_state"], 4)
        if FAULT_CAPTURE in symbols and case in FAULT_CASES:
            monitor.physical(symbols["fault_top"] - 176, 22)
        if "callback_recovery_slot" in symbols:
            check_frame_inputs(symbols, case, monitor.physical(symbols["callback_frame_input"], 3))
        check_callback_arguments(monitor.physical, symbols, case)
        if READY in symbols:
            check_ready_slots(symbols, monitor.physical(symbols["prepare_callback"], 2))
        if BOOT_TABLES in symbols:
            check_initial_table_samples(monitor.physical, symbols)
        if BOOT_RECORDS in symbols:
            check_boot_record_samples(monitor.physical, symbols, entered=case in USER_CASES)
        if EARLY_RECORDS in symbols:
            check_early_record_samples(monitor.physical, symbols)
        monitor.command("quit")
        require(proc.wait(timeout=10) == 0, "QEMU quit failed")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if monitor:
            monitor.close()
        child.close()
        parent.close()
    finished = time.monotonic_ns()
    session = bound_journal((folder / "qmp.jsonl").read_bytes(), (folder / "qmp-wire.jsonl").read_bytes(),
                            started, finished)
    require(digest(image) == initial, "read-only disk changed")
    check_snapshot(case, state, cpu, symbols, record)
    boundaries = check_trace(trace.read_text(), symbols, case, stack_page=stack_page, board=board)
    row = dict(board=board, case=case, started_ns=started, finished_ns=finished, phase=state[2],
               diagnostic=state[3], entry_count=state[13], stack_pointer=state[29],
               disk_sha256=initial, trace_sha256=digest(trace), boundaries=boundaries,
               requests=len(session["transactions"]), status="PASS")
    if snapshot_dump(symbols, case):
        row["snapshot_sha256"] = check_sector_bytes(case, image.read_bytes(), (folder / "snapshot.bin").read_bytes())
    (folder / "result.json").write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
    return replay(row, qemu, kernel, symbols, output, board, case)


def checked_symbols(build):
    kernel = build / "guest32.elf"
    report = strict_json((build / "report.json").read_bytes())
    coordinated = "memory_paging" in report
    activated = "device_activation" in report
    combined = "boot_resources" in report
    timer = "timer_handoff" in report
    descriptor = "descriptor_activation" in report
    snapshot = "snapshot_import" in report
    phased_snapshot = "snapshot_start" in report.get("snapshot_import", {})
    direct_snapshot = "snapshot_direct" in report.get("snapshot_import", {})
    copy_snapshot = "snapshot_copy" in report.get("snapshot_import", {})
    require(not copy_snapshot or direct_snapshot, "sector transfer requires direct disk operations")
    require(not direct_snapshot or phased_snapshot, "direct reader requires staged startup")
    slot_snapshot = "slot_tlb" in report.get("snapshot_import", {})
    require(not slot_snapshot or phased_snapshot, "slot snapshot without split startup")
    if not slot_snapshot:
        require(not list(build.glob("slot-snapshot.*")), "unexpected slot snapshot files")
    snapcall = report.get("boot_resources", {}).get("reads_snapshot", False)
    require(not phased_snapshot or snapcall, "split startup requires Snap-call")
    anon = "anon_stack" in report
    captured = "capture_admit" in report
    executed = "exec_result" in report
    stopped = "stop_outcome" in report
    loader = "loader_context" in report
    loader_claim = "loader_claim" in report.get("loader_context", {})
    require(not loader_claim or "pages_loader" in report, "loader checks require page handoff")
    pages = "pages_loader" in report
    linked = report.get("stop_outcome", {}).get("observer_linked", True)
    require(not (combined and (coordinated or activated)), "conflicting resource profiles")
    require(type(linked) is bool, "invalid observer selection")
    expected_objects = 102 + linked + coordinated + activated + combined + timer + descriptor + snapshot
    expected_objects += anon + captured + executed + loader + pages + ("prepare_user" in report)
    expected_objects += ("early_start" in report) + ("pipeline" in report) + ("bootflow" in report)
    expected_objects += ("descriptor_admit" in report) + ("user_entry" in report) + ("image_prepare" in report)
    expected_objects += ("fault_capture" in report) + ("callback_exit" in report) + ("callback_frame" in report)
    if "file_operations" in report:
        import disk_init_signal_files as files
        expected_objects += 1
        extra = report["file_operations"]
        profile = extra.get("profile", "mknod")
        files.verify_metadata(build, extra)
        expected_objects += "metadata" in extra
        expected_objects += "process" in extra
        expected_objects += "accounting" in extra
        expected_objects += "event" in extra
        front, ordinary = files.source(profile)[:2]
        frame_hash, file_hash = files.OBJECTS[profile][:2]
        require(report["task_controls"].get("profile") == "signal-wait"
                and digest(build / "native/075-usercopy-frame.o") == frame_hash
                and digest(build / "native/102-file-ops.o") == extra["object_sha256"] == file_hash
                and digest(build / "file-ops.hepta") == extra["source_sha256"] == sha256(ordinary).hexdigest()
                and digest(build / "task.hepta") == sha256(front).hexdigest(), "split file operations differ")
    require(report["status"] == "PASS" and report["native_objects"] == expected_objects and
            report["image_sha256"] == digest(kernel), "expected an unchanged kernel")
    if linked or report["helper_sha256"] is not None:
        require(report["helper_sha256"] == digest(build / "boot-observe.o") and
                report["source_sha256"] == digest(SOURCE), "expected an unchanged observer build")
    symbols = {k: r["value"] for k, r in elf(kernel.read_bytes())["symbols"].items()}
    import disk_init_start32 as entry32
    kernel_elf = elf(kernel.read_bytes())
    if "short_user_views" in report or "short_file_ops" in report:
        import disk_init_short_user_views as user_short
        user_short.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())], report)
    if "short_file_ops" in report or ("file_operations" in report and "short_views" in report):
        import disk_init_short_file_ops as file_short
        require("file_operations" in report, "short file operation profile is missing")
        file_short.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())], report)
    if "anon_stack" in report or "short_vm_frame" in report:
        import disk_init_short_vm_frame as vm_frame
        vm_frame.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())], report)
        require("_slot_vm_frame" not in symbols, "reserved VM stack marker")
        if "slots" in report.get("short_vm_frame", {}):
            symbols["_slot_vm_frame"] = 1
    if "short_views" in report or "short_vm" in report:
        import disk_init_short_vm as vm_short
        vm_short.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())], report)
    if "short_views" in report or "short_io" in report:
        import disk_init_short_io as io_short
        io_short.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())], report)
    if "short_views" in report or "short_select" in report:
        import disk_init_short_select as short_bridge
        short_bridge.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())], report)
    import disk_init_short_views as short
    short.verify(build, [kernel_elf, elf((build / "guest.elf").read_bytes())] if "short_views" in report
                 else [kernel_elf], report)
    import disk_init_trapbank as bank
    import disk_init_bootdata as data_owner
    bootdata = data_owner.ABI in kernel_elf["sections"]
    trapbank = bank.ABI in kernel_elf["sections"]
    require(bootdata == ("bootdata" in report) == (build / "runtime.hepta").is_file() and
            (not bootdata or trapbank), "data layout selection differs")
    import disk_init_elf32 as writer
    writer.verify(build, report)
    import disk_init_elf_export as exports
    exports.verify(build, report)
    import disk_init_constructor_link as constructor_link
    constructor_link.verify(build, report)
    import disk_init_boot_finalize as finalize
    finalize.verify(build, report)
    import disk_init_kernel_link as native_link
    native_link.verify(build, report)
    import disk_init_native_admission as native_admission
    native_admission.verify(build, report)
    native_admission.graph_link.verify(build, report)
    import disk_init_native_sources as source_owner
    source_owner.verify(build, report)
    import disk_init_native_predecessors as predecessors
    predecessors.verify(build, report)
    import disk_init_native_transport as native_transport
    native_transport.verify(build, report)
    constructors = (build / "trap-directory.bin").is_file()
    require(constructors == ("native_constructors" in report) and (not constructors or bootdata),
            "constructor mode or data layout differs")
    if constructors:
        import disk_init_native_constructors as host
        require(report["native_constructors"] == host.metadata(build) and not (build / "trap-labels.inc").exists(),
                "native constructor code or directory mode differs")
    start32 = entry32.ABI in kernel_elf["sections"]
    require(trapbank == ("trapbank" in report) == (build / "trapbank.o").is_file() and
            (not trapbank or start32), "relocatable vector selection differs")
    require(start32 == ("start32" in report) == (build / "start32.o").is_file()
            and START32 not in symbols, "startup artifact selection differs")
    if start32:
        linked_elf = build / "guest.elf"
        proof = strict_json((build / "boot.json").read_bytes())
        require(boot.rooted(symbols) and BOOT_TABLES in symbols and
                digest(linked_elf) == report["linked_sha256"] and
                report["start32"] == entry32.metadata(build, [elf(linked_elf.read_bytes()), kernel_elf], symbols)
                and report["start32"]["resolved_sha256"] == proof["bootstrap_prefix_sha256"] and
                proof["bootstrap_absolute_relocations"] == 7 and
                proof["bootstrap_object_sha256"] == entry32.OBJECT, "startup object or proof changed")
        if trapbank:
            require(report["trapbank"] == bank.metadata(build, [elf(linked_elf.read_bytes()), kernel_elf], symbols)
                    and proof["trapbank_object_sha256"] == bank.OBJECT and proof["vector_instructions"] == 758
                    and proof["assembly_instructions"] == 0, "native vector owner or proof changed")
        if bootdata:
            # HIGH_ALIAS narrows to zero in ELF32. Validate the linked image
            # with the full symbol map, then compare the guest's own ELF32 rows.
            linked_layout = elf(linked_elf.read_bytes())
            layout_symbols = {k: row["value"] for k, row in linked_layout["symbols"].items()}
            data_layout = data_owner.metadata(build, [linked_layout, kernel_elf], layout_symbols)
            require(report["bootdata"] == data_layout and
                    report["caller_sha256"] == data_layout["expanded_sha256"] and
                    proof["bootdata_object_sha256"] == data_layout["object_sha256"] and
                    proof["bootdata_symbols"] == data_layout["layout_symbols"] == 168 and
                    proof["bootdata_executable_bytes"] == data_layout["executable_bytes"] ==
                    report["assembly_calls"] == 0, "native data layout proof differs")
        symbols[START32] = entry32.EXTENT
    require((BOOT_TABLES in symbols) == ("boot_tables" in report), "boot table profile mismatch")
    if BOOT_TABLES in symbols:
        import disk_init_boot_tables as initial_tables
        import check_disk_init_boot_stack as stack
        require(report["boot_tables"] == initial_tables.metadata(build), "boot table report changed")
        parsed = elf(kernel.read_bytes())
        initial_tables.bind(parsed, symbols)
        prefix = stack.bootstrap_prefix(symbols, bootstrap=True)
        first = symbols["_start"] - parsed["sections"][".text"]["address"]
        require(parsed["sections"][".text"]["data"][first:first + len(prefix)] == prefix,
                "unexpected table activation path")
    require(("boot_records" in report) == (build / "boot-records.bin").is_file(), "boot records profile mismatch")
    if "boot_records" in report:
        import disk_init_boot_records as records
        require(BOOT_TABLES in symbols and BOOT_RECORDS not in symbols and
                report["boot_records"] == records.metadata(build, symbols) and
                records.bind(parsed, symbols) == report["boot_records"]["data_sha256"],
                "linked system record inputs changed")
        symbols[BOOT_RECORDS] = 1
    require((BOOT_ARGUMENTS in symbols) == ("boot_arguments" in report) == (build / "boot-arguments.bin").is_file(),
            "boot argument profile differs")
    if BOOT_ARGUMENTS in symbols:
        import disk_init_boot_arguments as arguments
        require(BOOT_RECORDS in symbols and BOOTFLOW in symbols and
                arguments.metadata(build, symbols) == report["boot_arguments"] and
                arguments.bind(parsed, symbols) == report["boot_arguments"]["data_sha256"],
                "linked boot arguments differ")
    require((TRAP_STUBS in symbols) == ("trap_stubs" in report) == (build / "trap-stubs.bin").is_file(),
            "trap entry profile differs")
    direct_traps = DIRECT_TRAPS in symbols
    require(direct_traps == (build / "trap-links.bin").is_file() and
            (not direct_traps or TRAP_STUBS in symbols), "direct trap links differ")
    if TRAP_STUBS in symbols:
        if direct_traps:
            import disk_init_trap_direct as stubs
            stub_info = stubs.metadata(build, symbols)
        else:
            import disk_init_trap_stubs as stubs
            stub_info = stubs.metadata(build)
        require(BOOT_RECORDS in symbols and report["trap_stubs"] == stub_info and
                stubs.bind(parsed, symbols) == report["trap_stubs"]["data_sha256"], "linked trap stubs differ")
    initialized = EARLY_RECORDS in symbols
    require(initialized == ("initialized_bytes" in report.get("early_start", {})) and
            (not initialized or EARLY_START in symbols), "early record profile differs")
    bootroot = boot.rooted(symbols)
    bootview = view.selected(kernel_elf)
    require(bootview == (build / "bootview.hepta").is_file() == ("resident_views" in report.get("bootflow", {}))
            and (not bootview or (bootroot and report["bootflow"]["resident_views"] is True and
                 report["bootflow"]["wrapper_input_copies"] == 0)), "resident boot selection differs")
    require((bootroot and not bootview) == (build / "bootroot.hepta").is_file()
            and bootroot == ("selector" in report.get("bootflow", {}))
            and (not bootroot or (native_callback.direct(symbols) and report["bootflow"]["selector"] == 24 and
                 report["bootflow"]["long_mode_assembly_instructions"] == 0 and BOOTVECTOR not in symbols)),
            "long entry profile differs")
    boottail = BOOTTAIL in symbols
    bootpair = boottail or BOOTPAIR in symbols
    require(boottail == ("boot_transfer" in report) and (boottail and not bootroot) == (build / "boottail.hepta").is_file()
            and (not boottail or (BOOTPAIR not in symbols and terminal_stop(symbols) and
                                  not (build / "bootpair.hepta").exists())), "terminal boot profile differs")
    boot_input = "bootview.hepta" if bootview else "bootroot.hepta" if bootroot else "boottail.hepta" if boottail else "bootpair.hepta" if bootpair else "bootvector.hepta"
    require((boot.vectored(symbols)) == ("vector_words" in report.get("bootflow", {})) ==
            (build / boot_input).is_file(), "boot vector profile differs")
    require(bootpair == (boottail or (build / "bootpair.hepta").is_file()) == ("tag_register" in report.get("bootflow", {}))
            and (not bootpair or (boot.vectored(symbols) and stop_vector(symbols) and
                                  not (build / "bootvector.hepta").exists())), "boot pair profile differs")
    require((BOOTFLOW in symbols) == ("bootflow" in report), "bootflow profile mismatch")
    if BOOTFLOW in symbols:
        import disk_init_bootflow as flow
        meta = report["bootflow"]
        obj = build / "bootflow.o"
        vector = boot.vectored(symbols)
        if vector:
            require(BOOT_ARGUMENTS in symbols and meta["vector_words"] == 16 and
                    (build / boot_input).read_bytes() == flow.source(True, bootpair, tail=boottail, root=bootroot, resident=bootview), "boot vector source differs")
        compiler = flow.contract.VECTOR_COMPILER if vector else flow.contract.COMPILER
        if bootpair:
            require(meta["status_register"] == "rax" and meta["tag_register"] == "rdx" and
                    meta["entry_frame_bytes"] == boot_private_size(symbols), "boot pair metadata differs")
            compiler = view.COMPILER if bootview else flow.contract.ROOT_COMPILER if bootroot else flow.contract.TAIL_COMPILER if boottail else flow.contract.PAIR_COMPILER
        require(PIPELINE not in symbols and ENTRYCALL in symbols and IMAGE_PREPARE in symbols and EARLY_START in symbols
                and "compact12_import" in report.get("exec_result", {}) and "compact14_parser" in report["exec_result"]
                and meta["source_sha256"] == sha256(flow.source(vector, bootpair, tail=boottail, root=bootroot, resident=bootview)).hexdigest() and meta["compiler_sha256"] == compiler
                and meta["metadata_sha256"] == sha256(view.metadata() if bootview else flow.contract.metadata(vector, bootpair, tail=boottail, root=bootroot)).hexdigest()
                and meta["stack_argument_bytes"] == (0 if vector else 80)
                and (meta["object_sha256"], meta["early_sha256"], meta["image_sha256"], meta["entry_sha256"])
                == flow.pins(initialized, vector=vector, pair=bootpair, tail=boottail, root=bootroot, resident=bootview), "bootflow metadata differs")
        returns = flow.verify([elf(kernel.read_bytes())], symbols, obj.read_bytes())
        origin = view.origin(symbols) if bootview else flow.contract.private_address(symbols)
        if bootview:
            require(BOOTVIEW not in symbols, "resident marker conflicts with program symbol")
            symbols[BOOTVIEW] = s_base = symbols[BOOT_ARGUMENTS]
            require(s_base + 168 == symbols["stop_words"], "resident boot and stop views drifted")
        if boottail:
            proof = strict_json((build / "boot.json").read_bytes())
            edges = report["boot_transfer"]
            if bootroot:
                require(edges["entry"]["selector"] == 24 and proof["assembly_boot_flow"] == "direct-long-entry-v1"
                        and proof["bootflow_vector_reads"] == ([origin + off for off in view.READS] if bootview
                            else [symbols[BOOTFLOW] + 55 + 14 * i for i in range(16)])
                        and (not bootview or (proof["bootflow_wrapper_copies"] == 0 and
                             proof["boot_result_reads"] == [origin + off for off in view.RESULT_READS] and
                             proof["image_call_debt"] == 440))
                        and report["boot_arguments"]["register_words"] == 0, "direct entry receipt differs")
            require(proof["boot_transfer"] == edges and proof["bootflow_transfer_site"] == symbols[BOOTTAIL]
                    and proof["bootflow_transfer_debt"] == 0 and "bootflow_call_site" not in proof
                    and report["external_native_jumps"] == 1 + (frame_transfer(symbols)) and edges["entry"]["bound"] == meta["bytes_at_transfer"]
                    and "bytes_including_arguments_and_call" not in meta, "terminal boot receipt differs")
            for name, site, target in (("entry", symbols[BOOTTAIL], symbols[BOOTFLOW]),
                                       ("continuation", symbols[BOOTFLOW] + boot.prefix(symbols) + (0x3c if bootview else 0x123), symbols[STOP])):
                edge = edges[name]
                require(edge["address"] == site and edge["target"] == target and
                        edge["caller_debt"] == edge["return_address_bytes"] == 0, "terminal boot branch differs")
            require(edges["private_call"]["target"] == origin and edges["private_call"]["caller_debt"] == (64 if bootview else 208) and
                    edges["private_call"]["address"] == symbols[BOOTFLOW] + boot.prefix(symbols) + (0x20 if bootview else 0x107), "private boot call differs")
        symbols["bootflow_private"] = origin
        symbols["bootflow_private_return"] = origin + (view.PRIVATE_RETURN if bootview else 0x1589 + boot.prefix(symbols) if boottail else 0x157b if bootpair else 0x14ef if vector else 0x14d7)
        if not bootview:
            symbols["bootflow_image_return"] = origin + 0x677
        symbols["bootflow_offset"] = origin + (0x106a if bootview else 0x10cf if bootpair else 0x1043)
        symbols["bootflow_offset_return"] = origin + (0x856 if bootview else 0x6b4)
        symbols["bootflow_check_return"] = origin + (0x893 if bootview else 0x6f1)
        symbols["early_start_call_return"], symbols["bootflow_entry_return"], symbols["image_prepare_call_return"] = returns
    require((PIPELINE in symbols) == ("pipeline" in report), "pipeline profile mismatch")
    if PIPELINE in symbols:
        import disk_init_pipeline as sequence
        meta = report["pipeline"]
        obj = build / "pipeline.o"
        require(IMAGE_PREPARE in symbols and EARLY_START in symbols and
                "compact12_import" in report.get("exec_result", {}) and
                meta["source_sha256"] == sequence.SOURCE_SHA and
                meta["compiler_sha256"] == sequence.contract.COMPILER and
                meta["metadata_sha256"] == sha256(sequence.contract.metadata()).hexdigest() and
                meta["stack_argument_bytes"] == 64 and (meta["object_sha256"], meta["early_sha256"],
                meta["image_sha256"]) == sequence.pins(initialized), "pipeline metadata differs")
        returns = sequence.verify([elf(kernel.read_bytes())], symbols, obj.read_bytes())
        symbols["pipeline_private"] = sequence.contract.private_address(symbols)
        symbols["pipeline_private_return"] = symbols[PIPELINE] + 202
        symbols["early_start_call_return"], symbols["image_prepare_call_return"] = returns
    require((IMAGE_PREPARE in symbols) == ("image_prepare" in report), "image preparation profile mismatch")
    if IMAGE_PREPARE in symbols:
        import disk_init_image_prepare as prepare
        meta = report["image_prepare"]
        obj = build / "image-prepare.o"
        require(executed and pages and all(key in report["exec_result"] for key in
                ("initializes_request", "block_size", "compact_fetch")) and
                meta["source_sha256"] == prepare.SOURCE_SHA and
                meta["compiler_sha256"] == prepare.contract.COMPILER and
                meta["metadata_sha256"] == sha256(prepare.contract.metadata()).hexdigest() and
                meta["stack_argument_bytes"] == 16 and (meta["object_sha256"], meta["exec_sha256"],
                meta["pages_sha256"]) == prepare.PINS, "image preparation metadata differs")
        returns = prepare.verify([elf(kernel.read_bytes())], symbols, obj.read_bytes())
        symbols["image_private"] = symbols[IMAGE_PREPARE] - elf(obj.read_bytes())["symbols"][IMAGE_PREPARE]["value"]
        symbols["exec_result_call_return"], symbols["pages_loader_call_return"] = returns
    require((FRAMECALL in symbols) == ("callback_frame" in report) and
            (INGRESS not in symbols or FRAMECALL in symbols), "callback frame profile mismatch")
    frametail = frame_transfer(symbols)
    direct = frametail or DIRECT_FRAME in symbols
    framepair = frametail or FRAMEPAIR in symbols
    captureview = capture_views(symbols)
    native = native_callback.direct(symbols)
    require(native == ("assembly_jumps" in report.get("callback_frame", {})) ==
            (build / "boot-records.hepta").is_file() and (not native or
            (captureview and report["callback_frame"]["assembly_jumps"] == 0 and
             symbols["boot_flow_end"] == symbols["trap_0"] and FRAMETAIL not in symbols)),
            "direct capture selection differs")
    framevector = captureview or FRAMEVECTOR in symbols
    require(captureview == ("resident_words" in report.get("callback_frame", {})) ==
            (build / "callback-resident.hepta").is_file() and (not captureview or direct_traps),
            "resident callback selection changed")
    require(direct == ("direct_frame" in report.get("callback_frame", {})) and (not direct or framepair),
            "direct frame selection differs")
    if direct:
        import disk_init_direct_frame as leaf
        proof = strict_json((build / "syscall.json").read_bytes())
        observed = report["callback_frame"]["direct_frame"]
        require(observed == proof["callback"]["direct_frame"] and
                observed["capture_return"] == symbols["native_syscall_capture"] + 0x178 and
                observed["omitted_saves"] == list(leaf.CALLEE_SAVES) and observed["checked_instructions"] > 0 and
                observed["original_debt"] == 224 and
                (observed["transfer_debt"] == proof["initial_stack_bytes"] == 168 if frametail else
                 observed["call_debt"] == proof["initial_stack_bytes"] == 176),
                "direct frame receipt differs")
        if frametail:
            import disk_init_frame_transfer as transfer
            transfer.bind(parsed, symbols)
            owner = symbols[FRAMECALL]
            require(boottail and "call_debt" not in observed and observed["observation_debt"] == 176 and
                    report["assembly_calls"] == 0 and report["external_native_jumps"] == 2 and
                    report["callback_transfer"] == proof["callback"]["dispatch_transport"] ==
                    dict(address=symbols["native_syscall_capture"] + 0x176 if native else symbols[FRAMETAIL],
                         target=owner, target_name=FRAMECALL, return_address_bytes=8 if native else 0, inherited_return=observed["capture_return"],
                         resume_ret=owner + (0x96 if captureview else 0xa4), transfer_debt=168), "callback transfer receipt differs")
            if captureview:
                live = proof["callback"]
                entry = report["callback_frame"]
                require(live["resident_views"] == [owner + 0x15 + 14 * i for i in range(5)] and
                        live["refusal_views"] == [owner + 0xa2 + 5 * i for i in range(4)] and
                        "framevector_reads" not in live and live["result_reads"] == [owner + 0x82, owner + 0x89] and
                        entry["resident_words"] == 5 and entry["refusal_view_bytes"] == 32 and
                        entry["vector_loads"] == 0, "fixed callback view receipt differs")
            for key, offset, target, debt in (("private_call", 0x7d if captureview else 0x8b, owner - 0xd74, 136),
                                              ("refusal_transfer", 0xb9 if captureview else 0xb7,
                                               symbols[STOP], 40 if captureview else 8)):
                edge = observed[key]
                require(edge["address"] == owner + offset and edge["target"] == target and
                        edge["caller_debt"] == debt and
                        (key == "private_call" or edge["return_address_bytes"] == 0),
                        "callback private call or refusal transfer differs")
        else:
            leaf.bind(parsed, symbols)
    require(frametail == ("callback_transfer" in report) and
            (frametail and not captureview) == (build / "callback-tail.hepta").is_file() and
            (not frametail or not (build / "callback-halt.hepta").exists()), "callback transfer profile differs")
    haltframe = frametail or HALTFRAME in symbols
    require(haltframe == ("native_halt" in report.get("callback_frame", {})) ==
            (frametail or (build / "callback-halt.hepta").is_file()) and (not haltframe or direct),
            "terminal callback selection differs")
    if haltframe:
        import framecall_contract as contract
        origin = contract.halt_origin(symbols)
        require(report["callback_frame"]["native_halt"] == proof["callback"]["native_halt"] ==
                dict(decision=origin + 0x900, terminal=origin + 0x962, halt=origin + 0x963,
                     repeat=origin + 0x964, return_path=origin + 0x925, action=16),
                "terminal callback proof differs")
    frame_input = "callback-resident.hepta" if captureview else "callback-tail.hepta" if frametail else "callback-halt.hepta" if haltframe else "callback-pair.hepta" if framepair else "callback-vector.hepta"
    require((framepair and not haltframe) == (build / "callback-pair.hepta").is_file() and framepair ==
            ("action_register" in report.get("callback_frame", {})) ==
            ("value_register" in report.get("callback_frame", {})) and
            (build / "callback-vector.hepta").is_file() == (framevector and not framepair)
            and (not framepair or framevector), "callback result profile differs")
    require(framevector == ("callback_words" in symbols) == ("entry_vectors" in report) ==
            ("vector_words" in report.get("callback_frame", {})) == (build / frame_input).is_file() ==
            (build / "entry-vectors.bin").is_file(), "frame vector profile differs")
    if framevector:
        import disk_init_entry_vectors as vectors
        require(BOOT_RECORDS in symbols and FRAMECALL in symbols and INGRESS not in symbols and
                report["entry_vectors"] == vectors.metadata(build) and
                vectors.bind(parsed, symbols) == report["entry_vectors"]["data_sha256"], "callback words changed")
    stopvector = stop_vector(symbols)
    haltstop = terminal_stop(symbols)
    gate = fault_gate(symbols)
    require(gate == ("fault_gate" in report) == (build / "faultgate.hepta").is_file() and
            (not gate or (frametail and TRAP_STUBS in symbols and not (build / "haltstop.hepta").exists())),
            "fault gate compiler profile differs")
    require(haltstop == ("stop_transfer" in report) == (gate or (build / "haltstop.hepta").is_file()) and
            (not haltstop or (stopvector and bootpair)) and
            (stopvector and not haltstop) == (build / "stopvector.hepta").is_file(),
            "terminal stop compiler selection differs")
    require(stopvector == ("stop_words" in symbols) == ("stop_vector" in report) ==
            (build / "stop-vector.bin").is_file() ==
            (build / "stop-vector.o").is_file(), "stop vector profile differs")
    if stopvector:
        require(framevector and boot.vectored(symbols) and shared_fault(symbols) and
                report["stop_vector"] == vectors.stop_metadata(build) and
                vectors.bind_stop(parsed, symbols) == report["stop_vector"]["data_sha256"], "stop words differ")
    if FRAMECALL in symbols:
        import disk_init_callback_frame as delivery
        component = report["callback_frame"]
        bridge = build / ("short-user-views" if "short_user_views" in report else "native") / "075-usercopy-frame.o"
        prior = build / "callback-exit.o"
        owner = build / "callback-frame.o"
        embedded = "callback_recovery_slot" in symbols
        ingress = INGRESS in symbols
        require((ingress or framevector) == ("stack_argument_bytes" in component) == ("previous_sha256" in component)
                and (not (ingress or framevector) or embedded), "callback ingress profile differs")
        if ingress:
            require(component["previous_sha256"] == digest(build / "callback-frame.original.o") ==
                    delivery.contract.OBSERVED_OBJECT and component["stack_argument_bytes"] == 16 and
                    digest(build / "callback-ingress.hepta") == delivery.INGRESS_SHA, "callback ingress changed")
        compiler = delivery.contract.INGRESS_COMPILER if ingress else delivery.contract.COMPILER
        if framevector:
            require(component["previous_sha256"] == digest(build / "callback-frame.original.o") ==
                    delivery.contract.OBSERVED_OBJECT and component["stack_argument_bytes"] == 0 and
                    component["vector_words"] == 5 and
                    digest(build / frame_input) == (delivery.CAPTURE_SHA if captureview else delivery.TAIL_SHA if frametail else delivery.HALT_SHA if haltframe else leaf.SOURCE if direct
                                                   else delivery.PAIR_SHA if framepair else delivery.VECTOR_SHA),
                    "callback vector changed")
            compiler = (delivery.contract.CAPTURE_COMPILER if captureview else delivery.contract.TAIL_COMPILER if frametail else delivery.contract.HALT_COMPILER if haltframe else
                        delivery.contract.PAIR_COMPILER if framepair else delivery.contract.VECTOR_COMPILER)
            if framepair:
                require(component["action_register"] == "rdx" and component["value_register"] == "rax",
                        "callback pair register binding differs")
        require(embedded == ("observer_sha256" in component), "frame observation profile differs")
        observer = None
        if embedded:
            observer = (build / "native/089-callback-observe.o").read_bytes()
            require(component["observer_sha256"] == sha256(observer).hexdigest() == delivery.contract.OBSERVER_SHA and
                    digest(build / "callback-frame.hepta") == delivery.OBSERVED_SHA, "callback observer changed")
        require(CALLBACK_EXIT in symbols and component["object_sha256"] == delivery.contract.object_sha(embedded, ingress, vector=framevector, pair=framepair, direct=direct, halt=haltframe, tail=frametail, captureview=captureview) and
                component["source_sha256"] == sha256(delivery.owner_source(embedded, ingress, vector=framevector, pair=framepair, direct=direct, halt=haltframe, tail=frametail, captureview=captureview)).hexdigest() and
                component["compiler_sha256"] == compiler and
                component["bridge_sha256"] == digest(bridge) and component["prior_sha256"] == digest(prior) and
                component["metadata_sha256"] == sha256(delivery.contract.metadata(observe=embedded, ingress=ingress, vector=framevector, pair=framepair, halt=haltframe, tail=frametail, captureview=captureview)).hexdigest(),
                "callback frame inputs differ")
        returns = delivery.verify([elf(kernel.read_bytes())], symbols, owner.read_bytes(),
                                  bridge.read_bytes(), prior.read_bytes(), observer=observer)
        if embedded:
            symbols["frame_observer_return"] = returns.pop(0)
        symbols["frame_bridge_return"], symbols["frame_completion_return"] = returns
    require((CALLBACK_EXIT in symbols) == ("callback_exit" in report), "callback exit profile mismatch")
    if CALLBACK_EXIT in symbols:
        import disk_init_callback_exit as completion
        component = report["callback_exit"]
        require(component["object_sha256"] == completion.OBJECT and
                component["source_sha256"] == digest(completion.SOURCE) == completion.SOURCE_SHA and
                component["compiler_sha256"] == completion.PROFILE[1] and
                component["core_sha256"] == completion.CORE[1] and
                component["admitted_object_sha256"] == list(completion.PINS), "callback exit inputs differ")
        raw = (build / "callback-exit.o").read_bytes()
        returns = completion.bind_object([elf(kernel.read_bytes())], symbols, raw, frame=FRAMECALL in symbols)
        symbols["exit_dispatch_return"], symbols["exit_publication_return"] = returns
        dispatch = build / "native/100-callback-dispatch.o"
        require(digest(dispatch) == completion.PINS[1], "dispatch object differs")
        body = elf(dispatch.read_bytes())
        origin = symbols[DISPATCH] - body["symbols"][DISPATCH]["value"]
        offset, _, addend = struct.unpack("<QQq", body["sections"][".rela.text"]["data"])
        require(addend == -4, "finish relocation differs")
        symbols["exit_finish_return"] = origin + offset + 4
    require((FAULT_CAPTURE in symbols) == ("fault_capture" in report), "fault profile mismatch")
    require((shared_fault(symbols)) == ("faultcall" in report) and
            (not shared_fault(symbols) or (stopped and FAULT_CAPTURE in symbols)), "shared stop profile mismatch")
    if FAULT_CAPTURE in symbols:
        import disk_init_fault_capture as fault
        component = report["fault_capture"]
        parsed = elf(kernel.read_bytes())
        if shared_fault(symbols):
            import disk_init_fault_stop as shared
            shared.bind(parsed, symbols)
            if haltstop:
                if bootdata:
                    # The pinned data-only object cannot contain an instruction
                    # or a relocation so no caller can originate in this object.
                    require(data_layout["executable_bytes"] == 0 and not (build / "runtime.S").exists(),
                            "unexpected executable layout")
                    assembly = []
                else:
                    assembly = [row.split()[1] for row in (build / "runtime.S").read_text().splitlines()
                                if row.startswith("    call ")]
                proof = strict_json((build / "fault.json").read_bytes())
                if gate:
                    import disk_init_fault_gate as handler
                    boot_proof = strict_json((build / "boot.json").read_bytes())
                    callback = strict_json((build / "syscall.json").read_bytes())
                    gate_report = report["fault_gate"]
                    entry = proof["ist1"]
                    require(gate_report["ist1"] == entry and entry["fault"] and not assembly and
                            gate_report["ordinary"] == boot_proof["ist1"] == callback["callback"]["ist1"] and
                            gate_report["assembly_instructions"] == boot_proof["assembly_instructions"] and
                            (gate_report["assembly_instructions"] == 0 if trapbank else
                             gate_report["assembly_instructions"] > 256) and
                            gate_report["assembly_returns"] == 0 and
                            not boot_proof["ist1"]["fault"] and not boot_proof["ist1"]["additional_bytes"] and
                            entry["saved_registers"] == list(handler.SAVED) and
                            entry["view_words"] == vectors.stop_values(symbols) and
                            entry["normalized_rsp"] == symbols["fault_top"] - 56 and
                            entry["normalized_bytes"] == proof["initial_stack_bytes"] == 56 and
                            entry["fault_stack_bytes"] == entry["additional_bytes"] + 56 == 208 and
                            entry["common"] == symbols[STOP] + shared.contract.GATE_SIZE and
                            entry["return_address_bytes"] == 0 and proof["fatal_entry_rsp_modulo_16"] == 8 and
                            proof["fatal_prefix"] == handler.prefix(symbols), "IST1 receipt differs")
                terminal = shared.contract.terminal(symbols)
                if direct_traps:
                    rows = stubs.bind_stubs(parsed, symbols)
                    import disk_init_stop_transfer as transfer
                    sites = transfer.vector_edges(parsed, symbols, proof["fatal_root_vectors"])
                    require(proof["stubs"] == rows and "fatal_root_transfer" not in proof,
                            "direct vector entries changed")
                    incoming = dict(vector_sites=sites)
                else:
                    require(proof["fatal_root_transfer"]["address"] == symbols[HALTSTOP] and
                            proof["fatal_root_transfer"]["return_address_bytes"] == 0 and
                            "fatal_root_vectors" not in proof, "shared trap jump changed")
                    incoming = dict(site=symbols[HALTSTOP])
                require(report["stop_transfer"] == dict(**incoming, target=symbols[STOP],
                        private=shared.contract.private(symbols), terminal=terminal, assembly_jumps=int(not direct_traps),
                        native_tail_jumps=1, return_address_bytes=0, assembly_call_targets=assembly) and
                        report["assembly_calls"] == len(assembly) and STOP not in assembly and
                        proof["native_halt"] == terminal and "fatal_root_call" not in proof,
                        "stop transfer receipt differs")
        else:
            fault.bind(parsed, symbols)
        raw = (build / "fault-capture.o").read_bytes()
        require(component["source_sha256"] == sha256(fault.source()).hexdigest() ==
                digest(build / "fault-capture.hepta") and component["object_sha256"] == fault.OBJECT and
                component["compiler_sha256"] == fault.COMPILER and
                component["previous_sha256"] == digest(build / "native/101-fault-controls.o") == fault.PREVIOUS and
                component["publisher_sha256"] == digest(build / "native/087-fault-publish.o") ==
                fault.PUBLISH_OBJECT, "fault capture profile changed")
        symbols["fault_capture_origin"] = fault.bind_object([parsed], symbols, raw)
    parser_profile = "compact14_parser" in report.get("exec_result", {})
    owner_profile = "compact14_ownership" in report.get("anon_stack", {})
    require(parser_profile == owner_profile, "incomplete compact14 profile")
    block_parser = "block14_parser" in report.get("exec_result", {})
    block_owner = "block14_ownership" in report.get("anon_stack", {})
    require(block_parser == block_owner == (build / "block14-parser.o").is_file() ==
            (build / "block14-ownership.o").is_file() and (not block_owner or
            (owner_profile and "scan_sha256" in report["anon_stack"]["compact14_ownership"])),
            "incomplete block14 providers")
    if parser_profile:
        import disk_init_compact14 as deep
        require("compact_fetch" in report["exec_result"] and READY in symbols,
                "compact14 requires compact fetch and prepared context")
        image = elf(kernel.read_bytes())
        for kind, key in (("parser", "exec_result"), ("ownership", "anon_stack")):
            sites = deep.bind(build, image, symbols, report[key], kind)
            symbols["compact14_" + kind], symbols["compact14_" + kind + "_return"] = sites
            if block_owner:
                require("block14_" + kind not in symbols, "block14 marker shadows linked symbol")
                symbols["block14_" + kind] = sites[0]
        if "scan_sha256" in report["anon_stack"]["compact14_ownership"]:
            import disk_init_ownership_spans as spans
            symbols["span_scanner"] = symbols["compact14_ownership"] + spans.ENTRIES["f4"][0]
        caller = vm_frame.selected(report) if "short_vm_frame" in report else deep
        symbols["live_ownership_return"], symbols["staged_ownership_return"] = caller.ownership_returns(
            build, image, symbols)
    wide_claim = "compact12_claim" in report.get("boot_resources", {})
    wide_import = "compact12_import" in report.get("exec_result", {})
    require(wide_claim == wide_import, "incomplete compact12 profile")
    block_claim = "block12_claim" in report.get("boot_resources", {})
    block_import = "block12_import" in report.get("exec_result", {})
    require(block_claim == block_import == (build / "block12-claim.o").is_file() ==
            (build / "block12-import.o").is_file() and (not block_claim or wide_claim),
            "incomplete block-local providers")
    if wide_claim:
        import disk_init_compact12 as wide
        require("compact_memory" in report["boot_resources"] and "compact_fetch" in report["exec_result"],
                "compact12 requires both compact coordinators")
        for kind, key in (("claim", "boot_resources"), ("import", "exec_result")):
            sites = wide.bind(build, elf(kernel.read_bytes()), symbols, report[key], kind)
            symbols["compact12_" + kind], symbols["compact12_" + kind + "_return"] = sites
            if block_claim:
                require("block12_" + kind not in symbols, "block marker shadows linked symbol")
                symbols["block12_" + kind] = sites[0]
    require((MEMORY in symbols) == coordinated, "memory profile mismatch")
    if coordinated:
        from disk_init_memory_paging import SOURCE as coordinator
        obj = build / "memory-paging.o"
        component = report["memory_paging"]
        require(component["source_sha256"] == digest(coordinator) and
                component["object_sha256"] == digest(obj), "coordinator changed")
        raw = elf(obj.read_bytes())
        origin = symbols[MEMORY] - raw["symbols"][MEMORY]["value"]
        calls = list(struct.iter_unpack("<QQq", raw["sections"][".rela.text"]["data"]))
        require(len(calls) == 2, "expected two provider calls")
        symbols["allocate_return"], symbols["publish_return"] = [origin + row[0] + 4 for row in calls]
    require((ACTIVATE in symbols) == activated, "activation profile mismatch")
    require((RESOURCES in symbols) == combined, "resource profile mismatch")
    phase = report.get("boot_resources", {}).get("publishes_phase", False)
    require(type(phase) is bool and (PHASE in symbols) == phase and
            ("boot_observe_admitted_call" in symbols) != phase, "phase publication differs")
    if activated or combined:
        import bootcall_contract
        returns = {RELOAD: "reload_return", PIC: "pic_return", PREPARE: "prepare_return"}
        if combined:
            if snapcall:
                import disk_init_resource_snapshot as owner
                obj = build / "resource-snapshot.o"
                returns[SNAPSHOT_VIEWS] = "snapshot_views_return"
            else:
                import disk_init_boot_resources as owner
                obj = build / "boot-resources.o"
            component = report["boot_resources"]
            import disk_init_compact_memory as allocation
            memory_returns = allocation.bind(build, elf(kernel.read_bytes()), symbols, component)
            if "compact_memory" in component:
                symbols["memory_pmm_return"], symbols["memory_claim_return"] = memory_returns
            block_pmm = "block12_pmm" in component
            require(not block_pmm or (block_claim and "compact_pmm" in component),
                    "incomplete PMM block providers")
            if "compact_pmm" in component:
                import disk_init_compact_pmm as pmm
                symbols.update(pmm.bind(build, elf(kernel.read_bytes()), symbols, component))
                if block_pmm:
                    require("block12_pmm" not in symbols, "PMM block marker shadows linked symbol")
                    symbols["block12_pmm"] = symbols["pmm_coordinator_private"]
            returns.update({ALLOCATE: "allocate_return", PUBLISH: "publish_return"})
        else:
            import disk_init_device_activate as owner
            obj = build / "device-activate.o"
            component = report["device_activation"]
        source = owner.source(phase) if combined else owner.source()
        require(component["source_sha256"] == sha256(source).hexdigest() and
                component["object_sha256"] == digest(obj), "bootcall source or object changed")
        raw = obj.read_bytes()
        origin = symbols[owner.SYMBOL] - elf(raw)["symbols"][owner.SYMBOL]["value"]
        if snapcall:
            observed = owner.contract.inspect_object(raw, phase)
            if slot_snapshot:
                import disk_init_slot_snapshot as stages
            else:
                import disk_init_snapshot_start as stages
            if slot_snapshot:
                terminal = stages.terminal(report["snapshot_import"])
            elif direct_snapshot:
                import disk_init_snapshot_direct as direct_driver
                terminal = direct_driver.OBJECT
                if copy_snapshot:
                    import disk_init_snapshot_copy as sector_copy
                    terminal = sector_copy.OBJECT
            else:
                terminal = stages.OBJECT if phased_snapshot else owner.contract.TERMINAL
            require(component["metadata_sha256"] == observed["metadata_sha256"] and
                    component["snapshot_sha256"] == terminal and
                    digest(build / "snapshot-import.o") == owner.contract.TERMINAL and
                    component["compiler_sha256"] == owner.contract.COMPILER, "Snap-call evidence differs")
        else:
            observed = bootcall_contract.inspect_object(raw, imports=owner.IMPORTS, exports=owner.EXPORTS)
        for call in observed["relocations"]:
            symbols[returns[call["target"]]] = origin + call["offset"] + 4
    require((HANDOFF in symbols) == timer and ("boot_observe_handoff_call" in symbols) != timer,
            "timer handoff profile mismatch")
    launch = LAUNCH in symbols
    prepared = READY in symbols
    entrycall = ENTRYCALL in symbols
    require(prepared == ("prepare_user" in report) and (not prepared or (anon and launch)),
            "prepared user entry profile differs")
    require(entrycall == ("user_entry" in report) and (not entrycall or (prepared and stopped)),
            "user handoff profile differs")
    if entrycall:
        import disk_init_user_entry as entry
        component = report["user_entry"]
        require(component["object_sha256"] == entry.contract.OBJECT and
                component["source_sha256"] == digest(entry.SOURCE) == entry.SOURCE_SHA and
                component["compiler_sha256"] == entry.contract.COMPILER and
                component["prepare_sha256"] == entry.ready.contract.OBJECT and
                component["terminal_sha256"] == entry.contract.TERMINAL_SHA and
                component["metadata_sha256"] == sha256(entry.contract.metadata()).hexdigest(),
                "user handoff inputs differ")
        handoff = entry.verify([elf(kernel.read_bytes())], symbols, (build / "user-entry.o").read_bytes(),
                               (build / "prepare-user.o").read_bytes(), (build / "native/035-named.o").read_bytes())
        require(all(component[k] == handoff[k] for k in ("argument_site", "call_site")), "handoff sites differ")
        symbols["entry_prepare_return"] = handoff["prepare_return"]
        symbols["entry_terminal_return"] = handoff["terminal_return"]
    if prepared:
        import disk_init_prepare_user as ready
        component = report["prepare_user"]
        require(component["object_sha256"] == ready.contract.OBJECT and
                component["source_sha256"] == digest(ready.SOURCE) == ready.SOURCE_SHA and
                component["compiler_sha256"] == ready.contract.COMPILER and
                component["initializer_sha256"] == ready.contract.ANON_SHA and
                component["launch_sha256"] == ready.launch.contract.OBJECT and
                component["metadata_sha256"] == sha256(ready.contract.metadata()).hexdigest(),
                "prepared entry inputs differ")
        returns = ready.verify([elf(kernel.read_bytes())], symbols, (build / "prepare-user.o").read_bytes(),
                               (build / "anon-stack.o").read_bytes(), (build / "launch.o").read_bytes(),
                               entrycall=entrycall)
        symbols["ready_anon_return"], symbols["ready_launch_return"] = returns
    require(report.get("timer_handoff", {}).get("launch", False) is launch and (not launch or timer),
            "launch profile differs")
    if launch:
        import disk_init_launch as setup
        obj = build / "launch.o"
        component = report["timer_handoff"]
        require(component["fixed_roots"] is True and component["source_sha256"] ==
                sha256(setup.source()).hexdigest() == digest(build / "launch.hepta") and
                component["compiler_sha256"] == setup.contract.COMPILER and
                component["object_sha256"] == digest(obj) == setup.contract.OBJECT and
                component["previous_sha256"] == digest(build / "timer-handoff.o") == setup.contract.PREVIOUS and
                component["provider_sha256"] == setup.timer.PROVIDER and
                component["syscall_sha256"] == digest(build / "native/097-syscall-start.o") ==
                setup.contract.SYSCALL_OBJECT, "launch source, terminal or coordinator changed")
        parsed = elf(kernel.read_bytes())
        if not prepared:
            setup.bind(parsed, symbols)
        returns = setup.contract.bind_images([parsed], symbols, obj.read_bytes())
        symbols["launch_syscall_return"], symbols["timer_terminal_return"] = returns
    elif timer:
        import disk_init_timer_handoff as handoff
        obj = build / "timer-handoff.o"
        component = report["timer_handoff"]
        fixed = "timer_fixed_roots" in symbols
        require(component.get("fixed_roots", False) is fixed and
                component["source_sha256"] == sha256(handoff.source(fixed)).hexdigest() and
                component["object_sha256"] == digest(obj), "timer source or object changed")
        raw = obj.read_bytes()
        origin = symbols[HANDOFF] - elf(raw)["symbols"][HANDOFF]["value"]
        exports = handoff.FIXED_EXPORTS if fixed else handoff.EXPORTS
        observed = handoff.contract.inspect_object(raw, imports=handoff.IMPORTS, exports=exports)
        symbols["timer_terminal_return"] = origin + observed["relocations"][0]["offset"] + 4
    require((EARLY_START in symbols) == ("early_start" in report), "early startup profile mismatch")
    if EARLY_START in symbols:
        import disk_init_early_start as initial
        obj = build / "early-start.o"
        meta = report["early_start"]
        expected_source = initial.SOURCE_SHA
        if initialized:
            import disk_init_early_records as live
            require(meta["initialized_bytes"] == 672 and meta["previous_sha256"] == initial.contract.OBJECT ==
                    digest(build / "early-start.original.o"), "early initializer predecessor changed")
            expected_source = live.SOURCE_SHA
        require(phase and snapcall and EARLY in symbols and "compact_memory" in report["boot_resources"] and
                meta["source_sha256"] == expected_source and meta["compiler_sha256"] == initial.contract.COMPILER
                and meta["metadata_sha256"] == sha256(initial.contract.metadata()).hexdigest() and
                meta["stack_argument_bytes"] == 32 and (meta["object_sha256"], meta["descriptor_sha256"],
                meta["resources_sha256"]) == initial.pins(initialized), "early startup metadata differs")
        returns = initial.verify([elf(kernel.read_bytes())], symbols, obj.read_bytes())
        symbols["early_start_private"] = symbols[EARLY_START] - elf(obj.read_bytes())["symbols"][EARLY_START]["value"]
        symbols["memory_call_return"], symbols["boot_resources_call_return"] = returns
    require((EARLY in symbols) == ("descriptor_admit" in report), "descriptor admission profile mismatch")
    if EARLY in symbols:
        import disk_init_descriptor_admit as early
        component = report["descriptor_admit"]
        require(descriptor and captured and component["object_sha256"] == early.contract.OBJECT and
                component["source_sha256"] == digest(early.SOURCE) == early.SOURCE_SHA and
                component["compiler_sha256"] == early.contract.COMPILER and
                component["descriptor_sha256"] == early.contract.DESCRIPTOR_SHA and
                component["capture_sha256"] == early.contract.CAPTURE_SHA and
                component["metadata_sha256"] == sha256(early.contract.metadata()).hexdigest(),
                "descriptor admission inputs differ")
        returns = early.verify([elf(kernel.read_bytes())], symbols, (build / "descriptor-admit.o").read_bytes(),
                               (build / "descriptor-activate.o").read_bytes(), (build / "capture-admit.o").read_bytes(),
                               earlycall=EARLY_START in symbols)
        symbols["early_descriptor_return"], symbols["early_capture_return"] = returns
    require((DESCRIPTOR in symbols) == descriptor and ("descriptors_call_site" in symbols) != descriptor,
            "descriptor activation profile mismatch")
    if descriptor:
        import disk_init_descriptor_activate as tables
        obj = build / "descriptor-activate.o"
        component = report["descriptor_activation"]
        require(component["source_sha256"] == sha256(tables.source()).hexdigest() and
                component["object_sha256"] == digest(obj), "descriptor source or object changed")
        raw = obj.read_bytes()
        origin = symbols[DESCRIPTOR] - elf(raw)["symbols"][DESCRIPTOR]["value"]
        observed = tables.contract.inspect_object(raw, imports=tables.IMPORTS, exports=tables.EXPORTS)
        returns = {DESCRIPTOR_START: "descriptor_start_return", IDT: "descriptor_idt_return",
                   TSS: "descriptor_tss_return"}
        for call in observed["relocations"]:
            symbols[returns[call["target"]]] = origin + call["offset"] + 4
        original = build / "native/094-descriptor-start.o"
        require(digest(original) == component["provider_sha256"] == tables.PINNED[94],
                "descriptor provider changed")
        body = elf(original.read_bytes())
        origin = symbols[DESCRIPTOR_START] - body["symbols"][DESCRIPTOR_START]["value"]
        offset, _, addend = struct.unpack("<QQq", body["sections"][".rela.text"]["data"])
        require(addend == -4, "descriptor constructor displacement differs")
        symbols["descriptor_tables_return"] = origin + offset + 4
    require(type(snapcall) is bool and (not snapcall or (snapshot and combined)) and
            (SNAPSHOT in symbols) == (snapshot and not snapcall) and (SNAPSHOT_VIEWS in symbols) == snapcall and
            ("snapshot_call_site" in symbols) != snapshot,
            "snapshot import profile mismatch")
    if snapshot:
        import disk_init_snapshot_import as reader
        obj = build / "snapshot-import.o"
        component = report["snapshot_import"]
        prior = reader.private_binding(build / "native/036-named.o", obj, views=snapcall)
        if phased_snapshot:
            if slot_snapshot:
                obj, driver = build / "slot-snapshot.o", stages
            elif copy_snapshot:
                obj, driver = build / "snapshot-copy.o", sector_copy
            elif direct_snapshot:
                obj, driver = build / "snapshot-direct.o", direct_driver
            else:
                obj, driver = build / "snapshot-start.o", stages
            symbols.update(driver.bind(build, elf(kernel.read_bytes()), symbols, component))
            require("_slot_snapshot" not in symbols, "reserved snapshot marker")
            if slot_snapshot:
                symbols["_slot_snapshot"] = 1
        require(component["source_sha256"] == sha256(reader.source(snapcall)).hexdigest() and
                component["object_sha256"] == digest(obj), "snapshot source or object changed")
        require(all(component[key] == value for key, value in prior.items()), "snapshot body differs")
        name = SNAPSHOT_VIEWS if snapcall else SNAPSHOT
        origin = symbols[name] - elf(obj.read_bytes())["symbols"][name]["value"]
        body = elf(obj.read_bytes())["sections"][".text"]["data"]
        require(reader.binding.section_bytes(elf(kernel.read_bytes()), origin, len(body)) == body,
                "snapshot provider changed")
        symbols["snapshot_private"] = origin + prior["snapshot_offset"]
        symbols["snapshot_private_return"] = origin + prior["snapshot_return"]
    require((ANON in symbols) == anon and ("anon_init_call_site" in symbols) != anon,
            "anonymous initialization profile mismatch")
    if anon:
        import disk_init_anon_stack as owner
        obj = build / "anon-stack.o"
        component = report["anon_stack"]
        context = "context_sha256" in component
        require(context == (CONTEXT_COPY in symbols) == ("user_context_call_site" not in symbols),
                "user context profile mismatch")
        require(component["source_sha256"] == sha256(owner.source(context, prepared=prepared)).hexdigest() and
                component["object_sha256"] == digest(obj), "anonymous stack source or object changed")
        raw = obj.read_bytes()
        origin = symbols[ANON] - elf(raw)["symbols"][ANON]["value"]
        observed = owner.contract.inspect_object(raw, imports=owner.imports(context), exports=owner.EXPORTS)
        returns = {STACK: "anon_stack_provider_return", INIT: "anon_initializer_return",
                   CONTEXT: "context_provider_return"}
        for call in observed["relocations"]:
            symbols[returns[call["target"]]] = origin + call["offset"] + 4
        original = build / "native/082-stack-start.o"
        require(digest(original) == component["stack_sha256"] == owner.PINNED[82], "stack provider changed")
        body = elf(original.read_bytes())
        origin = symbols[STACK] - body["symbols"][STACK]["value"]
        offset, _, addend = struct.unpack("<QQq", body["sections"][".rela.text"]["data"])
        require(addend == -4, "stack constructor displacement differs")
        symbols["stack_page_return"] = origin + offset + 4
        if context:
            original = build / "native/083-context-start.o"
            require(digest(original) == component["context_sha256"] == owner.CONTEXT_PINNED[83] and
                    digest(build / "native/052-user-context.o") ==
                    component["context_provider_sha256"] == owner.CONTEXT_PINNED[52], "context provider changed")
            body = elf(original.read_bytes())
            origin = symbols[CONTEXT] - body["symbols"][CONTEXT]["value"]
            offset, _, addend = struct.unpack("<QQq", body["sections"][".rela.text"]["data"])
            require(addend == -4, "context constructor displacement differs")
            symbols["context_constructor_return"] = origin + offset + 4
    require((CAPTURE in symbols) == captured and ("boot_observe_capture_call" in symbols) != captured,
            "capture profile mismatch")
    if captured:
        import disk_init_capture_admit as capture
        obj = build / "capture-admit.o"
        component = report["capture_admit"]
        require(component["source_sha256"] == digest(capture.SOURCE) and
                component["object_sha256"] == component["admitted_object_sha256"][0] == digest(obj),
                "capture source or object changed")
        body = elf(obj.read_bytes())
        origin = symbols[CAPTURE] - body["symbols"][CAPTURE]["value"]
        offset, _, addend = struct.unpack("<QQq", body["sections"][".rela.text"]["data"])
        require(addend == -4, "admission displacement differs")
        symbols["capture_provider_return"] = origin + offset + 4
        local = "block12_memory" in component
        require(local == (build / "boot-memory-admit.o").is_file() and (not local or block_claim),
                "incomplete boot memory group")
        if local:
            import disk_init_block_memory as memory
            sites = memory.bind(build, elf(kernel.read_bytes()), symbols, component)
            require(not set(sites).intersection(symbols), "memory markers shadow linked symbols")
            symbols.update(sites)
    require((EXEC in symbols) == executed and ("boot_observe_refusal_call" in symbols) != executed,
            "exec profile mismatch")
    if executed:
        component = report["exec_result"]
        imported = IMPORT_COPY in symbols
        initialize = IMPORT_SLOT in symbols
        require(component.get("initializes_request", False) is initialize and (not initialize or imported) and
                component.get("imports_vfs", False) is imported and ("import_call_site" in symbols) != imported,
                "VFS import profile differs")
        if imported:
            import disk_init_import_exec as execute
            obj = build / "import-exec.o"
            expected = execute.INITIALIZED_OBJECT if initialize else execute.OBJECT
            require(digest(obj) == expected and component["compiler_sha256"] == execute.COMPILER,
                    "compact caller differs")
            import disk_init_import_block_size as reader
            reader.bind(build, elf(kernel.read_bytes()), symbols, component)
            import disk_init_compact_fetch as fetch
            returns = fetch.bind(build, elf(kernel.read_bytes()), symbols, component)
            local = "block14_elf" in component
            require(local == (build / "block14-prepare.o").is_file() and (not local or block_parser),
                    "incomplete block14 ELF group")
            if local:
                import disk_init_block_elf as elf_group
                sites = elf_group.bind(build, elf(kernel.read_bytes()), symbols, component)
                require(not set(sites).intersection(symbols), "ELF sites shadow linked symbols")
                symbols.update(sites)
            if "compact_fetch" in component:
                symbols["fetch_stat_return"], symbols["fetch_read_return"] = returns
        else:
            import disk_init_exec_result as execute
            obj = build / "exec-result.o"
        data = execute.source(initialize) if imported else execute.source()
        require(component["source_sha256"] == sha256(data).hexdigest() and
                component["object_sha256"] == component["admitted_object_sha256"][0] == digest(obj),
                "exec source or object changed")
        body = elf(obj.read_bytes())
        origin = symbols[EXEC] - body["symbols"][EXEC]["value"]
        calls = list(struct.iter_unpack("<QQq", body["sections"][".rela.text"]["data"]))
        require(len(calls) == 2 + imported and all(row[2] == -4 for row in calls), "exec displacements differ")
        if initialize:
            frames = execute.compact_frames.inspect(obj.read_bytes(), data, compact=True)
            for name in ("exec_initial_request", "import_request_initialize", "import_request_alpha",
                         "import_request_beta"):
                matches = [call for call in frames["direct_calls"] if call["target"] == name]
                require(len(matches) == 1 and matches[0]["kind"] == "private", "request binding differs")
                symbols[name] = origin + matches[0]["target_at"]
                symbols[name + "_return"] = origin + matches[0]["at"] + 5
        if imported:
            symbols["exec_import_return"] = origin + calls.pop(0)[0] + 4
        symbols["exec_fetch_return"], symbols["exec_prepare_return"] = [origin + row[0] + 4 for row in calls]
    folded = captured and phase and timer and executed and stopped
    require((SYMBOL in symbols) == linked == (not folded), "observer link profile differs")
    require((has_stop(symbols)) == stopped and ("boot_observe_returned_call" in symbols) != stopped,
            "stop profile mismatch")
    if stopped:
        import disk_init_stop_outcome as stop
        obj = build / "native/091-stop-start.o"
        component = report["stop_outcome"]
        require(component["source_sha256"] == sha256(stop.source()).hexdigest() and
                component["object_sha256"] == digest(obj) and
                component["reporter_sha256"] == digest(build / "native/041-named.o") == stop.PROVIDER,
                "stop source or object changed")
        raw = obj.read_bytes()
        origin = symbols[STOP] - elf(raw)["symbols"][STOP]["value"]
        observed = stop.contract.inspect_object(raw, imports=stop.IMPORTS, exports=stop.EXPORTS)
        if shared_fault(symbols):
            replacement = build / "fault-stop.o"
            require(report["faultcall"] == shared.metadata(build, replacement, build / "fault-capture.o",
                                                           build / "native/041-named.o", vector=stopvector, halt=haltstop, gate=gate),
                    "fault-call input or report differs")
            returns = shared.contract.bind_images([parsed], symbols, replacement.read_bytes())
            symbols["nested_capture_return"], symbols["stop_reporter_return"] = returns
        else:
            symbols["stop_reporter_return"] = origin + observed["relocations"][0]["offset"] + 4
    require((LOADER in symbols) == (loader and not pages) and
            ("loader_alias_retire_call_site" in symbols) != loader and
            (PAGES_LOADER in symbols) == (VIEWS_LOADER in symbols) == pages and (not pages or loader),
            "loader profile mismatch")
    if pages:
        import disk_init_pages_loader as owner
        obj = build / "pages-loader.o"
        component = report["pages_loader"]
        pages_sha = owner.contract.PAGE_OBJECT
        views_sha = owner.contract.VIEW_OBJECT
        if loader_claim:
            import disk_init_loader_claim as claim_check
            views_sha = claim_check.OBJECT
        if "block14_pages" in component:
            import disk_init_block_pages as page_group
            pages_sha = page_group.pins()[0]
            symbols.update(page_group.bind(build, elf(kernel.read_bytes()), symbols, component))
        require(component["source_sha256"] == digest(owner.SOURCE) and
                component["compiler_sha256"] == owner.contract.COMPILER and
                component["object_sha256"] == digest(obj) == owner.contract.OBJECT and
                component["pages_sha256"] == pages_sha and
                digest(build / "native/084-pages-start.o") == owner.contract.PAGE_OBJECT and
                component["views_sha256"] == views_sha and
                digest(build / "loader-context.o") == owner.contract.VIEW_OBJECT,
                "Load-call object or source changed")
        binding = owner.contract.inspect_object(obj.read_bytes())
        require(all(component[k] == v for k, v in binding.items()), "Load-call metadata differs")
        origin = symbols[PAGES_LOADER] - elf(obj.read_bytes())["symbols"][PAGES_LOADER]["value"]
        symbols["load_pages_return"] = origin + binding["pages_return"]
        symbols["load_views_return"] = origin + binding["loader_return"]
    if loader:
        import disk_init_loader_context as transport
        require(CONTEXT_COPY in symbols and "context_request_copy_site" not in symbols,
                "loader transfer requires the extended context entry")
        obj = build / "loader-context.o"
        component = report["loader_context"]
        binding = transport.private_binding(build / "native/099-loader-alias-start.o", obj, views=pages)
        if loader_claim:
            obj = build / "loader-claim.o"
            symbols.update(claim_check.bind(build, elf(kernel.read_bytes()), symbols, component))
        require(component["source_sha256"] == sha256(transport.source(pages)).hexdigest() and
                component["object_sha256"] == digest(obj), "loader source or object changed")
        require(all(component[key] == value for key, value in binding.items()), "retirement body differs")
        terminal = VIEWS_LOADER if pages else LOADER
        origin = symbols[terminal] - elf(obj.read_bytes())["symbols"][terminal]["value"]
        body = elf(obj.read_bytes())["sections"][".text"]["data"]
        require(transport.binding.section_bytes(elf(kernel.read_bytes()), origin, len(body)) == body,
                "loader provider changed")
        symbols["loader_private"] = origin + binding["retire_offset"]
        symbols["loader_private_return"] = origin + binding["retire_return"]
    require("_trace_two_ns" not in symbols, "reserved clock setting")
    if "bootflow" in report and report.get("file_operations", {}).get("profile") == "process_vm":
        # The larger metadata object also shifts this layout across a TCG refill.
        symbols["_trace_two_ns"] = True
    require("_trace_one_instruction" not in symbols, "reserved trace setting")
    if report.get("file_operations", {}).get("profile") == "ram_advice" and CALLBACK_EXIT in symbols:
        symbols["_trace_one_instruction"] = ("exit",)
    if report.get("file_operations", {}).get("profile") == "scheduler_policy" and CALLBACK_EXIT in symbols:
        symbols["_trace_one_instruction"] = ("ud2", "dynamic")
    if (report.get("file_operations", {}).get("profile") == "thread_addresses" and
            "pipeline" in report and "compact14_parser" not in report.get("exec_result", {})):
        symbols["_trace_one_instruction"] = (*USER_CASES, "dynamic")
    if (report.get("file_operations", {}).get("profile") == "madvise" and "compact_pmm" in
            report["boot_resources"] and "boot_arguments" not in report):
        # Q35 can log a second entry at the missing-VFS discovery return
        # before executing it. Keep the exact raw trace and register checks.
        symbols["_trace_one_instruction"] = ("missing-vfs",)
    # Linked descriptor records can place the getpid exit return at a TCG
    # budget boundary. Keep the strict count for this PC and Q35 case.
    if "boot_records" in report and not initialized and report.get("file_operations", {}).get("profile") == "process_vm":
        symbols["_trace_one_instruction"] = ("getpid-exit",)
    if "boot_arguments" in report and report.get("file_operations", {}).get("profile") == "page_locks":
        symbols["_trace_one_instruction"] = ("exit",)
    # PC and Q35 trap return in the mbind image crosses a TCG budget refill.
    if "boot_arguments" in report and report.get("file_operations", {}).get("profile") == "mbind":
        symbols["_trace_one_instruction"] = ("ud2",)
        if "trap_stubs" in report and "vector_words" not in report.get("bootflow", {}):
            # Disk completion timing can move the refill to another loader return.
            symbols["_trace_one_instruction"] = (*EXPECTED, MISSING, MISSING_VFS, SHORT, RESUME)
    if FRAMEPAIR in symbols and report.get("file_operations", {}).get("profile") == "personality":
        symbols["_trace_one_instruction"] = (MISSING_VFS,)
    if "direct_frame" in report.get("callback_frame", {}) and report.get("file_operations", {}).get("profile") in (
            "itimer", "accounting_ops"):
        # PC exit can cross a TCG refill in the active callback. Count every recorded instruction.
        symbols["_trace_one_instruction"] = ("exit",)
    if "direct_frame" in report.get("callback_frame", {}) and report.get("file_operations", {}).get("profile") in (
            "cachestat", "file_attr_path"):
        # Disk timing can move the refill among distinct loader and callback returns.
        symbols["_trace_one_instruction"] = (*EXPECTED, MISSING, MISSING_VFS, SHORT, RESUME)
    if ("direct_frame" in report.get("callback_frame", {}) and "tag_register" not in report.get("bootflow", {})
            and report.get("file_operations", {}).get("profile") == "statmount"):
        symbols["_trace_one_instruction"] = ("exit", "getpid-exit")
    if ("stop_transfer" in report and "boot_transfer" not in report
            and report.get("file_operations", {}).get("profile") == "semaphore"):
        # A Q35 refill can repeat a translation block on the missing-VFS path.
        symbols["_trace_one_instruction"] = (MISSING_VFS,)
    if "stop_vector" in report and report.get("file_operations", {}).get("profile") == "sysfs":
        symbols["_trace_one_instruction"] = ("bad-magic",)
    if "stop_vector" in report and report.get("file_operations", {}).get("profile") == "memlock_limit":
        # The Q35 exit path can cross a TCG refill at callback return.
        symbols["_trace_one_instruction"] = ("exit",)
    if "trap_stubs" in report and report.get("file_operations", {}).get("profile") == "home_node":
        symbols["_trace_one_instruction"] = (*EXPECTED, MISSING, MISSING_VFS, SHORT, RESUME)
    if initialized and report.get("file_operations", {}).get("profile") == "process_vm":
        # Q35 crosses a TCG refill at a tracked return with live startup writes.
        # Preserve the strict raw count by using single-instruction blocks.
        symbols["_trace_one_instruction"] = (*USER_CASES, "dynamic")
    if ("boot_transfer" in report and "fault_gate" not in report
            and report.get("file_operations", {}).get("profile") == "msg_info"):
        # Q35 exit can log the same entry block on both sides of a TCG refill.
        # Keep every boundary check, including the raw trace count.
        symbols["_trace_one_instruction"] = ("exit",)
    if report.get("file_operations", {}).get("profile") == "signalfd" and len(report.get("vfs_owner_edges", {})) == 14:
        symbols["_descriptor_clock"] = 1
    if ("fault_gate" in report and "direct_target" not in report.get("trap_stubs", {})
            and report.get("file_operations", {}).get("profile") == "msg_info"):
        # The register probe can straddle a TCG refill on the PC board.
        symbols["_register_shift"] = 3
    if ("fault_gate" in report and "direct_target" not in report.get("trap_stubs", {})
            and report.get("file_operations", {}).get("profile") == "msg_key"):
        # Preserve the callback boundary over a Q35 instruction budget refill.
        symbols["_trace_one_instruction"] = ("getpid-exit",)
    if ("fault_gate" in report and "direct_target" not in report.get("trap_stubs", {})
            and report.get("file_operations", {}).get("profile") == "shm_segment"):
        # Preserve the callback boundary over a PC instruction budget refill.
        symbols["_trace_one_instruction"] = ("exit",)
    require("_short_vfs_clock" not in symbols, "reserved short VFS trace setting")
    if "short_views" in report and loader_claim and "file_operations" not in report:
        symbols["_short_vfs_clock"] = True
    if "page_pages_private" in symbols and "snapshot_direct" not in report.get("snapshot_import", {}):
        # A TCG instruction budget refill may record a boundary twice,
        # before its first instruction executes. Use fixed timings per
        # build on both boards and keep the strict raw trace count.
        profile = report.get("file_operations", {}).get("profile")
        if profile in ("pipe_splice", "pipe_vmsplice"):
            symbols["_page_clock"] = 6 if profile == "pipe_splice" else 5
    if ("page_pages_private" in symbols and "snapshot_direct" in report.get("snapshot_import", {})
            and report.get("file_operations", {}).get("profile") == "inotify_init"
            and "short_views" not in report):
        # A TCG budget refill at callback entry logs an extra pre-execution
        # record at shifts 4 through 7. Keep strict trace counts on both boards.
        symbols["_notify_clock"] = 8
    if ("short_file_ops" in report and report.get("file_operations", {}).get("profile") == "socket_pair"
            and "short_user_views" not in report):
        # The dynamic loader can lose its first instruction budget at a
        # traced boundary on Q35. Keep raw counts strict on both boards.
        symbols["_pair_loader_clock"] = 5
    require("_short_user_clock" not in symbols, "reserved UserViews clock setting")
    if "short_user_views" in report and "short_select" not in report:
        symbols["_short_user_clock"] = True
    require("_short_pair_resume" not in symbols, "reserved socket pair clock setting")
    if ("short_user_views" in report and report.get("file_operations", {}).get("profile") == "socket_pair"):
        symbols["_short_pair_resume"] = (7 if "short_vm" in report and
                                          "direct_edges" not in report.get("short_views", {}) else 6)
    require("_provider_missing_vfs_clock" not in symbols, "reserved provider loader clock")
    require("_slot_missing_clock" not in symbols, "reserved slot loader clock")
    require("_shutdown_fault_clock" not in symbols, "reserved socket shutdown clock setting")
    require("_names_dynamic_clock" not in symbols, "reserved socket names clock setting")
    require("_direct_edges_clock" not in symbols, "reserved direct edge clock setting")
    if ("direct_edges" in report.get("short_views", {}) and "short_vm" in report and
            "short_io" in report and "short_select" in report):
        symbols["_direct_edges_clock"] = True
        require("_direct_edges_shift" not in symbols, "reserved direct edge clock rate")
        # The block-local select bridge can exhaust a PC budget at
        # 0x21ed80 at shift zero. Keep every raw row on both boards.
        symbols["_direct_edges_shift"] = 4 if (
            "slots" in report["short_select"] and "slots" not in report["short_views"]
            and "slots" not in report.get("short_file_ops", {})) else 0
        if report.get("file_operations", {}).get("profile") == "socket_names":
            symbols["_names_dynamic_clock"] = 5
        if report.get("file_operations", {}).get("profile") == "socket_shutdown" and "slots" not in report.get("short_user_views", {}):
            symbols["_shutdown_fault_clock"] = 5
        if (report.get("file_operations", {}).get("profile") == "socket_shutdown" and
                "slots" in report.get("short_user_views", {}) and "slots" not in report.get("short_select", {})):
            symbols["_slot_missing_clock"] = 5
        if ("slot_tlb" in report.get("snapshot_import", {}) and
                report.get("file_operations", {}).get("profile") == "socket_options" and
                "slots" not in report.get("short_vm_frame", {}) and
                "snapshot_direct" not in report["snapshot_import"]):
            symbols["_slot_missing_clock"] = 5
        if (report.get("file_operations", {}).get("profile") == "socket_messages" and
                "slots" in report.get("short_views", {}) and "slots" not in report.get("short_file_ops", {})):
            symbols["_provider_missing_vfs_clock"] = 5
    return kernel, report, symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--replay", action="store_true", help="check saved files without launching guests")
    parser.add_argument("--resource-refusals", action="store_true",
                        help="also boot with insufficient admission and first-claim RAM")
    parser.add_argument("--guest-workers", type=int, choices=(1, 2), default=2,
                        help="maximum simultaneous guests, use one on a busy host")
    parser.add_argument("--fault-registers-only", action="store_true",
                        help="run the two distinct-GPR UD2 cases on the IST1 gate")
    args = parser.parse_args()
    output = args.output.resolve()
    build = args.build.resolve()
    qemu = args.qemu.resolve(strict=True)
    kernel, report, symbols = checked_symbols(build)
    cases = [(board, case) for case in EXPECTED for board in ("pc", "q35")]
    if CALLBACK_EXIT in symbols:
        cases += [(board, RESUME) for board in ("pc", "q35")]
    if args.resource_refusals:
        require(RESOURCES in symbols, "resource refusals require --resource-compiler")
        cases += [(board, case) for case in LOW_MEMORY for board in ("pc", "q35")]
    if (SNAPSHOT in symbols or SNAPSHOT_VIEWS in symbols):
        cases += [(board, SHORT) for board in ("pc", "q35")]
    if EXEC in symbols:
        cases += [(board, MISSING) for board in ("pc", "q35")]
    if IMPORT_COPY in symbols:
        cases += [(board, MISSING_VFS) for board in ("pc", "q35")]
    if args.fault_registers_only:
        require(fault_gate(symbols) and not args.resource_refusals,
                "the GPR-only run requires the IST1 gate and excludes resource refusals")
        cases = [(board, REGISTER_FAULT) for board in ("pc", "q35")]
    if args.replay:
        saved = strict_json((output / "report.json").read_bytes())
        rows = [replay(row, qemu, kernel, symbols, output, board, case)
                for row, (board, case) in zip(saved["cases"], cases, strict=True)]
    else:
        output.mkdir(parents=True, exist_ok=False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.guest_workers) as pool:
            futures = [pool.submit(guest, qemu, kernel, symbols, output, board, case)
                       for board, case in cases]
            rows = [future.result() for future in futures]
    require(digest(kernel) == report["image_sha256"], "guest changed during tests")
    # A refused terminal boot has a private call and return plus a jump
    # into bootflow. Exclude the extra boundary before pairing the events.
    result = dict(status="PASS", image_sha256=digest(kernel), qemu_sha256=digest(qemu),
                  boots=len(rows), native_calls=sum(
                      (len(row["boundaries"]) - len(start32_trace(symbols)) - int(BOOTTAIL in symbols and case not in USER_CASES)
                       - int(fault_gate(symbols) and case not in EXIT_CASES)
                       - int(DIRECT_TRAPS in symbols and case in FAULT_CASES)
                       - (int(case in EXIT_CASES) + int(case == RESUME) if native_callback.direct(symbols) else 0)) // 2
                      for row, (_, case) in zip(rows, cases, strict=True)),
                  cases=rows, full_linux_acceptance="HOLD")
    if START32 in symbols:
        result["protected_mode_blocks"] = len(start32_trace(symbols)) * len(rows)
    if TRAP_STUBS in symbols:
        # Shared entries add two non-call observations. Direct entries
        # only add the vector observation excluded before pairing.
        entries = sum(case in FAULT_CASES for _, case in cases)
        result["trap_entries"] = entries
        if DIRECT_TRAPS in symbols:
            result["direct_trap_jumps"] = entries
        result["native_calls"] -= sum(len(trap_trace(symbols, case)) // 2
                                      for _, case in cases if case in FAULT_CASES)
    if DIRECT_FRAME in symbols or frame_transfer(symbols):
        # The resume epilogue and its return to native capture are two
        # extra CPU boundaries, with no additional call in the guest.
        result["capture_returns"] = sum(case == RESUME for _, case in cases)
        result["native_calls"] -= result["capture_returns"]
    if terminal_stop(symbols):
        # Each non-exit stop has two jump boundaries and the two
        # publication/terminal observations outside the reporter pair.
        handoffs = sum(case not in EXIT_CASES for _, case in cases)
        via_boot = sum(case not in USER_CASES for _, case in cases) if BOOTTAIL in symbols else 0
        if BOOTTAIL in symbols:
            result["boot_transfers"] = len(rows)
            result["boot_stop_jumps"] = via_boot
        if fault_gate(symbols):
            result["ist1_entries"] = result["trap_entries"]
            result["ist1_bypasses"] = handoffs - result["ist1_entries"]
        result["stop_transfers"] = handoffs - via_boot
        result["stop_tail_jumps"] = handoffs
        result["native_calls"] -= 2 * handoffs
    if HALTFRAME in symbols or frame_transfer(symbols):
        # On exit the two selector boundaries replace the two now absent
        # returns. The resume decision contributes two extra boundaries.
        result["native_halts"] = sum(case in EXIT_CASES for _, case in cases)
        if frame_transfer(symbols):
            # A resume has already lost its assembly return boundary.
            # The terminal selector replaces both absent returns on exit.
            key = "resolved_capture_calls" if native_callback.direct(symbols) else "callback_transfers"
            result[key] = result["native_halts"] + result["capture_returns"]
            result["native_calls"] -= result["native_halts"]
        result["native_calls"] -= result["capture_returns"]
    if args.replay:
        require(result == saved, "campaign report differs")
    else:
        (output / "report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "cases"} |
                     {"fresh_boots": 0 if args.replay else len(rows)}, sort_keys=True))


if __name__ == "__main__":
    main()
