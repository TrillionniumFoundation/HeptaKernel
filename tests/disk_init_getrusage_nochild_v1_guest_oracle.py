#!/usr/bin/env python3
"""Independent bytewise oracle for the closed no-child syscall98 guest.

The oracle never imports the new HIA author, native builder or stimulus module.
It derives Linux results from raw input numbers, the no-creation capability and
the explicitly writable user interval. Saved observations can be checked with
all subprocess execution disabled.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

import disk_init_runtime_support as transport

if not __debug__:
    raise SystemExit("Guest observations require assertions")

MASK = (1 << 64) - 1
CODE, STACK, DATA, RSP = 0x40000000, 0x40002000, 0x40004000, 0x40002f40
RESULT, SCRATCH, COUNTER, DONE = 512, 14976, 15200, 15208
WINDOW, WINDOW_BYTES, DEST = 8224, 208, 8256
TAIL, TAIL_BYTES, PARTIAL = 16256, 128, 16320
HISTORY, STRIDE = 9008, 336
words = lambda *x: struct.pack("<" + "Q" * len(x), *(v & MASK for v in x))
sha = transport.sha


# The original native entry pushes rax,rbx,rcx,rdx,rsi,rdi,rbp,r8..r15
# (tools/hia_syscall_capture_overlay.py and the bound syscall stack proof).
# Our user-owned return records deliberately use a different capture order.
USER_CAPTURE_FIELDS = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
                       "rsi", "rdi", "rbp", "rdx", "rcx", "rbx", "rax",
                       "rip", "cs", "rflags", "rsp", "ss")
RAW_FRAME_FIELDS = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
                    "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax",
                    "rip", "cs", "rflags", "rsp", "ss")


def raw_syscall_frame(user_capture):
    assert len(user_capture) == 160
    assert len(set(USER_CAPTURE_FIELDS)) == len(set(RAW_FRAME_FIELDS)) == 20
    assert set(USER_CAPTURE_FIELDS) == set(RAW_FRAME_FIELDS)
    values = dict(zip(USER_CAPTURE_FIELDS, struct.unpack("<20Q", user_capture)))
    return words(*(values[name] for name in RAW_FRAME_FIELDS))


def compare(actual, expected, label):
    actual, expected = bytes(actual), bytes(expected)
    if actual != expected:
        differing = [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b]
        raise AssertionError((label, len(actual), len(expected), sha(actual),
                              sha(expected), differing[:24]))


def owned_result(nr, who, destination):
    """No observed result, packet or native provider output is an input."""
    number = nr & 0xffffffff
    if number in (56, 57, 58, 435):
        return -38, 0
    assert number == 98
    selector = who & 0xffffffff
    if selector in (0, 1):
        return -38, 0
    if selector != 0xffffffff:
        return -22, 0
    accepted = min(144, DATA + 16384 - destination) if DATA <= destination < DATA + 16384 else 0
    return (0 if accepted == 144 else -14), accepted


def independent_requests():
    """Exact coverage contract, independently declared from the producer."""
    spec = [
        (56, 0, 0), (57, 0, 0), (58, 0, 0), (435, 0, 0),
        (98, MASK, DATA + DEST), (98, 0, DATA + DEST),
        (98, 1, DATA + DEST), (98, 2, 0), (98, MASK, 0x0000800040006040),
        (98, MASK, 0), (98, MASK, CODE + 512), (98, MASK, 0x400000),
        (98, MASK, 0x0000800000000000), (98, MASK, DATA + PARTIAL),
        (98, 0x11223344ffffffff, DATA + DEST),
        (0x1122334400000062, MASK, DATA + DEST), (98, MASK, DATA + DEST),
    ]
    return [
        dict(nr=nr, rdi=who, rsi=dest,
             rdx=0 if index < 4 else 0x73a9000000000000 + index,
             r10=0x1942000000000000 + index,
             r8=0x2873000000000000 + index,
             r9=0x3964000000000000 + index)
        for index, (nr, who, dest) in enumerate(spec)]


def validate_program(program):
    image = Path(program["path"]).read_bytes()
    assert len(image) == program["bytes"] == 4352 and sha(image) == program["sha256"]
    assert transport.disk.elf_oracle.reference(image) == 0
    parsed = transport.elf(Path(program["linked"]["path"]).read_bytes())
    code = parsed["sections"][".text"]["data"]
    assert len(code) == program["code_bytes"] and sha(code) == program["code_sha256"]
    for name, address in program["symbols"].items():
        assert parsed["symbols"][name]["value"] == address
    assert program["entry"] == program["symbols"]["_start"] == program["symbols"]["user_page"]
    assert program["entry_offset"] == (0x100 if program["variant"] == "a" else 0x180)
    assert program["entry"] == CODE + program["entry_offset"]
    assert program["code_file_bytes"] == program["entry_offset"] + len(code)
    compare(image[program["entry_offset"]:program["code_file_bytes"]], code, "exact linked user text in admitted ELF")
    compare(image[program["code_file_bytes"]:4096], bytes(4096 - program["code_file_bytes"]), "code page zero tail")
    assert sha(image[4096:]) == program["data_sha256"]
    computed = program["nonce"]
    for value, in struct.iter_unpack("<Q", image[4096:]):
        computed = (((computed << 7) | (computed >> 57)) & MASK) ^ value
    computed ^= program["entry"]
    assert computed == program["expected_hash"]
    probe = program.get("probe_address")
    if probe is None:
        rows = independent_requests()
        assert program["actual_syscall_goal"] == len(program["plan"]) == len(rows) == 17
        for i, row in enumerate(rows):
            actual = program["plan"][i]
            assert actual["index"] == i
            assert {key: actual[key] for key in row} == row
        encoded = b"".join(words(*(row[key] for key in ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9"))) for row in rows)
        at = program["symbols"]["user_plan"] - CODE
        compare(image[at:at + len(encoded)], encoded, "independent actual syscall table")
        at = program["symbols"]["user_syscall"] - CODE
        assert image[at:at + 2] == b"\x0f\x05" and program["symbols"]["user_return"] == CODE + at + 2
    else:
        assert type(probe) is int and probe % 4096 == 0 and program["actual_syscall_goal"] == 0 and program["plan"] == []
        at = program["symbols"]["user_probe"] - CODE
        assert image[at:at + 2] == b"\x8a\x03" and program["symbols"]["user_probe_after"] == CODE + at + 2
    return image


def expected_user(program, image, *, completed=17, begun=None):
    data = bytearray(16384)
    data[:256] = image[4096:]
    data[256:304] = words(program["expected_hash"], RSP, program["entry"], CODE + 64, 0, program["token"])
    data[304:336] = words(1, STACK + 4032) + b"/bin/init\0" + bytes(6)
    stack = bytearray(transport.expected_stack(program["entry"]))
    struct.pack_into("<Q", stack, 3896, 0x202)
    records = []
    if program.get("probe_address") is not None:
        assert completed == 0 and begun is None
        return data, stack, records
    requests = independent_requests()
    assert 0 <= completed <= 17 and (begun is None or begun == completed)
    for i, request in enumerate(requests[:completed]):
        data[WINDOW:WINDOW + WINDOW_BYTES] = b"\xa5" * WINDOW_BYTES
        data[TAIL:TAIL + TAIL_BYTES] = b"\xb6" * TAIL_BYTES
        result, accepted = owned_result(request["nr"], request["rdi"], request["rsi"])
        if accepted:
            start = request["rsi"] - DATA
            data[start:start + accepted] = bytes(accepted)
        packet = words(
            0xa1b2c3d4e5f60718, program["nonce"], i, program["token"], 0x202,
            request["r10"], request["r9"], request["r8"], request["rsi"], request["rdi"],
            DATA + HISTORY, request["rdx"], program["symbols"]["user_return"],
            program["symbols"]["user_plan"] + 56 * i, result,
            program["symbols"]["user_return"], 0x43, 0x202, RSP, 0x3b)
        data[RESULT + i * 160:RESULT + (i + 1) * 160] = packet
        data[SCRATCH:SCRATCH + 160] = packet
        window = bytes(data[WINDOW:WINDOW + WINDOW_BYTES])
        tail = bytes(data[TAIL:TAIL + TAIL_BYTES])
        data[HISTORY + i * STRIDE:HISTORY + (i + 1) * STRIDE] = window + tail
        records.append(dict(index=i, number=request["nr"], who=request["rdi"],
            destination=request["rsi"], signed_result=result, result=result & MASK,
            accepted_bytes=accepted, user_return_hex=packet.hex(),
            output_and_guards_hex=window.hex(), partial_and_guards_hex=tail.hex()))
    struct.pack_into("<Q", data, COUNTER, completed)
    if begun is not None:
        data[WINDOW:WINDOW + WINDOW_BYTES] = b"\xa5" * WINDOW_BYTES
        data[TAIL:TAIL + TAIL_BYTES] = b"\xb6" * TAIL_BYTES
    if completed == 17:
        struct.pack_into("<Q", data, DONE, program["token"])
    return data, stack, records


def workspace_mapping(at, symbols, cpu, separate, pmm, paging):
    """Walk actual CR3 tables; no claimed PT_LOAD permission is accepted."""
    start, end = separate["old_kernel_end"], separate["new_kernel_end"]
    assert end == symbols["__kernel_end"] and end - start == 8192 and start % 4096 == 0
    assert symbols["getrusage_nochild_pages"] == start
    assert 0 < start < end <= 0x5df000 < 0xc01000
    assert pmm["allocator_window"] == [0xc01000, 0x4000000]
    pages = (start, start + 4096)
    assert set(pages).isdisjoint(pmm["physical_pages"])
    for arena in pmm["arenas"]:
        assert end <= arena["base"] or arena["end"] <= start
    anonymous = paging["anonymous_memory"]
    assert anonymous["initialized"] and anonymous["live_pages"] == 0
    assert all(frame == 0 for frame in anonymous["book_frames"])
    assert set(pages).isdisjoint(frame for frame in anonymous["book_frames"] if frame)
    assert struct.unpack_from("<2Q", at(symbols["anon_context"] + 112, 16)) == (0xc01000, 0x4000000)
    mappings = []
    for page in pages:
        for address in (page, page + 4095, 0xffff800000000000 + page, 0xffff800000000000 + page + 4095):
            table = cpu["cr3"] & 0x000ffffffffff000
            user, writable = True, True
            levels = []
            for level, shift in enumerate((39, 30, 21, 12)):
                index = (address >> shift) & 511
                value, = struct.unpack("<Q", at(table + index * 8, 8))
                assert value & 1, ("present", level, address, value)
                user = user and bool(value & 4)
                writable = writable and bool(value & 2)
                levels.append(dict(level=4 - level, table=table, index=index, value=value,
                    present=True, writable=bool(value & 2), user=bool(value & 4)))
                huge = level in (1, 2) and bool(value & 128)
                if huge:
                    offset_bits = 30 if level == 1 else 21
                    base = value & (0x000ffffffffff000 & ~((1 << offset_bits) - 1))
                    physical = base + (address & ((1 << offset_bits) - 1))
                    break
                table = value & 0x000ffffffffff000
            else:
                physical = table + (address & 4095)
            assert physical == (address & 0x7fffffffffff)
            assert writable and not user and not levels[-1]["user"]
            assert all(item["present"] and item["writable"] for item in levels)
            mappings.append(dict(virtual=address, physical=physical, effective_user=user,
                effective_writable=writable, levels=levels))
    return dict(status="PASS", pages=list(pages), page_bytes=4096, mappings=mappings,
        observed_from_actual_cr3=True, all_levels_recorded=True,
        effective_user_permission_is_conjunction=True,
        user_leaf_permission=False, permanent_allocator_exclusion=[0, 0xc01000],
        disjoint_from_actual_six_claims=True, disjoint_from_actual_anonymous_book=True,
        anonymous_pool=[0xc01000, 0x4000000])


def observe(built, fixture, machine, *, fatal_status=None, fatal_role=None):
    symbols = built["physical_binding"]["symbols"]
    memory = Path(machine["dumps"]["kernel-memory"]["file"]["path"]).read_bytes()
    start = symbols["__kernel_start"]
    assert len(memory) == symbols["__kernel_end"] - start
    def at(address, size):
        assert size >= 0 and start <= address <= address + size <= start + len(memory)
        return memory[address - start:address - start + size]
    def get(name, size):
        return at(symbols[name], size)
    low = Path(machine["dumps"]["low-memory"]["file"]["path"]).read_bytes()
    extra = Path(machine["dumps"]["extra-metadata"]["file"]["path"]).read_bytes()
    admitted = transport.handoff(low, extra, get("boot_request", 32), get("boot_work", 16384))
    assert admitted["result"] == 0
    pmm = transport.pmm_observer.observe_pmm(get, symbols, low, extra, True)
    image = validate_program(fixture["program"])
    program, cpu = fixture["program"], machine["cpu"]
    probe = program.get("probe_address")
    assert not (probe is not None and fatal_status is not None)
    mapping, paging = transport.observe_paging(get, symbols, built["physical_binding"], True, cpu,
        physical_pages=pmm["physical_pages"], claim_receipt=bytes.fromhex(pmm["claim_receipt_hex"]),
        loader_alias_retired=True)
    separate = workspace_mapping(at, symbols, cpu, built["separate_workspace_binding"], pmm, paging)
    workspace = at(separate["pages"][0], 8192)
    fail = probe is not None or fatal_status is not None
    if probe is not None:
        assert probe in separate["pages"]
        completed, calls, phase, status = 0, 0, 15, (14 << 32) | 5
    elif fatal_status is not None:
        assert fatal_role in ("handler", "selector")
        assert fatal_status in ((1 << 32), (1 << 32) + 16, (1 << 32) + 1)
        completed = 4
        calls, phase, status = completed + 1, 12, fatal_status
    else:
        completed, calls, phase, status = 17, 17, 11, 0
    expected, stack, records = expected_user(program, image, completed=completed,
        begun=completed if fatal_status is not None else None)
    if fatal_status is not None and fatal_role == "handler":
        expected[DEST:DEST + 144] = bytes(144)
    frames = transport.read_user_frames(machine, pmm)
    compare(frames["stack"], stack, "entire real user stack")
    compare(frames["code"], image[:4096], "entire admitted user code page")
    compare(b"".join(frames["data" + str(i)] for i in range(4)), expected, "entire real user data and all retained returns")
    runtime = [0] * 32
    runtime[0], runtime[1] = int.from_bytes(b"HDKINIT1", "little"), 1
    runtime[2], runtime[3], runtime[4], runtime[5] = phase, status, calls, completed
    runtime[6] = runtime[7] = 1
    runtime[8], runtime[9], runtime[10], runtime[11] = 2, 1, 5, 5
    runtime[12] = runtime[13] = 1
    runtime[14] = records[-1]["result"] if records else 0
    runtime[15], runtime[16], runtime[18] = int(fail), 1, 1
    runtime[20], runtime[21], runtime[22] = fixture["metadata"]["/bin/init"][2], program["entry"], RSP
    if calls:
        runtime[23] = symbols["syscall_top"] - 224
        runtime[24] = symbols["syscall_top"] - 160
    if completed:
        runtime[25] = symbols["syscall_top"] - 160
    runtime[26] = 5
    runtime[29], runtime[30] = symbols["boot_top"], 1
    compare(get("runtime_state", 256), words(*runtime), "all runtime diagnostic words")
    compare(get("process_state", 32), bytes(32), "original active process state")
    if probe is not None or fatal_role == "selector":
        compare(workspace, bytes(8192), "entire separate workspace untouched before handler")
    else:
        header = bytearray(272)
        for offset in (0, 8, 96, 184):
            struct.pack_into("<Q", header, offset, 1)
        for offset in (16, 104, 192):
            struct.pack_into("<Q", header, offset, 12)
        compare(workspace[:272], header, "independent empty-child snapshots")
        compare(workspace[5344:], bytes(2848), "entire separate workspace padding")
        if not fail:
            compare(at(symbols["syscall_top"] - 160, 160),
                    raw_syscall_frame(bytes.fromhex(records[-1]["user_return_hex"])),
                    "last actual raw syscall frame")
    if fatal_status is not None:
        request = independent_requests()[4]
        raw = raw_syscall_frame(words(0xa1b2c3d4e5f60718, program["nonce"], 4, program["token"], 0x202,
            request["r10"], request["r9"], request["r8"], request["rsi"], request["rdi"],
            DATA + HISTORY, request["rdx"], program["symbols"]["user_return"],
            program["symbols"]["user_plan"] + 56 * 4, 0 if fatal_role == "handler" else 98,
            program["symbols"]["user_return"], 0x43, 0x202, RSP, 0x3b))
        compare(at(symbols["syscall_top"] - 160, 160), raw, "actual raw frame at full-width transport refusal")
    compare(get("user_second", 4096), bytes(4096), "unchanged adjacent legacy copy page")
    user_context = transport.observe_user_context(get, symbols, program, True)
    elf_pages = transport.observe_elf_pages(get, program, True)
    retirement = transport.observe_loader_alias_retire(get, symbols, cpu, calls=1, retired=True)
    reload = transport.observe_cr3_reload(get, symbols, True, cpu)
    pic = transport.observe_pic_mask(get, symbols, True, machine)
    timer = transport.observe_timer(get, symbols, True, cpu=cpu)
    reporter = transport.observe_stop_report(get, fail)
    activation = transport.observe_activation(get, symbols, cpu)
    exec_fetch = transport.observe_exec_fetch(get, fixture, "positive", True)
    immutable = 0
    boot = Path(built["executable"]["image"]["path"]).read_bytes()
    for segment in transport.elf(boot)["segments"]:
        if segment["type"] == 1 and segment["flags"] == 5:
            compare(at(segment["physical"], segment["file_bytes"]),
                    boot[segment["offset"]:segment["offset"] + segment["file_bytes"]],
                    "complete immutable actual runtime PT_LOAD")
            immutable += segment["file_bytes"]
    disk = Path(fixture["image"]).read_bytes()
    assert len(disk) == 4194304 and sha(disk) == fixture["image_sha256"]
    snapshot = machine["dumps"]["snapshot-reservation"]
    payload = Path(snapshot["file"]["path"]).read_bytes()
    offset = 0x800000 - snapshot["address"]
    compare(payload[offset:offset + len(disk)], disk, "complete device snapshot and unchanged disk")
    assert cpu["cr3"] == symbols["pml4"] and not cpu["smm"]
    assert cpu["cr0"] & 0x80010001 == 0x80010001 and cpu["cr4"] & 0x20 and not cpu["cr4"] & 0x211000
    assert not cpu["rfl"] & 0x400
    diagnostic = Path(machine["dumps"]["kernel-memory"]["file"]["path"]).parent / "debug.log"
    fault = None
    if probe is not None:
        assert cpu["cr2"] == probe and cpu["cpl"] == 0 and cpu["hlt"] == 1
        assert (cpu["cs"], cpu["ss"], cpu["efer"]) == (0x18, 0, 0xd01)
        regs = [0] * 15
        regs[9], regs[10], regs[11] = DATA + 256, STACK + 4032, CODE + 64
        regs[13], regs[14] = probe, 0x61728394a5b6c7d8
        wanted = words(*regs, 14, 5, program["symbols"]["user_probe"], 0x43, 0x10202, RSP, 0x3b,
                       probe, symbols["pml4"], cpu["cr0"], cpu["cr4"]) + bytes(48)
        compare(get("fault_record", 256), wanted, "complete real CPL3 protection fault record")
        gate = get("idt", 4096)[14 * 16:15 * 16]
        expected_gate = struct.pack("<HHBBHII", symbols["trap_14"] & 65535, 0x18, 1, 0x8e,
            (symbols["trap_14"] >> 16) & 65535, symbols["trap_14"] >> 32, 0)
        compare(gate, expected_gate, "actual page fault supervisor IST1 gate")
        assert struct.unpack_from("<Q", get("tss", 104), 36)[0] == symbols["fault_top"]
        hardware_path = diagnostic.parent / "hardware.log"
        hardware_text = hardware_path.read_text(errors="strict")
        pattern = re.compile(r"(?m)^\s*\d+:\s+v=([0-9a-fA-F]+)\s+e=([0-9a-fA-F]+)\s+i=(\d+)\s+cpl=(\d+)\s+IP=([0-9a-fA-F]+):([0-9a-fA-F]+)[^\n]*")
        events = list(pattern.finditer(hardware_text))
        faults = []
        for index, event in enumerate(events):
            vector, error = int(event[1], 16), int(event[2], 16)
            if vector != 14:
                continue
            segment = hardware_text[event.start():events[index + 1].start() if index + 1 < len(events) else len(hardware_text)]
            cr2_match = re.search(r"\bCR2=([0-9a-fA-F]+)", segment)
            assert cr2_match is not None
            row = dict(vector=vector, error=error, software=int(event[3]), cpl=int(event[4]),
                cs=int(event[5], 16), rip=int(event[6], 16), cr2=int(cr2_match[1], 16))
            faults.append(row)
        expected_event = dict(vector=14, error=5, software=0, cpl=3, cs=0x43,
                              rip=program["symbols"]["user_probe"], cr2=probe)
        assert faults == [expected_event], ("independent QEMU protection fault", faults, expected_event)
        fault = dict(vector=14, error=5, present=True, write=False, user=True,
            instruction_fetch=False, cr2=probe, instruction=program["symbols"]["user_probe"],
            actual_fault_record_hex=wanted.hex(), full_fault_record_bytes_compared=256,
            independent_qemu_interrupt_event=expected_event, hardware_log=transport.identity(hardware_path),
            completed_syscalls=0, user_reached_probe_after=False)
    else:
        assert cpu["cr2"] == 0
        descriptors = transport.observe_descriptors(get, symbols, True)
    if fail:
        assert cpu["cpl"] == 0 and cpu["hlt"] == 1 and not cpu["rfl"] & 0x200
        assert symbols["halt_forever"] <= cpu["rip"] <= symbols["halt_forever"] + 4
        assert machine["stopped_reason"] == "runtime-fail-stop"
        assert diagnostic.read_text() == f"disk-init stop phase=0x{phase:016x} status=0x{status:016x}\n"
    else:
        assert (cpu["cpl"], cpu["cs"], cpu["ss"], cpu["gs"], cpu["rsp"], cpu["hlt"], cpu["efer"]) == (3, 0x43, 0x3b, 0, RSP, 0, 0xd01)
        assert program["symbols"]["user_pause"] <= cpu["rip"] < program["symbols"]["user_pause_end"]
        assert cpu["rfl"] & 0x200 and cpu["rax"] == program["token"]
        assert machine["stopped_reason"] == "user-owned-pause-loop"
        assert diagnostic.read_bytes() == b""
    return dict(schema="heptakernel.disk-init-getrusage-nochild-guest-observation.v1",
        status="PASS", kind="workspace-protection" if probe is not None else ("full-u64-negative" if fail else "normal"),
        actual_syscalls=calls, completed_returns=completed, independent_records=records,
        actual_creation_refusals=4 if completed >= 4 else 0,
        full_user_code_stack_data_bytes_compared=24576,
        full_return_register_bytes_compared=completed * 160,
        full_intermediate_output_guard_bytes_compared=completed * 336,
        complete_runtime_state_bytes_compared=256, complete_process_state_bytes_compared=32,
        complete_immutable_runtime_bytes_compared=immutable,
        complete_device_snapshot_bytes_compared=len(disk),
        workspace_bytes_observed=8192, workspace_bytes_compared=8192 if probe is not None or fatal_role == "selector" else 3120,
        workspace_sha256=sha(workspace), separate_workspace=separate,
        protection_fault=fault, fatal_status=fatal_status, fatal_role=fatal_role,
        memory_admission=admitted, native_pmm=pmm, native_user_paging=paging,
        physical_mapping=mapping, native_user_context=user_context, native_elf_pages=elf_pages,
        native_loader_alias_retire=retirement, native_cr3_reload=reload,
        native_pic_mask=pic, native_timer=timer, native_stop_report=reporter,
        native_descriptor_activation=activation, native_exec_fetch=exec_fetch,
        user_self_thread_accounting_produced=False, timer_used_as_cpu_accounting=False,
        no_general_child_lifecycle_claim=True, original_24_case_matrix_executed_here=False,
        full_linux_acceptance="HOLD")
