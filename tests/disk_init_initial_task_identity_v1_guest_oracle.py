#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-byte observations for boot-owned task identity.

The stimulus author and HIA source generator are not imported. The kernel raw
frame and the user's observation record have separately specified register
orders. Neither an observed return nor user-supplied PID is an identity source.
"""
from __future__ import annotations
import re
import struct
from pathlib import Path
import disk_init_runtime_support as transport

if not __debug__:
    raise SystemExit("Identity guest observations require assertions")

MASK = (1 << 64) - 1
CODE, STACK, DATA, RSP = 0x40000000, 0x40002000, 0x40004000, 0x40002f40
RESULT, SCRATCH, COUNTER, DONE = 512, 14976, 15200, 15208
WINDOW, WINDOW_BYTES, DEST = 8224, 208, 8256
TAIL, TAIL_BYTES, HISTORY, STRIDE = 16256, 128, 9008, 336
IDENTITY_RECORD = b"HIAID001" + struct.pack("<7Q", 1, 1, 1, 0, 1, 1, 0)
SAVED_OFFSETS = (112, 104, 64, 72, 80, 88, 56, 48, 40, 24, 16, 8, 0, 96, 32, 144)
words = lambda *x: struct.pack("<" + "Q" * len(x), *(v & MASK for v in x))
sha = transport.sha


def compare(actual, expected, label):
    actual, expected = bytes(actual), bytes(expected)
    if actual != expected:
        differing = [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b]
        raise AssertionError((label, len(actual), len(expected), sha(actual),
                              sha(expected), differing[:24]))


def independent_requests(variant):
    assert variant in ("a", "b")
    pid = 0xfeedc0de24681357 if variant == "a" else 0xfedcba9876543210
    pointer = 0xbad0facefffffff0 if variant == "a" else 0x80001234abcd9876
    terminal = (60, 0x12345678000000d3) if variant == "a" else (231, 0xfedcba98ffffff92)
    spec = [
        (39, pid, pointer), (186, pid ^ 0x13579bdf, pointer),
        (110, pid ^ 0x2468ace0, pointer),
        (0x1122334400000027, pid ^ 0x400000001, pointer),
        (0xffeeddcc000000ba, pid ^ 0x800000002, pointer),
        (0x800000010000006e, pid ^ 0x1000000003, pointer),
        (98, MASK, DATA + DEST), (39, pid ^ 0x2000000004, pointer),
        (98, MASK, 0x0000800040006040),
        (186, pid ^ 0x4000000005, pointer), (98, 0, DATA + DEST),
        (110, pid ^ 0x8000000006, pointer), (98, 1, DATA + DEST),
        (0x1122334400000062, 0x11223344ffffffff, DATA + DEST),
        (39, pid ^ 0x10000000007, pointer), (186, pid ^ 0x20000000008, pointer),
        (terminal[0], terminal[1], pointer),
    ]
    return [dict(index=i, nr=nr, rdi=arg0, rsi=arg1,
                 rdx=0x73a9000000000000 + i, r10=0x1942000000000000 + i,
                 r8=0x2873000000000000 + i, r9=0x3964000000000000 + i)
            for i, (nr, arg0, arg1) in enumerate(spec)]


def result_for(request):
    number = request["nr"] & 0xffffffff
    if number in (39, 110, 186):
        return {39: 1, 110: 0, 186: 1}[number], 0
    assert number == 98, "Terminal exit has no user-return result"
    who, destination = request["rdi"] & 0xffffffff, request["rsi"]
    if who in (0, 1):
        return -38, 0
    assert who == 0xffffffff
    accepted = min(144, DATA + 16384 - destination) if DATA <= destination < DATA + 16384 else 0
    return (0 if accepted == 144 else -14), accepted


def kernel_frame(program, request, *, result=None):
    """The actual syscall entry ABI puts RBP at64 and RSI at80."""
    i = request["index"]
    return words(0xa1b2c3d4e5f60718, program["nonce"], i, program["token"], 0x202,
                 request["r10"], request["r9"], request["r8"], DATA + HISTORY,
                 request["rdi"], request["rsi"], request["rdx"], program["symbols"]["user_return"],
                 program["symbols"]["user_plan"] + 56 * i, request["nr"] if result is None else result,
                 program["symbols"]["user_return"], 0x43, 0x202, RSP, 0x3b)


def user_return(program, request, result):
    """The user stores RSI at64 and RBP at80, independently of the raw ABI."""
    i = request["index"]
    return words(0xa1b2c3d4e5f60718, program["nonce"], i, program["token"], 0x202,
                 request["r10"], request["r9"], request["r8"], request["rsi"],
                 request["rdi"], DATA + HISTORY, request["rdx"], program["symbols"]["user_return"],
                 program["symbols"]["user_plan"] + 56 * i, result,
                 program["symbols"]["user_return"], 0x43, 0x202, RSP, 0x3b)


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
    compare(image[program["entry_offset"]:program["code_file_bytes"]], code, "exact linked user text")
    compare(image[program["code_file_bytes"]:4096], bytes(4096 - program["code_file_bytes"]), "code page zero tail")
    assert sha(image[4096:]) == program["data_sha256"]
    computed = program["nonce"]
    for value, in struct.iter_unpack("<Q", image[4096:]):
        computed = (((computed << 7) | (computed >> 57)) & MASK) ^ value
    computed ^= program["entry"]
    assert computed == program["expected_hash"]
    probe = program.get("probe_address")
    if probe is None:
        rows = independent_requests(program["variant"])
        assert program["actual_syscall_goal"] == len(program["plan"]) == len(rows) == 17
        for i, row in enumerate(rows):
            assert {key: program["plan"][i][key] for key in row} == row
        assert program["terminal_call"] == program["plan"][-1]
        encoded = b"".join(words(*(row[key] for key in ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9"))) for row in rows)
        at = program["symbols"]["user_plan"] - CODE
        compare(image[at:at + len(encoded)], encoded, "independent complete syscall input table")
        at = program["symbols"]["user_syscall"] - CODE
        assert image[at:at + 2] == b"\x0f\x05" and program["symbols"]["user_return"] == CODE + at + 2
    else:
        assert type(probe) is int and probe % 4096 == 0
        assert program["actual_syscall_goal"] == 0 and program["plan"] == [] and program["terminal_call"] is None
        at = program["symbols"]["user_probe"] - CODE
        assert image[at:at + 2] == b"\x8a\x03" and program["symbols"]["user_probe_after"] == CODE + at + 2
    return image


def expected_user(program, image):
    data = bytearray(16384)
    data[:256] = image[4096:]
    data[256:304] = words(program["expected_hash"], RSP, program["entry"], CODE + 64, 0, program["token"])
    data[304:336] = words(1, STACK + 4032) + b"/bin/init\0" + bytes(6)
    stack = bytearray(transport.expected_stack(program["entry"]))
    struct.pack_into("<Q", stack, 3896, 0x202)
    records = []
    if program.get("probe_address") is not None:
        return data, stack, records
    requests = independent_requests(program["variant"])
    for request in requests[:16]:
        i = request["index"]
        data[WINDOW:WINDOW + WINDOW_BYTES] = b"\xa5" * WINDOW_BYTES
        data[TAIL:TAIL + TAIL_BYTES] = b"\xb6" * TAIL_BYTES
        result, accepted = result_for(request)
        if accepted:
            start = request["rsi"] - DATA
            data[start:start + accepted] = bytes(accepted)
        packet = user_return(program, request, result)
        data[RESULT + i * 160:RESULT + (i + 1) * 160] = packet
        data[SCRATCH:SCRATCH + 160] = packet
        window, tail = bytes(data[WINDOW:WINDOW + WINDOW_BYTES]), bytes(data[TAIL:TAIL + TAIL_BYTES])
        data[HISTORY + i * STRIDE:HISTORY + (i + 1) * STRIDE] = window + tail
        records.append(dict(index=i, number=request["nr"], argument0=request["rdi"],
            argument1=request["rsi"], signed_result=result, result=result & MASK, accepted_bytes=accepted,
            user_return_hex=packet.hex(), raw_frame_before_hex=kernel_frame(program, request).hex(),
            raw_frame_after_hex=kernel_frame(program, request, result=result).hex(),
            output_and_guards_hex=window.hex(), tail_and_guards_hex=tail.hex()))
    struct.pack_into("<Q", data, COUNTER, 16)
    # The seventeenth call reset guards and then exited. No capture, history,
    # counter increment or USER_DONE publication is permitted for that call.
    data[WINDOW:WINDOW + WINDOW_BYTES] = b"\xa5" * WINDOW_BYTES
    data[TAIL:TAIL + TAIL_BYTES] = b"\xb6" * TAIL_BYTES
    return data, stack, records


def expected_identity_owner(program):
    owner = bytearray(IDENTITY_RECORD + bytes(192))
    if program.get("probe_address") is None:
        for request in independent_requests(program["variant"])[:16]:
            if request["nr"] & 0xffffffff not in (39, 110, 186):
                continue
            raw = kernel_frame(program, request)
            value, accepted = result_for(request)
            assert accepted == 0 and value != request["rdi"] and value != request["rsi"]
            owner[64:80] = words(1, value)
            owner[80:208] = b"".join(raw[offset:offset + 8] for offset in SAVED_OFFSETS)
    return bytes(owner)


def expected_vfs(fixture):
    """Retained VFS model derives both unsupported dispatches and final cleanup."""
    contents = []
    for name in ("/vfs/alpha.bin", "/vfs/beta.bin"):
        record = fixture["files"][name]
        content = Path(record["payload_path"]).read_bytes()
        assert len(content) == record["size"] and sha(content) == record["sha256"]
        contents.append(content)
    model = transport.host.imported_model(*contents)
    namespace, state = transport.host.namespace(), transport.host.canonical(model)
    packet, arena, saved, adapter, process = bytes(224), bytes(4192), bytes(128), bytes(16), bytes(32)
    program = fixture["program"]
    if program.get("probe_address") is None:
        requests = independent_requests(program["variant"])
        for index in (10, 12):
            raw = kernel_frame(program, requests[index])
            saved = b"".join(raw[offset:offset + 8] for offset in SAVED_OFFSETS)
            result, packet, arena, state = transport.unified.model_result(model, saved + namespace, arena, state)
            assert result == (-38) & MASK
            adapter = words(1, result)
        terminal = requests[-1]
        raw = kernel_frame(program, terminal)
        saved = b"".join(raw[offset:offset + 8] for offset in SAVED_OFFSETS)
        cleanup = bytearray(224)
        struct.pack_into("<Q", cleanup, 0, 436)
        struct.pack_into("<Q", cleanup, 32, 0xffffffff)
        before_inode = state[768:]
        result, packet, arena, state = transport.unified.model_result(model, bytes(cleanup), arena, state)
        assert result == 0 and state[768:] == before_inode
        assert all(row[1] is None for row in model.fds + model.ofds)
        adapter = bytes(16)
        process = words(1, terminal["rdi"] & 255, terminal["nr"], 0)
    return namespace + packet + arena + state, saved, adapter, process


def owned_page_mapping(at, symbols, cpu, separate, pmm, paging):
    """Walk actual CR3 tables for both retained pages and the identity page."""
    first, identity_page, end = separate["retained_runtime105_end"], separate["old_kernel_end"], separate["new_kernel_end"]
    assert first == symbols["getrusage_nochild_pages"]
    assert identity_page == symbols["getrusage_nochild_pages_end"] == symbols["initial_task_identity_page"] == first + 8192
    assert end == symbols["__kernel_end"] == symbols["initial_task_identity_page_end"] == first + 12288
    assert identity_page == symbols["initial_task_identity_owner"] and symbols["initial_task_identity_owner_end"] == identity_page + 256
    assert first % 4096 == 0 and 0 < first < end <= 0x5df000 < 0xc01000
    assert pmm["allocator_window"] == [0xc01000, 0x4000000]
    pages = (first, first + 4096, identity_page)
    assert set(pages).isdisjoint(pmm["physical_pages"])
    for arena in pmm["arenas"]:
        assert end <= arena["base"] or arena["end"] <= first
    anonymous = paging["anonymous_memory"]
    assert anonymous["initialized"] and anonymous["live_pages"] == 0
    assert all(frame == 0 for frame in anonymous["book_frames"])
    assert set(pages).isdisjoint(frame for frame in anonymous["book_frames"] if frame)
    assert struct.unpack_from("<2Q", at(symbols["anon_context"] + 112, 16)) == (0xc01000, 0x4000000)
    mappings = []
    for page in pages:
        for address in (page, page + 4095, 0xffff800000000000 + page, 0xffff800000000000 + page + 4095):
            table = cpu["cr3"] & 0x000ffffffffff000
            user, writable, levels = True, True, []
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
    return dict(status="PASS", pages=list(pages), identity_page=identity_page, retained_pages=list(pages[:2]),
        page_bytes=4096, mappings=mappings, observed_from_actual_cr3=True,
        effective_user_permission_is_conjunction=True, all_levels_recorded=True,
        user_leaf_permission=False, permanent_allocator_exclusion=[0, 0xc01000],
        disjoint_from_actual_six_claims=True, disjoint_from_actual_anonymous_book=True,
        anonymous_pool=[0xc01000, 0x4000000])


def descriptor_tables(get, symbols):
    targets = [symbols["native_disk_init_irq_user"] if i == 32 else symbols["trap_" + str(i)] for i in range(256)]
    request = words(2, symbols["__kernel_start"], symbols["__kernel_end"], symbols["gdt"],
                    symbols["idt"], symbols["tss"], symbols["fault_stack"], symbols["fault_top"],
                    symbols["irq_stack"], symbols["irq_top"], *targets)
    compare(get("descriptor_request", 2128), request, "complete descriptor request")
    compare(get("descriptor_state", 16), words(1, 0), "descriptor invocation and status")
    assert symbols["descriptor_state"] == symbols["idt"] + 4200
    assert symbols["descriptor_state_reserved"] == symbols["user_context"] + 1200
    compare(get("descriptor_state_reserved", 16), bytes(16), "preserved descriptor slot")
    tss = bytearray(104)
    struct.pack_into("<Q", tss, 4, symbols["irq_top"])
    struct.pack_into("<Q", tss, 36, symbols["fault_top"])
    struct.pack_into("<H", tss, 102, 104)
    compare(get("tss", 104), tss, "complete TSS and supervisor fault/IRQ stacks")
    gdt = [0, 0x00af9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff,
           0, 0, 0, 0x00cff2000000ffff, 0x00affa000000ffff]
    base = symbols["tss"]
    gdt[4] = 103 | (base & 0xffffff) << 16 | 0x8b << 40 | ((base >> 24) & 255) << 56
    gdt[5] = base >> 32
    observed = list(struct.unpack("<9Q", get("gdt", 72)))
    for i in (1, 2, 3, 7, 8):
        observed[i] &= ~(1 << 40)
    compare(words(*observed), words(*gdt), "GDT with hardware accessed bits masked and exact busy TSS")
    idt = bytearray()
    for index, address in enumerate(targets):
        idt += struct.pack("<HHBBHII", address & 65535, 0x18, 0 if index == 32 else 1, 0x8e,
                           (address >> 16) & 65535, address >> 32, 0)
    compare(get("idt", 4096), idt, "all256 kernel-only gates including real fault IST1")
    return dict(status="PASS", all256_gates_checked=True, complete_table_bytes_compared=4272,
        complete_request_bytes_compared=2128, no_user_completion_gate=True, tss_and_gdt_checked=True,
        irq_gate_ist=0, fault_gates_ist=1, tss_rsp0=symbols["irq_top"], tss_ist1=symbols["fault_top"])


def actual_protection_fault(get, symbols, cpu, program, directory):
    probe = program["probe_address"]
    assert cpu["cr2"] == probe and cpu["cpl"] == 0 and cpu["hlt"] == 1
    assert (cpu["cs"], cpu["ss"], cpu["efer"]) == (0x18, 0, 0xd01)
    registers = [0] * 15
    registers[9], registers[10], registers[11] = DATA + 256, STACK + 4032, CODE + 64
    registers[13], registers[14] = probe, 0x61728394a5b6c7d8
    wanted = words(*registers, 14, 5, program["symbols"]["user_probe"], 0x43, 0x10202, RSP, 0x3b,
                   probe, symbols["pml4"], cpu["cr0"], cpu["cr4"]) + bytes(48)
    compare(get("fault_record", 256), wanted, "complete actual CPL3 protection fault record")
    hardware_path = directory / "hardware.log"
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
        faults.append(dict(vector=vector, error=error, software=int(event[3]), cpl=int(event[4]),
            cs=int(event[5], 16), rip=int(event[6], 16), cr2=int(cr2_match[1], 16)))
    expected = dict(vector=14, error=5, software=0, cpl=3, cs=0x43,
                    rip=program["symbols"]["user_probe"], cr2=probe)
    assert faults == [expected], ("independent QEMU actual protection fault", faults, expected)
    return dict(vector=14, error=5, present=True, write=False, user=True, instruction_fetch=False,
        cr2=probe, instruction=program["symbols"]["user_probe"], actual_fault_record_hex=wanted.hex(),
        full_fault_record_bytes_compared=256, independent_qemu_interrupt_event=expected,
        hardware_log=transport.identity(hardware_path), completed_syscalls=0, user_reached_probe_after=False)


def observe(built, fixture, machine):
    assert built["provider"] == "initial-task-identity-on-getrusage109"
    assert built["native_linked_object_count"] == 109 and built["single_initial_task_only"] is True
    assert built["CPU_time_sampled"] is False
    symbols = built["physical_binding"]["symbols"]
    memory = Path(machine["dumps"]["kernel-memory"]["file"]["path"]).read_bytes()
    start = symbols["__kernel_start"]
    assert len(memory) == symbols["__kernel_end"] - start
    def at(address, size):
        assert size >= 0 and start <= address <= address + size <= start + len(memory)
        return memory[address - start:address - start + size]
    def get(name, size):
        return at(symbols[name], size)
    def external(name, address, size):
        row = machine["dumps"][name]
        data = Path(row["file"]["path"]).read_bytes()
        offset = address - row["address"]
        assert 0 <= offset and offset + size <= len(data)
        return data[offset:offset + size]
    low = Path(machine["dumps"]["low-memory"]["file"]["path"]).read_bytes()
    extra = Path(machine["dumps"]["extra-metadata"]["file"]["path"]).read_bytes()
    admitted = transport.handoff(low, extra, get("boot_request", 32), get("boot_work", 16384))
    assert admitted["result"] == 0 and not admitted["modules"]
    pmm = transport.pmm_observer.observe_pmm(get, symbols, low, extra, True)
    image = validate_program(fixture["program"])
    program, cpu = fixture["program"], machine["cpu"]
    probe = program.get("probe_address")
    mapping, paging = transport.observe_paging(get, symbols, built["physical_binding"], True, cpu,
        physical_pages=pmm["physical_pages"], claim_receipt=bytes.fromhex(pmm["claim_receipt_hex"]),
        loader_alias_retired=True)
    page_mapping = owned_page_mapping(at, symbols, cpu, built["separate_workspace_binding"], pmm, paging)
    identity_page = page_mapping["identity_page"]
    assert built["identity_state"] == dict(owner_address=identity_page, owner_bytes=256,
        record_bytes=64, reserved_offset=208, reserved_bytes=48, page_bytes=4096,
        process_address=symbols["system_context"] + 79280, process_bytes=32,
        current_export="native_initial_task_identity_current_v1")
    assert symbols["process_state"] == symbols["system_context"] + 79280
    owner = expected_identity_owner(program)
    compare(at(identity_page, 256), owner, "complete persistent kernel-owned identity and adapter scratch")
    compare(at(identity_page + 256, 3840), bytes(3840), "complete private identity page padding")
    compare(owner[:64], IDENTITY_RECORD, "initial task identity record independent of user arguments")
    expected, stack, records = expected_user(program, image)
    frames = transport.read_user_frames(machine, pmm)
    compare(frames["stack"], stack, "entire real user stack")
    compare(frames["code"], image[:4096], "entire admitted user code")
    compare(b"".join(frames["data" + str(i)] for i in range(4)), expected,
            "entire user data, all16 returns, guards, and unreturned exit slot")
    context, saved, adapter, process = expected_vfs(fixture)
    compare(get("frame_bridge_context", 13712), context + saved + adapter + process,
            "entire retained VFS/process context including terminal cleanup")
    compare(get("user_first", 4096), bytes(4096), "legacy user copy page unchanged")
    compare(get("user_second", 4096), bytes(4096), "adjacent legacy user copy page unchanged")
    compare(get("load_scratch", 64), bytes(64), "native ELF scratch")
    compare(get("plan_status", 40), bytes(40), "all native plan statuses")
    compare(get("fill_status", 40), bytes(40), "all native fill statuses")
    workspace = at(page_mapping["pages"][0], 8192)
    if probe is not None:
        assert probe == identity_page
        calls, completed, phase, status = 0, 0, 15, (14 << 32) | 5
        compare(workspace, bytes(8192), "both retained nochild pages untouched before any syscall")
        compare(get("captured_frame", 8), bytes(8), "no captured syscall before protection fault")
    else:
        calls, completed, phase, status = 17, 16, 16, 0
        header = bytearray(272)
        for offset in (0, 8, 96, 184):
            struct.pack_into("<Q", header, offset, 1)
        for offset in (16, 104, 192):
            struct.pack_into("<Q", header, offset, 12)
        compare(workspace[:272], header, "retained empty CHILDREN snapshots")
        compare(workspace[5344:], bytes(2848), "entire retained nochild padding")
        terminal = independent_requests(program["variant"])[-1]
        compare(at(symbols["syscall_top"] - 160, 160), kernel_frame(program, terminal),
                "actual terminal raw frame has no published user return")
        compare(get("captured_frame", 8), words(symbols["syscall_top"] - 160), "captured terminal frame ownership")
    runtime = [0] * 32
    runtime[0], runtime[1] = int.from_bytes(b"HDKINIT1", "little"), 1
    runtime[2], runtime[3], runtime[4], runtime[5] = phase, status, calls, completed
    runtime[6] = runtime[7] = 1
    runtime[8], runtime[9], runtime[10], runtime[11] = 2, 1, 5, 5
    runtime[12] = runtime[13] = 1
    runtime[14] = records[-1]["result"] if records else 0
    runtime[15], runtime[16], runtime[18] = int(probe is not None), 1, 1
    runtime[20], runtime[21], runtime[22] = fixture["metadata"]["/bin/init"][2], program["entry"], RSP
    if calls:
        runtime[23], runtime[24], runtime[25] = symbols["syscall_top"] - 224, symbols["syscall_top"] - 160, symbols["syscall_top"] - 160
        runtime[27], runtime[28] = terminal["rdi"] & 255, terminal["nr"]
    runtime[26] = 5
    runtime[29], runtime[30] = symbols["boot_top"], 1
    compare(get("runtime_state", 256), words(*runtime), "all runtime diagnostic words including exit publication")
    user_context = transport.observe_user_context(get, symbols, program, True)
    elf_pages = transport.observe_elf_pages(get, program, True)
    retirement = transport.observe_loader_alias_retire(get, symbols, cpu, calls=1, retired=True)
    reload = transport.observe_cr3_reload(get, symbols, True, cpu)
    pic = transport.observe_pic_mask(get, symbols, True, machine)
    timer = transport.observe_timer(get, symbols, True, cpu=cpu)
    reporter = transport.observe_stop_report(get, probe is not None)
    descriptors = descriptor_tables(get, symbols)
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
    compare(external("snapshot-reservation", 0x800000, len(disk)), disk, "complete unchanged device snapshot")
    device = dict(zip(transport.disk.block.CONTEXT_FIELDS,
                      struct.unpack("<32Q", external("context-reservation", 0x5f0000, 256))))
    assert device["submissions"] == device["completions"] == 8192
    assert device["phase"] == 1 and device["queue_pfn"] == 0x5e0000 >> 12
    assert device["failure_code"] == 0 and device["last_result"] == 1
    assert device["request_sector"] == 8191 and device["device_status"] == 7
    transport.disk.block.dma_expected(external("dma-reservation", 0x5e0000, 0x9000),
        dict(ordinal=8192, operation=1, sector=8191, payload=disk[-512:]), [513] * 1024, dma_base=0x5e0000)
    assert cpu["cr3"] == symbols["pml4"] and not cpu["smm"]
    assert cpu["cr0"] & 0x80010001 == 0x80010001 and cpu["cr4"] & 0x20 and not cpu["cr4"] & 0x211000
    assert cpu["cpl"] == 0 and cpu["hlt"] == 1 and not cpu["rfl"] & 0x600
    directory = Path(machine["dumps"]["kernel-memory"]["file"]["path"]).parent
    diagnostic = directory / "debug.log"
    fault, terminal_observation = None, None
    if probe is not None:
        fault = actual_protection_fault(get, symbols, cpu, program, directory)
        assert symbols["halt_forever"] <= cpu["rip"] <= symbols["halt_forever"] + 4
        assert machine["stopped_reason"] == "runtime-fail-stop"
        assert diagnostic.read_text() == f"disk-init stop phase=0x{phase:016x} status=0x{status:016x}\n"
    else:
        compare(get("fault_record", 256), bytes(256), "no unexpected CPU trap record")
        assert cpu["cr2"] == 0 and cpu["cs"] & 3 == cpu["ss"] & 3 == 0
        assert cpu["rsp"] == symbols["syscall_top"] - 224
        assert symbols["process_halt"] <= cpu["rip"] <= symbols["process_halt"] + 4
        assert machine["stopped_reason"] == "process-exited" and diagnostic.read_bytes() == b""
        terminal_observation = dict(number=terminal["nr"], raw_status=terminal["rdi"],
            published_status=terminal["rdi"] & 255, process_record_hex=process.hex(),
            raw_frame_hex=kernel_frame(program, terminal).hex(), user_returned=False,
            all_fd_and_ofd_slots_closed=True, inode_bytes_and_execution_pin_retained=True,
            final_identity_record_retained=True, lifecycle_record_prevents_future_identity_admission=True,
            post_exit_identity_component_call_executed=False)
    return dict(schema="heptakernel.disk-init-initial-task-identity-guest-observation.v1",
        status="PASS", kind="identity-page-protection" if probe is not None else "identity-and-children-exit",
        actual_syscalls=calls, completed_returns=completed, independent_records=records,
        actual_identity_syscalls=11 if completed else 0, actual_getrusage_syscalls=5 if completed else 0,
        actual_exit_syscalls=1 if completed else 0, identity_numbers=[39, 110, 186] if completed else [],
        normalized_high_syscall_numbers_observed=3 if completed else 0,
        user_arguments_never_used_as_current_identity=True,
        complete_identity_owner_bytes_compared=256, complete_identity_page_bytes_compared=4096,
        identity_owner_hex=owner.hex(), identity_page_sha256=sha(at(identity_page, 4096)),
        identity_record_persisted_after_retained_getrusage_and_exit=bool(completed),
        identity_boot_call_bound_before_initial_user_entry=True,
        internal_identity_calls_directly_traced=False, current_export_guest_invoked=False,
        full_user_code_stack_data_bytes_compared=24576,
        full_return_register_bytes_compared=completed * 160,
        full_intermediate_output_guard_bytes_compared=completed * 336,
        complete_runtime_state_bytes_compared=256, complete_process_state_bytes_compared=32,
        complete_vfs_frame_context_bytes_compared=13712,
        complete_immutable_runtime_bytes_compared=immutable, complete_device_snapshot_bytes_compared=len(disk),
        retained_nochild_workspace_bytes_observed=8192,
        retained_nochild_workspace_bytes_compared=8192 if probe is not None else 3120,
        retained_nochild_workspace_sha256=sha(workspace), owned_pages=page_mapping,
        protection_fault=fault, terminal_exit=terminal_observation,
        memory_admission=admitted, native_pmm=pmm, native_user_paging=paging,
        physical_mapping=mapping, native_user_context=user_context, native_elf_pages=elf_pages,
        native_loader_alias_retire=retirement, native_cr3_reload=reload,
        native_pic_mask=pic, native_timer=timer, native_stop_report=reporter,
        native_descriptor_tables=descriptors, native_descriptor_activation=activation, native_exec_fetch=exec_fetch,
        single_initial_task_only=True, user_self_thread_accounting_produced=False,
        timer_used_as_cpu_accounting=False, no_general_child_lifecycle_claim=True,
        original_24_case_matrix_executed_here=False, default_runtime_installed=False, full_linux_acceptance="HOLD")
