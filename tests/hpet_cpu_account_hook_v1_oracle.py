#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved hardware/memory oracle for the owned accounting hook."""
from __future__ import annotations
import hashlib, json, re, struct
from pathlib import Path
import task_cpu_clock_account_v1_oracle as transaction
import x86_hpet_counter_v1_oracle as hardware
from virtio_blk_legacy_support import elf

BASE = 0xfed00000
MEMORY_BASE, MEMORY_BYTES = 0x100000, 0x150000
CLOCK_ID, TASK_ID, OWNER = 0x8000000000000009, 0x8000000000000005, 0x485045540001
MAX, RECORD_BYTES = (1 << 64) - 1, 5440
pack, words = transaction.pack, transaction.words
u64, read, sha = hardware.u64, hardware.memory_read, hardware.sha

def predict(sample, control, state, lengths=(64, 16, 2064), controlled=False):
    if tuple(lengths) != (64, 16, 2064):
        return 1, state
    assert (len(sample), len(control), len(state)) == (64, 16, 2064)
    version, phase = words(control)
    if version != 1:
        return 2, state
    request = transaction.packet(sample, state[64:1944], phase)
    kwargs = dict(control_role="publication", forced_success_status=1 << 32) if controlled else {}
    status, after = transaction.predict("account", (state[:64], request, state[64:1944]), **kwargs)
    return status, state[:64] + after[2] + request

def trace(case, seed, cfg, count, mode):
    raw = (case / "hpet-trace.log").read_bytes()
    writes, reads, details = [], [], 0
    allowed = {0, 4, 16, 20, 32, 36, 240, 244}
    allowed.update(256 + 32 * i + half for i in range(count) for half in (0, 4))
    for line in raw.decode().splitlines():
        written = re.fullmatch(r"hpet_ram_write enter hpet_ram_writel at (0x[0-9a-f]+) = (0x[0-9a-f]+)", line)
        loaded = re.fullmatch(r"hpet_ram_read enter hpet_ram_readl at (0x[0-9a-f]+)", line)
        if written:
            writes.append([int(written[1], 16), int(written[2], 16)])
        elif loaded:
            address = int(loaded[1], 16)
            assert address in allowed
            reads.append(address)
        elif line.startswith("hpet_ram_read_reading_counter "):
            details += 1
        else:
            raise AssertionError(("Unexpected HPET trace event", line))
    expected = [[240, seed & 0xffffffff], [244, seed >> 32], [16, (cfg & 0xffffffff) | 1]]
    if mode == 2:
        expected.append([16, cfg & 0xffffffff])
    assert writes == expected
    assert {0, 4, 16, 20, 240, 244} <= set(reads)
    assert all(256 + 32 * i in reads and 260 + 32 * i in reads for i in range(count))
    assert (case / "cpu-interrupts.log").read_bytes() == b""
    assert (case / "qemu.stderr").read_bytes() == b""
    protocol = (case / "qemu.stdout").read_bytes()
    received = [json.loads(line) for line in protocol.splitlines()]
    journal = [json.loads(line) for line in (case / "qmp.jsonl").read_text().splitlines()]
    assert received == [row["message"] for row in journal if row["direction"] == "receive"]
    assert received and "QMP" in received[0]
    assert all("error" not in row for row in received)
    sent = [row["message"] for row in journal if row["direction"] == "send"]
    assert [row["id"] for row in sent] == list(range(1, len(sent) + 1))
    replies = [row for row in received if "id" in row]
    assert [row["id"] for row in replies] == [row["id"] for row in sent]
    assert all("return" in row for row in replies)
    assert sent[0]["execute"] == "qmp_capabilities" and sent[1]["execute"] == "cont"
    assert sent[-1]["execute"] == "quit"
    assert sum(row["execute"] == "cont" for row in sent) == 1
    return dict(sha256=sha(raw), bytes=len(raw), reads=len(reads), writes=writes,
                counter_details=details, cpu_interrupts_or_exceptions=0,
                qmp_transport="stdio", qmp_stdout_sha256=sha(protocol), qmp_received_messages=len(received))

def observe(image, case, board):
    case = Path(case)
    mode, seed = image["mode"], image["seed"]
    memory = (case / "memory.bin").read_bytes()
    assert len(memory) == MEMORY_BYTES
    obs = read(memory, 0x214000, 4096)
    config = read(memory, 0x213000, 4096)
    initial = read(memory, 0x215000, 4096)
    history = read(memory, 0x220000, 65536)
    regs = hardware.registers((case / "cpu-registers.txt").read_text())
    steps, calls = (9, 24) if mode == 0 else ((1, 8) if mode == 1 else (1, 7))
    assert words(obs[:56]) == [int.from_bytes(b"HPTCPSA1", "little"), 1, 4, mode, seed, calls, steps]
    assert u64(obs, 56) == 0x220000 + (steps - 1) * RECORD_BYTES
    assert obs[256:304] == bytes(48) and u64(obs, 248) == 0
    cap, cfg = u64(obs, 64), u64(obs, 72)
    period, count = cap >> 32, ((cap >> 8) & 31) + 1
    assert cap & 255 and cap & 8192 and 0 < period <= 100000000 and cfg & 3 == 0
    assert u64(obs, 88) == seed and seed < u64(obs, 96) < u64(obs, 104)
    assert u64(obs, 112) == cap and u64(obs, 120) == (cfg if mode == 2 else cfg | 1)
    assert u64(obs, 80) & ((1 << count) - 1) == u64(obs, 128) & ((1 << count) - 1) == 0
    timers = words(obs[512:768])
    assert timers == words(obs[768:1024])
    assert all(value & ((1 << 2) | (1 << 14)) == 0 for value in timers[:count])
    assert timers[count:] == [0] * (32 - count)
    initial_hpet, state = initial[:512], initial[512:2576]
    sample, clock_work = initial[2576:2640], initial[2640:2768]
    first = words(sample)
    assert first == [first[0], period, seed, first[0] - seed, 1, OWNER, cap, cfg | 1]
    assert u64(obs, 96) <= first[0] <= u64(obs, 104)
    assert initial_hpet == hardware.expected_state(cap, cfg, period, seed, first[0], 1, timers)
    domain = transaction.clock.domain(sample, CLOCK_ID)
    code, after = transaction.clock.predict("sample", (domain, sample, bytes(128)))
    assert code == 0 and after[2] == clock_work
    now = (first[0] - seed) * period // 1000000
    cpu_config = transaction.cpu.config(tid=37, incarnation=TASK_ID, clock=CLOCK_ID, now=now)
    code, after = transaction.cpu.predict("init", (cpu_config, bytes(128)))
    assert code == 0
    accounting_config = pack([1, 37, TASK_ID, 12])
    code, account = transaction.accounting.initialize(accounting_config, bytes(328))
    assert code == 0
    assert state == domain + after[1] + account + bytes(1544)
    assert initial[2768:] == b"\xa5" * (4096 - 2768)
    assert config[:16] == pack([1, CLOCK_ID]) and config[64:128] == cpu_config
    assert config[128:160] == accounting_config and config[256:384] == clock_work
    config_expected = bytearray(4096)
    config_expected[:16] = pack([1, CLOCK_ID])
    config_expected[64:128] = cpu_config
    config_expected[128:160] = accounting_config
    config_expected[192:208] = pack([1, 0])
    config_expected[256:384] = clock_work
    assert config == bytes(config_expected)
    previous_hpet, previous_sample, observations = initial_hpet, sample, []
    previous_cycles = first[0]
    for index in range(steps):
        row = history[index * RECORD_BYTES:(index + 1) * RECORD_BYTES]
        phase = 5 if index == 7 else 0
        expected_status = 9 if index == 8 else ((1 << 32) if mode == 1 else 0)
        assert words(row[:24]) == [index, phase, expected_status]
        assert u64(row, 56) == 6 + index * 2
        assert u64(row, 64) == 6 + (index + 1) * 2 - (1 if mode == 2 else 0)
        assert u64(row, 72) == 0x250000
        assert row[80:128] == b"\xa5" * 48
        assert row[128:640] == previous_hpet and row[640:704] == previous_sample and row[704:2768] == state
        assert row[5408:] == b"\xa5" * 32
        if mode == 2:
            assert u64(row, 24) == 8 and u64(row, 32) == MAX
            assert row[2768:3280] == previous_hpet and row[3280:3344] == previous_sample
            assert row[3344:5408] == state
            assert u64(row, 48) == 0xa5a5a5a5a5a5a5a5
            observations.append(dict(index=index, hpet_status=8, hook_called=False, all_owners_preserved=True))
            continue
        assert u64(row, 24) == 0
        sample = row[3280:3344]
        raw = words(sample)
        cycle = raw[0]
        assert raw == [cycle, period, seed, cycle - seed, index + 2, OWNER, cap, cfg | 1]
        assert previous_cycles < u64(row, 40) <= cycle <= u64(row, 48)
        expected_hpet = hardware.expected_state(cap, cfg, period, seed, cycle, index + 2, timers)
        assert row[2768:3280] == expected_hpet
        code, after = predict(sample, pack([1, phase]), state, controlled=(mode == 1))
        assert code == expected_status == u64(row, 32)
        assert row[3344:5408] == after
        if code:
            assert after[:520] == state[:520]
        state, previous_hpet, previous_sample = after, expected_hpet, sample
        previous_cycles = cycle
        cpu = words(state[64:192])
        assert cpu[7] == cpu[9] == cpu[10] == 0
        assert cpu[8] == cpu[6] - cpu[11]
        account = state[192:520]
        assert words(account[64:152])[2:4] == [0, cpu[8]]
        observations.append(dict(index=index, hpet_status=0, hook_status=code, phase=phase,
                                 cycles=cycle, system_ns=cpu[8], cpu_revision=cpu[4],
                                 accounting_revision=u64(account, 32), complete_state_sha256=sha(state)))
    assert history[steps * RECORD_BYTES:] == b"\xa5" * (65536 - steps * RECORD_BYTES)
    assert read(memory, 0x210000, 512) == previous_hpet
    assert read(memory, 0x210200, 4096 - 512) == b"\xa5" * (4096 - 512)
    assert read(memory, 0x211000, 64) == b"\xa5" * 64
    assert read(memory, 0x211040, 64) == previous_sample
    assert read(memory, 0x211080, 4096 - 128) == b"\xa5" * (4096 - 128)
    assert read(memory, 0x212000, 2064) == state
    assert read(memory, 0x212810, 4096 - 2064) == b"\xa5" * (4096 - 2064)
    assert read(memory, 0x240000, 512) == b"\xa5" * 512
    assert regs["CPL"] == regs["SMM"] == 0 and regs["HLT"] == 1
    assert regs["CS"] == 24 and regs["SS"] == 16
    assert regs["RSP"] == u64(obs, 184) == 0x250000
    assert regs["RIP"] == image["symbols"]["halt_forever"] + 2
    assert regs["flags"] & 0x600 == u64(obs, 136) & 0x600 == 0
    assert regs["CR3"] == u64(obs, 144) == 0x200000
    assert regs["CR0"] == u64(obs, 152) and regs["CR0"] & 0x80000001 == 0x80000001
    assert regs["CR4"] == u64(obs, 160) and regs["CR4"] & 0x21020 == 32
    assert regs["EFER"] == u64(obs, 168) and regs["EFER"] & 0xd00 == 0xd00
    assert (u64(obs, 176) >> 24) & 255 == 0
    expected_tables = [0] * 2560
    expected_tables[0], expected_tables[512], expected_tables[515] = 0x201003, 0x202003, 0x203003
    for index in range(512):
        expected_tables[1024 + index] = (index << 21) | 0x83
    expected_tables[2038], expected_tables[2304] = 0x204003, 0x80000000fed0001b
    for actual, expected in zip(words(read(memory, 0x200000, 20480)), expected_tables, strict=True):
        assert actual == 0 if expected == 0 else actual & ~0x60 == expected
    mappings = [hardware.walk(memory, 0x200000, address) for address in
                (BASE, BASE + 4095, 0x210000, 0x211040, 0x212000, 0x21280f, 0x220000, 0x24ffff)]
    for mapping in mappings:
        assert mapping["physical"] == mapping["virtual"] and not mapping["effective_user"] and mapping["effective_write"]
    for mapping in mappings[:2]:
        assert mapping["effective_nx"] and mapping["page_bytes"] == 4096
        assert mapping["levels"][-1]["entry"] & 0x98 == 0x18
    raw_image = Path(image["image64"]["path"]).read_bytes()
    assert sha(raw_image) == image["image64"]["sha256"]
    immutable = []
    for segment in elf(raw_image)["segments"]:
        if segment["type"] == 1 and not segment["flags"] & 2:
            expected = raw_image[segment["offset"]:segment["offset"] + segment["file_bytes"]]
            assert read(memory, segment["physical"], len(expected)) == expected
            immutable.append(dict(address=segment["physical"], bytes=len(expected), sha256=sha(expected)))
    live = {name: u64((case / ("hpet-" + name + ".bin")).read_bytes())
            for name in ("capabilities", "configuration", "interrupt-status", "counter")}
    assert live["capabilities"] == cap and live["configuration"] == (cfg if mode == 2 else cfg | 1)
    assert live["counter"] >= previous_cycles and live["interrupt-status"] & ((1 << count) - 1) == 0
    assert [u64((case / f"hpet-timer-{i}.bin").read_bytes()) for i in range(count)] == timers[:count]
    return dict(status="HARDWARE_ACCOUNTING_OBSERVATION_PASS", board=board, mode=mode, seed=seed,
                native_export_calls=calls, returned_export_calls=calls, hardware_period_fs=period,
                steps=observations, final_public_sha256=sha(state[:520]), complete_memory_sha256=sha(memory),
                context=dict(CPL=0, current_tid=37, task_incarnation=TASK_ID, clock_incarnation=CLOCK_ID,
                             single_BSP=True, interrupt_flag_clear=True, user_or_irq_cpu_time_exercised=False),
                mappings=mappings, immutable_segments=immutable, all_guards_intact=True,
                trace=trace(case, seed, cfg, count, mode), physical_hpet_to_accounting_connected=True,
                production_runtime_integrated=False, full_linux_acceptance="HOLD")
