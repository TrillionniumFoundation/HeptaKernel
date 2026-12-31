#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind both actual HIA user-entry state calls and the original timer boundary."""
from __future__ import annotations
import struct
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_umask_runtime109_v1 as author
import build_disk_init_runtime as original
import disk_init_memory_commit_binding_v1 as memory

EXPORT = "native_disk_init_user_entry_state"
SCHEMA = "heptakernel.disk-init-umask-runtime109-entry-binding.v1"


def rel32(opcode, address, target):
    assert len(opcode) in (1, 2, 3)
    displacement = target - (address + len(opcode) + 4)
    assert -(1 << 31) <= displacement < (1 << 31)
    return opcode + struct.pack("<i", displacement)


def plans(symbols):
    """Exact independent x86 encodings for timer and both three-word calls."""
    s, records = symbols, []
    prior = s["syscall_start_call_return"]
    setup = b"\x48\x85\xc0" + rel32(b"\x0f\x85", prior + 3, s["fatal_status"])
    assert prior + len(setup) == s["syscall_start_guard_return"] == s["timer_activate_arguments_site"]
    records.append(("syscall-start-success", prior, setup))
    site = s["timer_activate_arguments_site"]
    args = bytearray(rel32(b"\x48\x8d\x3d", site, s["timer_start_state"]))
    args += b"\xbe" + struct.pack("<I", 16)
    for opcode, name in ((b"\x48\x8d\x15", "irq_state"), (b"\x48\x8d\x0d", "gs_descriptor"),
                         (b"\x4c\x8d\x05", "irq_top")):
        args += rel32(opcode, site + len(args), s[name])
    called, returned = s["timer_activate_call_site"], s["timer_activate_call_return"]
    assert len(args) == 33 and site + len(args) == called and returned == called + 5
    records.extend((("timer-arguments", site, bytes(args)),
                    ("timer-call", called, rel32(b"\xe8", called, s["native_disk_init_timer_activate"]))))
    guard = b"\x48\x85\xc0" + rel32(b"\x0f\x85", returned + 3, s["fatal_status"])
    records.append(("timer-status", returned, guard))
    assert returned + len(guard) == s["timer_activate_guard_return"] == s["fs_umask_boot_arguments_site"]
    site = s["fs_umask_boot_arguments_site"]
    args = rel32(b"\x48\x8d\x3d", site, s["system_context"] + 119040)
    args += b"\xbe" + struct.pack("<I", 64)
    args += rel32(b"\x48\x8d\x15", site + len(args), s["system_context"] + 119104)
    args += b"\xb9" + struct.pack("<I", 112)
    called, returned = s["fs_umask_boot_call_site"], s["fs_umask_boot_call_return"]
    assert len(args) == 24 and site + len(args) == called and returned == called + 5
    records.extend((("fs-boot-arguments", site, args),
                    ("fs-boot-call", called, rel32(b"\xe8", called, s[author.BOOT_EXPORT]))))
    guard = b"\x48\x85\xc0" + rel32(b"\x0f\x85", returned + 3, s["fatal_status"])
    records.append(("fs-boot-full64-status", returned, guard))
    assert returned + len(guard) == s["fs_umask_boot_guard_return"] == s["user_entry_begin_arguments_site"]
    for prefix, stage in (("user_entry_begin", 0), ("user_entry_return", 1)):
        site, called, returned = (s[prefix + tail] for tail in ("_arguments_site", "_call_site", "_call_return"))
        args = rel32(b"\x48\x8d\x3d", site, s["runtime_state"]) + b"\xbe" + struct.pack("<I", 512)
        args += b"\x31\xd2" if stage == 0 else b"\xba" + struct.pack("<I", 1)
        assert site + len(args) == called and returned == called + 5
        records.extend(((prefix + "-arguments", site, args),
                        (prefix + "-call", called, rel32(b"\xe8", called, s[EXPORT]))))
        if stage == 0:
            guard = b"\x48\x85\xc0" + rel32(b"\x0f\x85", returned + 3, s["fatal_status"])
            records.append((prefix + "-status", returned, guard))
            tail = returned + len(guard)
            assert tail == s["user_entry_begin_guard_return"]
            frame = rel32(b"\x48\x8d\x3d", tail, s["initial_frame"])
            records.append(("original-initial-frame", tail, frame))
            assert tail + len(frame) == s["enter_call_site"]
        else:
            records.append(("unexpected-entry-fatal", returned, rel32(b"\xe9", returned, s["fatal_status"])))
    called, returned = s["enter_call_site"], s["enter_call_return"]
    assert returned == called + 5 and returned == s["user_entry_return_arguments_site"]
    records.append(("original-user-entry", called, rel32(b"\xe8", called, s["native_enter_user"])))
    records.sort(key=lambda row: row[1])
    assert all(a[1] + len(a[2]) <= b[1] for a, b in zip(records, records[1:]))
    return records


def binding(linked, image, symbols=None):
    author.check()
    physical = original.physical_binding(linked)
    if symbols is not None: assert symbols == physical["symbols"]
    s, base = physical["symbols"], physical["symbols"]["runtime_state"]
    assert base == s["exec_fetch_context"] and s["exec_fetch_context_end"] - base == 512
    assert s["initial_frame"] == s["user_context"] + 32 and s["user_context_end"] == s["initial_frame"] + 160
    assert s["gs_descriptor"] == s["user_context"]
    owners = [segment for segment in physical["allocated_load_segments"]
              if segment["physical"] <= base < base + 512 <= segment["physical"] + segment["memory_bytes"]]
    assert len(owners) == 1 and owners[0]["flags"] == 6
    for name, capacity in (("boot", 65536), ("fault", 16384), ("syscall", 262144), ("irq", 262144)):
        start, end = s[name + "_stack"], s[name + "_top"]
        assert end - start == capacity and (base + 512 <= start or end <= base)
    fs_base = s["system_context"] + 119040
    assert s["system_context_end"] - s["system_context"] == 122880
    assert fs_base % 16 == 0 and fs_base + 176 <= s["system_context_end"]
    fs_owners = [segment for segment in physical["allocated_load_segments"]
                 if segment["physical"] <= fs_base < fs_base + 176 <= segment["physical"] + segment["memory_bytes"]]
    assert len(fs_owners) == 1 and fs_owners[0]["flags"] == 6
    assert base + 512 <= fs_base or fs_base + 176 <= base
    for name in ("boot", "fault", "syscall", "irq"):
        assert fs_base + 176 <= s[name + "_stack"] or s[name + "_top"] <= fs_base
    planned, originals = plans(s), []
    for path, bits in ((Path(linked), 64), (Path(image), 32)):
        raw = path.read_bytes(); parsed = original.elf(raw)
        assert parsed["bits"] == bits
        actual_symbols = {name: entry["value"] for name, entry in parsed["symbols"].items()}
        assert actual_symbols == (s if bits == 64 else dict(s, HIGH_ALIAS=0))
        for name, address, wanted in planned:
            assert original.native.disk.block.section_bytes_at(parsed, address, len(wanted)) == wanted, name
            assert memory.retained._loaded_bytes(parsed, raw, address, len(wanted), 5) == wanted, name
        runtime, _ = memory._initial_loaded_memory(parsed, raw, base, 512)
        assert runtime == b"HDKINIT1" + struct.pack("<Q", 1) + bytes(496)
        fs_initial, _ = memory._initial_loaded_memory(parsed, raw, fs_base, 176)
        assert fs_initial == bytes(176)
        originals.append((path, raw))
    for path, raw in originals: assert path.read_bytes() == raw
    return dict(schema=SCHEMA, status="BOUND", native_export=EXPORT,
                fs_boot_export=author.BOOT_EXPORT, fs_owner_address=fs_base, fs_owner_bytes=64,
                fs_adapter_address=fs_base+64, fs_adapter_bytes=112, fs_initial_all_zero=True,
                fs_initialization_full64_guarded=True, fs_boot_precedes_first_user_entry=True,
                runtime_base=base, runtime_bytes=512, stage_values=[0, 1],
                original_initial_frame=s["initial_frame"], original_user_entry=s["native_enter_user"],
                timer_call_retained=True, timer_full64_success_required=True,
                entry_full64_success_required=True, unexpected_return_fatal_result_owned_by_hia=True,
                ordered_call_sites=[s["user_entry_begin_call_site"], s["enter_call_site"], s["user_entry_return_call_site"]],
                complete_call_transports=[dict(name=n, address=a, bytes_hex=b.hex()) for n, a, b in planned],
                actual_pt_load_bytes_checked=True, all_four_live_stacks_excluded=True,
                removed_assembly_phase_stores=[11, 14], removed_assembly_counter_increment=104,
                retained_original_transport_calls=27, new_transport_calls=3, total_transport_calls=30,
                guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
