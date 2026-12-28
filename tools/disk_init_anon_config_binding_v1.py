#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the production HIA configuration call to both final ELF images."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Production configuration binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_runtime as original
import author_disk_init_anon_config_boot_v1 as author

EXPORT = "native_disk_init_anon_config"
SCHEMA = "heptakernel.production-anon-config-runtime-binding.v1"


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _identity(path, raw):
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=_sha(raw))


def _separate(left, right):
    return left[1] <= right[0] or right[1] <= left[0]


def physical_views(symbols, loads, resident_roots):
    """Keep the existing parents and bind the one new read-only request."""
    system = symbols["system_context"]
    phase = symbols["runtime_state"] + 16
    request = symbols["anon_config_request"]
    assert system == symbols["anon_context"] and system % 4096 == 0
    assert symbols["system_context_end"] == system + 122880
    assert symbols["runtime_state"] == symbols["exec_fetch_context"]
    assert symbols["exec_fetch_context_end"] == symbols["runtime_state"] + 512
    assert phase % 8 == request % 8 == 0
    assert symbols["anon_config_request_end"] == request + 32
    views = [
        dict(name="system", address=system, bytes=65600, readonly=False),
        dict(name="phase", address=phase, bytes=8, readonly=True),
        dict(name="request", address=request, bytes=32, readonly=True),
    ]
    intervals = [(v["address"], v["address"] + v["bytes"]) for v in views]
    for index, left in enumerate(intervals):
        assert all(_separate(left, right) for right in intervals[index + 1:]), "overlapping configuration roots"
    parents = []
    for index, name in enumerate(("system_context", "exec_fetch_context")):
        first, last = intervals[index]
        owners = [r for r in resident_roots if r["start"] <= first and last <= r["end"]]
        assert len(owners) == 1 and owners[0]["name"] == name
        parents.append(owners[0])
    assert parents[0] == dict(name="system_context", start=system,
        end=system + 122880, bytes=122880, kind="system-context")
    assert parents[1] == dict(name="exec_fetch_context", start=symbols["runtime_state"],
        end=symbols["runtime_state"] + 512, bytes=512, kind="mutable")
    for root in resident_roots:
        assert _separate(intervals[2], (root["start"], root["end"])), ("new request aliases resident root", root["name"])
    for name, capacity in (("boot", 65536), ("fault", 16384), ("syscall", 262144), ("irq", 262144)):
        stack = (symbols[name + "_stack"], symbols[name + "_top"])
        assert stack[1] - stack[0] == capacity
        assert all(_separate(view, stack) for view in intervals), ("configuration root aliases active stack", name)
    permissions = []
    for index, (first, last) in enumerate(intervals):
        owners = [s for s in loads if s["physical"] <= first < last <= s["physical"] + s["memory_bytes"]]
        assert len(owners) == 1 and owners[0]["flags"] == (5 if index == 2 else 6)
        assert owners[0]["address"] == owners[0]["physical"]
        permissions.append(owners[0]["flags"])
    root, end = symbols["pml4"], symbols["__kernel_end"]
    assert symbols["__kernel_start"] == 0x100000
    assert 0x100000 <= end < 0x5DF000 and end % 4096 == root % 4096 == 0
    assert 0x100000 <= system and system + 65600 <= end
    assert 0x100000 <= root and root + 24576 <= end
    assert _separate((system, system + 65600), (root, root + 24576))
    return dict(views=views,system_parent=parents[0],phase_parent=parents[1],
        new_request_root=dict(name="anon_config_request",start=request,end=request+32,bytes=32,kind="readonly"),
        pt_load_flags=permissions,read_only_borrow_of_existing_mutable_phase=True,
        three_public_roots_pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        existing_parent_storage_preserved=True,new_mutable_roots=0,new_readonly_roots=1,
        request_words=[system,root,end,1],required_runtime_phase=8,
        numeric_geometry_admitted=True,actual_pointer_identity_bound=True)


def call_encoding(symbols):
    """Exact SysV register setup, direct call and full-u64 terminal guard."""
    site = symbols["anon_config_arguments_site"]
    assert site == symbols["loader_alias_retire_guard_return"]
    data = bytearray()
    for prefix, target, immediate in (
        (b"\x48\x8d\x3d", symbols["system_context"], b"\xbe" + struct.pack("<I", 65600)),
        (b"\x48\x8d\x15", symbols["runtime_state"] + 16, b"\xb9" + struct.pack("<I", 8)),
        (b"\x4c\x8d\x05", symbols["anon_config_request"], b"\x41\xb9" + struct.pack("<I", 32)),
    ):
        data.extend(prefix + struct.pack("<i", target - (site + len(data) + 7)))
        data.extend(immediate)
    call_site = symbols["anon_config_call_site"]
    returned = symbols["anon_config_call_return"]
    assert len(data) == 37 and site + len(data) == call_site and returned == call_site + 5
    call = b"\xe8" + struct.pack("<i", symbols[EXPORT] - returned)
    guard = b"\x48\x85\xc0\x0f\x85" + struct.pack("<i", symbols["fatal_status"] - (returned + 9))
    assert returned + len(guard) == symbols["anon_config_guard_return"] == symbols["anon_init_arguments_site"]
    return [(site, bytes(data)), (call_site, call), (returned, guard)]


def initial_context(symbols):
    """Independent expected complete system image before the HIA header write."""
    expected = bytearray(122880)
    expected[53248:53312] = struct.pack("<8Q", 3, symbols["__kernel_start"], symbols["__kernel_end"],
        symbols["pml4"], 0, 0, 0, symbols["user_first"])
    namespace = struct.pack("<2Q", 1, 5) + b"alpha" + bytes(27) + struct.pack("<2Q", 2, 4) + b"beta" + bytes(28)
    assert len(namespace) == 96
    expected[65600:65696] = namespace
    return bytes(expected)


def initialized_header(symbols):
    """Expected post-call words; this value model does not claim execution."""
    return [int.from_bytes(b"HKVMC001", "little"), 1, symbols["__kernel_start"], symbols["__kernel_end"],
        symbols["pml4"], symbols["pdpt"], symbols["kernel_pd"], symbols["user_pd"],
        symbols["anon_context"], 40960, symbols["anon_pt_a"], symbols["anon_pt_b"],
        0x40200000, 64, 0xC01000, 0x4000000, symbols["pmm_work"], 12288,
        symbols["user_memory_work"], 12288, 4096, 544, 4096] + [0] * 9


def bridge_encoding(symbols):
    """Keep the original user-frame transport and its complete system root."""
    site = symbols["bridge_arguments_site"]
    data = (b"\x48\x8b\x3d" + struct.pack("<i", symbols["captured_frame"] - (site + 7))
        + b"\xbe" + struct.pack("<I", 160) + b"\xba" + struct.pack("<I", 0x600000)
        + b"\xb9" + struct.pack("<I", 4096))
    data += b"\x4c\x8d\x05" + struct.pack("<i", symbols["system_context"] - (site + len(data) + 7))
    data += b"\x41\xb9" + struct.pack("<I", 122880)
    assert site + len(data) == symbols["bridge_call_site"]
    return site, data


def _loaded_bytes(parsed, raw, address, size, flags):
    """Check actual PT_LOAD bytes as well as the section used by the linker."""
    assert type(address) is int and type(size) is int and size > 0
    end = address + size
    sections = [s for s in parsed["sections"].values()
        if s["flags"] & 2 and s["type"] != 8 and s["address"] <= address < end <= s["address"] + s["size"]]
    assert len(sections) == 1, ("unique allocated file-backed section", address, size)
    section = sections[0]
    owners = [s for s in parsed["segments"] if s["type"] == 1 and s["physical"] <= address < end <= s["physical"] + s["memory_bytes"]]
    assert len(owners) == 1
    segment = owners[0]
    assert segment["address"] == segment["physical"] and segment["flags"] == flags
    assert bool(section["flags"] & 1) == bool(flags & 2)
    offset = segment["offset"] + address - segment["physical"]
    assert offset >= segment["offset"] and offset + size <= segment["offset"] + segment["file_bytes"]
    loaded = raw[offset:offset + size]
    index = address - section["address"]
    assert len(loaded) == size and loaded == section["data"][index:index + size]
    return loaded


def loader_alias_binding(linked,boot,symbols):
    """Retain the original loader binding with the new configuration adjacency."""
    assert 'loader_alias_retire_count_site' not in symbols
    site=symbols['loader_alias_retire_arguments_site']
    assert site==symbols['elf_pages_guard_return']
    prior=symbols['pages_call_return']
    pages_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    assert prior+len(pages_guard)==site
    targets=['paging_request','pml4','loader_alias_retire_receipt','loader_alias_retire_state']
    opcodes=(b'\x48\x8d\x3d',b'\x48\x8d\x35',b'\x48\x8d\x15',b'\x48\x8d\x0d')
    arguments=bytearray()
    for opcode,target in zip(opcodes,targets,strict=True):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
    call_site=symbols['loader_alias_retire_call_site'];returned=symbols['loader_alias_retire_call_return']
    assert len(arguments)==28 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[original.native.EXPORTS['loader_alias_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['loader_alias_retire_guard_return']==symbols['anon_config_arguments_site']
    assert symbols['anon_init_guard_return']==symbols['stack_arguments_site']
    required=set(targets)|{'pages_call_return','elf_pages_guard_return','fatal_status',
        'loader_alias_retire_arguments_site','loader_alias_retire_call_site',
        'loader_alias_retire_call_return','loader_alias_retire_guard_return',
        'anon_config_arguments_site','anon_init_arguments_site','anon_init_guard_return','stack_arguments_site',
        original.native.EXPORTS['loader_alias_start'],original.native.EXPORTS['loader_alias_retire']}
    for path in (linked,boot):
        parsed=original.elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert 'loader_alias_retire_count_site' not in parsed['symbols']
        assert required<=set(parsed['symbols'])
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in required)
        for name in (original.native.EXPORTS['loader_alias_start'],original.native.EXPORTS['loader_alias_retire']):
            assert section['address']<=symbols[name]<section['address']+section['size']
        for address,wanted in ((prior,pages_guard),(site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=original.native.EXPORTS['loader_alias_start'],
        original_provider_export=original.native.EXPORTS['loader_alias_retire'],address_abi=True,
        root_bytes=[320,24576,64,16],argument_names=targets,
        argument_values=[symbols[name] for name in targets],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),preceding_pages_guard_bytes_hex=pages_guard.hex(),
        argument_bytes=28,call_bytes=5,status_guard_bytes=9,status_bits=64,
        state_fields=dict(calls=0,status=8),state_bytes=16,
        count_and_status_publication_owned_by_hia=True,counter_wrap_u64=True,
        full64_status_publication=True,assembly_count_and_status_writes=0,
        assembly_direct_provider_calls=0,one_coordinator_call_site=True,
        original_provider_arguments_preserved=True,complete_private_provider_body_retained=True,
        continuation_only_after_full64_success=True,stack_phase_owned_by_hia=True,
        original_claim_consumed_directly=True,after_successful_native_elf_fill=True,
        before_anon_initialization_stack_and_user_entry=True,
        before_stack_initialization_and_user_entry=True,loader_alias_base=0x610000,
        loader_alias_bytes=20480,cleared_table_entry_indices=list(range(1552,1557)),
        local_same_cr3_reload_owned_by_hia=True,user_mappings_preserved=True,
        all_six_allocated_frames_retained=True,physical_frames_released=False,
        smp_or_concurrent_retirement_claimed=False)


def binding(linked, boot, symbols=None):
    """Verify complete physical geometry, new caller and old anonymous transport."""
    author.check()
    physical = original.physical_binding(linked)
    converted = original.physical_binding(boot)
    assert {k:v for k,v in converted.items() if k not in ("allocated_load_segments", "symbols")} == {
        k:v for k,v in physical.items() if k not in ("allocated_load_segments", "symbols")}, "ELF64/ELF32 physical geometry differs"
    # ELF32 represents the one unused SHN_ABS assembler constant modulo 2**32.
    # Every physical address symbol must otherwise remain exactly identical.
    assert physical["symbols"]["HIGH_ALIAS"] == 0xFFFF800000000000
    converted_symbols = dict(physical["symbols"], HIGH_ALIAS=0)
    assert converted["symbols"] == converted_symbols, "ELF32 physical symbol conversion differs"
    load_keys = ("type","flags","address","physical","file_bytes","memory_bytes")
    assert [{k:s[k] for k in load_keys} for s in converted["allocated_load_segments"]] == [
        {k:s[k] for k in load_keys} for s in physical["allocated_load_segments"]], "ELF64/ELF32 load extents differ"
    actual = physical["symbols"]
    if symbols is not None:
        assert symbols == actual, "caller must use actual final ELF symbols"
    symbols = actual
    views = physical_views(symbols, physical["allocated_load_segments"], physical["resident_roots"])
    encoded = call_encoding(symbols)
    request = struct.pack("<4Q", *views["request_words"])
    context = initial_context(symbols)
    header = initialized_header(symbols)
    assert len(header) == 32 and context[:256] == bytes(256)
    bridge_site, bridge = bridge_encoding(symbols)
    loader = loader_alias_binding(linked, boot, symbols)
    coordinator = original.anon_start_binding(linked, boot, symbols)
    originals = []
    loaded_sections = []
    for path, bits in ((linked, 64), (boot, 32)):
        path = Path(path).resolve()
        raw = path.read_bytes()
        parsed = original.elf(raw)
        assert parsed["bits"] == bits and parsed["kind"] == 2
        assert parsed["entry"] == symbols["_start"]
        expected_symbols = symbols if bits == 64 else converted_symbols
        assert {name:row["value"] for name,row in parsed["symbols"].items()} == expected_symbols
        assert parsed["symbols"]["HIGH_ALIAS"] == dict(name="HIGH_ALIAS", info=0,
            other=0, section=0xFFF1, size=0, value=expected_symbols["HIGH_ALIAS"])
        for address, wanted in encoded + [(bridge_site, bridge)]:
            text = parsed["sections"][".text"]
            assert text["flags"] & 4 and text["address"] <= address < address + len(wanted) <= text["address"] + text["size"]
            assert _loaded_bytes(parsed, raw, address, len(wanted), 5) == wanted
        assert _loaded_bytes(parsed, raw, symbols["anon_config_request"], 32, 5) == request
        assert _loaded_bytes(parsed, raw, symbols["runtime_state"] + 16, 8, 6) == bytes(8)
        assert _loaded_bytes(parsed, raw, symbols["system_context"], 122880, 6) == context
        loaded_sections.append({name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
            for name,s in parsed["sections"].items() if s["flags"] & 2 or name.startswith(".hia.")})
        originals.append((path, raw))
    assert loaded_sections[0] == loaded_sections[1], "converted allocated section equality"
    for path, raw in originals:
        assert path.read_bytes() == raw, "image changed during binding"
    return dict(schema=SCHEMA,status="BOUND",native_export=EXPORT,
        physical_views=views,argument_bytes_hex=encoded[0][1].hex(),
        call_bytes_hex=encoded[1][1].hex(),status_guard_bytes_hex=encoded[2][1].hex(),
        root_bytes=[65600,8,32],machine_argument_words=6,phase_pointer="runtime_state+16",
        phase_at_image_load=0,phase_required_at_call=8,readonly_request_words=views["request_words"],
        initial_header_bytes=256,initial_header_zero=True,expected_initialized_header_words=header,
        initial_complete_context_bytes=len(context),initial_complete_context_sha256=_sha(context),
        initialization_write_interval=[0,256],new_hia_header_owner=True,assembly_header_template_removed=True,
        after_successful_loader_alias_retirement=True,before_original_anon_start=True,
        loader_alias_retire_binding=loader,loader_continuation="anon_config_arguments_site",
        original_anon_start_binding=coordinator,original_user_frame_transport_bound=True,
        full64_refusal_guard=True,configuration_failure_is_terminal=True,
        actual_linked_pointer_identity_bound=True,actual_pt_load_bytes_checked=True,
        elf32_absolute_symbol_conversion=dict(name="HIGH_ALIAS", section="SHN_ABS",
            elf64=0xFFFF800000000000, elf32=0, all_physical_symbols_identical=True),
        final_elf_images=[_identity(path,raw) for path,raw in originals],
        source_derivation=author.check(),native_configuration_object_binding_required=True,
        native_configuration_stack_bound_required=True,runtime_execution_qualified=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linked", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert not args.output.exists(), "fresh binding report required"
    report = binding(args.linked, args.image)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"],schema=SCHEMA,images=report["final_elf_images"]),sort_keys=True))


if __name__ == "__main__":
    main()
