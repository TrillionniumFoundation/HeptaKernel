#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the cold 64-byte HIA paging initializer to both unchanged final ELF files.

The 103 profile derives only the earlier paging handoff and the expected image
state. Its versioned anonymous-configuration proof retains the complete 102
checker body. No input image is patched, normalized, or passed to an old checker
under a false identity.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Paging configuration binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_anon_config_binding_v1 as retained
import author_disk_init_paging_config_boot_v1 as author

original = retained.original
elf = original.elf
native = original.native
sha = original.sha
paging_activate_binding = original.paging_activate_binding
physical_binding = original.physical_binding
_sha = retained._sha
_identity = retained._identity
_separate = retained._separate

EXPORT = "native_disk_init_paging_config"
SCHEMA = "heptakernel.production-paging-config-runtime-binding.v1"
RETAINED_SCHEMA = "heptakernel.production-anon-config-runtime-binding.paging-cold-v1"
SOURCE_PINS = {
    "tools/build_disk_init_runtime.py": "18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4",
    "tools/disk_init_anon_config_binding_v1.py": "07437af7c5e2935b640296a92f41435b5c46ec5a9ba2a5075819dfac83e6af83",
    "tools/build_disk_init_anon_config_runtime_v1.py": "5883fab0cedc8cd8e8e227fbac8c852bbef82c17196c05d51a9230b8de833256",
}


def _function(source, name):
    nodes = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(nodes) == 1, ("unique complete function", name)
    return ast.get_source_segment(source, nodes[0])


def source_derivation():
    """Require exact whole-function inverses and unchanged retained providers."""
    current = Path(__file__).read_bytes()
    originals = {}
    source_files = []
    for name, expected in SOURCE_PINS.items():
        path = ROOT / name
        raw = path.read_bytes()
        assert _sha(raw) == expected, ("frozen original validator changed", name)
        originals[name] = raw.decode("utf-8")
        source_files.append(_identity(path, raw))
    rows = []
    for name, spec in DERIVATIONS.items():
        before = _function(originals[spec["path"]], spec["original"])
        after = _function(current.decode("utf-8"), name)
        forward = before
        for old, new, count in spec["changes"]:
            assert old and new and old != new and type(count) is int and count > 0
            assert forward.count(old) == count, ("exact forward count", name, old)
            forward = forward.replace(old, new)
        assert forward == after, ("complete derived function differs", name)
        inverse = after
        for old, new, count in reversed(spec["changes"]):
            assert inverse.count(new) == count, ("exact inverse count", name, new)
            inverse = inverse.replace(new, old)
        assert inverse == before, ("whole-function inverse differs", name)
        rows.append(dict(function=name, original_path=spec["path"], original_function=spec["original"],
            original_function_sha256=_sha(before.encode()), derived_function_sha256=_sha(after.encode()),
            explicit_text_replacements=len(spec["changes"]), inverse_matches_original_bytes=True,
            changes=[dict(original=old,derived=new,occurrences=count) for old,new,count in spec["changes"]]))
    assert original is retained.original
    assert elf is original.elf and native is original.native and sha is original.sha
    assert paging_activate_binding is original.paging_activate_binding
    assert physical_binding is original.physical_binding
    for caller, dependency, expected in (
        (configuration_binding, "initial_context", initial_context),
        (memory_start_binding, "paging_start_binding", paging_start_binding),
        (memory_start_binding, "call_binding", call_binding),
        (pmm_binding, "memory_start_binding", memory_start_binding),
        (user_memory_claim_binding, "memory_start_binding", memory_start_binding),
        (paging_binding, "paging_start_binding", paging_start_binding),
        (paging_binding, "paging_activate_binding", original.paging_activate_binding),
        (pages_start_alias_binding, "paging_binding", paging_binding),
    ):
        assert caller.__globals__[dependency] is expected
    assembly = author.check()
    assert assembly["static_header_bytes_removed"] == 64
    assert assembly["original_claim_bytes_and_provider_arguments_preserved"] is True
    assert Path(__file__).read_bytes() == current
    return dict(schema="heptakernel.production-paging-config-validator-derivation.v1",
        status="SOURCE_DERIVATION_PASS", source_files=source_files,
        validator_source=_identity(Path(__file__), current), functions=rows,
        original_validator_sources_unchanged=True, complete_function_inverses=True,
        expected_initial_context_changed_interval=[53248,53312], complete_context_bytes=122880,
        preserved_namespace_interval=[65600,65696], actual_elf_bytes_never_normalized=True,
        propagated_local_dependencies=["memory_start->paging_start","memory_start->paging_config",
            "pmm->memory_start","user_memory_claim->memory_start","paging->paging_start",
            "pages_start_alias->paging","configuration->initial_context"],
        unchanged_original_physical_and_activation_verifiers=True,
        original_loader_retirement_verifier="disk_init_anon_config_binding_v1.loader_alias_binding",
        assembly_derivation=assembly)


DERIVATIONS = {
    "initial_context": {
        "path": "tools/disk_init_anon_config_binding_v1.py",
        "original": "initial_context",
        "changes": [
            [
                "    expected = bytearray(122880)\n    expected[53248:53312] = struct.pack(\"<8Q\", 3, symbols[\"__kernel_start\"], symbols[\"__kernel_end\"],\n        symbols[\"pml4\"], 0, 0, 0, symbols[\"user_first\"])\n",
                "    expected = bytearray(122880)\n",
                1
            ]
        ]
    },
    "configuration_binding": {
        "path": "tools/disk_init_anon_config_binding_v1.py",
        "original": "binding",
        "changes": [
            [
                "def binding(",
                "def configuration_binding(",
                1
            ],
            [
                "author.check()",
                "source_derivation()",
                2
            ],
            [
                "views = physical_views(",
                "views = retained.physical_views(",
                1
            ],
            [
                "encoded = call_encoding(",
                "encoded = retained.call_encoding(",
                1
            ],
            [
                "header = initialized_header(",
                "header = retained.initialized_header(",
                1
            ],
            [
                "bridge_site, bridge = bridge_encoding(",
                "bridge_site, bridge = retained.bridge_encoding(",
                1
            ],
            [
                "loader = loader_alias_binding(",
                "loader = retained.loader_alias_binding(",
                1
            ],
            [
                "_loaded_bytes(",
                "retained._loaded_bytes(",
                4
            ],
            [
                "schema=SCHEMA,status=\"BOUND\",native_export=EXPORT",
                "schema=RETAINED_SCHEMA,status=\"BOUND\",native_export=retained.EXPORT",
                1
            ]
        ]
    },
    "paging_start_binding": {
        "path": "tools/build_disk_init_runtime.py",
        "original": "paging_start_binding",
        "changes": [
            [
                "site==symbols['memory_start_guard_return']",
                "site==symbols['paging_config_guard_return']",
                1
            ]
        ]
    },
    "memory_start_binding": {
        "path": "tools/build_disk_init_runtime.py",
        "original": "memory_start_binding",
        "changes": [
            [
                "==symbols['memory_start_guard_return']==symbols['paging_arguments_site']",
                "==symbols['memory_start_guard_return']==symbols['paging_config_arguments_site']",
                1
            ],
            [
                "    paging_handoff=paging_start_binding(linked,boot,symbols)\n",
                "    paging_handoff=paging_start_binding(linked,boot,symbols)\n    configuration_handoff=call_binding(linked,boot,symbols)\n",
                1
            ],
            [
                "next_native_export=paging_handoff['native_export'],next_argument_bytes_hex=paging_handoff['argument_bytes_hex'],",
                "next_native_export=configuration_handoff['native_export'],next_argument_bytes_hex=configuration_handoff['argument_bytes_hex'],\n        paging_configuration_binding=configuration_handoff,paging_handoff_binding=paging_handoff,",
                1
            ]
        ]
    },
    "pmm_binding": {
        "path": "tools/build_disk_init_runtime.py",
        "original": "pmm_binding",
        "changes": []
    },
    "user_memory_claim_binding": {
        "path": "tools/build_disk_init_runtime.py",
        "original": "user_memory_claim_binding",
        "changes": []
    },
    "paging_binding": {
        "path": "tools/build_disk_init_runtime.py",
        "original": "paging_binding",
        "changes": [
            [
                "    composite=request+bytes(12288)",
                "    composite=bytes(64)+bytes(12288)",
                1
            ],
            [
                "                fixed_header_matches_actual_physical_roots=True,",
                "                fixed_header_matches_actual_physical_roots=True,\n                initial_header_zero=True,header_expected_after_hia_initialization=True,\n                cold_header_initialization_export=EXPORT,",
                1
            ]
        ]
    },
    "pages_start_alias_binding": {
        "path": "tools/build_disk_init_anon_config_runtime_v1.py",
        "original": "pages_start_alias_binding",
        "changes": [
            [
                "publication=original.paging_binding(",
                "publication=paging_binding(",
                1
            ],
            [
                "retirement=configuration.loader_alias_binding(",
                "retirement=retained.loader_alias_binding(",
                1
            ]
        ]
    }
}


def initialized_header(symbols):
    """Canonical words written by the admitted HIA owner, never load-time bytes."""
    return [3,symbols["__kernel_start"],symbols["__kernel_end"],
        symbols["pml4"],0,0,0,symbols["user_first"]]


def physical_views(symbols, loads, resident_roots):
    """Bind the actual 64/8/40 views and their distinct resident ownership."""
    system = symbols["system_context"]
    header = symbols["paging_request"]
    phase = symbols["runtime_state"] + 16
    request = symbols["paging_config_request"]
    assert symbols["system_context_end"] == system + 122880
    assert header == system + 53248 and header % 4096 == 0
    assert symbols["user_memory_work"] == header + 64
    assert symbols["user_memory_work_end"] == header + 12352
    assert symbols["runtime_state"] == symbols["exec_fetch_context"]
    assert symbols["exec_fetch_context_end"] == symbols["runtime_state"] + 512
    assert phase % 8 == request % 8 == 0
    assert symbols["paging_config_request_end"] == request + 40
    views = [
        dict(name="header",address=header,bytes=64,readonly=False),
        dict(name="phase",address=phase,bytes=8,readonly=True),
        dict(name="request",address=request,bytes=40,readonly=True),
    ]
    intervals = [(row["address"],row["address"]+row["bytes"]) for row in views]
    for index, left in enumerate(intervals):
        assert all(_separate(left,right) for right in intervals[index+1:]), "overlapping paging configuration views"
    parents = []
    for index, name in enumerate(("system_context","exec_fetch_context")):
        first,last = intervals[index]
        owners = [root for root in resident_roots if root["start"] <= first and last <= root["end"]]
        assert len(owners) == 1 and owners[0]["name"] == name
        parents.append(owners[0])
    assert parents[0] == dict(name="system_context",start=system,end=system+122880,bytes=122880,kind="system-context")
    assert parents[1] == dict(name="exec_fetch_context",start=symbols["runtime_state"],
        end=symbols["runtime_state"]+512,bytes=512,kind="mutable")
    old_request = (symbols["anon_config_request"],symbols["anon_config_request_end"])
    assert old_request[1]-old_request[0] == 32
    for root in resident_roots:
        assert _separate(intervals[2],(root["start"],root["end"])), ("new paging request aliases resident root",root["name"])
    assert _separate(intervals[2],old_request), "paging request aliases retained anonymous request"
    stacks = []
    for name, capacity in (("boot",65536),("fault",16384),("syscall",262144),("irq",262144)):
        stack = (symbols[name+"_stack"],symbols[name+"_top"])
        assert stack[1]-stack[0] == capacity and stack[1] % 16 == 0
        assert all(_separate(view,stack) for view in intervals), ("paging configuration view aliases active stack",name)
        stacks.append(dict(name=name,address=stack[0],bytes=capacity,end=stack[1]))
    permissions = []
    for index, (first,last) in enumerate(intervals):
        owners = [segment for segment in loads if segment["physical"] <= first < last <= segment["physical"]+segment["memory_bytes"]]
        assert len(owners) == 1 and owners[0]["flags"] == (5 if index == 2 else 6)
        assert owners[0]["address"] == owners[0]["physical"]
        permissions.append(owners[0]["flags"])
    start,end,root,copy = (symbols[name] for name in ("__kernel_start","__kernel_end","pml4","user_first"))
    assert start == 0x100000 and start <= end < 0x5DF000 and end % 4096 == 0
    assert root % 4096 == copy % 4096 == 0 and symbols["user_second"] == copy+4096
    geometry = [(header,header+64),(root,root+24576),(copy,copy+8192)]
    assert all(start <= first < last <= end for first,last in geometry)
    assert all(_separate(left,right) for index,left in enumerate(geometry) for right in geometry[index+1:])
    assert start <= request < request+40 <= end
    return dict(views=views,system_parent=parents[0],phase_parent=parents[1],
        new_request_root=dict(name="paging_config_request",start=request,end=request+40,bytes=40,kind="readonly"),
        retained_anon_request_root=dict(start=old_request[0],end=old_request[1],bytes=32),
        pt_load_flags=permissions,all_four_active_stacks=stacks,
        read_only_borrow_of_existing_mutable_phase=True,three_public_roots_pairwise_disjoint=True,
        all_four_active_stacks_excluded=True,existing_parent_storage_preserved=True,
        original_claim_subview_excluded=True,new_mutable_roots=0,new_readonly_roots=1,
        request_words=[header,root,copy,end,1],required_runtime_phase=2,
        numeric_geometry_admitted=True,actual_pointer_identity_bound=True)


def call_encoding(symbols):
    """The exact three register pairs, direct native call and full-u64 guard."""
    site = symbols["paging_config_arguments_site"]
    assert site == symbols["memory_start_guard_return"]
    data = bytearray()
    for prefix,target,immediate in (
        (b"\x48\x8d\x3d",symbols["paging_request"],b"\xbe"+struct.pack("<I",64)),
        (b"\x48\x8d\x15",symbols["runtime_state"]+16,b"\xb9"+struct.pack("<I",8)),
        (b"\x4c\x8d\x05",symbols["paging_config_request"],b"\x41\xb9"+struct.pack("<I",40)),
    ):
        data.extend(prefix+struct.pack("<i",target-(site+len(data)+7)))
        data.extend(immediate)
    call_site = symbols["paging_config_call_site"]
    returned = symbols["paging_config_call_return"]
    assert len(data) == 37 and site+len(data) == call_site and returned == call_site+5
    call = b"\xe8"+struct.pack("<i",symbols[EXPORT]-returned)
    guard = b"\x48\x85\xc0\x0f\x85"+struct.pack("<i",symbols["fatal_status"]-(returned+9))
    assert returned+len(guard) == symbols["paging_config_guard_return"] == symbols["paging_arguments_site"]
    return [(site,bytes(data)),(call_site,call),(returned,guard)]


def call_binding(linked, boot, symbols):
    """Check the inserted caller in real loaded bytes, without invoking HIA."""
    encoded = call_encoding(symbols)
    for path in (linked,boot):
        raw = Path(path).read_bytes()
        parsed = original.elf(raw)
        for address,wanted in encoded:
            text = parsed["sections"][".text"]
            assert text["flags"] & 4 and text["address"] <= address < address+len(wanted) <= text["address"]+text["size"]
            assert retained._loaded_bytes(parsed,raw,address,len(wanted),5) == wanted
    return dict(native_export=EXPORT,argument_bytes_hex=encoded[0][1].hex(),
        call_bytes_hex=encoded[1][1].hex(),status_guard_bytes_hex=encoded[2][1].hex(),
        root_bytes=[64,8,40],machine_argument_words=6,full64_refusal_guard=True,
        actual_pt_load_bytes_checked=True,configuration_failure_is_terminal=True,
        after_memory_start_guard=True,before_original_paging_start=True,
        predecessor_guard_return=symbols["memory_start_guard_return"],
        argument_site=encoded[0][0],call_site=encoded[1][0],status_guard_site=encoded[2][0],
        guard_return=symbols["paging_config_guard_return"],next_argument_site=symbols["paging_arguments_site"])


def initial_context(symbols):
    """Independent expected complete system image before the HIA header write."""
    expected = bytearray(122880)
    namespace = struct.pack("<2Q", 1, 5) + b"alpha" + bytes(27) + struct.pack("<2Q", 2, 4) + b"beta" + bytes(28)
    assert len(namespace) == 96
    expected[65600:65696] = namespace
    return bytes(expected)


def configuration_binding(linked, boot, symbols=None):
    """Verify complete physical geometry, new caller and old anonymous transport."""
    source_derivation()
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
    views = retained.physical_views(symbols, physical["allocated_load_segments"], physical["resident_roots"])
    encoded = retained.call_encoding(symbols)
    request = struct.pack("<4Q", *views["request_words"])
    context = initial_context(symbols)
    header = retained.initialized_header(symbols)
    assert len(header) == 32 and context[:256] == bytes(256)
    bridge_site, bridge = retained.bridge_encoding(symbols)
    loader = retained.loader_alias_binding(linked, boot, symbols)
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
            assert retained._loaded_bytes(parsed, raw, address, len(wanted), 5) == wanted
        assert retained._loaded_bytes(parsed, raw, symbols["anon_config_request"], 32, 5) == request
        assert retained._loaded_bytes(parsed, raw, symbols["runtime_state"] + 16, 8, 6) == bytes(8)
        assert retained._loaded_bytes(parsed, raw, symbols["system_context"], 122880, 6) == context
        loaded_sections.append({name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
            for name,s in parsed["sections"].items() if s["flags"] & 2 or name.startswith(".hia.")})
        originals.append((path, raw))
    assert loaded_sections[0] == loaded_sections[1], "converted allocated section equality"
    for path, raw in originals:
        assert path.read_bytes() == raw, "image changed during binding"
    return dict(schema=RETAINED_SCHEMA,status="BOUND",native_export=retained.EXPORT,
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
        source_derivation=source_derivation(),native_configuration_object_binding_required=True,
        native_configuration_stack_bound_required=True,runtime_execution_qualified=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")


def paging_start_binding(linked,boot,symbols):
    """Bind the ordinary caller without folding in a particular CR3 variant."""
    assert 'paging_count_site' not in symbols
    site=symbols['paging_arguments_site'];assert site==symbols['paging_config_guard_return']
    arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','boot_request',b'\xbe'+struct.pack('<I',184240)),
            (b'\x48\x8d\x15','paging_receipt',b'\xb9'+struct.pack('<I',32))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['paging_call_site'];returned=symbols['paging_call_return']
    assert len(arguments)==24 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['paging_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['paging_cr3_reload_site']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['paging_start'],provider_export=native.EXPORTS['paging'],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[184240,32],provider_root_bytes=[320,24576,32],
        request_offset=57264,tables_offset=126896,counter_offset=272,status_offset=280,
        provider_status_bits=32,coordinator_status_bits=64,original_provider_retained=True,
        assembly_count_or_status_publications=False,phase2_publication_remains_before_memory_start=True,
        cr3_reload_binding_required=True,cr3_reload_remains_after_success=True)


def memory_start_binding(linked,boot,symbols):
    """Bind the admitted three-root coordinator between memory and paging."""
    prior=symbols['memory_call_return']
    memory_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    phase=prior+len(memory_guard)
    phase_bytes=(b'\x48\xc7\x05'+struct.pack('<i',symbols['runtime_state']+16-(phase+11))+
                 struct.pack('<I',2))
    site=symbols['memory_start_arguments_site'];assert phase+len(phase_bytes)==site
    arguments=bytearray()
    for opcode,target,immediate in (
            (b'\x48\x8d\x3d','boot_work',b'\xbe'+struct.pack('<I',16384)),
            (b'\x48\x8d\x15','pmm_metadata',b'\xb9'+struct.pack('<I',61504)),
            (b'\x4c\x8d\x05','pmm_init_state',b'\x41\xb9'+struct.pack('<I',32))):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    assert site+len(arguments)==symbols['memory_start_call_site']
    returned=symbols['memory_start_call_return']
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['memory_start_guard_return']==symbols['paging_config_arguments_site']
    paging_handoff=paging_start_binding(linked,boot,symbols)
    configuration_handoff=call_binding(linked,boot,symbols)
    assert symbols['user_memory_claim_state']==symbols['pmm_init_state']+16
    assert symbols['memory_start_counters_end']==symbols['pmm_init_state']+32
    assert symbols['pmm_work']==symbols['pmm_metadata']+36864
    assert symbols['user_memory_work']==symbols['pmm_metadata']+49216
    assert symbols['user_memory_work_end']==symbols['pmm_metadata']+61504
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((prior,memory_guard),(phase,phase_bytes),(site,arguments),
                               (returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['memory_start'],root_bytes=[16384,61504,32],
        memory_guard_bytes_hex=memory_guard.hex(),phase_bytes_hex=phase_bytes.hex(),
        argument_bytes_hex=arguments.hex(),status_guard_bytes_hex=guard.hex(),
        next_native_export=configuration_handoff['native_export'],next_argument_bytes_hex=configuration_handoff['argument_bytes_hex'],
        paging_configuration_binding=configuration_handoff,paging_handoff_binding=paging_handoff,
        paging_count_owned_by_hia=True,status_bits=64,
        counter_fields=dict(pmm_count=0,pmm_status=8,claim_count=16,claim_status=24),
        original_provider_exports=[native.EXPORTS['pmm'],native.EXPORTS['user_memory_claim']],
        provider_call_order_owned_by_hia=True,wrapping_counters_owned_by_hia=True,
        complete_status_publication_owned_by_hia=True,assembly_pmm_claim_calls=0,
        after_successful_memory_admission=True,before_paging_or_devices=True,
        native_closed_graph_objects=5,native_closed_graph_abi_records=10,native_closed_graph_calls=5,
        original_provider_objects_unchanged=True,physical_storage_relocated=False)


def pmm_binding(linked,boot,symbols):
    """Bind the original PMM owner through the checked native coordinator."""
    outer=memory_start_binding(linked,boot,symbols)
    assert symbols['__kernel_end']<0x5df000<0xc01000<0x4000000
    return dict(native_export=native.EXPORTS['pmm'],root_bytes=[16384,12288,4096],
        coordinator_export=outer['native_export'],counter_offset=0,status_offset=8,
        memory_guard_bytes_hex=outer['memory_guard_bytes_hex'],phase_bytes_hex=outer['phase_bytes_hex'],
        outer_argument_bytes_hex=outer['argument_bytes_hex'],outer_status_guard_bytes_hex=outer['status_guard_bytes_hex'],
        status_bits=64,after_successful_memory_admission=True,before_paging_or_devices=True,
        one_native_coordinator_provider_call=True,direct_assembly_call=False,
        allocation_window=[0xc01000,0x4000000],fixed_resources_excluded_by_prefix=[0,0xc01000],
        receipt_bytes=128,metadata_capacity=4096,first_consumer_follows_successful_publication=True)


def user_memory_claim_binding(linked,boot,symbols):
    """Bind the six original allocations and receipt through the same caller."""
    outer=memory_start_binding(linked,boot,symbols)
    assert symbols['user_memory_work']==symbols['paging_request']+64
    return dict(native_export=native.EXPORTS['user_memory_claim'],root_bytes=[12288,4096,12288],
        coordinator_export=outer['native_export'],counter_offset=16,status_offset=24,
        outer_argument_bytes_hex=outer['argument_bytes_hex'],outer_status_guard_bytes_hex=outer['status_guard_bytes_hex'],
        next_native_export=outer['next_native_export'],paging_count_owned_by_hia=outer['paging_count_owned_by_hia'],status_bits=64,
        one_native_coordinator_provider_call=True,direct_assembly_call=False,
        first_consumer=True,after_pmm_before_paging_or_devices=True,
        original_receipt_consumed_directly=True,claim_receipt_bytes=256,
        private_metadata_before_publication=True,claimed_page_bytes=4096,claimed_pages=6,
        page_order=['stack','code','data0','data1','data2','data3'],
        user_virtual_addresses=[0x40002000,0x40000000,0x40004000,0x40005000,0x40006000,0x40007000],
        allocation_window=[0xc01000,0x4000000],physical_contiguity_required=False,
        page_contents_written_by_claim_owner=False,claim_retained_until_boot_ends=True)


def paging_binding(linked,boot,symbols):
    """Bind fixed paging header, claim storage and the CR3/PIC coordinator.

    The page-table owner writes ordinary bytes only. This architecture boundary is
    qualified for the exclusive bootstrap, before devices or user execution.
    Both final image encodings must carry the same arguments and status guard.
    """
    request=struct.pack('<8Q',3,symbols['__kernel_start'],symbols['__kernel_end'],
                        symbols['pml4'],0,0,0,symbols['user_first'])
    composite=bytes(64)+bytes(12288)
    coordinator=paging_start_binding(linked,boot,symbols)
    argument_site=symbols['paging_arguments_site']
    arguments=bytes.fromhex(coordinator['argument_bytes_hex'])
    returned=symbols['paging_call_return'];reload_site=symbols['paging_cr3_reload_site']
    guard=bytes.fromhex(coordinator['status_guard_bytes_hex'])
    assert returned+len(guard)==reload_site
    activation=paging_activate_binding(linked,boot,symbols)
    assert reload_site==symbols['paging_activate_arguments_site']
    assert symbols['paging_activate_guard_return']==symbols['device_context_initialize_site']<symbols['snapshot_call_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for section_name,address,wanted in (
                ('.data',symbols['paging_request'],composite),
                ('.text',argument_site,bytes(arguments)),('.text',returned,guard)):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(request_sha256=sha(request),request_words=list(struct.unpack('<8Q',request)),
                coordinator_export=coordinator['native_export'],provider_export=coordinator['provider_export'],
                coordinator_root_bytes=[184240,32],coordinator_status_bits=64,provider_status_bits=32,
                count_and_status_owned_by_hia=True,assembly_paging_provider_calls=0,
                request_bytes=320,fixed_header_bytes=64,composite_root_bytes=12352,
                initial_composite_sha256=sha(composite),initial_claim_work_zero=True,
                claim_receipt_address=symbols['user_memory_work'],claim_receipt_bytes=256,
                argument_site=argument_site,argument_bytes_hex=arguments.hex(),
                status_guard_site=returned,status_guard_bytes_hex=guard.hex(),
                cr3_reload_site=reload_site,cr3_reload_return=symbols['paging_cr3_reload_return'],
                paging_activate_binding=activation,paging_activation_coordinator_export=activation['native_export'],
                cr3_reload_argument_bytes_hex=activation['argument_bytes_hex'],
                cr3_reload_status_guard_bytes_hex=activation['status_guard_bytes_hex'],cr3_reload_result_bits=64,
                cr3_reload_native_export=native.EXPORTS['paging_reload'],cr3_reload_owned_by_hia=True,
                cr3_and_pic_observations_owned_by_hia=True,assembly_activation_terminal_calls=0,
                cr3_reload_expected=symbols['pml4'],cr3_reload_candidate=symbols['pml4'],
                cr3_reload_physical_bits=32,reload_required_before_alias_use=True,
                fixed_header_matches_actual_physical_roots=True,
                initial_header_zero=True,header_expected_after_hia_initialization=True,
                cold_header_initialization_export=EXPORT,
                all_user_physical_pages_from_original_native_claim_receipt=True,
                loader_alias=0x610000,loader_alias_bytes=20480,published_entries=17,
                atomic_live_mapping_update_claimed=False,smp_tlb_shootdown_claimed=False)


def pages_start_alias_binding(linked,boot,symbols):
    """Require original alias publication/reload/retirement for a normal runtime.

    Controlled refusal variants use the narrower pages caller byte binder and
    their own explicit changed-boundary proof; they cannot obtain this normal
    runtime qualification for changed architectural arguments.
    """
    caller=original.pages_start_binding(linked,boot,symbols)
    publication=paging_binding(linked,boot,symbols)
    retirement=retained.loader_alias_binding(linked,boot,symbols)
    assert (publication['loader_alias'],publication['loader_alias_bytes'])==(0x610000,20480)
    assert publication['all_user_physical_pages_from_original_native_claim_receipt']
    assert publication['claim_receipt_address']==symbols['user_memory_work'] and publication['claim_receipt_bytes']==256
    assert (retirement['loader_alias_base'],retirement['loader_alias_bytes'])==(0x610000,20480)
    assert retirement['all_six_allocated_frames_retained'] and not retirement['physical_frames_released']
    return dict(native_export=caller['native_export'],loader_alias_virtual=0x610000,loader_alias_bytes=20480,
        loader_alias_publication=publication,loader_alias_retirement=retirement,
        strict_publication_reload_and_retirement_bytes_bound=True,
        loader_alias_reload_completed_before_use=True,loader_alias_retired_only_after_successful_pages=True,
        original_claim_receipt_consumed=True,physical_contiguity_required=False,
        final_alias_values_require_guest_observation=True)


def binding(linked, boot, symbols=None):
    """Bind the 103 caller and every retained 102 anonymous-state assertion."""
    derivation = source_derivation()
    linked,boot = Path(linked).resolve(),Path(boot).resolve()
    originals = [(path,path.read_bytes()) for path in (linked,boot)]
    anonymous = configuration_binding(linked,boot,symbols)
    physical = original.physical_binding(linked)
    actual = physical["symbols"]
    if symbols is not None:
        assert symbols == actual, "caller must use actual final ELF symbols"
    symbols = actual
    views = physical_views(symbols,physical["allocated_load_segments"],physical["resident_roots"])
    caller = call_binding(linked,boot,symbols)
    retained_calls = original.call_binding(linked,boot,symbols)
    assert len(retained_calls) == 25
    assert not {EXPORT,retained.EXPORT} & {row["target_symbol"] for row in retained_calls.values()}
    context = initial_context(symbols)
    canonical = initialized_header(symbols)
    request = struct.pack("<5Q",*views["request_words"])
    assert len(context) == 122880 and context[53248:53312] == bytes(64)
    old_expected = retained.initial_context(symbols)
    assert old_expected[:53248] == context[:53248] and old_expected[53312:] == context[53312:]
    assert old_expected[53248:53312] == struct.pack("<8Q",*canonical)
    assert anonymous["initial_complete_context_sha256"] == _sha(context)
    assert anonymous["schema"] == RETAINED_SCHEMA
    for path,raw in originals:
        parsed = original.elf(raw)
        text = parsed["sections"][".text"]
        assert retained._loaded_bytes(parsed,raw,text["address"],text["size"],5) == text["data"]
        assert retained._loaded_bytes(parsed,raw,symbols["paging_request"],64,6) == bytes(64)
        assert retained._loaded_bytes(parsed,raw,symbols["runtime_state"]+16,8,6) == bytes(8)
        assert retained._loaded_bytes(parsed,raw,symbols["paging_config_request"],40,5) == request
        assert retained._loaded_bytes(parsed,raw,symbols["system_context"],122880,6) == context
        readonly = parsed["sections"][".rodata"]
        assert readonly["type"] == 1 and readonly["flags"] == 2
        assert readonly["address"] <= symbols["paging_config_request"] < symbols["paging_config_request_end"] <= readonly["address"]+readonly["size"]
    checks = {
        "memory_start": memory_start_binding(linked,boot,symbols),
        "paging_start": paging_start_binding(linked,boot,symbols),
        "pmm": pmm_binding(linked,boot,symbols),
        "user_memory_claim": user_memory_claim_binding(linked,boot,symbols),
        "paging": paging_binding(linked,boot,symbols),
        "pages_start_alias": pages_start_alias_binding(linked,boot,symbols),
    }
    assert checks["memory_start"]["paging_configuration_binding"] == caller
    assert checks["memory_start"]["paging_handoff_binding"] == checks["paging_start"]
    assert checks["memory_start"]["next_native_export"] == EXPORT
    assert checks["user_memory_claim"]["next_native_export"] == EXPORT
    assert checks["paging"]["request_words"] == canonical
    assert checks["pages_start_alias"]["loader_alias_publication"] == checks["paging"]
    assert checks["pages_start_alias"]["loader_alias_retirement"] == anonymous["loader_alias_retire_binding"]
    assert physical["native_paging_request_words"] == canonical
    assert physical["native_memory_start_preserved_regions"] == [[4096,32768],[49152,64]]
    for path,raw in originals:
        assert path.read_bytes() == raw, "image changed during binding"
    assert derivation == source_derivation(), "source derivation changed during binding"
    return dict(schema=SCHEMA,status="BOUND",native_export=EXPORT,
        physical_binding=physical,configuration_binding=anonymous,retained_bindings=checks,
        retained_native_call_binding=retained_calls,assembly_calls_bound=27,whole_text_pt_load_bytes_checked=True,
        physical_views=views,argument_bytes_hex=caller["argument_bytes_hex"],
        call_bytes_hex=caller["call_bytes_hex"],status_guard_bytes_hex=caller["status_guard_bytes_hex"],
        root_bytes=[64,8,40],machine_argument_words=6,phase_pointer="runtime_state+16",
        phase_at_image_load=0,phase_required_at_call=2,readonly_request_words=views["request_words"],
        initial_header_bytes=64,initial_header_zero=True,expected_initialized_header_words=canonical,
        initial_complete_context_bytes=len(context),initial_complete_context_sha256=_sha(context),
        initialization_write_interval=[0,64],system_context_write_interval=[53248,53312],
        new_hia_header_owner=True,assembly_header_template_removed=True,
        after_successful_memory_start=True,before_original_paging_start=True,
        first_consumer="native_disk_init_paging_start -> native_disk_init_user_paging",
        phase2_publication_bound_by_memory_start=True,original_claim_receipt_bytes_preserved=12288,
        original_anonymous_configuration_bound=True,original_namespace_bytes_preserved=96,
        complete_expected_context_derivation=dict(original_expected_sha256=_sha(old_expected),
            current_expected_sha256=_sha(context),changed_interval=[53248,53312],
            all_other_expected_bytes_identical=True,actual_image_not_modified=True),
        full64_refusal_guard=True,configuration_failure_is_terminal=True,
        actual_linked_pointer_identity_bound=True,actual_pt_load_bytes_checked=True,
        all_four_active_stacks_excluded=True,complete_cold_call_chain_bound=True,
        final_elf_images=[_identity(path,raw) for path,raw in originals],
        source_derivation=derivation,native_configuration_object_binding_required=True,
        native_configuration_stack_bound_required=True,runtime_execution_qualified=False,
        internal_configuration_calls_directly_traced=False,guest_boots=0,
        default_runtime_installed=False,full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-source",action="store_true")
    parser.add_argument("--linked",type=Path)
    parser.add_argument("--image",type=Path)
    parser.add_argument("--output",type=Path)
    args = parser.parse_args()
    if args.check_source:
        assert args.linked is None and args.image is None
        report = source_derivation()
    else:
        assert args.linked is not None and args.image is not None and args.output is not None
        report = binding(args.linked,args.image)
    if args.output is not None:
        assert not args.output.exists(), "fresh binding report required"
        args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(schema=report["schema"],status=report["status"]),sort_keys=True))


if __name__ == "__main__":
    main()
