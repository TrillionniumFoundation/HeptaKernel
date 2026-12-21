#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build an explicit fixed-baseline workspace physical-claim experiment.

The frozen 101-object kernel and its verifier are never modified. A separately
verified four-object ordinary graph shares two identical original providers;
only its RAM owner and claim caller are appended to the new 103-object image.
"""
from __future__ import annotations
import argparse, json, os, re, shutil, struct, subprocess, sys, time, types
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Physical workspace image proof requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_workspace_claim_build_support as claim
import build_disk_init_runtime as original
from hia_link_views_support import abi_records
sha, identity, object_elf, image_elf = claim.sha, claim.identity, claim.elf, original.elf
write_json = claim.write_json
native, elf = original.native, original.elf
paging_start_binding = original.paging_start_binding
BASE_REPORT_SHA256 = "4b009f18e9f1b743aaa2bd7c56695fe0c6f41e2dc08cc3f2784c83b95179c398"
BASE_IMAGE_SHA256 = "36f0c7f7ac0546b8c213d8d3b20f6f93cdc05c36a3c3e69c71e58ef07000b181"
BOOT_SHA256 = "06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8"
SCHEMA = "heptakernel.disk-init-workspace-claim-runtime-candidate.v1"
PAYLOAD = (0x620000, 0x720000)
RESERVATION = (0x61f000, 0x721000)
INSERTION = """    /* The ordinary HIA caller alone admits, zeros and retains this root.
     * The complete real boot snapshot exists; no PMM or user paging actor
     * has started. The fixed bootstrap still maps this physical view. */
workspace_claim_arguments_site:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq workspace_claim_control(%rip),%rdx
    movl $24640,%ecx
    movl $0x620000,%r8d
    movl $1048576,%r9d
workspace_claim_call_site:
    call native_disk_init_workspace_claim
workspace_claim_call_return:
    testq %rax,%rax
    jne fatal_status
workspace_claim_guard_return:
"""
APPENDIX = """
.section .bss,"aw",@nobits
.balign 4096
.global workspace_claim_control,workspace_claim_control_end
.type workspace_claim_control,@object
workspace_claim_control: .skip 24640
workspace_claim_control_end:
.size workspace_claim_control,workspace_claim_control_end-workspace_claim_control
.section .note.GNU-stack,"",@progbits
"""


def derive_boot():
    raw = original.BOOT.read_bytes()
    assert sha(raw) == BOOT_SHA256
    anchor = b"memory_call_return:\n    testq %rax,%rax\n    jne fatal_status\n"
    assert raw.count(anchor) == 1
    result = raw.replace(anchor, anchor + INSERTION.encode()) + APPENDIX.encode()
    assert result.count(INSERTION.encode()) == 1 and result.endswith(APPENDIX.encode())
    inverse = result[:-len(APPENDIX)].replace(INSERTION.encode(), b"", 1)
    assert inverse == raw
    assert result.count(b"call native_disk_init_workspace_claim") == 1
    assert not any(word in result for word in (b"SCENARIO", b"CALL_COUNT", b".incbin", b"isa-debug-exit"))
    return result


def baseline_binding(path, readback):
    path, readback = Path(path).resolve(), Path(readback).resolve()
    assert identity(path)["sha256"] == BASE_REPORT_SHA256
    base = json.loads(path.read_bytes())
    assert base["status"] == "BUILT" and base["native_linked_object_count"] == 101
    assert base["runtime_qualified"] is False
    assert base["executable"]["image"]["sha256"] == BASE_IMAGE_SHA256
    receipt = json.loads(readback.read_bytes())
    assert receipt["schema"] == "heptakernel.workspace-physical-baseline-readback.v1"
    assert receipt["status"] == "PASS" and receipt["report"] == identity(path)
    assert receipt["native_objects"] == 101 and receipt["original_verifier_unchanged"] is True
    assert receipt["new_native_calls"] == receipt["new_guest_executions"] == 0
    assert receipt["image"] == base["executable"]["image"]
    assert receipt["linked"] == base["executable"]["linked"]
    assert identity(receipt["verifier"]["path"]) == receipt["verifier"]
    assert receipt["verifier"] == base["source_inputs"]["tools/build_disk_init_runtime.py"]
    for row in base["source_inputs"].values():
        assert identity(row["path"]) == row
    for key in ("linked", "image", "observer", "linker"):
        row = base["executable"][key]
        assert identity(row["path"]) == row
    for row in base["tools"].values():
        assert identity(row["path"]) == row
    paths, hashes = base["native"]["object_paths"], base["native"]["object_sha256"]
    assert len(paths) == len(set(paths)) == len(hashes) == base["native"]["linked_object_count"] == 101
    for object_path, digest in zip(paths, hashes, strict=True):
        assert sha(Path(object_path).read_bytes()) == digest
    # Current proof implementations must be exactly those accepted by the
    # frozen baseline; the newly added builder has its own independent scope.
    for name in ("tools/build_disk_init_runtime.py", "tools/check_disk_init_boot_stack.py",
        "tools/check_disk_init_fault_stack.py", "tools/check_disk_init_syscall_exit_stack.py",
        "tools/check_disk_init_callback_dispatch_stack.py", "arch/x86_64/disk_init_boot.ld",
        "arch/x86_64/disk_init_callback_dispatch_boot.S"):
        assert sha((ROOT / name).read_bytes()) == base["source_inputs"][name]["sha256"], name
    return base, dict(report=identity(path), full_original_readback=identity(readback),
        frozen_report_sha256=BASE_REPORT_SHA256, all_baseline_sources_objects_tools_reread=True,
        original_verifier_preserved=True, fixed_baseline_only=True)


def selected_objects(base, built):
    paths = list(base["native"]["object_paths"])
    hashes = list(base["native"]["object_sha256"])
    shared = {}
    for role in ("e820", "reservation"):
        name = claim.ram.ROLE_EXPORTS[role][0]
        matches = []
        for index, path in enumerate(paths):
            parsed = object_elf(Path(path).read_bytes())
            symbol = parsed["symbols"].get(name)
            if symbol and symbol["info"] == 18 and symbol["section"] == parsed["sections"][".text"]["index"]:
                matches.append(index)
        assert len(matches) == 1
        index = matches[0]
        assert Path(paths[index]).read_bytes() == Path(built[role]["path"]).read_bytes()
        shared[role] = dict(index=index, original_object=identity(paths[index]),
            component_object=identity(built[role]["path"]), whole_object_byte_equal=True)
    for role in ("caller", "claim"):
        paths.append(built[role]["path"])
        hashes.append(built[role]["object_sha256"])
    assert len(paths) == len(set(paths)) == 103
    assert hashes[:101] == base["native"]["object_sha256"]
    return paths, hashes, shared


def command(output, label, arguments, commands, *, pass_fds=()):
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    argv = list(map(str, arguments))
    with stdout.open("xb") as out, stderr.open("xb") as err:
        done = subprocess.run(argv, stdout=out, stderr=err, pass_fds=pass_fds, timeout=180)
    row = dict(label=label, arguments=argv, returncode=done.returncode,
        stdout=identity(stdout), stderr=identity(stderr))
    commands.append(row)
    write_json(output / "commands.json", commands)
    assert done.returncode == 0, row
    return stdout.read_bytes()


def section_bytes(image, address, size):
    sections = [row for row in image["sections"].values()
        if row["flags"] & 2 and row["type"] != 8 and row["address"] <= address
        and address + size <= row["address"] + row["size"]]
    assert len(sections) == 1
    row = sections[0]
    at = address - row["address"]
    return row["data"][at:at + size]

def memory_admit_binding(linked,boot,symbols):
    """Bind the machine observation and one native memory-admission call."""
    capture=symbols['memory_rsp_capture_site']
    assert capture==symbols['descriptor_activate_return']
    rsp_bytes=b'\x48\x89\x25'+struct.pack('<i',symbols['runtime_state']+29*8-(capture+7))
    site=symbols['memory_arguments_site'];assert capture+len(rsp_bytes)==site
    arguments=bytearray(b'\x31\xff\xbe'+struct.pack('<I',1048576))
    arguments.extend(b'\x48\x8d\x15'+struct.pack('<i',symbols['__kernel_end']-(site+len(arguments)+7)))
    arguments.extend(b'\xb9'+struct.pack('<I',0x5df000)+b'\x48\x29\xd1')
    arguments.extend(b'\x4c\x8d\x05'+struct.pack('<i',symbols['boot_request']-(site+len(arguments)+7)))
    arguments.extend(b'\x41\xb9'+struct.pack('<I',184240))
    assert len(arguments)==35 and site+len(arguments)==symbols['memory_call_site']
    call=symbols['memory_call_site'];returned=symbols['memory_call_return']
    assert call+5==returned
    call_bytes=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['memory_admit']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['workspace_claim_arguments_site']
    assert symbols['boot_stack']-symbols['boot_request']==184240
    assert symbols['boot_work']-symbols['boot_request']==167856
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((capture,rsp_bytes),(site,arguments),(call,call_bytes),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['memory_admit'],
        original_provider_export=native.EXPORTS['memory'],root_bytes=[1048576,None,184240],
        dynamic_extra_interval=[symbols['__kernel_end'],0x5df000],
        captured_rsp_bytes_hex=rsp_bytes.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call_bytes.hex(),status_guard_bytes_hex=guard.hex(),
        phase_count_copy_status_owned_by_hia=True,assembly_original_provider_calls=0,
        full_status_bits=64,wrapping_counter_bits=64,copy_before_provider_including_busy_refusal=True,
        startup_base_symbol='boot_request',startup_end_symbol='boot_stack',
        startup_offsets=dict(phase=48,memory_count=160,memory_status=168,captured_rsp=264,work=167856),
        untouched_startup_regions=[[0,48],[56,104],[176,167680]],
        startup_root_excludes_active_boot_stack=True,physical_storage_relocated=False,
        original_rsp_observation_retained=True,rsp_observation_precedes_hia_phase1=True,
        provider_visible_order_preserved=True,identical_intermediate_instruction_timing_claimed=False,
        original_provider_objects_unchanged=True,native_closed_graph_objects=5,
        native_closed_graph_abi_records=9,native_closed_graph_calls=4)

def memory_start_binding(linked,boot,symbols):
    """Bind the admitted three-root coordinator between memory and paging."""
    prior=symbols['workspace_claim_call_return']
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
    assert returned+len(guard)==symbols['memory_start_guard_return']==symbols['paging_arguments_site']
    paging_handoff=paging_start_binding(linked,boot,symbols)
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
        next_native_export=paging_handoff['native_export'],next_argument_bytes_hex=paging_handoff['argument_bytes_hex'],
        paging_count_owned_by_hia=True,status_bits=64,
        counter_fields=dict(pmm_count=0,pmm_status=8,claim_count=16,claim_status=24),
        original_provider_exports=[native.EXPORTS['pmm'],native.EXPORTS['user_memory_claim']],
        provider_call_order_owned_by_hia=True,wrapping_counters_owned_by_hia=True,
        complete_status_publication_owned_by_hia=True,assembly_pmm_claim_calls=0,
        after_successful_memory_admission=True,before_paging_or_devices=True,
        native_closed_graph_objects=5,native_closed_graph_abi_records=10,native_closed_graph_calls=5,
        original_provider_objects_unchanged=True,physical_storage_relocated=False)


def native_image_binding(paths, hashes, linked, boot):
    images = [image_elf(Path(p).read_bytes()) for p in (linked, boot)]
    assert [i["bits"] for i in images] == [64,32]
    native_rows, metadata, inventory, exports = [], {}, [], {}
    for index, (path, digest) in enumerate(zip(paths, hashes, strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        parsed = object_elf(raw)
        assert struct.unpack_from("<HHI",raw,16) == (1,62,1)
        text = parsed["sections"][".text"]
        public = {name:row for name,row in parsed["symbols"].items()
            if row["info"] == 18 and row["section"] == text["index"]}
        assert public and not set(public) & set(exports)
        bases = {images[0]["symbols"][name]["value"] - row["value"] for name,row in public.items()}
        assert len(bases) == 1
        base = bases.pop()
        wanted = bytearray(text["data"])
        relocation = parsed["sections"].get(".rela.text",dict(size=0,data=b""))
        assert all(not row["size"] or name == ".rela.text"
            for name,row in parsed["sections"].items() if row["type"] in (4,9))
        calls = []
        for at in range(0,relocation["size"],24):
            offset,info,addend = struct.unpack_from("<QQq",relocation["data"],at)
            assert info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset+4 <= len(wanted)
            assert wanted[offset-1] == 0xe8 and wanted[offset:offset+4] == bytes(4)
            symbol = parsed["records"][info >> 32]
            assert symbol["section"] == 0
            target = symbol["name"]
            address = images[0]["symbols"][target]["value"]
            delta = address + addend - base - offset
            assert -(1 << 31) <= delta < 1 << 31
            struct.pack_into("<i",wanted,offset,delta)
            calls.append(dict(offset=offset,target=target,address=address,displacement=delta))
        for image in images:
            assert section_bytes(image,base,len(wanted)) == wanted
            for name,row in public.items():
                actual = image["symbols"][name]
                assert actual["value"] == base + row["value"]
                assert actual["size"] == row["size"] and actual["info"] == row["info"] == 18
        bound = dict(path=str(Path(path).resolve()),object_sha256=digest,
            text_base=base,text_bytes=len(wanted),original_text_sha256=sha(text["data"]),
            loaded_text_sha256=sha(wanted),exports={name:base+row["value"] for name,row in public.items()},
            relocations=calls)
        exports.update(bound["exports"])
        blocks = []
        for name,section in parsed["sections"].items():
            if name.startswith(".hia."):
                assert (section["type"],section["flags"],section["alignment"]) == (1,0,8)
                assert section["size"] % 8 == 0
                body = metadata.setdefault(name,bytearray())
                offset = len(body)
                assert offset % 8 == 0
                body.extend(section["data"])
                blocks.append(dict(section=name,offset=offset,bytes=section["size"],
                    sha256=sha(section["data"])))
            elif section["flags"] & 2 and name != ".text":
                assert section["size"] == 0
        bound["metadata_blocks"] = blocks
        native_rows.append(bound)
        inventory.append(dict(index=index,object=identity(path),metadata_blocks=blocks))
    spans = sorted((row["text_base"],row["text_base"]+row["text_bytes"]) for row in native_rows)
    assert all(a[1] <= b[0] for a,b in zip(spans,spans[1:]))
    assert len(native_rows) == 103 and sum(len(row["relocations"]) for row in native_rows) == 133
    metadata_rows = {}
    result_images = []
    for image in images:
        actual = {name:row["value"] for name,row in image["symbols"].items()
            if row["info"] == 18 and row["section"] == image["sections"][".text"]["index"]}
        assert actual == exports
        assert {name for name in image["sections"] if name.startswith(".hia.")} == set(metadata)
        for name,raw in metadata.items():
            section = image["sections"][name]
            assert (section["type"],section["flags"],section["alignment"]) == (1,0,8)
            assert section["data"] == raw
            metadata_rows[name] = dict(bytes=len(raw),sha256=sha(raw),alignment=8)
        loads = [{k:s[k] for k in ("type","flags","address","physical","file_bytes","memory_bytes","alignment")}
            for s in image["segments"] if s["type"] == 1]
        result_images.append(dict(bits=image["bits"],native=native_rows,load_segments=loads))
    allocated = [{name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
        for name,s in image["sections"].items() if s["flags"]&2} for image in images]
    assert allocated[0] == allocated[1]
    assert result_images[0]["load_segments"] == result_images[1]["load_segments"]
    return dict(images=result_images,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        whole_native_metadata=metadata_rows,metadata_inventory=inventory,native_objects=103,
        native_external_call_sites=133,preserved_original_objects=101,added_unique_objects=2,
        shared_provider_objects=2,unified_mixed_profile_gate_claimed=False)


def observer_binding(observer, linked, boot):
    raw = Path(observer).read_bytes()
    parsed = object_elf(raw)
    finals = [image_elf(Path(p).read_bytes()) for p in (linked,boot)]
    allocated = {name:section for name,section in parsed["sections"].items()
        if section["flags"]&2 and section["size"]}
    indexed = {s["index"]:(name,s) for name,s in parsed["sections"].items()}
    bases, maps = {}, {}
    for name,section in allocated.items():
        final_name = ".text" if name == ".text.boot" else name
        assert final_name in finals[0]["sections"]
        if name == ".multiboot":
            base = finals[0]["sections"][final_name]["address"]
        else:
            anchors = {n:s for n,s in parsed["symbols"].items()
                if n and s["section"] == section["index"] and n in finals[0]["symbols"]
                and s["info"] & 15 != 3}
            assert anchors, name
            positions = {finals[0]["symbols"][n]["value"]-s["value"] for n,s in anchors.items()}
            assert len(positions) == 1, (name,positions)
            base = positions.pop()
        bases[section["index"]] = base
        maps[name] = (section,base,final_name)
    rows = {}
    for name,(section,base,final_name) in maps.items():
        if section["type"] == 8:
            assert name == ".bss"
            for final in finals:
                s = final["sections"][final_name]
                assert s["type"] == 8 and s["address"] == base and s["size"] >= section["size"]
            rows[name] = dict(address=base,bytes=section["size"],nobits=True)
            continue
        wanted = bytearray(section["data"])
        relocations = []
        for rname,relocation in parsed["sections"].items():
            if relocation["type"] != 4 or relocation["info"] != section["index"]:
                continue
            for at in range(0,relocation["size"],24):
                offset,info,addend = struct.unpack_from("<QQq",relocation["data"],at)
                kind,symbol = info & 0xffffffff,parsed["records"][info >> 32]
                if symbol["section"] == 0:
                    assert symbol["name"] in finals[0]["symbols"]
                    target = finals[0]["symbols"][symbol["name"]]["value"]
                elif symbol["section"] == 65521:
                    target = symbol["value"]
                else:
                    assert symbol["section"] in bases, symbol
                    target = bases[symbol["section"]] + symbol["value"]
                value = target + addend
                if kind in (2,4):
                    value -= base + offset
                    assert -(1<<31) <= value < 1<<31
                    struct.pack_into("<i",wanted,offset,value)
                elif kind == 1:
                    assert 0 <= value < 1<<64
                    struct.pack_into("<Q",wanted,offset,value)
                elif kind == 10:
                    assert 0 <= value < 1<<32
                    struct.pack_into("<I",wanted,offset,value)
                elif kind == 11:
                    assert -(1<<31) <= value < 1<<31
                    struct.pack_into("<i",wanted,offset,value)
                else:
                    raise AssertionError(("unsupported boot relocation",kind))
                relocations.append(dict(offset=offset,kind=kind,target=symbol["name"],
                    address=target,addend=addend,value=value))
        for final in finals:
            assert section_bytes(final,base,len(wanted)) == wanted,(name,base)
        rows[name] = dict(address=base,bytes=len(wanted),original_sha256=sha(section["data"]),
            loaded_sha256=sha(wanted),relocations=relocations)
    return dict(object=identity(observer),sections=rows,complete_allocated_sections_bound=True,
        only_declared_relocations_applied=True,ELF32_and_ELF64_equal=True)


def physical_claim_binding(executable, physical, base):
    s = physical["symbols"]
    prior,site,call,returned = (s[n] for n in ("memory_call_return",
        "workspace_claim_arguments_site","workspace_claim_call_site","workspace_claim_call_return"))
    assert prior + 9 == site
    arguments = bytearray(b"\x48\x8d\x3d" + struct.pack("<i",s["boot_work"]-(site+7)))
    arguments += b"\xbe" + struct.pack("<I",16384)
    arguments += b"\x48\x8d\x15" + struct.pack("<i",s["workspace_claim_control"]-(site+len(arguments)+7))
    arguments += b"\xb9" + struct.pack("<I",24640)
    arguments += b"\x41\xb8" + struct.pack("<I",0x620000)
    arguments += b"\x41\xb9" + struct.pack("<I",1048576)
    assert len(arguments) == 36 and site + len(arguments) == call and call + 5 == returned
    call_bytes = b"\xe8" + struct.pack("<i",s[claim.EXPORT]-returned)
    guard = b"\x48\x85\xc0\x0f\x85" + struct.pack("<i",s["fatal_status"]-(returned+9))
    assert returned+len(guard) == s["workspace_claim_guard_return"]
    assert returned+len(guard)+11 == s["memory_start_arguments_site"]
    for key in ("linked","image"):
        image = image_elf(Path(executable[key]["path"]).read_bytes())
        for address,wanted in ((site,arguments),(call,call_bytes),(returned,guard)):
            assert section_bytes(image,address,len(wanted)) == wanted
    first,last = s["workspace_claim_control"],s["workspace_claim_control_end"]
    old_end = base["physical_binding"]["symbols"]["__kernel_end"]
    assert first == old_end == 0x4d2000 and last-first == 24640
    assert s["__kernel_end"] == (last+4095)//4096*4096 == 0x4d9000
    assert all(root["end"] <= first for root in physical["resident_roots"])
    roots = [("boot",s["boot_work"],s["boot_work"]+16384),
        ("control",first,last),("payload",*PAYLOAD)]
    ordered = sorted((a,b) for _,a,b in roots)
    assert all(a[1] <= b[0] for a,b in zip(ordered,ordered[1:]))
    forbidden = [(r["name"],r["start"],r["end"]) for r in physical["ownership_reservations"]]
    forbidden += [("legacy-copy",0x600000,0x602000),("initial-loader-alias",0x610000,0x616000)]
    for name,begin,end in forbidden:
        assert end <= RESERVATION[0] or RESERVATION[1] <= begin,(name,begin,end)
    geometry = base["resource_layout"]["geometry"]
    assert geometry["permanent_excluded_prefix"] == [0,0xc01000]
    assert RESERVATION[1] <= geometry["permanent_excluded_prefix"][1]
    return dict(root_bytes=[16384,24640,1048576],physical_roots=[
            dict(name=name,address=a,bytes=b-a) for name,a,b in roots],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call_bytes.hex(),
        full_u64_guard_bytes_hex=guard.hex(),control_root=[first,last],
        reservation=[*RESERVATION],payload=[*PAYLOAD],guard_bytes_each=4096,
        baseline_end=old_end,candidate_end=s["__kernel_end"],
        new_resident_bytes=s["__kernel_end"]-old_end,
        remaining_resident_bytes=0x5df000-s["__kernel_end"],
        fixed_stack_bytes=dict(boot=65536,fault=16384,syscall=262144,irq=262144),
        disjoint_old_fixed_ranges=[dict(name=n,start=a,end=b) for n,a,b in forbidden],
        allocator_excluded_prefix=geometry["permanent_excluded_prefix"],
        uses_real_original_boot_work=True,after_original_memory_admission=True,
        before_PMM_initialization_and_user_paging=True,ordinary_roots_bound_to_actual_call=True,
        atomic_release_or_concurrent_claim=False,active_workspace_mapping=False,
        physical_guest_behavior_qualified=False)


def source_paths(base):
    # Fixed predecessor inventory makes this closure independent of which
    # observer modules are imported by a later execution or replay process.
    inherited = {ROOT / name for name in base["source_inputs"]}
    assert all(path.is_file() for path in inherited)
    return sorted(inherited | set(claim.source_paths()) | {Path(__file__).resolve()})


def snapshot_sources(output, base):
    rows = {str(p.relative_to(ROOT)):identity(p) for p in source_paths(base)}
    for name,row in rows.items():
        raw = (ROOT/name).read_bytes()
        assert sha(raw) == row["sha256"]
        target = output/"inputs"/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw)
    return rows


def bound_legacy_calls(executable, physical):
    paths = (executable["linked"]["path"],executable["image"]["path"],physical["symbols"])
    names = ("fault_publish","exit_publish","callback_observe","callback_dispatch",
        "exec_start","stop_report","activation_start","paging_activate","descriptor_start",
        "device_prepare","import_prepare","syscall_start","pic","paging","paging_start",
        "boot_policy","stack","context_start","pages_start","pages_start_alias","timer",
        "pmm","user_memory_claim","loader_alias_retire","anonymous","anon_start")
    private = dict(vars(original))
    private["memory_start_binding"] = memory_start_binding
    rows = {}
    for name in names:
        function = getattr(original,name+"_binding")
        if name in ("pmm","user_memory_claim"):
            # Preserve each original wrapper body; its sole sequencing
            # dependency uses the explicitly derived boundary above.
            function = types.FunctionType(function.__code__,private,function.__name__,
                function.__defaults__,function.__closure__)
        rows[name] = function(*paths)
    rows["memory_admit"] = memory_admit_binding(*paths)
    rows["memory_start"] = memory_start_binding(*paths)
    return rows


def verify_source_and_outputs(result, base):
    output = Path(result["output"])
    assert set(result["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths(base)}
    for name,row in result["source_inputs"].items():
        assert identity(ROOT/name) == row
        assert sha((output/"inputs"/name).read_bytes()) == row["sha256"]
    for row in result["tools"].values():
        assert identity(row["path"]) == row
    for row in result["commands"]:
        assert row["returncode"] == 0
        assert identity(row["stdout"]["path"]) == row["stdout"]
        assert identity(row["stderr"]["path"]) == row["stderr"]
    for name,row in result["output_files"].items():
        assert identity(output/name) == row
    actual = {str(p.relative_to(output)) for p in output.rglob("*") if p.is_file() and p != output/"report.json"}
    assert actual == set(result["output_files"])


def verify(result):
    assert result["schema"] == SCHEMA and result["status"] == "BUILT"
    assert result["adapted_memory_boundary_binders"] == adapted_binding_provenance()
    base,binding = baseline_binding(result["baseline"]["report"]["path"],
        result["baseline"]["full_original_readback"]["path"])
    assert binding == result["baseline"]
    native_path = Path(result["component_report"]["path"])
    assert identity(native_path) == result["component_report"]
    built = claim.verify(json.loads(native_path.read_bytes()))
    paths,hashes,shared = selected_objects(base,built)
    assert result["native_objects"] == dict(paths=paths,sha256=hashes,shared=shared)
    executable = result["executable"]
    for key in ("linked","image","observer","linker"):
        assert identity(executable[key]["path"]) == executable[key]
    assert result["boot_derivation"]["source"] == identity(result["boot_derivation"]["source"]["path"])
    assert Path(result["boot_derivation"]["source"]["path"]).read_bytes() == derive_boot()
    assert executable["executable_binding"] == native_image_binding(paths,hashes,
        executable["linked"]["path"],executable["image"]["path"])
    assert result["observer_binding"] == observer_binding(executable["observer"]["path"],
        executable["linked"]["path"],executable["image"]["path"])
    physical = original.physical_binding(executable["linked"]["path"])
    assert physical == result["physical_binding"]
    assert result["claim_physical_binding"] == physical_claim_binding(executable,physical,base)
    assert result["native_call_binding"] == original.call_binding(executable["linked"]["path"],
        executable["image"]["path"],physical["symbols"])
    assert result["preserved_call_bindings"] == bound_legacy_calls(executable,physical)
    assert result["sealed_inputs"]["objects"] == 103
    assert result["sealed_inputs"]["object_sha256"] == hashes
    assert result["sealed_inputs"]["seals"] == result["sealed_inputs"]["observer_seals"] == 15
    assert result["boot_stack_proof"] == original.boot_stack.prove(executable,physical["symbols"])
    assert result["fault_stack_proof"] == original.fault_stack.prove(executable,physical,
            expected_capture_kind="hia-fault-publish-v1")
    assert result["syscall_exit_stack_proof"] == original.syscall_exit_stack.prove(executable,physical,
            expected_exit_kind="hia-exit-publish-v1",expected_callback_kind="hia-callback-observe-v1",
            callback_kind="native-dispatch")
    assert result["callback_finish_stack_proof"] == original.callback_finish_stack.prove(executable,physical)
    assert result["boot_stack_proof"]["status"] == "PASS"
    assert result["boot_stack_proof"]["interrupt_flag_cannot_be_enabled_before_handoff"] is True
    assert result["native_linked_object_count"] == 103 and result["preserved_native_object_count"] == 101
    assert result["new_unique_objects"] == 2 and result["guest_executions"] == 0
    assert result["runtime_qualified"] is False and result["default_profile_changed"] is False
    verify_source_and_outputs(result, base)
    return result


def adapted_binding_provenance():
    prior, own = Path(original.__file__).read_bytes(), Path(__file__).read_bytes()
    replacements = {
        "memory_admit_binding": (
            "assert returned+len(guard)+11==symbols['memory_start_arguments_site']",
            "assert returned+len(guard)==symbols['workspace_claim_arguments_site']"),
        "memory_start_binding": (
            "prior=symbols['memory_call_return']",
            "prior=symbols['workspace_claim_call_return']")}
    rows = {}
    for name,(before,after) in replacements.items():
        old, new = (claim.ram.python_function_bytes(raw,name) for raw in (prior,own))
        assert old.count(before.encode()) == 1
        assert new == old.replace(before.encode(),after.encode(),1)
        assert new.replace(after.encode(),before.encode(),1) == old
        rows[name] = dict(original=claim.ram.bytes_identity(old),
            derived=claim.ram.bytes_identity(new),only_explicit_boundary_change=True)
    return rows


def build(output, baseline_report, baseline_readback, component_report):
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    result = dict(schema=SCHEMA,status="FAIL",output=str(output),runtime_qualified=False,
        guest_executions=0,default_profile_changed=False,full_linux_acceptance="HOLD",
        preserved_native_object_count=101,new_unique_objects=2,native_linked_object_count=103)
    try:
        base,binding = baseline_binding(baseline_report,baseline_readback)
        component_report = Path(component_report).resolve()
        built = claim.verify(json.loads(component_report.read_bytes()))
        paths,hashes,shared = selected_objects(base,built)
        result.update(baseline=binding,component_report=identity(component_report),
            source_inputs=snapshot_sources(output, base),
            tools={name:identity(Path(shutil.which(name)).resolve())
                for name in ("cc","ld","nm","objcopy","objdump")},
            native_objects=dict(paths=paths,sha256=hashes,shared=shared),
            adapted_memory_boundary_binders=adapted_binding_provenance())
        for name,row in result["tools"].items():
            assert row == base["tools"][name],name
        source = output / "disk_init_workspace_claim_boot.S"
        source.write_bytes(derive_boot())
        result["boot_derivation"] = dict(source=identity(source),
            unchanged_original=identity(original.BOOT),original_sha256=BOOT_SHA256,
            complete_forward_and_inverse_exact=True,new_call_sites=1,new_control_bytes=24640)
        commands = []
        result["commands"] = commands
        objects = []
        for i in range(2):
            path = output / ("runtime-" + str(i) + ".o")
            command(output,"assemble-"+str(i),[result["tools"]["cc"]["path"],
                "-m64","-c","-nostdlib","-fno-pie",source,"-o",path],commands)
            objects.append(path)
        assert objects[0].read_bytes() == objects[1].read_bytes()
        observer = objects[0]
        dis = command(output,"disassembly",[result["tools"]["objdump"]["path"],"-dr",observer],commands).decode()
        original.check_assembly_disassembly(dis,observer)
        undefined = command(output,"observer-undefined",[result["tools"]["nm"]["path"],"-u",observer],commands)
        wanted = set(original.CALLS.values()) | {"native_syscall_capture","native_disk_init_irq_user",
            "native_disk_init_timer_irq","__kernel_start","__kernel_end",claim.EXPORT}
        assert {line.split()[-1].decode() for line in undefined.splitlines()} == wanted
        for target in set(original.CALLS.values()) | {claim.EXPORT}:
            assert len(re.findall(r"\bR_X86_64_PLT32\s+"+re.escape(target)+r"-",dis)) == 1,target
        linker = original.LINKER
        linked,image = output/"guest.elf",output/"guest32.elf"
        with claim.unified.sealed_objects([observer],[sha(observer.read_bytes())]) as boot, \
             claim.unified.sealed_objects(paths,hashes) as native_snapshot:
            command(output,"link",[result["tools"]["ld"]["path"],"-nostdlib","-z","noexecstack",
                "-z","max-page-size=0x1000","-T",linker,"-o",linked,*boot["paths"],*native_snapshot["paths"]],
                commands,pass_fds=boot["descriptors"]+native_snapshot["descriptors"])
            claim.unified.verify_originals([observer],boot["payloads"])
            claim.unified.verify_originals(paths,native_snapshot["payloads"])
            result["sealed_inputs"] = dict(objects=103,object_sha256=native_snapshot["sha256"],
                seals=native_snapshot["seals"],observer_seals=boot["seals"])
        assert not command(output,"undefined",[result["tools"]["nm"]["path"],"-u",linked],commands).strip()
        command(output,"convert",[result["tools"]["objcopy"]["path"],"-O","elf32-i386",linked,image],commands)
        executable = dict(linked=identity(linked),image=identity(image),observer=identity(observer),
            linker=identity(linker),executable_binding=native_image_binding(paths,hashes,linked,image))
        physical = original.physical_binding(linked)
        result.update(executable=executable,physical_binding=physical,
            observer_binding=observer_binding(observer,linked,image),
            claim_physical_binding=physical_claim_binding(executable,physical,base),
            native_call_binding=original.call_binding(linked,image,physical["symbols"]),
            preserved_call_bindings=bound_legacy_calls(executable,physical))
        write_json(output/"report.json",result)
        result["boot_stack_proof"] = original.boot_stack.prove(executable,physical["symbols"])
        write_json(output/"report.json",result)
        result["fault_stack_proof"] = original.fault_stack.prove(executable,physical,
            expected_capture_kind="hia-fault-publish-v1")
        write_json(output/"report.json",result)
        result["syscall_exit_stack_proof"] = original.syscall_exit_stack.prove(executable,physical,
            expected_exit_kind="hia-exit-publish-v1",expected_callback_kind="hia-callback-observe-v1",
            callback_kind="native-dispatch")
        write_json(output/"report.json",result)
        result["callback_finish_stack_proof"] = original.callback_finish_stack.prove(executable,physical)
        result["status"] = "BUILT"
        result["output_files"] = claim.ram.output_files(output)
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        raise
    finally:
        result["output_files"] = claim.ram.output_files(output)
        write_json(output/"report.json",result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-report",type=Path)
    for name in ("baseline-report","baseline-readback","component-report","output"):
        parser.add_argument("--"+name,type=Path)
    args = parser.parse_args()
    if args.verify_report:
        assert all(getattr(args,k) is None for k in
            ("baseline_report","baseline_readback","component_report","output"))
        report = verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert all(getattr(args,k) is not None for k in
            ("baseline_report","baseline_readback","component_report","output"))
        report = build(args.output,args.baseline_report,args.baseline_readback,args.component_report)
    print(json.dumps(dict(status=report["status"],native_objects=103,
        preserved_original_objects=101,new_unique_objects=2,
        kernel_end=report["physical_binding"]["symbols"]["__kernel_end"],
        complete_boot_stack_bytes=report["boot_stack_proof"]["required_stack_bytes"],
        resident_margin=report["claim_physical_binding"]["remaining_resident_bytes"])))


if __name__ == "__main__":
    main()
