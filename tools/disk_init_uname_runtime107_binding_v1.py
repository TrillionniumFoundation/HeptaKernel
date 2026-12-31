#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the cold HIA memory-success publication without changing frozen validators.

Only the memory caller and its immediately following handoff are versioned.
The original 103 paging/anonymous initialization proofs and their complete
initial context remain in the new proof. No image is edited or normalized for
an older checker. Native-object admission and the four original stack proofs
remain separate mandatory composition gates.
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
    raise SystemExit("Memory commit binding requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_paging_config_binding_v1 as paging
import author_disk_init_memory_commit_boot_v1 as author

original=paging.original
retained=paging.retained
elf=original.elf
native=original.native
sha=original.sha
_sha=retained._sha
_identity=retained._identity
EXPORT=COMMIT_EXPORT="native_disk_init_memory_commit"
PAGING_EXPORT=paging.EXPORT
SCHEMA="heptakernel.production-uname-runtime107-memory-binding.v1"
PAGING_SCHEMA="heptakernel.production-paging-config-runtime-binding.uname-runtime107-cold-v1"
RETAINED_SCHEMA=paging.RETAINED_SCHEMA
SOURCE_PINS={
 "tools/build_disk_init_runtime.py":"18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4",
 "tools/disk_init_paging_config_binding_v1.py":"17980299af137d682068036f26541da69cbe4af1d5f52fcfc4499deb15d1b2f5",
 "tools/author_disk_init_memory_commit_boot_v1.py":"93dd9508070902cb34b5f71e50370928fa5ac405546872c73e9c547bbc66010f",
}
CALLS=dict(original.CALLS)
assert CALLS["memory"]==native.EXPORTS["memory_admit"]
CALLS["memory"]=COMMIT_EXPORT
CALLS["bridge"]="native_disk_init_uname_frame_v1"
initial_context=paging.initial_context
configuration_binding=paging.configuration_binding
initialized_header=paging.initialized_header
physical_views=paging.physical_views
physical_binding=original.physical_binding
call_binding=paging.call_binding
paging_start_binding=paging.paging_start_binding
paging_binding=paging.paging_binding
pages_start_alias_binding=paging.pages_start_alias_binding

def _function(source,name):
    nodes=[node for node in ast.parse(source).body if isinstance(node,ast.FunctionDef) and node.name==name]
    assert len(nodes)==1,("unique complete function",name)
    return ast.get_source_segment(source,nodes[0])

def source_derivation():
    current=Path(__file__).read_bytes()
    originals={}
    identities=[]
    for name,digest in SOURCE_PINS.items():
        path=ROOT/name
        raw=path.read_bytes()
        assert _sha(raw)==digest,("frozen original source changed",name)
        originals[name]=raw.decode()
        identities.append(_identity(path,raw))
    prior=paging.source_derivation()
    boot=author.check()
    rows=[]
    for name,spec in DERIVATIONS.items():
        before=_function(originals[spec["path"]],spec["original"])
        after=_function(current.decode(),name)
        forward=before
        for old,new,count in spec["changes"]:
            assert old and new and old!=new and type(count) is int and count>0
            assert forward.count(old)==count,("exact forward count",name,old)
            forward=forward.replace(old,new)
        assert forward==after,("complete derived function differs",name)
        inverse=after
        for old,new,count in reversed(spec["changes"]):
            assert inverse.count(new)==count,("exact inverse count",name,new)
            inverse=inverse.replace(new,old)
        assert inverse==before,("complete inverse differs",name)
        rows.append(dict(function=name,original_path=spec["path"],original_function=spec["original"],
            original_function_sha256=_sha(before.encode()),derived_function_sha256=_sha(after.encode()),
            explicit_text_replacements=len(spec["changes"]),inverse_matches_original_bytes=True,
            changes=[dict(original=a,derived=b,occurrences=n) for a,b,n in spec["changes"]]))
    assert original is paging.original and retained is paging.retained
    assert elf is original.elf and native is original.native and sha is original.sha
    assert EXPORT==COMMIT_EXPORT==author.config.EXPORT
    expected=dict(original.CALLS)
    assert expected["memory"]==native.EXPORTS["memory_admit"]
    expected["memory"]=COMMIT_EXPORT
    expected["bridge"]="native_disk_init_uname_frame_v1"
    assert list(CALLS.items())==list(expected.items()) and len(CALLS)==25
    assert CALLS is not original.CALLS
    for name in ("initial_context","configuration_binding","initialized_header","physical_views",
                 "call_binding","paging_start_binding","paging_binding","pages_start_alias_binding"):
        assert globals()[name] is getattr(paging,name),("retained function identity",name)
    assert physical_binding is original.physical_binding
    for caller,name,expected in (
        (retained_call_binding,"CALLS",CALLS),
        (memory_commit_call_binding,"native",original.native),
        (memory_commit_call_binding,"retained",paging.retained),
        (memory_start_binding,"memory_commit_call_binding",memory_commit_call_binding),
        (memory_start_binding,"paging_start_binding",paging.paging_start_binding),
        (memory_start_binding,"call_binding",paging.call_binding),
        (pmm_binding,"memory_start_binding",memory_start_binding),
        (user_memory_claim_binding,"memory_start_binding",memory_start_binding),
        (paging_configuration_binding,"retained_call_binding",retained_call_binding),
        (paging_configuration_binding,"memory_start_binding",memory_start_binding),
        (paging_configuration_binding,"pmm_binding",pmm_binding),
        (paging_configuration_binding,"user_memory_claim_binding",user_memory_claim_binding),
        (paging_configuration_binding,"configuration_binding",paging.configuration_binding),
        (paging_configuration_binding,"paging_binding",paging.paging_binding),
        (paging_configuration_binding,"pages_start_alias_binding",paging.pages_start_alias_binding),
        (paging_configuration_binding,"source_derivation",source_derivation),
    ):
        assert caller.__globals__[name] is expected,("derived dependency identity",caller.__name__,name)
    assert boot["exact_reversible_source_edits"]==2 and boot["complete_source_inverse"]
    assert boot["removed_assembly_phase_values"]==[2] and boot["instruction_timing_equivalent"] is False
    assert Path(__file__).read_bytes()==current
    return dict(schema="heptakernel.production-uname-runtime107-memory-validator-derivation.v1",
        status="SOURCE_DERIVATION_PASS",source_files=identities,functions=rows,
        complete_function_inverses=True,retained_paging_validator_derivation=prior,
        boot_source_derivation=boot,original_call_table_unmodified=True,
        changed_caller_targets=dict(memory=dict(original=native.EXPORTS["memory_admit"],current=COMMIT_EXPORT),
            bridge=dict(original=native.EXPORTS["bridge"],current="native_disk_init_uname_frame_v1")),
        all_other_23_original_call_targets_unchanged=True,
        retained_anonymous_checker_identity=True,initial_context_function_unchanged=True,
        original_validators_unmodified=True,image_byte_normalization=False,
        guest_boots=0,full_linux_acceptance="HOLD")

def initial_startup(symbols):
    """Image-load bytes; earlier descriptor/bootstrap writes at the call are distinct."""
    base=symbols["boot_request"]
    assert symbols["boot_stack"]-base==184240
    assert symbols["runtime_state"]==base+32
    expected=bytearray(184240)
    expected[:32]=struct.pack("<4Q",0,0,symbols["__kernel_start"],symbols["__kernel_end"])
    expected[32:48]=b"HDKINIT1"+struct.pack("<Q",1)
    start=symbols["system_context"]-base
    context=initial_context(symbols)
    assert len(context)==122880 and 48<=start<start+len(context)<=len(expected)
    expected[start:start+len(context)]=context
    return bytes(expected)

def _initial_loaded_memory(parsed,raw,address,size):
    """Read specified PT_LOAD file bytes plus loader-required zero-fill directly."""
    assert type(address) is int and type(size) is int and size>0
    end=address+size
    owners=[s for s in parsed["segments"] if s["type"]==1 and
        max(address,s["physical"])<min(end,s["physical"]+s["memory_bytes"])]
    assert len(owners)==1,("unique unoverlapped startup PT_LOAD",address,size)
    segment=owners[0]
    assert segment["address"]==segment["physical"] and segment["flags"]==6
    assert segment["physical"]<=address<end<=segment["physical"]+segment["memory_bytes"]
    assert 0<=segment["file_bytes"]<=segment["memory_bytes"]
    assert 0<=segment["offset"]<=segment["offset"]+segment["file_bytes"]<=len(raw)
    file_bytes=max(0,min(end,segment["physical"]+segment["file_bytes"])-address)
    at=segment["offset"]+address-segment["physical"]
    payload=raw[at:at+file_bytes] if file_bytes else b""
    assert len(payload)==file_bytes
    loaded=payload+bytes(size-file_bytes)
    sections=[]
    for name,section in parsed["sections"].items():
        if not section["flags"]&2: continue
        first=max(address,section["address"])
        last=min(end,section["address"]+section["size"])
        if first>=last: continue
        assert section["type"] in (1,8) and section["flags"]&1 and not section["flags"]&4
        expected=(bytes(last-first) if section["type"]==8 else
            section["data"][first-section["address"]:last-section["address"]])
        assert len(expected)==last-first
        assert loaded[first-address:last-address]==expected
        sections.append(dict(name=name,start=first,end=last,type=section["type"]))
    sections.sort(key=lambda row:row["start"])
    assert all(a["end"]<=b["start"] for a,b in zip(sections,sections[1:]))
    return loaded,dict(file_backed_bytes=file_bytes,loader_zero_fill_bytes=size-file_bytes,
        load_flags=6,load_physical=segment["physical"],sections_checked=sections)

DERIVATIONS = {
  "memory_commit_call_binding": {
    "path": "tools/build_disk_init_runtime.py",
    "original": "memory_admit_binding",
    "changes": [
      [
        "def memory_admit_binding(",
        "def memory_commit_call_binding(",
        1
      ],
      [
        "symbols[native.EXPORTS['memory_admit']]",
        "symbols[COMMIT_EXPORT]",
        1
      ],
      [
        "returned+len(guard)+11==symbols['memory_start_arguments_site']",
        "returned+len(guard)==symbols['memory_start_arguments_site']",
        1
      ],
      [
        "        parsed=elf(Path(path).read_bytes())",
        "        raw=Path(path).read_bytes();parsed=elf(raw)",
        1
      ],
      [
        "            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted",
        "            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted\n            assert retained._loaded_bytes(parsed,raw,address,len(wanted),5)==wanted",
        1
      ],
      [
        "return dict(native_export=native.EXPORTS['memory_admit'],",
        "return dict(native_export=COMMIT_EXPORT,",
        1
      ],
      [
        "original_provider_export=native.EXPORTS['memory'],root_bytes=[1048576,None,184240],",
        "original_provider_export=native.EXPORTS['memory_admit'],\n        retained_memory_provider_export=native.EXPORTS['memory'],root_bytes=[1048576,None,184240],",
        1
      ],
      [
        "original_provider_objects_unchanged=True,native_closed_graph_objects=5,\n        native_closed_graph_abi_records=9,native_closed_graph_calls=4)",
        "original_provider_objects_unchanged=True,native_closed_graph_objects=6,\n        native_closed_graph_abi_records=11,native_closed_graph_calls=5,\n        phase2_publication_owned_by_hia=True,published_phase=2,\n        assembly_phase2_store_bytes=0,only_additional_success_write=[48,8],\n        complete_u64_zero_success_required=True,no_additional_writes_on_nonzero=True,\n        publication_before_wrapper_return=True,atomic_phase_publication_claimed=False,\n        actual_pt_load_bytes_checked=True,native_memory_commit_object_binding_required=True)",
        1
      ]
    ]
  },
  "retained_call_binding": {
    "path": "tools/build_disk_init_runtime.py",
    "original": "call_binding",
    "changes": [
      [
        "def call_binding(",
        "def retained_call_binding(",
        1
      ]
    ]
  },
  "memory_start_binding": {
    "path": "tools/disk_init_paging_config_binding_v1.py",
    "original": "memory_start_binding",
    "changes": [
      [
        "    prior=symbols['memory_call_return']",
        "    commit=memory_commit_call_binding(linked,boot,symbols)\n    prior=symbols['memory_call_return']",
        1
      ],
      [
        "    phase=prior+len(memory_guard)\n    phase_bytes=(b'\\x48\\xc7\\x05'+struct.pack('<i',symbols['runtime_state']+16-(phase+11))+\n                 struct.pack('<I',2))\n    site=symbols['memory_start_arguments_site'];assert phase+len(phase_bytes)==site",
        "    site=symbols['memory_start_arguments_site'];assert prior+len(memory_guard)==site",
        1
      ],
      [
        "((prior,memory_guard),(phase,phase_bytes),(site,arguments),",
        "((prior,memory_guard),(site,arguments),",
        1
      ],
      [
        "memory_guard_bytes_hex=memory_guard.hex(),phase_bytes_hex=phase_bytes.hex(),",
        "memory_guard_bytes_hex=memory_guard.hex(),phase_bytes_hex='',\n        memory_commit_binding=commit,phase2_publication_owned_by_hia=True,assembly_phase2_store_bytes=0,",
        1
      ]
    ]
  },
  "pmm_binding": {
    "path": "tools/disk_init_paging_config_binding_v1.py",
    "original": "pmm_binding",
    "changes": []
  },
  "user_memory_claim_binding": {
    "path": "tools/disk_init_paging_config_binding_v1.py",
    "original": "user_memory_claim_binding",
    "changes": []
  },
  "paging_configuration_binding": {
    "path": "tools/disk_init_paging_config_binding_v1.py",
    "original": "binding",
    "changes": [
      [
        "def binding(",
        "def paging_configuration_binding(",
        1
      ],
      [
        "retained_calls = original.call_binding(linked,boot,symbols)",
        "retained_calls = retained_call_binding(linked,boot,symbols)",
        1
      ],
      [
        "return dict(schema=SCHEMA,status=\"BOUND\",native_export=EXPORT,",
        "return dict(schema=PAGING_SCHEMA,status=\"BOUND\",native_export=PAGING_EXPORT,",
        1
      ],
      [
        "phase2_publication_bound_by_memory_start=True",
        "phase2_publication_bound_by_memory_commit=True",
        1
      ],
      [
        "assert not {EXPORT,retained.EXPORT}",
        "assert not {PAGING_EXPORT,retained.EXPORT}",
        1
      ],
      [
        " == EXPORT\n",
        " == PAGING_EXPORT\n",
        2
      ]
    ]
  }
}

def memory_commit_call_binding(linked,boot,symbols):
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
    call_bytes=b'\xe8'+struct.pack('<i',symbols[COMMIT_EXPORT]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['memory_start_arguments_site']
    assert symbols['boot_stack']-symbols['boot_request']==184240
    assert symbols['boot_work']-symbols['boot_request']==167856
    for path in (linked,boot):
        raw=Path(path).read_bytes();parsed=elf(raw)
        for address,wanted in ((capture,rsp_bytes),(site,arguments),(call,call_bytes),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
            assert retained._loaded_bytes(parsed,raw,address,len(wanted),5)==wanted
    return dict(native_export=COMMIT_EXPORT,
        original_provider_export=native.EXPORTS['memory_admit'],
        retained_memory_provider_export=native.EXPORTS['memory'],root_bytes=[1048576,None,184240],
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
        original_provider_objects_unchanged=True,native_closed_graph_objects=6,
        native_closed_graph_abi_records=11,native_closed_graph_calls=5,
        phase2_publication_owned_by_hia=True,published_phase=2,
        assembly_phase2_store_bytes=0,only_additional_success_write=[48,8],
        complete_u64_zero_success_required=True,no_additional_writes_on_nonzero=True,
        publication_before_wrapper_return=True,atomic_phase_publication_claimed=False,
        actual_pt_load_bytes_checked=True,native_memory_commit_object_binding_required=True)


def retained_call_binding(linked,boot,symbols):
    rows={}
    parsed_images=[None,None]
    for name,target in CALLS.items():
        site,end=symbols[name+'_call_site'],symbols[name+'_call_return'];assert end==site+5
        actual=[]
        for image_index,path in enumerate((linked,boot)):
            # Keep every read; only identical complete bytes reuse a parse.
            raw=Path(path).read_bytes()
            cached=parsed_images[image_index]
            if cached is None or raw!=cached[0]:
                cached=(raw,elf(raw))
                parsed_images[image_index]=cached
            parsed=cached[1];section=parsed['sections']['.text']
            at=site-section['address'];code=section['data'][at:at+5]
            assert len(code)==5 and code[0]==0xe8 and end+struct.unpack_from('<i',code,1)[0]==symbols[target]
            actual.append(code)
        assert actual[0]==actual[1]
        rows[name]=dict(call_site=site,return_site=end,target=symbols[target],target_symbol=target,bytes_hex=actual[0].hex(),sha256=sha(actual[0]))
    return rows


def memory_start_binding(linked,boot,symbols):
    """Bind the admitted three-root coordinator between memory and paging."""
    commit=memory_commit_call_binding(linked,boot,symbols)
    prior=symbols['memory_call_return']
    memory_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    site=symbols['memory_start_arguments_site'];assert prior+len(memory_guard)==site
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
        for address,wanted in ((prior,memory_guard),(site,arguments),
                               (returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['memory_start'],root_bytes=[16384,61504,32],
        memory_guard_bytes_hex=memory_guard.hex(),phase_bytes_hex='',
        memory_commit_binding=commit,phase2_publication_owned_by_hia=True,assembly_phase2_store_bytes=0,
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


def paging_configuration_binding(linked, boot, symbols=None):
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
    retained_calls = retained_call_binding(linked,boot,symbols)
    assert len(retained_calls) == 25
    assert not {PAGING_EXPORT,retained.EXPORT} & {row["target_symbol"] for row in retained_calls.values()}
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
    assert checks["memory_start"]["next_native_export"] == PAGING_EXPORT
    assert checks["user_memory_claim"]["next_native_export"] == PAGING_EXPORT
    assert checks["paging"]["request_words"] == canonical
    assert checks["pages_start_alias"]["loader_alias_publication"] == checks["paging"]
    assert checks["pages_start_alias"]["loader_alias_retirement"] == anonymous["loader_alias_retire_binding"]
    assert physical["native_paging_request_words"] == canonical
    assert physical["native_memory_start_preserved_regions"] == [[4096,32768],[49152,64]]
    for path,raw in originals:
        assert path.read_bytes() == raw, "image changed during binding"
    assert derivation == source_derivation(), "source derivation changed during binding"
    return dict(schema=PAGING_SCHEMA,status="BOUND",native_export=PAGING_EXPORT,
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
        phase2_publication_bound_by_memory_commit=True,original_claim_receipt_bytes_preserved=12288,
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


def binding(linked,boot,symbols=None):
    """Bind the real memory-commit caller and the complete retained 103 proof."""
    derivation=source_derivation()
    linked,boot=Path(linked).resolve(),Path(boot).resolve()
    inputs=[(path,path.read_bytes()) for path in (linked,boot)]
    paging_proof=paging_configuration_binding(linked,boot,symbols)
    physical=paging_proof["physical_binding"]
    actual=physical["symbols"]
    if symbols is not None:
        assert symbols==actual,"caller must use actual final ELF symbols"
    symbols=actual
    caller=memory_commit_call_binding(linked,boot,symbols)
    calls=paging_proof["retained_native_call_binding"]
    assert len(calls)==25 and calls["memory"]["target_symbol"]==COMMIT_EXPORT
    assert calls["memory"]["target"]==symbols[COMMIT_EXPORT]
    for name,target in original.CALLS.items():
        assert calls[name]["target_symbol"]==(COMMIT_EXPORT if name=="memory" else "native_disk_init_uname_frame_v1" if name=="bridge" else target)
    old_exports={*native.EXPORTS.values(),retained.EXPORT,PAGING_EXPORT}
    assert COMMIT_EXPORT not in old_exports
    assert symbols[COMMIT_EXPORT] not in {symbols[name] for name in old_exports}
    assert symbols["memory_start_arguments_site"]==symbols["memory_call_return"]+9
    assert paging_proof["schema"]==PAGING_SCHEMA
    assert paging_proof["phase2_publication_bound_by_memory_commit"] is True
    assert "phase2_publication_bound_by_memory_start" not in paging_proof
    assert paging_proof["assembly_calls_bound"]==27
    assert paging_proof["retained_bindings"]["memory_start"]["memory_commit_binding"]==caller
    assert paging_proof["retained_bindings"]["memory_start"]["phase_bytes_hex"]==""
    assert paging_proof["retained_bindings"]["memory_start"]["assembly_phase2_store_bytes"]==0
    assert paging_proof["retained_bindings"]["pmm"]["phase_bytes_hex"]==""
    views=physical["native_memory_admit_views"]
    assert [(v["name"],v["address"],v["bytes"],v["readonly"]) for v in views]==[
        ("low",0,1048576,True),
        ("extra",symbols["__kernel_end"],0x5df000-symbols["__kernel_end"],True),
        ("startup",symbols["boot_request"],184240,False)]
    intervals=sorted((v["address"],v["address"]+v["bytes"]) for v in views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    stacks=[]
    for name,size in (("boot",65536),("fault",16384),("syscall",262144),("irq",262144)):
        first,last=symbols[name+"_stack"],symbols[name+"_top"]
        assert last-first==size and first%16==last%16==0
        assert all(end<=first or last<=start for start,end in intervals)
        stacks.append(dict(name=name,start=first,end=last,bytes=size))
    assert physical["native_memory_admit_regions"]==dict(request=[0,32],phase=[48,8],
        memory_count=[160,8],memory_status=[168,8],captured_rsp=[264,8],work=[167856,16384])
    expected=initial_startup(symbols)
    assert expected[48:56]==bytes(8)
    context=initial_context(symbols)
    assert len(context)==122880 and context[:256]==bytes(256) and context[53248:53312]==bytes(64)
    loaded_proofs=[]
    for (path,raw),bits in zip(inputs,(64,32),strict=True):
        parsed=elf(raw)
        assert parsed["bits"]==bits and parsed["kind"]==2
        assert symbols["HIGH_ALIAS"]==0xFFFF800000000000
        expected_symbols=symbols if bits==64 else dict(symbols,HIGH_ALIAS=0)
        image_symbols={name:row["value"] for name,row in parsed["symbols"].items()}
        assert image_symbols==expected_symbols,"unexpected physical symbol conversion"
        assert parsed["symbols"]["HIGH_ALIAS"]==dict(name="HIGH_ALIAS",info=0,
            other=0,section=0xFFF1,size=0,value=expected_symbols["HIGH_ALIAS"])
        text=parsed["sections"][".text"]
        assert retained._loaded_bytes(parsed,raw,text["address"],text["size"],5)==text["data"]
        assert text["address"]<=symbols[COMMIT_EXPORT]<text["address"]+text["size"]
        loaded,proof=_initial_loaded_memory(parsed,raw,symbols["boot_request"],184240)
        assert loaded==expected,"complete initial startup parent differs"
        assert retained._loaded_bytes(parsed,raw,symbols["runtime_state"]+16,8,6)==bytes(8)
        assert retained._loaded_bytes(parsed,raw,symbols["system_context"],122880,6)==context
        loaded_proofs.append(dict(image=_identity(path,raw),initial_startup_sha256=_sha(loaded),**proof))
    for path,raw in inputs:
        assert path.read_bytes()==raw,"image changed during binding"
    assert derivation==source_derivation(),"source derivation changed during binding"
    return dict(schema=SCHEMA,status="BOUND",native_export=COMMIT_EXPORT,
        physical_binding=physical,memory_commit_binding=caller,
        paging_configuration_binding=paging_proof,
        configuration_binding=paging_proof["configuration_binding"],
        retained_bindings=paging_proof["retained_bindings"],
        retained_native_call_binding=calls,assembly_calls_bound=27,
        changed_original_call_targets=["memory","bridge"],all_other_23_call_targets_retained=True,
        original_configuration_call_sites_retained=2,
        native_memory_commit_views=views,root_bytes=[1048576,None,184240],machine_argument_words=6,
        startup_base_symbol="boot_request",startup_end_symbol="boot_stack",
        startup_phase_offset=48,phase_pointer="runtime_state+16",
        phase_at_image_load=0,published_phase_on_success=2,
        complete_u64_zero_success_required=True,no_additional_writes_on_nonzero=True,
        phase2_publication_owned_by_hia=True,assembly_phase2_store_bytes=0,
        publication_before_wrapper_return=True,instruction_timing_equivalent=False,
        atomic_phase_publication_claimed=False,
        initial_complete_startup_bytes=184240,initial_complete_startup_sha256=_sha(expected),
        initial_startup_load_proofs=loaded_proofs,
        complete_initial_startup_request_and_observations_bound=True,
        full_startup_bytes_at_call_not_claimed=True,
        initial_complete_context_bytes=122880,initial_complete_context_sha256=_sha(context),
        initial_paging_header_zero_bytes=64,initial_anonymous_header_zero_bytes=256,
        original_namespace_bytes_preserved=96,initial_context_function_unchanged=True,
        original_provider_objects_unchanged=True,native_closed_graph_objects=6,
        native_closed_graph_abi_records=11,native_closed_graph_calls=5,
        source_derivation=derivation,original_validators_unmodified=True,
        full64_refusal_guard=True,configuration_failure_is_terminal=True,
        actual_pt_load_bytes_checked=True,actual_linked_pointer_identity_bound=True,
        all_four_active_stacks_excluded=True,active_stacks=stacks,
        whole_text_pt_load_bytes_checked=True,complete_cold_call_chain_bound=True,
        final_elf_images=[_identity(path,raw) for path,raw in inputs],
        native_memory_commit_object_binding_required=True,
        native_memory_commit_stack_bound_required=True,all_four_original_stack_proofs_required=True,
        machine_scope="cold single BSP with interrupts disabled before PMM start",
        runtime_execution_qualified=False,internal_memory_commit_calls_directly_traced=False,
        guest_boots=0,default_runtime_installed=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only",action="store_true")
    parser.add_argument("--linked",type=Path)
    parser.add_argument("--boot",type=Path)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.source_only:
        assert args.linked is None and args.boot is None
        report=source_derivation()
    else:
        assert args.linked is not None and args.boot is not None
        report=binding(args.linked,args.boot)
    raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    if args.output:
        with args.output.open("xb") as stream: stream.write(raw)
    print(json.dumps(dict(status=report["status"],schema=report["schema"]),sort_keys=True))

if __name__=="__main__":
    main()
