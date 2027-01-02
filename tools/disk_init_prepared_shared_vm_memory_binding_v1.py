#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated complete prepared cold-memory binding; do not edit by hand.

This post-reset recovery retains every predecessor assertion through exact
function inverses. Its shared-v2 post-call value model corrects the old R2
report's v1-header metadata. It requires a new source identity and new report.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared memory binding requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_umask_runtime109_binding_v1 as previous
import disk_init_prepared_shared_vm_boot_binding_v1 as prepared
import author_disk_init_prepared_shared_vm_memory_binding_v1 as author

original, paging, retained = previous.original, previous.paging, previous.retained
elf, native, sha = original.elf, original.native, original.sha
_sha, _identity = previous._sha, previous._identity
EXPORT = COMMIT_EXPORT = previous.COMMIT_EXPORT
PAGING_EXPORT = previous.PAGING_EXPORT
CONFIG_EXPORT, COLD_EXPORT = prepared.author.CONFIG, prepared.author.COLD
SCHEMA = 'heptakernel.prepared-shared-vm-memory-binding.v1'
PAGING_SCHEMA = 'heptakernel.prepared-shared-vm-paging-binding.v1'
RETAINED_SCHEMA = 'heptakernel.prepared-shared-vm-configuration-binding.v1'
EXPORT_REPLACEMENTS = {
    'native_disk_init_anon_init': 'native_disk_init_prepared_shared_anon_init_v1',
    'native_disk_init_anon_syscall': 'native_disk_init_prepared_shared_anon_syscall_v1',
    'native_disk_init_anon_start': COLD_EXPORT,
}
CALLS = dict(previous.CALLS)
assert CALLS['anon_init'] == 'native_disk_init_anon_start'
CALLS['anon_init'] = COLD_EXPORT
ALIASES = ('initial_context', 'initialized_header', 'physical_views', 'call_binding',
           'paging_start_binding', 'paging_binding', 'pages_start_alias_binding',
           'memory_commit_call_binding', 'memory_start_binding', 'pmm_binding',
           'user_memory_claim_binding', 'initial_startup', '_initial_loaded_memory')
for _name in ALIASES:
    globals()[_name] = getattr(previous, _name)


def configuration_encoding(symbols):
    records = prepared.call_encoding(symbols)
    names = ('shared-config-arguments', 'anon_config-call', 'anon_config-full64-status')
    result = [(address, raw) for name, address, raw in records if name in names]
    assert len(result) == 3
    assert [name for name, _, _ in records if name in names] == list(names)
    return result


def shared_header(symbols):
    """Expected v2 words after HIA success, without claiming native execution."""
    words = list(retained.initialized_header(symbols))
    assert len(words) == 32 and words[:2] == [int.from_bytes(b'HKVMC001', 'little'), 1]
    updates = {0: int.from_bytes(b'HKVMC002', 'little'), 1: 2, 23: 752, 24: 8736,
               25: 16928, 26: 2048, 27: 24576, 28: 0x40008000,
               29: 0x40048000, 30: 5184, 31: 0}
    for index, value in updates.items():
        words[index] = value
    return words


def source_derivation():
    proof = author.check()
    prior = previous.source_derivation()
    expected = dict(previous.CALLS)
    expected['anon_init'] = COLD_EXPORT
    assert list(CALLS.items()) == list(expected.items()) and len(CALLS) == 25
    assert CALLS is not previous.CALLS and CALLS is not original.CALLS
    assert original is previous.original and paging is previous.paging and retained is previous.retained
    assert elf is original.elf and native is original.native and sha is original.sha
    assert (EXPORT, COMMIT_EXPORT, PAGING_EXPORT) == (previous.EXPORT, previous.COMMIT_EXPORT, previous.PAGING_EXPORT)
    assert (CONFIG_EXPORT, COLD_EXPORT) == (prepared.author.CONFIG, prepared.author.COLD)
    for name in ALIASES:
        assert globals()[name] is getattr(previous, name), ('retained function identity', name)
    for caller, name, value in (
        (retained_call_binding, 'CALLS', CALLS),
        (configuration_binding, 'configuration_encoding', configuration_encoding),
        (configuration_binding, 'shared_header', shared_header),
        (configuration_binding, 'prepared', prepared),
        (paging_configuration_binding, 'configuration_binding', configuration_binding),
        (paging_configuration_binding, 'retained_call_binding', retained_call_binding),
        (binding, 'paging_configuration_binding', paging_configuration_binding),
        (binding, 'memory_commit_call_binding', previous.memory_commit_call_binding),
    ):
        assert caller.__globals__[name] is value
    return dict(proof, retained_original_validator_derivation=prior,
        prepared_boot_source_inputs=prepared.source_binding(),
        original_paging_loader_memory_guards_retained=True,
        original_validators_modified=False, actual_image_byte_normalization=False,
        shared_v2_expected_post_call_header=True, old_R2_v1_header_model_metadata_corrected=True)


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
    encoded = configuration_encoding(symbols)
    request = struct.pack("<4Q", *views["request_words"])
    context = initial_context(symbols)
    header = shared_header(symbols)
    assert len(header) == 32 and context[:256] == bytes(256)
    bridge_site, bridge = retained.bridge_encoding(symbols)
    loader = retained.loader_alias_binding(linked, boot, symbols)
    coordinator = prepared.binding(linked, boot, symbols)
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
    return dict(schema=RETAINED_SCHEMA,status="BOUND",native_export=CONFIG_EXPORT,
        physical_views=views,argument_bytes_hex=encoded[0][1].hex(),
        call_bytes_hex=encoded[1][1].hex(),status_guard_bytes_hex=encoded[2][1].hex(),
        root_bytes=[65600,8,32],machine_argument_words=6,phase_pointer="runtime_state+16",
        phase_at_image_load=0,phase_required_at_call=8,readonly_request_words=views["request_words"],
        initial_header_bytes=256,initial_header_zero=True,expected_initialized_header_words=header,
        initial_complete_context_bytes=len(context),initial_complete_context_sha256=_sha(context),
        initialization_write_interval=[0,256],new_hia_header_owner=True,assembly_header_template_removed=True,
        after_successful_loader_alias_retirement=True,before_prepared_anon_start=True,
        loader_alias_retire_binding=loader,loader_continuation="anon_config_arguments_site",
        prepared_anon_start_binding=coordinator,original_user_frame_transport_bound=True,
        full64_refusal_guard=True,configuration_failure_is_terminal=True,
        actual_linked_pointer_identity_bound=True,actual_pt_load_bytes_checked=True,
        elf32_absolute_symbol_conversion=dict(name="HIGH_ALIAS", section="SHN_ABS",
            elf64=0xFFFF800000000000, elf32=0, all_physical_symbols_identical=True),
        final_elf_images=[_identity(path,raw) for path,raw in originals],
        source_derivation=source_derivation(),native_configuration_object_binding_required=True,
        native_configuration_stack_bound_required=True,runtime_execution_qualified=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")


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
    assert not {PAGING_EXPORT,retained.EXPORT,CONFIG_EXPORT} & {row["target_symbol"] for row in retained_calls.values()}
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
        assert calls[name]["target_symbol"]==(COMMIT_EXPORT if name=="memory" else "native_disk_init_umask_frame_v1" if name=="bridge" else COLD_EXPORT if name=="anon_init" else target)
    old_exports={EXPORT_REPLACEMENTS.get(name,name) for name in {*native.EXPORTS.values(),retained.EXPORT,PAGING_EXPORT}}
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
        changed_original_call_targets=["memory","bridge","anon_init"],all_other_22_call_targets_retained=True,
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-only', action='store_true')
    parser.add_argument('--linked', type=Path)
    parser.add_argument('--boot', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.source_only:
        assert not args.linked and not args.boot
        report = source_derivation()
    else:
        assert args.linked and args.boot
        report = binding(args.linked, args.boot)
    if args.output:
        with args.output.open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write('\n')
    print(json.dumps({name: report[name] for name in ('schema', 'status')}))


if __name__ == '__main__':
    main()
