#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an isolated BSP claim/retirement/activation/lease image.

All 103 qualified predecessor objects remain. A closed native lease object is
added, and an explicit assembly boundary stops before the legacy consumers.
This does not change the original full-runtime admission contract.
"""
from __future__ import annotations
import argparse, json, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Workspace lease image verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_workspace_lease_v1_build_support as component
import build_disk_init_workspace_claim_runtime as prior
import check_disk_init_boot_stack as stack
import test_guest_workspace_activation as activation
original = prior.original
sha, identity, write_json = prior.sha, prior.identity, prior.write_json
object_elf, image_elf, section_bytes = prior.object_elf, prior.image_elf, prior.section_bytes
LINKER = ROOT / 'tests/disk_init_workspace_lease_v1.ld'
SCHEMA = 'heptakernel.disk-init-workspace-lease-runtime.v1'
PRIOR_REPORT_SHA = 'f5951b4459d1ddaad244a5409d5f71f86eda8e473ebd200ece45c089334d7de9'
PRIOR_VERIFIER_SHA = 'a6a05fc8be7874125274875904cb4ffd5b3a2d704148dd2a707165aae8bec0fa'
VARIANTS = ('production', 'repeat', 'wrong-claim', 'wrong-retirement', 'wrong-generation')
EXPECTED = {'production': [0], 'repeat': [0, 16], 'wrong-claim': [21],
            'wrong-retirement': [22], 'wrong-generation': [6]}
def linker_binding():
    raw = original.LINKER.read_bytes()
    before = b'ASSERT(__kernel_end <= 0x5df000, "runtime image overlaps DMA reservation")'
    after = b'ASSERT(__kernel_end <= 0x5de000, "workspace lease exceeds its resident ceiling")'
    assert raw.count(before) == 1
    wanted = raw.replace(before, after, 1)
    assert LINKER.read_bytes() == wanted
    assert wanted.replace(after, before, 1) == raw
    return dict(original=identity(original.LINKER), derived=identity(LINKER),
        complete_forward_and_inverse_exact=True, old_writable_section_order_retained=True,
        original_BSS_zero_initialization_retained=True, stricter_resident_ceiling=0x5de000)


def request_terms(variant):
    assert variant in VARIANTS
    return [component.author.REQUEST_MAGIC, 1, '__kernel_end', 'pml4', 'paging_request',
        'system_context' if variant == 'wrong-claim' else 'workspace_claim_control',
        'runtime_state' if variant == 'wrong-retirement' else 'loader_alias_retire_receipt',
        'loader_alias_retire_state', 'workspace_lease_before', 'workspace_lease_candidate',
        'workspace_lease', 'runtime_state', 'system_context', 0x620000, 1048576,
        2 if variant == 'wrong-generation' else 1]


def transport(variant):
    assert variant in VARIANTS
    text = 'workspace_lease_prepare_site:\n'
    for index, value in enumerate(request_terms(variant)):
        text += f'    movabsq ${value},%rax\n    movq %rax,workspace_lease_request+{index*8}(%rip)\n'
    text += '''    /* Fixed argument transport into the owned one-shot HIA coordinator. */
workspace_lease_arguments_site:
    leaq workspace_lease_request(%rip),%rdi
workspace_lease_call_site:
    call native_disk_init_workspace_lease_v1
workspace_lease_call_return:
    movq %rax,workspace_lease_results(%rip)
'''
    if variant == 'repeat':
        text += '''workspace_lease_repeat_arguments_site:
    leaq workspace_lease_request(%rip),%rdi
workspace_lease_repeat_call_site:
    call native_disk_init_workspace_lease_v1
workspace_lease_repeat_call_return:
    movq %rax,workspace_lease_results+8(%rip)
'''
    return text + '''    movq $1,workspace_lease_done(%rip)
workspace_lease_stop_site:
    jmp halt_forever
workspace_lease_stop_return:
'''


def appendix(variant):
    assert variant in VARIANTS
    return '''
.section .bss,"aw",@nobits
.balign 4096
.global workspace_lease_before,workspace_lease_candidate,workspace_lease,workspace_lease_end
workspace_lease_before: .skip 24576
workspace_lease_candidate: .skip 24576
workspace_lease: .skip 128
workspace_lease_end:
.global workspace_lease_results,workspace_lease_done
workspace_lease_results: .skip 16
workspace_lease_done: .skip 8
.balign 4096
.global workspace_lease_request,workspace_lease_request_end
workspace_lease_request: .skip 128
workspace_lease_request_end:
.balign 4096
.section .note.GNU-stack,"",@progbits
'''


def derive_boot(variant):
    raw = prior.derive_boot()
    anchor = b'loader_alias_retire_guard_return:\n'
    assert raw.count(anchor) == 1
    inserted, tail = transport(variant).encode(), appendix(variant).encode()
    derived = raw.replace(anchor, anchor + inserted, 1) + tail
    assert derived[:-len(tail)].replace(inserted, b'', 1) == raw
    assert derived.count(b'call native_disk_init_workspace_lease_v1') == len(EXPECTED[variant])
    return derived


def predecessor(report_path, readback_path, *, run_verifier=False):
    report_path, readback_path = Path(report_path).resolve(), Path(readback_path).resolve()
    assert identity(report_path)['sha256'] == PRIOR_REPORT_SHA
    report = json.loads(report_path.read_bytes())
    receipt = json.loads(readback_path.read_bytes())
    assert receipt['status'] == 'PASS' and receipt['report'] == identity(report_path)
    assert receipt['verifier']['sha256'] == PRIOR_VERIFIER_SHA
    assert identity(receipt['verifier']['path']) == receipt['verifier']
    assert receipt['new_compiler_calls'] == receipt['new_guest_boots'] == receipt['source_or_report_mutations'] == 0
    assert report['schema'] == prior.SCHEMA and report['status'] == 'BUILT'
    assert report['native_linked_object_count'] == 103
    for name, row in report['source_inputs'].items():
        assert identity(row['path']) == row
        assert sha((ROOT / name).read_bytes()) == row['sha256'], name
    for row in report['tools'].values():
        assert identity(row['path']) == row
    if run_verifier:
        result = subprocess.run([sys.executable, '-B', receipt['verifier']['path'],
            '--verify-report', str(report_path)], capture_output=True, timeout=900)
        assert result.returncode == 0, result.stderr.decode(errors='replace')
        assert json.loads(result.stdout)['status'] == 'BUILT'
    return report, dict(report=identity(report_path), readback=identity(readback_path),
        verifier=receipt['verifier'], original_saved_verifier_required=True,
        all_original_sources_and_tools_reread=True)


def selected_objects(base, built):
    paths, hashes = list(base['native_objects']['paths']), list(base['native_objects']['sha256'])
    assert len(paths) == len(set(paths)) == len(hashes) == 103
    for path, digest in zip(paths, hashes, strict=True):
        assert sha(Path(path).read_bytes()) == digest
    assert built['native_object_count'] == 1 and built['external_imports'] == 0
    paths += built['object_paths']
    hashes += built['object_sha256']
    assert len(paths) == len(set(paths)) == 104
    return paths, hashes


# The byte/relocation/metadata binder is derived by a proved inventory extension.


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
    assert len(native_rows) == 104 and sum(len(row["relocations"]) for row in native_rows) == 133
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
        whole_native_metadata=metadata_rows,metadata_inventory=inventory,native_objects=104,
        native_external_call_sites=133,preserved_original_objects=103,added_unique_objects=1,
        shared_provider_objects=0,unified_mixed_profile_gate_claimed=False)


def inventory_derivation():
    old = prior.claim.ram.python_function_bytes(Path(prior.__file__).read_bytes(), 'native_image_binding')
    new = prior.claim.ram.python_function_bytes(Path(__file__).read_bytes(), 'native_image_binding')
    replacements = [['len(native_rows) == 103', 'len(native_rows) == 104'],
        ['native_objects=103,', 'native_objects=104,'],
        ['preserved_original_objects=101,added_unique_objects=2,', 'preserved_original_objects=103,added_unique_objects=1,'],
        ['shared_provider_objects=2,', 'shared_provider_objects=0,']]
    expected = old
    for before, after in replacements:
        assert expected.count(before.encode()) == 1
        expected = expected.replace(before.encode(), after.encode(), 1)
    assert expected == new
    for before, after in reversed(replacements):
        expected = expected.replace(after.encode(), before.encode(), 1)
    assert expected == old
    return dict(original=prior.claim.ram.bytes_identity(old), derived=prior.claim.ram.bytes_identity(new),
        replacements=replacements, complete_forward_and_inverse_equal=True)


def request_words(symbols, variant):
    return [symbols[value] if isinstance(value, str) else value for value in request_terms(variant)]


def physical_and_transport(executable, base, variant):
    physical = original.physical_binding(executable['linked']['path'])
    s, old = physical['symbols'], base['physical_binding']['symbols']
    previous = image_elf(Path(base['executable']['linked']['path']).read_bytes())
    unchanged_symbols = {}
    for name, symbol in previous['symbols'].items():
        if name != '__kernel_end' and symbol['section'] in (previous['sections']['.data']['index'], previous['sections']['.bss']['index']):
            assert s[name] == old[name], ('moved original writable symbol', name)
            unchanged_symbols[name] = s[name]
    image = image_elf(Path(executable['linked']['path']).read_bytes())
    assert all(segment['physical'] + segment['memory_bytes'] <= 0x400000
        for segment in image['segments'] if segment['type'] == 1 and segment['flags'] == 5)
    assert s['workspace_claim_control'] == 0x4d2000
    assert s['workspace_claim_control_end'] == 0x4d8040
    assert s['workspace_lease_before'] == 0x4d9000
    assert s['workspace_lease_candidate'] == 0x4df000
    assert s['workspace_lease'] == 0x4e5000 and s['workspace_lease_end'] == 0x4e5080
    assert s['workspace_lease_request'] == 0x4e6000
    assert s['workspace_lease_request_end'] == 0x4e6080 and s['__kernel_end'] == 0x4e7000
    roots = [('before', s['workspace_lease_before'], 24576),
        ('candidate', s['workspace_lease_candidate'], 24576), ('lease', s['workspace_lease'], 128),
        ('observations', s['workspace_lease_results'], 24), ('request', s['workspace_lease_request'], 128)]
    forbidden = [(r['name'], r['start'], r['end'] - r['start']) for r in physical['resident_roots']]
    forbidden += [('physical-claim', s['workspace_claim_control'], 24640)]
    for name, first, size in roots:
        assert 0x4d9000 <= first < first + size <= s['__kernel_end'] <= 0x5de000
        for other, begin, extent in forbidden + [r for r in roots if r[0] != name]:
            assert first + size <= begin or begin + extent <= first, (name, other)
    assert s['loader_alias_retire_guard_return'] == s['workspace_lease_prepare_site']
    wanted = struct.pack('<16Q', *request_words(s, variant))
    prepared = bytearray()
    for index, value in enumerate(request_words(s, variant)):
        prepared += b'\x48\xb8' + struct.pack('<Q', value)
        following = s['workspace_lease_prepare_site'] + len(prepared) + 7
        prepared += b'\x48\x89\x05' + struct.pack('<i', s['workspace_lease_request'] + index * 8 - following)
    assert len(prepared) == 272
    assert s['workspace_lease_prepare_site'] + len(prepared) == s['workspace_lease_arguments_site']
    transfers = []
    for index, suffix in enumerate(('', '_repeat')[:len(EXPECTED[variant])]):
        prefix = 'workspace_lease' + suffix
        site, call, ret = (s[prefix + n] for n in ('_arguments_site', '_call_site', '_call_return'))
        arg = b'\x48\x8d\x3d' + struct.pack('<i', s['workspace_lease_request'] - (site + 7))
        opcode = b'\xe8' + struct.pack('<i', s[component.EXPORT] - (call + 5))
        result = b'\x48\x89\x05' + struct.pack('<i', s['workspace_lease_results'] + index * 8 - (ret + 7))
        assert site + 7 == call and call + 5 == ret
        transfers.append(dict(argument_site=site, call_site=call, return_site=ret,
            argument_hex=arg.hex(), call_hex=opcode.hex(), result_hex=result.hex()))
        for key in ('linked', 'image'):
            image = image_elf(Path(executable[key]['path']).read_bytes())
            assert section_bytes(image, site, 7) == arg and section_bytes(image, call, 5) == opcode
            assert section_bytes(image, ret, 7) == result
    stop = s['workspace_lease_stop_site']
    jump = b'\xe9' + struct.pack('<i', s['halt_forever'] - (stop + 5))
    assert stop + 5 == s['workspace_lease_stop_return'] == s['anon_init_arguments_site']
    done_site = stop - 11
    done = b'\x48\xc7\x05' + struct.pack('<i', s['workspace_lease_done'] - (done_site + 11)) + struct.pack('<I', 1)
    for key in ('linked', 'image'):
        image = image_elf(Path(executable[key]['path']).read_bytes())
        assert section_bytes(image, s['workspace_lease_prepare_site'], len(prepared)) == prepared
        bss = image['sections']['.bss']
        assert bss['type'] == 8 and bss['address'] <= s['workspace_lease_request']
        assert s['workspace_lease_request'] + 128 <= bss['address'] + bss['size']
        assert section_bytes(image, done_site, 11) == done and section_bytes(image, stop, 5) == jump
    guard_start = s['loader_alias_retire_call_return']
    guard = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', s['fatal_status'] - (guard_start + 9))
    assert guard_start + 9 == s['workspace_lease_prepare_site']
    assert section_bytes(image_elf(Path(executable['linked']['path']).read_bytes()), guard_start, 9) == guard
    return physical, dict(roots=[dict(name=n, address=a, bytes=b) for n, a, b in roots],
        original_writable_symbol_addresses_unchanged=True, fixed_stack_bytes=dict(boot=65536, fault=16384, syscall=262144, irq=262144),
        original_writable_symbols=unchanged_symbols, complete_RX_below_original_data_base=True,
        legacy_claim_retained=True, legacy_claim_retyped=False, current_root=s['pml4'],
        request_words=request_words(s, variant), request_sha256=sha(wanted), transports=transfers,
        request_materialization_hex=prepared.hex(), original_BSS_zero_initialization_retained=True,
        loader_retirement_success_guard_hex=guard.hex(), completion_store_hex=done.hex(),
        unconditional_stop_hex=jump.hex(), stops_before_legacy_anonymous_or_user_consumers=True,
        new_resident_bytes=s['__kernel_end'] - old['__kernel_end'], resident_margin=0x5de000 - s['__kernel_end'])


def boot_stack(executable, symbols):
    policy = stack.load_policy()
    parsed = [image_elf(Path(executable[name]['path']).read_bytes()) for name in ('linked', 'image')]
    sections = [image['sections']['.text'] for image in parsed]
    assert sections[0]['address'] == sections[1]['address'] and sections[0]['data'] == sections[1]['data']
    absolute_representations = []
    for image in parsed:
        assert image['entry'] == symbols['_start']
        assert set(image['symbols']) == set(symbols)
        for name, row in image['symbols'].items():
            if image['bits'] == 32 and symbols[name] > 0xffffffff:
                full = parsed[0]['symbols'][name]
                assert name == 'HIGH_ALIAS' and symbols[name] == 0xffff800000000000
                assert (full['section'], full['info'], full['other'], full['size']) == (65521, 0, 0, 0)
                assert (row['section'], row['info'], row['other'], row['size']) == (65521, 0, 0, 0)
                assert row['value'] == symbols[name] & 0xffffffff == 0
                absolute_representations.append(dict(name=name, ELF64=symbols[name], ELF32=row['value'], section='SHN_ABS'))
            else:
                assert row['value'] == symbols[name], (name, image['bits'])
    assert len(absolute_representations) == 1
    text, base = sections[0]['data'], sections[0]['address']
    take = lambda address, size: text[address - base:address - base + size]
    prefix = stack.bootstrap_prefix(symbols)
    assert take(symbols['_start'], len(prefix)) == prefix
    long_prefix = bytes.fromhex('66b810008ed88ec08ed0488d25')
    long_prefix += struct.pack('<i', symbols['boot_top'] - (symbols['long64'] + len(long_prefix) + 4))
    assert take(symbols['long64'], len(long_prefix)) == long_prefix
    assert take(symbols['halt_forever'], 4) == bytes.fromhex('faf4ebfc')
    for stem, extent in (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144)):
        assert symbols[stem + '_top'] - symbols[stem + '_stack'] == extent
    images = executable['executable_binding']['images']
    assert images[0]['native'] == images[1]['native']
    spans, lease_row = [], None
    for row in images[0]['native']:
        first, size = row['text_base'], row['text_bytes']
        assert sha(take(first, size)) == row['loaded_text_sha256']
        spans.append((first, first + size))
        if component.EXPORT in row['exports']:
            assert lease_row is None
            lease_row = row
    assert lease_row is not None
    decoded = stack.decode(take(symbols['long64'], base + len(text) - symbols['long64']),
                           symbols['long64'], Path(shutil.which('objdump')))
    modeled, atomic = dict(decoded), []
    for address, ins in decoded.items():
        if ins.operation == 'lock' and lease_row['text_base'] <= address < lease_row['text_base'] + lease_row['text_bytes']:
            modeled[address] = activation.atomic_projection(ins)
            atomic.append(dict(address=address, bytes=ins.raw.hex(), operands=ins.operands))
    assert len(atomic) == 2
    analyzer = stack.Analyzer(modeled, sorted(spans), symbols, -1, 65536)
    bound = analyzer.function(symbols['long64'] + len(long_prefix), 'boot')
    reached = analyzer.decoded_reachable
    assert not analyzer.handoff_sites and symbols['halt_forever'] in reached
    assert symbols['workspace_lease_call_site'] in reached
    assert symbols['loader_alias_retire_call_site'] in reached and symbols['workspace_claim_call_site'] in reached
    assert symbols['anon_init_arguments_site'] not in reached and symbols['enter_call_site'] not in reached
    assert symbols['syscall_start_call_site'] not in reached and symbols['timer_activate_call_site'] not in reached
    required = bound['bytes'] * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    assert required <= 65536
    return dict(status='PASS', scope='one-BSP boot through workspace lease; stopped before legacy consumers',
        maximum_stack_bytes=bound['bytes'], required_stack_bytes=required, capacity=65536,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        reachable_functions=len(analyzer.functions), reachable_instructions=len(reached),
        functions=[row for key, row in sorted(analyzer.functions.items())],
        exactly_modeled_atomic_sites=atomic, no_user_handoff_reachable=True,
        anonymous_syscall_timer_start_unreachable=True, interrupt_enable_unreachable=True,
        original_analyzer=identity(stack.__file__), original_policy=identity(stack.POLICY),
        exact_ELF32_absolute_representations=absolute_representations,
        exact_bootstrap_sha256=sha(prefix), unchanged_other_stack_capacities=True,
        production_code_executed=False, early_exception_recovery_qualified=False)


def source_paths(base):
    return sorted({ROOT / name for name in base['source_inputs']} | set(component.source_paths()) |
                  {Path(__file__).resolve(), LINKER})


def output_files(output):
    return prior.claim.ram.output_files(output)


def verify(report, *, verify_predecessor=True):
    if not isinstance(report, dict):
        report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'BUILT'
    variant = report['variant']
    assert variant in VARIANTS and report['expected_statuses'] == EXPECTED[variant]
    base, bound = predecessor(report['predecessor']['report']['path'], report['predecessor']['readback']['path'],
                              run_verifier=verify_predecessor)
    assert bound == report['predecessor']
    assert identity(report['component_report']['path']) == report['component_report']
    built = component.verify(report['component_report']['path'])
    paths, hashes = selected_objects(base, built)
    assert report['native_objects'] == dict(paths=paths, sha256=hashes)
    assert report['native_inventory_derivation'] == inventory_derivation()
    assert report['linker_derivation'] == linker_binding()
    output = Path(report['output']).resolve()
    assert report['output'] == str(output)
    assert (output / 'boot.S').read_bytes() == derive_boot(variant)
    executable = report['executable']
    for name in ('linked', 'image', 'observer', 'linker'):
        assert identity(executable[name]['path']) == executable[name]
    assert executable['executable_binding'] == native_image_binding(paths, hashes,
        executable['linked']['path'], executable['image']['path'])
    assert report['observer_binding'] == prior.observer_binding(executable['observer']['path'],
        executable['linked']['path'], executable['image']['path'])
    physical, transport_bound = physical_and_transport(executable, base, variant)
    assert report['physical_binding'] == physical and report['lease_binding'] == transport_bound
    assert report['retained_calls'] == original.call_binding(executable['linked']['path'],
        executable['image']['path'], physical['symbols'])
    assert report['boot_stack'] == boot_stack(executable, physical['symbols'])
    assert report['source_inputs'] == {str(p.relative_to(ROOT)): identity(p) for p in source_paths(base)}
    for name, row in report['source_inputs'].items():
        assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
    for row in report['tools'].values():
        assert identity(row['path']) == row
    for row in report['commands']:
        assert row['returncode'] == 0
        assert identity(row['stdout']['path']) == row['stdout']
        assert identity(row['stderr']['path']) == row['stderr']
    assert report['sealed_inputs']['objects'] == 104
    assert report['sealed_inputs']['object_sha256'] == hashes
    assert report['sealed_inputs']['seals'] == report['sealed_inputs']['observer_seals'] == 15
    assert report['guest_executions'] == 0 and report['runtime_qualified'] is False
    assert report['default_profile_changed'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['output_files'] == output_files(output)
    return report


def build(output, prior_report, prior_readback, component_report, variant):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output), variant=variant,
        expected_statuses=EXPECTED[variant], guest_executions=0, runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance='HOLD')
    try:
        base, bound = predecessor(prior_report, prior_readback, run_verifier=True)
        built = component.verify(component_report)
        paths, hashes = selected_objects(base, built)
        report.update(predecessor=bound, component_report=identity(component_report),
            native_objects=dict(paths=paths, sha256=hashes), native_inventory_derivation=inventory_derivation(),
            linker_derivation=linker_binding(), commands=[],
            source_inputs={str(p.relative_to(ROOT)): identity(p) for p in source_paths(base)},
            tools={name: identity(shutil.which(name)) for name in ('cc', 'ld', 'nm', 'objcopy', 'objdump')})
        for name, row in report['source_inputs'].items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == row['sha256']
        source = output / 'boot.S'
        source.write_bytes(derive_boot(variant))
        commands = report['commands']
        observers = [output / f'observer-{n}.o' for n in range(2)]
        for index, obj in enumerate(observers):
            prior.command(output, f'assemble-{index}', [report['tools']['cc']['path'],
                '-m64', '-c', '-nostdlib', '-fno-pie', source, '-o', obj], commands)
        assert observers[0].read_bytes() == observers[1].read_bytes()
        observer = observers[0]
        dis = prior.command(output, 'disassembly', [report['tools']['objdump']['path'], '-dr', observer], commands).decode()
        original.check_assembly_disassembly(dis, observer)
        linked, image = output / 'guest.elf', output / 'guest32.elf'
        with prior.claim.unified.sealed_objects([observer], [sha(observer.read_bytes())]) as boot, \
             prior.claim.unified.sealed_objects(paths, hashes) as native:
            prior.command(output, 'link', [report['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
                '-z', 'max-page-size=0x1000', '-T', LINKER, '-o', linked, *boot['paths'], *native['paths']],
                commands, pass_fds=boot['descriptors'] + native['descriptors'])
            prior.claim.unified.verify_originals([observer], boot['payloads'])
            prior.claim.unified.verify_originals(paths, native['payloads'])
            report['sealed_inputs'] = dict(objects=104, object_sha256=native['sha256'],
                seals=native['seals'], observer_seals=boot['seals'])
        assert not prior.command(output, 'undefined', [report['tools']['nm']['path'], '-u', linked], commands).strip()
        prior.command(output, 'convert', [report['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image], commands)
        executable = dict(linked=identity(linked), image=identity(image), observer=identity(observer),
            linker=identity(LINKER), executable_binding=native_image_binding(paths, hashes, linked, image))
        physical, transport_bound = physical_and_transport(executable, base, variant)
        report.update(executable=executable, physical_binding=physical, lease_binding=transport_bound,
            observer_binding=prior.observer_binding(observer, linked, image),
            retained_calls=original.call_binding(linked, image, physical['symbols']),
            boot_stack=boot_stack(executable, physical['symbols']), status='BUILT')
        report['output_files'] = output_files(output)
        write_json(output / 'report.json', report)
        verify(json.loads((output / 'report.json').read_bytes()), verify_predecessor=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report['output_files'] = output_files(output)
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-report', type=Path)
    for name in ('prior-report', 'prior-readback', 'component-report', 'output'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--variant', choices=VARIANTS, default='production')
    args = parser.parse_args()
    if args.verify_report:
        report = verify(args.verify_report)
    else:
        assert args.prior_report and args.prior_readback and args.component_report and args.output
        report = build(args.output, args.prior_report, args.prior_readback, args.component_report, args.variant)
    print(json.dumps(dict(status=report['status'], variant=report['variant'], native_objects=104,
        kernel_end=report['physical_binding']['symbols']['__kernel_end'],
        required_stack_bytes=report['boot_stack']['required_stack_bytes'])))


if __name__ == '__main__':
    main()
