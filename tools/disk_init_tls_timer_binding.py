#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact adapter and descriptor-publication binding for the 103-object draft.

Only source is generated here. The original boot and 102-object callback
sources stay unchanged. All old publication guards are retained; precisely one
request word selects the new fixed adapter. A successful static readback is not
a hardware descriptor observation or an interrupt/task-ownership qualification.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS timer runtime binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as original
import disk_init_tls_dispatch_binding as prefix
import disk_init_tls_dispatch_runtime_build_support as prefix_native
import disk_init_tls_timer_build_support as component

stack, image_binding = prefix.stack, prefix.image_binding
sha, identity, require = prefix.sha, prefix.identity, prefix.require
elf, native = original.elf, original.native
descriptor_start_activation_binding = original.descriptor_start_activation_binding
pages_start_binding = original.pages_start_binding
context_start_binding = original.context_start_binding
ADAPTER = 'native_disk_init_tls_irq_callback'
PROVIDER = component.EXPORT
KIND = 'hia-tls-owner-timer-irq-v1'
POLICY = ROOT / 'compatibility/disk-init-tls-timer-runtime-abi.json'
FRAGMENT = ROOT / 'arch/x86_64/disk_init_tls_timer_callback.inc.S'
DOC = ROOT / 'docs/native-disk-init-tls-timer-runtime-draft.md'
LABELS = (ADAPTER, 'tls_irq_context_site', 'tls_irq_provider_call_site',
          'tls_irq_provider_call_return', 'tls_irq_adapter_end')
OFFSETS = (0, 4, 11, 16, 21)
ORIGINAL_REQUEST = (
    b'user_context_request: .quad 2,__kernel_start,__kernel_end,syscall_callback,'
    b'syscall_stack,syscall_top,user_context,0,native_disk_init_timer_irq,irq_state\n')
HALT_AND_RODATA = b'halt_forever:\n    cli\n    hlt\n    jmp halt_forever\n.section .rodata,"a",@progbits\n'
RODATA = b'.section .rodata,"a",@progbits\n'
PRESERVED_SOURCES = json.loads(r'''{
  "tools/build_disk_init_runtime.py": {
    "path": "tools/build_disk_init_runtime.py",
    "bytes": 189961,
    "sha256": "a69ad1e216f4b3e205d271251c4eb14c239cfbafbb1a4a19d1997c813987ff56",
    "git_blob": "eb8c9612cd4a60f5d5d0c110918b91e5b803e29d"
  },
  "tools/disk_init_tls_dispatch_binding.py": {
    "path": "tools/disk_init_tls_dispatch_binding.py",
    "bytes": 33592,
    "sha256": "c7018886121b34a11feb69781c654aba825c6ba528e6b9c56334bbbd716d93c8",
    "git_blob": "55b538b1a0bd2c248f8eafa94ccdc614f873af09"
  },
  "src/disk_init_user_context.hepta": {
    "path": "src/disk_init_user_context.hepta",
    "bytes": 16663,
    "sha256": "6667fdca8812dfa71fdeeb2200d0aee1ddcf7cdd586d7ef84fc2cec9bf995bb3",
    "git_blob": "7f0989ec96c25358a83a5104fb25cdef1fbd599f"
  },
  "src/disk_init_context_start.hepta": {
    "path": "src/disk_init_context_start.hepta",
    "bytes": 5360,
    "sha256": "a6c42a597a325d8ea8a4a365c7fec35c2e50c3f49ca3b77282ecf838e3d53048",
    "git_blob": "8f7cba8d3a6d1f0301041acc056d7a5f0c64f0d7"
  },
  "src/disk_init_syscall_gs.hepta": {
    "path": "src/disk_init_syscall_gs.hepta",
    "bytes": 3383,
    "sha256": "15de0aadb1620f36a45c3e4802af4ad2fb5d129ee936ccef39629302659d2d8f",
    "git_blob": "44d1dc8181d558765b3111ae25dfe9a994fb6e34"
  },
  "src/disk_init_timer_start.hepta": {
    "path": "src/disk_init_timer_start.hepta",
    "bytes": 10895,
    "sha256": "6644511e5499d117afea30927dc94c6213959ca489edaae7437a3c0dc96fe462",
    "git_blob": "574184ef562945c72f9fdc943a6aca8ce334d780"
  },
  "src/disk_init_syscall_setup.hepta": {
    "path": "src/disk_init_syscall_setup.hepta",
    "bytes": 5573,
    "sha256": "a8f9e20ee37983bbad734ea7dc8ef68f37716ab48c29b4de1dcd84348d7595a9",
    "git_blob": "e2585e67a337aadc19ab883e9f3deaf903cf62ed"
  }
}''')


def source_paths():
    return set(prefix.source_paths()) | set(prefix_native.source_paths()) | \
        set(component.source_paths()) | set(original.runtime_source_paths()) | {
            Path(__file__).resolve(), POLICY, FRAGMENT, DOC,
            *(ROOT / name for name in PRESERVED_SOURCES)}


def load_policy():
    c = json.loads(POLICY.read_bytes())
    require(c['schema'] == 'heptakernel.disk-init-tls-timer-runtime-abi.v1' and
            c['status'] == 'SOURCE_WIRING_DRAFT' and c['kind'] == KIND,
            'unknown TLS timer runtime contract')
    require(c['prefix_runtime_kind'] == prefix.KIND and
            (c['prefix_native_objects'], c['new_native_objects'], c['total_native_objects'],
             c['prefix_direct_calls'], c['new_direct_calls'], c['total_direct_calls']) ==
            (102, 1, 103, 30, 1, 31), 'TLS timer object or call inventory changed')
    require((c['original_timer_export'], c['new_timer_export'], c['adapter_export']) ==
            ('native_disk_init_timer_irq', PROVIDER, ADAPTER), 'timer export changed')
    require(c['adapter_labels'] == list(LABELS) and c['adapter_label_offsets'] == list(OFFSETS) and
            c['adapter_machine_bytes'] == 21, 'timer adapter shape changed')
    require(c['preserved_sources'] == PRESERVED_SOURCES, 'timer predecessor source identities changed')
    require(c['context'] == dict(address=0x401000, bytes=122880, owner_offset=119200,
        owner_bytes=1024, process_offset=79280, process_bytes=32, read_only_to_new_timer=True),
        'timer context ownership shape changed')
    q = c['irq']
    require((q['stack_bytes'], q['captured_frame_bytes'], q['hardware_bytes'], q['gpr_bytes'],
             q['flags_peak'], q['terminal_call_return_bytes'], q['adapter_alignment_bytes'],
             q['provider_call_return_bytes'], q['minimum_capacity_multiple'],
             q['additional_reserve_bytes']) == (262144, 160, 40, 120, 168, 8, 8, 8, 3, 4096),
            'timer IRQ stack debt or fixed policy changed')
    require(q['full_peak'] == 'max(168, 184 + actual whole-object provider C)',
            'timer IRQ stack formula changed')
    publication = c['publication']
    require((publication['request_bytes'], publication['changed_word_index'],
             publication['changed_word_offset'], publication['descriptor_bytes'],
             publication['callback_offset'], publication['state_offset']) == (80, 8, 64, 32, 16, 24) and
            publication['changed_value'] == ADAPTER and
            publication['unchanged_words'] == [0,1,2,3,4,5,6,7,9],
            'timer callback publication geometry changed')
    require(not publication['assembly_writes_live_descriptor'] and
            publication['source_bound_publication_not_live_observation'],
            'static timer publication was mislabeled as a hardware observation')
    require(all(c['proof_requirements'].values()), 'timer runtime proof obligations were removed')
    require(c['scope']['source_only'] and not c['scope']['assembled'] and not c['scope']['linked'] and
            c['scope']['provider_calls'] == c['scope']['guest_boots'] == 0 and
            c['scope']['full_linux_acceptance'] == 'HOLD', 'timer source-stage scope changed')
    require(all(c['scope'][key] is False for key in (
        'current_task_authority_proved', 'arbitrary_user_segment_or_FSGSBASE_qualified',
        'nmi_nested_irq_fault_smp_migration_qualified', 'nonzero_SET_GS_timer_runtime_qualified',
        'default158_qualified', 'runtime_qualified')), 'timer source-stage qualification changed')
    return c


def source_binding():
    c = load_policy()
    inherited = prefix.source_binding()
    component_binding = component.source_binding()
    for path, row in PRESERVED_SOURCES.items():
        raw = (ROOT / path).read_bytes()
        require(len(raw) == row['bytes'] and sha(raw) == row['sha256'] and
                component.git_blob(raw) == row['git_blob'], 'timer predecessor changed: ' + path)
    fragment = FRAGMENT.read_bytes()
    require(str(FRAGMENT.relative_to(ROOT)) == c['adapter_source'] and
            len(fragment) == c['adapter_source_bytes'] == 652 and
            sha(fragment) == c['adapter_source_sha256'] ==
                'b3c1d6902205091582bc4e82714e9acf2d311c1429ef525422a83d946cea96db',
            'timer adapter source changed')
    expected_helpers = {}
    for old_name, new_name in (('boot_policy_binding','boot_policy_binding'),
                               ('timer_binding','timer_start_binding')):
        raw = component._python_function(Path(original.__file__).read_bytes(), old_name)
        row = c['original_binding_helpers'][old_name]
        require(len(raw) == row['bytes'] and sha(raw) == row['sha256'],
                'original timer publication helper changed')
        if old_name == 'boot_policy_binding':
            old = b"symbols['native_disk_init_timer_irq']"
            require(raw.count(old) == 1, 'boot policy callback target is not unique')
            expected = raw.replace(old, b'symbols[ADAPTER]', 1)
        else:
            expected = raw.replace(b'def timer_binding(', b'def timer_start_binding(', 1)
            old = b"callback_export=native.EXPORTS['timer_irq']"
            require(expected.count(old) == 1, 'timer callback receipt target is not unique')
            expected = expected.replace(old, b'callback_export=ADAPTER', 1)
        observed = component._python_function(Path(__file__).read_bytes(), new_name)
        require(observed == expected, 'versioned publication helper changed another original obligation')
        expected_helpers[new_name] = dict(bytes=len(observed), sha256=sha(observed),
            original_bytes=row['bytes'], original_sha256=row['sha256'],
            exact_other_original_bytes_preserved=True)
    before = prefix.assembly_source()
    generation = c['source_generation']
    require(len(before) == generation['prefix_bytes'] == 25062 and
            sha(before) == generation['prefix_sha256'] ==
                '5aefec33b57046afe0e1384d01e1b40c215b33f48b95a101f9b69a5bbac3b1a9',
            'timer source prefix is not the exact original 102-object draft')
    require(before.count(ORIGINAL_REQUEST) == before.count(HALT_AND_RODATA) == 1,
            'timer source replacement is not unique')
    replaced = ORIGINAL_REQUEST.replace(b'native_disk_init_timer_irq', ADAPTER.encode())
    generated = before.replace(ORIGINAL_REQUEST, replaced, 1)
    generated = generated.replace(HALT_AND_RODATA,
        HALT_AND_RODATA.replace(RODATA, fragment + RODATA, 1), 1)
    require(len(generated) == generation['generated_bytes'] == 25721 and
            sha(generated) == generation['generated_sha256'] ==
                'd0c486d15a6b97917de78cfe9367e7cc193991b335208fd359300f0a24b2a7b3',
            'timer generated boot source changed outside the two explicit edits')
    return dict(kind=KIND, policy=identity(POLICY), fragment=identity(FRAGMENT),
        source_prefix=inherited, component_source=component_binding,
        generated_source_bytes=len(generated), generated_source_sha256=sha(generated),
        preserved_sources={path: identity(ROOT / path) for path in PRESERVED_SOURCES},
        versioned_original_helpers=expected_helpers, default_boot_source_unchanged=True,
        original_syscall_callback_source_unchanged=True, original_timer_source_unchanged=True,
        request_word8_and_exact_adapter_are_only_source_edits=True,
        original_binding_module_not_mutated=True, source_only=True,
        assembled=False, linked=False, provider_calls=0, guest_boots=0)


def assembly_source():
    source_binding()
    before = prefix.assembly_source()
    replaced = ORIGINAL_REQUEST.replace(b'native_disk_init_timer_irq', ADAPTER.encode())
    return before.replace(ORIGINAL_REQUEST, replaced, 1).replace(HALT_AND_RODATA,
        HALT_AND_RODATA.replace(RODATA, FRAGMENT.read_bytes() + RODATA, 1), 1)


def bind_symbols(images, symbols):
    required = set(LABELS) | {PROVIDER, 'native_disk_init_timer_irq', 'native_disk_init_irq_user',
        'halt_forever', 'system_context', 'system_context_end', 'user_context_request',
        'user_context', 'gs_descriptor', 'user_context_end', 'irq_stack', 'irq_top',
        'irq_state', 'syscall_stack', 'syscall_top', 'boot_stack', 'boot_top',
        'fault_stack', 'fault_top', 'process_state'}
    code = set(LABELS) | {PROVIDER, 'native_disk_init_timer_irq', 'native_disk_init_irq_user','halt_forever'}
    require(required <= set(symbols), 'timer callback symbols are incomplete')
    for image in images:
        require(required <= set(image['symbols']), 'timer callback ELF symbols are incomplete')
        require(all(image['symbols'][name]['value'] == symbols[name] for name in required),
                'timer callback symbols differ between actual ELF and physical report')
        require(all(image['symbols'][name]['section'] == image['sections']['.text']['index']
                    for name in code), 'timer code symbol left the bound text section')
        row = image['symbols'][ADAPTER]
        require(row['info'] == 18 and row['other'] == 0 and row['size'] == 21,
                'timer adapter is not its complete public function symbol')
    return {name:symbols[name] for name in sorted(required)}


def bind_adapter(images, symbols):
    load_policy()
    names = bind_symbols(images, symbols)
    start = symbols[ADAPTER]
    require(start == symbols['halt_forever'] + 4 and
            all(symbols[name] == start + offset for name, offset in zip(LABELS, OFFSETS, strict=True)),
            'timer adapter labels or fail-stop adjacency changed')
    require(symbols[PROVIDER] != start and symbols['native_disk_init_timer_irq'] != start,
            'timer adapter aliases a native object entry')
    body = (bytes.fromhex('48 83 ec 08 48 8d 15') +
        struct.pack('<i', symbols['system_context'] - (start + 11)) +
        b'\xe8' + struct.pack('<i', symbols[PROVIDER] - (start + 16)) +
        bytes.fromhex('48 83 c4 08 c3'))
    require(len(body) == 21, 'timer adapter byte length changed')
    for image in images:
        require(image_binding.section_bytes(image, symbols['halt_forever'], 4) == bytes.fromhex('fa f4 eb fc'),
                'timer adapter displaced the original fatal halt loop')
        require(image_binding.section_bytes(image, start, len(body)) == body,
                'timer adapter machine bytes differ from its exact original-argument transport')
        loads = [row for row in image['segments'] if row['type'] == 1 and
                 row['physical'] <= start < start + 21 <= row['physical'] + row['memory_bytes']]
        require(len(loads) == 1 and loads[0]['flags'] == 5,
                'timer adapter is not in the unique original RX load')
    return dict(kind=KIND, symbol=ADAPTER, address=start, bytes=21, bytes_hex=body.hex(),
        sha256=sha(body), label_binding=names, provider=PROVIDER,
        context_argument=symbols['system_context'], argument_register='rdx',
        original_frame_state_registers_unchanged=['rdi','rsi'],
        call=dict(address=start+11, return_site=start+16, target=symbols[PROVIDER], target_name=PROVIDER),
        incoming_return_bytes=8, alignment_bytes=8, native_return_bytes=8,
        callee_bound_must_be_added_to_adapter_debt=16, full_provider_status_returned=True,
        argument_memory_or_user_status_used_as_authority=False,
        no_callback_state_write=True, callback_publication_required=True,
        actual_privileged_call_execution=False)


def boot_policy_binding(linked,boot,symbols):
    """Bind actual descriptor activation and the one-call ELF page boundary."""
    descriptors=descriptor_start_activation_binding(linked,boot,symbols)

    def rip(code,base,opcode,target,offset=0):
        assert len(opcode)==3
        code.extend(opcode+struct.pack('<i',symbols[target]+offset-(base+len(code)+7)))
    page_coordinator=pages_start_binding(linked,boot,symbols)
    pages_site=symbols['elf_pages_arguments_site']
    pages_args=bytes.fromhex(page_coordinator['argument_bytes_hex'])
    pages_return=symbols['pages_call_return']
    pages_guard=bytes.fromhex(page_coordinator['status_guard_bytes_hex'])

    context_request=struct.pack('<10Q',2,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['syscall_callback'],symbols['syscall_stack'],symbols['syscall_top'],symbols['user_context'],0,
        symbols[ADAPTER],symbols['irq_state'])
    coordinator=context_start_binding(linked,boot,symbols)
    context_site=symbols['user_context_arguments_site']
    context_args=bytes.fromhex(coordinator['argument_bytes_hex'])
    context_return=symbols['user_context_call_return']
    context_guard=bytes.fromhex(coordinator['status_guard_bytes_hex'])
    gs_site=symbols['gs_arguments_site'];gs_args=bytearray()
    assert context_return+len(context_guard)==symbols['user_context_guard_return']==gs_site
    for opcode,target in ((b'\x48\x8d\x3d','gs_descriptor'),(b'\x48\x8d\x35','syscall_callback'),(b'\x48\x8d\x15','syscall_top')):
        rip(gs_args,gs_site,opcode,target)
    assert gs_site+len(gs_args)==symbols['gs_call_site']

    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
        assert text['address']<=symbols['syscall_callback']<text['address']+text['size']
        for section_name,address,wanted in (
                ('.text',pages_site,bytes(pages_args)),('.text',pages_return,bytes(pages_guard)),
                ('.rodata',symbols['user_context_request'],context_request),
                ('.text',context_site,bytes(context_args)),
                ('.text',context_return,context_guard),('.text',gs_site,bytes(gs_args))):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(descriptors=descriptors,
        elf_pages=dict(argument_bytes_hex=pages_args.hex(),status_guard_bytes_hex=pages_guard.hex(),
            coordinator_export=page_coordinator['native_export'],phase_count_status_and_summaries_owned_by_hia=True,
            contiguous_page_root_bytes=20480,work_root_bytes=488,envelope_size_from_actual_file=True,
            supervisor_loader_alias=0x610000,independent_physical_page_backings=True,
            loader_alias_ready_before_native_fill=True,loader_alias_user_accessible=False,
            one_coordinator_call_site=True,assembly_plan_fill_loops=False),
        user_context=dict(request_sha256=sha(context_request),request_words=list(struct.unpack('<10Q',context_request)),
            argument_bytes_hex=context_args.hex(),status_guard_bytes_hex=context_guard.hex(),
            coordinator_export=coordinator['native_export'],invocation_count_and_status_owned_by_hia=True,
            startup_root_bytes=88,context_root_bytes=192,callback_bound_to_executable_label=True,
            startup_uses_original_adjacent_native_outputs=True,gs_arguments_reloaded_bytes_hex=gs_args.hex(),
            initial_gs_and_frame_publication_in_assembly=False))


def timer_start_binding(linked,boot,symbols):
    """Bind the qualified IRQ target, callback, startup arguments and guard."""
    prior=symbols['setup_call_return']
    setup_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    site=symbols['timer_start_count_site']
    assert prior+len(setup_guard)==site
    count=b'\x48\xff\x05'+struct.pack('<i',symbols['timer_start_state']-(site+7))
    args_site=symbols['timer_start_arguments_site'];assert site+len(count)==args_site
    arguments=bytearray()
    for opcode,target in ((b'\x48\x8d\x3d','irq_state'),(b'\x48\x8d\x35','gs_descriptor'),(b'\x48\x8d\x15','irq_top')):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(args_site+len(arguments)+7)))
    assert args_site+len(arguments)==symbols['timer_start_call_site']
    returned=symbols['timer_start_call_return']
    guard=(b'\x48\x89\x05'+struct.pack('<i',symbols['timer_start_state']+8-(returned+7))+
           b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+16)))
    assert returned+len(guard)==symbols['timer_start_guard_return']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for name in ('native_disk_init_irq_user','native_disk_init_timer_irq'):
            assert section['address']<=symbols[name]<section['address']+section['size']
        for address,wanted in ((prior,setup_guard),(site,count),(args_site,bytes(arguments)),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(start_export=native.EXPORTS['timer_start'],irq_export=native.EXPORTS['irq_entry'],
                callback_export=ADAPTER,state_bytes=256,descriptor_bytes=32,
                irq_stack_bytes=262144,raw_frame=symbols['irq_top']-160,
                count_bytes_hex=count.hex(),argument_bytes_hex=arguments.hex(),
                status_guard_bytes_hex=guard.hex(),setup_guard_bytes_hex=setup_guard.hex(),
                separate_irq_and_syscall_stacks=True,irq0_direct_native_idt_target=True,
                same_frame_return=True,continuous_rearm=True,scheduler_qualified=False)


def bind_timer_text(timer_build, images):
    component.verify(timer_build)
    provider = timer_build['provider']
    raw = Path(provider['path']).read_bytes()
    require(sha(raw) == provider['object_sha256'], 'timer object changed before image binding')
    original = component.elf(raw)
    text, symbol = original['sections']['.text']['data'], original['symbols'][PROVIDER]
    require(set(name for name, row in original['symbols'].items() if row['info'] >> 4 == 1) == {PROVIDER},
            'new timer raw object has another public entry')
    require(not any(row['size'] for row in original['sections'].values() if row['type'] in (4,9)),
            'new timer raw object gained a relocation')
    require(not any(name.startswith('.hia.') for name in original['sections']),
            'raw timer object was given fabricated typed metadata')
    rows = []
    for image in images:
        entry = image['symbols'][PROVIDER]
        require((entry['info'], entry['other'], entry['section'], entry['size']) ==
                (symbol['info'], symbol['other'], image['sections']['.text']['index'], symbol['size']),
                'new timer export attributes changed at link')
        base = entry['value'] - symbol['value']
        require(image_binding.section_bytes(image, base, len(text)) == text,
                'new timer whole original native text changed in the image')
        rows.append(dict(path=str(Path(provider['path']).resolve()), object_sha256=sha(raw),
            text_base=base, text_bytes=len(text), original_text_sha256=sha(text),
            loaded_text_sha256=sha(text), exports={PROVIDER:entry['value']}, relocations=[],
            raw_kernel_object=True, typed_metadata_fabricated=False,
            whole_original_text_preserved=True, original_whole_object_retained=True))
    require(len(rows) == 2 and rows[0] == rows[1], 'timer text differs between ELF64 and ELF32')
    require(identity(provider['native']['path']) == provider['native'],
            'original timer compiler object changed during image readback')
    require(sha(Path(provider['path']).read_bytes()) == provider['object_sha256'],
            'renamed timer object changed during image readback')
    return rows[0]


def compose_native_binding(prefix_build, timer_build, linked, image):
    """Preserve all 102 raw objects, then bind the one new raw provider.

    The predecessor result is explicitly retained as a 102-object prefix
    receipt over the same image bytes. Only this new result counts 103.
    No predecessor global or report is mutated.
    """
    source_binding()
    prefix_native.verify_build(prefix_build)
    component.verify(timer_build)
    previous = prefix_native.linked_binding(prefix_build, linked, image)
    require(previous['total_native_object_count'] == 102, 'timer integration lost its exact prefix')
    parsed = [elf(Path(path).read_bytes()) for path in (linked, image)]
    row = bind_timer_text(timer_build, parsed)
    require(row['path'] not in prefix_build['object_paths'], 'timer appended the same native object twice')
    result_images = []
    for final, retained in zip(parsed, previous['images'], strict=True):
        require(final['bits'] == retained['bits'], 'timer composed image class changed')
        all_rows = [*retained['native'], row]
        require(len(all_rows) == 103, 'timer native object inventory is not 102 + 1')
        names = [name for item in all_rows for name in item['exports']]
        require(len(names) == len(set(names)), 'timer native export is duplicated')
        spans = sorted((item['text_base'], item['text_base'] + item['text_bytes']) for item in all_rows)
        require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
                'timer native text overlaps a retained original object')
        require(final['symbols']['tls_irq_adapter_end']['value'] <= spans[0][0],
                'timer adapter overlaps native object text')
        result_images.append(dict(retained, native=all_rows))
    return dict(previous, images=result_images, base_native_object_count=102,
        new_native_object_count=1, total_native_object_count=103,
        tls_dispatch_prefix_native_binding=previous,
        tls_timer_existing_objects_unchanged=102, tls_timer_added_native_row=row,
        tls_timer_raw_kernel_provider=True, tls_timer_has_no_imports=True,
        tls_timer_has_no_fabricated_typed_metadata=True,
        original_zero_user_gs_timer_object_retained=True,
        tls_timer_runtime_qualified=False, tls_timer_guest_boots=0,
        tls_timer_default158_qualified=False)


def prefix_executable(executable, prefix_build, timer_build):
    """An explicit prefix observation for the unchanged 102-object checker.

    The files are the actual 103-object images; only the named native inventory
    is the independently bound prefix. This must not be reported as complete
    103-object admission. The new coordinator binds all 103 and separately
    proves the additional IRQ-only object and adapter.
    """
    expected = compose_native_binding(prefix_build, timer_build,
        executable['linked']['path'], executable['image']['path'])
    require(executable['executable_binding'] == expected, 'timer executable lost complete 103-object binding')
    observed = dict(executable)
    observed['executable_binding'] = expected['tls_dispatch_prefix_native_binding']
    require(observed['linked'] == executable['linked'] and observed['image'] == executable['image'],
            'prefix observation changed actual image identities')
    return observed


def physical_views(images, physical, capture, callback):
    """Keep the callback roots and add the separately captured IRQ frame."""
    inherited = prefix.physical_views(images, physical, capture, callback)
    s = physical['symbols']
    bind_symbols(images, s)
    require(s['system_context'] == 0x401000 and
            s['system_context_end'] == s['system_context'] + 122880 and
            s['process_state'] == s['system_context'] + 79280,
            'timer lost the fixed original system/process context')
    owner = s['system_context'] + 119200
    require(inherited['owner']['address'] == owner and inherited['owner']['bytes'] == 1024,
            'timer and syscall do not observe the same protected TLS owner')
    roots = {row['name']:row for row in physical['resident_roots']}
    require(len(roots) == len(physical['resident_roots']), 'timer resident roots are duplicated')
    require(roots['irq_state'] == dict(name='irq_state', start=s['irq_state'],
        end=s['irq_state']+256, bytes=256, kind='mutable'), 'timer state parent changed')
    require(roots['irq_stack'] == dict(name='irq_stack', start=s['irq_stack'],
        end=s['irq_top'], bytes=262144, kind='stack'), 'timer IRQ stack parent changed')
    require(s['gs_descriptor'] == s['user_context'] == s['irq_top'] and
            s['user_context_end'] == s['user_context'] + 192,
            'timer descriptor differs from the original context parent')
    spans = [(s['system_context'],s['system_context_end']),
             (s['irq_state'],s['irq_state']+256),
             (s['user_context'],s['user_context_end'])]
    ordered = sorted(spans)
    require(all(left[1] <= right[0] for left, right in zip(ordered,ordered[1:])),
            'timer read/write parents overlap')
    irq_raw = s['irq_top'] - 160
    require(s['irq_stack'] <= irq_raw and irq_raw % 16 == 0 and
            s['irq_state'] % 16 == s['gs_descriptor'] % 16 == 0,
            'timer frame/state/descriptor alignment changed')
    for name, extent in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        lo, hi = s[name+'_stack'],s[name+'_top']
        require(hi-lo == extent and lo % 16 == hi % 16 == 0, 'original stack extent changed')
        for first,last in spans:
            require(last <= lo or hi <= first, 'timer protected root overlaps an active stack')
        if name != 'irq':
            require(s['irq_top'] <= lo or hi <= irq_raw, 'IRQ raw frame aliases another stack')
    for image in images:
        for lo,hi in spans:
            owners = [row for row in image['segments'] if row['type'] == 1 and
                row['physical'] <= lo < hi <= row['physical'] + row['memory_bytes']]
            require(len(owners) == 1 and owners[0]['flags'] == 6,
                    'timer root lacks its unique RW/NX physical load')
        require(image_binding.section_bytes(image,s['gs_descriptor'],192,section='.data') == bytes(192),
                'original context is not initially empty before HIA publication')
        require(image_binding.section_bytes(image,s['irq_state'],256,section='.data') == bytes(256),
                'original timer state is not initially empty')
        require(image_binding.section_bytes(image,owner,1024,section='.data') == bytes(1024),
                'timer owner lacks the same initial zero provenance as the syscall')
    return dict(schema='heptakernel.disk-init-tls-timer-roots.v1',
        inherited_syscall_roots=inherited, context=dict(address=s['system_context'],bytes=122880),
        owner=dict(address=owner,bytes=1024,context_offset=119200),
        process=dict(address=s['process_state'],bytes=32,context_offset=79280),
        state=dict(address=s['irq_state'],bytes=256),
        descriptor=dict(address=s['gs_descriptor'],bytes=32,parent_bytes=192),
        irq_frame=dict(address=irq_raw,bytes=160,parent_stack_bytes=262144),
        roots_exclude_all_other_live_stacks=True, original_parent_roots_retained=True,
        owner_initial_zero_is_not_registration=True, physical_intervals_do_not_create_task_authority=True,
        actual_mapping_and_live_descriptor_require_guest=True, runtime_qualified=False)


def bind_publication(executable, physical, prefix_build, timer_build):
    """Bind the sole request edit, old publisher and every original guard."""
    source_receipt = source_binding()
    require(original.physical_binding(executable['linked']['path']) == physical,
            'timer physical report is not derived from the actual original roots')
    composed = compose_native_binding(prefix_build,timer_build,
        executable['linked']['path'],executable['image']['path'])
    require(executable['executable_binding'] == composed, 'timer complete image binding differs')
    s = physical['symbols']
    images, raw_images, rows = image_binding.bind_images(executable,s)
    require(len(rows) == 103, 'timer publication needs all 103 native objects')
    bound = prefix.legacy.bind_original_objects(images,rows,s)
    require([row['object']['path'] for row in bound] ==
            [*map(lambda path:str(Path(path).resolve()),prefix_build['object_paths']),
             str(Path(timer_build['provider']['path']).resolve())],
            'timer publication object order changed')
    expected_hashes = [*prefix_build['object_sha256'],timer_build['provider']['object_sha256']]
    require([row['object']['sha256'] for row in bound] == expected_hashes,
            'timer publication raw objects differ from their compiled reports')
    adapter = bind_adapter(images,s)
    policy_binding = boot_policy_binding(executable['linked']['path'],executable['image']['path'],s)
    timer_binding = timer_start_binding(executable['linked']['path'],executable['image']['path'],s)
    require(policy_binding['user_context']['request_words'][8] == s[ADAPTER] and
            timer_binding['callback_export'] == ADAPTER, 'timer publication still selects a different callback')
    setup = prefix.legacy.bind_setup(images,s)
    require(setup['fmask'] == 292608 and setup['if_and_df_cleared_by_original_setup'],
            'timer settled-boundary premise lacks the original FMASK setup transport')
    roles = {}
    for export in ('native_disk_init_context_start','native_disk_init_user_context',
                   'native_vfs_syscall_gs','native_syscall_setup',
                   'native_disk_init_timer_start','native_disk_init_irq_user',
                   'native_disk_init_timer_irq',PROVIDER):
        matches = [row for row in bound if export in row['exports']]
        require(len(matches) == 1, 'timer publication original provider is not unique: '+export)
        roles[export] = matches[0]
    require(roles[PROVIDER]['object']['path'] == str(Path(timer_build['provider']['path']).resolve()),
            'timer callback target is not the exact new compiled object')
    require(roles['native_disk_init_timer_irq']['object']['path'] in prefix_build['object_paths'],
            'timer callback adaptation removed the original zero-GS timer object')
    require(setup['kernel_gs_base'] == s['gs_descriptor'] and
            setup['callback'] == s['syscall_callback'], 'timer changed original syscall GS setup')
    for name,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[name]['path']).read_bytes() == raw, 'timer image changed during publication proof')
    return dict(kind=KIND, source_binding=source_receipt,
        adapter=adapter, original_boot_policy_with_one_callback_word=policy_binding,
        original_timer_start_transport=timer_binding, original_gs_msr_setup=setup,
        complete_native_objects=103, preserved_native_objects=102,
        all_original_publication_operands_and_success_guards_retained=True,
        original_provider_bindings=roles, readonly_request_word=8,
        request_callback=s[ADAPTER], descriptor_callback_offset=16,
        original_context_provider_copies_request_word8_to_descriptor_word2=True,
        live_descriptor_bytes_observed=False, assembly_mutates_live_descriptor=False,
        active_gs_requires_original_successful_hardware_setup=True,
        no_intermediate_owner_visibility_requires_complete_IF_closed_graph=True,
        old_timer_object_unchanged=True, runtime_qualified=False,
        provider_calls=0, guest_boots=0)
