#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and inspect the versioned TLS-aware timer without invoking it.

The released kernel-tlb compiler produces one raw kernel object. No typed
metadata is invented, no ordinary prelink gate is substituted, and the shared
ELF below is only a byte/stack observation target. The original timer remains
a separate unchanged runtime object. The 103-object callback/publication and
interrupt-exclusion proofs are still required before any runtime claim.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS timer qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as compiler_support
import check_disk_init_boot_stack as stack
from hia_link_scalar_support import elf
from hia_object_snapshot import ALL_SEALS, sealed_objects, verify_originals

SOURCE = ROOT / 'src/disk_init_tls_timer_irq.hepta'
ABI = ROOT / 'compatibility/disk-init-tls-timer-abi.json'
DOC = ROOT / 'docs/native-disk-init-tls-timer.md'
CI_WORKFLOW = ROOT / '.github/workflows/native-hia-tls-timer-compile.yml'
CI_RECORDER = ROOT / 'tools/record_disk_init_tls_timer_ci.py'
CI_DOC = ROOT / 'docs/native-disk-init-tls-timer-compile-ci.md'
ORIGINAL = ROOT / 'src/disk_init_timer_irq.hepta'
RENAME_OBSERVER = ROOT / 'tests/test_hia_bootcall.py'
EXPORT = 'native_disk_init_tls_timer_irq'
SCHEMA = 'heptakernel.disk-init-tls-timer-native.v1'
SOURCE_SHA256 = '848a2a438123e4eae299b540340a2642065bb9940cff1dca6cf612812132db1c'
ORIGINAL_SHA256 = 'c181ff79580abcff5906376c08d1d7659aa9bfd4f25c53b36799a4bddd585b3b'
STACK_SHA256 = 'bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37'
RENAME_OBSERVER_SHA256 = 'eab4e4f39126f6b6031931c82d40bcb3c627188d409bccea86909fed67ce9490'
RENAME_HELPER_SHA256 = 'e3399ef35521827437a9c30d339c87a56e5e2bb2d900b1c16eb5d48ab8a1c918'
SCOPE = dict(provider_calls=0, host_privileged_executions=0, guest_boots=0,
    image_loaded_on_host=False, ordinary_prelink_gate=False, typed_metadata_fabricated=False,
    original_timer_replaced=False, callback_publication_bound=False,
    whole_image_stack_qualified=False, whole_callback_interrupt_exclusion_qualified=False,
    nonzero_SET_GS_timer_runtime_qualified=False, default158_qualified=False,
    runtime_qualified=False, full_linux_acceptance='HOLD')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def _functions(raw):
    """Extract complete source functions; this is not a compiler admission."""
    text = raw.decode('ascii')
    rows = list(re.finditer(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\(', text, re.M))
    result = {}
    for index, match in enumerate(rows):
        limit = rows[index + 1].start() if index + 1 < len(rows) else len(text)
        tail = re.search(r'^end\n', text[match.start():limit], re.M)
        assert tail is not None and match[1] not in result
        end = match.start() + tail.end()
        assert not text[end:limit].strip()
        result[match[1]] = text[match.start():end].encode('ascii')
    return result


def _blocks(raw):
    text = raw.decode('ascii')
    rows = list(re.finditer(r'^block ([A-Za-z_][A-Za-z_0-9]*)\(', text, re.M))
    result = {}
    for index, match in enumerate(rows):
        end = rows[index + 1].start() if index + 1 < len(rows) else text.rindex('\nend') + 1
        assert match[1] not in result
        result[match[1]] = text[match.start():end].encode('ascii')
    return result


def _python_function(raw, name):
    text = raw.decode('ascii')
    starts = list(re.finditer(r'^def ' + re.escape(name) + r'\(', text, re.M))
    assert len(starts) == 1
    start = starts[0].start()
    end = text.find('\ndef ', start + 1)
    assert end >= 0
    return text[start:end].encode('ascii')


def source_paths():
    """Read the deterministic local Python closure and every non-Python input."""
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                relative = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / relative, ROOT / 'tools' / relative, ROOT / 'tests' / relative):
                    if candidate.is_file():
                        pending.append(candidate)
    c = json.loads(ABI.read_bytes())
    seen.update((SOURCE, ABI, DOC, ORIGINAL, RENAME_OBSERVER, compiler_support.LOCK,
                 CI_WORKFLOW, CI_RECORDER, CI_DOC))
    seen.update(stack.source_paths())
    seen.add(ROOT / c['owner_source']['path'])
    for key in ('original_syscall_setup_source', 'original_capture_source', 'original_irq_overlay_source'):
        seen.add(ROOT / c['interrupt_visibility'][key])
    return sorted(seen)


def source_binding():
    raw, original, c = SOURCE.read_bytes(), ORIGINAL.read_bytes(), json.loads(ABI.read_bytes())
    assert sha(raw) == c['source_sha256'] == SOURCE_SHA256 and len(raw) == c['source_bytes'] == 21523
    assert sha(original) == c['preserved_original']['sha256'] == ORIGINAL_SHA256
    assert git_blob(original) == c['preserved_original']['git_blob']
    assert len(original) == c['preserved_original']['bytes'] == 12871
    assert c['schema'] == 'heptakernel.disk-init-tls-timer-abi.v1'
    assert c['status'] == 'STATIC_SOURCE_DRAFT' and c['source'] == str(SOURCE.relative_to(ROOT))
    entry = c['entry']
    assert entry['source_export'] == 'f0' and entry['linked_export'] == EXPORT
    assert entry['compiler_profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert entry['parameters'] == ['frame:u64', 'state:u64', 'context:u64']
    assert entry['result'] == 'u64' and entry['effect_mask'] == 30
    assert entry['effects'] == ['privilege', 'read', 'write', 'trap']
    assert entry['sysv_register_words'] == 3 and entry['registers'] == ['rdi', 'rsi', 'rdx']
    assert entry['public_symbol_rename_only'] and entry['imports'] == 0
    assert not entry['typed_metadata_fabricated'] and not entry['new_compiler_or_opcode']
    assert c['preserved_original']['linked_export'] == 'native_disk_init_timer_irq'
    assert c['preserved_original']['unchanged_complete_original_object_required']
    owner = ROOT / c['owner_source']['path']
    assert len(owner.read_bytes()) == c['owner_source']['bytes'] == 61891
    assert sha(owner.read_bytes()) == c['owner_source']['sha256']
    assert git_blob(owner.read_bytes()) == c['owner_source']['git_blob']
    functions, old_functions = _functions(raw), _functions(original)
    assert list(functions) == ['f0', 'tls_timer_service', 'load64', 'store64', 'geometry',
        'descriptor_valid', 'capture_raw', 'tls_timer_context_geometry', 'tls_timer_owner_valid',
        'tls_timer_owner_live', 'tls_timer_zero_words']
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n')
    assert len(re.findall(rb'^block ', raw, re.M)) == c['static_source_inventory']['blocks'] == 39
    assert raw.count(b'= call(') == c['static_source_inventory']['declared_local_calls'] == 44
    assert not re.search(rb'^import ', raw, re.M)
    helpers = []
    for row in c['preserved_helpers']:
        name = row['name']
        assert functions[name] == old_functions[name]
        assert len(functions[name]) == row['bytes'] and sha(functions[name]) == row['sha256']
        helpers.append(dict(name=name, bytes=row['bytes'], sha256=row['sha256']))
    assert [r['name'] for r in helpers] == ['load64', 'store64', 'geometry', 'descriptor_valid', 'capture_raw']
    blocks, old_blocks = _blocks(functions['tls_timer_service']), _blocks(old_functions['f0'])
    assert list(blocks) == [r['name'] for r in c['preserved_service_blocks']]
    preserved = []
    for row in c['preserved_service_blocks']:
        name = row['name']
        assert blocks[name] == old_blocks[name]
        assert len(blocks[name]) == row['bytes'] and sha(blocks[name]) == row['sha256']
        preserved.append(dict(name=name, bytes=row['bytes'], sha256=row['sha256']))
    assert len(preserved) == 9
    flags = c['interrupt_visibility']
    for stem in ('original_syscall_setup', 'original_capture', 'original_irq_overlay'):
        path = ROOT / flags[stem + '_source']
        assert git_blob(path.read_bytes()) == flags[stem + '_git_blob']
        if stem + '_sha256' in flags:
            assert sha(path.read_bytes()) == flags[stem + '_sha256']
    assert flags['original_syscall_setup_effective_fmask'] == 292608
    assert flags['required_cleared_flags'] == 1536 and 292608 & 1536 == 1536
    assert flags['whole_reachable_callback_must_not_enable_IF']
    assert flags['if_kernel_interrupts_are_enabled_this_contract_is_not_qualified']
    assert c['roots']['context']['address'] == 0x401000
    assert c['roots']['context']['bytes'] == 122880
    assert c['roots']['context']['owner_offset'] == 119200 and c['roots']['context']['owner_bytes'] == 1024
    assert c['owner_admission']['owner_process_or_context_writes'] == 0
    assert c['owner_admission']['cold']['required_inactive_user_gs_base'] == 0
    assert c['owner_admission']['live']['actual_inactive_user_gs_bits'] == 64
    assert not c['owner_admission']['live']['pending_failed_dead_or_delegated_accepted']
    assert c['stack']['unchanged_irq_extent'] == 262144
    assert c['stack']['hardware_and_capture_bytes'] == 160
    assert c['stack']['normal_call_peak'] == '184 + actual complete new provider C'
    assert c['stack']['minimum_capacity_multiple'] == 3 and c['stack']['additional_reserve_bytes'] == 4096
    assert all(c['qualification'][name] == 0 for name in
        ('native_compiles', 'provider_calls', 'host_privileged_executions', 'guest_boots'))
    assert c['qualification']['source_stage_only'] and not c['qualification']['runtime_qualified']
    assert c['qualification']['full_linux_acceptance'] == 'HOLD'
    assert sha(Path(stack.__file__).read_bytes()) == STACK_SHA256
    observer = RENAME_OBSERVER.read_bytes()
    assert sha(observer) == RENAME_OBSERVER_SHA256
    original_helper = _python_function(observer, 'terminal_symbol_adaptation')
    assert sha(original_helper) == RENAME_HELPER_SHA256
    expected = original_helper.replace(b'def terminal_symbol_adaptation(', b'def rename_binding(', 1)
    expected = expected.replace(b'assert export in TERMINALS', b'assert export == EXPORT', 1)
    expected = expected.replace(b'contract.elf(original_raw), contract.elf(renamed_raw)',
                                b'elf(original_raw), elf(renamed_raw)', 1)
    assert _python_function(Path(__file__).read_bytes(), 'rename_binding') == expected
    return dict(source=identity(SOURCE), contract=identity(ABI), preserved_original=identity(ORIGINAL),
        owner_source=identity(owner), preserved_helpers=helpers, preserved_service_blocks=preserved,
        kernel_lock=identity(compiler_support.LOCK), canonical_stack_checker=identity(stack.__file__),
        stack_policy=identity(stack.POLICY), rename_observer=identity(RENAME_OBSERVER),
        original_rename_helper_sha256=RENAME_HELPER_SHA256,
        rename_observer_adaptations=['function name', 'fixed new export equality', 'same local ELF parser'],
        original_helpers_and_service_blocks_unchanged=True, source_stage_not_native_execution=True)


def rename_binding(original_raw, renamed_raw, export):
    """Bind objcopy's sole public-name adaptation, including non-code metadata.

    The native kernel producer can emit an empty .rela.text table. GNU objcopy
    may omit that exact nonallocated empty relocation section. No populated,
    executable or allocated section may be removed, added or changed.
    """
    assert export == EXPORT
    original, altered = elf(original_raw), elf(renamed_raw)
    before, after = original['sections'], altered['sections']
    expected = {'', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text'}
    assert set(before) == expected
    assert original_raw[:16] == renamed_raw[:16]
    for raw in (original_raw, renamed_raw):
        assert raw[:7] == b'\x7fELF\x02\x01\x01'
        assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
        assert struct.unpack_from('<Q', raw, 24)[0] == 0
        assert struct.unpack_from('<I', raw, 48)[0] == 0
        assert struct.unpack_from('<H', raw, 56)[0] == 0
    for raw, parsed in ((original_raw, original), (renamed_raw, altered)):
        assert struct.unpack_from('<H', raw, 52)[0] == 64
        assert struct.unpack_from('<H', raw, 60)[0] == len(parsed['sections'])
        assert all(len(row['data']) == row['size'] for row in parsed['sections'].values())
        assert not any(row['size'] and row['flags'] & 2 and name != '.text'
                       for name, row in parsed['sections'].items())
    removed, added = set(before) - set(after), set(after) - set(before)
    diagnostic = dict(removed=sorted(removed), added=sorted(added),
        before={name: {key: row[key] for key in ('index','type','flags','size','link','info','alignment','stride')}
                for name, row in before.items()},
        after={name: {key: row[key] for key in ('index','type','flags','size','link','info','alignment','stride')}
               for name, row in after.items()})
    assert not added and removed <= {'.rela.text'}, diagnostic
    for name in removed:
        row = before[name]
        assert (row['type'], row['flags'], row['address'], row['size'], row['alignment'], row['stride']) == (
            4, 0, 0, 0, 8, 24), diagnostic
        assert row['data'] == b'' and row['link'] == before['.symtab']['index']
        assert row['info'] == before['.text']['index']
    for parsed in (original, altered):
        assert all(row['size'] == 0 and row['data'] == b''
                   for row in parsed['sections'].values() if row['type'] in (4, 9))
    def section_name(parsed, index):
        rows = [name for name, row in parsed['sections'].items() if row['index'] == index]
        assert len(rows) == 1
        return rows[0]
    def header(parsed, row):
        return dict(type=row['type'], flags=row['flags'], address=row['address'],
            alignment=row['alignment'], stride=row['stride'],
            link=section_name(parsed, row['link']) if row['link'] else '',
            info=section_name(parsed, row['info']) if row['type'] in (4, 9) else row['info'])
    mutable_tables = {'.symtab', '.strtab', '.shstrtab'}
    section_rows = {}
    for name in sorted(set(before) & set(after)):
        left, right = before[name], after[name]
        assert header(original, left) == header(altered, right), (name, diagnostic)
        if name not in mutable_tables:
            assert left['size'] == right['size'] and left['data'] == right['data'], name
        elif name == '.symtab':
            assert left['type'] == right['type'] == 2 and left['size'] == right['size']
        else:
            assert left['type'] == right['type'] == 3 and not left['flags'] and not right['flags']
        section_rows[name] = dict(**header(original, left), original_bytes=left['size'],
            renamed_bytes=right['size'], original_payload_sha256=sha(left['data']),
            renamed_payload_sha256=sha(right['data']), payload_unchanged=left['data'] == right['data'])
    allocated = {
        name: {key: row[key] for key in ('type', 'flags', 'address', 'size', 'alignment', 'stride', 'data')}
        for name, row in before.items() if row['flags'] & 6}
    assert allocated == {
        name: {key: row[key] for key in ('type', 'flags', 'address', 'size', 'alignment', 'stride', 'data')}
        for name, row in after.items() if row['flags'] & 6}
    text = before['.text']['data']
    assert text and before['.text']['type'] == after['.text']['type'] == 1
    assert before['.text']['flags'] == after['.text']['flags'] == 6
    for parsed in (original, altered):
        for table, expected_names in (
                ('.strtab', {row['name'] for row in parsed['records'] if row['name']}),
                ('.shstrtab', {name for name in parsed['sections'] if name})):
            data = parsed['sections'][table]['data']
            assert data[:1] == data[-1:] == b'\0'
            names = data[1:-1].split(b'\0') if len(data) > 1 else []
            assert all(names) and len(names) == len(set(names))
            assert {name.decode() for name in names} == expected_names
        assert parsed['sections']['.symtab']['stride'] == 24
        assert parsed['sections']['.symtab']['size'] == 24 * len(parsed['records'])
    def canonical_symbols(parsed, rename):
        rows = []
        for row in parsed['records']:
            name = export if rename and row['name'] == 'f0' else row['name']
            section = section_name(parsed, row['section']) if row['section'] < len(parsed['sections']) else str(row['section'])
            rows.append((name, row['info'], row['other'], section, row['value'], row['size']))
        return rows
    assert canonical_symbols(original, True) == canonical_symbols(altered, False), diagnostic
    for parsed, name in ((original, 'f0'), (altered, export)):
        assert {n for n, row in parsed['symbols'].items() if row['info'] >> 4 == 1} == {name}
        entry = parsed['symbols'][name]
        assert sum(row['name'] == name for row in parsed['records']) == 1
        assert entry['info'] == 18 and entry['other'] == 0
        assert entry['section'] == parsed['sections']['.text']['index']
        assert 0 <= entry['value'] < len(text) and entry['value'] + entry['size'] <= len(text)
        assert all(row['section'] for row in parsed['symbols'].values() if row['info'] >> 4 in (1, 2))
    return dict(export=export, raw_object_sha256=sha(original_raw),
        object_sha256=sha(renamed_raw), text_bytes=len(text), text_sha256=sha(text),
        entry_offset=original['symbols']['f0']['value'], relocations=0,
        removed_empty_nonallocated_sections=sorted(removed), added_sections=[],
        all_allocated_and_executable_sections_preserved=True,
        complete_symbol_semantics_preserved_except_public_name=True,
        non_symbol_and_string_section_payloads_preserved=True, section_bindings=section_rows,
        public_symbol_rename_only=True, whole_original_text_preserved=True)


def _run(output, label, argv, commands, *, source=None, empty_path=False, pass_fds=()):
    output = Path(output).resolve()
    argv = [str(value) for value in argv]
    assert label not in {row['label'] for row in commands}
    environment = {'PATH': ''} if empty_path else None
    run = subprocess.run(argv, input=source, capture_output=True, env=environment,
                         pass_fds=tuple(pass_fds), timeout=120, cwd=str(ROOT))
    stdout, stderr = output / (label + '.stdout'), output / (label + '.stderr')
    stdout.write_bytes(run.stdout)
    stderr.write_bytes(run.stderr)
    command = dict(label=label, argv=argv, cwd=str(ROOT), environment=environment,
        stdin_bytes=0 if source is None else len(source),
        stdin_sha256=None if source is None else sha(source),
        inherited_sealed_descriptors=len(pass_fds), returncode=run.returncode,
        stdout=identity(stdout), stderr=identity(stderr))
    path = output / (label + '.command.json')
    write_json(path, command)
    commands.append(dict(label=label, record=identity(path), command=command))
    assert run.returncode == 0 and run.stderr == b'', (label, run.returncode, run.stderr)
    return run.stdout


def compile_provider(output, compiler, tools, commands):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler = Path(compiler).resolve()
    before = identity(compiler)
    raw_source = SOURCE.read_bytes()
    assert sha(raw_source) == SOURCE_SHA256
    retained = output / SOURCE.name
    retained.write_bytes(raw_source)
    copies = [_run(output, 'compile-' + str(index), [compiler], commands,
                   source=raw_source, empty_path=True) for index in range(2)]
    assert copies[0] == copies[1] and copies[0].startswith(b'\x7fELF')
    assert identity(compiler) == before
    raw_path, named_path = output / 'native.o', output / 'named.o'
    raw_path.write_bytes(copies[0])
    assert not _run(output, 'undefined-object', [tools['nm'], '-u', raw_path], commands)
    assert not _run(output, 'rename', [tools['objcopy'], '--redefine-sym', 'f0=' + EXPORT,
                                     raw_path, named_path], commands)
    binding = rename_binding(copies[0], named_path.read_bytes(), EXPORT)
    assert raw_path.read_bytes() == copies[0] and retained.read_bytes() == raw_source
    return dict(path=str(named_path), object_sha256=sha(named_path.read_bytes()),
        source=identity(retained), source_sha256=sha(raw_source), compiler=before,
        native=identity(raw_path), export=EXPORT, native_binding=binding,
        empty_PATH_identical_compiles=2, public_symbol_rename_only=True,
        imports=0, relocations=0, typed_metadata=False, provider_calls=0)


def linked_binding(provider, linked):
    raw, final_raw = Path(provider['path']).read_bytes(), Path(linked).read_bytes()
    assert sha(raw) == provider['object_sha256']
    assert rename_binding(Path(provider['native']['path']).read_bytes(), raw, EXPORT) == provider['native_binding']
    original, final = elf(raw), elf(final_raw)
    assert final_raw[:7] == b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HHI', final_raw, 16) == (3, 62, 1)
    assert all(not row['size'] for row in final['sections'].values() if row['type'] in (4, 9))
    assert not any(name.startswith('.hia.') for name in final['sections'])
    assert {name for name, row in final['symbols'].items() if row['info'] >> 4 == 1} == {EXPORT}
    assert not any(row['info'] >> 4 in (1, 2) and not row['section'] for row in final['symbols'].values())
    text, final_text = original['sections']['.text'], final['sections']['.text']
    assert final_text['flags'] == text['flags'] == 6 and final_text['type'] == text['type'] == 1
    assert final_text['data'] == text['data'] and final_text['size'] == text['size']
    entry, final_entry = original['symbols'][EXPORT], final['symbols'][EXPORT]
    assert (final_entry['info'], final_entry['other'], final_entry['size']) == (
        entry['info'], entry['other'], entry['size'])
    assert final_entry['section'] == final_text['index']
    base = final_entry['value'] - entry['value']
    assert base == final_text['address'] and 0 <= entry['value'] < len(text['data'])
    if '.dynsym' in final['sections']:
        dynamic = final['sections']['.dynsym']
        assert dynamic['stride'] == 24 and dynamic['size'] % 24 == 0
        # The complete linked image is retained; no dynamic relocation is permitted.
        assert dynamic['size'] >= 48
    return dict(object_sha256=sha(raw), raw_object_sha256=provider['native']['sha256'],
        linked_image=identity(linked), export=EXPORT, entry=final_entry['value'],
        text_base=base, text_bytes=len(text['data']), text_sha256=sha(text['data']),
        complete_original_text_preserved=True, public_symbol_rename_only=True,
        imports=0, external_relocations=0, typed_metadata_fabricated=False,
        image_loaded_on_host=False)


def link_static(output, provider, tools, commands):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    objects, hashes = [Path(provider['path'])], [provider['object_sha256']]
    target = output / 'tls-timer-static-only.so'
    with sealed_objects(objects, hashes) as sealed:
        assert sealed['seals'] == ALL_SEALS and len(sealed['descriptors']) == 1
        assert not _run(output, 'link', [tools['ld'], '-shared', '-Bsymbolic', '--no-undefined',
            '-z', 'noexecstack', '-o', target, *sealed['paths']], commands,
            pass_fds=sealed['descriptors'])
        verify_originals(objects, sealed['payloads'])
    assert not _run(output, 'undefined-linked', [tools['nm'], '-u', target], commands)
    return dict(image=identity(target), object_paths=list(map(str, objects)), object_sha256=hashes,
        binding=linked_binding(provider, target), sealed_objects=1, seals=ALL_SEALS,
        image_loaded_on_host=False, provider_calls=0)


def measure_stack(provider, linked, objdump):
    """Use the unchanged canonical native-function proof and original margin."""
    assert sha(Path(stack.__file__).read_bytes()) == STACK_SHA256
    policy = stack.load_policy()
    assert policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
    binding = linked_binding(provider, linked)
    parsed = elf(Path(linked).read_bytes())
    text = parsed['sections']['.text']
    decoder_before = identity(objdump)
    instructions = stack.decode(text['data'], text['address'], objdump)
    assert identity(objdump) == decoder_before
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    analyzer = stack.Analyzer(instructions,
        [(text['address'], text['address'] + text['size'])], symbols,
        terminal=-1, limit=65536 - 8)
    bound = analyzer.function(symbols[EXPORT])
    assert bound['return_sites'] > 0 and not analyzer.handoff_sites
    call_bytes = 8 + bound['bytes']
    required = 3 * call_bytes + 4096
    assert required <= 65536, (bound, required)
    enable_or_transfer = {'sti', 'popf', 'popfd', 'popfq', 'iret', 'iretd', 'iretq',
                          'sysret', 'sysretd', 'sysretq', 'sysexit', 'swapgs'}
    assert not any(instructions[address].operation in enable_or_transfer
                   for address in analyzer.decoded_reachable)
    # This narrow observation does not prove the enclosing callback graph.
    decoded = [dict(address=row.address, bytes=row.raw.hex(),
                    operation=row.operation, operands=row.operands)
               for _, row in sorted(instructions.items())]
    report = dict(schema='heptakernel.disk-init-tls-timer-component-stack.v1',
        status='PASS', image=identity(linked), binding=binding,
        decoder=decoder_before, checker=identity(stack.__file__), policy=identity(stack.POLICY),
        export=EXPORT, export_stack_bytes=bound['bytes'], incoming_return_bytes=8,
        synchronous_call_bytes=call_bytes, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, required_capacity_bytes=required,
        standalone_stack_bytes=65536, native_regions=1,
        functions=[dict(key=list(key), **value) for key, value in sorted(analyzer.functions.items())],
        decoded_instructions=len(decoded), decoded_reachable=sorted(analyzer.decoded_reachable),
        synchronous_guard_ud2_sites=sorted(analyzer.trap_sites),
        terminal_handoff_sites=[], no_reachable_IF_enable_or_privileged_return=True,
        interpretation='component direct CALL; excludes IRQ entry, adapter, publication and asynchronous nesting',
        source_preconditions_required=True, whole_image_stack_qualified=False,
        provider_calls=0, guest_boots=0)
    return report, decoded


def artifacts(output):
    output = Path(output).resolve()
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path != output / 'report.json'}


def _check_identity(row):
    assert identity(row['path']) == row


def verify(result):
    if isinstance(result, (str, Path)):
        result = json.loads(Path(result).read_bytes())
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['scope'] == SCOPE
    output = Path(result['output']).resolve()
    assert result['binding'] == source_binding()
    names = {str(path.relative_to(ROOT)) for path in source_paths()}
    assert names == set(result['source_inputs']) == set(result['saved_inputs'])
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        path = output / 'inputs' / name
        assert identity(path) == result['saved_inputs'][name]
        assert path.read_bytes() == (ROOT / name).read_bytes()
    _check_identity(result['compiler'])
    assert Path(result['compiler']['path']).name == 'compiler-rebuilt-2'
    assert compiler_support.validate_compiler(Path(result['compiler']['path']).parent) == result['compiler_qualification']
    assert set(result['tools']) == {'python', 'ld', 'nm', 'objcopy', 'objdump'}
    for row in result['tools'].values():
        _check_identity(row)
    assert result['tools']['python']['path'] == str(Path(sys.executable).resolve())
    provider = result['provider']
    assert provider['export'] == EXPORT and provider['source_sha256'] == SOURCE_SHA256
    assert provider['compiler'] == result['compiler']
    assert provider['empty_PATH_identical_compiles'] == 2 and provider['public_symbol_rename_only']
    assert provider['imports'] == provider['relocations'] == provider['provider_calls'] == 0
    assert not provider['typed_metadata']
    _check_identity(provider['source'])
    assert Path(provider['source']['path']).read_bytes() == SOURCE.read_bytes()
    _check_identity(provider['native'])
    named_raw = Path(provider['path']).read_bytes()
    original_raw = Path(provider['native']['path']).read_bytes()
    assert sha(named_raw) == provider['object_sha256']
    assert rename_binding(original_raw, named_raw, EXPORT) == provider['native_binding']
    compiled = Path(provider['path']).parent
    assert {path.name for path in compiled.iterdir()} == {
        SOURCE.name, 'native.o', 'named.o',
        *(label + suffix for label in ('compile-0', 'compile-1', 'undefined-object', 'rename')
          for suffix in ('.stdout', '.stderr', '.command.json'))}
    for index in range(2):
        assert (compiled / ('compile-' + str(index) + '.stdout')).read_bytes() == original_raw
        assert (compiled / ('compile-' + str(index) + '.stderr')).read_bytes() == b''
    linked = result['static_link']
    _check_identity(linked['image'])
    assert linked['object_paths'] == [provider['path']] and linked['object_sha256'] == [provider['object_sha256']]
    assert linked['sealed_objects'] == 1 and linked['seals'] == ALL_SEALS
    assert not linked['image_loaded_on_host'] and linked['provider_calls'] == 0
    assert linked['binding'] == linked_binding(provider, linked['image']['path'])
    link_dir = Path(linked['image']['path']).parent
    assert {path.name for path in link_dir.iterdir()} == {
        'tls-timer-static-only.so',
        *(label + suffix for label in ('link', 'undefined-linked')
          for suffix in ('.stdout', '.stderr', '.command.json'))}
    commands = result['commands']
    assert [row['label'] for row in commands] == [
        'compile-0', 'compile-1', 'undefined-object', 'rename', 'link', 'undefined-linked']
    for row in commands:
        _check_identity(row['record'])
        command = row['command']
        assert command == json.loads(Path(row['record']['path']).read_bytes())
        assert command['label'] == row['label'] and command['returncode'] == 0
        assert command['cwd'] == str(ROOT)
        for stream in ('stdout', 'stderr'):
            _check_identity(command[stream])
        assert Path(command['stderr']['path']).read_bytes() == b''
        label = row['label']
        if label.startswith('compile-'):
            assert command['argv'] == [result['compiler']['path']]
            assert command['environment'] == {'PATH': ''}
            assert command['stdin_bytes'] == len(SOURCE.read_bytes())
            assert command['stdin_sha256'] == SOURCE_SHA256
            assert command['inherited_sealed_descriptors'] == 0
        else:
            assert command['environment'] is None and command['stdin_bytes'] == 0
            assert command['stdin_sha256'] is None and Path(command['stdout']['path']).read_bytes() == b''
            if label == 'undefined-object':
                assert command['argv'] == [result['tools']['nm']['path'], '-u', provider['native']['path']]
            elif label == 'rename':
                assert command['argv'] == [result['tools']['objcopy']['path'], '--redefine-sym',
                    'f0=' + EXPORT, provider['native']['path'], provider['path']]
            elif label == 'undefined-linked':
                assert command['argv'] == [result['tools']['nm']['path'], '-u', linked['image']['path']]
            else:
                assert label == 'link'
                assert command['argv'][:-1] == [result['tools']['ld']['path'], '-shared',
                    '-Bsymbolic', '--no-undefined', '-z', 'noexecstack', '-o', linked['image']['path']]
                assert re.fullmatch(r'/proc/self/fd/[0-9]+', command['argv'][-1])
            assert command['inherited_sealed_descriptors'] == (1 if label == 'link' else 0)
    observed, decoded = measure_stack(provider, linked['image']['path'], result['tools']['objdump']['path'])
    assert observed == result['stack'] == json.loads((output / 'stack.json').read_bytes())
    assert decoded == json.loads((output / 'stack-decoded.json').read_bytes())
    assert result['native_compiles'] == 2 and result['new_native_object_count'] == 1
    assert result['raw_kernel_object'] and not result['typed_record_created']
    assert result['source_helpers_preserved'] == 5 and result['source_service_blocks_preserved'] == 9
    assert artifacts(output) == result['artifacts']
    return result


def build(output, *, kernel_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), scope=dict(SCOPE), commands=[])
    try:
        directory = Path(kernel_compiler_dir).resolve()
        qualification = compiler_support.validate_compiler(directory)
        compiler = directory / 'compiler-rebuilt-2'
        tools = {'python': Path(sys.executable).resolve()}
        for name in ('ld', 'nm', 'objcopy', 'objdump'):
            found = shutil.which(name)
            assert found, name
            tools[name] = Path(found).resolve()
        result.update(binding=source_binding(), compiler=identity(compiler),
            compiler_qualification=qualification, tools={name: identity(path) for name, path in tools.items()},
            source_inputs={str(path.relative_to(ROOT)): identity(path) for path in source_paths()},
            saved_inputs={})
        for name, row in result['source_inputs'].items():
            raw = (ROOT / name).read_bytes()
            assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            result['saved_inputs'][name] = identity(target)
        provider = compile_provider(output / 'provider', compiler, tools, result['commands'])
        result['provider'] = provider
        linked = link_static(output / 'static-link', provider, tools, result['commands'])
        result['static_link'] = linked
        measured, decoded = measure_stack(provider, linked['image']['path'], tools['objdump'])
        result['stack'] = measured
        write_json(output / 'stack.json', measured)
        write_json(output / 'stack-decoded.json', decoded)
        result.update(status='COMPILED', native_compiles=2, new_native_object_count=1,
            raw_kernel_object=True, typed_record_created=False,
            source_helpers_preserved=5, source_service_blocks_preserved=9)
        result['artifacts'] = artifacts(output)
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kernel-compiler-dir', type=Path)
    ap.add_argument('--output', type=Path)
    ap.add_argument('--verify-only', type=Path)
    args = ap.parse_args()
    if args.verify_only:
        result = verify(args.verify_only)
    else:
        assert args.kernel_compiler_dir is not None and args.output is not None
        result = build(args.output, kernel_compiler_dir=args.kernel_compiler_dir)
    print(json.dumps(dict(schema=SCHEMA, status=result['status'],
        source_sha256=SOURCE_SHA256, native_compiles=result['native_compiles'],
        object_sha256=result['provider']['object_sha256'],
        raw_object_sha256=result['provider']['native']['sha256'],
        export_stack_bytes=result['stack']['export_stack_bytes'],
        standalone_required_bytes=result['stack']['required_capacity_bytes'],
        scope=result['scope']), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
