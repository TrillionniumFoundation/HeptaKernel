#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind genuine same-image pair metadata to two private ordinary domain bundles.

The original 105 objects, mutable roots and fixed stacks remain. Five complete
ordinary objects are appended. The original eight-object gate is independently
replayed from its own frozen source root; no old report is relocated or edited.
"""
from __future__ import annotations
import argparse, json, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Pair domain bootstrap requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_task_pair_bootstrap_v1_runtime as pairboot
lease, prior, original, component = pairboot.lease, pairboot.prior, pairboot.original, pairboot.component
sha, identity, write_json = pairboot.sha, pairboot.identity, pairboot.write_json
object_elf, image_elf, section_bytes = pairboot.object_elf, pairboot.image_elf, pairboot.section_bytes
request_words, EXPECTED, LINKER = pairboot.request_words, pairboot.EXPECTED, pairboot.LINKER
ROOT_LAYOUT, EXPORTS = pairboot.ROOT_LAYOUT, pairboot.EXPORTS
run_saved, output_files = pairboot.run_saved, pairboot.output_files
ABI = ROOT / 'compatibility/disk-init-task-pair-domain-bootstrap-v1-abi.json'
SCHEMA = 'heptakernel.disk-init-task-pair-domain-bootstrap-runtime.v1'
BASE_SHA = '45dba28517a0dbf322f61e68b30082ca1bfd04f20cc773cfa5473d31dc135b77'
PAIR_BOOT_VERIFIER_SHA = '192dd78e3fb4aea5a241f5e04cf3aa63863ba683a2755afd7b3bd6d00fb21c11'
DOMAIN_VERIFIER_SHA = '3093003ddf0d53c534a6a016f3e08c305ef80574d1ebd479a93dba416ffcb867'
DOMAIN_SOURCE_SHA = 'df4adf2ffab9a0b2539dd9d3e531497b933cc63e0aaba5240384207449d1b230'
DOMAIN_EXPORT = 'native_default_task_pair_domain_bootstrap_v1'
DOMAIN_OBJECTS = dict(
    outer='90858c42dd90f695984092c80a0004cb4ff5d20170eed0e9e5a3a8ff23e2f37b',
    bootstrap='a0e81edf19555b051e460b66b652e2c2b2deb7e24b5ba87556ca3141a6f4477d',
    vm_state='75fe023fc19e516146b153b2cb0e7d8c90147ab97de467789213f876b688fca4',
    paging='9f147417d27aea95c423f5a7d0dee07ec4af366975094993e13949d02dbcd067',
    owner_v2='6f070917552a0e9e28525476ef281d28673b6ef4d5572a97c0c72529327aace8',
    pair='a4b646a5182111025971418fed389b73f3690650a73ce82e47709776c2123174',
    discover='bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d',
    pages='e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7')
NEW_ROLES = ('outer', 'bootstrap', 'vm_state', 'paging', 'owner_v2')
DOMAIN_ROOT_LAYOUT = [('arena', 'task_pair_domain_arena', 0x501000, 389120),
                      ('observations', 'task_pair_domain_results', 0x560000, 24)]
END = 0x561000


def domain_request_words(symbols):
    assert symbols['__kernel_start'] == 0x100000
    return [1, symbols['__kernel_start'], symbols['__kernel_end'],
            symbols['task_pair_domain_arena'], 389120, 0, 0, 0]


def transport():
    code = '''
.section .text,"ax",@progbits
task_pair_domain_begin:
    testq %rax,%rax
task_pair_domain_pair_guard:
    jne halt_forever
task_pair_domain_prepare:
'''
    for index, value in enumerate(('1', '__kernel_start', '__kernel_end',
                                   'task_pair_domain_arena', '389120', '0', '0', '0')):
        code += f'    movabsq ${value},%rax\n    movq %rax,task_pair_domain_arena+{index * 8}(%rip)\n'
    code += '''task_pair_domain_arguments:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq task_pair_bootstrap_pair(%rip),%rdx
    movl $49408,%ecx
    leaq task_pair_domain_arena(%rip),%r8
    movl $389120,%r9d
task_pair_domain_mark:
    movq $1,task_pair_domain_results+8(%rip)
task_pair_domain_call:
    call native_default_task_pair_domain_bootstrap_v1
task_pair_domain_return:
    movq %rax,task_pair_domain_results(%rip)
task_pair_domain_finish:
    movq $1,task_pair_domain_results+16(%rip)
task_pair_domain_stop:
    jmp halt_forever
task_pair_domain_transport_end:
'''
    storage = '''
.section .bss,"aw",@nobits
.balign 4096
.global task_pair_domain_arena,task_pair_domain_arena_end
task_pair_domain_arena: .skip 389120
task_pair_domain_arena_end:
.balign 8
.global task_pair_domain_results,task_pair_domain_results_end
task_pair_domain_results: .skip 24
task_pair_domain_results_end:
.balign 4096
.section .note.GNU-stack,"",@progbits
'''
    return code.encode(), storage.encode()


def derive_boot():
    old = pairboot.derive_boot()
    before = b'task_pair_bootstrap_stop_site:\n    jmp halt_forever\n'
    after = b'task_pair_bootstrap_stop_site:\n    .byte 0xe9\n    .long task_pair_domain_begin - . - 4\n'
    anchor = b'task_pair_bootstrap_transport_end:\n'
    assert old.count(before) == old.count(anchor) == 1
    code, storage = transport()
    result = old.replace(before, after, 1).replace(anchor, anchor + code, 1) + storage
    assert result[:-len(storage)].replace(code, b'', 1).replace(after, before, 1) == old
    assert result.count(b'call ' + DOMAIN_EXPORT.encode() + b'\n') == 1
    assert not any(x in code for x in (b'%rsp', b'push', b'pop', b'stack'))
    return result


def predecessor(report_path, *, run_verifier=True, output=None):
    report_path = Path(report_path).resolve()
    assert identity(report_path)['sha256'] == BASE_SHA
    base = json.loads(report_path.read_bytes())
    assert base['schema'] == pairboot.SCHEMA and base['status'] == 'BUILT'
    assert base['variant'] == 'production' and base['sealed_inputs']['objects'] == 105
    verifier = base['source_inputs']['tools/build_disk_init_task_pair_bootstrap_v1_runtime.py']
    assert verifier['sha256'] == PAIR_BOOT_VERIFIER_SHA and identity(verifier['path']) == verifier
    assert sha(Path(pairboot.__file__).read_bytes()) == PAIR_BOOT_VERIFIER_SHA
    for name, row in base['source_inputs'].items():
        assert identity(row['path']) == row
        assert sha((ROOT / name).read_bytes()) == row['sha256'], name
    for row in base['tools'].values(): assert identity(row['path']) == row
    if run_verifier:
        run_saved(verifier['path'], report_path, 'BUILT', output=output, label='original-105-saved')
    return base, dict(report=identity(report_path), verifier=verifier,
        original_saved_verifier_required=True, original_source_root_preserved=True,
        historical_source_copies_byte_equal=True)


def ancestral_lease(base):
    row = base['predecessor']['report']
    assert row['sha256'] == pairboot.BASE_SHA and identity(row['path']) == row
    report = json.loads(Path(row['path']).read_bytes())
    assert report['schema'] == lease.SCHEMA and report['status'] == 'BUILT'
    return report, row


def domain_native(report_path, *, run_verifier=True, output=None):
    report_path = Path(report_path).resolve(); report_id = identity(report_path)
    built = json.loads(report_path.read_bytes())
    assert built['schema'] == 'heptakernel.default-task-pair-domain-bootstrap-native.v1'
    assert built['status'] == 'COMPILED' and built['object_roles'] == list(DOMAIN_OBJECTS)
    assert all(built[k] == 0 for k in ('subject_calls', 'guest_executions', 'physical_page_accesses',
                                     'physical_ownership_grants', 'table_activations'))
    verifier = built['source_inputs']['tests/default_task_pair_domain_bootstrap_v1_build_support.py']
    assert verifier['sha256'] == DOMAIN_VERIFIER_SHA and identity(verifier['path']) == verifier
    source = built['source_inputs']['src/default_task_pair_domain_bootstrap_v1.hepta']
    assert source['sha256'] == DOMAIN_SOURCE_SHA
    for row in built['source_inputs'].values(): assert identity(row['path']) == row
    for role, digest in DOMAIN_OBJECTS.items():
        row = built['objects'][role]
        assert row['object_sha256'] == sha(Path(row['path']).read_bytes()) == digest
    assert built['stack']['maximum_required'] == 64624 and built['stack']['within_fixed_budget'] is True
    if run_verifier:
        run_saved(verifier['path'], report_path, 'COMPILED', output=output, label='original-domain-8-saved')
    assert identity(report_path) == report_id
    return built, dict(report=report_id, verifier=verifier, ordinary_objects=8,
        original_saved_verifier_required=True, original_source_root_preserved=True,
        exact_published_whole_objects=DOMAIN_OBJECTS, new_subject_calls=0)


def selected_objects(base, domain):
    paths, hashes = list(base['native_objects']['paths']), list(base['native_objects']['sha256'])
    assert len(paths) == len(set(paths)) == len(hashes) == 105
    for path, digest in zip(paths, hashes, strict=True): assert sha(Path(path).read_bytes()) == digest
    shared = {}
    for role in ('pair', 'discover', 'pages'):
        digest = DOMAIN_OBJECTS[role]
        found = [index for index, value in enumerate(hashes) if value == digest]
        assert len(found) == 1
        index = found[0]; row = domain['objects'][role]
        assert Path(paths[index]).read_bytes() == Path(row['path']).read_bytes()
        shared[role] = dict(original_index=index, original_object=identity(paths[index]),
            separately_qualified_object=identity(row['path']), whole_bytes_equal=True)
    for role in NEW_ROLES:
        paths.append(domain['objects'][role]['path']); hashes.append(DOMAIN_OBJECTS[role])
    assert len(paths) == len(set(paths)) == len(hashes) == 110
    return paths, hashes, shared


def contract():
    value = json.loads(ABI.read_bytes())
    assert value['schema'] == 'heptakernel.disk-init-task-pair-domain-bootstrap-abi.v1'
    assert value['ordinary_domain_source_sha256'] == DOMAIN_SOURCE_SHA
    assert value['ordinary_domain_objects'] == DOMAIN_OBJECTS
    assert value['roots'] == [dict(name=n, symbol=s, address=a, bytes=b) for n, s, a, b in DOMAIN_ROOT_LAYOUT]
    assert value['resident_end'] == END and value['resident_ceiling'] == 0x5de000
    assert value['native_objects'] == 110 and value['external_rel32_calls'] == 147
    assert value['export_called'] == DOMAIN_EXPORT
    assert value['physical_page_writes'] == value['live_grants'] == 0
    assert value['legacy_claim_type'] == 'HKUSR001' and value['legacy_claim_retyped'] is False
    assert value['same_image_genuine_boot_and_pair_required'] is True
    assert value['VFS_tail_initialized'] is False
    return value


BINDER_CHANGES = {
    'native_image_binding': [
        ['len(native_rows) == 105', 'len(native_rows) == 110'], ['== 135', '== 147'],
        ['native_objects=105,', 'native_objects=110,'],
        ['native_external_call_sites=135,', 'native_external_call_sites=147,'],
        ['preserved_original_objects=104,', 'preserved_original_objects=105,'],
        ['added_unique_objects=1,', 'added_unique_objects=5,'],
        ['shared_provider_objects=2,', 'shared_provider_objects=3,']],
    'physical_and_transport': [["s['__kernel_end'] == 0x501000", "s['__kernel_end'] == 0x561000"]],
    'pair_transport_binding': [
        ["jump = relative(stop, b'\\xe9', s['halt_forever'])", "jump = relative(stop, b'\\xe9', s['task_pair_domain_begin'])"],
        ["s['task_pair_bootstrap_transport_end'] == s['anon_init_arguments_site']",
         "s['task_pair_bootstrap_transport_end'] == s['task_pair_domain_begin']"]]}


def binder_derivations():
    out = {}
    for name, changes in BINDER_CHANGES.items():
        old = prior.claim.ram.python_function_bytes(Path(pairboot.__file__).read_bytes(), name)
        new = prior.claim.ram.python_function_bytes(Path(__file__).read_bytes(), name)
        expected = old
        for before, after in changes:
            assert expected.count(before.encode()) == 1
            expected = expected.replace(before.encode(), after.encode(), 1)
        assert expected == new, name
        for before, after in reversed(changes): expected = expected.replace(after.encode(), before.encode(), 1)
        assert expected == old
        out[name] = dict(original=prior.claim.ram.bytes_identity(old), derived=prior.claim.ram.bytes_identity(new),
            replacements=changes, complete_forward_and_inverse_equal=True)
    return out


def domain_transport_binding(executable, base, physical, lease_bound, pair_bound):
    s = physical['symbols']; old = base['physical_binding']['symbols']
    occupied = [(r['name'], r['start'], r['end'] - r['start']) for r in physical['resident_roots']]
    occupied += [('claim', s['workspace_claim_control'], 24640)]
    occupied += [(r['name'], r['address'], r['bytes']) for r in lease_bound['roots'] + pair_bound['roots']]
    roots = []
    for name, symbol, address, size in DOMAIN_ROOT_LAYOUT:
        assert s[symbol] == address and s[symbol + '_end'] == address + size
        assert old['__kernel_end'] <= address < address + size <= END <= 0x5de000
        for other, begin, extent in occupied:
            assert address + size <= begin or begin + extent <= address, (name, other)
        occupied.append((name, address, size)); roots.append(dict(name=name, symbol=symbol, address=address, bytes=size))
    assert s['__kernel_end'] == END
    images = [image_elf(Path(executable[k]['path']).read_bytes()) for k in ('linked', 'image')]
    chunks = []
    def exact(address, body, label):
        assert body
        for image in images: assert section_bytes(image, address, len(body)) == body, label
        chunks.append(dict(address=address, bytes=len(body), hex=body.hex(), label=label))
        return address + len(body)
    def relative(address, opcode, destination, tail=b''):
        return opcode + struct.pack('<i', destination - address - len(opcode) - 4 - len(tail)) + tail
    assert exact(s['task_pair_domain_begin'], b'\x48\x85\xc0', 'full-u64 pair result guard') == s['task_pair_domain_pair_guard']
    guard, following = s['task_pair_domain_pair_guard'], s['task_pair_domain_prepare']
    if following - guard == 2:
        branch = b'\x75' + struct.pack('<b', s['halt_forever'] - following)
    else:
        assert following - guard == 6
        branch = relative(guard, b'\x0f\x85', s['halt_forever'])
    assert exact(guard, branch, 'init or validate refusal skips outer') == following
    prepared = bytearray()
    for index, value in enumerate(domain_request_words(s)):
        prepared += b'\x48\xb8' + struct.pack('<Q', value)
        site = following + len(prepared)
        prepared += relative(site, b'\x48\x89\x05', s['task_pair_domain_arena'] + index * 8)
    assert len(prepared) == 136
    assert exact(following, prepared, 'complete request from same ELF symbols') == s['task_pair_domain_arguments']
    cursor = s['task_pair_domain_arguments']; arguments = bytearray()
    for opcode, destination, length_opcode, size in (
        (b'\x48\x8d\x3d', s['boot_work'], b'\xbe', 16384),
        (b'\x48\x8d\x15', s['task_pair_bootstrap_pair'], b'\xb9', 49408),
        (b'\x4c\x8d\x05', s['task_pair_domain_arena'], b'\x41\xb9', 389120)):
        part = relative(cursor + len(arguments), opcode, destination)
        arguments += part + length_opcode + struct.pack('<I', size)
    assert exact(cursor, arguments, 'complete six-word domain arguments') == s['task_pair_domain_mark']
    mark = s['task_pair_domain_mark']
    assert exact(mark, relative(mark, b'\x48\xc7\x05', s['task_pair_domain_results'] + 8, struct.pack('<I', 1)),
        'actual call observation') == s['task_pair_domain_call']
    call = s['task_pair_domain_call']
    assert exact(call, relative(call, b'\xe8', s[DOMAIN_EXPORT]), 'exact ordinary outer call') == s['task_pair_domain_return']
    returned = s['task_pair_domain_return']
    assert exact(returned, relative(returned, b'\x48\x89\x05', s['task_pair_domain_results']),
        'full-u64 actual return') == s['task_pair_domain_finish']
    done = s['task_pair_domain_finish']
    assert exact(done, relative(done, b'\x48\xc7\x05', s['task_pair_domain_results'] + 16, struct.pack('<I', 1)),
        'completion observation') == s['task_pair_domain_stop']
    stop = s['task_pair_domain_stop']
    assert exact(stop, relative(stop, b'\xe9', s['halt_forever']), 'stop before legacy consumers') == s['task_pair_domain_transport_end']
    assert s['task_pair_domain_transport_end'] == s['anon_init_arguments_site']
    assert all(a['address'] + a['bytes'] == b['address'] for a, b in zip(chunks, chunks[1:]))
    for image in images:
        bss = image['sections']['.bss']
        assert bss['type'] == 8 and bss['address'] <= DOMAIN_ROOT_LAYOUT[0][2]
        assert DOMAIN_ROOT_LAYOUT[-1][2] + 24 <= bss['address'] + bss['size']
        for segment in image['segments']:
            if segment['type'] == 1 and segment['flags'] & 2:
                assert segment['physical'] + segment['file_bytes'] <= DOMAIN_ROOT_LAYOUT[0][2]
    return dict(roots=roots, resident_end=END, resident_margin=0x5de000-END,
        request_words=domain_request_words(s), request_bytes=64,
        request_sha256=sha(struct.pack('<8Q', *domain_request_words(s))),
        six_word_arguments=[s['boot_work'], 16384, s['task_pair_bootstrap_pair'], 49408, s['task_pair_domain_arena'], 389120],
        complete_transport_chunks=chunks, complete_new_transport_bytes=sum(c['bytes'] for c in chunks),
        original_roots_and_four_stacks_excluded=True, no_RSP_instruction_added=True,
        pair_and_request_derived_from_same_live_image=True, legacy_claim_type='HKUSR001',
        original_claim_retyped=False, metadata_candidates_are_uncommitted=True,
        physical_page_writes=0, live_grants=0, page_initialization_qualified=False,
        VFS_tail_initialized=False, legacy_consumers_stopped=True)


def complete_stack(executable, symbols):
    measured = lease.boot_stack(executable, symbols)
    entries = {row['start'] for row in measured['functions']}
    called = [*EXPORTS, DOMAIN_EXPORT]
    assert all(symbols[name] in entries for name in called)
    return dict(original_boot_analysis=measured, scope='exclusive BSP through genuine pair and both private domain bundles',
        original_analyzer_and_policy_unchanged=True, required_exports_reachable=called,
        required_stack_bytes=measured['required_stack_bytes'], maximum_stack_bytes=measured['maximum_stack_bytes'],
        capacity=65536, no_stack_enlargement=True, no_RSP_reset=True)


def source_paths(base):
    return sorted({ROOT / name for name in base['source_inputs']} | {Path(__file__).resolve(), ABI})


def verify(report, *, verify_predecessors=True):
    if not isinstance(report, dict): report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'BUILT' and report['variant'] == 'production'
    base, base_id = predecessor(report['predecessor']['report']['path'], run_verifier=verify_predecessors)
    domain, domain_id = domain_native(report['domain_native']['report']['path'], run_verifier=verify_predecessors)
    ancestor, ancestor_id = ancestral_lease(base)
    assert report['predecessor'] == base_id and report['domain_native'] == domain_id
    assert report['ancestral_lease'] == ancestor_id
    paths, hashes, shared = selected_objects(base, domain)
    assert report['native_objects'] == dict(paths=paths, sha256=hashes)
    assert report['shared_original_providers'] == shared
    assert report['contract'] == contract() and report['binder_derivations'] == binder_derivations()
    assert report['linker_derivation'] == lease.linker_binding()
    output = Path(report['output']).resolve(); assert report['output'] == str(output)
    assert (output / 'boot.S').read_bytes() == derive_boot()
    executable = report['executable']
    for name in ('linked', 'image', 'observer', 'linker'):
        assert identity(executable[name]['path']) == executable[name]
    assert executable['executable_binding'] == native_image_binding(paths, hashes, executable['linked']['path'], executable['image']['path'])
    assert report['observer_binding'] == prior.observer_binding(executable['observer']['path'], executable['linked']['path'], executable['image']['path'])
    physical, bound = physical_and_transport(executable, base, 'production')
    assert report['physical_binding'] == physical and report['lease_binding'] == bound
    pair_bound = pair_transport_binding(executable, ancestor, physical, bound)
    assert report['pair_binding'] == pair_bound
    assert report['domain_binding'] == domain_transport_binding(executable, base, physical, bound, pair_bound)
    assert report['retained_calls'] == original.call_binding(executable['linked']['path'], executable['image']['path'], physical['symbols'])
    assert report['boot_stack'] == complete_stack(executable, physical['symbols'])
    assert report['source_inputs'] == {str(path.relative_to(ROOT)): identity(path) for path in source_paths(base)}
    for name, row in report['source_inputs'].items(): assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
    for row in report['tools'].values(): assert identity(row['path']) == row
    for row in report['commands']:
        assert row['returncode'] == 0
        for key in ('stdout', 'stderr'): assert identity(row[key]['path']) == row[key]
    for label in ('original-105-saved', 'original-domain-8-saved'):
        assert json.loads((output / (label + '.stdout')).read_bytes())['status'] in ('BUILT', 'COMPILED')
        assert not (output / (label + '.stderr')).read_bytes()
    assert report['sealed_inputs'] == dict(objects=110, object_sha256=hashes, seals=15, observer_seals=15)
    assert report['guest_executions'] == report['subject_entry_calls'] == report['physical_page_writes'] == report['live_grants'] == 0
    assert report['runtime_qualified'] is report['default_profile_changed'] is False
    assert report['legacy_claim_retyped'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['output_files'] == output_files(output)
    return report


def build(output, prior_report, domain_report):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output), variant='production',
        guest_executions=0, subject_entry_calls=0, runtime_qualified=False, physical_page_writes=0,
        live_grants=0, legacy_claim_retyped=False, default_profile_changed=False, full_linux_acceptance='HOLD')
    try:
        base, base_id = predecessor(prior_report, output=output)
        domain, domain_id = domain_native(domain_report, output=output)
        ancestor, ancestor_id = ancestral_lease(base)
        paths, hashes, shared = selected_objects(base, domain)
        report.update(predecessor=base_id, domain_native=domain_id, ancestral_lease=ancestor_id,
            shared_original_providers=shared, native_objects=dict(paths=paths, sha256=hashes),
            contract=contract(), binder_derivations=binder_derivations(),
            linker_derivation=lease.linker_binding(), commands=[],
            source_inputs={str(path.relative_to(ROOT)): identity(path) for path in source_paths(base)},
            tools={name: identity(shutil.which(name)) for name in ('cc', 'ld', 'nm', 'objcopy', 'objdump')})
        for name, row in report['source_inputs'].items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes()); assert sha(target.read_bytes()) == row['sha256']
        source = output / 'boot.S'; source.write_bytes(derive_boot())
        commands = report['commands']; observers = [output / f'observer-{n}.o' for n in range(2)]
        for index, obj in enumerate(observers):
            prior.command(output, f'assemble-{index}', [report['tools']['cc']['path'], '-m64', '-c', '-nostdlib', '-fno-pie', source, '-o', obj], commands)
        assert observers[0].read_bytes() == observers[1].read_bytes(); observer = observers[0]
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
            report['sealed_inputs'] = dict(objects=110, object_sha256=native['sha256'], seals=native['seals'], observer_seals=boot['seals'])
        assert not prior.command(output, 'undefined', [report['tools']['nm']['path'], '-u', linked], commands).strip()
        prior.command(output, 'convert', [report['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image], commands)
        executable = dict(linked=identity(linked), image=identity(image), observer=identity(observer),
            linker=identity(LINKER), executable_binding=native_image_binding(paths, hashes, linked, image))
        physical, bound = physical_and_transport(executable, base, 'production')
        pair_bound = pair_transport_binding(executable, ancestor, physical, bound)
        report.update(executable=executable, physical_binding=physical, lease_binding=bound, pair_binding=pair_bound,
            domain_binding=domain_transport_binding(executable, base, physical, bound, pair_bound),
            observer_binding=prior.observer_binding(observer, linked, image),
            retained_calls=original.call_binding(linked, image, physical['symbols']),
            boot_stack=complete_stack(executable, physical['symbols']), status='BUILT')
        report['output_files'] = output_files(output); write_json(output / 'report.json', report)
        verify(json.loads((output / 'report.json').read_bytes()), verify_predecessors=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        report['output_files'] = output_files(output); write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('prior-report', 'domain-report', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_report: report = verify(args.verify_report)
    else:
        assert args.prior_report and args.domain_report and args.output
        report = build(args.output, args.prior_report, args.domain_report)
    print(json.dumps(dict(status=report['status'], output=report['output'], native_objects=110,
        required_stack_bytes=report['boot_stack']['required_stack_bytes']), sort_keys=True))


# The three unchanged binding bodies, with the listed invertible substitutions,
# are copied below. Their complete source is checked before building or replay.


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
    assert len(native_rows) == 110 and sum(len(row["relocations"]) for row in native_rows) == 147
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
        whole_native_metadata=metadata_rows,metadata_inventory=inventory,native_objects=110,
        native_external_call_sites=147,preserved_original_objects=105,added_unique_objects=5,
        shared_provider_objects=3,unified_mixed_profile_gate_claimed=False)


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
    assert s['workspace_lease_request_end'] == 0x4e6080 and s['__kernel_end'] == 0x561000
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
    jump = b'\xe9' + struct.pack('<i', s['task_pair_bootstrap_begin'] - (stop + 5))
    assert stop + 5 == s['workspace_lease_stop_return'] == s['task_pair_bootstrap_begin']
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


def pair_transport_binding(executable, base, physical, lease_bound):
    s = physical['symbols']; old = base['physical_binding']['symbols']
    roots = []
    occupied = [(row['name'], row['start'], row['end'] - row['start']) for row in physical['resident_roots']]
    occupied += [('claim', s['workspace_claim_control'], 24640)]
    occupied += [(row['name'], row['address'], row['bytes']) for row in lease_bound['roots']]
    for name, symbol, address, size in ROOT_LAYOUT:
        assert s[symbol] == address and s[symbol + '_end'] == address + size
        assert old['__kernel_end'] <= address < address + size <= END <= 0x5de000
        for other, begin, extent in occupied:
            assert address + size <= begin or begin + extent <= address, (name, other)
        occupied.append((name, address, size)); roots.append(dict(name=name, symbol=symbol, address=address, bytes=size))
    assert s['__kernel_end'] == END
    images = [image_elf(Path(executable[key]['path']).read_bytes()) for key in ('linked', 'image')]
    chunks = []
    def exact(address, body, label):
        assert body
        for image in images: assert section_bytes(image, address, len(body)) == body, label
        chunks.append(dict(address=address, bytes=len(body), hex=body.hex(), label=label))
        return address + len(body)
    def relative(address, opcode, destination, tail=b''):
        size = len(opcode) + 4 + len(tail)
        return opcode + struct.pack('<i', destination - address - size) + tail
    def branch(site, following, destination, name):
        size = following - site
        if size == 2:
            delta = destination - following; assert -128 <= delta < 128
            body = b'\x75' + struct.pack('<b', delta)
        else:
            assert size == 6
            body = b'\x0f\x85' + struct.pack('<i', destination - following)
        exact(site, body, name)
    assert exact(s['task_pair_bootstrap_begin'], b'\x48\x85\xc0', 'successful lease required') == s['task_pair_bootstrap_lease_guard']
    branch(s['task_pair_bootstrap_lease_guard'], s['task_pair_bootstrap_init_arguments'], s['halt_forever'], 'lease failure stops')
    entries = []
    for role, symbol, first, first_bytes, second, second_bytes, result_at, calls_at in (
        ('init', EXPORTS[0], 'task_pair_bootstrap_work', 53504, 'task_pair_bootstrap_pair', 49408, 0, 16),
        ('validate', EXPORTS[1], 'task_pair_bootstrap_pair', 49408, 'task_pair_bootstrap_work', 53504, 8, 24)):
        stem = 'task_pair_bootstrap_' + role
        start = cursor = s[stem + '_arguments']
        pieces = []
        for opcode, destination in ((b'\x48\x8d\x3d', s['boot_work']),):
            part = relative(cursor, opcode, destination); pieces.append(part); cursor += len(part)
        part = b'\xbe' + struct.pack('<I', 16384); pieces.append(part); cursor += len(part)
        part = relative(cursor, b'\x48\x8d\x15', s[first]); pieces.append(part); cursor += len(part)
        part = b'\xb9' + struct.pack('<I', first_bytes); pieces.append(part); cursor += len(part)
        part = relative(cursor, b'\x4c\x8d\x05', s[second]); pieces.append(part); cursor += len(part)
        part = b'\x41\xb9' + struct.pack('<I', second_bytes); pieces.append(part); cursor += len(part)
        assert exact(start, b''.join(pieces), role + ' complete six-word arguments') == s[stem + '_mark'] == cursor
        mark = relative(cursor, b'\x48\xc7\x05', s['task_pair_bootstrap_results'] + calls_at, struct.pack('<I', 1))
        assert exact(cursor, mark, role + ' call observation') == s[stem + '_call']
        call = relative(s[stem + '_call'], b'\xe8', s[symbol])
        assert exact(s[stem + '_call'], call, role + ' original native call') == s[stem + '_return']
        returned = relative(s[stem + '_return'], b'\x48\x89\x05', s['task_pair_bootstrap_results'] + result_at)
        end = exact(s[stem + '_return'], returned, role + ' full-u64 return')
        if role == 'init':
            assert exact(end, b'\x48\x85\xc0', 'nonzero init must skip validation') == s['task_pair_bootstrap_init_guard']
            branch(s['task_pair_bootstrap_init_guard'], s['task_pair_bootstrap_validate_arguments'], s['task_pair_bootstrap_finish'], 'init refusal skips validation')
        else: assert end == s['task_pair_bootstrap_finish']
        entries.append(dict(role=role, export=symbol, arguments=[s['boot_work'], 16384, s[first], first_bytes, s[second], second_bytes],
            call_site=s[stem + '_call'], full_return_bytes=8, pointer_views_resident_and_disjoint=True))
    finish = s['task_pair_bootstrap_finish']
    done = relative(finish, b'\x48\xc7\x05', s['task_pair_bootstrap_results'] + 32, struct.pack('<I', 1))
    assert exact(finish, done, 'completion observation') == s['task_pair_bootstrap_stop_site']
    stop = s['task_pair_bootstrap_stop_site']
    jump = relative(stop, b'\xe9', s['task_pair_domain_begin'])
    assert exact(stop, jump, 'stop before legacy consumers') == s['task_pair_bootstrap_transport_end']
    assert s['task_pair_bootstrap_transport_end'] == s['task_pair_domain_begin']
    chunks.sort(key=lambda row: row['address'])
    assert chunks[0]['address'] == s['task_pair_bootstrap_begin']
    assert all(a['address'] + a['bytes'] == b['address'] for a, b in zip(chunks, chunks[1:]))
    for image in images:
        bss = image['sections']['.bss']; assert bss['type'] == 8
        assert bss['address'] <= ROOT_LAYOUT[0][2] and ROOT_LAYOUT[-1][2] + 40 <= bss['address'] + bss['size']
        for segment in image['segments']:
            if segment['type'] == 1 and segment['flags'] & 2:
                assert segment['physical'] + segment['file_bytes'] <= ROOT_LAYOUT[0][2]
    return dict(roots=roots, resident_end=END, resident_margin=0x5de000-END,
        six_word_calls=entries, complete_transport_chunks=chunks,
        complete_new_transport_bytes=sum(row['bytes'] for row in chunks),
        original_claim_type='HKUSR001', original_claim_retyped=False,
        metadata_pair_type='HKDPAIR1', metadata_domain_type='HKDDOM01',
        metadata_candidates_are_uncommitted=True, physical_page_writes=0, live_grants=0,
        legacy_staged_page_overlap_requires_future_handoff=True,
        original_roots_and_fixed_stacks_excluded=True, legacy_consumers_stopped=True)


def derived_bindings_complete():
    return True


if __name__ == '__main__':
    main()
