#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the original ordinary paired-pool caller to a genuine lease image.

The original 104 objects, providers, claim type, physical mappings and fixed
stacks remain. Only disjoint resident metadata roots are passed to the original
pair init/validate functions. No physical-page initialization or live grant is
performed. Each historical verifier runs from its own unchanged source root.
"""
from __future__ import annotations
import argparse, json, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Pair bootstrap qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_workspace_lease_v1_runtime as lease
prior, original, component = lease.prior, lease.original, lease.component
sha, identity, write_json = lease.sha, lease.identity, lease.write_json
object_elf, image_elf, section_bytes = lease.object_elf, lease.image_elf, lease.section_bytes
request_words, EXPECTED = lease.request_words, lease.EXPECTED
LINKER = lease.LINKER
ABI = ROOT / 'compatibility/disk-init-task-pair-bootstrap-v1-abi.json'
SCHEMA = 'heptakernel.disk-init-task-pair-bootstrap-runtime.v1'
BASE_SHA = '54c5620410fc78e1c1c73cdbf46104531c6835bea8b7a30b65931060db1ce034'
LEASE_VERIFIER_SHA = 'ee538dec2db6bf679d9550b7fd7e48d7bc94272fb8618555bb5609eba47a2d7a'
PAIR_VERIFIER_SHA = 'f158a4fefb0da4279fd93c380a7891d700968143887a22e8ef1abebff56fb260'
PAIR_SOURCE_SHA = 'b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2'
OBJECTS = dict(caller='a4b646a5182111025971418fed389b73f3690650a73ce82e47709776c2123174',
    discover='bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d',
    pages='e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7')
EXPORTS = ('native_default_task_pool_pair_init', 'native_default_task_pool_pair_validate')
ROOT_LAYOUT = [('pair', 'task_pair_bootstrap_pair', 0x4e7000, 49408),
               ('work', 'task_pair_bootstrap_work', 0x4f3100, 53504),
               ('observations', 'task_pair_bootstrap_results', 0x500200, 40)]
END = 0x501000
TRANSPORT = '''
.section .text,"ax",@progbits
task_pair_bootstrap_begin:
    testq %rax,%rax
task_pair_bootstrap_lease_guard:
    jne halt_forever
task_pair_bootstrap_init_arguments:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq task_pair_bootstrap_work(%rip),%rdx
    movl $53504,%ecx
    leaq task_pair_bootstrap_pair(%rip),%r8
    movl $49408,%r9d
task_pair_bootstrap_init_mark:
    movq $1,task_pair_bootstrap_results+16(%rip)
task_pair_bootstrap_init_call:
    call native_default_task_pool_pair_init
task_pair_bootstrap_init_return:
    movq %rax,task_pair_bootstrap_results(%rip)
    testq %rax,%rax
task_pair_bootstrap_init_guard:
    jne task_pair_bootstrap_finish
task_pair_bootstrap_validate_arguments:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq task_pair_bootstrap_pair(%rip),%rdx
    movl $49408,%ecx
    leaq task_pair_bootstrap_work(%rip),%r8
    movl $53504,%r9d
task_pair_bootstrap_validate_mark:
    movq $1,task_pair_bootstrap_results+24(%rip)
task_pair_bootstrap_validate_call:
    call native_default_task_pool_pair_validate
task_pair_bootstrap_validate_return:
    movq %rax,task_pair_bootstrap_results+8(%rip)
task_pair_bootstrap_finish:
    movq $1,task_pair_bootstrap_results+32(%rip)
task_pair_bootstrap_stop_site:
    jmp halt_forever
task_pair_bootstrap_transport_end:
.section .bss,"aw",@nobits
.balign 64
.global task_pair_bootstrap_pair,task_pair_bootstrap_pair_end
task_pair_bootstrap_pair: .skip 49408
task_pair_bootstrap_pair_end:
.balign 64
.global task_pair_bootstrap_work,task_pair_bootstrap_work_end
task_pair_bootstrap_work: .skip 53504
task_pair_bootstrap_work_end:
.global task_pair_bootstrap_results,task_pair_bootstrap_results_end
task_pair_bootstrap_results: .skip 40
task_pair_bootstrap_results_end:
.balign 4096
.section .note.GNU-stack,"",@progbits
'''


def derive_boot():
    old = lease.derive_boot('production')
    before = b'workspace_lease_stop_site:\n    jmp halt_forever\n'
    after = b'workspace_lease_stop_site:\n    .byte 0xe9\n    .long task_pair_bootstrap_begin - . - 4\n'
    assert old.count(before) == 1
    code, storage = TRANSPORT.encode().split(b'.section .bss,"aw",@nobits', 1)
    tail = b'.section .bss,"aw",@nobits' + storage
    anchor = b'workspace_lease_stop_return:\n'
    assert old.count(anchor) == 1
    derived = old.replace(before, after, 1).replace(anchor, anchor + code, 1) + tail
    assert derived[:-len(tail)].replace(code, b'', 1).replace(after, before, 1) == old
    assert all(derived.count(b'call ' + name.encode() + b'\n') == 1 for name in EXPORTS)
    return derived


def run_saved(verifier, report_path, expected, *, output=None, label=None):
    args = [sys.executable, '-B', str(verifier), '--verify-report', str(report_path)]
    result = subprocess.run(args, capture_output=True, timeout=900)
    if output is not None:
        stdout, stderr = Path(output) / (label + '.stdout'), Path(output) / (label + '.stderr')
        with stdout.open('xb') as stream: stream.write(result.stdout)
        with stderr.open('xb') as stream: stream.write(result.stderr)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    assert json.loads(result.stdout)['status'] == expected
    return dict(arguments=args, returncode=0, stdout_sha256=sha(result.stdout),
                stderr_sha256=sha(result.stderr), new_compiler_or_subject_calls=0)


def predecessor(report_path, *, run_verifier=True, output=None):
    report_path = Path(report_path).resolve()
    assert identity(report_path)['sha256'] == BASE_SHA
    base = json.loads(report_path.read_bytes())
    assert base['schema'] == lease.SCHEMA and base['status'] == 'BUILT'
    assert base['variant'] == 'production' and base['sealed_inputs']['objects'] == 104
    verifier = base['source_inputs']['tools/build_disk_init_workspace_lease_v1_runtime.py']
    assert verifier['sha256'] == LEASE_VERIFIER_SHA and identity(verifier['path']) == verifier
    assert sha(Path(lease.__file__).read_bytes()) == LEASE_VERIFIER_SHA
    for name, row in base['source_inputs'].items():
        assert identity(row['path']) == row
        assert sha((ROOT / name).read_bytes()) == row['sha256'], name
    for row in base['tools'].values(): assert identity(row['path']) == row
    if run_verifier:
        run_saved(verifier['path'], report_path, 'BUILT', output=output, label='original-104-saved')
    return base, dict(report=identity(report_path), verifier=verifier,
        original_saved_verifier_required=True, original_source_root_preserved=True,
        historical_source_copies_byte_equal=True)


def pair_native(report_path, *, run_verifier=True, output=None):
    report_path = Path(report_path).resolve()
    report_id = identity(report_path)
    built = json.loads(report_path.read_bytes())
    assert built['schema'] == 'heptakernel.default-task-pool-pair-native.v1'
    assert built['status'] == 'COMPILED' and built['native_object_count'] == 3
    assert built['component_entry_calls'] == built['original_provider_entry_calls'] == 0
    assert built['physical_page_accesses'] == built['guest_executions'] == 0
    verifier = built['source_inputs']['tests/default_task_pool_pair_build_support.py']
    assert verifier['sha256'] == PAIR_VERIFIER_SHA and identity(verifier['path']) == verifier
    source = built['source_inputs']['src/default_task_pool_pair.hepta']
    assert source['sha256'] == PAIR_SOURCE_SHA
    for row in built['source_inputs'].values(): assert identity(row['path']) == row
    for role, digest in OBJECTS.items():
        assert built[role]['object_sha256'] == sha(Path(built[role]['path']).read_bytes()) == digest
    if run_verifier:
        run_saved(verifier['path'], report_path, 'COMPILED', output=output, label='original-pair-saved')
    assert identity(report_path) == report_id
    return built, dict(report=report_id, verifier=verifier,
        original_saved_verifier_required=True, original_source_root_preserved=True,
        ordinary_objects=3, new_subject_calls=0)


def selected_objects(base, pair):
    paths, hashes = list(base['native_objects']['paths']), list(base['native_objects']['sha256'])
    assert len(paths) == len(set(paths)) == len(hashes) == 104
    for path, digest in zip(paths, hashes, strict=True): assert sha(Path(path).read_bytes()) == digest
    shared = {}
    for role in ('discover', 'pages'):
        digest = OBJECTS[role]
        found = [index for index, value in enumerate(hashes) if value == digest]
        assert len(found) == 1
        index = found[0]
        assert Path(paths[index]).read_bytes() == Path(pair[role]['path']).read_bytes()
        shared[role] = dict(original_index=index, original_object=identity(paths[index]),
            separately_qualified_object=identity(pair[role]['path']), whole_bytes_equal=True)
    paths.append(pair['caller']['path']); hashes.append(OBJECTS['caller'])
    assert len(paths) == len(set(paths)) == len(hashes) == 105
    return paths, hashes, shared


def contract():
    value = json.loads(ABI.read_bytes())
    assert value['schema'] == 'heptakernel.disk-init-task-pair-bootstrap-abi.v1'
    assert value['original_pair_source_sha256'] == PAIR_SOURCE_SHA
    assert value['original_pair_objects'] == OBJECTS
    assert value['roots'] == [dict(name=name, symbol=symbol, address=address, bytes=size)
        for name, symbol, address, size in ROOT_LAYOUT]
    assert value['resident_end'] == END and value['resident_ceiling'] == 0x5de000
    assert value['native_objects'] == 105 and value['external_rel32_calls'] == 135
    assert value['exports_called'] == list(EXPORTS)
    assert value['physical_page_writes'] == value['live_grants'] == 0
    assert value['legacy_claim_type'] == 'HKUSR001' and value['legacy_claim_retyped'] is False
    assert value['candidate_pair_type'] == 'HKDPAIR1' and value['candidate_domain_type'] == 'HKDDOM01'
    return value


def binder_derivations():
    out = {}
    for name, changes in (
        ('native_image_binding', [
            ['len(native_rows) == 104', 'len(native_rows) == 105'],
            ['== 133', '== 135'], ['native_objects=104,', 'native_objects=105,'],
            ['native_external_call_sites=133,', 'native_external_call_sites=135,'],
            ['preserved_original_objects=103,', 'preserved_original_objects=104,'],
            ['shared_provider_objects=0,', 'shared_provider_objects=2,']]),
        ('physical_and_transport', [
            ["s['__kernel_end'] == 0x4e7000", "s['__kernel_end'] == 0x501000"],
            ["s['halt_forever'] - (stop + 5)", "s['task_pair_bootstrap_begin'] - (stop + 5)"],
            ["s['workspace_lease_stop_return'] == s['anon_init_arguments_site']",
             "s['workspace_lease_stop_return'] == s['task_pair_bootstrap_begin']"]])):
        old = prior.claim.ram.python_function_bytes(Path(lease.__file__).read_bytes(), name)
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
    jump = relative(stop, b'\xe9', s['halt_forever'])
    assert exact(stop, jump, 'stop before legacy consumers') == s['task_pair_bootstrap_transport_end']
    assert s['task_pair_bootstrap_transport_end'] == s['anon_init_arguments_site']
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


def complete_stack(executable, symbols):
    measured = lease.boot_stack(executable, symbols)
    entries = {row['start'] for row in measured['functions']}
    assert all(symbols[name] in entries for name in EXPORTS)
    return dict(original_boot_analysis=measured, scope='exclusive BSP through original pair init and validate',
        original_analyzer_and_policy_unchanged=True, pair_exports_reachable=list(EXPORTS),
        required_stack_bytes=measured['required_stack_bytes'], maximum_stack_bytes=measured['maximum_stack_bytes'],
        capacity=65536, no_stack_enlargement=True)


def source_paths(base):
    return sorted({ROOT / name for name in base['source_inputs']} | {Path(__file__).resolve(), ABI})


def output_files(output):
    return lease.output_files(output)


def verify(report, *, verify_predecessors=True):
    if not isinstance(report, dict): report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'BUILT' and report['variant'] == 'production'
    base, base_id = predecessor(report['predecessor']['report']['path'], run_verifier=verify_predecessors)
    pair, pair_id = pair_native(report['pair_native']['report']['path'], run_verifier=verify_predecessors)
    assert report['predecessor'] == base_id and report['pair_native'] == pair_id
    paths, hashes, shared = selected_objects(base, pair)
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
    assert report['pair_binding'] == pair_transport_binding(executable, base, physical, bound)
    assert report['retained_calls'] == original.call_binding(executable['linked']['path'], executable['image']['path'], physical['symbols'])
    assert report['boot_stack'] == complete_stack(executable, physical['symbols'])
    assert report['source_inputs'] == {str(path.relative_to(ROOT)): identity(path) for path in source_paths(base)}
    for name, row in report['source_inputs'].items(): assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
    for row in report['tools'].values(): assert identity(row['path']) == row
    for row in report['commands']:
        assert row['returncode'] == 0
        for key in ('stdout', 'stderr'): assert identity(row[key]['path']) == row[key]
    for label in ('original-104-saved', 'original-pair-saved'):
        assert json.loads((output / (label + '.stdout')).read_bytes())['status'] in ('BUILT', 'COMPILED')
        assert not (output / (label + '.stderr')).read_bytes()
    assert report['sealed_inputs'] == dict(objects=105, object_sha256=hashes, seals=15, observer_seals=15)
    assert report['guest_executions'] == report['subject_entry_calls'] == report['physical_page_writes'] == report['live_grants'] == 0
    assert report['runtime_qualified'] is report['default_profile_changed'] is False
    assert report['legacy_claim_retyped'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['output_files'] == output_files(output)
    return report


def build(output, prior_report, pair_report):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output), variant='production',
        guest_executions=0, subject_entry_calls=0, runtime_qualified=False, physical_page_writes=0,
        live_grants=0, legacy_claim_retyped=False, default_profile_changed=False, full_linux_acceptance='HOLD')
    try:
        base, base_id = predecessor(prior_report, output=output)
        pair, pair_id = pair_native(pair_report, output=output)
        paths, hashes, shared = selected_objects(base, pair)
        report.update(predecessor=base_id, pair_native=pair_id, shared_original_providers=shared,
            native_objects=dict(paths=paths, sha256=hashes), contract=contract(),
            binder_derivations=binder_derivations(), linker_derivation=lease.linker_binding(), commands=[],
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
            report['sealed_inputs'] = dict(objects=105, object_sha256=native['sha256'], seals=native['seals'], observer_seals=boot['seals'])
        assert not prior.command(output, 'undefined', [report['tools']['nm']['path'], '-u', linked], commands).strip()
        prior.command(output, 'convert', [report['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image], commands)
        executable = dict(linked=identity(linked), image=identity(image), observer=identity(observer),
            linker=identity(LINKER), executable_binding=native_image_binding(paths, hashes, linked, image))
        physical, bound = physical_and_transport(executable, base, 'production')
        report.update(executable=executable, physical_binding=physical, lease_binding=bound,
            pair_binding=pair_transport_binding(executable, base, physical, bound),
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
    for name in ('prior-report', 'pair-report', 'output', 'verify-report'): parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_report: report = verify(args.verify_report)
    else:
        assert args.prior_report and args.pair_report and args.output
        report = build(args.output, args.prior_report, args.pair_report)
    print(json.dumps(dict(status=report['status'], native_objects=105,
        kernel_end=report['physical_binding']['symbols']['__kernel_end'],
        required_stack_bytes=report['boot_stack']['required_stack_bytes']), sort_keys=True))


# Exact inventory/geometry derivations are inserted below before execution.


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
    assert len(native_rows) == 105 and sum(len(row["relocations"]) for row in native_rows) == 135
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
        whole_native_metadata=metadata_rows,metadata_inventory=inventory,native_objects=105,
        native_external_call_sites=135,preserved_original_objects=104,added_unique_objects=1,
        shared_provider_objects=2,unified_mixed_profile_gate_claimed=False)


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
    assert s['workspace_lease_request_end'] == 0x4e6080 and s['__kernel_end'] == 0x501000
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


def derived_bindings_complete():
    """Keep the exact final copied function bounded for source comparison."""
    return True


if __name__ == '__main__':
    main()
