#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the real prepared frame/VFS graph and measure its complete native stack.

The component is not an installed runtime. Separate native object pages let a
host observer disable both real privilege terminals before refusal-path calls.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared frame component binding requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_prepared_anon_start_v1_stack as previous
import disk_init_prepared_shared_vm_frame_v1_build_support as frame
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records, bundle
from hia_object_snapshot import sealed_objects, verify_originals

cold, base, stack = previous.cold, previous.base, previous.stack
identity, sha, write_json = frame.identity, frame.sha, frame.write_json
SCHEMA = 'heptakernel.prepared-shared-vm-frame-component-stack.v1'
RETAINED105_SHA256 = 'f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47'
RETAINED_COLD_SHA256 = 'ea9010be48036375faf28dcf2b4f33e098e1971743f38e9a2d86c67fdf2e1331'
PAGE_BYTES = 4096
TERMINALS = ('native_disk_init_anon_publish', 'native_disk_init_anon_zero')
ENTRY_CAPACITIES = {**previous.ENTRY_CAPACITIES, frame.author.PUBLIC: 262144}


def source_paths(old, compiled):
    # Both input readers have already checked their exact current source sets.
    return sorted({ROOT / name for report in (old, compiled) for name in report['source_inputs']} |
                  {Path(__file__).resolve()})


def reread_identities(value):
    """Recursively check retained file and report identities, without execution."""
    checked, reports = {}, set()
    def visit(item):
        if isinstance(item, list):
            for child in item: visit(child)
        elif isinstance(item, dict):
            if {'path', 'sha256', 'bytes'} <= set(item):
                path = Path(item['path'])
                assert path.is_absolute() and path.is_file() and not path.is_symlink()
                if str(path) not in checked: checked[str(path)] = identity(path)
                for key in ('bytes', 'sha256', *(['mode'] if 'mode' in item else [])):
                    assert checked[str(path)][key] == item[key], (str(path), key)
                if path.name == 'report.json' and str(path) not in reports:
                    reports.add(str(path)); visit(json.loads(path.read_bytes()))
            for child in item.values(): visit(child)
    visit(value)
    return dict(files=len(checked), reports=len(reports),
                identity_sha256=sha(json.dumps(checked, sort_keys=True).encode()))


def retained_cold(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    assert sha(raw) == RETAINED_COLD_SHA256, 'unsupported retained cold receipt'
    report = json.loads(raw)
    assert report['schema'] == previous.SCHEMA and report['status'] == 'PASS'
    assert (report['native_object_count'], report['ordinary_objects'], report['real_privileged_terminal_objects'],
            report['vm_objects'], report['cold_objects']) == (17, 13, 2, 1, 1)
    assert path == Path(report['output']) / 'report.json'
    assert set(report['source_inputs']) == {str(p.relative_to(ROOT)) for p in previous.source_paths()}
    for name, row in report['source_inputs'].items():
        for p in (ROOT / name, Path(report['output']) / 'inputs' / name):
            current = identity(p)
            for key in ('bytes', 'sha256', 'mode'): assert current[key] == row[key], (name, key)
    custody = reread_identities(report)
    paths = [row['path'] for row in report['objects']]
    binding, unused = previous.whole_bindings(paths, [Path(p).read_bytes() for p in paths], report['linked']['path'])
    assert binding == report['binding'], 'retained cold native text or metadata changed'
    assert report['subject_native_calls'] == report['privileged_executions'] == report['guest_executions'] == 0
    assert not report['complete_outer_runtime_stack_proved']
    return report, custody


def object_symbols(raw):
    parsed = elf(raw)
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    text = parsed['sections']['.text']
    assert text['index'] == 1 and text['type'] == 1 and text['flags'] == 6 and text['size'] > 0
    assert all(not row['size'] or name == '.rela.text'
               for name, row in parsed['sections'].items() if row['type'] in (4, 9))
    exports = {name for name, row in parsed['symbols'].items() if row['info'] == 18 and row['section'] == 1}
    imports = {name for name, row in parsed['symbols'].items() if row['info'] >> 4 == 1 and row['section'] == 0 and name}
    assert exports
    return parsed, exports, imports


def retained_vfs(path):
    path = Path(path).resolve(); manifest = json.loads(path.read_bytes())
    original_path = path.parent / 'original-runtime105-report.json'; raw = original_path.read_bytes()
    assert sha(raw) == RETAINED105_SHA256 == manifest['original_report_sha256']
    original = json.loads(raw); inventory = original['inventory_extension']
    assert original['schema'] == 'heptakernel.disk-init-user-entry-runtime-build.v1'
    assert original['status'] == 'BUILT' and original['native_linked_object_count'] == 105
    assert len(inventory['object_paths']) == len(inventory['object_sha256']) == 105
    assert manifest['schema'] == 'heptakernel.retained105-exact-object-extraction.v1'
    assert manifest['status'] == 'EXTRACTED' and manifest['objects_count'] == len(manifest['objects']) == 105
    selected, all_names = [], set()
    for index, row in enumerate(manifest['objects']):
        assert row['index'] == index and row['original_path'] == inventory['object_paths'][index]
        assert row['sha256'] == inventory['object_sha256'][index]
        p = path.parent / 'objects' / f'{index:03d}.o'; actual = identity(p)
        assert actual['bytes'] == row['bytes'] and actual['sha256'] == row['sha256']
        unused, exports, imports = object_symbols(p.read_bytes())
        assert exports == set(row['exports']) and imports == set(row['imports'])
        assert not all_names.intersection(exports), 'duplicated retained export'
        all_names.update(exports)
        if index < 32: selected.append(str(p))
    records = [record for p in selected for record in abi_records(p)]
    # Runtime105 retains the combined ELF plan/pages object at slot29.
    assert len(records) == 70 and sum(r['calls'] for r in records if r['kind'] == 1) == 47
    assert all(r['contract'] == 1 and not r['effects'] & 16 for r in records)
    assert 'native_vfs_frame_bridge' in object_symbols(Path(selected[26]).read_bytes())[1]
    return selected, dict(manifest=identity(path), original_report=identity(original_path),
                         original_objects=105, selected_objects=32, complete_original_inventory_reread=True)


def select_objects(old, compiled, vfs):
    objects = old['objects']
    assert object_symbols(Path(objects[15]['path']).read_bytes())[1] == set(frame.prepared.EXPORT_SIGNATURES)
    paths = [r['path'] for r in objects[:13]] + vfs + [objects[13]['path'], objects[14]['path'],
        compiled['object']['path'], objects[16]['path']]
    assert len(paths) == len(set(paths)) == 49
    labels = [f'prepared-ordinary-{i}' for i in range(13)] + [f'retained-vfs-{i}' for i in range(32)] + [
        'real-heap-publisher', 'original-zero', 'prepared-vm-frame', 'prepared-cold-caller']
    exports, imports = {}, []
    for index, p in enumerate(paths):
        unused, provided, needed = object_symbols(Path(p).read_bytes())
        for name in provided:
            assert name not in exports, ('duplicate native export', name)
            exports[name] = index
        imports.extend((index, name) for name in sorted(needed))
    for index, name in imports: assert name in exports, ('unresolved native import', index, name)
    assert len(exports) == 56 and exports['native_disk_init_combined_ownership'] == 3
    assert exports[frame.author.PUBLIC] == 47 and exports[cold.author.EXPORT] == 48
    assert all(exports[name] == 47 for name in frame.prepared.EXPORT_SIGNATURES)
    assert [exports[name] for name in TERMINALS] == [45, 46]
    records = [record for p in paths[:45] for record in abi_records(p)]
    assert len(records) == 88 and all(r['contract'] == 1 and not r['effects'] & 16 for r in records)
    ordinary_exports = {r['name']: r for r in records if r['kind'] == 2}
    for incoming in (r for r in records if r['kind'] == 1):
        outgoing = ordinary_exports[incoming['name']]
        for key in ('parameters', 'result', 'effects', 'register_words', 'contract'):
            assert incoming[key] == outgoing[key], (incoming['name'], key)
    vm_binding = frame.contract.bind_ordinary_providers(compiled['contract'], records)
    assert len(vm_binding) == 10
    contract = cold.contract.inspect_object(Path(paths[-1]).read_bytes(), imports=cold.IMPORTS, exports=cold.EXPORTS)
    bindings = []
    for name, providers, expected in ((cold.author.PREPARE, records, 1),
                                    (cold.author.TERMINAL, compiled['contract']['records'], 3)):
        incoming = [r for r in contract['records'] if r['kind'] == 1 and r['name'] == name]
        outgoing = [r for r in providers if r['kind'] == 2 and r['name'] == name]
        assert len(incoming) == len(outgoing) == 1
        assert incoming[0]['contract'] == 11 and outgoing[0]['contract'] == expected
        for key in ('parameters', 'result', 'effects', 'register_words'):
            assert incoming[0][key] == outgoing[0][key], (name, key)
        bindings.append(dict(name=name, caller_contract=11, provider_contract=expected, provider_index=exports[name]))
    return paths, labels, dict(exports=exports, imports=[dict(caller=i, name=n, provider=exports[n]) for i, n in imports],
        vm_ordinary=vm_binding, cold_providers=bindings, unique_combined_owner=True, standalone_coordinator_excluded=True)


def linker_script(paths):
    assert paths and all(str(p).startswith('/proc/self/fd/') and str(p).rsplit('/', 1)[1].isdigit() for p in paths)
    lines = ['SECTIONS { .text : {']
    for p in paths: lines.extend(('  . = ALIGN(4096);', f'  {p}(.text)'))
    lines.extend(('  . = ALIGN(4096);', '} } INSERT BEFORE .text;'))
    return ('\n'.join(lines) + '\n').encode()


def whole_bindings(paths, payloads, labels, linked):
    assert len(paths) == len(payloads) == len(labels) == 49
    raw = Path(linked).read_bytes(); parsed = elf(raw); text = parsed['sections']['.text']
    assert struct.unpack_from('<HHI', raw, 16) == (3, 62, 1) and struct.unpack_from('<Q', raw, 24)[0] == 0
    for name in ('.rela.dyn', '.rela.plt', '.init', '.fini', '.init_array', '.fini_array'):
        assert name not in parsed['sections'] or parsed['sections'][name]['size'] == 0, name
    assert text['address'] % PAGE_BYTES == text['size'] % PAGE_BYTES == 0
    bound = base.linked_object_bindings(payloads, linked)
    spans, page_spans, expected = [], [], set()
    for index, (p, payload, row, label) in enumerate(zip(paths, payloads, bound, labels, strict=True)):
        unused, names, imports = object_symbols(payload)
        assert not expected.intersection(names); expected.update(names)
        at, size = row['base'], row['text_bytes']
        assert at % PAGE_BYTES == 0 and row['object_sha256'] == sha(payload)
        addresses = {name: parsed['symbols'][name]['value'] for name in names}
        assert all(at <= value < at + size for value in addresses.values())
        offset = at - text['address']
        assert cold.ordinary.executable_bytes(raw, at, size) == text['data'][offset:offset + size]
        pages = (size + PAGE_BYTES - 1) // PAGE_BYTES * PAGE_BYTES
        assert at + pages <= text['address'] + text['size']
        spans.append([at, at + size]); page_spans.append([at, at + pages])
        row.update(index=index, component=label, object=identity(p), exports=addresses,
                   actual_RX_segment_checked=True, guard_start=at, guard_bytes=pages)
    ordered = sorted(page_spans)
    assert all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), 'object pages overlap'
    actual = {name for name, row in parsed['symbols'].items() if row['info'] == 18 and row['section'] == text['index']}
    assert actual == expected and len(actual) == 56
    assert sum(len(row['relocations']) for row in bound) == 73
    metadata = {'.hia.abi': b''.join(elf(p)['sections']['.hia.abi']['data'] for p in payloads[:45]),
                '.hia.vabi': elf(payloads[-2])['sections']['.hia.vabi']['data'],
                '.hia.pabi': elf(payloads[-1])['sections']['.hia.pabi']['data']}
    assert {name for name in parsed['sections'] if name.startswith('.hia.')} == set(metadata)
    for name, wanted in metadata.items():
        observed = parsed['sections'][name]
        assert observed['data'] == wanted and observed['flags'] == 0 and observed['type'] == 1
    vm = frame.contract.linked_binding(payloads[-2], linked, imports=frame.IMPORTS, exports=frame.EXPORTS)
    terminal = cold.contract.linked_binding(payloads[-1], linked, imports=cold.IMPORTS, exports=cold.EXPORTS)
    return dict(objects=bound, object_spans=spans, object_page_spans=page_spans,
        text_address=text['address'], text_bytes=text['size'], complete_text_sha256=sha(text['data']),
        metadata={name: dict(bytes=len(raw), sha256=sha(raw)) for name, raw in metadata.items()},
        vm_metadata=vm, cold_metadata=terminal, relocations=73, privileged_terminal_indices=[45, 46],
        privilege_terminal_pages_isolated=True, complete_ordinary_metadata_preserved=True,
        mixed_profile_native_prelink_proved=False), parsed


def measure(parsed, binding, decoder):
    section = parsed['sections']['.text']; policy = stack.load_policy()
    instructions = stack.decode(section['data'], section['address'], decoder)
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    names = {value: name for row in binding['objects'] for name, value in row['exports'].items()}
    def label(address):
        if address in names: return names[address]
        owners = [row for row in binding['objects'] if row['base'] <= address < row['base'] + row['text_bytes']]
        assert len(owners) == 1
        return owners[0]['component'] + '+' + hex(address - owners[0]['base'])
    assert policy['separate_stack_bytes']['syscall'] == 262144
    result = {}
    for export, capacity in ENTRY_CAPACITIES.items():
        analyzer = stack.Analyzer(instructions, binding['object_spans'], symbols, -1, capacity)
        bound = analyzer.function(symbols[export])
        assert bound['return_sites'] > 0 and not analyzer.handoff_sites
        inclusive = bound['bytes'] + 8
        required = inclusive * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
        result[export] = dict(export=export, address=symbols[export], function_bytes=bound['bytes'],
            external_call_return_bytes=8, with_one_call_return_bytes=inclusive,
            required_stack_bytes=required, capacity_bytes=capacity, policy_fits=required <= capacity,
            minimum_capacity_multiple=policy['minimum_capacity_multiple'],
            additional_reserve_bytes=policy['additional_reserve_bytes'], remaining_after_policy_bytes=capacity - required,
            critical_chain=[label(at) for at in bound['chain']], critical_chain_addresses=bound['chain'],
            reachable_functions=len(analyzer.functions), reachable_instructions=len(analyzer.decoded_reachable),
            synchronous_trap_sites=sorted(analyzer.trap_sites), indirect_calls=0, recursive_calls=0,
            unknown_stack_mutations=0, actual_outer_boot_or_syscall_caller_included=False)
    return result


def read_inputs(cold_path, frame_path, manifest_path):
    old, custody = retained_cold(cold_path)
    compiled = json.loads(Path(frame_path).read_bytes()); frame.verify(compiled)
    vfs, retained = retained_vfs(manifest_path)
    paths, labels, providers = select_objects(old, compiled, vfs)
    return old, compiled, paths, labels, providers, dict(cold=custody, retained105=retained)


def check(cold_component_report, frame_report, retained105_manifest, output):
    inputs = dict(cold=cold_component_report, frame=frame_report, retained105=retained105_manifest)
    old, compiled, paths, labels, providers, custody = read_inputs(*inputs.values())
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report_path = output / 'report.json'
    result = dict(schema=SCHEMA, status='CHECKING', output=str(output),
        reports={name: identity(p) for name, p in inputs.items()}, input_custody=custody,
        subject_native_calls=0, privileged_executions=0, guest_executions=0,
        privileged_subject_libraries_loaded=0, new_subject_object_compiler_invocations=0,
        complete_outer_runtime_stack_proved=False, runtime_route_installed=False,
        default_runtime_adopted=False, unified_mixed_profile_native_gate=False, full_linux_acceptance='HOLD')
    try:
        result['source_inputs'] = {str(p.relative_to(ROOT)): identity(p) for p in source_paths(old, compiled)}
        for name, row in result['source_inputs'].items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes()); target.chmod(row['mode'])
        result.update(objects=[identity(p) for p in paths], native_object_count=49,
            ordinary_objects=45, real_privileged_terminal_objects=2, vm_objects=1, cold_objects=1, providers=providers)
        result['tools'] = old['tools']; result['policy'] = identity(stack.POLICY); result['analyzer'] = identity(stack.__file__)
        core = json.loads(Path(old['reports']['prepare']['path']).read_bytes())['core']
        actual_core = identity(core['path'])
        assert all(actual_core[key] == value for key, value in core.items())
        admission = output / 'vfs-ordinary-admission'; admission.mkdir()
        gate = previous.prior.unified.admit_and_link(Path(core['path']), admission,
            list(map(Path, paths[13:45])), exported='native_vfs_frame_bridge',
            expected_object_sha256=[row['sha256'] for row in result['objects'][13:45]])
        pre = gate['prelink']
        assert (pre['code'], pre['objects'], pre['records'], pre['relocations'], pre['object_capacity']) == (0, 32, 70, 47, 32)
        assert not gate['linked']['native_observations']
        result['vfs_ordinary_gate'] = gate; result['ordinary_gate_library_loaded'] = True
        hashes = [row['sha256'] for row in result['objects']]
        linked = output / 'prepared-vm-frame-component.elf'
        with sealed_objects(paths, hashes) as snapshot:
            script = output / 'object-pages.ld'; script.write_bytes(linker_script(snapshot['paths']))
            command = [old['tools']['ld']['path'], '-shared', '--no-undefined', '-Bsymbolic',
                '-z', 'noexecstack', '--build-id=none', '-e', '0', '-T', str(script),
                '-o', str(linked), *map(str, snapshot['paths'])]
            result['link'] = dict(argv=command, attempted=True, known_return=False, script=identity(script))
            write_json(report_path, result)
            run = subprocess.run(command, capture_output=True, timeout=60, pass_fds=snapshot['descriptors'])
            stdout = output / 'link.stdout'; stderr = output / 'link.stderr'
            stdout.write_bytes(run.stdout); stderr.write_bytes(run.stderr)
            result['link'].update(known_return=True, exit_code=run.returncode, stdout=identity(stdout), stderr=identity(stderr))
            assert run.returncode == 0 and not run.stderr.strip(), run.stderr.decode(errors='replace')
            linked.chmod(0o644)
            binding, parsed = whole_bindings(paths, snapshot['payloads'], labels, linked)
            result.update(linked=identity(linked), binding=binding, sealed_snapshot=dict(object_sha256=hashes,
                seal_mask=snapshot['seals'], immutable_inputs_read_back=True, linker_consumed_same_sealed_objects=True))
            result['entries'] = measure(parsed, binding, Path(old['tools']['objdump']['path']))
            verify_originals(paths, snapshot['payloads'])
        assert all(row['policy_fits'] for row in result['entries'].values()), 'component exceeds unchanged stack policy'
        result['status'] = 'PASS'
        result['artifacts'] = {name: row for name, row in frame.prepared.tree_inventory(output).items() if name != 'report.json'}
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error)); raise
    finally: write_json(report_path, result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'PASS'
    output = Path(result['output']); inputs = result['reports']
    assert set(inputs) == {'cold', 'frame', 'retained105'}
    for row in inputs.values(): assert identity(row['path']) == row
    old, compiled, paths, labels, providers, custody = read_inputs(
        inputs['cold']['path'], inputs['frame']['path'], inputs['retained105']['path'])
    assert result['input_custody'] == custody and result['providers'] == providers
    assert result['objects'] == [identity(p) for p in paths]
    assert set(result['source_inputs']) == {str(p.relative_to(ROOT)) for p in source_paths(old, compiled)}
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert frame.prepared.relative_identity(identity(output / 'inputs' / name)) == frame.prepared.relative_identity(row)
    assert result['tools'] == old['tools']
    for row in result['tools'].values(): assert identity(row['path']) == row
    assert result['policy'] == identity(stack.POLICY) and result['analyzer'] == identity(stack.__file__)
    hashes = [row['sha256'] for row in result['objects']]
    assert result['sealed_snapshot'] == dict(object_sha256=hashes, seal_mask=15,
        immutable_inputs_read_back=True, linker_consumed_same_sealed_objects=True)
    gate = result['vfs_ordinary_gate']; pre = gate['prelink']; admission = output / 'vfs-ordinary-admission'
    assert (pre['code'], pre['objects'], pre['records'], pre['relocations'], pre['object_capacity']) == (0, 32, 70, 47, 32)
    assert pre['admitted_object_sha256'] == hashes[13:45] and not gate['linked']['native_observations']
    assert (admission / 'bundle.bin').read_bytes() == bundle([Path(p).read_bytes() for p in paths[13:45]])
    for name, key in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'), ('gate-workspace.bin', 'workspace_sha256')):
        assert sha((admission / name).read_bytes()) == pre[key]
    assert sha(Path(gate['linked']['path']).read_bytes()) == gate['linked']['shared_sha256']
    base.linked_object_bindings([Path(p).read_bytes() for p in paths[13:45]], gate['linked']['path'])
    assert identity(result['linked']['path']) == result['linked']
    binding, parsed = whole_bindings(paths, [Path(p).read_bytes() for p in paths], labels, result['linked']['path'])
    assert binding == result['binding']
    assert measure(parsed, binding, Path(result['tools']['objdump']['path'])) == result['entries']
    assert all(row['policy_fits'] for row in result['entries'].values())
    assert (result['native_object_count'], result['ordinary_objects'], result['real_privileged_terminal_objects'],
            result['vm_objects'], result['cold_objects']) == (49, 45, 2, 1, 1)
    link = result['link']; assert link['attempted'] and link['known_return'] and link['exit_code'] == 0
    for key in ('stdout', 'stderr', 'script'): assert identity(link[key]['path']) == link[key]
    assert link['stderr']['bytes'] == 0
    assert {name: row for name, row in frame.prepared.tree_inventory(output).items() if name != 'report.json'} == result['artifacts']
    for key in ('subject_native_calls', 'privileged_executions', 'guest_executions',
                'privileged_subject_libraries_loaded', 'new_subject_object_compiler_invocations'):
        assert type(result[key]) is int and result[key] == 0
    assert result['ordinary_gate_library_loaded'] is True
    for key in ('complete_outer_runtime_stack_proved', 'runtime_route_installed', 'default_runtime_adopted',
                'unified_mixed_profile_native_gate'): assert result[key] is False
    assert result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('cold-component-report', 'frame-report', 'retained105-manifest', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_report: result = verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert args.cold_component_report and args.frame_report and args.retained105_manifest and args.output
        result = check(args.cold_component_report, args.frame_report, args.retained105_manifest, args.output)
    print(json.dumps(dict(status=result['status'], native_objects=result['native_object_count'],
        relocations=result['binding']['relocations'],
        entries={name: row['required_stack_bytes'] for name, row in result['entries'].items()},
        subject_native_calls=0, privileged_executions=0, complete_outer_runtime_stack_proved=False)))


if __name__ == '__main__': main()
