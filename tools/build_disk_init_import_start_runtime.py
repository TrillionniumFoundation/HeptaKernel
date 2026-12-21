#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a separate import-start image from an unchanged runtime101 graph."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import re
import struct
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start image qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import build_disk_init_runtime as previous
import disk_init_import_start_runtime_build_support as native
import disk_init_import_start_runtime_binding as importing
import author_disk_init_import_start_boot as author
SCHEMA = 'heptakernel.disk-init-import-start-runtime-build.v1'
BOOT, LINKER = author.TARGET, previous.LINKER
sha, identity, elf = previous.sha, previous.identity, previous.elf
write_json = previous.write_json
CALLS = {name:value for name,value in previous.CALLS.items() if name not in ('import_prepare', 'import')}
CALLS['import_start'] = native.EXPORT
RETAINED_BINDINGS = {'native_'+name+'_binding': name+'_binding' for name in (
    'fault_publish', 'exit_publish', 'callback_observe', 'callback_dispatch', 'exec_start',
    'paging', 'paging_start', 'stop_report', 'activation_start', 'paging_activate',
    'descriptor_start', 'device_prepare', 'syscall_start', 'boot_policy', 'stack',
    'context_start', 'pages_start', 'pages_start_alias', 'timer', 'memory_admit',
    'memory_start', 'pmm', 'user_memory_claim', 'loader_alias_retire', 'anonymous', 'anon_start')}
RETAINED_BINDINGS['native_pic_mask_binding'] = 'pic_binding'


def retained_binding_inventory():
    """Require every original transport check to have an explicit successor."""
    tree = ast.parse(Path(previous.__file__).read_bytes())
    verifier = next(row for row in tree.body if isinstance(row, ast.FunctionDef) and row.name == 'verify_runtime')
    found = {}
    for row in ast.walk(verifier):
        if not isinstance(row, ast.Assert) or not isinstance(row.test, ast.Compare): continue
        test = row.test
        if not isinstance(test.left, ast.Call) or not isinstance(test.left.func, ast.Name): continue
        if len(test.comparators) != 1 or len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq): continue
        right = test.comparators[0]
        if not (isinstance(right, ast.Subscript) and isinstance(right.value, ast.Name)
                and right.value.id == 'report' and isinstance(right.slice, ast.Constant)
                and isinstance(right.slice.value, str) and right.slice.value.endswith('_binding')): continue
        assert right.slice.value not in found
        found[right.slice.value] = test.left.func.id
    assert found == {**RETAINED_BINDINGS, 'physical_binding': 'physical_binding',
        'native_call_binding': 'call_binding', 'native_import_prepare_binding': 'import_prepare_binding'}
    assert len(RETAINED_BINDINGS) == 27
    return found


def own_source_paths():
    """Fixed image/checker inputs; consumer imports cannot extend this set."""
    author.check();retained_binding_inventory()
    return sorted(set(previous.runtime_source_paths()) | set(importing.source_paths()) |
                  native.component.python_closure([Path(__file__)]) |
                  {Path(__file__).resolve(), Path(author.__file__).resolve(), author.ORIGINAL, BOOT,
                   ROOT/'tests/test_disk_init_import_start_boot.py',
                   ROOT/'docs/native-disk-init-import-start-runtime.md'})


def source_closure(old, built, bootstrap):
    """Join already authenticated producer maps and every fixed image input.

    The native producer uses absolute keys; the image and bootstrap producers
    use repository-relative keys. Every row must resolve to the same live file
    before normalizing its key. Neither ambient modules nor report-supplied
    exclusions can change this exact union.
    """
    merged, roles = {}, {}
    maps = {'predecessor_runtime': old['source_inputs'], 'native102': built['source_inputs'],
            'bootstrap': bootstrap['source_inputs'],
            'image': {str(path): identity(path) for path in own_source_paths()}}
    for role, rows in maps.items():
        selected = []
        for name, row in rows.items():
            key = Path(name)
            path = (key if key.is_absolute() else ROOT/key).resolve()
            assert path.is_relative_to(ROOT) and path.is_file(), (role, name)
            relative = str(path.relative_to(ROOT))
            assert name == (str(path) if key.is_absolute() else relative)
            assert row == identity(path), (role, relative)
            assert relative not in merged or merged[relative] == row, ('source conflict', role, relative)
            merged[relative] = row;selected.append(relative)
        assert len(selected) == len(set(selected))
        roles[role] = sorted(selected)
    required = {str(path.relative_to(ROOT)) for path in own_source_paths()}
    assert required <= set(merged)
    return dict(sorted(merged.items())), roles


def read_identity(row):
    assert identity(row['path']) == row
    return json.loads(Path(row['path']).read_bytes())


def predecessor(report_path, native_report_path):
    report_path, native_report_path = Path(report_path).resolve(), Path(native_report_path).resolve()
    receipt, native_receipt = identity(report_path), identity(native_report_path)
    old = previous.verify_runtime(report_path)
    assert old['status'] == 'BUILT' and old['native_linked_object_count'] == 101
    assert old['all_sources_and_tools_reread'] is True and 'artifact_manifest' in old
    built = native.verify_build(native_report_path)
    assert native_report_path == Path(built['output']).resolve()/'report.json'
    original_native = native.read_preserved_runtime(built)
    assert original_native == old['native'], 'native102 does not share this actual runtime101 graph'
    assert built['object_paths'][:101] == old['native']['object_paths']
    assert built['object_sha256'][:101] == old['native']['object_sha256']
    assert identity(report_path) == receipt and identity(native_report_path) == native_receipt
    return old, built, receipt, native_receipt


def retained_contract(original):
    measured = {'schema', 'status', 'output', 'runtime_qualified', 'full_linux_acceptance',
        'native', 'executable', 'source_inputs', 'tools', 'closed_ordinary_graphs',
        'native_linked_object_count', 'resource_layout', 'assembly_commands',
        'image_frozen_monotonic_ns', 'all_sources_and_tools_reread', 'artifact_manifest', 'error'}
    return {name:value for name,value in original.items() if name not in measured
            and not name.endswith(('_binding', '_proof', '_proof_file'))}


def call_binding(linked, image, symbols):
    assert len(CALLS) == len(set(CALLS.values())) == 24
    images = [elf(Path(path).read_bytes()) for path in (linked, image)]
    result = {}
    for name, target in CALLS.items():
        called, returned = symbols[name+'_call_site'], symbols[name+'_call_return']
        assert returned == called + 5
        wanted = b'\xe8' + struct.pack('<i', symbols[target] - returned)
        for parsed in images:
            text = parsed['sections']['.text']
            assert parsed['symbols'][target]['value'] == symbols[target]
            at = called - text['address'];assert 0 <= at and at + 5 <= text['size']
            assert text['data'][at:at+5] == wanted
        result[name] = dict(call_site=called, return_site=returned, target=symbols[target],
            target_symbol=target, bytes_hex=wanted.hex(), sha256=sha(wanted))
    assert 'import_prepare_call_site' not in symbols and 'import_call_site' not in symbols
    return result


def image_bindings(linked, bootstrap_report):
    executable, image = linked['linked']['path'], linked['image']['path']
    physical = previous.physical_binding(executable)
    symbols = physical['symbols']
    result = dict(physical_binding=physical, native_call_binding=call_binding(executable, image, symbols))
    for name, function in RETAINED_BINDINGS.items():
        result[name] = getattr(previous, function)(executable, image, symbols)
    result['native_import_start_binding'] = importing.bind(executable, image,
        bootstrap_report=bootstrap_report, native_binding=linked['executable_binding'], physical=physical)
    return result


def stack_proofs(linked, physical):
    result = dict(
        boot_stack_proof=previous.boot_stack.prove(linked, physical['symbols']),
        fault_stack_proof=previous.fault_stack.prove(linked, physical, expected_capture_kind='hia-fault-publish-v1'),
        syscall_exit_stack_proof=previous.syscall_exit_stack.prove(linked, physical,
            expected_exit_kind='hia-exit-publish-v1', expected_callback_kind='hia-callback-observe-v1',
            expected_dispatch_kind='hia-callback-dispatch-v1'),
        callback_finish_stack_proof=previous.callback_finish_stack.prove(linked, physical))
    assert result['boot_stack_proof']['candidate_only'] is False
    assert result['fault_stack_proof']['fatal_path_kind'] == 'hia-stop-start-v1'
    for name, capacity in (('boot_stack_proof', 65536), ('fault_stack_proof', 16384),
                           ('syscall_exit_stack_proof', 262144), ('callback_finish_stack_proof', 262144)):
        proof = result[name]
        assert proof['status'] == 'PASS' and proof['configured_stack_bytes'] == capacity
        assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
        assert proof['required_stack_bytes'] <= capacity
    return result


def check_frozen_sources(report, old, built, bootstrap):
    sources, roles = source_closure(old, built, bootstrap)
    assert report['source_inputs'] == sources
    assert report['source_roles'] == roles
    for name, row in report['source_inputs'].items():
        assert identity(ROOT/name) == row
        raw = (Path(report['output'])/'inputs'/name).read_bytes()
        assert (len(raw), sha(raw)) == (row['bytes'], row['sha256'])


def verify_runtime(report_or_path, *, allow_building=False):
    if allow_building:
        assert isinstance(report_or_path, dict)
    if isinstance(report_or_path, (str, Path)):
        path = Path(report_or_path).resolve();report = json.loads(path.read_bytes())
        assert path.parent == Path(report['output']).resolve()
    else:
        report = report_or_path
    assert report['schema'] == SCHEMA
    if allow_building:
        assert report['status'] == 'BUILDING'
    else:
        assert report['status'] == 'BUILT' and report['all_sources_and_tools_reread'] is True
        assert 'artifact_manifest' in report
    assert report['runtime_qualified'] is report['default_runtime_selected'] is False
    assert report['native_executions'] == report['guest_executions'] == 0
    assert report['full_linux_acceptance'] == 'HOLD'
    assert report['bootstrap_derivation'] == author.check()
    read_identity(report['predecessor_runtime_report']);read_identity(report['native_report'])
    old, built, old_id, native_id = predecessor(report['predecessor_runtime_report']['path'], report['native_report']['path'])
    assert old_id == report['predecessor_runtime_report'] and native_id == report['native_report']
    assert report['native'] == built and report['retained_runtime_contract'] == retained_contract(old)
    assert report['native_linked_object_count'] == built['linked_object_count'] == 102
    assert report['closed_ordinary_graphs'] == built['ordinary_graph_sizes']
    assert report['resource_layout'] == previous.resource_layout.binding()
    assert report['retained_binding_inventory'] == retained_binding_inventory()
    assert report['import_start_owned_by_hia'] is report['original_101_objects_preserved'] is True
    assert report['assembly_direct_import_prepare_calls'] == report['assembly_direct_import_calls'] == 0
    assert report['assembly_call_sites'] == 24
    assert report['stack_capacities'] == dict(boot=65536, fault=16384, syscall=262144, irq=262144)
    bootstrap = read_identity(report['bootstrap_report'])
    assert bootstrap['status'] == 'PASS' and bootstrap['runtime_qualified'] is False
    assert bootstrap['assembled_objects'] == 2 and bootstrap['rejected_controls'] == 7
    assert importing.verify_bootstrap(report['bootstrap_report']['path'])[0]['report'] == report['bootstrap_report']
    check_frozen_sources(report, old, built, bootstrap)
    assert set(report['tools']) == {'as', 'ld', 'nm', 'objcopy', 'objdump', 'python'}
    for row in report['tools'].values(): assert identity(row['path']) == row
    for name in ('ld', 'nm', 'objcopy'):
        assert report['tools'][name] == built['tools'][name]
    linked = report['executable']
    for name in ('linked', 'image', 'observer', 'linker'):
        assert identity(linked[name]['path']) == linked[name]
    assert linked['sealed_inputs']['objects'] == 102
    assert linked['sealed_inputs']['object_sha256'] == built['object_sha256']
    assert linked['sealed_inputs']['seals'] and linked['sealed_inputs']['observer_seals']
    assert linked['linker'] == identity(LINKER)
    assembly_source = Path(report['output'])/'inputs'/BOOT.relative_to(ROOT)
    assert report['assembly_source'] == identity(assembly_source)
    assert assembly_source.read_bytes() == BOOT.read_bytes()
    assert report['tools']['as'] == bootstrap['tools']['assembler']
    assert identity(bootstrap['objects']['candidate']['path']) == bootstrap['objects']['candidate']
    assert Path(linked['observer']['path']).read_bytes() == Path(bootstrap['objects']['candidate']['path']).read_bytes()
    assert native.linked_binding(built, linked['linked']['path'], linked['image']['path']) == linked['executable_binding']
    for name, value in image_bindings(linked, report['bootstrap_report']['path']).items():
        assert report[name] == value, name
    for name, value in stack_proofs(linked, report['physical_binding']).items():
        assert report[name] == value, name
        assert read_identity(report['stack_proof_files'][name]) == value
    assert 'native_import_prepare_binding' not in report
    if 'artifact_manifest' in report:
        row = report['artifact_manifest'];raw = Path(row['path']).read_bytes()
        assert Path(row['path']).resolve() == Path(report['output']).resolve()/'artifact-manifest.json'
        assert sha(raw) == row['sha256']
        files = json.loads(raw);assert len(files) == row['files']
        assert row['all_artifacts_reread'] is True
        present = set()
        for path in Path(report['output']).rglob('*'):
            assert not path.is_symlink(), path
            if path.is_file() and path.name not in ('report.json', 'artifact-manifest.json'):
                present.add(str(path.relative_to(report['output'])))
        assert present == set(files)
        for name, item in files.items():
            path = (Path(report['output'])/name).resolve()
            assert path.is_relative_to(Path(report['output']).resolve())
            assert name == str(path.relative_to(Path(report['output']).resolve()))
            data = path.read_bytes()
            assert item == dict(bytes=len(data), sha256=sha(data))
    return report


def build(output, *, predecessor_runtime_report, native_report, bootstrap_report):
    output = Path(output).resolve();output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output), runtime_qualified=False,
        default_runtime_selected=False, native_executions=0, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        old, built, old_id, native_id = predecessor(predecessor_runtime_report, native_report)
        bootstrap_id = identity(bootstrap_report)
        bootstrap = read_identity(bootstrap_id)
        assert importing.verify_bootstrap(bootstrap_id['path'])[0]['report'] == bootstrap_id
        sources, roles = source_closure(old, built, bootstrap)
        for name, row in sources.items():
            raw = (ROOT/name).read_bytes();assert sha(raw) == row['sha256']
            target = output/'inputs'/name;target.parent.mkdir(parents=True, exist_ok=True);target.write_bytes(raw)
        tools = {name:identity(previous.executable(name)) for name in ('as', 'ld', 'nm', 'objcopy', 'objdump')}
        tools['python'] = identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources, source_roles=roles, tools=tools, bootstrap_report=bootstrap_id,
            predecessor_runtime_report=old_id, native_report=native_id)
        write_json(output/'report.json', report)
        commands = [];observer = output/'runtime.o'
        assembly_source = output/'inputs'/BOOT.relative_to(ROOT)
        bootstrap = read_identity(bootstrap_id)
        assert bootstrap['status'] == 'PASS' and bootstrap['tools']['assembler'] == tools['as']
        previous.command(output, 'assemble', [tools['as']['path'], '--64', '-o', observer, assembly_source], commands)
        assert identity(bootstrap['objects']['candidate']['path']) == bootstrap['objects']['candidate']
        assert observer.read_bytes() == Path(bootstrap['objects']['candidate']['path']).read_bytes()
        disassembly = previous.command(output, 'disassembly', [tools['objdump']['path'], '-dr', observer], commands).decode()
        previous.check_assembly_disassembly(disassembly, observer)
        undefined = previous.command(output, 'undefined', [tools['nm']['path'], '-u', observer], commands)
        expected = set(CALLS.values()) | {'native_syscall_capture', 'native_disk_init_irq_user',
                   'native_disk_init_timer_irq', '__kernel_start', '__kernel_end'}
        assert {line.split()[-1].decode() for line in undefined.splitlines()} == expected
        for target in CALLS.values():
            assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(target)+r'-', disassembly)) == 1
        assert all(word not in BOOT.read_text() for word in ('SCENARIO', 'CALL_COUNT', 'isa-debug-exit', '.incbin'))
        linked = native.link_native(output, observer, LINKER, built)
        measured = image_bindings(linked, bootstrap_id['path'])
        proofs = stack_proofs(linked, measured['physical_binding']);proof_files = {}
        for name, proof in proofs.items():
            path = output/(name+'.json');write_json(path, proof);proof_files[name] = identity(path)
        report.update(predecessor_runtime_report=old_id, native_report=native_id, native=built,
            retained_runtime_contract=retained_contract(old), native_linked_object_count=102,
            closed_ordinary_graphs=built['ordinary_graph_sizes'], bootstrap_derivation=author.check(),
            executable=linked, resource_layout=previous.resource_layout.binding(),
            retained_binding_inventory=retained_binding_inventory(), import_start_owned_by_hia=True,
            original_101_objects_preserved=True, assembly_direct_import_prepare_calls=0,
            assembly_direct_import_calls=0, assembly_call_sites=24,
            stack_capacities=dict(boot=65536, fault=16384, syscall=262144, irq=262144),
            assembly_commands=commands, assembly_source=identity(assembly_source), stack_proof_files=proof_files,
            image_frozen_monotonic_ns=time.monotonic_ns(), **measured, **proofs)
        verify_runtime(report, allow_building=True)
        assert identity(bootstrap_id['path']) == bootstrap_id
        report.update(status='BUILT', all_sources_and_tools_reread=True,
            artifact_manifest=previous.artifact_manifest(output))
        verify_runtime(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error));raise
    finally:
        write_json(output/'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--predecessor-runtime-report', type=Path)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--bootstrap-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        report = verify_runtime(args.verify_only)
        print(json.dumps(dict(status='VERIFIED', runtime_qualified=False, image=report['executable']['image'])))
        return
    if any(getattr(args, name) is None for name in ('predecessor_runtime_report', 'native_report', 'bootstrap_report', 'output')):
        parser.error('building requires the actual predecessor, native102 and bootstrap reports and a new output')
    report = build(args.output, predecessor_runtime_report=args.predecessor_runtime_report,
        native_report=args.native_report, bootstrap_report=args.bootstrap_report)
    print(json.dumps(dict(status=report['status'], runtime_qualified=False, image=report['executable']['image'])))


if __name__ == '__main__':
    main()
