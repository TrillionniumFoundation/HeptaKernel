#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the separate TLS callback image and require its complete static gates.

This is not the default runtime builder. No guest or privileged runtime
subject is executed. The original timer's nonzero-user-GS incompatibility
remains an explicit blocker even when every structural/stack gate passes.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS runtime static qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as original
import disk_init_tls_dispatch_runtime_build_support as native
import disk_init_tls_dispatch_binding as wiring
import check_disk_init_tls_syscall_stack as syscall_stack
import check_disk_init_tls_irq_stack as irq_stack
import disk_init_tls_mixed_prelink_support as mixed_gate

sha, identity, elf = native.sha, native.identity, native.image_elf
write_json = original.write_json
DOC = ROOT / 'docs/native-disk-init-tls-runtime-static.md'
OLD_WORKFLOW = ROOT / '.github/workflows/native-ext2-vfs-syscall.yml'
STATIC_WORKFLOW = ROOT / '.github/workflows/native-hia-tls-runtime-static.yml'
SCHEMA = 'heptakernel.disk-init-tls-runtime-static.v1'
ORIGINAL_BUILDER_SHA256 = 'a69ad1e216f4b3e205d271251c4eb14c239cfbafbb1a4a19d1997c813987ff56'
EXTRA_ARGUMENTS = ('tlscall-compiler-dir', 'kernel-buffer-compiler',
                   'kernel-tls-compiler-report', 'mixed-gate-author-root', 'mixed-gate-core-compiler')
PRESERVED_BINDINGS = {
    "native_exec_start_binding": "exec_start_binding",
    "native_import_start_binding": "import_start_binding",
    "native_import_start_snapshot_binding": "import_start_snapshot_binding",
    "native_stop_report_binding": "stop_report_binding",
    "native_stop_start_binding": "stop_start_binding",
    "native_exit_publish_binding": "exit_publish_binding",
    "native_fault_publish_binding": "fault_publish_binding",
    "native_callback_finish_binding": "callback_finish_binding",
    "native_pic_mask_binding": "pic_binding",
    "native_device_prepare_binding": "device_prepare_binding",
    "native_activation_start_binding": "activation_start_binding",
    "native_paging_activate_binding": "paging_activate_binding",
    "native_device_prepare_prerequisite_binding": "device_prepare_prerequisite_binding",
    "native_paging_binding": "paging_binding",
    "native_paging_start_binding": "paging_start_binding",
    "native_boot_policy_binding": "boot_policy_binding",
    "native_descriptor_start_binding": "descriptor_start_binding",
    "native_descriptor_start_activation_binding": "descriptor_start_activation_binding",
    "native_stack_binding": "stack_binding",
    "native_context_start_binding": "context_start_binding",
    "native_pages_start_binding": "pages_start_binding",
    "native_pages_start_alias_binding": "pages_start_alias_binding",
    "native_timer_binding": "timer_binding",
    "native_memory_admit_binding": "memory_admit_binding",
    "native_memory_start_binding": "memory_start_binding",
    "native_pmm_binding": "pmm_binding",
    "native_user_memory_claim_binding": "user_memory_claim_binding",
    "native_loader_alias_retire_binding": "loader_alias_retire_binding",
    "native_anonymous_binding": "anonymous_binding",
    "native_anon_start_binding": "anon_start_binding"
}
REPLACED_CALLBACK_BINDINGS = (
    'native_callback_observe_binding', 'native_nonblock_binding')


def source_paths():
    return sorted(set(original.runtime_source_paths()) | set(native.source_paths()) |
        set(wiring.source_paths()) | set(syscall_stack.source_paths()) |
        set(irq_stack.source_paths()) | set(mixed_gate.source_paths()) |
        {Path(__file__).resolve(), DOC, OLD_WORKFLOW, STATIC_WORKFLOW})


def source_contract():
    require_source = identity(ROOT / 'tools/build_disk_init_runtime.py')
    assert require_source['bytes'] == 189961 and require_source['sha256'] == ORIGINAL_BUILDER_SHA256
    assert len(original.CALLS) == 27 and len(PRESERVED_BINDINGS) == 30
    assert set(REPLACED_CALLBACK_BINDINGS) == {
        'native_callback_observe_binding', 'native_nonblock_binding'}
    assert all(callable(getattr(original, name)) for name in PRESERVED_BINDINGS.values())
    return dict(original_builder=require_source, original_boot=wiring.source_binding(),
        original_regression_workflow=identity(OLD_WORKFLOW),
        static_candidate_workflow=identity(STATIC_WORKFLOW),
        original_make=identity(ROOT / 'tools/disk_init_runtime.mk'),
        original_binding_functions=PRESERVED_BINDINGS,
        changed_adjacency_bindings=list(REPLACED_CALLBACK_BINDINGS),
        complete_callback_byte_contract_replaces_only_changed_adjacency=True,
        original_regression_execution_credit_inherited=False)


def timer_gs_blocker():
    source = ROOT / 'src/disk_init_timer_irq.hepta'
    row = identity(source)
    assert row['sha256'] == irq_stack.TIMER_IRQ_SHA256
    abi = json.loads((ROOT / 'compatibility/disk-init-timer-abi.json').read_bytes())
    assert abi['user_gs_base'] == 0 and abi['status']['invalid_geometry'] == 6
    return dict(id='original-timer-requires-zero-inactive-user-gs', status='OPEN',
        evidence_kind='unchanged-source-and-ABI', source=row,
        source_git_blob='ecf1208ce03dda6bab6c8d9d286df15e0dfa0957',
        timer_abi=identity(ROOT / 'compatibility/disk-init-timer-abi.json'),
        actual_original_comparison='inactive IA32_KERNEL_GS_BASE == 0',
        original_callback_refusal_status=6, original_irq_requires_callback_status=0,
        nonzero_SET_GS_timer_runtime_qualified=False,
        source_only_no_fault_probe=True, irq_disabled_to_hide_conflict=False,
        original_provider_or_admission_weakened=False,
        resolution='separate versioned timer/GS owner with actual protected hardware authority')


def require_gate(report, built):
    mixed_gate.verify(report, built)
    assert report['schema'] == 'heptakernel.disk-init-tls-mixed-prelink.v1'
    assert report['status'] == 'PASS' and report['native_gate_pass'] is True
    assert (report['object_count'], report['typed_record_count'],
            report['external_relocations']) == (7, 17, 8)
    assert report['complete_original_reference_bound'] is True
    assert report['runtime_qualified'] is False
    assert (report['actual_mixed_gate_entries'], report['positive_admissions'],
            report['inert_data_refusals']) == (31, 2, 29)
    assert report['provider_objects_loaded'] is False
    assert report['provider_object_executions'] == report['guest_executions'] == 0
    return report


def command_custody(output, commands):
    output = Path(output).resolve()
    assert len(commands) == 3
    for name, row in zip(('assembly-compile', 'assembly-disassembly', 'assembly-undefined'), commands, strict=True):
        assert row['cwd'] == str(ROOT) and row['exit'] == 0 and row['environment'] is None
        assert row['input_sha256'] is None
        for stream in ('stdout', 'stderr'):
            path = output / (name + '.' + stream)
            assert Path(row[stream]).resolve() == path
            assert sha(path.read_bytes()) == row[stream + '_sha256']
        assert not (output / (name + '.stderr')).read_bytes()
    assert json.loads((output / 'commands.json').read_bytes()) == commands


def manifest(output):
    output = Path(output).resolve()
    excluded = {output / 'report.json', output / 'artifacts.json'}
    rows = {str(path.relative_to(output)): dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
            for path in sorted(output.rglob('*')) if path.is_file() and path not in excluded}
    write_json(output / 'artifacts.json', rows)
    return dict(identity(output / 'artifacts.json'), files=len(rows))


def verify_manifest(output, receipt):
    output = Path(output).resolve()
    path = output / 'artifacts.json'
    assert identity(path) == {key: receipt[key] for key in ('path', 'bytes', 'sha256')}
    rows = json.loads(path.read_bytes())
    assert len(rows) == receipt['files']
    excluded = {output / 'report.json', path}
    actual = {str(value.relative_to(output)) for value in output.rglob('*')
              if value.is_file() and value not in excluded}
    assert actual == set(rows)
    for relative, wanted in rows.items():
        raw = (output / relative).read_bytes()
        assert wanted == dict(bytes=len(raw), sha256=sha(raw))


def call_bindings(executable, physical, callback):
    linked, image = executable['linked']['path'], executable['image']['path']
    symbols = physical['symbols']
    calls = original.call_binding(linked, image, symbols)
    assert len(calls) == 27
    for name, row in callback['tls_calls'].items():
        key = 'tls_' + name
        assert key not in calls
        site, end, target = row['address'], row['return_site'], row['target']
        assert end == site + 5 and target == symbols[row['target_name']]
        observed = []
        for path in (linked, image):
            parsed = elf(Path(path).read_bytes())
            code = native.disk.block.section_bytes_at(parsed, site, 5)
            assert len(code) == 5 and code[0] == 0xe8
            assert end + int.from_bytes(code[1:], 'little', signed=True) == target
            observed.append(code)
        assert observed[0] == observed[1]
        calls[key] = dict(call_site=site, return_site=end, target=target,
            target_symbol=row['target_name'], bytes_hex=observed[0].hex(), sha256=sha(observed[0]))
    assert len(calls) == 30
    return calls


def static_bindings(executable, physical, built, gate):
    require_gate(gate, built)
    assert original.physical_binding(executable['linked']['path']) == physical
    linked, image, symbols = executable['linked']['path'], executable['image']['path'], physical['symbols']
    assert native.linked_binding(built, linked, image) == executable['executable_binding']
    assert built['resource_profile'] == original.resource_layout.terminal_binding(
        original.resource_layout.ARENA_PROFILE)
    retained = {name: getattr(original, function)(linked, image, symbols)
                for name, function in PRESERVED_BINDINGS.items()}
    assert set(retained) == set(PRESERVED_BINDINGS)
    boot = original.boot_stack.prove(executable, symbols)
    fault = original.fault_stack.prove(executable, physical)
    syscall = syscall_stack.prove(executable, physical, built)
    irq = irq_stack.prove(executable, physical, built)
    assert boot['status'] == fault['status'] == syscall['status'] == irq['status'] == 'PASS'
    assert boot['candidate_only'] is False and boot['configured_stack_bytes'] == 65536
    assert fault['actual_publication_kind'] == 'hia-fault-publish-v1'
    assert fault['fatal_path_kind'] == 'hia-stop-start-v1' and fault['configured_stack_bytes'] == 16384
    assert syscall['actual_tls_kind'] == wiring.KIND
    assert syscall['actual_completion_kind'] == 'hia-callback-finish-v1'
    assert syscall['tls_physical_binding']['owner']['context_offset'] == 119200
    assert irq['required_inactive_user_gs_base'] == 0 and irq['compatible_with_nonzero_user_gs'] is False
    for proof in (boot, fault, syscall, irq):
        assert proof['native_regions'] == 102 and proof['runtime_qualified'] is False
        assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
        assert proof['required_stack_bytes'] == proof['maximum_stack_bytes'] * 3 + 4096
        assert proof['required_stack_bytes'] <= proof['configured_stack_bytes']
        assert proof['images'] == {key: executable[key] for key in ('linked', 'image')}
    assert fault['capture_physical_binding'] == physical['native_fault_publish_containment']
    assert syscall['completion_physical_binding'] == physical['native_callback_finish_containment']
    assert syscall['completion_whole_native_object']['object']['sha256'] == built['callback_finish']['caller']['object_sha256']
    assert syscall['normal_callback_ret_bound'] is True
    assert syscall['completion_binding']['derived_before_ret_bytes'] == 168
    assert syscall['completion_binding']['derived_after_ret_bytes'] == 160
    calls = call_bindings(executable, physical, syscall['callback'])
    return dict(original_control_bindings=retained, native_call_binding=calls,
        complete_tls_callback_binding=syscall['callback'],
        complete_tls_physical_binding=syscall['tls_physical_binding'],
        changed_adjacency_replacements={name: dict(
            versioned_contract=wiring.KIND,
            exact_callback_byte_binding=syscall['callback'],
            original_operation_and_argument_obligations_retained=True)
            for name in REPLACED_CALLBACK_BINDINGS},
        resource_layout=original.resource_layout.binding(),
        boot_stack_proof=boot, fault_stack_proof=fault,
        syscall_stack_proof=syscall, irq_stack_proof=irq,
        native_mixed_gate_receipt_kept_separate=True,
        four_stack_extents=dict(boot=65536, fault=16384, syscall=262144, irq=262144),
        whole_image_native_object_count=102, original_native_objects_preserved=98,
        direct_call_sites=30, original_direct_call_sites=27,
        original_runtime_matrix_execution_still_required=True,
        actual_runtime_or_guest_execution_credit=False,
        known_semantic_blockers=[timer_gs_blocker()])


def verify_runtime(report_or_path):
    """Reread all native admission, control/physical bindings and stack proofs."""
    if isinstance(report_or_path, (str, Path)):
        report_path = Path(report_or_path).resolve()
        report = json.loads(report_path.read_bytes())
        assert report_path.parent == Path(report['output']).resolve()
    else:
        report = report_or_path
    assert report['schema'] == SCHEMA and report['status'] in ('BUILDING', 'STATIC_BUILT')
    output = Path(report['output']).resolve()
    for name in ('runtime_qualified', 'default158_qualified', 'default_kernel_replacement',
                 'nonzero_SET_GS_timer_runtime_qualified', 'original_runtime_matrix_execution_credit'):
        assert report[name] is False
    for name in ('source_only_default_assembly_preserved', 'static_image_only',
                 'native_gate_admission_required', 'native_gate_admission_pass',
                 'original_executable_binding_not_augmented',
                 'original_context_and_callback_physical_views_required',
                 'exact_callback_source_and_machine_bytes_required',
                 'complete_actual_provider_stack_graph_required',
                 'old_boot_fault_checkers_unchanged', 'separate_original_irq_stack_observer'):
        assert report[name] is True
    assert report['full_linux_acceptance'] == 'HOLD'
    assert report['runtime_subject_calls'] == report['privileged_host_executions'] == \
        report['guest_boots'] == report['changed_image_executions'] == 0
    assert (report['native_linked_object_count'], report['prior_native_object_count'],
            report['top_level_native_call_sites'], report['prior_top_level_native_call_sites']) == (102, 98, 30, 27)
    assert report['source_contract'] == source_contract()
    assert report['known_semantic_blockers'] == [timer_gs_blocker()]
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for relative, row in report['source_inputs'].items():
        raw = (ROOT / relative).read_bytes()
        assert identity(ROOT / relative) == row
        assert (output / 'inputs' / relative).read_bytes() == raw
    assert set(report['tools']) == {'cc','ld','nm','objcopy','objdump','python'}
    for row in report['tools'].values():
        assert identity(row['path']) == row
    built = report['native']
    native.verify_build(built)
    assert built['linked_object_count'] == 102
    assert report['closed_ordinary_graphs'] == built['ordinary_graph_sizes']
    assert Path(report['native_report']['path']).resolve() == output / 'native/report.json'
    assert identity(output / 'native/report.json') == report['native_report']
    assert json.loads((output / 'native/report.json').read_bytes()) == built
    gate = report['native_mixed_prelink']
    assert Path(report['native_mixed_prelink_report']['path']).resolve() == output / 'mixed-prelink/report.json'
    assert identity(output / 'mixed-prelink/report.json') == report['native_mixed_prelink_report']
    assert json.loads((output / 'mixed-prelink/report.json').read_bytes()) == gate
    require_gate(gate, built)
    assert report['assembly_source']['path'] == str(output / 'disk_init_tls_boot.S')
    assert identity(output / 'disk_init_tls_boot.S') == report['assembly_source']
    assert (output / 'disk_init_tls_boot.S').read_bytes() == wiring.assembly_source()
    observer = output / 'runtime.o'
    commands = report['assembly_commands']
    command_custody(output, commands)
    tools = report['tools']
    expected_argv = [
        [tools['cc']['path'], '-m64', '-c', '-nostdlib', '-fno-pie',
         str(output / 'disk_init_tls_boot.S'), '-o', str(observer)],
        [tools['objdump']['path'], '-dr', str(observer)],
        [tools['nm']['path'], '-u', str(observer)]]
    assert [row['argv'] for row in commands] == expected_argv
    dis = (output / 'assembly-disassembly.stdout').read_text()
    original.check_assembly_disassembly(dis, observer)
    targets = set(original.CALLS.values()) | set(wiring.EXPORTS)
    for target in targets:
        assert len(re.findall(r'\bR_X86_64_PLT32\s+' + re.escape(target) + r'-', dis)) == 1
    undefined = (output / 'assembly-undefined.stdout').read_bytes()
    assert {line.split()[-1].decode() for line in undefined.splitlines()} == targets | {
        'native_syscall_capture', 'native_disk_init_irq_user', 'native_disk_init_timer_irq',
        '__kernel_start', '__kernel_end'}
    executable = report['executable']
    assert executable['observer'] == identity(observer)
    assert executable['linker'] == identity(original.LINKER)
    for name in ('linked','image','observer','linker'):
        assert identity(executable[name]['path']) == executable[name]
    assert identity(output / 'link-report.json') == report['link_report']
    assert json.loads((output / 'link-report.json').read_bytes()) == executable
    assert identity(output / 'physical-binding.json') == report['physical_report']
    assert json.loads((output / 'physical-binding.json').read_bytes()) == report['physical_binding']
    assert static_bindings(executable, report['physical_binding'], built, gate) == report['static_bindings']
    if report['status'] == 'STATIC_BUILT':
        assert report['all_sources_tools_inputs_and_artifacts_reread'] is True
        verify_manifest(output, report['artifact_manifest'])
    return report


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output),
        runtime_qualified=False, default158_qualified=False, full_linux_acceptance='HOLD',
        runtime_subject_calls=0, privileged_host_executions=0, guest_boots=0,
        changed_image_executions=0, default_kernel_replacement=False,
        source_only_default_assembly_preserved=True, static_image_only=True,
        native_linked_object_count=102, prior_native_object_count=98,
        top_level_native_call_sites=30, prior_top_level_native_call_sites=27,
        nonzero_SET_GS_timer_runtime_qualified=False,
        original_runtime_matrix_execution_credit=False)
    def save():
        write_json(output / 'report.json', report)
    try:
        contract = source_contract()
        paths = source_paths()
        sources = {str(path.relative_to(ROOT)): identity(path) for path in paths}
        for relative, row in sources.items():
            retained = output / 'inputs' / relative
            retained.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / relative).read_bytes()
            assert sha(raw) == row['sha256']
            retained.write_bytes(raw)
        tools = {name: identity(original.executable(name))
                 for name in ('cc', 'ld', 'nm', 'objcopy', 'objdump')}
        tools['python'] = identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources, tools=tools, source_contract=contract,
                      known_semantic_blockers=[timer_gs_blocker()])
        save()
        built = native.build(output / 'native', args)
        native_path = output / 'native/report.json'
        assert json.loads(native_path.read_bytes()) == built
        for name in set(tools) & set(built['tools']):
            assert tools[name] == built['tools'][name]
        gate = mixed_gate.build(output / 'mixed-prelink', core_compiler=args.mixed_gate_core_compiler,
            author_root=args.mixed_gate_author_root, native_build=built)
        require_gate(gate, built)
        gate_path = output / 'mixed-prelink/report.json'
        assert json.loads(gate_path.read_bytes()) == gate
        report.update(native=built, native_report=identity(native_path),
            native_mixed_prelink=gate, native_mixed_prelink_report=identity(gate_path),
            closed_ordinary_graphs=list(built['ordinary_graph_sizes']))
        save()
        generated = output / 'disk_init_tls_boot.S'
        generated.write_bytes(wiring.assembly_source())
        assert generated.read_bytes() == wiring.assembly_source()
        observer, commands = output / 'runtime.o', []
        original.command(output, 'assembly-compile',
            [tools['cc']['path'], '-m64', '-c', '-nostdlib', '-fno-pie', generated, '-o', observer], commands)
        dis = original.command(output, 'assembly-disassembly',
            [tools['objdump']['path'], '-dr', observer], commands).decode()
        undefined = original.command(output, 'assembly-undefined',
            [tools['nm']['path'], '-u', observer], commands)
        targets = set(original.CALLS.values()) | set(wiring.EXPORTS)
        wanted = targets | {'native_syscall_capture', 'native_disk_init_irq_user',
                            'native_disk_init_timer_irq', '__kernel_start', '__kernel_end'}
        assert len(targets) == 30
        assert {line.split()[-1].decode() for line in undefined.splitlines()} == wanted
        original.check_assembly_disassembly(dis, observer)
        for target in targets:
            assert len(re.findall(r'\bR_X86_64_PLT32\s+' + re.escape(target) + r'-', dis)) == 1, target
        assert all(word not in generated.read_text() for word in ('SCENARIO','CALL_COUNT','isa-debug-exit','.incbin'))
        command_custody(output, commands)
        executable = native.link_native(output, observer, original.LINKER, built)
        physical = original.physical_binding(executable['linked']['path'])
        write_json(output / 'physical-binding.json', physical)
        bindings = static_bindings(executable, physical, built, gate)
        report.update(executable=executable, link_report=identity(output / 'link-report.json'), physical_binding=physical,
            physical_report=identity(output / 'physical-binding.json'),
            static_bindings=bindings, assembly_source=identity(generated),
            assembly_commands=commands, image_frozen_monotonic_ns=time.monotonic_ns(),
            native_gate_admission_required=True, native_gate_admission_pass=True,
            original_executable_binding_not_augmented=True,
            original_context_and_callback_physical_views_required=True,
            exact_callback_source_and_machine_bytes_required=True,
            complete_actual_provider_stack_graph_required=True,
            old_boot_fault_checkers_unchanged=True, separate_original_irq_stack_observer=True)
        verify_runtime(report)
        report.update(status='STATIC_BUILT', all_sources_tools_inputs_and_artifacts_reread=True,
                      artifact_manifest=manifest(output))
        verify_runtime(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arguments = original.COMPILERS + EXTRA_ARGUMENTS
    for name in arguments:
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only is not None:
        report = verify_runtime(args.verify_only.resolve())
        print(json.dumps(dict(status='VERIFIED_STATIC', runtime_qualified=False,
            default158_qualified=False, image=report['executable']['image'],
            known_semantic_blockers=report['known_semantic_blockers'])))
        return
    if args.output is None or any(getattr(args, name.replace('-', '_')) is None for name in arguments):
        parser.error('building requires --output, all original thirteen compiler arguments and all five TLS/gate arguments')
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    report = build(args.output, args)
    print(json.dumps(dict(status=report['status'], runtime_qualified=False,
        default158_qualified=False, image=report['executable']['image'],
        native_gate_pass=report['native_gate_admission_pass'],
        objects=report['native_linked_object_count'], call_sites=report['top_level_native_call_sites'],
        guest_boots=report['guest_boots'], known_semantic_blockers=report['known_semantic_blockers'])))


if __name__ == '__main__':
    main()
