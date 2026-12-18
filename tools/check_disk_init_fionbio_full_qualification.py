#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the original102 matrix, retained105 histories and new106 evidence.

Every report keeps its real source root and object identity. Saved readers
perform no new HIA, native-callee or guest execution and never switch the
default runtime. Missing or failed gates cannot grant candidate qualification.
"""
from __future__ import annotations
import argparse,ast,json,os,re,sys,time
from pathlib import Path
from types import SimpleNamespace
if sys.flags.optimize or not __debug__:
    raise SystemExit('Complete106 qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
_early=argparse.ArgumentParser(add_help=False)
_early.add_argument('--runtime-source-root',type=Path,required=True)
_early_args,_unknown=_early.parse_known_args()
RUNTIME_ROOT=_early_args.runtime_source_root.resolve()
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests'),str(RUNTIME_ROOT/'tools'),str(RUNTIME_ROOT/'tests')]
import test_disk_init_nonblock106_runtime as guest
import test_disk_init_nonblock106_pinned_history as exact
import test_disk_init_nonblock106_dupfd_runtime as dupfd
import linux_nonblock106_runtime_reference as reference
import test_disk_init_fionbio_runtime as fionbio_guest
import test_disk_init_nonblock106_transport as transport_reader
import disk_init_fionbio_receipt_support as components
sha,identity=components.sha,components.identity
SCHEMA='heptakernel.fionbio106-complete-default-matrix.v1'
INPUT_KEYS=('runtime','original102','binding','transport_component','transport_readback',
    'nonblock_guest','nonblock_pinned','nonblock_dupfd','fionbio_guest','fionbio_stack','linux_reference')

def load_reports(inputs):
    paths=components.load(inputs)
    assert type(paths) is dict and set(paths)==set(INPUT_KEYS)
    assert all(type(value) is str and Path(value).is_absolute() for value in paths.values())
    paths={key:Path(value).resolve() for key,value in paths.items()}
    assert len(set(paths.values()))==11
    identities={key:identity(path) for key,path in paths.items()}
    reports={key:components.load(path) for key,path in paths.items()}
    return paths,identities,reports

def source_inventory():
    roots=(ROOT,RUNTIME_ROOT)
    starts={Path(__file__).resolve(),Path(components.__file__).resolve(),Path(transport_reader.__file__).resolve(),
        Path(guest.__file__).resolve(),Path(exact.__file__).resolve(),Path(dupfd.__file__).resolve(),
        Path(reference.__file__).resolve(),Path(fionbio_guest.__file__).resolve(),
        ROOT/'tools/check_disk_init_fionbio_default_receipts.py'}
    pending=list(starts);seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_file() and any(path.is_relative_to(root) for root in roots),path
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                relative=Path(*name.split('.')).with_suffix('.py')
                for root in roots:
                    for candidate in (root/relative,root/'tools'/relative,root/'tests'/relative):
                        if candidate.is_file():pending.append(candidate)
    seen.update(RUNTIME_ROOT/name for name in (
        '.github/workflows/native-ext2-vfs-syscall.yml',
        '.github/workflows/native-hia-nonblock-default-matrix.yml',
        'tests/linux_reference/nonblock_history_supervisor.c',
        'tests/linux_reference/nonblock_runtime_init.c'))
    return {str(path):identity(path) for path in sorted(seen)}

def check_matrix_targets(matrix):
    workflow=(RUNTIME_ROOT/'.github/workflows/native-ext2-vfs-syscall.yml').read_text()
    anchor='      - name: Qualify actual boot memory admission and the standalone disk runtime\n'
    assert workflow.count(anchor)==1
    block=workflow.split(anchor,1)[1].split('      - name:',1)[0]
    targets=[word for line in block.splitlines() if line.strip().startswith('run_runtime_make ')
        for word in line.split() if word.startswith('test-')]
    assert len(targets)==len(set(targets))==102 and targets[0]=='test-disk-init-runtime-cache'
    reported=matrix['requested_runtime_targets']
    assert len(reported)==len(set(reported))==matrix['runtime_target_count']==102
    assert set(reported)==set(targets)
    assert matrix['matrix_execution']['requested_runtime_targets']==targets
    return dict(count=102,original_target_names=targets,cache_qualified_before_101_readers=True,
        exact_original_target_order=True)

def context_from_matrix(matrix,args):
    return components.Context(SimpleNamespace(runtime_source_root=RUNTIME_ROOT,
        matrix_output_root=RUNTIME_ROOT/'build',source_commit=args.source_commit,
        freeze_manifest=Path(matrix['source_freeze']['manifest']['path']),
        execution_report=Path(matrix['matrix_execution']['report']['path']),
        runtime_report=Path(matrix['matrix_execution']['current_runtime']['files']['report.json']['path'])))

def check_fionbio(reports,identities,built):
    observed=reports['fionbio_guest']
    assert observed['schema']==fionbio_guest.SCHEMA and observed['status']=='PASS'
    assert observed['runtime_report']==identities['runtime'] and observed['runtime_image']==built['executable']['image']
    assert observed['linux_reference']==identities['linux_reference']
    assert observed['native_linked_object_count']==106 and observed['fionbio_guest_qualified'] is True
    assert observed['runtime_qualified'] is observed['default_kernel_replacement'] is False
    assert observed['full_linux_acceptance']=='HOLD'
    assert (observed['guest_boots'],observed['actual_syscalls'],observed['completed_returns'],
        observed['actual_fionbio_calls'],observed['real_terminal_syscalls'])==(8,240,232,88,8)
    assert observed['actual_Linux_host_history_syscalls']==observed['actual_pinned_Linux_history_syscalls']==240
    assert observed['new_pinned_reference_boots']==8 and observed['selected_pinned_cases_reverified']==604
    assert observed['full_intermediate_buffer_bytes']==4096*232
    assert observed['exact_return_register_bytes']==160*232
    assert observed['terminal_sidecar_bytes']==8*160 and observed['terminal_owned_input_bytes']==8*4
    assert observed['same_input_pinned_linux_and_guest_boards'] is observed['one_frozen_runtime_image_for_all_eight_boots'] is True
    checked=fionbio_guest.verify_saved(observed)
    assert checked['status']=='VERIFIED' and checked['new_guest_executions']==0
    stack=reports['fionbio_stack'];assert stack['status']=='PASS'
    assert stack['runtime_report']==identities['runtime'] and stack['proof']==built['syscall_exit_stack_proof']
    assert stack['runtime_qualified'] is False and stack['guest_executions']==0 and stack['full_linux_acceptance']=='HOLD'
    return dict(guest=checked,stack_report=identities['fionbio_stack'],complete_current_proof_reread=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('inputs','runtime-source-root','history-execution-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args=parser.parse_args()
    assert args.runtime_source_root.resolve()==RUNTIME_ROOT
    started = time.monotonic_ns()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
        candidate_default106_qualified=False, default_runtime_replaced=False,
        full_hia_rewrite_complete=False, full_linux_acceptance="HOLD",
        new_guest_executions_during_readback=0, new_host_executions_during_readback=0)
    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    save()
    try:
        source_commit = args.source_commit
        assert re.fullmatch(r"[0-9a-f]{40}", source_commit)
        sources = source_inventory()
        paths, identities, reports = load_reports(args.inputs)
        built = reports["runtime"]
        observed, verified_built, original_artifacts = exact.checked_guest(paths["nonblock_guest"])
        assert built == verified_built and observed == reports["nonblock_guest"]
        guest.require_candidate(built)
        matrix = reports["original102"]
        assert matrix["schema"] == "heptakernel.fionbio106-original102-runtime-ci-receipt.v1"
        assert matrix["status"] == "OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX"
        assert matrix["source_commit"] == source_commit
        assert matrix["actual_current_runtime_schema"] == built["schema"]
        assert matrix["actual_current_native_schema"] == built["native"]["schema"]
        assert matrix["build_report_sha256"] == identities["runtime"]["sha256"]
        assert matrix["receipt_checker"] == sources[str(ROOT/"tools/check_disk_init_fionbio_default_receipts.py")]
        assert matrix["original_receipt_workflow"] == sources[str(RUNTIME_ROOT/".github/workflows/native-ext2-vfs-syscall.yml")]
        assert matrix["original102_constraints_retained"] is True
        assert (matrix["original_assertion_statements"], matrix["exactly_mapped_original_assertions"],
                matrix["unchanged_original_assertions"]) == (1432, 59, 1373)
        assert (matrix["actual_current_native_objects"], matrix["actual_current_native_call_sites"],
                matrix["actual_current_native_export_targets"]) == (106, 44, 34)
        assert matrix["default106_qualified"] is matrix["additional_nonblock_gates_included"] is matrix["additional_fionbio_gates_included"] is False
        assert matrix["full_linux_acceptance"] == "HOLD" and matrix["full_hia_rewrite_complete"] is False
        target_binding = check_matrix_targets(matrix)
        context=context_from_matrix(matrix,args)
        frozen_sources=context.verify_sources(built)
        assert frozen_sources==matrix['source_freeze']
        matrix_execution=context.verify_execution(matrix,built)
        assert matrix_execution==matrix['matrix_execution']
        assert identities['binding']==matrix['syscall_exit_stack_controls_report']
        assert paths['binding']==(RUNTIME_ROOT/'build/disk-init-syscall-exit-stack-host/report.json').resolve()

        binding, transport = reports["binding"], reports["transport_component"]
        preserved_transport=reports['transport_readback']
        assert binding["schema"] == "heptakernel.disk-init-fionbio-runtime-binding-controls.v1"
        assert binding["status"] == "PASS"
        assert (binding["rejection_controls"], binding["preserved_full_TLS_GET_rejection_controls"],
                binding["nonblock_binding_and_graph_controls"]) == (278, 179, 44)
        assert (binding["native_object_count"], binding["native_call_count"],
                binding["native_export_count"]) == (106, 44, 34)
        assert binding["guest_executions"] == binding["changed_images_executed"] == 0
        assert transport["schema"] == "heptakernel.disk-init-fionbio-transport-component.v2"
        assert transport["status"] == "PASS"
        assert (transport['host_transport_calls'],transport['begin_refusal_cases'],
                transport['original_provider_cases'],transport['fionbio_handled_or_diagnostic_cases'])==(588,14,378,196)
        assert preserved_transport['schema']==transport_reader.SCHEMA and preserved_transport['status']=='PASS'
        assert preserved_transport['original_NONBLOCK_calls']==140 and preserved_transport['complete_FIONBIO_calls']==588
        assert preserved_transport['component_report']==identities['transport_component']
        retained=preserved_transport['component_readback']['trace_recomputation']
        assert (retained['original140_begin_refusals'],retained['original140_provider_cases'])==(14,126)
        assert transport["explicit_callee_test_doubles"] is True
        assert transport["real_hia_owner_executions"] == transport["guest_executions"] == 0
        binding_readback = components.verify_syscall_controls(binding,built,RUNTIME_ROOT)
        assert binding_readback==matrix['saved_syscall_controls_readback']
        transport_readback = transport_reader.verify_saved(preserved_transport,built)
        assert transport_readback['component_report']==identities['transport_component']
        assert binding_readback["status"] == transport_readback["status"] == "VERIFIED"
        assert preserved_transport["component_readback"]["historical_command_log_identity_bound"] is True
        for row in (binding, preserved_transport, observed, reports["nonblock_dupfd"],reports["fionbio_guest"]):
            assert row["runtime_report"] == identities["runtime"]
        assert observed["guest_boots"] == 4 and observed["actual_syscalls"] == 158
        assert observed["completed_returns"] == 154 and observed["real_terminal_syscalls"] == 4
        assert observed["full_intermediate_buffer_bytes"] == 4096 * 154
        assert observed["exact_return_register_bytes"] == 160 * 154
        assert observed["terminal_sidecar_bytes"] == 4 * 160
        assert observed["actual_Linux_host_history_syscalls"] == 158
        assert observed["linux_reference"] == identities["linux_reference"]
        linux = reports["linux_reference"]
        linux_readback = reference.verify_selected_reference(paths["linux_reference"])
        assert linux["status"] == "PASS" and linux["development_host_only"] is False
        assert linux["host_effects_match_pinned"] is True
        assert (linux["cases"], linux["pinned_linux_boots"], linux["host_tested_syscalls"],
                linux["pinned_tested_syscalls"]) == (604, 2, 1208, 2416)
        pinned = reports["nonblock_pinned"]
        pinned_readback = exact.verify_saved(pinned)
        assert pinned["original_guest_report"] == identities["nonblock_guest"]
        assert pinned["original_runtime_report"] == identities["runtime"]
        assert pinned["original_runtime_image"] == built["executable"]["image"]
        duplicate = reports["nonblock_dupfd"]
        assert duplicate["schema"] == dupfd.SCHEMA and duplicate["status"] == "PASS"
        assert duplicate["nonblock_dupfd_guest_qualified"] is True
        assert duplicate["runtime_qualified"] is False and duplicate["full_linux_acceptance"] == "HOLD"
        assert duplicate["runtime_image"] == built["executable"]["image"]
        assert duplicate["linux_reference"] == identities["linux_reference"]
        assert (duplicate["guest_boots"], duplicate["actual_syscalls"], duplicate["completed_returns"],
                duplicate["real_terminal_syscalls"]) == (2, 82, 80, 2)
        assert (duplicate["fcntl_dupfd_calls"], duplicate["fcntl_dupfd_cloexec_calls"]) == (4, 6)
        assert duplicate["full_intermediate_buffer_bytes"] == 4096 * 80
        assert duplicate["exact_return_register_bytes"] == 160 * 80
        assert duplicate["terminal_sidecar_bytes"] == 2 * 160
        assert duplicate["new_pinned_reference_boots"] == 2
        assert duplicate["pinned_same_history_syscalls"] == duplicate["actual_Linux_host_history_syscalls"] == 82
        assert duplicate["same_history_pinned_Linux_equal"] is True
        assert duplicate["original_a_b_guests_executed_by_this_runner"] == 0
        assert duplicate["guest_memory_or_register_injection"] is False
        assert duplicate["expected_responses_in_guest_inputs"] is False
        assert duplicate["linked_guest_and_host_request_bytes_compared"] == 2 * 64 * 41
        assert duplicate["frozen_runtime_and_additional_test_source_roots_separately_bound"] is True
        cases = duplicate["results"]
        assert len(cases) == 2
        assert {(row["case"]["board"], row["case"]["variant"]) for row in cases} == {
            ("pc", "dupfd"), ("q35", "dupfd")}
        assert all(row["status"] == "PASS" and row["disk_unchanged"] is True for row in cases)
        assert all(row["pinned_linux"]["status"] == "PASS" for row in cases)
        assert dupfd.verify_inputs(duplicate) == built
        duplicate_artifacts = exact.verify_original_artifacts(duplicate)
        fionbio_readback=check_fionbio(reports,identities,built)
        frozen=components.verify_history_execution(args.history_execution_report,context,identities,reports,built)
        assert context.verify_sources(built)==frozen_sources
        assert context.current_runtime()==matrix_execution['current_runtime']
        for key,path in paths.items():
            assert identity(path) == identities[key]
        assert source_inventory() == sources
        report.update(status="PASS", candidate_default106_qualified=True,
            source_commit=source_commit, reports=identities, source_inputs=sources,
            original102_matrix=target_binding, runtime_identity_checks=frozen,
            original102_execution=matrix_execution,original105_histories_execution=frozen,
            current_runtime_source_freeze=frozen_sources,
            runtime_source_root=str(RUNTIME_ROOT),additional_tools_root=str(ROOT),
            external_selected_reference_source_root=linux['source_repository'],
            external_selected_reference_sources=linux['source_inputs'],
            fionbio_guest_and_stack_readback=fionbio_readback,
            original_guest_artifacts=original_artifacts, dupfd_artifacts=duplicate_artifacts,
            binding_artifacts_readback=binding_readback, transport_artifacts_readback=transport_readback,
            pinned_history_readback=pinned_readback, selected604_readback=linux_readback,
            current_native_objects=106, native_call_sites=44, native_export_targets=34,
            binding_rejection_controls=278,preserved_NONBLOCK_controls=223,preserved_TLS_GET_controls=179,
            additional_NONBLOCK_controls=44,additional_FIONBIO_controls=55,
            explicit_callee_double_transport_calls=588,preserved_NONBLOCK_transport_calls=140,
            retained_NONBLOCK_guest_boots=6,retained_NONBLOCK_syscalls=240,retained_NONBLOCK_returns=234,
            FIONBIO_guest_boots=8,FIONBIO_syscalls=240,FIONBIO_returns=232,
            added_heptakernel_guest_boots=14, added_heptakernel_syscalls=480,
            added_completed_guest_returns=466, added_real_exit_calls=14,
            added_full_intermediate_buffer_bytes=4096 * 466,
            exact_same_history_pinned_linux_boots=14, same_history_pinned_syscalls=480,
            separate_pinned_reference_cases=604, separate_pinned_reference_boots=2,
            original102_guest_counts_not_added_to_the_fourteen_additional_boots=True,
            original104_prefix_retained=True,original105_prefix_retained=True, started_monotonic_ns=started,
            finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report.update(status="FAIL", candidate_default106_qualified=False, error=repr(error))
        raise
    finally:
        save()
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
