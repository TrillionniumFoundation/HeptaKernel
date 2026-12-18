from pathlib import Path
import ast,hashlib,json
ROOT=Path(__file__).resolve().parent
original=(ROOT/'baseline/check_disk_init_nonblock_full_qualification.py').read_text()
assert hashlib.sha1(b'blob '+str(len(original.encode())).encode()+b'\0'+original.encode()).hexdigest()=='1c48e3ffb1fd9d72ff00d4da1b3bccd002c8c78a'
text=original[original.index('def main():'):]
edits=[]
def change(before,after,count=1):
 global text
 assert text.count(before)==count,(before,text.count(before),count)
 positions=[];start=0
 while True:
  at=text.find(before,start)
  if at<0:break
  positions.append(at);start=at+len(before)
 delta=0
 for at in positions:
  pos=at+delta;text=text[:pos]+after+text[pos+len(before):];delta+=len(after)-len(before)
 edits.append(dict(before=before,after=after,count=count,after_positions=[at+i*(len(after)-len(before)) for i,at in enumerate(positions)]))
change('    assert Path.cwd().resolve() == ROOT\n', '''    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('inputs','runtime-source-root','history-execution-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args=parser.parse_args()
    assert args.runtime_source_root.resolve()==RUNTIME_ROOT
''')
change('    output = ROOT / "build/nonblock-default105-qualification"','    output = args.output.resolve()')
change('candidate_default105_qualified','candidate_default106_qualified',3)
change('        source_commit = os.environ["GITHUB_SHA"]','        source_commit = args.source_commit')
change('        sources = {name:identity(ROOT / name) for name in SOURCE_PATHS}','        sources = source_inventory()')
change('        paths, identities, reports = load_reports()','        paths, identities, reports = load_reports(args.inputs)')
for old,new in [('guest','nonblock_guest'),('pinned','nonblock_pinned'),('dupfd','nonblock_dupfd')]:
 for container in ('reports','identities','paths'):
  before=f'{container}["{old}"]'
  if before in text:change(before,f'{container}["{new}"]',text.count(before))
change('heptakernel.nonblock105-original102-runtime-ci-receipt.v1','heptakernel.fionbio106-original102-runtime-ci-receipt.v1')
change('sources["tools/check_disk_init_nonblock_default_receipts.py"]','sources[str(ROOT/"tools/check_disk_init_fionbio_default_receipts.py")]')
change('sources[".github/workflows/native-ext2-vfs-syscall.yml"]','sources[str(RUNTIME_ROOT/".github/workflows/native-ext2-vfs-syscall.yml")]')
change('== (1432, 44, 1388)','== (1432, 59, 1373)')
change('== (105, 43, 33)','== (106, 44, 34)',2)
change('matrix["default105_qualified"] is matrix["additional_nonblock_gates_included"] is False','matrix["default106_qualified"] is matrix["additional_nonblock_gates_included"] is matrix["additional_fionbio_gates_included"] is False')
change('        target_binding = check_matrix_targets(matrix)','''        target_binding = check_matrix_targets(matrix)
        context=context_from_matrix(matrix,args)
        frozen_sources=context.verify_sources(built)
        assert frozen_sources==matrix['source_freeze']
        matrix_execution=context.verify_execution(matrix,built)
        assert matrix_execution==matrix['matrix_execution']
        assert identities['binding']==matrix['syscall_exit_stack_controls_report']
        assert paths['binding']==(RUNTIME_ROOT/'build/disk-init-syscall-exit-stack-host/report.json').resolve()
''')
change('        binding, transport = reports["binding"], reports["transport"]','''        binding, transport = reports["binding"], reports["transport_component"]
        preserved_transport=reports['transport_readback']''')
change('heptakernel.disk-init-nonblock-runtime-binding-controls.v1','heptakernel.disk-init-fionbio-runtime-binding-controls.v1')
change('== (223, 179, 44)','== (278, 179, 44)')
change('heptakernel.disk-init-nonblock-transport.v1','heptakernel.disk-init-fionbio-transport-component.v2')
change('''        assert (transport["host_transport_calls"], transport["begin_refusal_cases"],
                transport["provider_return_cases"]) == (140, 14, 126)''','''        assert (transport['host_transport_calls'],transport['begin_refusal_cases'],
                transport['original_provider_cases'],transport['fionbio_handled_or_diagnostic_cases'])==(588,14,378,196)
        assert preserved_transport['schema']==transport_reader.SCHEMA and preserved_transport['status']=='PASS'
        assert preserved_transport['original_NONBLOCK_calls']==140 and preserved_transport['complete_FIONBIO_calls']==588
        assert preserved_transport['component_report']==identities['transport_component']
        retained=preserved_transport['component_readback']['trace_recomputation']
        assert (retained['original140_begin_refusals'],retained['original140_provider_cases'])==(14,126)''')
change('        binding_readback = components.verify_binding(binding, built)','''        binding_readback = components.verify_syscall_controls(binding,built,RUNTIME_ROOT)
        assert binding_readback==matrix['saved_syscall_controls_readback']''')
change('        transport_readback = components.verify_transport(transport, built)','''        transport_readback = transport_reader.verify_saved(preserved_transport,built)
        assert transport_readback['component_report']==identities['transport_component']''')
change('        assert transport_readback["historical_command_log_identity_bound"] is True','        assert preserved_transport["component_readback"]["historical_command_log_identity_bound"] is True')
change('for row in (binding, transport, observed, reports["nonblock_dupfd"]):','for row in (binding, preserved_transport, observed, reports["nonblock_dupfd"],reports["fionbio_guest"]):')
change('        linux_readback = reference.verify_saved(linux)','        linux_readback = reference.verify_selected_reference(paths["linux_reference"])')
change('        frozen = check_frozen_runtime_logs(identities["runtime"], built)','''        fionbio_readback=check_fionbio(reports,identities,built)
        frozen=components.verify_history_execution(args.history_execution_report,context,identities,reports,built)
        assert context.verify_sources(built)==frozen_sources
        assert context.current_runtime()==matrix_execution['current_runtime']''')
change('        assert {name:identity(ROOT / name) for name in SOURCE_PATHS} == sources','        assert source_inventory() == sources')
change('''            original102_matrix=target_binding, runtime_identity_checks=frozen,''','''            original102_matrix=target_binding, runtime_identity_checks=frozen,
            original102_execution=matrix_execution,original105_histories_execution=frozen,
            current_runtime_source_freeze=frozen_sources,
            runtime_source_root=str(RUNTIME_ROOT),additional_tools_root=str(ROOT),
            external_selected_reference_source_root=linux['source_repository'],
            external_selected_reference_sources=linux['source_inputs'],
            fionbio_guest_and_stack_readback=fionbio_readback,''')
change('current_native_objects=105, native_call_sites=43, native_export_targets=33','current_native_objects=106, native_call_sites=44, native_export_targets=34')
change('''            binding_rejection_controls=223, preserved_TLS_GET_controls=179,
            additional_NONBLOCK_controls=44, explicit_callee_double_transport_calls=140,
            added_heptakernel_guest_boots=6, added_heptakernel_syscalls=240,
            added_completed_guest_returns=234, added_real_exit_calls=6,
            added_full_intermediate_buffer_bytes=4096 * 234,
            exact_same_history_pinned_linux_boots=6, same_history_pinned_syscalls=240,''','''            binding_rejection_controls=278,preserved_NONBLOCK_controls=223,preserved_TLS_GET_controls=179,
            additional_NONBLOCK_controls=44,additional_FIONBIO_controls=55,
            explicit_callee_double_transport_calls=588,preserved_NONBLOCK_transport_calls=140,
            retained_NONBLOCK_guest_boots=6,retained_NONBLOCK_syscalls=240,retained_NONBLOCK_returns=234,
            FIONBIO_guest_boots=8,FIONBIO_syscalls=240,FIONBIO_returns=232,
            added_heptakernel_guest_boots=14, added_heptakernel_syscalls=480,
            added_completed_guest_returns=466, added_real_exit_calls=14,
            added_full_intermediate_buffer_bytes=4096 * 466,
            exact_same_history_pinned_linux_boots=14, same_history_pinned_syscalls=480,''')
change('original102_guest_counts_not_added_to_the_six_additional_boots=True','original102_guest_counts_not_added_to_the_fourteen_additional_boots=True')
change('original104_prefix_retained=True, started_monotonic_ns=started','original104_prefix_retained=True,original105_prefix_retained=True, started_monotonic_ns=started')
recovered=text
for edit in reversed(edits):
 for pos in reversed(edit['after_positions']):
  assert recovered[pos:pos+len(edit['after'])]==edit['after']
  recovered=recovered[:pos]+edit['before']+recovered[pos+len(edit['after']):]
assert recovered==original[original.index('def main():'):]
full=(ROOT/'full_header.py.txt').read_text()+'\n\n'+text
ast.parse(full);compile(full,'check_disk_init_fionbio_full_qualification.py','exec')
(ROOT/'tools/check_disk_init_fionbio_full_qualification.py').write_text(full)
(ROOT/'evidence/full-source-transformations.json').write_text(json.dumps(dict(
 original_git_blob='1c48e3ffb1fd9d72ff00d4da1b3bccd002c8c78a',
 original_main_exactly_recovered=True,edits=edits),indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(bytes=len(full.encode()),changes=len(edits),old_main_byte_recovery=True,AST='PASS')))
