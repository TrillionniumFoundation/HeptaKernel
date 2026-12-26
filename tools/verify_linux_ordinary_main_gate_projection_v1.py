#!/usr/bin/env python3
"""Read-only mapping of proven ordinary subsets to frozen actual main gate metadata."""
import argparse,hashlib,json,pathlib as P
p=argparse.ArgumentParser();p.add_argument('--stage',type=P.Path,required=True);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];stage=args.stage.resolve()
lock=json.loads((root/'compatibility/native-linux-ordinary-main-gate-projection-v1-lock.json').read_text())
def ident(data):return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest())
def check(data,expected):
 for k,v in ident(data).items():
  if expected[k]!=v:raise ValueError(k+' identity mismatch')
 return json.loads(data)
raw=(stage/'coverage.json').read_bytes();main=check(raw,lock['main_coverage'])
assert main['baseline']['linux_commit']==lock['linux_commit'] and not main['full_rewrite_complete'] and not main['inventory_complete']
receipts={}
for f in lock['remote_receipts']:receipts[f['path']]=check((stage/'remote'/f['path']).read_bytes(),f)
def get(part):return next(v for k,v in receipts.items() if part in k)
summary=get('current-ordinary-evidence-summary');inv=get('original-file-inventory-v1');delta=get('original-file-inventory-delta-v2');globalid=get('six-pr-ordinary-provider-identity-delta');replay=get('crc-libgcc-remote-replay')
assert summary['full_linux']=='HOLD' and not summary['production_integration'] and summary['original_block_file_evidence']['original_sources_replaced']==0
gates={g['id']:g for g in main['gates'] if g['id'] in lock['selected_gate_ids']};assert set(gates)==set(lock['selected_gate_ids'])
families={v['path']:v for vs in main['source_family_obligations'].values() for v in vs if v['path'] in lock['selected_source_families']};assert set(families)==set(lock['selected_source_families'])
block_total=sum(families[k]['tracked_leaf_count'] for k in ('block','block/partitions'))
assert block_total==103==inv['original_block_tree_all_blob_paths']
assert inv['original_block_c_h_files']==98==summary['original_block_file_evidence']['original_c_h_files'] and inv['other_original_block_paths_not_counted']==5
assert sum(summary['original_block_file_evidence']['status_counts'].values())==98
assert delta['exact_block_all_blob_paths']==103 and delta['exact_block_c_h_files']==98 and delta['kernel_source_replaced']==0
assert delta['new_file_evidence_status_counts']==summary['original_block_file_evidence']['status_counts']
assert inv['original_block_c_files']+inv['original_block_h_files']==98 and inv['kernel_original_files_replaced']==0
assert replay['exact_historical_receipts']==replay['distinct_rebuilt_native_objects']==7 and replay['remote_file_count']==35 and replay['upstream_source_count']==19
assert all(r['terminal_exit']==0 and r['stderr_bytes']==0 and r['cold_object_identity_match'] for r in replay['reports'])
assert globalid['sampled_object_occurrences_unchanged']==summary['fixed_six_pr_static_sample']['object_occurrences']==302 and not globalid['new_global_link_or_native_execution']
projection={k:{'main_status':g['status'],'acceptance':g['acceptance'],'main_evidence_refs':len(g.get('evidence',[]))} for k,g in gates.items()}
projection['scope-source-inventory'].update(main_verified_scope_snapshot=gates['scope-source-inventory']['verified_subset'],ordinary_evidence=dict(main_block_leaves=block_total,block_c_h_files=98,other_block_metadata_leaves=5,block_original_file_status_counts=summary['original_block_file_evidence']['status_counts'],fresh_library_original_sources_locked=replay['upstream_source_count'],frozen_six_pr_sample=summary['fixed_six_pr_static_sample']),remaining=['evaluated Kconfig semantics','complete architecture ABI inventory','generated/exported UAPI semantics','resolved driver IDs','whole source behavioral adoption'],qualification='partial independent identity/ordinary evidence only; no source obligation promoted')
projection['reproducible-build'].update(ordinary_evidence=dict(clean_remote_subset=summary['actual_selected_trial'],latest_distinct_small_trial=summary['actual_latest_small_addition'],seven_independent_crc_libgcc_replay={'remote_inputs':replay['remote_file_count'],'fresh_original_inputs':replay['upstream_source_count'],'exact_receipts':replay['exact_historical_receipts'],'distinct_rebuilt_objects':replay['distinct_rebuilt_native_objects'],'all_pin_preflight_controls_refused':len(replay['preflight_controls']),'native_defined_replay_calls':sum(r['native_defined_calls'] for r in replay['reports'])}),remaining=['same exact whole-kernel source/config/architecture candidate','whole-kernel and final artifact rebuild including complete dependencies','complete host toolchain/linker/runtime input identities','independent offline whole-candidate rebuild','no global cross-PR ELF or system adoption demonstrated'],qualification='fixed ordinary source, object and user-mode link replay only; fetch preparation occurred before compilation; no network-isolated whole-kernel rebuild or all host-tool hashes claimed')
projection['upstream-test-compatibility'].update(ordinary_evidence={'custom_host_C_differentials_and_independent_models':True,'kernel_kselftest_manifests_executed_in_this_evidence':0,'LTP_manifests_executed_in_this_evidence':0,'actual_KUnit_suite_executed_in_this_evidence':0},remaining=['applicable exact upstream manifest and expected case IDs','reference Linux and same-candidate HeptaKernel executions','failure/skip/unsupported/timeout preservation','selected and complete suites and subsystem acceptance'],qualification='custom original C value slices and independent ordinary host tests are not the actual upstream test suites')
projection['block-storage'].update(ordinary_evidence=dict(source_families=[{'path':k,'main_status':families[k]['status'],'tracked_leaves':families[k]['tracked_leaf_count']} for k in ('block','block/partitions')],original_replacements=0,source_candidate_identities=summary['candidate_graph_accounting']['source_identities'],selected_ordinary_candidate_identities=summary['candidate_graph_accounting']['selected_in_latest_ordinary_trial'],unselected_preserved_hold=summary['candidate_graph_accounting']['unselected_preserved_hold']),remaining=['all actual state/device subsystem acceptance of main gate not exercised by this ordinary evidence','original block source call-site adoption and whole system validation absent'],qualification='only supplied copies of arithmetic/statistical facts, no real/emulated device admission or actual kernel call-site adoption')
controls={}
for tag,data,f in [('main_blob_drift',raw,lock['main_coverage']),('ordinary_receipt_drift',(stage/'remote'/lock['remote_receipts'][0]['path']).read_bytes(),lock['remote_receipts'][0])]:
 try:check(data+b'x',f)
 except ValueError as e:controls[tag]=str(e)
 else:raise AssertionError('drift accepted')
print(json.dumps(dict(scope=lock['scope'],main_head=lock['main_head'],main_coverage_identity=lock['main_coverage'],snapshot=main['snapshot'],inventory_complete=main['inventory_complete'],full_rewrite_complete=main['full_rewrite_complete'],selected_gates=projection,selected_family_obligations={k:{key:v[key] for key in ('status','tracked_leaf_count','tree_position_count','upstream_tree_sha','leaf_identity_sha256')} for k,v in families.items()},fixed_receipts_verified=len(receipts),controls=controls,new_dynamic_execution=0,main_mutated=False,gate_state_changed=False,whole_linux='HOLD'),indent=2,sort_keys=True))
