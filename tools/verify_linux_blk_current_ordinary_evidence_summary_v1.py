#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Receipt-only status summary; no execution, coverage inflation, or adoption."""
import argparse,hashlib as H,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-current-ordinary-evidence-summary-v1-inputs.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(p,msg):
    if not p:raise ValueError(msg)
def build(stage,overrides=None):
    m=json.loads(LOCK.read_text());overrides=overrides or {};data={}
    for q in m['inputs']:
        b=overrides.get(q['path'],(stage/q['path']).read_bytes());check(ident(b)=={k:q[k] for k in ('bytes','sha256','git_blob')},'receipt identity '+q['path']);j=json.loads(b);check(j['status']=='PASS','bounded receipt status');data[q['path']]=j
    check(len(data)==18,'exact summary receipt roster')
    def get(name,file='receipt.json'):return data['validation/'+name+'-20261224/'+file]
    inv=get('native-linux-blk-original-file-inventory-delta-v2');matrix=get('native-linux-blk-candidate-acceptance-matrix-v1');historical=get('native-linux-blk-provider-union-v9-v11');trial=get('native-linux-blk-provider-union-v9-v11-plus-v1');remote=get('native-linux-blk-remote-union-v9-v11-plus-v1');ext=get('native-linux-blk-selected-union-external-smoke-v1');add=get('native-linux-blk-selected-safe-scalar-addition-v1');un=get('native-linux-blk-unselected-candidate-evidence-delta-v1')
    globalid=get('native-linux-six-pr-ordinary-provider-identity-v1');gap=get('native-linux-six-pr-ordinary-provider-identity-delta-v1');joint=get('native-linux-six-pr-copied-numeric-display-joint-v1')
    stat=get('native-linux-blk-stat-access-host-cost-threeway-v1');statsem=get('native-linux-blk-stat-access-host-cost-threeway-v1','semantic_receipt.json');sort=get('native-linux-sort-bsearch-fast-unaligned-consumer-v1','semantic_receipt.json');sortcost=get('native-linux-sort-bsearch-fast-unaligned-consumer-v1','host_receipt.json');fast=get('native-linux-fast-unaligned-copied-consumer-joint-v1');shift=get('native-linux-blk-sector-page-shift-v1');rng=get('native-linux-range-values-v1')
    check(inv['exact_block_c_h_files']==98 and inv['total_indexed_sources']==90 and inv['kernel_source_replaced']==0,'original block inventory')
    check(matrix['source_candidates']==91 and matrix['kernel_source_replaced']==0 and matrix['selected_internal_sources']==49,'candidate identities')
    check(add['selected_objects']==60 and add['selected_exports']==131 and un['selected_internal_sources']==52 and un['unselected_sources']==39 and un['historical_sources_removed']==0,'current selected/residual')
    check(historical['unique_objects']==48 and historical['unique_exports']==113 and historical['actual_relocations']==60,'historical union')
    check(trial['exact_selected_objects']==57 and trial['exact_selected_exports']==125 and trial['actual_relocations']==109 and trial['total_internal_smoke_entries']==61 and remote['byte_exact_receipt'] and remote['actual_entry_calls']==976,'trial exact remote union')
    check(ext['external_exports_directly_smoked']==64 and ext['historical_image_sha_exact_both_orders'] and ext['exact_linked_images']==trial['linked_image_sha256'],'same image external smoke')
    check(add['previous_objects_unchanged']==57 and add['new_direct_smoke_calls']==96 and add['representative_previous_calls']==64,'extended selected graph precise smoke')
    check(globalid['sampled_lane_object_occurrences']==302 and globalid['distinct_object_hashes']==283 and not globalid['global_combined_elf_built'] and not gap['remaining_unknown_source_rows'] and not gap['remaining_unknown_export_roster_rows'] and gap['updated_cross_lane_classifications']==globalid['cross_lane_symbol_classifications'],'global static delta')
    check(joint['native_objects']==12 and joint['exports']==29 and joint['native_direct_relocations']==20 and not joint['global_combined_elf_claim'],'small six-lane actual joint')
    check(statsem['histories_exact'] and sort['new_fast_semantic']['full_historical_streams_exact'] and fast['selected_objects']==8 and fast['actual_relocations']==47 and fast['same_symbol_wrong_getter_detected_both_stat_callers_and_array_search'],'separate variant evidence')
    check(all(not v.get('production_integration',False) and not v.get('kernel_performance_claim',False) for v in data.values()),'no production claim')
    return {'status':'PASS','scope':'only current ordinary candidate evidence inventory and unresolved full Linux adoption, no new native execution','sample_commit':m['sample_commit'],'fixed_receipts_verified':len(data),
      'original_block_file_evidence':{'original_c_h_files':98,'status_counts':inv['new_file_evidence_status_counts'],'original_sources_replaced':0,'not_a_coverage_denominator':True},
      'candidate_graph_accounting':{'source_identities':91,'selected_in_latest_ordinary_trial':52,'unselected_preserved_hold':39,'unselected_evidence_classes':un['evidence_classes'],'historical_sources_removed':0},
      'actual_historical_graph':{'objects':48,'exports':113,'relocations':60,'internal_tiny_smoke_calls':historical['native_smoke_calls']},
      'actual_selected_trial':{'objects':57,'exports':125,'relocations':109,'internal_exports_smoked':61,'internal_smoke_calls':976,'external_exports_smoked':64,'external_positive_calls':ext['actual_positive_native_calls'],'external_guard_calls':ext['actual_negative_native_calls'],'same_linked_images_across_separate_smokes':True,'clean_remote_input_files':remote['remote_input_files'],'exact_remote_receipt':True},
      'actual_latest_small_addition':{'objects':60,'exports':131,'relocations':109,'new_entry_smoke_calls':96,'representative_old_entry_calls':64,'not_claimed_all_old_entries_replayed_on_this_image':True},
      'fixed_six_pr_static_sample':{'object_occurrences':302,'distinct_object_hashes':283,'cross_lane_classifications':gap['updated_cross_lane_classifications'],'sample_identity_unknowns':0,'global_elf_built':False,'not_exhaustive_all_PRs':True},
      'actual_small_six_pr_joint':{'objects':12,'exports':29,'relocations':20,'typed_edges':joint['typed_edge_count'],'native_entry_calls':sum(joint['actual_native_calls'].values()),'host_ordered_projections':True,'global_elf_claim':False},
      'optional_provider_trials':{'stat_qualifying_original_rows':statsem['stat_historical_rows']+statsem['iolatency_historical_rows'],'sort_bsearch_historical_entry_calls':sort['new_fast_semantic']['native_entries'],'stat_host_C_over_A_medians':[v['median_ratios']['C/A'] for v in stat['results']],'sort_host_fast_regular_medians':[{k:w['fast_over_regular'] for k,w in v['groups'].items()} for v in sortcost['processes']],'fast_joint_objects':8,'fast_joint_exports':31,'fast_joint_relocations':47,'fast_joint_direct_calls':fast['actual_copied_stat_calls']+fast['actual_copied_array_calls'],'fast_joint_wrong_shared_getter_detected':True,'shift_page_qualifying_rows':shift['original_comparison_rows'],'shift_page_host_median_ratios':[v['shift_over_historical'] for v in shift['host_processes']],'shift_page_slower_paired_blocks_retained':sum(x>1 for v in shift['host_processes'] for x in v['paired_block_ratios']),'range_standalone_comparison_rows':rng['rows'],'no_default_or_production_selection':True},
      'explicit_remaining_hold':{'source_replacement':'zero proved original block source replacements','whole_linux_coverage':'no denominator or complete mapping; many original files have no indexed observation','selected_scope':'ordinary host copied-value ELF receipts only, no original kernel call-site adoption','unselected_scope':'39 candidate source identities not selected; no eligibility inferred','global_scope':'no global cross-PR ELF or boot/integration proof','system_acceptance':'no whole-kernel boot, release, live device/actual state or production acceptance in this evidence set','privileged_and_actual_state':'outside this ordinary scope and not claimed or undertaken'},'receipt_counts_nonadditive':True,'full_linux':'HOLD','production_integration':False}
def main():
    p=argparse.ArgumentParser();p.add_argument('--receipt-stage',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    r=build(a.receipt_stage);m=json.loads(LOCK.read_text());q=m['inputs'][0];b=(a.receipt_stage/q['path']).read_bytes()
    try:build(a.receipt_stage,{q['path']:bytes([b[0]^1])+b[1:]})
    except ValueError:r['receipt_drift_refused']=True
    else:raise AssertionError('receipt drift')
    r['input_manifest_sha256']=sha(LOCK.read_bytes());r['verifier_sha256']=sha(Path(__file__).read_bytes());a.output.mkdir(parents=True,exist_ok=True);(a.output/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
