#!/usr/bin/env python3
"""Auditable source transformation: old105 constraints to explicit106."""
import ast,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parent
old=(ROOT/'baseline/check_disk_init_nonblock_default_receipts.py').read_text()
assert hashlib.sha1(b'blob '+str(len(old.encode())).encode()+b'\0'+old.encode()).hexdigest()=='a14a5560303f23aa9168c156b29108ca29f6fdc9'
source=old;edits=[]
def change(label,before,after,count=1):
    global source
    actual=source.count(before)
    assert actual==count,(label,actual,count,before)
    positions=[m.start() for m in re.finditer(re.escape(before),source)]
    after_positions=[p+i*(len(after)-len(before)) for i,p in enumerate(positions)]
    source=source.replace(before,after)
    edits.append(dict(label=label,count=count,before=before,after=after,after_positions=after_positions))
def block(name,value):
    start='    # NONBLOCK105 ADDITION BEGIN '+name+'\n'
    end='    # NONBLOCK105 ADDITION END '+name+'\n'
    before=source[source.index(start)+len(start):source.index(end)]
    change('block:'+name,before,value)
block('imports', '''    from collections import Counter
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','matrix-output-root','runtime-source-root','freeze-manifest','execution-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args = parser.parse_args()
    _nb_root = args.runtime_source_root.resolve()
    _fi_tool_root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(_fi_tool_root/'tools'),str(_fi_tool_root/'tests'),str(_nb_root/'tools'),str(_nb_root/'tests')]
    import build_disk_init_runtime as _nb_facade
    import build_disk_init_fionbio_runtime as _nb_runtime
    import disk_init_fionbio_receipt_support as _fi_support
    _fi_context = _fi_support.Context(args)
    def _fi_output_path(value):
        candidate=Path(value)
        if candidate.is_absolute(): return candidate
        parts=candidate.parts
        assert parts and parts[0]=='build' and '..' not in parts
        return args.matrix_output_root.resolve().joinpath(*parts[1:])
''')
change('description','Validate the complete original102 matrix on the exact NONBLOCK105 image.','Validate every original102 constraint on an explicitly authenticated106 image.')
change('description-scope','The original1432 step30 assertions remain, with44 explicit current/prefix\nmappings and1388 unchanged predicates. Additional NONBLOCK behavior gates\nare deliberately reported as still required; this receipt alone does not\ngrant default105 qualification or full Linux acceptance.','The original1432 step30 assertions remain in their original order. Every\ncurrent106 or historical-prefix mapping is recorded by an independent AST\ncomparison. Additional NONBLOCK and FIONBIO histories remain required;\nthis receipt alone does not grant default106 or full Linux qualification.')
change('output-resolution','    def passed_report(path):\n        path = Path(path).resolve()','    def passed_report(path):\n        path = _fi_output_path(path).resolve()')
change('runtime-path',"path = Path('build/disk-init-runtime/report.json')","path = args.runtime_report.resolve()")
for name in ('anon-start-host','anon-start-binding','paging-start-host','paging-start-binding'):
    change('direct-output-'+name,"Path('build/disk-init-"+name+"/report.json')","_fi_output_path('build/disk-init-"+name+"/report.json')")
change('build-schema',"built['schema'] == 'heptakernel.disk-init-nonblock-runtime-build.v1'","built['schema'] == 'heptakernel.disk-init-fionbio-runtime-build.v1'")
change('native-schema',"native['schema'] == 'heptakernel.disk-init-nonblock-runtime-native-build.v1'","native['schema'] == 'heptakernel.disk-init-fionbio-runtime-native-build.v1'")
change('full-source-and-prefix',"    assert _nb_runtime.verify_runtime(_nb_runtime_path) == built\n",'''    assert _nb_runtime.verify_runtime(_nb_runtime_path) == built
    _fi_frozen_sources = _fi_context.verify_sources(built)
    _fi_prefix105_receipt = native['preserved_fionbio_runtime_report']
    assert identity(_fi_prefix105_receipt['path']) == _fi_prefix105_receipt
    _fi_prefix105 = _nb_runtime.native.read_preserved_runtime(native)
    assert json.loads(Path(_fi_prefix105_receipt['path']).read_bytes()) == _fi_prefix105
    _fi_component = native['fionbio']
    _fi_caller = _fi_component['native']
''')
change('104-reader',"get_prefix104 == _nb_runtime.native.read_preserved_runtime(native)","get_prefix104 == _nb_runtime.native.base.read_preserved_runtime(_fi_prefix105)")
for suffix in ("object_paths'] == get_prefix104['object_paths'] + [_nb_caller['path']]", "object_sha256'] == get_prefix104['object_sha256'] + [_nb_caller['object_sha256']]"):
    change('preserved105-object-chain:'+suffix,"native['"+suffix,"_fi_prefix105['"+suffix)
change('native-base-count',"(native['base_native_object_count'],native['new_native_object_count']) == (104,1)","(native['base_native_object_count'],native['new_native_object_count']) == (105,1)")
change('new-path',"native['new_object_paths'] == [_nb_caller['path']]","native['new_object_paths'] == [_fi_caller['path']]")
change('new-hash',"native['new_object_sha256'] == [_nb_caller['object_sha256']]","native['new_object_sha256'] == [_fi_caller['object_sha256']]")
change('exec-count',"(_nb_exec['base_native_object_count'],_nb_exec['new_native_object_count'],_nb_exec['total_native_object_count']) == (104,1,105)","(_nb_exec['base_native_object_count'],_nb_exec['new_native_object_count'],_nb_exec['total_native_object_count']) == (105,1,106)")
change('inventory-input',"built['executable']['nonblock_metadata_inventory']","built['executable']['fionbio_metadata_inventory']")
change('full-inventory',"_nb_exec['nonblock_complete_metadata_inventory']","_nb_exec['fionbio_complete_metadata_inventory']")
change('complete-kind','disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-v1','disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1',source.count('disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-v1'))
start=source.index("    _nb_transport = built['native_nonblock_callback_binding']\n")
end=source.index("    assert built['native_tls_frame_binding']['delegated_next_export']",start)
change('current172-transport',source[start:end],'''    _nb_transport = built['native_fionbio_callback_binding']
    assert _nb_transport['kind'] == 'hia-fionbio-nonblock-frame-v2'
    assert _nb_transport['begin_root_bytes'] == [160,122880]
    assert _nb_transport['provider_roots'] == [160,8192,122880]
    assert _nb_transport['original_provider_roots'] == [160,4096,122880]
    assert (_nb_transport['begin_machine_words'],_nb_transport['end_machine_words']) == (4,5)
    assert (_nb_transport['begin_status_bits'],_nb_transport['provider_status_bits'],_nb_transport['end_status_bits']) == (64,32,64)
    assert _nb_transport['bytes'] == 172 and _nb_transport['private_decline_u32'] == 0xffffffa1
    assert _nb_transport['added_stack_saves'] == 0
    assert [len(bytes.fromhex(row['bytes_hex'])) for row in _nb_transport['parts']] == [24,5,9,37,5,5,35,5,27,5,15]
    assert _nb_transport['parts'][0]['address'] == _nb_symbols['nonblock_begin_arguments_site']
    assert _nb_symbols['nonblock_begin_guard_return'] == _nb_symbols['fionbio_arguments_site']
    assert _nb_symbols['fionbio_decline_return'] == _nb_symbols['bridge_arguments_site']
    assert _nb_symbols['bridge_call_return'] == _nb_symbols['nonblock_end_arguments_site']
    assert _nb_symbols['nonblock_end_call_return']+15 == _nb_symbols['callback_finish_arguments_site']
    for _nb_key in ('all_provider_returns_reconciled_before_selection',
            'original_provider_only_after_private_decline','request_decisions_in_hia'):
        assert _nb_transport[_nb_key] is True
''')
change('new-native-closed-proof','    # NONBLOCK105 ADDITION END complete_current_native',"    _fi_native = _fi_support.verify_fionbio_native(built,_fi_prefix105,_nb_root)\n    # NONBLOCK105 ADDITION END complete_current_native")
# All listed predicates describe the complete current image, never a prefix.
current105=[
"_nb_runtime.NATIVE_OBJECT_COUNT == 105",
"len(native['object_paths']) == len(set(native['object_paths'])) == 105",
"len(_nb_image_binding['native']) == 105",
"_nb_full_metadata['native_object_count'] == 105",
"built['native_linked_object_count'] == native['linked_object_count'] == 105",
"syscall_proof['native_regions'] == 105","len(_nb_raw_bindings) == 105",
"exit_binding['current_native_object_count'] == 105","progress_binding['current_native_object_count'] == 105",
"progress_stack['native_regions'] == 105","storage_binding['current_native_object_count'] == 105",
"fault_binding['current_native_object_count'] == 105","observer_binding['current_native_object_count'] == 105",
"stop_binding['current_native_object_count'] == 105","proof['native_regions'] == 105",
"stop_paths['unchanged_native_object_count'] == 105","bootcall_inventory['native_object_count'] == 105",
"executable_binding['total_native_object_count'] == 105","activation_binding['current_native_object_count'] == 105",
"stack['native_regions'] == 105","paging_activate_binding['current_native_object_count'] == 105",
"boot_observe_binding['current_native_object_count'] == 105","len(image_binding['native']) == 105",
"tls_inventory['native_object_count'] == 105","tls_metadata['native_object_count'] == 105",
"tls_runtime_binding['current_native_object_count'] == 105","get_userviews['native_object_count'] == 105",
"get_binding['current_native_object_count'] == 105","cr3_refusal['unchanged_native_object_count'] == 105"]
for before in current105:
    assert before in source,before
    change('complete106:'+before,before,before[:-3]+'106',source.count(before))
# One new FIONBIO call and target; every declared historical count is retained.
for before in ["len(_nb_calls) == 43","len(_nb_call_counts) == 33",
    "progress_binding['actual_all_native_call_sites'] == 43",
    "stop_binding['actual_all_native_call_sites'] == 43","activation_binding['actual_all_native_call_sites'] == 43",
    "paging_activate_binding['actual_all_native_call_sites'] == len(built['native_call_binding']) == 43",
    "boot_observe_binding['actual_all_native_call_sites'] == len(built['native_call_binding']) == 43",
    "tls_runtime_binding['actual_all_native_call_sites'] == 43"]:
    assert before in source,before
    change('complete-call-ledger:'+before,before,before[:-2]+str(int(before[-2:])+1),source.count(before))
change('get-call-ledger',"(get_binding['actual_all_native_call_sites'],get_binding['actual_get_copyout_call_sites']) == (43,2)","(get_binding['actual_all_native_call_sites'],get_binding['actual_get_copyout_call_sites']) == (44,2)")
change('binding-schema','heptakernel.disk-init-nonblock-runtime-binding-controls.v1','heptakernel.disk-init-fionbio-runtime-binding-controls.v1')
change('proof-schema','heptakernel.disk-init-nonblock-syscall-exit-stack-proof.v1','heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1')
change('binding-controls',"syscall_controls['rejection_controls'] == len(syscall_controls['controls']) == 223","syscall_controls['rejection_controls'] == len(syscall_controls['controls']) == 278")
change('distinct-controls',"len({row['name'] for row in syscall_controls['controls']}) == 223","len({row['name'] for row in syscall_controls['controls']}) == 278")
change('binding-current-counts',"(syscall_controls['native_object_count'],syscall_controls['native_call_count'],syscall_controls['native_export_count']) == (105,43,33)","(syscall_controls['native_object_count'],syscall_controls['native_call_count'],syscall_controls['native_export_count']) == (106,44,34)")
change('proof-inventory',"syscall_proof['nonblock_complete_inventory_binding']","syscall_proof['fionbio_complete_inventory_binding']")
change('preserved-owner',"_nb_stack_inventory['added_owner']","_nb_stack_inventory['original_nonblock_owner']")
change('full-stack-prefix',"('all105_objects_bound','all104_prefix_objects_preserved_in_order','full_section_tails_bound')","('all106_objects_bound','all105_prefix_objects_preserved_in_order','full_section_tails_bound')")
change('checker-source',"syscall_proof['checker'] == identity(_nb_root / 'tools/check_disk_init_nonblock_syscall_exit_stack.py')","syscall_proof['checker'] == identity(_nb_root / 'tools/check_disk_init_fionbio_syscall_exit_stack.py')")
change('saved-control-proof','    # NONBLOCK105 ADDITION END full105_proof_and_controls',"    _fi_binding_readback = _fi_support.verify_syscall_controls(syscall_controls,built,_nb_root)\n    # NONBLOCK105 ADDITION END full105_proof_and_controls")
change('tls-near-branch',"== [5,34,5,9,24,5,31]","== [5,34,5,9,24,5,35]")
change('both-get-near-branches',"== [37,5,14 if mode == 'legacy' else 11]","== [37,5,14]")
for before in ["len({row['name'] for row in tls_runtime_binding['controls']}) == 243","sum(tls_runtime_binding['controls_by_stage'].values()) == 243"]:
    change('tls258',before,before[:-3]+'258')
change('userview-schema',"get_userviews['schema'] == 'heptakernel.disk-init-tls-get-userviews-inventory.v1'","get_userviews['schema'] == 'heptakernel.disk-init-fionbio-userviews-inventory.v1'")
for before,after in [("get_userviews['owner_object_indices'] == [75,103]","get_userviews['owner_object_indices'] == [75,103,105]"),
    ("get_userviews['metadata_bytes'] == 7744","get_userviews['metadata_bytes'] == 9376"),
    ("get_userviews['metadata_offsets'] == [0,6432]","get_userviews['metadata_offsets'] == [0,6432,7744]"),
    ("get_userviews['metadata_member_bytes'] == [6432,1312]","get_userviews['metadata_member_bytes'] == [6432,1312,1632]"),
    ("get_userviews['caller_count'] == 2 and get_userviews['record_counts'] == [20,4]","get_userviews['caller_count'] == 3 and get_userviews['record_counts'] == [20,4,5]"),
    ("get_userviews['caller_external_call_counts'] == [35,3]","get_userviews['caller_external_call_counts'] == [35,3,2]"),
    ("[row['object_index'] for row in tls_metadata['sections']['.hia.uabi']['members']] == [75,103]","[row['object_index'] for row in tls_metadata['sections']['.hia.uabi']['members']] == [75,103,105]"),
    ("(get_binding['metadata_userviews_bytes'],get_binding['metadata_bootcall_bytes']) == (7744,2656)","(get_binding['metadata_userviews_bytes'],get_binding['metadata_bootcall_bytes']) == (9376,2656)")]:change('third-caller:'+before,before,after)
for before in ["len({row['name'] for row in get_binding['controls']}) == 171","sum(get_binding['controls_by_stage'].values()) == 171"]:change('get202',before,before[:-3]+'202')
change('exact202-stages',"'independently-authored-get-raw-contract':18}","'independently-authored-get-raw-contract':18,'complete-third-caller-metadata':16,'authenticated106-to105-prefix':4,'strict106-complete-inventory':9,'strict105-default-remains-strict':2}")
change('source-commit',"source_commit=os.environ['GITHUB_SHA']","source_commit=args.source_commit")
change('summary-schema',"schema='heptakernel.nonblock105-original102-runtime-ci-receipt.v1'","schema='heptakernel.fionbio106-original102-runtime-ci-receipt.v1'")
change('summary-scope',"qualification_scope='original102_matrix_on_exact105_with_complete_static_NONBLOCK_binding'","qualification_scope='original102_matrix_on_exact106_with_complete_saved_FIONBIO_binding'")
change('assertion-accounting',"exactly_mapped_original_assertions=44,unchanged_original_assertions=1388,","exactly_mapped_original_assertions=_fi_assertions['mapped_assertions'],unchanged_original_assertions=_fi_assertions['unchanged_assertions'],\n        assertion_conservation=_fi_assertions,historical105_mapped_assertions=44,historical105_unchanged_assertions=1388,")
change('summary-counts',"actual_current_native_objects=105,actual_current_native_call_sites=43,actual_current_native_export_targets=33,","actual_current_native_objects=106,actual_current_native_call_sites=44,actual_current_native_export_targets=34,")
change('summary-controls',"complete_current_syscall_controls=223,preserved_full_TLS_GET_syscall_controls=179,","complete_current_syscall_controls=278,preserved_full_TLS_GET_syscall_controls=179,\n        preserved_full_NONBLOCK_syscall_controls=223,fionbio_syscall_controls=55,")
change('summary-new-scope',"default105_qualified=False,additional_nonblock_gates_included=False,","default106_qualified=False,additional_nonblock_gates_included=False,additional_fionbio_gates_included=False,\n        retained_current105_prefix_report=_fi_prefix105_receipt,complete_fionbio_native=_fi_native,\n        saved_syscall_controls_readback=_fi_binding_readback,source_freeze=_fi_frozen_sources,\n        matrix_execution=_fi_execution,runtime_source_root=str(_nb_root),additional_tools_root=str(_fi_tool_root),")
change('summary-extra-gates',"'same_current_image2_dupfd_guest_boots','exact2_dupfd_pinned_history_replays'],","'same_current_image2_dupfd_guest_boots','exact2_dupfd_pinned_history_replays'],\n        additional_fionbio_gates_required=['same_current_image588_transport','complete106_stack',\n            'same_current_image8_FIONBIO_guest_boots','exact8_pinned_history_replays'],")
change('assertion-and-execution-recheck',"    report.update(schema='heptakernel.fionbio106-original102-runtime-ci-receipt.v1',","    _fi_assertions = _fi_support.assertion_conservation(_nb_baseline_python,Path(__file__))\n    _fi_execution = _fi_context.verify_execution(report,built)\n    report.update(schema='heptakernel.fionbio106-original102-runtime-ci-receipt.v1',")
change('output-dir',"output = Path('build/disk-init-coordination-summary')","output = args.output.resolve()")
change('output-parent','    output.mkdir()','    output.mkdir(parents=True,exist_ok=False)')
ast.parse(source)
path=ROOT/'tools/check_disk_init_fionbio_default_receipts.py';path.write_text(source)
(ROOT/'evidence/default-source-transformations.json').write_text(json.dumps(dict(base_git_blob='a14a5560303f23aa9168c156b29108ca29f6fdc9',edits=edits),indent=2)+'\n')
recovered=source
for edit in reversed(edits):
    for offset in reversed(edit['after_positions']):
        assert recovered[offset:offset+len(edit['after'])]==edit['after'],edit['label']
        recovered=recovered[:offset]+edit['before']+recovered[offset+len(edit['after']):]
assert recovered==old
print(json.dumps(dict(path=str(path),bytes=len(source.encode()),changes=len(edits),base_exactly_recovered=True)))
