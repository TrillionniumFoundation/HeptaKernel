function inspectF12SavedBooleanAndRangeSchemas(D) {
  const checks=[];
  function need(v,m){if(!v)throw Error(m);}
  function booleanSite(label,values,want) {
    need(values.length>0,label+" nonempty matching records");
    values.forEach((v,i)=>need(typeof v==="boolean"&&v===want,label+" exact boolean "+i));
    checks.push({label,kind:"exact_boolean",records:values.length,value:want});
  }
  function nullSite(label,values) {
    need(values.length>0,label+" nonempty records");
    values.forEach((v,i)=>need(v===null,label+" exact null "+i));
    checks.push({label,kind:"exact_null",records:values.length});
  }
  function smallRange(label,value,expected) {
    need(Array.isArray(value)&&value.length===2&&value.every(Number.isSafeInteger),label+" exact safe integer pair");
    need(value[0]===expected[0]&&value[1]===expected[1],label+" endpoints");
    checks.push({label,kind:"safe_integer_pair",value});
  }
  const pre=D.pre,observer=pre.observer,pe=D.pre_execution,bound=D.boundary,be=D.boundary_execution,
    shift=D.sixshift,guards=D.sixshift_guards,
    tail=D.tail,te=D.tail_execution,primitive=D.primitive;
  const ps=JSON.parse(pe.stdout.complete_text),bs=JSON.parse(be.stdout.complete_text),
    ts=JSON.parse(te.stdout.text);
  booleanSite("281 pre execution success",[pe.successful_original_exit],true);
  booleanSite("282 pre failure absent",[pe.failure_json_absent_after_terminal],true);
  booleanSite("289 pre summary atomic transfer",[ps.atomic_transferred],false);
  booleanSite("290 pre summary postreads",[ps.complete_postreads_equal],true);
  for(const k of ["complete_postreads_equal","complete_prior_stdout_and_stderr_bound","all_whole_inputs_and_used_instruction_bytes_bound"])
    booleanSite("293-295 pre observer "+k,[observer[k]],true);
  booleanSite("302 pre observer per-input postreads",Object.values(observer.inputs).map(x=>x.complete_postread_equal),true);
  booleanSite("303 pre execution per-input postreads",pe.fixed_input_postreads.map(x=>x.complete_postread_equal),true);
  booleanSite("312 boundary failure absent",[be.failure_marker_absent],true);
  booleanSite("319 boundary summary postreads",[bs.complete_postreads_equal],true);
  booleanSite("320 boundary postreads",[bound.complete_input_and_method_postreads_equal],true);
  booleanSite("351 sixshift postreads",[shift.all_review_input_postreads_equal],true);
  booleanSite("371 tail execution success",[te.successful_original_exit],true);
  booleanSite("372 tail failure absent",[te.failure_marker_absent_in_readback],true);
  booleanSite("379 tail summary postreads",[ts.complete_postreads_equal],true);
  booleanSite("380 tail postreads",[tail.complete_input_and_source_postreads_equal],true);
  const prefixes=D.prefix.instructions.filter(x=>x.prefix==="f12");
  const suffixes=D.suffix.instructions;
  const rows=prefixes.concat(suffixes);
  need(prefixes.length===274&&suffixes.length===231&&rows.length===505,"complete f12 row schema selection");
  booleanSite("420 call continuation premise",rows.filter(x=>x.control.kind==="direct_call").map(x=>x.control.call_fallthrough_requires_normal_return),true);
  for(const [kind,line] of [["direct_jump",424],["return",427],["trap",430]])
    nullSite(line+" "+kind+" continuation",rows.filter(x=>x.control.kind===kind).map(x=>x.control.fallthrough));
  booleanSite("564 complete entry relations",[pre.all_entry_to_atomic_return_or_source_trap_relations_equal],true);
  booleanSite("565 complete selected coverage",[pre.all_selected_instruction_bytes_and_edges_accounted],true);
  const matches=pre.blocks.flatMap(x=>x.all_matches),routes=pre.entry_relation.entry_to_terminal_paths;
  booleanSite("574 all assignment matches",matches.map(x=>x.all_assignment_values_equal),true);
  booleanSite("575 all edge matches",matches.map(x=>x.all_edge_arguments_return_or_atomic_arguments_equal),true);
  booleanSite("621 full entry route equality",routes.map(x=>x.source_and_machine_equal),true);
  const invalid=routes.filter(x=>x.kind==="ret");
  need(invalid.length===5,"five invalid saved routes");
  booleanSite("637 invalid equality",invalid.map(x=>x.source_and_machine_equal),true);
  booleanSite("638 invalid restored controls",invalid.map(x=>x.original_RBP_RSP_and_return_address_restored),true);
  const callee=pre.callee_contract;
  const interval=callee.selector_result_interval_not_strengthened;
  need(Array.isArray(interval)&&interval.length===2&&interval[0]==="0"&&interval[1]==="18446744073709551615","revised full-u64 string endpoints, not boolean");
  need(callee.result_type==="u64"&&Number.isSafeInteger(callee.result_bits)&&callee.result_bits===64,"full-u64 result metadata");
  booleanSite("revised672 top-level full-u64 flag",[pre.selector_result_not_narrowed_below_u64],true);
  checks.push({label:"revised672 original interval",kind:"two_exact_decimal_strings",value:interval,result_type:callee.result_type,result_bits:callee.result_bits,original_is_True_assertion_would_fail:true});
  smallRange("666 complete activation",pre.complete_activation_memory.covered_span,[-4432,16]);
  smallRange("668 helper only parent write",callee.footprint.only_parent_cell_written_by_helper,[-1712,-1704]);
  need(Array.isArray(callee.preserved_registers)&&callee.preserved_registers.join(",")==="rbp,rsp","preserved-register array");
  booleanSite("692 sixshift observer inputs",[shift.original_observer_22_inputs_verified],true);
  booleanSite("701 guard postreads",[guards.postreads_equal],true);
  const sites=shift.six_local_guard_joins;
  need(sites.length===6,"six saved guard sites");
  booleanSite("725 local match complete",sites.map(x=>x.local_match_complete),true);
  for(const site of sites) {
    const block=pre.blocks.find(x=>x.name===site.block);
    need(block!==undefined,"guard block present");
    const match=block.all_matches.find(x=>x.source_path===site.source_path&&x.machine_path===site.machine_path);
    need(match!==undefined,"guard actual match record present");
    booleanSite("723-724 guard local equality "+site.UD2,[match.all_assignment_values_equal,match.all_edge_arguments_return_or_atomic_arguments_equal],true);
    need(Array.isArray(site.range)&&site.range.length===2&&site.range.every(Number.isSafeInteger)&&site.range[0]>=0&&site.range[0]<=site.range[1]&&site.range[1]<=63,"sixshift numeric range, not boolean/string");
    checks.push({label:"738-739 count range "+site.UD2,kind:"bounded_integer_range",value:site.range});
  }
  booleanSite("778 variable guard exclusion",shift.three_nonconstant_entry_exclusions.map(x=>x.unreachable_under_original_premises),true);
  const alignment=shift.separate_alignment;
  booleanSite("789 alignment separate",[alignment.not_one_of_six_source_checked_shifts],true);
  booleanSite("790 alignment not independently reproved",[alignment.independently_reproved_here],false);
  booleanSite("794 original alignment relation",[pre.alignment_rejection_excluded_by_derived_source_guard],true);
  booleanSite("796 scope qualification flags",Object.values(shift.original_scope_preserved),false);
  booleanSite("819 boundary LOCK untransferred",[bound.LOCK_transferred],false);
  const controls=bound.retained_control_interface;
  booleanSite("827 private mapping remains premise",[controls.private_mapping_and_ownership_are_premises],true);
  smallRange("826 retained complete activation",controls.complete_activation,[-4432,16]);
  const compensate=pre.blocks.find(x=>x.name==="compensate");
  need(compensate!==undefined,"compensate block");
  const boundary=compensate.machine_paths.find(x=>x.kind==="atomic_boundary");
  need(boundary!==undefined,"atomic boundary path");
  const marker=boundary.trace.find(x=>x.offset===24882).atomic_preinstruction_boundary;
  booleanSite("837 marker untransferred",[marker.LOCK_instruction_transferred],false);
  booleanSite("838 marker target untouched",[marker.target_memory_read_or_written],false);
  booleanSite("842 expected cell no later write",[bound.local_expected_cell.no_later_saved_write_before_cut],true);
  const atomic=routes.filter(x=>x.kind==="atomic_boundary");
  need(atomic.length===2,"two atomic saved routes");
  booleanSite("874 atomic source equality",atomic.map(x=>x.source_and_machine_equal),true);
  booleanSite("874 atomic address unchanged",atomic.map(x=>x.entry_address_is_unchanged),true);
  booleanSite("878 target untouched",atomic.map(x=>x.target_memory_accessed),false);
  booleanSite("879 numeric guard grants no permission",atomic.map(x=>x.mapping_or_permission_established),false);
  booleanSite("888 expected saved cell equality",bound.routes.map(x=>x.expected_cell_equals_RAX_before_LOCK),true);
  booleanSite("929 written primitive documentation",[primitive.scope.documentation_only],true);
  booleanSite("948 primitive remains premise",[tail.original_data_evidence.primitive_is_adopted_only_as_explicit_conditional_premise],true);
  booleanSite("951 runtime primitive not admitted",[tail.explicit_premises.primitive_runtime_admission],false);
  booleanSite("955 CAS flags not consumed",[tail.conditional_relation.CAS_flags_consumed],false);
  smallRange("909 tail activation",tail.explicit_premises.complete_activation_half_open,[-4432,16]);
  const endings=tail.conditional_relation.routes;
  booleanSite("1007 no return after fault",endings.map(x=>x.no_return_is_asserted_if_fence_or_epilogue_fails),true);
  booleanSite("1008 shared value at return unconstrained",endings.map(x=>x.no_shared_value_at_return_is_inferred),true);
  booleanSite("1048 output physical isolation",endings.map(x=>x.output_write.physical_nonaliasing_is_explicit_premise),true);
  booleanSite("1149 atomic effects not proved",[pre.atomic_memory_or_fence_effects_qualified],false);
  booleanSite("1150 numeric guard grants no mapping",[pre.target_pointer_mapping_or_permission_assumed_from_numeric_guard],false);
  return {schema:"heptakernel.f12-composition-independent-saved-schema-review.v1",
    status:"ALL_SELECTED_LITERAL_BOOLEAN_NULL_AND_RANGE_SCHEMAS_MATCH_REVISED_SOURCE",
    checks,checker_source_basis:"983301bc5b8bc27bc039519e49d769c7684ec7b8 plus exact 6fd415 revision",
    scope:{schema_data_only:true,arithmetic_or_HIA_evaluation:0,author_checker_calls:0,decoder_calls:0,target_calls:0},
    note:"Wide machine numeric fields are not compared or used in arithmetic. Full-u64 endpoints remain exact original decimal strings. Only bounded small offsets/ranges and boolean/null/string schema are inspected."};
}
