function auditOriginalSumTrace(raw, indexRaw, ledgerRaw, planRaw, model, byteTools) {
  const need = (v,m) => { if (!v) throw new Error(m); };
  const same = (a,b) => {
    if (Array.isArray(a) || Array.isArray(b)) return JSON.stringify(a) === JSON.stringify(b);
    if (a && b && typeof a === "object" && typeof b === "object") {
      const ak=Object.keys(a).sort(),bk=Object.keys(b).sort();
      return JSON.stringify(ak)===JSON.stringify(bk) && ak.every(k=>same(a[k],b[k]));
    }
    return a===b;
  };
  const id = value => byteTools.identityData(byteTools.utf8Data(value));
  const fromHex = hex => {
    need(typeof hex==="string" && hex.length%2===0 && /^[0-9a-f]*$/.test(hex), "complete lowercase byte hex");
    return Uint8Array.from(hex.match(/../g)||[], v=>parseInt(v,16));
  };
  const index = JSON.parse(indexRaw), plan = JSON.parse(planRaw);
  need(same(id(indexRaw),model.trace_row_index) &&
       same(id(planRaw),model.finite_expected_inventory) &&
       same(id(ledgerRaw),model.attempt_ledger_readback.identity),
       "complete raw plan/index/ledger identities");
  const n = model.ordinary_case_count, lines = raw.split("\n"), ledger = ledgerRaw.split("\n");
  need(lines.pop()==="" && ledger.pop()==="" && lines.length===n+6 &&
       ledger.length===2*(n+6) && index.rows.length===n+6 &&
       plan.ordinary_case_count===n && plan.cases.length===n &&
       plan.preentry_alias_attempts===6, "all original rows and ledger lines");
  const counters={},phases={},decisions={},statuses={};
  const add=(map,k,v=1)=>map[k]=(map[k]||0)+v;
  const max=(map,k,v)=>map[k]=Math.max(map[k]||0,v);
  let allocationCount=0, allocationBytes=0;
  for(let i=0;i<lines.length;i++){
    const line=lines[i]+"\n",row=JSON.parse(lines[i]);
    need(same(id(line),index.rows[i]) && row.index===i,"whole original indexed row");
    const start=JSON.parse(ledger[2*i]),finish=JSON.parse(ledger[2*i+1]);
    need(same(start,{event:"model_call_started",export:row.export,index:i,kind:row.kind,name:row.name}),
         "original start ledger binds row");
    if(i<n){
      need(row.kind==="ordinary" && row.status==="PASS" && row.name===plan.cases[i].name &&
           row.export===plan.cases[i].export && row.phase===plan.cases[i].phase,
           "saved plan and ordinary row correspondence");
      need(same(finish,{event:"model_call_returned",index:i,name:row.name,status:row.function_status}),
           "original return ledger binds row");
      for(const records of [row.before,row.after]){
        need(Array.isArray(records)&&records.length===2,"two complete roots");
        for(const record of records){
          const bytes=fromHex(record.allocation_hex);
          need(bytes.length===record.allocation_bytes && same(byteTools.identityData(bytes),record.identity),
               "whole guarded allocation bytes match original identity");
          const [lo,hi]=record.payload_span;
          need(Number.isInteger(lo)&&Number.isInteger(hi)&&lo===32&&hi>=lo&&hi+32===bytes.length&&
               record.allocation_hex===record.prefix_hex+record.payload_hex+record.suffix_hex&&
               record.prefix_hex.length===64&&record.suffix_hex.length===64&&
               record.payload_hex.length===2*(hi-lo), "complete payload and guards");
          allocationCount++; allocationBytes+=bytes.length;
        }
      }
      need(same(row.before[0],row.after[0]) &&
           row.before[1].prefix_hex===row.after[1].prefix_hex &&
           row.before[1].suffix_hex===row.after[1].suffix_hex &&
           row.expected_output_hex===row.after[1].payload_hex &&
           row.readonly_input_unchanged===true&&row.all_actual_guards_retained===true,
           "recorded readonly/guard/output byte correspondence");
      const r=row.source_model_receipt;
      need(r.step_limit===2000000&&r.call_depth_limit===32,"original limits remain recorded");
      add(counters,"ordinary_rows"); add(counters,"complete_postcall_allocation_bytes_compared",row.complete_postcall_allocation_bytes_compared);
      add(counters,"steps",r.steps);add(counters,"projection_calls",Number(row.projection_used));
      if(row.projection_used){
        add(counters,"captured_local_words",row.captured_local_words);
        add(counters,"negative_local_words",row.negative_local_words);
        max(counters,"maximum_local_words",row.captured_local_words);
        add(counters,"C_representable_success_rows",Number(row.C_intermediates_representable));
        add(counters,"HIA_modulo_extension_success_rows",Number(!row.C_intermediates_representable));
      }
      max(counters,"maximum_steps",r.steps);max(counters,"maximum_depth",r.maximum_call_depth);
      add(phases,row.phase);add(decisions,row.oracle_decision);add(statuses,String(row.function_status));
    } else {
      need(row.kind==="preentry-alias"&&row.status==="PREENTRY_CONTRACT_REFUSAL"&&
           row.source_entries===0&&row.source_returns===0&&row.before_hex===row.after_hex&&
           fromHex(row.before_hex).length===row.allocation_bytes&&row.allocation_bytes===256,
           "original alias refusal preserved complete allocation");
      need(same(finish,{event:"preentry_contract_refusal",index:i,name:row.name}),
           "original alias ledger binds row");
      need(row.source_model_receipt.steps===0&&
           Object.keys(row.source_model_receipt.function_entries).length===0,
           "alias entries are not HIA returns");
      add(counters,"alias_rows");add(counters,"alias_allocation_bytes_compared",row.allocation_bytes);
      allocationCount+=2;allocationBytes+=2*row.allocation_bytes;
    }
  }
  const traceID=id(raw);
  need(traceID.bytes===model.raw_trace_identity.bytes&&traceID.sha256===model.raw_trace_identity.sha256,
       "complete raw original trace identity");
  const summary={rows:n+6,uncompressed_bytes:traceID.bytes,sha256:traceID.sha256,
    counters,phases,decisions,statuses,all_original_row_bytes_reread:true,
    all_roots_oracle_and_receipts_rechecked:true,HIA_calls_during_readback:0};
  need(same(summary,model.saved_trace_readback),"aggregate only original saved observations");
  return {complete_raw_trace:traceID,complete_raw_rows:n+6,ordinary_rows:n,preentry_rows:6,
    complete_original_ledger_events:ledger.length,complete_indexed_row_identities:true,
    whole_guarded_allocation_identity_records:allocationCount,whole_guarded_allocation_bytes:allocationBytes,
    original_plan_row_identity_correspondence:true,all_recorded_statistics_aggregate_exactly:true,
    numerical_expected_values_independently_recomputed:false,fixture_recipe_executed:false,
    HIA_parser_or_model_executed:false,original_JSON_or_trace_reserialized:false};
}
