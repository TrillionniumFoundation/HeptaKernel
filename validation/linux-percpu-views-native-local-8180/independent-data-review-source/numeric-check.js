"use strict";
/* Independent saved-data arithmetic and row-custody audit. No original Python,
 * HIA, fixture generator, target, compiler, loader or process is executed.
 * The only cases visited are records already present in the fixed binary. */
function reviewSavedNative(B, fixture, inventoryRaw, stdout, stderr, checkedRaw, originalReviewRaw, outerReportRaw) {
  const need=(x,m)=>{if(!x)throw Error(m);};
  const deep=(a,b)=> {
    if(a===b)return true;
    if(typeof a!==typeof b||a===null||b===null)return false;
    if(Array.isArray(a))return Array.isArray(b)&&a.length===b.length&&a.every((x,i)=>deep(x,b[i]));
    if(typeof a==="object")return !Array.isArray(b)&&Object.keys(a).sort().join("\0")===Object.keys(b).sort().join("\0")&&Object.keys(a).every(k=>deep(a[k],b[k]));
    return false;
  };
  function canonical(x) {
    if(x===null||typeof x!=="object")return JSON.stringify(x);
    if(Array.isArray(x))return "["+x.map(canonical).join(",")+"]";
    return "{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canonical(x[k])).join(",")+"}";
  }
  const inventory=JSON.parse(inventoryRaw),originalReview=JSON.parse(originalReviewRaw),outer=JSON.parse(outerReportRaw);
  need(canonical(inventory)+"\n"===inventoryRaw,"entire inventory canonical bytes, including no hidden JSON duplicate keys");
  need(inventory.schema==="heptakernel.percpu-views-native-fixture-inventory.v1"&&inventory.status==="PLANNED_FINITE_BYTES_NOT_NATIVE_RESULTS","fixture inventory schema");
  need(fixture.length>=16&&fixture.length<=8388608,"fixed fixture bytes");
  const dv=new DataView(fixture.buffer,fixture.byteOffset,fixture.byteLength);
  const u32=(p)=>{need(p>=0&&p+4<=fixture.length,"u32 bounds");return dv.getUint32(p,true);};
  const hex=a=>{let r="";for(const n of a)r+=n.toString(16).padStart(2,"0");return r;};
  const unhex=h=>{need(typeof h==="string"&&/^(?:[0-9a-f]{2})*$/.test(h),"canonical hex");return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));};
  const little=(a,p)=>{need(p>=0&&p+8<=a.length,"u64 bounds");let v=0n;for(let j=7;j>=0;j--)v=v*256n+BigInt(a[p+j]);return v;};
  const MOD64=18446744073709551616n,HALF64=9223372036854775808n,MOD32=4294967296n,HALF32=2147483648n;
  const modulo64=x=>((x%MOD64)+MOD64)%MOD64;
  const signed64=x=>x<HALF64?x:x-MOD64;
  const signed32=x=>{const z=x%MOD32;return z<HALF32?z:z-MOD32;};
  const absWrap=x=>x===-HALF64?-HALF64:x<0n?-x:x;
  const compare=(a,b)=>a===b?0n:a<b?-1n:1n;
  const pack=ws=>{let out="";for(const w of ws){let v=modulo64(w);for(let j=0;j<8;j++){out+=Number(v%256n).toString(16).padStart(2,"0");v/=256n;}}return out;};
  const forms=[[8,8],[8,8],null,null,[32,16],[16,8],[24,40],[32,40]];
  const witness={negative_identity:0,negative_positive_clamp:0,negative_raw_sum:0,positive_sum_clamped:0,
    nonzero_local_high32:0,strict_threshold_equal:0,plan_abs_MIN_slow:0,u32_product_wrap:0,
    plan_full_order_differs_from_delta_sign:0,add_negative_batch:0,add_abs_MIN:0,retry_retained_high32:0,
    retry_ignored_observed_high32:0,retry_differs_from_fresh_signextension:0,precise_negative_sum:0};
  function numeric(op,bytes,outLength) {
    const valid=op===2||op===3 ? bytes.length>=8&&bytes.length%8===0&&outLength===8
      :bytes.length===forms[op][0]&&outLength===forms[op][1];
    if(!valid)return {status:1,output:"a5".repeat(outLength)};
    let w=[];for(let p=0;p<bytes.length;p+=8)w.push(little(bytes,p));
    let result;
    if(op===0){result=[w[0]];if(signed64(w[0])<0n)witness.negative_identity++;}
    else if(op===1){const v=signed64(w[0]);result=[v<0n?0n:v];if(v<0n)witness.negative_positive_clamp++;}
    else if(op===2||op===3) {
      let total=w[0];for(const local of w.slice(1)){total+=signed32(local);if(local>=MOD32)witness.nonzero_local_high32++;}
      total=modulo64(total);
      if(op===2&&signed64(total)<0n)witness.negative_raw_sum++;
      if(op===3&&signed64(total)<0n)witness.positive_sum_clamped++;
      result=[op===3&&signed64(total)<0n?0n:total];
    } else if(op===4) {
      const delta=signed64(modulo64(w[0]-w[1])),magnitude=absWrap(delta);
      const product=(w[2]%MOD32)*(w[3]%MOD32),threshold=product%MOD32;
      const direct=magnitude>threshold;
      if(magnitude===threshold)witness.strict_threshold_equal++;
      if(delta===-HALF64){need(!direct,"MIN always goes precise");witness.plan_abs_MIN_slow++;}
      if(product>=MOD32)witness.u32_product_wrap++;
      if(direct&&compare(signed64(w[0]),signed64(w[1]))!==compare(delta,0n))witness.plan_full_order_differs_from_delta_sign++;
      result=direct?[0n,compare(signed64(w[0]),signed64(w[1]))]:[1n,0n];
    } else if(op===5)result=[compare(signed64(w[0]),signed64(w[1]))];
    else {
      let cursor=w[0];
      if(op===7) {
        const high=(cursor/MOD32)*MOD32;cursor=high+(w[3]%MOD32);
        need(cursor/MOD32===w[0]/MOD32,"retry high32 preserved");
        if(high!==0n)witness.retry_retained_high32++;
        if(w[3]>=MOD32)witness.retry_ignored_observed_high32++;
        if(cursor!==modulo64(signed32(w[3])))witness.retry_differs_from_fresh_signextension++;
      }
      const total=modulo64(cursor+w[1]),batch=signed32(w[2]),magnitude=absWrap(signed64(total));
      if(batch<0n)witness.add_negative_batch++;
      if(signed64(total)===-HALF64)witness.add_abs_MIN++;
      result=[magnitude>=batch?1n:0n,cursor,total,cursor%MOD32,total%MOD32];
    }
    return {status:0,output:pack(result)};
  }
  need(hex(fixture.subarray(0,8))==="50434e5630303100"&&u32(8)===1,"original binary magic/version");
  const count=u32(12);need(count>0&&count<=20000&&count===inventory.record_count&&inventory.records.length===count,"binary/inventory count");
  need(deep(B.identityData(fixture),inventory.binary),"whole fixture identity");
  let position=16;const records=[],tags={};
  for(let n=1;n<=count;n++) {
    need(position+32<=fixture.length,"complete binary record header");
    const header=Array.from({length:8},(_,i)=>u32(position+4*i));position+=32;
    const [id,kind,operation,placement,inN,outN,auxN,control]=header;
    need(id===n&&kind<=2&&operation<8&&placement<3&&inN<=1032&&auxN<=1032&&outN<=64,"original record fixed bounds");
    need(position+inN+auxN<=fixture.length,"record complete data");
    const input=fixture.subarray(position,position+inN);position+=inN;
    const auxiliary=fixture.subarray(position,position+auxN);position+=auxN;
    const frozen=inventory.records[n-1];
    const exact={record:id,kind,operation,placement,output_bytes:outN,control,tag:frozen.tag,input_hex:hex(input),auxiliary_hex:hex(auxiliary)};
    need(typeof frozen.tag==="string"&&deep(exact,frozen),"all binary fields/data equal complete inventory record "+n);
    if(kind===0)need(auxN===0&&control===0,"ordinary hidden data");
    if(kind===1)need(operation===4&&inN===32&&outN===8&&control===0&&auxN>=8&&auxN%8===0&&hex(auxiliary.subarray(0,8))===hex(input.subarray(0,8)),"composition shared captured global");
    if(kind===2)need(auxN===0&&control>=1&&control<=7&&inN>=8&&outN>=8,"negative-control fixed source shape");
    records.push({...exact,input,auxiliary});tags[frozen.tag]=(tags[frozen.tag]||0)+1;
  }
  need(position===fixture.length,"entire binary EOF");
  const plannedTags={"read-full64-and-positive":468,"sum-captured-local-low32":1980,"sum-random-length":192,
    "exact-full-signed-order":588,"plan-u32-product-and-full-order":4704,"plan-strict-threshold-neighbours":315,
    "add-plan-wrapped-sum-and-signed-batch":3528,"add-retry-replace-low32-preserve-high32":2304,
    "shape-invalid-input":96,"shape-invalid-output":96,"borrow-rejected-before-entry":168,
    "read-plan-conditional-raw-sum-exact":345};
  need(deep(tags,plannedTags),"every saved recipe category count from original static dimensions");
  for(let p=0;p<count;p+=3) {
    const triple=records.slice(p,p+3);need(triple.length===3,"complete saved placement triple");
    const without=r=>{const {record,placement,input,auxiliary,...v}=r;return v;};
    need(triple.every((r,i)=>r.placement===i&&deep(without(r),without(triple[0]))),"all complete placement repetitions");
  }
  need(stderr===""&&stdout.length>0&&stdout.endsWith("\n")&&stdout.length<=67108864,"whole stdout/empty stderr");
  need(checkedRaw.endsWith("\n"),"whole checked-record bytes");
  const lines=stdout.split("\n").slice(0,-1),checked=checkedRaw.split("\n").slice(0,-1);
  need(lines.every(s=>s.length+1<=8192),"original row byte cap");
  let rowIndex=0,calls=0,refusals=0,compositions=0,slow=0,shape=0,ordinary=0;
  const perOperation=Array(8).fill(0),perPlacement=Array(3).fill(0),refusalCells={},shapeCells={},routes={fast:[],slow:[]};
  let maxRow=0;
  function checkRow(wanted,annotation) {
    need(rowIndex<lines.length,"missing original output row");
    const raw=lines[rowIndex]+"\n";
    need(raw===JSON.stringify(wanted)+"\n","complete original stdout bytes match independent row "+(rowIndex+1));
    const id=B.identityData(B.utf8Data(raw));
    const wantChecked={row:rowIndex+1,original:id,...annotation,complete_original_row_equal:true};
    need(rowIndex<checked.length&&canonical(wantChecked)===checked[rowIndex],"complete frozen checked row/hash matches independent reconstruction "+(rowIndex+1));
    maxRow=Math.max(maxRow,raw.length);rowIndex++;
  }
  function call(r,stage,op,input,outN) {
    const ans=numeric(op,input,outN);
    const wanted={kind:"call",record:r.record,stage,operation:op,placement:r.placement,
      input_hex:hex(input),output_bytes:outN,output_hex:ans.output,status:ans.status,target_entries:1,
      input_preserved:true,output_outside_preserved:true,mprotect_input_readonly:true,guard_pages:true};
    checkRow(wanted,{record:r.record,stage,operation:op,independent_status:ans.status,independent_output_hex:ans.output});
    calls++;perOperation[op]++;perPlacement[r.placement]++;
    if(ans.status===1){shape++;const k=op+":"+r.placement;shapeCells[k]=(shapeCells[k]||0)+1;}
    return unhex(ans.output);
  }
  for(const r of records) {
    if(r.kind===0){ordinary++;call(r,0,r.operation,r.input,r.output_bytes);}
    else if(r.kind===2) {
      const reason=r.control<=2?"alias":r.control===3?"output-permission":r.control===4?"input-permission":"backing";
      checkRow({kind:"borrow-refusal",record:r.record,operation:r.operation,placement:r.placement,control:r.control,reason,
        target_entries:0,input_preserved:true,output_preserved:true},
        {record:r.record,borrow_reason:reason,target_entries:0});
      const key=r.operation+":"+r.control+":"+r.placement;
      need(!refusalCells[key],"unique original operation/control/placement label");refusalCells[key]=1;refusals++;
    } else {
      const rough=call(r,0,0,r.input.subarray(0,8),8);
      const planInput=new Uint8Array(32);planInput.set(rough);planInput.set(r.input.subarray(8),8);
      const plan=call(r,1,4,planInput,16),route=Number(little(plan,0));need(route===0||route===1,"plan route");
      let result,precise=null;
      if(route===1) {
        precise=call(r,2,2,r.auxiliary,8);
        if(signed64(little(precise,0))<0n)witness.precise_negative_sum++;
        const exactInput=new Uint8Array(16);exactInput.set(precise);exactInput.set(r.input.subarray(8,16),8);
        result=call(r,3,5,exactInput,8);slow++;routes.slow.push(r.record);
      } else {result=plan.subarray(8,16);routes.fast.push(r.record);}
      checkRow({kind:"composition",record:r.record,route,result_hex:hex(result),raw_sum_hex:precise===null?null:hex(precise),
        stages:2+2*route,sum_entries:route,exact_entries:route},
        {record:r.record,independent_route:route,independent_result_hex:hex(result)});
      compositions++;
    }
  }
  need(rowIndex===checked.length&&rowIndex+1===lines.length,"all raw and checked rows consumed, exactly one original summary remains");
  const summary={schema:"heptakernel.percpu-views-native-stream.v1",status:"NATIVE_STREAM_COMPLETE",
    records:count,rows_before_summary:rowIndex,target_entries:calls,borrow_refusals:refusals,compositions,
    slow_compositions:slow,per_operation_entries:perOperation,data_model:"LP64",byte_order:"little",page_bytes:4096,
    original_HIA_compiler_calls:0,live_CPU_lock_atomic_kernel_qualified:false};
  need(lines[rowIndex]===JSON.stringify(summary),"complete original terminal summary raw bytes");
  need(deep(summary,originalReview.original_summary_data)&&deep(summary,outer.complete_actual_summary),"two original reported summaries");
  need(ordinary===14271&&refusals===168&&shape===192&&compositions===345&&slow===135,"observed actual category cardinalities");
  need(count===14784&&calls===15231&&rowIndex===15744,"observed original totals");
  need(Object.keys(refusalCells).length===168&&Object.keys(shapeCells).length===24&&Object.values(shapeCells).every(v=>v===8),"all guard/shape operation-placement cells");
  need(Object.values(witness).every(x=>x>0),"actual boundary witnesses present");
  const ids={fixed_fixture:B.identityData(fixture),fixture_inventory:B.identityData(B.utf8Data(inventoryRaw)),
    original_stdout:B.identityData(B.utf8Data(stdout)),original_stderr:B.identityData(B.utf8Data(stderr)),
    checked_records:B.identityData(B.utf8Data(checkedRaw)),original_summary:B.identityData(B.utf8Data(lines[rowIndex]+"\n"))};
  for(const [k,v] of Object.entries(ids))need(deep(v,originalReview[k]),"original reviewer full identity "+k);
  for(const [k,n] of Object.entries({independently_checked_original_rows:rowIndex,original_native_entries:calls,
    caller_borrow_refusals_before_entry:refusals,shape_failures_with_valid_backing:shape,
    compositions,precise_slow_compositions:slow,fast_compositions_without_sum_or_exact_entries:compositions-slow}))
    need(originalReview[k]===n,"original reviewer actual field "+k);
  need(originalReview.status==="FINITE_ORIGINAL_OBJECT_NATIVE_COMPOSITION_PASS"&&originalReview.blocking_findings.length===0,"original numeric report status");
  return {schema:"heptakernel.percpu-views-native-independent-saved-numeric-audit.v1",status:"COMPLETE_SAVED_NATIVE_DATA_NUMERIC_PASS",
    input_identities:ids,binary_records:count,all_binary_bytes_and_record_fields_match_saved_inventory:true,
    all_record_triples_match_three_placement_labels:true,all_original_stdout_rows_exactly_equal_independent_integer_reconstruction:true,
    all_saved_checked_rows_exactly_equal_independently_recomputed_row_hashes_and_numeric_values:true,
    stdout_lines:lines.length,checked_rows:rowIndex,max_raw_row_bytes:maxRow,ordinary_records:ordinary,
    original_native_entries:calls,per_operation_entries:perOperation,permitted_calls_per_placement:perPlacement,
    caller_borrow_refusals:refusals,shape_status1_entries:shape,compositions,slow_compositions:slow,fast_compositions:compositions-slow,
    fixture_category_counts:tags,boundary_witness_counts:witness,complete_terminal_summary:summary,composition_record_ids:routes,
    new_native_or_compiler_executions:0,original_reader_or_fixture_generator_executions:0,
    notes:["Only saved binary records were decoded; no original fixture recipe function was executed.",
      "Canary/protection observations are verified as exact original harness reports; this audit does not read live process memory.",
      "Alias controls1/2 repeat fixed offsets64/65 across placement labels, not three distinct physical alias locations.",
      "Finite local x86-64 LP64 native results do not qualify live per-CPU/CAS/locks/IRQ/kernel or universal compiler correctness."]};
}
return reviewSavedNative;