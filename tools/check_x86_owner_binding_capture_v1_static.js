(function reviewOwnerBindingCapture(T,I){
  "use strict";
  const checks=[],ck=(name,v,detail=null)=>{checks.push({name,ok:!!v,...(detail===null?{}:{detail})});if(!v)throw Error(name);};
  const expectedParent="12d96b77abf8df12e00cde4ab5b653dda228024f";
  ck("actual.parent",I.identity(T.parent).git_blob===expectedParent);
  const built=eval(T.author)(T.parent,I),inverse=JSON.parse(T.inverse);
  ck("author.entire_source",built.source===T.source);
  ck("author.entire_inverse",I.canonical(built.inverse)===T.inverse);
  ck("two.complete_edits",inverse.edits.length===2);
  let text=T.source;for(const e of inverse.edits.slice().reverse()){ck("inverse.child_span."+e.child_offset,text.slice(e.child_offset,e.child_offset+e.after.length)===e.after);text=text.slice(0,e.child_offset)+e.before+text.slice(e.child_offset+e.after.length);}ck("inverse.full_parent",text===T.parent);
  text=T.parent;for(const e of inverse.edits.slice().reverse()){ck("forward.parent_span."+e.parent_offset,text.slice(e.parent_offset,e.parent_offset+e.before.length)===e.before);text=text.slice(0,e.parent_offset)+e.after+text.slice(e.parent_offset+e.before.length);}ck("inverse.full_child",text===T.source);
  const shape=eval(T.shape_checker)(T.source,T.parent,I);
  ck("shape.result.full_bytes",I.canonical(shape)===T.shape_result);
  ck("no_new_opcode",shape.summary.opcodes.length===18);
  ck("new_scope.fixed_bounds",shape.summary.conservative_expanded_cost.instructions===5528&&shape.summary.conservative_expanded_cost.blocks===1457&&shape.summary.conservative_expanded_cost.depth===3&&shape.summary.max_new_block_instructions===50);
  ck("legacy66_not_in_new_closure",shape.summary.retained_parent_block_exception.instructions===66&&!shape.summary.new_entry_function_closure.includes("f2"));
  const ABI=JSON.parse(T.abi);
  ck("ABI.exact_source",I.identity(T.source).git_blob===ABI.source_identity.git_blob);
  ck("ABI.new_physical_RW_requirement",ABI.atomic_access.source_permissions.includes("RW")&&ABI.atomic_access.source_permissions.includes("RMW"));
  ck("ABI.execution_zero",Object.entries(ABI.qualification).filter(([key])=>key!=="Git_static_only"&&key!=="physical_execution_or_atomic_transaction_proved").every(([,v])=>v===0)&&ABI.qualification.physical_execution_or_atomic_transaction_proved===false);
  const caller=JSON.parse(T.callback_abi);
  ck("actual.default_not_connected",caller.scope.default_runtime_connected===false);
  ck("actual.ordinary_receipt_not_origin",caller.scope.ordinary_receipt_authenticates_origin===false);
  ck("physical_same_profile_private_helpers",T.frame_content.startsWith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n")&&(T.frame_content.match(/^fn /gm)||[]).length===31);
  const call0=T.owner_caller.indexOf("    movq (%rax),%r13");
  const call1=T.owner_caller.indexOf("    call hia_switch_frames",T.owner_caller.indexOf("    movq %r13,%r8",call0));
  const call2=T.owner_caller.indexOf("    call hia_publish_owner",T.owner_caller.indexOf("    movq %rbp,%rcx",call1));
  ck("actual.caller.order",call0>0&&T.owner_caller.lastIndexOf("call hia_select_parked_slot",call0)>0&&call1>call0&&call2>call1);
  for(const [a,b]of [["f0","hia_publish_frame"],["f1","hia_consume_frame"],["f2","hia_switch_frames"],["f3","hia_publish_owner"],["f4","hia_select_parked_slot"]])ck("actual.alias."+a,T.alias_map.includes(a+"="+b));
  const generatedCases=eval(T.case_builder)(T.parent_cases,I),fixture=JSON.parse(T.cases);
  ck("all_input_bytes_rebuilt",I.canonical(generatedCases)===T.cases);
  ck("case_count",fixture.cases.length===161&&fixture.counts.retained_plan_successes===71&&fixture.counts.stable===154&&fixture.counts.external_assumption_counterexamples===2);
  const reference=eval(T.reference),specification=eval(T.specification),rows=[],witnesses=[];
  let positive=0,retainedReady=0,refused=0;
  const word=(hex,offset)=>{let x=0n;for(let j=0;j<8;j++)x|=BigInt("0x"+hex.slice(2*(offset+j),2*(offset+j)+2))<<BigInt(8*j);return x;};
  for(const c of fixture.cases){
    const v=reference(c,I),s=v.summary,n=c.id,at=BigInt(c.arguments[5]),prior=BigInt(c.arguments[1]),target=1-Number(prior&1n);
    rows.push({id:n,classification:c.classification,...s});
    ck(n+".no_model_address_error",s.stage!=="MODEL_ADDRESS_OR_INPUT_ERROR");
    ck(n+".all_roots_no_own_change_outside_output",s.logical_changes_outside_private_output===0);
    ck(n+".complete624_bytes",s.output_hex.length===1248&&s.binding_hex.length===928&&s.raw_hex.length===320);
    if(!c.perturbations.length){
      const independent=specification(c);
      ck(n+".independent_admission",s.published===independent.published&&s.return_u64===independent.return_u64);
      if(s.published){ck(n+".independent_full_output",s.output_hex===independent.output_hex);positive++;}else refused++;
    }else if(c.classification==="external-assumption-counterexample"){
      ck(n+".exclusion_counterexample_retained",s.published&&v.external_changes.length===1);
      witnesses.push({id:n,summary:s,events:v.events,external_changes:v.external_changes,meaning:"An actor violating required exclusion/stability can change owner or frame after revalidation; capture success is not an atomic handoff proof."});
    }else ck(n+".late_change_refused",!s.published&&s.return_u64==="0");
    if(s.published){
      const puts=v.events.filter(x=>x.kind==="cmpxchg64"&&/^(binding\[|binding-request\[|raw-output\[|publish-magic$)/.test(x.tag));
      const expected=[...Array.from({length:19},(_,i)=>at+8n*BigInt(i+1)),...Array.from({length:38},(_,i)=>at+160n+8n*BigInt(i)),...Array.from({length:20},(_,i)=>at+464n+8n*BigInt(i)),at].map(String);
      ck(n+".78_ordered_private_word_CAS",puts.length===78&&JSON.stringify(puts.map(x=>x.address))===JSON.stringify(expected));
      ck(n+".publish_last",puts.at(-1).tag==="publish-magic"&&puts.at(-1).replacement==="3552848952062857032");
      ck(n+".full_Q_retained",s.binding_hex.slice(320)===c.request_words.map(x=>{let v=BigInt(x),h="";for(let j=0;j<8;j++){h+=(v&255n).toString(16).padStart(2,"0");v>>=8n;}return h;}).join(""));
      ck(n+".raw_equals_copied_Q_frame",s.raw_hex===s.binding_hex.slice(608,928));
      ck(n+".old_parity_physical_return",word(s.binding_hex,88+8*target)===BigInt(s.return_u64)&&word(s.binding_hex,136)===prior+1n);
      ck(n+".full_prior",word(s.binding_hex,16)===prior&&word(s.binding_hex,24)===prior);
      ck(n+".full_epoch",word(s.binding_hex,32)===BigInt(c.arguments[2])&&word(s.binding_hex,40)===BigInt(c.arguments[2]));
      const frameReads=v.events.filter(e=>e.kind==="cmpxchg64"&&e.tag.startsWith("physical-frame["));
      const qReads=v.events.filter(e=>e.kind==="cmpxchg64"&&e.tag.startsWith("captured-request-frame["));
      for(let i=0;i<20;i++){
        ck(n+".physical_word."+i,frameReads[i].address===String(BigInt(s.return_u64)+8n*BigInt(i)));
        ck(n+".copied_Q_word."+i,qReads[i].address===String(at+304n+8n*BigInt(i))&&frameReads[i].observed===qReads[i].observed);
      }
      const generations=v.events.filter(e=>e.kind==="cmpxchg64"&&e.tag.endsWith(".owner-generation"));
      ck(n+".two_old_generation_checks",generations.length===2&&generations.every(e=>e.expected===String(prior)&&e.replacement===String(prior)&&e.observed===String(prior)));
      if(c.origin.kind==="frozen-logical-plan-reference"){retainedReady++;ck(n+".exact_old_B",s.binding_hex===c.origin.old_binding_hex);}
    }
    if(c.first_mismatch_word!==undefined){
      const i=c.first_mismatch_word,puts=v.events.filter(x=>x.kind==="cmpxchg64"&&/^(binding\[|binding-request\[|raw-output\[)/.test(x.tag));
      ck(n+".late_first_difference",s.stage==="raw-frame-mismatch"&&s.magic==="0"&&puts.length===57+i);
      ck(n+".no_publication",!v.events.some(x=>x.kind==="cmpxchg64"&&x.tag==="publish-magic"));
      for(let j=0;j<20;j++)ck(n+".raw_partial."+j,word(s.raw_hex,j*8)===(j<i?BigInt(c.request_words[18+j]):0n));
    }
    if(n.startsWith("output/not-empty-"))ck(n+".occupied_output_untouched",s.logical_changed_words===0&&!v.events.some(x=>x.kind==="cmpxchg64"&&/^(binding\[|binding-request\[|raw-output\[|publish-magic$)/.test(x.tag)));
  }
  ck("stable76_ready78_refused",positive===76&&refused===78);
  ck("old68_ready3_align_refusals",retainedReady===68&&rows.slice(0,71).filter(x=>!x.published).length===3);
  ck("two_concurrency_counterexamples",witnesses.length===2);
  const sourceMap=[...T.source.matchAll(/^fn (f\d+)\([\s\S]*?^end\n/gm)],functions=Object.fromEntries(sourceMap.map(m=>[m[1],m[0]]));
  const fieldSites=[[8,"const",1],[16,"prior"],[24,"prior"],[32,"epoch"],[40,"epoch"],[48,"reg",24],[56,"reg",32],[64,"reg",40],[72,"reg",48],[80,"reg",56],[88,"frame0"],[96,"frame1"],[104,"reg",64],[112,"reg",72],[120,"value0"],[128,"value1"],[136,"next"],[144,"const",0],[152,"const",0]];
  const fieldHeads=[...functions.f14.matchAll(/^block (\w+)\([^\n]*\)\n/gm)],fb={};
  fieldHeads.forEach((m,i)=>fb[m[1]]=functions.f14.slice(m.index+m[0].length,i+1<fieldHeads.length?fieldHeads[i+1].index:functions.f14.lastIndexOf("\nend")));
  for(const parity of ["even","odd"])for(let j=0;j<fieldSites.length;j++){
    const [off,kind,v]=fieldSites[j],name=j===0?parity:parity+j,s=fb[name];
    ck("source.f14."+name+".offset",s.includes('offset:u64 = const() {"value":'+off+'}'));
    let value;
    if(kind==="const"){value="value";ck("source.f14."+name+".constant",s.includes('value:u64 = const() {"value":'+v+'}'));}
    else if(kind==="reg"){value="value";ck("source.f14."+name+".registration_offset",s.includes('off_value:u64 = const() {"value":'+v+'}')&&s.includes('value:u64 = call(r,off_value) {"function":"f7"}'));}
    else if(kind==="next"){value="value";ck("source.f14."+name+".nonwrapping_next_expression",s.includes("value:u64 = int.add.wrap(prior,one)"));}
    else if(kind==="frame0")value=parity==="even"?"current":"frame";
    else if(kind==="frame1")value=parity==="even"?"frame":"current";
    else if(kind==="value0"){value=parity==="even"?"value":"frame";if(value==="value")ck("source.f14."+name+".active_zero",s.includes('value:u64 = const() {"value":0}'));}
    else if(kind==="value1"){value=parity==="odd"?"value":"frame";if(value==="value")ck("source.f14."+name+".active_zero",s.includes('value:u64 = const() {"value":0}'));}
    else value=kind;
    ck("source.f14."+name+".exact_store_value",s.includes('written:u64 = call(out,offset,'+value+') {"function":"f8"}'));
    ck("source.f14."+name+".failure_edge",s.trim().endsWith(" no()"));
  }
  for(const [fn,snippet]of [
    ["f7","observed:u64 = x86.atomic.cmpxchg64(address,zero,zero)"],
    ["f8","old:u64 = x86.atomic.cmpxchg64(address,zero,value)"],
    ["f12",'chosen:u64 = call(owner,prior,s0,s1) {"function":"f4"}'],
    ["f12",'av:u64 = call(active,z) {"function":"f7"}'],
    ["f12",'frame:u64 = call(target,z) {"function":"f7"}'],
    ["f12",'actual:u64 = call(ep,z) {"function":"f7"}'],
    ["f15",'limit:u64 = const() {"value":304}'],
    ["f15",'base:u64 = const() {"value":160}'],
    ["f16",'limit:u64 = const() {"value":160}'],
    ["f16",'qb:u64 = const() {"value":304}'],
    ["f16",'base:u64 = const() {"value":464}'],
    ["f17",'last:u64 = const() {"value":18446744073709551613}'],
    ["f17",'again:u64 = call(r,prior,epoch,current) {"function":"f12"}'],
    ["f17",'valid:u64 = call(out,zero,magic) {"function":"f8"}']
  ])ck("source.site."+fn+"."+snippet,functions[fn].includes(snippet));
  ck("producer.does_not_publish_owner_generation",!functions.f17.includes('"function":"f3"')&&!functions.f12.includes('"function":"f3"'));
  ck("producer.no_park_take",!functions.f17.includes('"function":"f2"')&&!functions.f17.includes('"function":"f0"')&&!functions.f17.includes('"function":"f1"'));
  ck("only_existing_physical_primitives",!T.source.includes("buffer.")&&!T.source.includes("borrow.")&&!T.source.includes("alloc"));
  return {schema:"heptakernel.owner-binding-capture-finite-review.v1",status:"STATIC_SOURCE_AND_REFERENCE_DATA_ONLY",inputs:Object.fromEntries(Object.entries(T).map(([r,t])=>[r,I.identity(t)])),checks,summary:{checks:checks.length,shape_checks:shape.checks.length,cases:161,stable_inputs:154,stable_published:positive,stable_refused:refused,retained_logical_plans:71,retained_capture_admitted:68,extra_IRQ_alignment_refusals:3,late_or_output_races_refused:5,external_exclusion_counterexamples:2,source_executed:false,physical_transaction_proved:false,shape:shape.summary},finite_results:rows,external_exclusion_witnesses:witnesses};
})
