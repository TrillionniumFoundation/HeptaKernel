function reviewOwnerPlanOriginalDataConsumer(T,I,forbiddenLiterals){
"use strict";
const PINS={"math":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","parent_reader":"8a4c3b4906054ef164db7195bc8293f511dec778","framer":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","jssha":"65dc584be7ff14356dd2a9936c37605141b28283","driver":"dab1e3e402de537571305db146d8e33cf0cf4cfa","subject":"6f56daa113db592d98b91c9c7f231cd2f74d6fdb","vm":"7704818d957f205892305e6d6560899382b31ce8","fixture":"ce01b45adefa8fa152535238cdde83d8309fc822","abi":"777e2ebde728dbf5ac8c202004c4c65090555d00","consumer":"e453a7715f5b4287939bd349a8e782c9f9f971f7","inverse":"cd7358302bca9faed690831e31b7d220b4ff73cc","parent_consumer":"45e71b54c92969cd8ec6e55f10556f5db50dab96","parent_subject":"280cc334348f6279c33cddbe338ddf4642fb3f21"},ORDER=["math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi","consumer","inverse","parent_consumer","parent_subject"];
const checks=[],ok=(value,label,detail=null)=>{if(!value)throw Error("owner-plan-data-review: "+label);checks.push({label,pass:true,detail});},rejected=[];
ok(T&&Object.keys(T).length===ORDER.length,"exact whole input roles");
for(const role of ORDER)ok(typeof T[role]==="string"&&I.gitBlob(T[role])===PINS[role],"complete immutable material "+role,I.identity(T[role]));
const M=eval("("+T.math+")")(I),same=M.same,clone=x=>M.exactJSON(M.stringify(x)).value;
const expectReject=(label,fn)=>{let message=null;try{fn();}catch(e){message=String(e.message||e);}ok(message!==null,"targeted rejection "+label);rejected.push({label,rejected:true,message});};
const proof=JSON.parse(T.inverse);ok(proof.parent_text===T.parent_consumer&&same(proof.parent_identity,I.identity(T.parent_consumer))&&same(proof.child_identity,I.identity(T.consumer)),"actual complete constructor consumer parent and child");
ok(proof.edits.length===15,"exact fifteen complete adaptation spans");
let f=proof.parent_text;
for(const e of proof.edits){ok(same(I.identity(f),e.state_before)&&f.slice(e.offset,e.offset+e.old.length)===e.old&&e.count===1,"forward full state and span "+e.label);f=f.slice(0,e.offset)+e.new+f.slice(e.offset+e.old.length);ok(same(I.identity(f),e.state_after),"forward complete child state "+e.label);}
ok(f===T.consumer,"whole forward child text");
for(const e of [...proof.edits].reverse()){ok(same(I.identity(f),e.state_after)&&f.slice(e.offset,e.offset+e.new.length)===e.new,"reverse complete state and span "+e.label);f=f.slice(0,e.offset)+e.old+f.slice(e.offset+e.new.length);ok(same(I.identity(f),e.state_before),"reverse entire prior state "+e.label);}
ok(f===T.parent_consumer,"whole reverse parent text");
function unit(s,name){const a=s.indexOf("function "+name+"(");ok(a>=0&&s.indexOf("function "+name+"(",a+1)<0,"unique complete data function "+name);const lf=s.indexOf("\n",a),first=s.slice(a,lf);if(first.endsWith("}"))return s.slice(a,lf+1);const b=s.indexOf("\n}\n",lf);ok(b>lf,"complete function close "+name);return s.slice(a,b+3);}
const preserved=[];for(const name of["W","relation","id3","requestBytes","constructorRelation","closure","constructorVisits","frameLoads","frameCheck","gateVisits","inspectCheck","completeIdentity","counterZero"]){const a=unit(T.parent_consumer,name),b=unit(T.consumer,name);ok(a===b,"entire original data function retained "+name);preserved.push({name,...I.identity(a)});}
function hiaFunctions(s){const r={};for(const match of s.matchAll(/^fn ([A-Za-z_][A-Za-z0-9_]*)\([^\n]*\n[\s\S]*?^end\n/gm)){ok(!r[match[1]],"unique frozen HIA function "+match[1]);r[match[1]]=match[0];}return r;}
const oldFns=hiaFunctions(T.parent_subject),newFns=hiaFunctions(T.subject);
ok(Object.keys(oldFns).length===22&&Object.keys(newFns).length===26,"twenty-two frozen functions plus four planner functions");
for(const[name,body]of Object.entries(oldFns))ok(body===newFns[name],"whole source function retained "+name);
const material=Object.fromEntries(Object.keys(PINS).slice(0,9).map(k=>[k,T[k]])),C=eval("("+T.consumer+")")(material,I),d=C.describe();
ok(d.frozen_cases===338&&d.frozen_images===465&&same(d.expected_counts,{OWNER_HANDOFF_PLAN:71,REFUSE:262,ARGUMENT_REFUSAL:5})&&d.mixed_attempt_order.length===409,"independent full original finite census");
ok(same(d.raw_rows,[409,409])&&d.actual_binding===null&&d.maximum_chunk_bytes===65536,"bounded raw interface remains unbound");
ok(d.scope.not_proved.includes("real16-byte IRQ")&&d.scope.not_proved.includes("Aligned8-byte")&&d.scope.not_proved.includes("chronology across separate memory and loan lists"),"explicit real IRQ and physical provenance boundary");
const PROGRAM=M.staticProgram(T.subject),PLAN="native_task_owner_selected_plan_v1",CTOR="native_task_aggregate_selected_request_v1",GATE="native_task_aggregate_selected_frame_v1";
const geometry={functions:Object.keys(PROGRAM.functions).length,blocks:0,instructions:0};
for(const fn of Object.values(PROGRAM.functions))for(const block of Object.values(fn.blocks)){geometry.blocks++;geometry.instructions+=block.instructions.length;}
ok(same(geometry,{functions:26,blocks:194,instructions:3038}),"entire fixed source geometry, never VM execution");
const fields=JSON.parse(T.abi).exact_request_identity.source_map;
ok(fields.length===18&&fields.every((x,j)=>x.q===8*j),"complete original18 request-word map");
const ordinalFor=new Map();for(const a of d.mixed_attempt_order)if(a.phase==="plan")ordinalFor.set(a.ordinal,a.call_ordinal);
const kinds={},stages={},plans=[];
for(const a of d.mixed_attempt_order){
 const c=C.componentAttempt(a.call_ordinal);ok(c.call_ordinal===a.call_ordinal&&c.case_ordinal===a.ordinal&&c.id===a.id&&c.expected.kind===a.kind,"exact mixed fixed order "+a.call_ordinal);
 if(a.phase==="plan"){plans.push(c);kinds[c.expected.kind]=(kinds[c.expected.kind]||0)+1;stages[c.expected.stage]=(stages[c.expected.stage]||0)+1;ok(c.views.length===3&&c.guards.length===3&&Object.keys(c.roots_hex).length===3,"all original A/B/O backings "+a.ordinal);
  if(a.kind==="OWNER_HANDOFF_PLAN"){const next=d.mixed_attempt_order[a.call_ordinal+1];ok(next&&next.phase==="gate"&&next.ordinal===a.ordinal&&next.return_u64===c.expected.logical_frame_u64&&a.return_u64===c.expected.return_u64&&a.return_u64!==next.return_u64,"physical planner and separate logical gate return "+a.ordinal);}
 }else ok(c.views.length===2&&c.guards.length===2&&c.expected.kind==="FRAME_ADDRESS","gate has exactly two readonly views "+a.ordinal);
}
ok(same(kinds,{OWNER_HANDOFF_PLAN:71,REFUSE:262,ARGUMENT_REFUSAL:5}),"all finite input classes independently closed");
const COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"],zero=()=>Object.fromEntries(COUNTERS.map(k=>[k,0n]));
const componentSummaries=[];let shapeAccepted=0,admissionAccepted=0,suffixAccepted=0,frameAccepted=0;
for(const c of plans.filter(x=>x.expected.kind==="ARGUMENT_REFUSAL"||x.expected.stage==="shape-length")){
 const denied=c.expected.kind==="ARGUMENT_REFUSAL",delta=zero(),record={ordinal:BigInt(c.case_ordinal),id:c.id,entry:PLAN,views:c.views,guards:c.guards,counter_delta:delta};
 if(denied){record.exception={type:"ValueError",module:"builtins",message:c.expected.error,traceback:"Traceback (most recent call last):\n  [SYNTHETIC DATA INTERFACE; NO SOURCE EXECUTION]\nValueError: "+c.expected.error+"\n"};record.failure_context_returned=false;}
 else{
  const ir=PROGRAM.functions[PLAN].blocks.start.instructions.length+PROGRAM.functions[PLAN].blocks.shape.instructions.length;
  delta.calls=1n;delta.returns=1n;delta.instructions=BigInt(ir);delta.blocks=2n;
  record.result={return:BigInt(c.expected.return_u64),active_loans_final:0n,instructions:BigInt(ir),blocks:2n,loads:[],stores:[],memory_events:[],loan_events:[],block_visits:{[PLAN+":start"]:1n,[PLAN+":shape"]:1n},active_frames_max:1n,loans_started:0n,loans_ended:0n,instruction_fuel:65536n,block_fuel:8192n,root_lengths:Object.fromEntries(Object.entries(c.roots_hex).map(([name,hex],i)=>[String(i),BigInt(hex.length/2)]))};
 }
 const envelope=clone({schema:"heptakernel.task-owner-selected-plan-source.actual-call.v1",phase:"plan",call_ordinal:c.call_ordinal,returned:!denied,record});
 const summary=C.inspectObservation(envelope,c.call_ordinal);C.inspectCheck(summary.check,c.call_ordinal,summary);
 ok(summary.returned===!denied&&summary.counter_delta.stores===0n,"synthetic complete "+(denied?"pre-entry refusal":"no-load shape return")+" "+c.case_ordinal);
 if(denied)admissionAccepted++;else shapeAccepted++;
 componentSummaries.push({call_ordinal:c.call_ordinal,case_ordinal:c.case_ordinal,kind:c.expected.kind,scope:"Synthetic interface record only, not original SOURCE data."});
 const bad=(name,fn)=>expectReject(c.case_ordinal+"/"+name,()=>{const v=clone(envelope);fn(v);C.inspectObservation(v,c.call_ordinal);});
 bad("wrong-phase",v=>{v.phase="constructor";});bad("wrong-ordinal",v=>{v.record.ordinal+=1n;});
 bad("extra-expected-field",v=>{v.record.expected={};});bad("binding-readonly",v=>{v.record.views[1].readonly=false;});
 bad("binding-guard",v=>{const s=v.record.guards[1].after_hex;v.record.guards[1].after_hex=(s.startsWith("00")?"01":"00")+s.slice(2);});
 bad("delta-call-charge",v=>{v.record.counter_delta.calls+=1n;});
 if(denied){bad("fabricated-context",v=>{v.record.result={};});bad("exception-kind",v=>{v.record.exception.type="RuntimeError";});bad("traceback-truncated",v=>{v.record.exception.traceback="ValueError: "+c.expected.error+"\n";});}
 else{bad("wrong-return",v=>{v.record.result.return=0n;});bad("root2-shape",v=>{v.record.result.root_lengths["2"]+=1n;});bad("invented-store",v=>{v.record.result.stores.push([2n,0n,0n]);});}
 const wrongCheck=clone(summary.check);wrongCheck.return_u64=denied?"18446744073709551594":null;
 expectReject(c.case_ordinal+"/wrong-check-branch",()=>C.inspectCheck(wrongCheck,c.call_ordinal,summary));
}
ok(shapeAccepted===21&&admissionAccepted===5,"exact limited synthetic context coverage; no successful contexts synthesized");
for(const c of plans.filter(x=>x.expected.kind==="OWNER_HANDOFF_PLAN")){
 const suffix=C.componentSuffix(c.case_ordinal),projection={stores:suffix.stores,memory_events:suffix.events,loads:suffix.loads};
 C.checkSuccessfulSuffix(c.case_ordinal,projection);ok(suffix.events.length===568&&suffix.loads.length===264&&suffix.stores.length===304&&suffix.stores.every((x,j)=>x[0]===2&&x[1]===j),"isolated full304 writer suffix "+c.case_ordinal);suffixAccepted++;
 const corrupt=(label,fn)=>expectReject(c.case_ordinal+"/suffix/"+label,()=>{const x=clone(projection);fn(x);C.checkSuccessfulSuffix(c.case_ordinal,x);});
 corrupt("output-tagged-binding",x=>{for(const s of x.stores)s[0]=1n;for(const e of x.memory_events)if(e[0]==="store")e[1]=1n;});
 corrupt("last-output-byte",x=>{x.stores[303][2]^=1n;x.memory_events[x.memory_events.length-1][3]^=1n;});
 corrupt("source-read-tagged-binding",x=>{for(const l of x.loads)l[1]=1n;for(const e of x.memory_events)if(e[0]==="load")e[1]=1n;});
 corrupt("missing-frame-pair",x=>{x.memory_events.splice(-2);x.loads.pop();x.stores.pop();});
 const g=d.mixed_attempt_order[c.call_ordinal+1],gate=C.componentAttempt(g.call_ordinal),a=M.bytes(gate.roots_hex.authority),r=M.bytes(gate.roots_hex.request),fo=Number(gate.expected.frame_offset),loads=[];
 for(let j=0;j<160;j++)loads.push(["asr_frame_equal",0,fo+j,a[fo+j]],["asr_frame_equal",1,144+j,r[144+j]]);
 const frame={loads,block_visits:{"asr_frame_equal:start":1,"asr_frame_equal:loop":161,"asr_frame_equal:byte":160,"asr_frame_equal:yes":1}};
 C.checkFramePrefix(g.call_ordinal,frame);frameAccepted++;
 expectReject(c.case_ordinal+"/gate-uses-B304",()=>{const bad=clone(frame);for(const l of bad.loads)if(l[1]===1n)l[2]+=160n;C.checkFramePrefix(g.call_ordinal,bad);});
 if(c.case_ordinal===plans.find(x=>x.expected.kind==="OWNER_HANDOFF_PLAN").case_ordinal)
  expectReject("partial-suffix-is-not-complete-record",()=>C.inspectObservation({schema:"heptakernel.task-owner-selected-plan-source.actual-call.v1",phase:"plan",call_ordinal:c.call_ordinal,returned:true,record:{ordinal:c.case_ordinal,id:c.id,entry:PLAN,views:c.views,guards:c.guards,counter_delta:zero(),result:projection}},c.call_ordinal));
}
ok(suffixAccepted===71&&frameAccepted===71,"isolated71 suffix and71 gate comparison projections; no VM contexts invented");
const cut=T.consumer.lastIndexOf("\nreturn{\n");ok(cut>0,"exact test-only private-component exposure boundary");
const unitSource=T.consumer.slice(0,cut)+"\nreturn {cases,planVisits,checkPlanLoans};\n}";
const U=eval("("+unitSource+")")(material,I),unitCases=[U.cases.find(x=>x.expected.kind==="OWNER_HANDOFF_PLAN"),U.cases.find(x=>x.expected.request?.frame_prefix>0&&!x.expected.request.ok),U.cases.find(x=>x.expected.request&&x.expected.request.frame_prefix===0)];
for(const c of unitCases){
 const e=c.expected,visits={};for(const name of e.path)visits[PLAN+":"+name]=1n;
 if(e.kind!=="OWNER_HANDOFF_PLAN"&&e.stage!=="construct")visits[PLAN+":"+(e.return_u64==="18446744073709551594"?"shape":e.return_u64==="18446744073709551500"?"stale":"exhausted")]=1n;
 for(const name of e.geometry?.path||[])visits["osp_geometry:"+name]=1n;
 if(e.geometry?.path.includes("windows"))visits["osp_window:start"]=2n;
 for(const name of e.request?.path||[])visits["osp_request_match:"+name]=1n;
 const q=e.request,loads=[];
 if(q.frame_prefix){Object.assign(visits,{"asr_frame_equal:start":1n,"asr_frame_equal:loop":BigInt(q.frame_prefix+(q.ok?1:0)),"asr_frame_equal:byte":BigInt(q.frame_prefix),["asr_frame_equal:"+(q.ok?"yes":"no")]:1n});for(let j=0;j<q.frame_prefix;j++)loads.push(["asr_frame_equal",0n,BigInt(q.frame_offset+j),BigInt(c.roots.authority[q.frame_offset+j])],["asr_frame_equal",1n,BigInt(304+j),BigInt(c.roots.binding[304+j])]);}
 if(e.constructor){for(const name of["start",...Array.from({length:9},(_,j)=>"c"+j),"ledger","selected","address",...Array.from({length:18},(_,j)=>"word"+j),"frame"])visits[CTOR+":"+name]=1n;}
 const projection={block_visits:visits,loads};U.planVisits(c,projection);ok(true,"isolated planner/request prefix projection "+c.ordinal);
 if(q.frame_prefix)expectReject("binding-relative-offset/"+c.ordinal,()=>{const bad=clone(projection);for(const l of bad.loads)if(l[1]===1n)l[2]-=160n;U.planVisits(c,bad);});
}
const loanProjection={block_visits:{[PLAN+":request"]:1n,[CTOR+":ledger"]:1n},loan_events:[["borrow.read_range",1,null,1,160,304,PLAN+":request"],["loan.end",1,PLAN+":request"],["borrow.read_range",2,null,0,640,128,CTOR+":ledger"],["loan.end",2,CTOR+":ledger"]]};
U.checkPlanLoans(clone(loanProjection),{loans:2n});ok(true,"isolated exact B request and A ledger loan sequence");
for(const[label,alter]of [
 ["binding-root",x=>x.loan_events[0][3]=0n],["binding-offset",x=>x.loan_events[0][4]=0n],["binding-length",x=>x.loan_events[0][5]=160n],
 ["ledger-root",x=>x.loan_events[2][3]=1n],["ledger-offset",x=>x.loan_events[2][4]=0n],["missing-end",x=>x.loan_events.pop()],
 ["reordered-loans",x=>x.loan_events.reverse()],["reused-id",x=>x.loan_events[2][1]=1n]
])expectReject("loan/"+label,()=>{const x=clone(loanProjection);alter(x);U.checkPlanLoans(x,{loans:2n});});
const wide=C.readLine('{"a":18446744073709551615,"b":9007199254741009}');
ok(wide.value.a===18446744073709551615n&&wide.value.b===9007199254741009n&&wide.numbers.map(x=>x.raw).join(",")==="18446744073709551615,9007199254741009","original wide integer lexemes retained");
expectReject("duplicate-numeric-key",()=>C.readLine('{"a":1,"a":2}'));
expectReject("missing-actual-binding",()=>C.createStream(null));
ok(Array.isArray(forbiddenLiterals)&&forbiddenLiterals.length===3&&forbiddenLiterals.every((x,j)=>typeof x==="string"&&I.sha256(x)===["3d6770ca4226d9ec2e5c063a7a6ec0bf915ab2b454ebadaaaabeb6c7c610a1c7","3b8c65abd8d86ce9b065fdd8ce0c567982fbb76b2fb68bdcccd7ec07d82282f1","8335400f1c0efb3c140e388fcc342c9dac2b076c15b1286cfcd2c3bff95b3bb7"][j]),"explicit caller supplied private literal identities");
ok(!T.consumer.includes("/home/")&&forbiddenLiterals.every(x=>!T.consumer.includes(x)),"public source contains no private operational literals");
return {schema:"heptakernel.owner-plan-original-data.static-review.v1",status:"PASS_STATIC_AND_EXPLICIT_SYNTHETIC_COMPONENTS_ONLY",checks:checks.length,check_records:checks,targeted_rejections:rejected.length,rejections:rejected,
 independent_fixed_inputs:{cases:338,images:465,classification:kinds,stages,mixed_rows:409,raw_streams:2},
 synthetic_scope:{complete_shape_return_records:shapeAccepted,complete_preentry_error_records:admissionAccepted,isolated_successful_write_suffixes:suffixAccepted,isolated_gate_frame_prefixes:frameAccepted,isolated_plan_prefixes:unitCases.length,isolated_two_loan_sequence:1,successful_full_contexts_created:0,component_records:componentSummaries,test_only_private_component_factory_computed_identity:I.identity(unitSource)},
 whole_preserved_consumer_functions:preserved,whole_preserved_data_helpers:d.whole_preserved_data_helpers,source_geometry:geometry,
 actual_report:null,actual_raw_metadata:null,actual_raw_bytes:null,actual_binding:null,actual_raw_semantic_result:null,scope:d.scope,
 H_calls:0,Python_HIA_VM_native_executions:0,producer_starts:0,main_writes:0};
}
