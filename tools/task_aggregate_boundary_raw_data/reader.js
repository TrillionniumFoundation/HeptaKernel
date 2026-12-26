function createSupplementRawRecordReader(I,M,T,spec){
 "use strict";
 const need=M.need,same=M.same,shape=M.shape,N=M.integer,COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"],RESULT=["return","active_loans_final","instructions","blocks","loads","stores","memory_events","loan_events","block_visits","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel","root_lengths"],ROOTS=["authority","request","output"],U64=(1n<<64n)-1n;
 const PINS={driver:"dddada14a637ba0b556c088e9c541ac02455d793",vm:"7704818d957f205892305e6d6560899382b31ce8",subject:"61e004b33c91a8a4e34abd02273dd14a0f01aa49",fixture:"d9bcc3e899a61cb6a6130a0bd331d22e092a31aa"};
 shape(T,Object.keys(PINS),"four complete supplemental materials");
 need(spec&&spec.schema==="heptakernel.aggregate-boundary-raw-data.spec.v1","frozen supplement data specification");
 for(const [role,git]of Object.entries(PINS)){need(typeof T[role]==="string"&&I.gitBlob(T[role])===git,"complete fixed material "+role);const id=I.identity(T[role]);need(same({bytes:id.bytes,sha256:id.sha256,git_blob:id.git_blob},spec.materials[role]),"full material identity "+role);}
 const fixture=JSON.parse(T.fixture),subject=M.staticProgram(T.subject),ENTRIES=["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1"];
 need(fixture.schema==="heptakernel.task-aggregate-owner-boundary-supplement.v1"&&fixture.cases.length===34,"exact fixed34 fixture");
 const corpus={cases:fixture.cases.map((row,j)=>{need(row.ordinal===j&&typeof row.id==="string","fixture exact ordinal");return{ordinal:j,id:row.id,input:{authority_hex:row.input.authority_hex,request_hex:row.input.request_hex,output_hex:row.input.initial_output_hex}};})};
 need(new Set(corpus.cases.map(x=>x.id)).size===34,"unique fixed case IDs");
 const expected=corpus.cases.map((c,j)=>ENTRIES.map((entry,k)=>{
  const e=M.reference(c.input,entry),fixed=k?fixture.cases[j].expected_reference.rearm_plan:fixture.cases[j].expected_reference.owner_check;
  need(e.status_u64===fixed.status&&e.ordered_byte_stores.length===(k?fixed.writes:0),"independent exact return/store expectation "+j+"/"+k);
  const after=k?{...c.input,output_hex:fixed.output_hex}:{authority_hex:c.input.authority_hex};
  need(same(e.after,after),"independent complete root expectation "+j+"/"+k);return e;
 }));
 const outcomes=Object.fromEntries(ENTRIES.map(entry=>[entry,{}]));let storeTotal=0;
 for(const pair of expected)pair.forEach((e,j)=>{outcomes[ENTRIES[j]][e.status_u64]=(outcomes[ENTRIES[j]][e.status_u64]||0)+1;storeTotal+=e.ordered_byte_stores.length;});
 const taskTotals={original_inputs:34,calls:68,check_zero:28,check_refused:6,plan_success:13,plan_refused:21,zero_store_calls:55,stores:storeTotal,outcomes};
 need(storeTotal===40248&&same(outcomes,spec.expected_outcomes),"entire independent supplemental census");
 const zero=()=>Object.fromEntries(COUNTERS.map(k=>[k,0n]));
 const identity3=s=>{const a=I.identity(s);return{bytes:a.bytes,sha256:a.sha256,git_blob:a.git_blob};};
 function exactCounters(value,label){shape(value,COUNTERS,label);for(const k of COUNTERS)N(value[k],1000000000,label+"."+k);return value;}
 function readLine(text){
  need(typeof text==="string"&&text.length>0&&text.length<=6971989,"one bounded original JSONL record");
  need(!/[\r\n\u0000-\u001f\u007f-\uffff]/.test(text),"canonical ASCII record without line terminator");
  const parsed=M.exactJSON(text);
  for(const n of parsed.numbers)need(n.raw.length<=20&&BigInt(n.raw)<=U64,"raw integer fits exact unsigned u64 lexeme");
  need(M.stringify(parsed.value)===text,"exact original sorted compact JSON spelling");
  return parsed;
 }
 function dataObject(value){
  if(typeof value==="string")return readLine(value).value;
  need(value&&typeof value==="object","already losslessly parsed row");
  return value;
 }
 function operationCensus(program,result,entry){
  shape(result.block_visits,Object.keys(result.block_visits),"block visit mapping");
  need(Object.keys(result.block_visits).length>0,"nonempty completed block visits");
  const tally={instructions:0n,blocks:0n,loads:0n,stores:0n,borrows:0n,ends:0n,calls:0n,returns:0n};
  const loadFunctions=Object.create(null),borrowSites=Object.create(null),borrowDetails=Object.create(null),endSites=Object.create(null),callTargets=Object.create(null),starts=Object.create(null),returned=Object.create(null);
  for(const [site,visits]of Object.entries(result.block_visits)){
   N(visits,8192,"positive bounded block visits");need(visits>0n&&/^[A-Za-z_][A-Za-z0-9_]*:[A-Za-z_][A-Za-z0-9_]*$/.test(site),"known source site spelling");
   const [fn,bn]=site.split(":"),f=program.functions[fn],b=f&&f.blocks[bn];need(!!b,"visited block belongs to fixed full source");
   tally.instructions+=BigInt(b.instructions.length)*visits;tally.blocks+=visits;
   if(bn==="start")starts[fn]=(starts[fn]||0n)+visits;
   const constants=Object.create(null),viewOrigins=Object.create(null);
   for(const ins of b.instructions){
    if(ins.op==="const")constants[ins.targetName]={type:ins.type,value:ins.literal.value};
    if(ins.op==="buffer.load"){tally.loads+=visits;loadFunctions[fn]=(loadFunctions[fn]||0n)+visits;}
    if(ins.op==="store")tally.stores+=visits;
    if(ins.op==="copy_range"||ins.op==="fill_range"){
     const name=ins.args[ins.op==="copy_range"?4:2],count=constants[name];
     need(count&&count.type==="usize"&&typeof count.value==="bigint"&&count.value<=1960n,"complete fixed byte-range constant in this source block");
     tally.stores+=count.value*visits;
     if(ins.op==="copy_range"){tally.loads+=count.value*visits;if(count.value>0n)loadFunctions[fn]=(loadFunctions[fn]||0n)+count.value*visits;}
    }
    if(ins.op==="borrow.read"||ins.op==="borrow.read_range"){
     tally.borrows+=visits;borrowSites[site]=(borrowSites[site]||0n)+visits;
     const d={op:ins.op,offset:null,length:null};
     if(ins.op==="borrow.read_range"){const a=constants[ins.args[1]],n=constants[ins.args[2]];need(a&&n&&a.type==="usize"&&n.type==="usize"&&typeof a.value==="bigint"&&typeof n.value==="bigint","frozen source range loan constants");d.offset=a.value;d.length=n.value;}
     (borrowDetails[site]||(borrowDetails[site]=[])).push(d);
    }
    if(ins.op==="end"){tally.ends+=visits;endSites[site]=(endSites[site]||0n)+visits;}
    if(ins.op==="call"){tally.calls+=visits;callTargets[ins.target]=(callTargets[ins.target]||0n)+visits;}
    if(ins.op==="return"){tally.returns+=visits;returned[fn]=(returned[fn]||0n)+visits;}
   }
  }
  for(const fn of Object.keys(program.functions)){
   const entries=(fn===entry?1n:0n)+(callTargets[fn]||0n);
   need((starts[fn]||0n)===entries&&(returned[fn]||0n)===entries,"complete per-function entry/call/return counts");
  }
  need(tally.returns===1n+tally.calls,"complete transitive ordinary returns");
  need(result.instructions===tally.instructions&&result.blocks===tally.blocks,"all charged instructions and terminals from actual visited blocks");
  need(result.instructions>0n&&result.instructions<=result.instruction_fuel&&result.blocks>0n&&result.blocks<=result.block_fuel,"actual result within unchanged supplied fuels");
  need(BigInt(result.loads.length)===tally.loads&&BigInt(result.stores.length)===tally.stores&&result.loans_started===tally.borrows&&result.loans_ended===tally.ends,"canonical byte and loan operation counts including full ranges");
  return {tally,loadFunctions,borrowSites,borrowDetails,endSites};
 }
 function verifyReturned(result,delta,program,entry,views,backingHex,expectedBackingHex,expectedReturn,bounds){
  shape(result,RESULT,"exact complete returned record");exactCounters(delta,"complete returned counter delta");
  for(const k of ["active_loans_final","instructions","blocks","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel"])N(result[k],65536,"exact returned integer "+k);
  need(result.instruction_fuel===BigInt(bounds.fuel)&&result.block_fuel===BigInt(bounds.block_fuel),"exact fixed caller fuels");
  need(result.active_frames_max>=1n&&result.active_frames_max<=4n,"original four-frame bound");
  need(result.instructions<=BigInt(bounds.instructions)&&result.blocks<=BigInt(bounds.blocks),"fixed complete-result cost bound");
  need(typeof result.return===typeof expectedReturn&&result.return===expectedReturn,"complete typed return from independent fixed inputs");
  if(typeof result.return==="bigint")need(result.return>=0n&&result.return<=U64,"exact unsigned return width");else need(typeof result.return==="boolean","canonical boolean return");
  const rootLengths=Object.fromEntries(Object.entries(views).map(([k,v])=>[k,v.length]));
  need(same(result.root_lengths,rootLengths),"all complete root lengths and original argument indices");
  for(const key of ["loads","stores","memory_events","loan_events"])need(Array.isArray(result[key])&&result[key].length<=131072,"bounded complete event list "+key);
  const op=operationCensus(program,result,entry),backings=backingHex.map(M.bytes),seenLoads=[],seenStores=[],loadFunctionCounts=Object.create(null);
  for(const e of result.memory_events){
   need(Array.isArray(e)&&e.length===4&&(e[0]==="load"||e[0]==="store"),"complete root-tagged byte event");
   const root=N(e[1],15,"memory root index"),v=views[String(root)];need(!!v,"memory root is an original view argument");
   const offset=N(e[2],65536,"logical memory byte offset"),byte=N(e[3],255,"exact byte event value");
   need(offset<v.length,"memory byte within complete logical root");
   const physical=v.offset+offset;need(physical>=0&&physical<backings[v.backing].length,"byte within original backing");
   if(e[0]==="load"){need(backings[v.backing][physical]===byte,"ordered live load value");seenLoads.push([e[1],e[2],e[3]]);}
   else{need(!v.readonly&&v.mutable,"store respects original mutable capability");backings[v.backing][physical]=byte;seenStores.push([e[1],e[2],e[3]]);}
  }
  for(const x of result.loads){need(Array.isArray(x)&&x.length===4&&typeof x[0]==="string","complete load projection");N(x[1],15,"load root");N(x[2],65536,"load offset");N(x[3],255,"load byte");need(op.loadFunctions[x[0]]>0n,"load function has a visited load opcode");loadFunctionCounts[x[0]]=(loadFunctionCounts[x[0]]||0n)+1n;}
  for(const x of result.stores){need(Array.isArray(x)&&x.length===3,"complete store projection");N(x[0],15,"store root");N(x[1],65536,"store offset");N(x[2],255,"store byte");}
  need(same(seenStores,result.stores)&&same(seenLoads,result.loads.map(x=>x.slice(1))),"both complete byte event projections agree");
  need(same(loadFunctionCounts,op.loadFunctions),"exact source-function load frequency");
  need(same(backings.map(M.hex),expectedBackingHex),"recorded events reconstruct every complete original backing");
  const active=new Map(),borrowCounts=Object.create(null),endCounts=Object.create(null);let started=0,ended=0;
  for(const e of result.loan_events){
   need(Array.isArray(e)&&e.length>0,"complete ordered loan event");
   if(e[0]==="borrow.read"||e[0]==="borrow.read_range"){
    need(e.length===7,"complete readonly loan event");
    const id=N(e[1],65536,"loan id"),parent=e[2]===null?null:N(e[2],65536,"parent loan id"),root=N(e[3],15,"loan original root"),v=views[String(root)];
    need(id===++started&&!active.has(id)&&(parent===null||active.has(parent)),"fresh sequential loan with live optional parent");
    const offset=N(e[4],65536,"root-relative loan offset"),length=N(e[5],65536,"loan extent"),site=e[6];
    need(v&&offset<=v.length&&length<=v.length-offset&&typeof site==="string"&&op.borrowSites[site]>0n,"complete root-relative interval and eligible borrow site");
    const count=borrowCounts[site]||0n,descriptors=op.borrowDetails[site],descriptor=descriptors[Number(count%BigInt(descriptors.length))];
    need(e[0]===descriptor.op,"actual source borrow opcode");
    const p=parent===null?{root,offset:0,length:v.length}:active.get(parent);
    need(p.root===root&&p.offset<=offset&&length<=p.offset+p.length-offset,"nested loan remains inside original live ancestor");
    if(descriptor.op==="borrow.read")need(offset===p.offset&&length===p.length,"whole readonly reborrow preserves parent interval");
    else need(descriptor.offset<=BigInt(p.length)&&descriptor.length<=BigInt(p.length)-descriptor.offset&&e[4]===BigInt(p.offset)+descriptor.offset&&e[5]===descriptor.length,"exact checked source range within parent root");
    active.set(id,{parent,root,offset,length,site});borrowCounts[site]=count+1n;
   }else{
    need(e[0]==="loan.end"&&e.length===3,"explicit loan.end event");
    const id=N(e[1],65536,"ended loan id"),loan=active.get(id);
    need(!!loan&&typeof e[2]==="string"&&op.endSites[e[2]]>0n,"end one live loan in an eligible source site");
    need(loan.site===e[2],"frame-local loan is closed in its source block");
    need(!Array.from(active.values()).some(v=>v.parent===id),"end children before parent");
    active.delete(id);ended++;endCounts[e[2]]=(endCounts[e[2]]||0n)+1n;
   }
  }
  need(active.size===0&&started===ended&&BigInt(started)===result.loans_started&&BigInt(ended)===result.loans_ended&&result.active_loans_final===0n,"ordinary-return loan closure");
  need(same(borrowCounts,op.borrowSites)&&same(endCounts,op.endSites),"exact visited loan source-site frequencies");
  const d={parses:0n,calls:1n,returns:1n,instructions:op.tally.instructions,blocks:op.tally.blocks,internal_calls:op.tally.calls,loads:op.tally.loads,stores:op.tally.stores,loans_started:op.tally.borrows,loans_ended:op.tally.ends};
  need(same(delta,d),"all transitive returned counter fields");
  return {delta:d,frames:result.active_frames_max,loads:op.tally.loads,stores:op.tally.stores,loans:BigInt(started)};
 }
 function task(row,ordinal){
  row=dataObject(row);need(Number.isInteger(ordinal)&&ordinal>=0&&ordinal<68,"task stream ordinal domain");
  const caseIndex=Math.floor(ordinal/2),entryIndex=ordinal%2,c=corpus.cases[caseIndex],entry=ENTRIES[entryIndex],e=expected[caseIndex][entryIndex],roots=entryIndex===0?["authority"]:ROOTS;
  shape(row,["ordinal","id","entry","result","after","guards","counter_delta"],"exact original task row fields");
  need(row.ordinal===BigInt(caseIndex)&&row.id===c.id&&row.entry===entry,"case-major then export-major fixed original order");
  shape(row.after,roots.map(x=>x+"_hex"),"complete task after roots");
  need(same(row.after,e.after),"independent mathematical complete after roots");
  need(Array.isArray(row.guards)&&row.guards.length===roots.length,"all complete guarded roots");
  const before=[],after=[],views={};
  roots.forEach((name,j)=>{
   const payload=c.input[name+"_hex"],following=e.after[name+"_hex"],off=16+(caseIndex+j+entryIndex)%8,prefix=(160+j).toString(16).repeat(off),suffix=(208+j).toString(16).repeat(17),g=row.guards[j];
   shape(g,["offset","before_hex","after_hex"],"exact guard fields");
   need(g.offset===BigInt(off)&&g.before_hex===prefix+payload+suffix&&g.after_hex===prefix+following+suffix,"fixed ordinal and entry-specific complete guards");
   before.push(g.before_hex);after.push(g.after_hex);views[String(j)]={backing:j,offset:off,length:payload.length/2,readonly:entryIndex===0||j<2,mutable:true};
  });
  const stores=e.ordered_byte_stores.map(x=>[ROOTS.indexOf(x.root),x.offset,x.value]);
  need(same(row.result.stores,stores),"independent exact ordered task byte stores");
  const limits=entryIndex===0?{instructions:22948,blocks:884,loads:2912,stores:0}:{instructions:37631,blocks:2817,loads:5952,stores:3096};
  const detail=verifyReturned(row.result,row.counter_delta,subject,entry,views,before,after,BigInt(e.status_u64),{fuel:65536,block_fuel:8192,...limits});
  need(row.result.loads.length<=limits.loads&&row.result.stores.length<=limits.stores,"complete subject ABI byte-effect bounds");
  for(const loan of row.result.loan_events)if(loan[0]!=="loan.end")need(loan[0]==="borrow.read_range"&&loan[3]===0n&&loan[4]===640n&&loan[5]===128n,"canonical authority-ledger loan root and exact extent");
  if(entryIndex===0||e.status_u64!=="0")need(row.result.stores.length===0&&roots.every(name=>row.after[name+"_hex"]===c.input[name+"_hex"]),"authority check and all refused plans preserve full original roots with zero writes");
  return {kind:"task",ordinal,case_ordinal:caseIndex,id:c.id,entry,entry_index:entryIndex,admitted:entryIndex===1&&e.status_u64==="0",status_u64:e.status_u64,reason:e.reason,...detail};
 }

 function inspectFailure(envelope,ordinal){
  need(Number.isSafeInteger(ordinal)&&ordinal>=0&&ordinal<68,"bounded failed call ordinal");
  envelope=dataObject(envelope);shape(envelope,["schema","call_ordinal","returned","record"],"complete failed envelope");
  need(envelope.schema==="heptakernel.task-aggregate-owner-boundary-source.actual-call.v1"&&envelope.call_ordinal===BigInt(ordinal)&&envelope.returned===false,"failed envelope identity");
  const row=envelope.record,j=Math.floor(ordinal/2),k=ordinal%2,c=corpus.cases[j],roots=k?ROOTS:["authority"];
  shape(row,["ordinal","id","entry","after","guards","counter_delta","exception","failure_context_returned"],"complete actual failed record");
  need(row.ordinal===BigInt(j)&&row.id===c.id&&row.entry===ENTRIES[k]&&row.failure_context_returned===false,"failed row exact fixed case");
  exactCounters(row.counter_delta,"actual failed delta");
  need(row.counter_delta.parses===0n&&row.counter_delta.calls<=1n&&row.counter_delta.returns===0n,"actual failed run counter shape");
  shape(row.exception,["type","module","message","traceback"],"complete exception fields");
  for(const key of ["type","module","message","traceback"])need(typeof row.exception[key]==="string","actual exception text "+key);
  need(row.exception.type.length>0&&row.exception.module.length>0&&row.exception.traceback.length>0,"nonempty original exception identity/trace");
  shape(row.after,roots.map(x=>x+"_hex"),"all actual failed logical roots");
  need(Array.isArray(row.guards)&&row.guards.length===roots.length,"all actual failed guarded backings");
  roots.forEach((name,i)=>{const payload=c.input[name+"_hex"],off=16+(j+i+k)%8,prefix=(160+i).toString(16).repeat(off),suffix=(208+i).toString(16).repeat(17),g=row.guards[i];
   shape(g,["offset","before_hex","after_hex"],"failed complete guard record");
   need(g.offset===BigInt(off)&&g.before_hex===prefix+payload+suffix,"fixed failed original backing");
   const after=M.bytes(row.after[name+"_hex"]),full=M.bytes(g.after_hex);
   need(after.length===payload.length/2&&full.length===g.before_hex.length/2&&M.hex(full.slice(off,off+after.length))===row.after[name+"_hex"],"failed full backing and logical root agree");
  });
  return {kind:"UNEXPECTED_FAILED_CALL_DIAGNOSTIC_ONLY",ordinal,id:c.id,entry:ENTRIES[k],delta:row.counter_delta,
   returned_context_available:false,event_trace_reconstructed:false,qualifies_as_expected_refusal:false};
 }
 function caseEnvelope(envelope,ordinal){
  need(Number.isSafeInteger(ordinal)&&ordinal>=0&&ordinal<68,"bounded original call ordinal");
  envelope=dataObject(envelope);shape(envelope,["schema","call_ordinal","returned","record"],"complete original call envelope");
  need(envelope.schema==="heptakernel.task-aggregate-owner-boundary-source.actual-call.v1"&&envelope.call_ordinal===BigInt(ordinal)&&typeof envelope.returned==="boolean","exact call schema/order/return flag");
  if(!envelope.returned){inspectFailure(envelope,ordinal);throw Error("unexpected failed call cannot qualify supplemental PASS");}
  const detail=task(envelope.record,ordinal);
  return {call_ordinal:ordinal,id:detail.id,entry:detail.entry,returned:true,counter_delta:detail.delta,
   observer_passed:true,status_u64:detail.status_u64,entry_index:detail.entry_index,frames:detail.frames,
   byte_stores:detail.stores,admitted:detail.admitted};
 }
 function checkRecord(row,ordinal,verifiedCall){
  need(Number.isSafeInteger(ordinal)&&ordinal>=0&&ordinal<68,"bounded check ordinal");
  row=dataObject(row);shape(row,["call_ordinal","status","return_u64","byte_stores","complete_expected_roots","full_prefix_suffix_guards","exact_ordered_stores","ordinary_result_and_counters"],"exact successful check record");
  need(verifiedCall&&verifiedCall.call_ordinal===ordinal&&verifiedCall.returned===true&&verifiedCall.observer_passed===true,"paired already verified original call");
  need(row.call_ordinal===BigInt(ordinal)&&row.status==="PASS"&&row.return_u64===verifiedCall.status_u64&&
       row.byte_stores===verifiedCall.byte_stores,"check record matches independent original call");
  for(const key of ["complete_expected_roots","full_prefix_suffix_guards","exact_ordered_stores","ordinary_result_and_counters"])need(row[key]===true,"explicit true checked claim "+key);
  return {call_ordinal:ordinal,status:"PASS",return_u64:verifiedCall.status_u64,byte_stores:verifiedCall.byte_stores};
 }
 return {sourceText:T.driver,readLine,caseEnvelope,checkRecord,inspectFailure,task,verifyReturned,operationCensus,exactCounters,zero,COUNTERS:COUNTERS.slice(),totals:taskTotals,
  fixtureInfo:{cases:corpus.cases,original_fixture:fixture,subject,entries:ENTRIES.slice(),expected},
  scope:{source_load_order_independently_proved:false,memory_loan_cross_list_order_independently_proved:false,failure_execution_trace_reconstructed:false,subject_executed:false}};
}
