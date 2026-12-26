function createTaskSlotRawSemanticReader(I,M,T,spec){
 "use strict";
 const need=M.need,same=M.same,shape=M.shape,N=M.integer,COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"],RESULT=["return","active_loans_final","instructions","blocks","loads","stores","memory_events","loan_events","block_visits","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel","root_lengths"],ROOTS=["request","ledger","reply"],U64=(1n<<64n)-1n;
 const PINS={driver:"da960a6eaf70ef1aac005f3cdfcee421dbcb9257",vm:"7043aba5c975f71358606a86874d9ad7aaaf2265",subject:"b710ef155b78fb49896c8d5e44ca79bf86ff9516",conformance:"dee08cb32554eed9d893c75ab79cb6b0619ee212",case_part0:"58614083cbafb303c23ceb14d33eaf096fb01717",case_part1:"606297a851e9166dd0d2419ee6603b800cd4f678",case_part2:"42d4f4d5b40408fa9b6ce936e67a896e36beea3c"};
 shape(T,Object.keys(PINS),"exact complete material roles");
 need(spec&&spec.schema==="heptakernel.task-slot-r2-independent-raw-data.spec.v1","frozen data reader specification");
 for(const [role,git]of Object.entries(PINS)){need(typeof T[role]==="string"&&I.gitBlob(T[role])===git,"complete fixed material "+role);const id=I.identity(T[role]);need(same({bytes:id.bytes,sha256:id.sha256,git_blob:id.git_blob},spec.materials[role]),"all material identities "+role);}
 const caseText=T.case_part0+T.case_part1+T.case_part2;need(I.gitBlob(caseText)==="a7945187377abb2121a1cba28db3cdfa4e37ef8a","complete original 535 joined identity");
 const corpus=JSON.parse(caseText),fixtures=JSON.parse(T.conformance),subject=M.staticProgram(T.subject);
 need(corpus.case_count===535&&corpus.cases.length===535&&fixtures.runtime_cases.length===37&&fixtures.parse_refusals.length===42,"complete frozen row families");
 const expected=corpus.cases.map((c,j)=>{need(c.ordinal===j&&typeof c.id==="string","frozen ordinal and id");const e=M.reference(c.input);need(e.status_u64===c.expected.status_u64&&same(e.after,c.expected.after)&&same(e.ordered_byte_stores,c.expected.ordered_byte_stores),"independent mathematics equals original complete expected case "+j);return e;});
 const ids=new Set(corpus.cases.map(c=>c.id));need(ids.size===535,"fixed unique task ids");
 const taskTotals={cases:535,admitted:expected.filter(x=>x.status_u64==="0").length,refused:expected.filter(x=>x.status_u64!=="0").length,stores:expected.reduce((n,x)=>n+x.ordered_byte_stores.length,0)};
 need(same(taskTotals,{cases:535,admitted:144,refused:391,stores:17280}),"complete mathematical census");
 const compiled=fixtures.runtime_cases.map(c=>M.staticProgram(c.source));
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
  const loadFunctions=Object.create(null),borrowSites=Object.create(null),endSites=Object.create(null),callTargets=Object.create(null),starts=Object.create(null),returned=Object.create(null);
  for(const [site,visits]of Object.entries(result.block_visits)){
   N(visits,8192,"positive bounded block visits");need(visits>0n&&/^[A-Za-z_][A-Za-z0-9_]*:[A-Za-z_][A-Za-z0-9_]*$/.test(site),"known source site spelling");
   const [fn,bn]=site.split(":"),f=program.functions[fn],b=f&&f.blocks[bn];need(!!b,"visited block belongs to fixed full source");
   tally.instructions+=BigInt(b.instructions.length)*visits;tally.blocks+=visits;
   if(bn==="start")starts[fn]=(starts[fn]||0n)+visits;
   for(const ins of b.instructions){
    if(ins.op==="buffer.load"){tally.loads+=visits;loadFunctions[fn]=(loadFunctions[fn]||0n)+visits;}
    if(ins.op==="store")tally.stores+=visits;
    if(ins.op==="borrow.read"){tally.borrows+=visits;borrowSites[site]=(borrowSites[site]||0n)+visits;}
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
  need(BigInt(result.loads.length)===tally.loads&&BigInt(result.stores.length)===tally.stores&&result.loans_started===tally.borrows&&result.loans_ended===tally.ends,"canonical memory and loan operation counts");
  return {tally,loadFunctions,borrowSites,endSites};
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
   if(e[0]==="borrow.read"){
    need(e.length===7,"whole readonly loan event");
    const id=N(e[1],65536,"loan id"),parent=e[2]===null?null:N(e[2],65536,"parent loan id"),root=N(e[3],15,"loan original root"),v=views[String(root)];
    need(id===++started&&!active.has(id)&&(parent===null||active.has(parent)),"fresh sequential loan with live optional parent");
    need(!!v&&e[4]===BigInt(v.offset)&&e[5]===BigInt(v.length)&&typeof e[6]==="string"&&op.borrowSites[e[6]]>0n,"whole original view and eligible borrow source site");
    if(parent!==null){const p=active.get(parent);need(p.root===root&&p.offset===v.offset&&p.length===v.length,"reborrow preserves parent's original full view");}
    active.set(id,{parent,root,offset:v.offset,length:v.length,site:e[6]});borrowCounts[e[6]]=(borrowCounts[e[6]]||0n)+1n;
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
  row=dataObject(row);need(Number.isInteger(ordinal)&&ordinal>=0&&ordinal<535,"task ordinal domain");const c=corpus.cases[ordinal],e=expected[ordinal];
  shape(row,["ordinal","id","result","after","guards","counter_delta"],"exact original task row fields");
  need(row.ordinal===BigInt(ordinal)&&row.id===c.id,"task original order, ordinal and full label");
  shape(row.after,ROOTS.map(x=>x+"_hex"),"complete task after roots");
  need(same(row.after,e.after),"independent mathematical complete after roots");
  need(Array.isArray(row.guards)&&row.guards.length===3,"three complete guarded roots");
  const before=[],after=[],views={};
  ROOTS.forEach((name,j)=>{
   const payload=c.input[name+"_hex"],following=e.after[name+"_hex"],off=16+(ordinal+j)%8,prefix=(160+j).toString(16).repeat(off),suffix=(208+j).toString(16).repeat(17),g=row.guards[j];
   shape(g,["offset","before_hex","after_hex"],"exact guard fields");
   need(g.offset===BigInt(off)&&g.before_hex===prefix+payload+suffix&&g.after_hex===prefix+following+suffix,"fixed ordinal-specific complete guards");
   before.push(g.before_hex);after.push(g.after_hex);views[String(j)]={backing:j,offset:off,length:payload.length/2,readonly:j===0,mutable:true};
  });
  const stores=e.ordered_byte_stores.map(x=>[ROOTS.indexOf(x.root),x.offset,x.value]);
  need(same(row.result.stores,stores),"independent exact ordered task byte stores");
  const detail=verifyReturned(row.result,row.counter_delta,subject,"native_task_consumed_slot_rearm_v1",views,before,after,BigInt(e.status_u64),{fuel:65536,block_fuel:8192,instructions:13260,blocks:3110});
  if(e.status_u64!=="0")need(row.result.stores.length===0&&same(row.after,c.input),"refusal preserves every full original root with zero writes");
  return {kind:"task",ordinal,id:c.id,admitted:e.status_u64==="0",reason:e.reason,...detail};
 }
 function languageReturn(c){
  const id=c.id;
  if(id.startsWith("bool-arguments-"))return c.arguments[0].value;
  if(id==="boolean-json-constant-and-return")return false;
  if(id.startsWith("raw-u64-"))return BigInt(c.arguments[0].value);
  if(id==="u32-wrap-add")return (((1n<<32n)-1n)+1n)&((1n<<32n)-1n);
  if(id==="u32-wrap-multiply")return (((1n<<32n)-1n)*2n)&((1n<<32n)-1n);
  if(id==="u32-shift31")return 1n<<31n;
  if(id==="call-return-full-u64")return U64;
  if(id==="four-frames-bool-u32-u64-returns")return (1n<<32n)-1n;
  if(["borrow-parent-length-end-store","readonly-siblings-and-nested-reborrow","callee-local-borrow-preserves-caller-loan","readonly-shared-public-root"].includes(id)){
   const v=c.regions[c.arguments[0].region];return BigInt(M.bytes(c.backings[v.backing].hex)[v.offset]);
  }
  if(["three-disjoint-regions-full-ordered-events","empty-interior-region-has-no-overlap"].includes(id))return 0n;
  throw Error("no independent finite language return rule");
 }
 function language(row,ordinal){
  row=dataObject(row);need(Number.isInteger(ordinal)&&ordinal>=0&&ordinal<79,"language ordinal domain");
  if(ordinal>=37){
   const c=fixtures.parse_refusals[ordinal-37];shape(row,["id","source_identity","exception","counter_delta","subject_run"],"exact parser refusal row");
   need(row.id===c.id&&same(row.source_identity,identity3(c.source)),"fixed parser row order and full source identity");
   need(typeof row.exception==="string"&&row.exception.includes(c.expected_error)&&row.subject_run===false,"frozen parser refusal and no subject run");
   const delta=zero();delta.parses=1n;exactCounters(row.counter_delta,"parser refusal complete counters");need(same(row.counter_delta,delta),"one parse and zero subject work");
   return{kind:"parser_refusal",ordinal,id:c.id,delta};
  }
  const c=fixtures.runtime_cases[ordinal],program=compiled[ordinal],after=c.expected_backings||c.backings.map(x=>x.hex);
  need(row.id===c.id&&same(row.source_identity,identity3(c.source)),"fixed runtime row order and full source identity");
  if("error"in c.expected){
   shape(row,["id","source_identity","exception","counter_delta","failure_context_returned","after_backings"],"exact runtime refusal fields without invented trace");
   need(typeof row.exception==="string"&&row.exception.includes(c.expected.error)&&row.failure_context_returned===false,"frozen runtime exception and absent failure context");
   need(same(row.after_backings,after),"all failure backing bytes including prior partial write");
   exactCounters(row.counter_delta,"failure's complete real counter delta");const delta={parses:0,...c.expected.delta};need(same(row.counter_delta,delta),"exact frozen preentry or entered-failure delta");
   return{kind:c.expected.delta.calls===1?"entered_failure":"preentry_refusal",ordinal,id:c.id,delta:row.counter_delta};
  }
  shape(row,["id","source_identity","result","counter_delta","after_backings"],"exact normal language fields");
  need(same(row.after_backings,after),"all independent normal language backing bytes");
  const views={};c.arguments.forEach((a,j)=>{if("region"in a){const v=c.regions[a.region],formal=program.functions.probe.parameters[j][1];views[String(j)]={backing:v.backing,offset:v.offset,length:v.length,readonly:formal==="readbuf",mutable:c.backings[v.backing].mutable};}});
  const ret=languageReturn(c),original=c.expected.return.type==="bool"?c.expected.return.value:BigInt(c.expected.return.value);need(ret===original,"independent finite language arithmetic agrees with frozen expectation");
  const b={fuel:c.fuel===undefined?65536:c.fuel,block_fuel:c.block_fuel===undefined?8192:c.block_fuel,instructions:c.expected.instructions,blocks:c.expected.blocks};
  const detail=verifyReturned(row.result,row.counter_delta,program,"probe",views,c.backings.map(x=>x.hex),after,ret,b);
  need(row.result.instructions===BigInt(c.expected.instructions)&&row.result.blocks===BigInt(c.expected.blocks)&&row.result.active_frames_max===BigInt(c.expected.frames),"fixed language cost and frames");
  need(same(row.result.memory_events,c.expected.memory_events)&&same(row.result.stores,c.expected.stores),"full frozen language ordered memory events");
  need(row.result.loans_started===BigInt(c.expected.loans)&&row.result.loans_ended===BigInt(c.expected.loans),"fixed language loan counts");
  if(c.expected.loan_parent_ids)need(same(row.result.loan_events.filter(x=>x[0]==="borrow.read").map(x=>x[2]),c.expected.loan_parent_ids),"fixed language ancestor loan ids");
  return{kind:"language_return",ordinal,id:c.id,...detail};
 }
 const OBSERVERS=[
 ["paired-idempotent-extra-store","exact original ordered per-root stores"],
 ["paired-missing-load","canonical memory and loan operation counts"],
 ["wrong-live-load","ordered live load value"],
 ["end-nonexistent-loan","end one live loan in a visited loan.end opcode block"],
 ["instruction-count-drift","all charged instructions and terminals from actual visited blocks"],
 ["open-loan-at-ordinary-return","ordinary-return loan closure"],
 ["readonly-root-changed","all expected complete roots"],
 ["suffix-guard-changed","full prefix/suffix guards"],
 ["load-function-without-load-opcode","both event projections agree and each load function has a visited load opcode"],
 ["loan-block-without-loan-opcode","whole original root borrow in a visited borrow opcode block"]];
 for(const [id,msg]of OBSERVERS)need(T.driver.includes('"'+id+'"')&&T.driver.includes('"'+msg+'"'),"full original observer label and error provenance");
 function observer(row,ordinal){row=dataObject(row);need(Number.isInteger(ordinal)&&ordinal>=0&&ordinal<10,"observer ordinal");shape(row,["id","exception","subject_rerun"],"exact observer refusal row");const [id,msg]=OBSERVERS[ordinal];need(row.id===id&&row.exception===msg&&row.subject_rerun===false,"fixed observer order, exact original refusal and no subject rerun");return{kind:"observer_refusal",ordinal,id,delta:zero()};}
 function observerMutations(admitted){
  const base=dataObject(admitted),ordinal=N(base.ordinal,534,"admitted original ordinal");task(base,ordinal);need(base.result.return===0n,"original admitted donor required");
  const clone=()=>M.exactJSON(M.stringify(base)).value,rows=[];
  let r=clone(),last=r.result.stores[r.result.stores.length-1];r.result.stores.push(last.slice());r.result.memory_events.push(["store",...last]);rows.push(r);
  r=clone();const drop=r.result.loads.pop(),where=r.result.memory_events.findIndex(x=>same(x,["load",...drop.slice(1)]));need(where>=0,"original dropped load event exists");r.result.memory_events.splice(where,1);rows.push(r);
  r=clone();r.result.memory_events.find(x=>x[0]==="load")[3]^=1n;rows.push(r);
  r=clone();r.result.loan_events.find(x=>x[0]==="loan.end")[1]=99999n;rows.push(r);
  r=clone();r.result.instructions++;rows.push(r);
  r=clone();r.result.loan_events=r.result.loan_events.filter(x=>!(x[0]==="loan.end"&&x[1]===1n));rows.push(r);
  r=clone();let bytes=M.bytes(r.after.request_hex);bytes[0]^=1;r.after.request_hex=M.hex(bytes);rows.push(r);
  r=clone();bytes=M.bytes(r.guards[2].after_hex);bytes[bytes.length-1]^=1;r.guards[2].after_hex=M.hex(bytes);rows.push(r);
  r=clone();r.result.loads[0][0]="native_task_consumed_slot_rearm_v1";rows.push(r);
  r=clone();r.result.loan_events=r.result.loan_events.map(x=>[...x.slice(0,-1),"native_task_consumed_slot_rearm_v1:start"]);rows.push(r);
  return rows.map((x,j)=>{let error=null;try{task(x,ordinal);}catch(e){error=String(e.message||e);}need(error!==null,"independent rejection of original observer mutation "+OBSERVERS[j][0]);return{id:OBSERVERS[j][0],rejected:true,independent_error:error};});
 }
 return{readLine,task,language,observer,observerMutations,verifyReturned,operationCensus,taskTotals,zero,COUNTERS:COUNTERS.slice(),OBSERVERS:OBSERVERS.map(x=>x.slice()),scope:{source_load_order_independently_proved:false,memory_loan_cross_list_order_independently_proved:false,failure_execution_trace_reconstructed:false,subject_executed:false},fixtureInfo:{task:corpus.cases,language:fixtures.runtime_cases,parser:fixtures.parse_refusals,subject,compiled}};
}
